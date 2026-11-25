# Checklist — Payments & business logic

Part of **Exploitless**. Load during Phase 2 if the app takes money, sells plans/credits, or has limits, coupons, referrals or refunds. Every entry: **What** · **Exploit** · **Detect** · **Fix**. ★ Quick = included in quick scans.

Golden rule for this file: **the server computes every number that involves money or entitlement, from its own database, and grants access only from verified payment events.**

---

### PAY-01 · Client-side price trust ★ Quick
*(Reel #4: "editing a product price to $0.01")*
- **What:** The checkout request carries a price, total, discount or line-item amount from the browser, and the server charges that.
- **Exploit:** Attacker intercepts the request (DevTools → edit and resend, or Burp) and changes `price: 4900` to `price: 1`, or `amount` in a custom Stripe PaymentIntent call.
- **Detect:** Checkout handlers reading `body.price|amount|total|unitPrice|discount`; `stripe.paymentIntents.create({ amount: body.amount })`; `price_data: { unit_amount: item.price }` built from the request; Stripe Checkout `line_items` built from client `priceId` without an allowlist; cart totals computed in React state and posted; Lemon Squeezy/Paddle custom prices from the client.
- **Fix:** Client sends only **product/price IDs and quantities**. The server looks up each price from its DB or an allowlist of Stripe Price IDs (`if (!ALLOWED_PRICE_IDS.has(priceId)) reject`), recomputes the total, applies discounts server-side, and creates the charge/Checkout Session. Prefer Stripe Checkout with server-chosen `price` IDs. Add `// SECURITY: server-side price recomputation — never trust client amounts`.

### PAY-02 · Missing quantity and range validation ★ Quick
*(Reel #5: "ordering -1 items")*
- **What:** Quantities, amounts, seats, credits, tip amounts or transfer values aren't validated server-side for type, sign, integer-ness and bounds.
- **Exploit:** `quantity: -1` makes a negative line that cancels other items' cost (or creates a refund/credit); `quantity: 0.0001`, `NaN`, `1e9`, or huge integers overflow totals; negative "transfer credits" moves balance *from* the recipient.
- **Detect:** Schemas without `.int().min(1).max(N)` for quantity/seats/amount; `parseInt`/`Number()` without checks; `quantity * price` computed with client numbers; transfer/tip/donation endpoints accepting any number; DB columns without `CHECK (quantity > 0)`.
- **Fix:** Validate server-side with a schema: `z.number().int().min(1).max(100)` for quantities, positive integers in minor units (cents) for money, explicit max per order. Add DB constraints (`check (quantity > 0)`, `check (balance >= 0)`). Reject, don't clamp silently, and log anomalies.

### PAY-03 · Unverified payment webhooks / access granted from the success page ★ Quick
*(Reel #6: "faking a payment request")*
- **What:** The webhook endpoint processes events without verifying the provider signature, or access is granted when the browser lands on `/success?session_id=…` / calls `/api/activate` after checkout.
- **Exploit:** Attacker POSTs a hand-written `checkout.session.completed` JSON to `/api/webhooks/stripe` with their user ID, or simply visits `/success?plan=pro`, and gets paid features free.
- **Detect:** Webhook handlers missing `stripe.webhooks.constructEvent(` (or `constructEventAsync` on edge) / Lemon Squeezy `X-Signature` HMAC / Paddle `paddle.webhooks.unmarshal` / PayPal verify-webhook-signature; handlers using `await req.json()` before verification (destroys the raw body); `STRIPE_WEBHOOK_SECRET` missing from env; success pages or client calls that write `plan`/`isPro`/`credits`; `session_id` from the URL trusted without retrieving it from Stripe server-side.
- **Fix:** Verify the signature against the **raw body** with the webhook secret, then grant access **only from verified events**:
  ```ts
  const body = await req.text(); // raw body — do not req.json() first
  const event = stripe.webhooks.constructEvent(body, req.headers.get('stripe-signature')!, process.env.STRIPE_WEBHOOK_SECRET!); // SECURITY: signature check — removing it lets anyone fake payments
  ```
  Express: `express.raw({ type: 'application/json' })` on the webhook route. Success page shows "processing…" and reads state from your DB. Map the event to your user via server-set `client_reference_id`/`metadata.userId` that **you** put on the session when creating it (from the session user, not the request body). Handle `checkout.session.completed`, `invoice.paid`, `customer.subscription.updated/deleted`, `charge.refunded`, `charge.dispute.created`.

### PAY-04 · Coupon / promo redemption abuse and race conditions ★ Quick
*(Reel #7: "redeeming a coupon 100 times")*
- **What:** "One per customer" or "first 100 users" coupons are checked in application code with a read-then-write, with no per-user redemption record, no unique constraint and no atomicity.
- **Exploit:** Attacker fires 100 parallel requests (Burp Turbo Intruder, `Promise.all`) — all pass the "already used?" check before any write lands; or reuses the code across new accounts; or stacks multiple codes.
- **Detect:** Redemption code doing `findFirst(redemption)` then `create(redemption)` separately; `coupon.uses < coupon.maxUses` then `update uses + 1`; no `coupon_redemptions` table or no `unique(coupon_id, user_id)`; coupon validated on the client; stacking not prevented.
- **Fix:** Enforce in the database atomically: a `coupon_redemptions` table with `unique (coupon_id, user_id)`, insert inside a transaction and treat a unique-violation as "already used"; decrement global limits with a conditional update (`update coupons set remaining = remaining - 1 where id = $1 and remaining > 0 returning id` — zero rows ⇒ reject). Validate eligibility and stacking server-side. Better: use Stripe Promotion Codes with `max_redemptions` and `restrictions.first_time_transaction`, applied server-side.

### PAY-05 · No idempotency on charges, refunds and webhook processing
- **What:** Double-clicks, retries, or the provider's at-least-once webhook delivery cause duplicate charges, duplicate credit grants, or double refunds.
- **Exploit:** Attacker (or a flaky network) replays the "buy credits" request or a captured webhook; credits get granted twice per payment.
- **Detect:** `stripe.paymentIntents.create`/`refunds.create`/`transfers.create` without `idempotencyKey`; webhook handlers that don't record processed `event.id`; credit-grant code without a unique link to the payment (`unique(payment_intent_id)`).
- **Fix:** Pass an idempotency key derived from your own order/operation ID (`{ idempotencyKey: \`order_${order.id}\` }`); store processed webhook `event.id`s with a unique constraint and skip duplicates; make grants keyed by payment ID unique; use DB transactions so "mark paid" and "grant credits" happen together.

### PAY-06 · Plan limits, seats and quotas enforced only in the UI ★ Quick
- **What:** Free-tier limits ("3 projects", "5 seats", "100 AI messages"), feature gates ("Pro only export") are hidden buttons, not server checks — or the server reads the plan from the client.
- **Exploit:** Attacker calls `POST /api/projects` a 4th time, `POST /api/export` on the free plan, or sends `plan: 'pro'` in the body.
- **Detect:** Limit checks only in components (`if (projects.length >= 3) disable button`); API handlers creating resources without counting existing ones; `plan`/`tier`/`isPro` read from request body, `localStorage`, or user-editable metadata; Pro-only endpoints without entitlement checks.
- **Fix:** Server-side entitlement check in every gated handler: load the subscription from your DB (synced from verified webhooks — PAY-03), count usage with a query, and reject over-limit. For race-prone limits, enforce atomically (count + insert in a transaction with a lock, or a usage counter with conditional increment). Central `requireEntitlement(user, 'export')` helper with `// SECURITY:` comment.

### PAY-07 · Refund and credit endpoints with no ownership or policy checks
- **What:** Refund, cancel, credit-grant, payout, or balance-adjust endpoints don't verify the caller owns the order, don't enforce refund windows/amount caps, or let users refund to a different method.
- **Exploit:** Attacker calls `POST /api/refund { orderId: <someone else's> }` or refunds the same order repeatedly, or refunds more than was paid.
- **Detect:** Handlers calling `stripe.refunds.create` / updating `credits`/`balance`; check for ownership (ACC-02), status checks (`order.status === 'paid'`, not already refunded), amount ≤ remaining refundable, time window, and admin-only gating for manual credits.
- **Fix:** Ownership scope + state machine (`paid → refunded` only once, conditional update), cap at the amount actually captured minus prior refunds, enforce policy window server-side, require admin role for discretionary credits, refund only to the original payment method via the provider, audit-log every money movement (PLT-14).

### PAY-08 · Free-trial and signup-credit farming
- **What:** Every new account gets a trial or free credits, with nothing tying accounts to a real person or payment method.
- **Exploit:** Scripted signups with throwaway emails (`a+1@gmail.com`, `a+2@…`, disposable domains) harvest unlimited trials/credits — expensive when credits buy AI calls.
- **Detect:** Credits/trials granted in the signup handler or `on auth.users insert` trigger; no email verification before grant (AUTH-10); no normalization of `+` aliases/dots for Gmail; no CAPTCHA; no card required for trials; no device/IP velocity checks.
- **Fix:** Grant credits only after email verification (and ideally phone or card), normalize emails for uniqueness checks (lowercase, strip `+tag`, Gmail dots), block disposable domains, add Turnstile/hCaptcha at signup, require a payment method for trials (Stripe Checkout `trial_period_days` + `payment_method_collection: 'always'`), rate-limit signups per IP/device, and keep free credit small.

### PAY-09 · Race conditions on balances, credits and inventory
- **What:** Check-then-act on shared numbers — wallet balance, AI credits, stock, gift card value, withdrawal — without locking or atomic updates.
- **Exploit:** Attacker sends 50 parallel "spend 10 credits" or "withdraw $100" requests while the balance is 100; all pass the check, balance goes deeply negative or money is withdrawn 50×.
- **Detect:** Code that reads `balance`, compares, then writes `balance - x` in separate statements; ORM `update({ data: { credits: user.credits - cost } })` with a value computed in JS; Firestore read-modify-write without transactions; Redis `GET` then `SET`.
- **Fix:** Atomic conditional updates: `update wallets set balance = balance - $2 where user_id = $1 and balance >= $2 returning balance` (zero rows ⇒ insufficient); Prisma `{ credits: { decrement: cost } }` inside a transaction with a `where: { credits: { gte: cost } }` guard; Firestore `runTransaction`; Redis `DECRBY` with Lua checks; DB `check (balance >= 0)` constraint as a backstop.

### PAY-10 · Subscription state trusted or never downgraded
- **What:** The app decides "is Pro" from client data, from the Checkout success alone, or from a flag that is never cleared on cancellation, failed payment, refund or chargeback.
- **Exploit:** Attacker subscribes, gets Pro, cancels/charges back immediately, and keeps Pro forever; or edits `user_metadata.plan`.
- **Detect:** `isPro` boolean set once and never updated; no handling of `customer.subscription.deleted|updated`, `invoice.payment_failed`, `charge.refunded`, `charge.dispute.created`; plan read from client-editable sources (ACC-10). Mobile in-app purchases: no App Store Server Notifications v2 endpoint handling `REFUND`/`REVOKE`/`EXPIRED`, no Google Play Real-time Developer Notifications or Voided Purchases API check, or a RevenueCat webhook that ignores `CANCELLATION`/`EXPIRATION` (refunds arrive as cancellations with reason `CUSTOMER_SUPPORT`).
- **Fix:** Store subscription status, price ID and `current_period_end` from verified webhooks; derive entitlements from `status in ('active','trialing')` and period end; handle cancellations, failures, refunds and disputes by downgrading; optionally re-sync from Stripe on login for drift. For Apple and Google purchases, verify the signed notification (Apple JWS, Google Pub/Sub push auth), revoke the entitlement on refund or revocation, and periodically re-check purchase status with the store's server API.

### PAY-11 · Money math with floats, rounding and currency confusion
- **What:** Prices stored/computed as floating point, rounding done per line inconsistently, currency taken from the client, or amounts in major units sent to APIs expecting minor units.
- **Exploit:** Attacker exploits rounding (many tiny items each rounding down to 0), pays in a cheaper currency with the same number (`currency: 'jpy'` for a `usd` price), or triggers 100× errors.
- **Detect:** `price * 0.9`, `toFixed(2)` on money, `parseFloat(amount)`, `FLOAT`/`DOUBLE` money columns, `currency` from request body, mixing cents and dollars.
- **Fix:** Store and compute integer minor units (cents) or `numeric`/`decimal` types; round once at a defined step; currency fixed server-side per price/customer; use the provider's Price objects so amount and currency come from one source.

### PAY-12 · Referral, reward and affiliate abuse
- **What:** Referral bonuses granted on signup without a qualifying paid action, self-referrals allowed, referral codes enumerable.
- **Exploit:** Attacker creates hundreds of accounts with their own referral link and collects rewards, or brute-forces referral codes for others' rewards.
- **Detect:** Reward granted in signup flow; no check that referrer ≠ referee (same email domain alias, same payment method, same device/IP); short sequential referral codes; rewards uncapped.
- **Fix:** Grant rewards only after the referee's first **paid, non-refunded** transaction past the refund window; block self-referral signals (normalized email, payment fingerprint, IP/device); cap rewards per referrer per period; random referral codes; manual review above thresholds.

### PAY-13 · Workflow step skipping and state-machine bypass
- **What:** Multi-step flows (cart → pay → confirm, KYC → withdraw, draft → approve → publish) let clients call later steps directly or move objects into states they shouldn't.
- **Exploit:** Attacker calls `POST /api/orders/123/confirm` without paying, `PATCH /api/orders/123 { status: 'shipped' }`, or publishes content that needed moderation.
- **Detect:** Status fields writable from client input; step endpoints that don't check the current state; "confirm"/"fulfill"/"approve" handlers without prior-state conditions; RLS update policies that allow changing `status`.
- **Fix:** Model transitions explicitly on the server (`allowedTransitions[current].includes(next)`), update with conditional `where status = 'pending_payment'`, make status columns non-writable by clients (ACC-04), and trigger fulfillment only from verified payment events.

### PAY-14 · Checkout metadata and customer mapping taken from the client
- **What:** The server creates a Checkout Session/PaymentIntent using `userId`, `email`, `customerId` or `metadata` from the request body, so the payment gets attributed to whoever the attacker names.
- **Exploit:** Attacker pays with a stolen/test card on a session tagged with the victim's user ID to frame them, or attaches their subscription to someone else's account; or sets `metadata.credits: 100000` which the webhook trusts.
- **Detect:** `stripe.checkout.sessions.create({ client_reference_id: body.userId, metadata: body.metadata, customer: body.customerId })`; webhooks trusting `metadata.amount|credits|plan` instead of looking up the price.
- **Fix:** Fill `client_reference_id`/`metadata.userId` from the server session; look up or create the Stripe customer server-side and store the mapping; in the webhook, derive what was bought from the line items/price IDs (`stripe.checkout.sessions.listLineItems`), never from free-form metadata amounts.

### PAY-15 · Gift cards, store credit and balance transfers
- **What:** Gift card codes that are guessable or checkable without rate limits, balances readable by code alone, partial-redemption races, or transfers between users without limits.
- **Exploit:** Attacker brute-forces gift card codes via a "check balance" endpoint and drains them; or races partial redemptions (PAY-09).
- **Detect:** Short or patterned codes, `Math.random` generation (PLT-16), unauthenticated balance-check endpoints, no attempt limits, transfers without ownership/limits/audit.
- **Fix:** ≥ 16-character CSPRNG codes stored hashed, rate-limited and authenticated balance checks, atomic redemption (PAY-09), transfer limits and audit logging, lock codes after repeated failed attempts.
