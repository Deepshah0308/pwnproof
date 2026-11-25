# Sample Exploitless report

This is what an Exploitless audit produced for a fictional app, *acme-invoices*: a Next.js 15 app on Vercel with Supabase auth and Postgres, Stripe subscriptions and an AI chat assistant. Paths, lines and numbers are illustrative.

---

## Map

- **Stack:** Next.js 15 (App Router, server actions), React 19, Vercel
- **Auth:** Supabase Auth (email + OTP), sessions via `@supabase/ssr` cookies
- **Data:** Supabase Postgres. The browser queries tables directly with the anon key, so **RLS is the only authorization layer** for those tables
- **Payments:** Stripe Checkout + webhook at `app/api/stripe/webhook/route.ts`; Pro access read from `profiles.plan`
- **Storage:** Supabase bucket `invoices-pdf`
- **AI:** OpenAI via `app/api/chat/route.ts`, with a `lookupInvoice` tool
- **Entry points:** 41 routes, 9 server actions, 6 edge functions, 2 webhooks, 1 cron
- **Browser-exposed env:** `NEXT_PUBLIC_SUPABASE_URL`, `NEXT_PUBLIC_SUPABASE_ANON_KEY` (fine), `NEXT_PUBLIC_OPENAI_KEY` (**not fine**)

## Rotate now

| Key | Where it leaked | Rotate at |
|---|---|---|
| `NEXT_PUBLIC_OPENAI_KEY` | Client bundle, via `lib/ai-client.ts:3` (imported by a `"use client"` component) | OpenAI dashboard → API keys → revoke and create new |

## Summary

7 findings: **2 Critical, 2 High, 2 Medium, 1 Low**, plus 2 Unverified.

1. Anyone can fake a Stripe payment event and get Pro for free.
2. The `invoices` table has RLS disabled, so the public anon key can read every invoice.
3. Your OpenAI key is in the browser bundle and must be rotated.

## Findings

| # | Severity | Finding | Location | How it's exploited | Fix |
|---|---|---|---|---|---|
| 1 | Critical | PAY-03 Stripe webhook not signature-verified | `app/api/stripe/webhook/route.ts:12` | POST a hand-written `checkout.session.completed` with your user ID and get Pro free | `stripe.webhooks.constructEvent(await req.text(), sig, STRIPE_WEBHOOK_SECRET)`; grant access only from verified events; store `event.id` for idempotency |
| 2 | Critical | ACC-05 RLS disabled on `public.invoices` | `supabase/migrations/0003_invoices.sql:1` | Copy the anon key from the bundle, run `from('invoices').select('*')`, get every customer's invoices | Migration enabling RLS with owner-scoped select/insert/update/delete policies (**needs approval**) |
| 3 | Critical | PLT-01 / AI-07 OpenAI key shipped to the browser | `lib/ai-client.ts:3` | Copy the key from DevTools and use it on your bill | Rotate; move the call behind authenticated `app/api/chat/route.ts` |
| 4 | High | ACC-02 Invoice readable by any signed-in user | `app/api/invoices/[id]/route.ts:9` | Change `/api/invoices/1041` to `1042` and get another customer's invoice | Add `userId: session.user.id` to the `where` clause; 404 when not found |
| 5 | High | AUTH-02 OTP verify has no attempt limit | `supabase/functions/verify-otp/index.ts:22` | Script guesses against the 6-digit code with no limit | Max 5 attempts, 10-min expiry, single use, rate-limit by email + IP |
| 6 | Medium | AI-06 Chat endpoint has no per-user quota or `max_tokens` | `app/api/chat/route.ts:5` | Loop requests and run up the AI bill | Per-user daily token quota (atomic counter), fixed model and `max_tokens` |
| 7 | Medium | PLT-25 Rate limiter keyed on `x-forwarded-for` first value | `lib/ratelimit.ts:8` | Send a random `X-Forwarded-For` per request to bypass the limit | Use `ipAddress(request)` from `@vercel/functions`, and key on account too |
| 8 | Low | UPL-05 Uploaded logos keep EXIF metadata | `app/actions/upload-logo.ts:30` | Download a logo and read its GPS location | Re-encode with `sharp(buf).rotate()` |
| 9 | Medium | PLT-07 No `frame-ancestors`/CSP. **Unverified**: headers may be set in Vercel | `next.config.ts` (no `headers()`) | Frame the billing page for clickjacking | Run `curl -sI https://acme-invoices.app`; if missing, add CSP with `frame-ancestors 'none'` in `next.config.ts` |
| 10 | Medium | AUTH-01 Supabase Auth CAPTCHA and leaked-password protection. **Unverified** | Supabase dashboard | Credential stuffing on `/login` | Supabase → Authentication → enable CAPTCHA (Turnstile) and leaked-password protection |

## Clean areas

SQL injection (all queries via supabase-js builders, no raw SQL), file upload types (server-side `file-type` check present), CORS (same-origin only), debug endpoints (none found), dependencies (`npm audit`: 0 high or critical).

## Plan

1. You: rotate the OpenAI key now.
2. Critical: webhook verification (#1), then move OpenAI calls server-side (#3).
3. **Needs your approval:** RLS migration for `invoices` (#2). Enabling RLS without the policies would break the app, so the migration ships both together.
4. High: IDOR (#4), OTP limits (#5).
5. Medium and Low: quota (#6), rate-limit key (#7), EXIF (#8), then the Unverified items.

---

## Fix log (after approval)

| # | Change | Files | Verified by |
|---|---|---|---|
| 1 | Raw-body signature verification + processed-event table | `app/api/stripe/webhook/route.ts`, `supabase/migrations/0007_stripe_events.sql` | Unit test: unsigned payload returns 400; `stripe trigger checkout.session.completed` upgrades the plan |
| 2 | RLS enabled + 4 owner policies, `-- SECURITY:` comments | `supabase/migrations/0008_invoices_rls.sql` | Second test user gets 0 rows; app flows pass |
| 3 | Client calls `/api/chat`; key moved to server-only `OPENAI_API_KEY` | `lib/ai-client.ts` (deleted), `app/api/chat/route.ts` | `grep -r "sk-" .next/static` returns nothing |
| 4 | Ownership scope, `// SECURITY:` comment | `app/api/invoices/[id]/route.ts` | Test: user B gets 404 on user A's invoice |

**Left for you:** rotate the OpenAI key (#3), check the two Unverified dashboard settings, deploy.
