# Checklist — Authentication, sessions & access control

Part of **Exploitless**. Load during Phase 2. Every entry: **What** · **Exploit** · **Detect** · **Fix**. ★ Quick = included in quick scans.

Golden rule for this file: **the browser decides nothing.** Hiding a button is UX, not security. Every server entry point must (1) identify the caller from a server-verified session, (2) check they may act on *this* record, (3) validate input.

---

## Part A — Access control

### ACC-01 · Unprotected admin routes ★ Quick
*(Reel #1: "typing /admin")*
- **What:** Admin pages or admin APIs exist at guessable paths and are protected only by not being linked, or by a client-side check (`if (!user.isAdmin) router.push('/')`).
- **Exploit:** Attacker types `/admin`, `/dashboard/admin`, `/api/admin/users`; the page or API responds because no server-side role check exists. Client redirects run *after* the page JS and data have loaded.
- **Detect:** Routes/dirs matching `admin|internal|staff|manage|backoffice|superuser|moderator`; for each page and API handler: is there a **server-side** role check (`getServerSession`/`auth()`/`supabase.auth.getUser()` + role lookup) *before* data is fetched? Client-only guards (`useEffect` redirect, conditional render, `isAdmin` from `localStorage`) are findings. Next.js `middleware.ts` that checks only "logged in" (not role) for `/admin` is a finding.
- **Fix:** Enforce on the server for every admin page loader, API route and server action: `const user = await requireUser(); if (user.role !== 'admin') return new Response('Not found', { status: 404 });` with the role read from the DB or a server-controlled claim (Supabase `app_metadata`, a `user_roles` table, Clerk `publicMetadata` set only by the backend). Add `// SECURITY:` at the guard. Keep middleware checks as a second layer, not the only one. Respond 404 rather than 403 to avoid confirming the route exists.

### ACC-02 · IDOR — changing IDs to access other users' data ★ Quick
*(Reel #2: "changing account IDs in URLs")*
- **What:** An endpoint takes an ID (`/api/invoices/123`, `?userId=`, a body field) and fetches/updates/deletes that record without checking it belongs to the caller.
- **Exploit:** Attacker changes `123` to `124` (or enumerates UUIDs leaked elsewhere) and reads/edits/deletes other users' invoices, messages, files, orders.
- **Detect:** Every handler/server action/RPC/edge function reading `params.id`, `searchParams.get('id')`, `req.query.*Id`, `body.userId`, `body.ownerId`, then querying `findUnique({ where: { id } })`, `.eq('id', id)`, `doc(db, 'x', id)` **without** also filtering by the session user/tenant or checking `record.userId === session.user.id`. Especially: handlers that accept `userId` from the client at all. UUIDs are not access control.
- **Fix:** Scope every query to the session user — never trust a client-supplied ID alone:
  ```ts
  const invoice = await db.invoice.findFirst({ where: { id: params.id, userId: session.user.id } }); // SECURITY: ownership scope — removing it = IDOR
  if (!invoice) return new Response('Not found', { status: 404 });
  ```
  For updates/deletes use the same compound `where`. Take the user ID from the session, never from the body. Supabase: rely on RLS (`using (auth.uid() = user_id)`) *and* don't pass `user_id` from the client. Firebase: rules `allow read, write: if request.auth.uid == resource.data.ownerId`.

### ACC-03 · Server endpoints that never verify the session ★ Quick
- **What:** API routes, Next.js server actions, tRPC procedures, GraphQL resolvers, Supabase edge functions or Firebase callable functions run without verifying who is calling — or "verify" by trusting a client-sent user ID/email/header.
- **Exploit:** Attacker calls the endpoint directly with `curl` (server actions are public POST endpoints with a discoverable action ID) and performs actions as anyone.
- **Detect:** For each server entry point from the map: look for a server-side session/JWT verification at the top. Red flags: `"use server"` functions with no `auth()`/`getUser()` call; `publicProcedure` used for user data in tRPC; edge functions that read `req.json().userId` instead of `supabase.auth.getUser(jwt)`; `supabase.auth.getSession()` used on the server for authorization (it doesn't revalidate the JWT — use `getUser()`); `jwt.decode(` instead of `jwt.verify(`; trusting `x-user-id` headers set by the client.
- **Fix:** A single `requireUser()` helper that verifies the session server-side and is called first in every protected entry point. Supabase server/edge: `const { data: { user } } = await supabase.auth.getUser()` (with the request's JWT), reject if null. Auth.js: `const session = await auth()`. Clerk: `const { userId } = await auth()`. tRPC: `protectedProcedure`. Firebase callable: `if (!context.auth) throw new HttpsError('unauthenticated')`.

### ACC-04 · Mass assignment / privilege escalation at signup or profile update ★ Quick
*(Reel #8: "setting role: 'admin' at signup")*
- **What:** The server writes the whole request body into the DB, so the client can set fields it should never control: `role`, `isAdmin`, `plan`, `credits`, `emailVerified`, `tenantId`, `stripeCustomerId`, `ownerId`.
- **Exploit:** Attacker adds `"role":"admin"` or `"credits":999999` to the signup/profile JSON and becomes admin or rich.
- **Detect:** `create({ data: req.body })`, `update({ data: body })`, `.insert(body)`, `.update({...body})`, `Object.assign(user, body)`, `setDoc(ref, data)` with client data, `User.create(params)`; Supabase `auth.signUp({ options: { data: { role } } })` (writes `user_metadata`, which the user can edit later via `updateUser`) **and** any policy/code that reads `role` from `user_metadata`/`raw_user_meta_data`; RLS `update` policies on `profiles` that don't restrict columns.
- **Fix:** Allowlist fields per endpoint with a schema (`z.object({ name: z.string().max(80), avatarUrl: z.string().url().optional() }).strict()`) and build the DB object from parsed fields only. Privileged fields are set only by server logic/admin flows. Supabase: store roles in `app_metadata` (only service role can write) or a `user_roles` table with no client write policy; revoke column updates: `revoke update (role, plan, credits) on profiles from authenticated;` or use a trigger rejecting changes to them. Firebase rules: `request.resource.data.diff(resource.data).affectedKeys().hasOnly(['name','avatarUrl'])`.

### ACC-05 · Supabase RLS disabled or "allow all" policies ★ Quick
- **What:** Tables in an exposed schema (`public`) without Row Level Security, or with policies like `using (true)` / `with check (true)` / `to anon`, while the browser holds the anon key (normal in Lovable/Bolt/Supabase apps).
- **Exploit:** Attacker copies your anon key and project URL from the JS bundle and runs `supabase.from('profiles').select('*')` — every row, every user. With permissive insert/update/delete: modifies or wipes data.
- **Detect:** In `supabase/migrations/*.sql`: every `create table` in `public` must have `alter table … enable row level security;`. Grep policies for `using (true)`, `with check (true)`, `to anon`, `to public` on non-public data; policies keyed on `auth.jwt() -> 'user_metadata'`; `security definer` functions callable by `anon`/`authenticated` without internal checks; views without `with (security_invoker = true)` (they bypass RLS); `grant all on … to anon`. If migrations aren't in the repo ⇒ **Unverified**: tell the user to run `select schemaname, tablename, rowsecurity from pg_tables where schemaname = 'public';` and review Supabase → Advisors → Security.
- **Fix:** **(Needs approval — migration.)** Enable RLS on every exposed table and add least-privilege policies, e.g.:
  ```sql
  alter table public.notes enable row level security;
  -- SECURITY: owner-only access; removing this exposes every user's notes via the public anon key
  create policy "notes_select_own" on public.notes for select to authenticated using ((select auth.uid()) = user_id);
  create policy "notes_insert_own" on public.notes for insert to authenticated with check ((select auth.uid()) = user_id);
  create policy "notes_update_own" on public.notes for update to authenticated using ((select auth.uid()) = user_id) with check ((select auth.uid()) = user_id);
  create policy "notes_delete_own" on public.notes for delete to authenticated using ((select auth.uid()) = user_id);
  ```
  Warn: enabling RLS without policies blocks the app — ship policies in the same migration. Views: `alter view v set (security_invoker = true);`. Security-definer functions: check `auth.uid()` inside, `set search_path = ''`, and `revoke execute … from anon`. Move tables that need no API access to a non-exposed schema.

### ACC-06 · Firebase / Firestore / Storage rules open ★ Quick
- **What:** Rules allow any read/write, or any signed-in user to access all documents.
- **Exploit:** Attacker uses your public Firebase config, signs up (or not), and reads/writes every collection or file.
- **Detect:** `firestore.rules`, `storage.rules`, `database.rules.json`: `allow read, write: if true;`, `if request.auth != null;` on per-user data, `allow read, write;` with no condition, test-mode rules with a far-future `request.time <` date, `.read: true`. Missing rules files ⇒ Unverified (check console).
- **Fix:** Per-collection rules scoped to ownership and validated fields:
  ```
  match /notes/{noteId} {
    // SECURITY: owner-only — removing this exposes all notes to any client with the public config
    allow read, delete: if request.auth != null && request.auth.uid == resource.data.ownerId;
    allow create: if request.auth != null && request.resource.data.ownerId == request.auth.uid;
    allow update: if request.auth != null && request.auth.uid == resource.data.ownerId
                  && request.resource.data.ownerId == resource.data.ownerId;
  }
  ```
  Default-deny everything else. Enable App Check. Test with the Firebase emulator rules tests.

### ACC-07 · Service-role / admin SDK credentials used in frontend code ★ Quick
- **What:** Supabase `service_role` key, Firebase Admin SDK service account, or a DB connection string used from browser code — bypassing RLS/rules entirely. (Also see PLT-01.)
- **Exploit:** Anyone extracts the key and has full database admin.
- **Detect:** `createClient(url, SUPABASE_SERVICE_ROLE_KEY)` in client components/SPA code; `firebase-admin` imported in client code; `serviceAccount*.json` in `src/`/`public/`; env names with `SERVICE_ROLE` under a public prefix.
- **Fix:** Rotate the key. Browser uses anon key + RLS (or Firebase client SDK + rules). Privileged operations move into server routes/edge functions that authenticate the user first and then use the service key server-side.

### ACC-08 · Multi-tenant queries missing the tenant filter
- **What:** In B2B/team apps, queries filter by record ID or user but not by organization/workspace, or trust a client-sent `orgId`.
- **Exploit:** A member of Org A switches `orgId` in the request (or guesses a project ID) and reads Org B's data.
- **Detect:** Models with `orgId|teamId|workspaceId|tenantId|accountId`; queries on those models lacking that filter; handlers taking `orgId` from body/query without verifying membership; RLS policies checking `auth.uid()` but not membership in the row's org.
- **Fix:** Resolve the active org server-side and verify membership (`membership.findFirst({ where: { userId, orgId } })`), then include `orgId` in every query `where`. Centralize via a scoped repository/helper or Prisma extension. Supabase: membership-based policies, e.g. `using (exists (select 1 from memberships m where m.org_id = projects.org_id and m.user_id = (select auth.uid())))`.

### ACC-09 · Private files in public buckets / guessable URLs ★ Quick
- **What:** User documents, invoices, IDs, avatars of private accounts stored in public buckets (Supabase public bucket, S3 public-read, Firebase Storage open rules) with predictable paths (`/uploads/{userId}/passport.jpg`).
- **Exploit:** Attacker guesses or enumerates URLs and downloads everyone's private files; URLs leak via logs/Referer and never expire.
- **Detect:** `createBucket(..., { public: true })`, `getPublicUrl(` on private content, S3 `ACL: 'public-read'`, bucket policies with `"Principal": "*"`, storage rules open; paths built from user IDs/emails/sequential IDs; Supabase `storage.objects` policies missing or `using (true)`.
- **Fix:** Private bucket + short-lived **signed URLs** generated server-side after an ownership check (`createSignedUrl(path, 60)` / S3 `getSignedUrl` with 60–300 s expiry). Random object keys (`crypto.randomUUID()`), not names/IDs. Supabase storage policies scoped to owner folder: `using (bucket_id = 'docs' and (storage.foldername(name))[1] = (select auth.uid())::text)`. Keep only genuinely public assets (marketing images) in public buckets.

### ACC-10 · Authorization trusted from client-controlled claims or state
- **What:** Role/plan/permissions read from `localStorage`, a client-set cookie, URL params, request body, or user-editable token claims (Supabase `user_metadata`, Firebase custom data written by the client).
- **Exploit:** Attacker runs `localStorage.setItem('role','admin')` or calls `supabase.auth.updateUser({ data: { role: 'admin' } })` and the app/RLS believes it.
- **Detect:** `localStorage.getItem('role'|'isAdmin'|'plan')` used for gating; `user.user_metadata.role` / `raw_user_meta_data->>'role'` in code or policies; cookies like `isAdmin=true` read without signature; `?admin=1`/`?debug=1` toggles.
- **Fix:** Derive permissions server-side from a trusted source (DB roles table, `app_metadata`, custom claims set via Admin SDK only). Client copies are display-only. Re-check on every server request.

### ACC-11 · Team invites and membership flaws
- **What:** Invite links that don't expire, can be reused, aren't bound to the invited email, or let the invitee choose their role; members can promote themselves or remove owners.
- **Exploit:** A leaked/forwarded invite link joins an outsider to a company workspace; a member calls `PATCH /members/me {role:'owner'}`.
- **Detect:** Invite tables without `expires_at`, `accepted_at`, `email`; accept handlers not checking `invite.email === session.user.email`; role taken from accept request; member-update endpoints lacking "caller is owner/admin of this org" + "can't exceed own role" checks.
- **Fix:** Random single-use tokens (store hash), 7-day expiry, bound to invited email, role fixed at invite creation by an admin; role changes only by admins, never above their own level, never removing the last owner; audit log entries (PLT-14).

### ACC-12 · GraphQL / generic data APIs exposing everything
- **What:** Auto-generated APIs (Hasura, PostGraphile, pg_graphql, Supabase GraphQL, Strapi/Directus REST) expose tables/fields/mutations without per-field authorization; introspection reveals the schema.
- **Exploit:** Attacker queries `users { email passwordHash }` or runs nested queries to dump data / DoS.
- **Detect:** GraphQL server config without auth context, Hasura permissions for `anonymous`/`user` roles with no row filter, Strapi/Directus public role with `find` on sensitive collections, introspection enabled in production, no depth/complexity limits.
- **Fix:** Row- and column-level permissions per role, deny-by-default for anonymous, disable introspection in prod (or gate it), depth/complexity limits, persisted queries for public clients.

---

## Part B — Authentication & sessions

### AUTH-01 · Login brute force and credential stuffing ★ Quick
- **What:** Unlimited password attempts per account and per IP; no detection of credential stuffing.
- **Exploit:** Attacker replays leaked email/password lists or brute-forces weak passwords at scale.
- **Detect:** Custom login handlers without rate limit/lockout (see PLT-03); hosted auth (Supabase/Firebase/Clerk/Auth0) rate limits and bot protection are dashboard settings ⇒ Unverified; no CAPTCHA/Turnstile on signup/login; no minimum password length.
- **Fix:** Rate-limit per account and per IP (e.g. 5 failures / 15 min per account → progressive delay or temporary lock, 20/min per IP), enable provider bot protection (Supabase CAPTCHA with Turnstile/hCaptcha, Clerk bot protection), require ≥ 8–12 char passwords and check against breached-password lists (HIBP k-anonymity or provider's leaked-password protection), offer MFA.

### AUTH-02 · OTP / magic-code brute force ★ Quick
*(Reel #9: "guessing 6-digit login codes")*
- **What:** 6-digit codes (1,000,000 possibilities) with unlimited attempts, long or no expiry, multiple codes valid at once, or codes generated with `Math.random()`.
- **Exploit:** Attacker requests a code for the victim's email and scripts guesses against `/verify` until one works — feasible in minutes without limits.
- **Detect:** OTP generation/verification code: `Math.floor(100000 + Math.random()*900000)`; verify handlers without an attempts counter; no `expires_at`; codes stored in plaintext; old codes not invalidated when a new one is issued; verify endpoint not rate limited; comparison with `==` on strings (timing); the code returned in the API response (debugging leftover).
- **Fix:** Generate with a CSPRNG (`crypto.randomInt(0, 1_000_000)`), store a hash, **max 5 attempts per code then invalidate**, **10-minute expiry**, **one active code per user** (issuing a new one invalidates old), **no code replay — mark the code used atomically on first success so it can never work twice** (`update otp_codes set used_at = now() where id = $1 and used_at is null returning id` — zero rows ⇒ reject), apply the same single-use rule to TOTP (remember the last accepted time-step per user), rate-limit both send (e.g. 3/hour per email + per IP) and verify, constant-time compare, never return the code. Hosted auth: confirm OTP expiry/rate limits in dashboard (Unverified).

### AUTH-03 · Weak, reusable or leaky password-reset tokens
- **What:** Reset tokens that are predictable, long-lived, reusable, not invalidated after use or password change, stored in plaintext, or reset links built from the request `Host` header.
- **Exploit:** Attacker predicts/brute-forces a token; reuses an old token from email logs; or sends a reset request with `Host: evil.com` so the victim's email contains a link to the attacker's domain (token stolen on click).
- **Detect:** Token generation (`Math.random`, `Date.now`, `uuidv1`, short tokens); missing `expires_at`/`used_at`; reset URL built from `req.headers.host`/`x-forwarded-host`/`request.url` origin; token in query string logged; no session invalidation after reset.
- **Fix:** 32+ random bytes (`crypto.randomBytes(32).toString('base64url')`), store SHA-256 hash, 15–60 min expiry, single use, invalidate all outstanding tokens and all sessions on password change, build links from a configured `APP_URL` env var, never from request headers. Generic response regardless of whether the email exists (AUTH-04).

### AUTH-04 · Account / email enumeration
- **What:** Login, signup or reset responses (or timing) reveal whether an email is registered.
- **Exploit:** Attacker confirms which emails have accounts — feeding targeted phishing and credential stuffing, or exposing that someone uses a sensitive app.
- **Detect:** Messages like "No account with that email", "Email already registered" on public endpoints, different status codes/timing for existing vs non-existing users, "check if username available" endpoints without rate limits.
- **Fix:** Uniform responses ("If an account exists, we've sent an email"), same status code and similar timing (do the hash comparison even for missing users), rate-limit availability checks. Signup: send an email to the existing address instead of telling the requester.

### AUTH-05 · Passwords stored in plaintext or with fast hashes ★ Quick
- **What:** Passwords stored as plaintext, base64, MD5, SHA-1/SHA-256 (fast hashes), or encrypted (reversible).
- **Exploit:** After any DB leak, attackers recover most passwords within hours and reuse them on other sites.
- **Detect:** `createHash('md5'|'sha1'|'sha256')` near `password`; `password: body.password` saved directly; `btoa(password)`; `encrypt(password)`; custom auth tables with a `password` column; comparisons like `user.password === body.password`.
- **Fix:** Prefer the hosted provider's auth. If you must store passwords: **argon2id** (`argon2` package, defaults ≥ m=19 MiB, t=2) or **bcrypt** cost ≥ 12, compare with the library's verify function. Migrate legacy hashes on next login (verify old → re-hash new). Never log passwords.

### AUTH-06 · JWT flaws
- **What:** Weak/hard-coded JWT secret, `alg: none` or algorithm confusion accepted, no expiry, tokens decoded without verification, long-lived tokens in `localStorage`, no revocation.
- **Exploit:** Attacker cracks a weak HS256 secret offline (`secret`, `changeme`) and forges `{"sub":"admin"}`; sends a token with `"alg":"none"` and no signature; performs **algorithm confusion** — the server expects RS256, but the attacker signs an HS256 token using the server's *public* key as the HMAC secret, and a verifier that lets the token header pick the algorithm accepts it; edits the payload of a token that's only decoded; or steals a never-expiring token from `localStorage` via XSS.
- **Detect:** `jwt.sign(` with literal secrets or `process.env.JWT_SECRET || 'secret'`; `jwt.decode(` used for authorization; `jwt.verify(` / `jose.jwtVerify(` / `jwt.decode(..., verify=True)` **without an explicit algorithm allowlist** (`algorithms: [...]`); verifiers that pass a public key to a function that could treat it as an HMAC secret; key lookups driven by `header.alg`, `header.jku`, `header.x5u` or an unvalidated `kid` (path traversal/SQL in `kid`); outdated JWT libraries (`jsonwebtoken` < 9, old `pyjwt`); missing `expiresIn`; `localStorage.setItem('token'`; refresh tokens without rotation; secret length < 32 bytes.
- **Fix:** Use the provider's session handling where possible. Otherwise: 256-bit random secret from env (no fallback); **pin the algorithm server-side** — `jwt.verify(token, key, { algorithms: ['RS256'], issuer, audience })` (or `['HS256']`, never both, never `none`); use separate key objects per algorithm so a public key can never be used as an HMAC secret; fetch keys only from your configured JWKS URL, ignore `jku`/`x5u` headers, validate `kid` against a fixed set; keep JWT libraries current; short-lived access tokens (5–15 min) + rotating refresh tokens stored server-side (hash) with revocation, keep tokens in `HttpOnly` cookies rather than `localStorage`.

### AUTH-07 · Session cookies missing `HttpOnly`, `Secure`, `SameSite` ★ Quick
- **What:** Session/auth cookies readable by JavaScript, sent over HTTP, or sent on cross-site requests.
- **Exploit:** Any XSS steals the session (`document.cookie`); network attackers sniff it; cross-site requests ride it (CSRF).
- **Detect:** `cookies().set(`, `res.cookie(`, `Set-Cookie`, `cookie.serialize(`, `document.cookie =` for auth values; missing `httpOnly: true`, `secure: true`, `sameSite: 'lax'|'strict'`; long `maxAge` with no rotation; auth tokens stored in non-HttpOnly cookies by client code.
- **Fix:** `httpOnly: true, secure: true, sameSite: 'lax'` (or `'strict'` for admin), `path: '/'`, reasonable `maxAge`, `__Host-` prefix where possible. Don't set auth cookies from client JS. Note: Supabase SSR stores session in cookies that the client library must read — use `@supabase/ssr` defaults and keep authorization server-side + RLS; don't hand-roll.

### AUTH-08 · Sessions not invalidated (logout, password change, role change)
- **What:** Logout only clears client state; old sessions/tokens keep working after password reset, role removal or account deletion; session ID not rotated at login (fixation).
- **Exploit:** A stolen token keeps working after the victim "logs out" or changes the password; a fired admin keeps access.
- **Detect:** Logout that only does `localStorage.removeItem`/`router.push`; no server-side session store or token version; password-change handlers that don't revoke sessions; custom session IDs not regenerated after login.
- **Fix:** Server-side revocation: provider sign-out with `scope: 'global'` where appropriate (Supabase `signOut({ scope: 'global' })`), session table deletion, or `tokenVersion` incremented on password/role change and checked on each request. Regenerate session ID on login and privilege change.

### AUTH-09 · OAuth / SSO misconfiguration
- **What:** Missing `state`/PKCE, wildcard or open `redirect_uri`, accounts linked by unverified email, provider tokens exposed to client.
- **Exploit:** Attacker logs the victim into the attacker's account (login CSRF), steals auth codes via an open redirect URI, or signs up with an unverified email at a provider to take over an existing account with the same email.
- **Detect:** Custom OAuth code without `state` and `code_verifier`; provider console redirect URLs with wildcards (Unverified); account linking by email without checking `email_verified`; `allowDangerousEmailAccountLinking: true` (Auth.js); provider access tokens returned to the browser.
- **Fix:** Use the library's built-in OAuth flow (Auth.js/Supabase/Clerk handle state+PKCE); exact-match redirect URIs; keep provider tokens server-side. For email trust and account linking see AUTH-15.

### AUTH-10 · Email verification / MFA enforced only in the UI
- **What:** Unverified users or users who haven't completed MFA can still call APIs; the "verify your email"/"enter 2FA code" screen is just a page.
- **Exploit:** Attacker signs up with someone else's email (no verification) and uses the app as them, or skips the MFA page by calling APIs directly with the first-factor session.
- **Detect:** Protected handlers that check "logged in" but not `email_confirmed_at`/`emailVerified`/`aal2`; Supabase "Confirm email" disabled (Unverified); MFA implemented as a client step only; RLS not checking `auth.jwt()->>'aal'` for sensitive tables.
- **Fix:** Enforce verification/MFA server-side in `requireUser()` for sensitive routes; Supabase: enable email confirmation and require `aal2` in RLS for sensitive data (`using ((select auth.jwt()->>'aal') = 'aal2')`); Clerk/Auth0: require MFA in the session check.

### AUTH-11 · CSRF on cookie-authenticated, state-changing endpoints
- **What:** Endpoints that change state (change email, transfer, delete, update settings) authenticate by cookie and accept cross-site requests, with no CSRF token, `SameSite` or `Origin` check.
- **Exploit:** Victim visits attacker's page, which auto-submits a form to `/api/account/email` and changes the victim's email → account takeover.
- **Detect:** Cookie-session apps (Express/`express-session`, Django, Rails, Laravel, custom) with `POST/PUT/DELETE` handlers lacking CSRF middleware; GET requests that change state (`/api/delete?id=`); `SameSite=None` cookies; CORS too broad (PLT-04). (Next.js server actions check `Origin` vs `Host` by default; custom route handlers do not.)
- **Fix:** `SameSite=Lax`/`Strict` cookies, verify `Origin`/`Sec-Fetch-Site` header on state-changing requests, framework CSRF tokens (Django/Rails/Laravel built-ins, `csrf-csrf` for Express), never change state on GET. Token-in-header (Bearer) APIs are not CSRF-prone but must not also accept cookies.

### AUTH-12 · Account recovery and sensitive-change takeover
- **What:** Email/phone/password can be changed without the current password or re-authentication; security emails not sent; account deletion with one click from an old session.
- **Exploit:** Attacker with a briefly stolen session (shared computer, XSS) changes the email, then resets the password — permanent takeover.
- **Detect:** Update-email/password/phone/MFA handlers without `currentPassword` or recent-auth check; no notification to the old email; email change applied immediately without confirming the new address.
- **Fix:** Require re-authentication (current password or recent login < 5–10 min) for email/password/MFA changes and deletion; confirm new email via link to the **new** address and notify the **old** one with a revert link; Supabase "Secure email change" enabled (Unverified).

### AUTH-13 · Over-long auth inputs and bcrypt's 72-byte truncation
*(Okta's 52-character-username bug)*
- **What:** Auth inputs (username, email, password, OTP) have no maximum length, or are fed into a function that silently truncates. bcrypt only uses the first **72 bytes** of its input, so two different long passwords — or a cache key built as `username + password` — can collide.
- **Exploit:** Attacker sends a 1 MB password to burn CPU on argon2/bcrypt (DoS); or, where a cache/derived key is `bcrypt(userId + username + password)` and the username is long enough, the password bytes fall past byte 72 and *any password* matches (the Okta case); or two passwords sharing a 72-byte prefix both work.
- **Detect:** Auth schemas with no `.max()` on `email`/`username`/`password`; `bcrypt.hash(` / `bcrypt.compare(` on concatenated values or on passwords with no length check; hashing `username + password` for cache keys; no request body size limit on auth endpoints.
- **Fix:** Enforce max lengths server-side on every auth input (e.g. email ≤ 254, username ≤ 64, password ≤ 128 chars, OTP exactly 6 digits) and reject — don't truncate. With bcrypt, either reject passwords > 72 bytes (measure UTF-8 *bytes*, not characters) or pre-hash (`bcrypt(base64(HMAC-SHA256(pepper, password)))`); better, use **argon2id**, which has no 72-byte limit. Never build security keys by concatenating user-controlled fields into bcrypt; use HMAC with a separator or a structured encoding. Cap request body size on auth routes.

### AUTH-14 · SAML SSO signature bypass
*(GitLab's critical SAML patches; ruby-saml / xml-crypto CVEs)*
- **What:** The app offers enterprise SSO via SAML and validates responses loosely — unsigned assertions accepted, signature checked on a different element than the one read (XML signature wrapping), multiple assertions/signatures allowed, IdP cert taken from the response.
- **Exploit:** Attacker crafts or wraps a SAML response asserting `NameID=admin@victim.com`, and the app logs them in as that user.
- **Detect:** Any SAML code: `passport-saml`/`@node-saml/node-saml`, `samlify`, `saml2-js`, `ruby-saml`, `python3-saml`, `xml-crypto`, hand-written XML parsing of `SAMLResponse`; options like `wantAssertionsSigned: false`, `validateInResponseTo: false`, missing `idpCert`/`cert` pinning, `acceptedClockSkewMs` very large; library versions with known CVEs.
- **Fix:** Never hand-roll SAML. Use a maintained library at its latest patched version (or a hosted SSO provider such as WorkOS, Auth0, Clerk, Supabase SSO). Require signed responses **and** signed assertions, pin the IdP signing certificate from your config (never from the message), reject responses with zero or more than one assertion/signature, validate `Audience`, `Destination`, `InResponseTo`, `NotBefore`/`NotOnOrAfter`, and prevent replay by storing used assertion IDs until expiry.

### AUTH-15 · OAuth email spoofing and unsafe account linking ★ Quick
- **What:** The app trusts the email an OAuth/OIDC provider returns as verified, and auto-creates or auto-links accounts by matching that email.
- **Exploit:** Attacker creates an account at a provider that doesn't verify email (or lets you set any email) using `victim@company.com`, clicks "Sign in with X", and is auto-linked into the victim's existing account.
- **Detect:** Sign-in callbacks that look up users by `profile.email` / `user.email` and log them in; `allowDangerousEmailAccountLinking: true` (Auth.js); no check of `email_verified` claim; Supabase "manual linking"/automatic identity linking settings (Unverified); custom providers or enterprise IdPs where the email field is admin-controlled by the other tenant.
- **Fix:** Never auto-link or auto-create by email match alone. Require `email_verified === true` **and** only trust it from providers that guarantee it (check per provider; for Microsoft/Azure multi-tenant and generic OIDC, treat email as unverified unless proven otherwise). Identify OAuth users by the provider's stable `sub` + issuer, not email. To link a new provider to an existing account, require the user to be signed in to that account first (or re-verify via an emailed link).

### AUTH-16 · GraphQL alias and batch brute force
- **What:** GraphQL lets one HTTP request carry hundreds of operations via aliases (`a1: login(...) a2: login(...)`) or batched arrays (`[{query},{query},…]`). Rate limits that count requests are bypassed.
- **Exploit:** Attacker sends one request with 1,000 aliased `verifyOtp(code: "000000")…("000999")` mutations — 1,000 guesses counted as one request; repeat to exhaust the 6-digit space quickly.
- **Detect:** GraphQL servers (Apollo, Yoga, Mercurius, Hasura, pg_graphql, graphene, Strawberry) with auth/OTP/coupon mutations; batching enabled (`allowBatchedHttpRequests: true`, Yoga `batching`); no query cost/complexity or alias limit plugins; rate limiting at the HTTP layer only.
- **Fix:** Rate-limit by **operation and by target identity**, not by request (count each `login`/`verifyOtp` resolver call against the per-account limit inside the resolver). Disable batching, or reject batches containing auth mutations. Limit aliases/root fields per document (e.g. `graphql-armor` max-aliases / cost-limit / max-depth). Better still, move login/OTP to plain REST endpoints with standard limits.

### AUTH-17 · Timing attacks on secret comparison
- **What:** Secrets, API keys, webhook signatures, reset tokens, OTPs or HMACs compared with early-exit equality (`===`, `==`, `strcmp`), or login code that returns faster for unknown users.
- **Exploit:** Attacker measures response times over many requests to recover a token byte by byte, or to learn which emails have accounts (AUTH-04).
- **Detect:** `===`/`==`/`.equals(` comparing values named `token|secret|signature|hmac|apiKey|code|otp|hash`; custom webhook signature checks (`if (sig === expected)`); API-key middleware comparing headers to env vars directly; login handlers that skip password hashing when the user doesn't exist.
- **Fix:** Constant-time compare: Node `crypto.timingSafeEqual(Buffer.from(a), Buffer.from(b))` (check lengths first; better, compare fixed-length hashes of both values), Python `hmac.compare_digest`, Go `subtle.ConstantTimeCompare`. Prefer provider SDK verifiers (they do this already). Look up API keys by a hash of the key rather than comparing raw values. On login, run the password hash comparison against a dummy hash when the user doesn't exist so timing is uniform.

### AUTH-18 · Unicode homograph and normalization account confusion
*(Spotify's Unicode username account-takeover)*
- **What:** Usernames/emails that look identical but differ in code points (`аdmin` with Cyrillic "а"), or that change under case-folding/normalization (`ᴮᴵᴳᴮᴵᴿᴰ` → `BIGBIRD` → `bigbird`), are treated as different at signup but the same somewhere else (password reset, login, uniqueness check).
- **Exploit:** Attacker registers a username that normalizes to the victim's, requests a password reset for it, and the reset flow (which normalizes) changes the **victim's** password. Or impersonates `support` with a lookalike.
- **Detect:** Uniqueness constraints on raw `username`/`email` columns; normalization (`toLowerCase()`, `.normalize()`, `nodeprep`, `canonical_username`) applied in some code paths but not others; no confusable/mixed-script checks on public handles; case-sensitive email uniqueness.
- **Fix:** Normalize identifiers once, at the boundary, with one function used everywhere (`s.normalize('NFKC').toLowerCase().trim()`; for emails lowercase the whole address and normalize the domain with IDNA/punycode); store and enforce **uniqueness on the normalized form** (unique index on a `username_normalized` column or Postgres `citext` + normalized value); reject mixed-script and confusable identifiers for public handles (Unicode TR39 skeletons — e.g. the `confusables` package); restrict usernames to an allowlisted character set where possible.

### AUTH-19 · WebSocket hijacking (CSWSH) and unauthenticated realtime channels
- **What:** WebSocket/SSE/realtime endpoints authenticate by cookie but never check `Origin`, or don't authenticate the handshake at all, or skip the per-message authorization the REST API enforces. Realtime channels (Supabase Realtime, Pusher, Ably, Socket.IO rooms, Firebase RTDB) let any client subscribe to any channel name.
- **Exploit:** A malicious site opens `new WebSocket('wss://yourapp/ws')` in the victim's browser; the cookie rides along and the attacker's page reads the victim's live messages and sends actions as them. Or attacker subscribes to `room:other-user-id` and receives private events.
- **Detect:** `new WebSocketServer(`, `ws`, `socket.io`, `@fastify/websocket`, `uWebSockets`, Next.js/Edge WS handlers without an `Origin` check or token verification in the upgrade/`connection` handler; `socket.join(data.room)` with client-chosen room names; Pusher/Ably private-channel auth endpoints that sign any channel; Supabase Realtime on tables without RLS or `broadcast`/`presence` channels without Realtime Authorization (`private: true`).
- **Fix:** Authenticate the handshake (verify a short-lived token passed in the first message or `Sec-WebSocket-Protocol`, or the session cookie **plus** an `Origin` allowlist check). Authorize every subscription and every incoming message with the same rules as the REST API (ownership/tenant). Generate room names server-side; check membership before `join`. Supabase: RLS on realtime tables, `private: true` channels with `realtime.messages` policies. Pusher/Ably: channel auth endpoint verifies the user may access *that* channel.

---

## Part C — More access-control checks

### ACC-13 · Unverified non-payment webhooks (auth, Git, CRM, email providers)
- **What:** Webhooks from Clerk/Svix, Supabase Auth hooks, GitHub, Resend, Twilio, Slack, Shopify, Calendly etc. are processed without verifying the provider's signature.
- **Exploit:** Attacker POSTs a fake `user.created`/`user.updated` event with `role: admin`, or a fake inbound-email/SMS event that triggers privileged automation.
- **Detect:** Route handlers under `webhook|hooks|callback|events|inbound`; handlers that `await req.json()` and act without a signature check (`svix` `Webhook.verify`, `x-hub-signature-256`, `twilio.validateRequest`, Slack `x-slack-signature`, Shopify `x-shopify-hmac-sha256`).
- **Fix:** Verify the provider signature against the **raw body** with the provider's SDK or HMAC + constant-time compare (AUTH-17), reject stale timestamps (replay window ≤ 5 min), store processed event IDs to prevent replays, and still re-check authorization for what the event claims.

### ACC-14 · Share links and public tokens that never expire
- **What:** "Anyone with the link" shares for documents, invoices, chats, reports or calendar feeds use guessable or permanent tokens, can't be revoked, and grant more than read access.
- **Exploit:** A share link leaks (forwarded email, Slack, search engine indexing, browser history) and gives permanent access — sometimes edit access, sometimes to the owner's other data via nested IDs.
- **Detect:** `share_token`, `public_id`, `isPublic` columns; tokens from `Math.random`/short IDs/sequential IDs; no `expires_at`/`revoked_at`; public share endpoints returning the full record including owner email or related records; share pages without `noindex`.
- **Fix:** 128-bit random tokens (store hashes), optional expiry and revocation UI, read-only scope by default, return a minimal projection, add `X-Robots-Tag: noindex` / `<meta name="robots" content="noindex">` on share pages, rate-limit share endpoints, and audit-log share creation.

### ACC-15 · Coding-agent and dev tooling with production access
*(AI agents deleting production databases; prod keys in local `.env` files read by agents)*
- **What:** The app's dev setup gives AI coding agents, MCP servers or local scripts live production credentials — the same `DATABASE_URL`/service-role key in `.env` used for dev, MCP DB servers pointed at prod, no separation between dev and prod data.
- **Exploit:** A prompt-injected or confused agent runs `DROP TABLE`/`prisma migrate reset`/`supabase db reset` against production, or exfiltrates prod secrets it can read; a malicious MCP server or repo instruction file abuses the access.
- **Detect:** `.env`/`.env.local` containing production hosts or `sk_live_` keys; MCP configs (`.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, `claude_desktop_config.json`) pointing at production databases or holding live tokens; seed/reset scripts with no environment guard; no backups/point-in-time recovery configured (Unverified).
- **Fix:** Separate dev/staging/prod credentials and databases; give agents and MCP servers read-only, least-privilege, non-production credentials; guard destructive scripts (`if (process.env.NODE_ENV === 'production') throw …`, confirm prompts); require human approval for migrations (operating rule 4); enable automated backups + PITR and test a restore.

### ACC-16 · Deleted data still readable (soft delete not enforced)
*(Deleted messages and files still returned by the API)*
- **What:** "Delete" only sets a flag (`deleted_at`, `is_deleted`, `archived`) and some read paths (list endpoints, search, exports, RLS policies, realtime channels, AI/RAG retrieval, file URLs) don't filter on it; or the product promises deletion but the rows, files, backups and embeddings are kept forever.
- **Exploit:** User deletes a message, photo or account; attacker (or the other party) calls the API directly, opens an old file URL, or asks the in-app AI, and gets the "deleted" content back.
- **Detect:** Columns like `deleted_at`/`is_deleted`/`archived` in migrations or the Prisma schema, then every query on that table: `findMany`/`.select()`/`.from()` without `deleted_at is null`; RLS policies that don't include the flag; delete handlers that update a flag but leave Storage objects, CDN copies, search indexes and vector embeddings in place; account deletion that only signs the user out.
- **Fix:** Filter soft-deleted rows in one place every read goes through: an RLS policy (`using (deleted_at is null and user_id = (select auth.uid()))`), a database view used for all reads, or an ORM default scope/middleware. Delete or revoke the related files (no signed URLs for deleted objects), search entries and embeddings in the same job. Where the product says "deleted" (or GDPR/CCPA applies), hard-delete or anonymise after a short grace period and document backup retention.
