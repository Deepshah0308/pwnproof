# Checklist — Platform, secrets & hygiene

Part of **Exploitless**. Load during Phase 2 (run this checklist first). Every entry: **What** · **Exploit** · **Detect** · **Fix**. ★ Quick = included in quick scans.

---

### PLT-01 · Secret keys shipped to the browser ★ Quick
*(Reel #3: "finding API keys in browser dev tools")*
- **What:** A server-only secret (Stripe secret key, Supabase `service_role` key, OpenAI/Anthropic key, DB URL, SMTP password, JWT secret, AWS keys) ends up in the client JavaScript bundle, where anyone can read it in DevTools → Sources/Network.
- **Exploit:** Attacker opens your site, searches the JS for `sk_live`, `service_role`, `sk-`, copies the key, and calls the provider directly: refunds/charges with your Stripe account, reads every row bypassing RLS, runs up your AI bill.
- **Detect:**
  - Env vars with a public prefix holding secrets: grep `NEXT_PUBLIC_|VITE_|REACT_APP_|EXPO_PUBLIC_|PUBLIC_|NUXT_PUBLIC_|GATSBY_` across code and `.env*`, and flag any whose name contains `SECRET|SERVICE_ROLE|PRIVATE|SK_|API_KEY|TOKEN|PASSWORD|DATABASE_URL`. (`NEXT_PUBLIC_SUPABASE_ANON_KEY` and Stripe `pk_` publishable keys are fine.)
  - Literal key patterns in any file that can reach the client: `sk_live_`, `sk_test_`, `rk_live_`, `sk-` / `sk-proj-` (OpenAI), `sk-ant-` (Anthropic), `AKIA[0-9A-Z]{16}` (AWS), `AIza` + server-restricted Google keys, `ghp_`, `xox[baprs]-`, `-----BEGIN .*PRIVATE KEY-----`, `postgres://…:…@`, `mongodb+srv://…:…@`, JWTs with `"role":"service_role"`.
  - Secrets imported into files with `"use client"`, into `src/` of a Vite/CRA SPA, or into shared modules imported by client components.
  - If a build exists: grep `.next/static`, `dist/`, `build/` for the patterns above.
- **Fix:** Rotate the key first (operating rule 2). Move the call to a server route/server action/edge function; read the secret from a non-prefixed env var there; import secret-using modules with `import "server-only"` (Next.js). The browser calls your endpoint, which authenticates the user and then calls the provider. For Supabase, the browser uses only the anon key + RLS; `service_role` lives only in server/edge code.

### PLT-02 · Secrets committed to the repo and its history ★ Quick
*(Reel #13: "searching git for exposed database credentials")*
- **What:** `.env`, credentials JSON, private keys or hard-coded connection strings are (or were ever) committed. Deleting the file in a later commit leaves it in history and in every fork/clone.
- **Exploit:** Attacker browses your public repo (or a leaked private clone), runs `git log -p | grep -i password` or a scanner like gitleaks/trufflehog, and gets live DB credentials.
- **Detect:** `git ls-files | grep -Ei '(^|/)\.env($|\.)|credentials|serviceAccount|\.pem$|\.p12$|id_rsa|\.key$'`; check `.gitignore` covers `.env*` (except `.env.example`); `git log --all --diff-filter=A --name-only | grep -Ei '\.env|secret|credential|\.pem'`; `git log -p --all -S 'sk_live_'` (repeat for key patterns in PLT-01); if available run `gitleaks detect` or `trufflehog git file://.`. Also check `.env.example`/README/docs for real values.
- **Fix:** Rotate every exposed key first. Remove the file, add it to `.gitignore`, keep only `.env.example` with placeholder values. Purging history (`git filter-repo --invert-paths --path .env` or BFG) **requires user approval** (rewrites history, needs force-push, collaborators must re-clone) and does not substitute for rotation. Add a pre-commit secret scan (gitleaks) and enable GitHub secret scanning + push protection.

### PLT-03 · No rate limiting on sensitive endpoints ★ Quick
- **What:** Login, signup, OTP verify, password reset, contact/email-sending, AI, search, coupon and payment endpoints accept unlimited requests.
- **Exploit:** Credential stuffing at thousands of attempts/minute, OTP brute force, SMS/email bombing that burns your provider credits, scraping, AI cost abuse.
- **Detect:** Look for any limiter: `@upstash/ratelimit`, `express-rate-limit`, `rate-limiter-flexible`, `slowapi`, `django-ratelimit`, Cloudflare/Vercel WAF rules (Unverified if config not in repo), Supabase Auth rate-limit settings (Unverified). Grep auth/AI/email route handlers and edge functions; if none reference a limiter, it's a finding.
- **Fix:** Add a server-side limiter keyed on **both** IP and account/identifier (email, user ID), with a shared store (Redis/Upstash/KV — in-memory limiters don't work on serverless). Typical: login 5/min per account + 20/min per IP; OTP verify 5 attempts per code; password reset 3/hour per email; AI per-user daily quota. Return 429 with `Retry-After`. Use the platform WAF for coarse IP limits as a second layer.

### PLT-04 · CORS misconfiguration
- **What:** API allows any origin with credentials, or reflects the request `Origin` header back.
- **Exploit:** A malicious site the victim visits makes credentialed requests to your API and reads the responses (their data, CSRF tokens).
- **Detect:** Grep `Access-Control-Allow-Origin`, `cors(`, `origin: true`, `origin: '*'`, `origin: (origin, cb) => cb(null, true)`, `credentials: true`; `headers()` in `next.config.*`, `vercel.json`, Supabase edge functions' `corsHeaders`. Finding if `*` or reflected origin is combined with cookies/credentials or with endpoints returning private data.
- **Fix:** Explicit allowlist of your own origins (from env), `credentials: true` only with that allowlist, never reflect arbitrary origins. Public, unauthenticated, non-sensitive endpoints may use `*` without credentials.

### PLT-05 · API returns whole objects (excessive data exposure) ★ Quick
- **What:** Endpoints return full DB rows/user objects — password hashes, reset tokens, emails, phone numbers, internal flags, other users' data — and the UI just doesn't display them.
- **Exploit:** Attacker reads the JSON in DevTools → Network and harvests hashes, tokens, emails.
- **Detect:** `res.json(user)`, `return NextResponse.json(row)`, `select('*')` (Supabase) on tables with sensitive columns, Prisma queries without `select:`, `findMany()` returned directly, `include: { user: true }`, GraphQL resolvers returning whole models. Check what's serialized for public profiles, comments (author object), and lists.
- **Fix:** Explicit response shapes/DTOs: `select: { id: true, name: true, avatarUrl: true }` / `.select('id,name,avatar_url')`. Never serialize `password*`, `*_token`, `*secret*`, `stripe_customer_id`, emails of other users. For Supabase, expose public data through a restricted view (with `security_invoker = true`) or column-level grants.

### PLT-06 · Unbounded list endpoints
- **What:** List/search/export endpoints return all rows or accept `limit=1000000`.
- **Exploit:** One request dumps the whole table (combined with PLT-05 or ACC-05 it's a full data breach) or exhausts DB/memory (DoS, big bills).
- **Detect:** `findMany()` / `.select()` / `find({})` without `take`/`limit`/`.range()`; `limit` parsed from query without a max; CSV export endpoints; Supabase `.select()` without `.range()` (PostgREST `max_rows` may be unset — Unverified).
- **Fix:** Server-enforced pagination with a hard cap (e.g. `const limit = Math.min(Number(q.limit) || 20, 100)`), cursor pagination for large sets, set PostgREST `max_rows` in Supabase, and restrict bulk export to authorized roles with rate limits.

### PLT-07 · Missing security headers & clickjacking protection
- **What:** No `Content-Security-Policy`, `frame-ancestors`/`X-Frame-Options`, `Strict-Transport-Security`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`.
- **Exploit:** Your page is framed invisibly to trick clicks (clickjacking on "Delete account"/"Pay"); XSS has no CSP backstop; tokens in URLs leak via Referer; HTTPS can be downgraded on first visit.
- **Detect:** `headers()` in `next.config.*`, `vercel.json`/`netlify.toml`/`_headers`, `helmet()` in Express, nginx config, `<meta http-equiv="Content-Security-Policy">`. If headers are set only at a CDN not in repo ⇒ Unverified (tell user to check with `curl -sI https://their-site`).
- **Fix:** Set at minimum: `Content-Security-Policy` (start with `default-src 'self'; frame-ancestors 'none'; object-src 'none'; base-uri 'self'` and add needed sources; use nonces for Next.js inline scripts), `Strict-Transport-Security: max-age=63072000; includeSubDomains; preload`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: strict-origin-when-cross-origin`, `Permissions-Policy: camera=(), microphone=(), geolocation=()`. Express: `helmet()`. Roll CSP out with `Content-Security-Policy-Report-Only` first if the app is complex.

### PLT-08 · Verbose production errors & public source maps
- **What:** Stack traces, SQL errors, ORM messages or env details returned to clients; production source maps published.
- **Exploit:** Error messages reveal table/column names (feeding SQL injection), file paths, library versions, sometimes secrets; source maps hand over readable source including comments and hidden admin routes.
- **Detect:** `res.status(500).json({ error: err.message })`, `error.stack` in responses, `console.error` piped to client, `productionBrowserSourceMaps: true` (Next.js), `build.sourcemap: true` (Vite) without upload-and-delete, `*.map` files in `public/` or `dist/`, `DEBUG=True` (Django), `app.debug = True` (Flask).
- **Fix:** Return generic messages (`{ error: "Something went wrong", id: <correlationId> }`) and log details server-side. Disable public source maps, or upload them to your error tracker (Sentry) and delete them from the deployed output. Ensure `NODE_ENV=production` / debug off in prod.

### PLT-09 · Debug, seed and test endpoints live in production ★ Quick
- **What:** Routes like `/api/seed`, `/api/reset`, `/api/test`, `/api/debug`, `/api/make-admin`, `/api/dev-login`, or "temporary" backdoors generated during building are deployed.
- **Exploit:** Attacker calls `/api/seed` to wipe/replace data, or `/api/dev-login?email=ceo@…` to log in as anyone.
- **Detect:** Route files/dirs named `seed|reset|debug|test|dev|tmp|temp|playground|migrate|backdoor|impersonate|make-admin|fixtures`; handlers guarded only by `process.env.NODE_ENV !== 'production'` checks that are missing or inverted; hard-coded magic passwords/tokens (`if (password === 'admin123')`).
- **Fix:** Delete them, or move to scripts run locally/in CI (`scripts/seed.ts`). If one must exist, require an admin session **and** a server-only secret, and exclude it from production builds.

### PLT-10 · Exposed `.git`, `.env`, backups on the deployed site
- **What:** Static hosting serves `/.git/`, `/.env`, `/backup.sql`, `/db.sqlite`, `*.bak`, `/.DS_Store` because they were placed in the web root/`public/`.
- **Exploit:** `curl https://site/.env` returns secrets; `/.git/config` + tools like git-dumper rebuild the whole source.
- **Detect:** Files in `public/`, `static/`, `dist/`, web root: `.env*`, `.git`, `*.sql`, `*.sqlite`, `*.db`, `*.bak`, `*.zip`, `*.log`, `*.pem`. Docker images `COPY . .` without a `.dockerignore`. Server configs that serve the project root. Deployed state ⇒ Unverified; give the user the `curl -s -o /dev/null -w "%{http_code}" https://site/.env` and `/.git/HEAD` checks.
- **Fix:** Remove from served directories; add `.dockerignore`/`.vercelignore`; configure server to deny dotfiles (`location ~ /\. { deny all; }`). Rotate anything that was reachable.

### PLT-11 · Vulnerable, abandoned or hallucinated dependencies ★ Quick
- **What:** Known-CVE packages, unmaintained packages, or packages an AI invented ("slopsquatting") that an attacker has since registered with malware.
- **Exploit:** Exploit a public CVE in an outdated framework (e.g. a Next.js middleware auth bypass); or a malicious lookalike package runs a `postinstall` script that steals env vars.
- **Detect:** Run `npm audit --omit=dev` / `pnpm audit` / `yarn npm audit` / `pip-audit` / `bundle audit` / `govulncheck`. Check framework versions against current advisories (Next.js, React, Express, Supabase JS). For unfamiliar package names: verify they exist, have real download counts, a linked repo and recent maintenance; flag typo-like names (`reqeusts`, `expresss`), packages <1 month old, packages with `postinstall` scripts.
- **Fix:** Upgrade to patched versions (minor/patch first; major upgrades need user OK). Remove unused deps. Replace abandoned or suspicious packages with maintained ones. Commit the lockfile; use `npm ci`. Enable Dependabot/Renovate.

### PLT-12 · Exposed admin panels, databases and default credentials
- **What:** Admin dashboards (Strapi, Directus, Payload, Django admin, pgAdmin, Adminer, Mongo Express, Supabase Studio self-hosted, Grafana) or databases (Postgres, MySQL, Mongo, Redis, Elasticsearch) reachable from the internet, with default or weak credentials.
- **Exploit:** Attacker scans the IP range, finds Redis with no password or `admin/admin` on the CMS, and owns the data.
- **Detect:** `docker-compose.yml` publishing DB ports (`"5432:5432"`, `"27017:27017"`, `"6379:6379"`) on public hosts; default creds in compose/env (`POSTGRES_PASSWORD=postgres`, `admin/admin`, `changeme`); Redis without `requirepass`; Mongo without auth; admin routes mounted at default paths without IP restriction. Live exposure ⇒ Unverified.
- **Fix:** Bind DBs to private networks only (`127.0.0.1:5432:5432` or no published port), strong unique credentials from a secret store, firewall/IP allowlist or VPN for admin panels, enable MFA on the CMS/admin, and change every default password.

### PLT-13 · Sensitive data in logs
- **What:** Passwords, tokens, full request bodies, card data, OTPs, API keys, or PII written to logs or analytics.
- **Exploit:** Anyone with log access (staff, log vendor, a log-viewer leak) collects credentials.
- **Detect:** `console.log(req.body)`, `console.log(user)`, `logger.info({ headers })` (includes `Authorization`/cookies), logging in auth/payment/OTP handlers, analytics `track()` calls with emails/tokens, error trackers capturing request bodies without scrubbing.
- **Fix:** Log IDs and event names, not payloads. Add redaction (`pino` `redact: ['req.headers.authorization','*.password','*.token']`), configure Sentry `beforeSend` / `sendDefaultPii: false`. Never log OTPs, reset tokens or secrets.

### PLT-14 · No audit trail for admin and money-moving actions
- **What:** Role changes, refunds, credit grants, data exports, deletions and impersonation leave no record.
- **Exploit:** A compromised admin account or insider moves money or data and nobody can tell what happened or undo it.
- **Detect:** Admin/refund/role/export handlers with no write to an audit/events table or log sink.
- **Fix:** Append-only `audit_log` (actor_id, action, target, before/after summary, ip, timestamp) written in the same transaction as the action; no update/delete permission on it for app roles; alert on high-risk actions (role → admin, large refunds).

### PLT-15 · Cron, queue and internal endpoints callable by anyone
- **What:** `/api/cron/*`, job runners, `/api/internal/*`, revalidation endpoints and webhook-like callbacks accept unauthenticated public requests.
- **Exploit:** Attacker hits `/api/cron/send-reminders` in a loop (email bombing, cost), or `/api/revalidate` to thrash cache, or `/api/internal/grant-credits`.
- **Detect:** `vercel.json` `crons`, `app/api/cron/**`, Supabase scheduled functions, routes named `internal|jobs|worker|revalidate|tasks` without a secret check.
- **Fix:** Require a server secret: Vercel Cron → check `request.headers.get('authorization') === \`Bearer ${process.env.CRON_SECRET}\``; Next.js revalidate → secret token; internal service calls → signed requests or private networking. Compare secrets with a constant-time compare.

### PLT-16 · Predictable tokens from non-cryptographic randomness ★ Quick
- **What:** Password-reset tokens, invite codes, API keys, session IDs, OTPs, share links, coupon codes or "unguessable" filenames generated with `Math.random()`, `Date.now()`, sequential IDs, short hashes of user data, or UUID v1.
- **Exploit:** `Math.random()` (V8's xorshift128+) can be predicted from a handful of observed outputs; timestamp-based tokens are brute-forced in a narrow window. Attacker requests a reset for their own account, observes the token, predicts the victim's.
- **Detect:** `Math.random()` anywhere near `token|code|otp|secret|key|invite|slug|session|coupon|filename|nonce`; `Date.now()`/`new Date().getTime()` used as or inside a token; `nanoid/non-secure`; `uuid.v1()`; `random.random()`/`random.randint` (Python `random`, not `secrets`); `rand()`/`mt_rand()` (PHP); `md5(email + time)`-style tokens.
- **Fix:** All security tokens from a CSPRNG: Node `crypto.randomBytes(32).toString('base64url')`, `crypto.randomUUID()`, `crypto.randomInt()`; browser/edge `crypto.getRandomValues`; Python `secrets.token_urlsafe(32)` / `secrets.randbelow`; Go `crypto/rand`; `nanoid` (secure default export). ≥ 128 bits for long-lived tokens. Store only a SHA-256 hash of tokens server-side.

### PLT-17 · CI/CD and preview deployment exposure
- **What:** GitHub Actions running untrusted PR code with secrets (`pull_request_target` + checkout of PR head), secrets echoed in logs, preview deployments public and wired to the **production** database/keys.
- **Exploit:** Attacker opens a PR whose code exfiltrates `secrets.*`; or finds a public preview URL that writes to prod data with debug features on.
- **Detect:** `.github/workflows/*.yml` with `pull_request_target`, `actions/checkout` using `github.event.pull_request.head.sha`, `${{ secrets.* }}` in `run:` with `echo`, third-party actions pinned to branches instead of SHAs, `permissions:` missing (defaults to broad). Preview env vars equal to prod (Unverified — ask user).
- **Fix:** Use `pull_request` for untrusted code; never expose secrets to fork PRs; set `permissions: contents: read` by default; pin actions to commit SHAs; separate preview/staging credentials and DB; protect previews (Vercel Deployment Protection).

### PLT-18 · Third-party scripts without integrity
- **What:** Scripts/styles loaded from CDNs or tag managers with no Subresource Integrity, or many third-party scripts on checkout/login pages.
- **Exploit:** A compromised CDN or tag injects a skimmer that steals card numbers or session tokens (Magecart-style).
- **Detect:** `<script src="https://` without `integrity=`; Google Tag Manager/analytics/chat widgets on auth or payment pages; `next/script` with external `src`.
- **Fix:** Self-host or add `integrity` + `crossorigin` for fixed-version CDN files; keep third-party scripts off login/checkout pages; use Stripe Elements/Checkout (card data in Stripe's iframe) so your page never touches card numbers; restrict with CSP `script-src`.

### PLT-19 · Transport security gaps
- **What:** HTTP allowed, mixed content, cookies without `Secure`, internal service calls over plain HTTP, TLS verification disabled.
- **Exploit:** Session cookies or tokens sniffed on public Wi-Fi; man-in-the-middle on server-to-server calls.
- **Detect:** `http://` API base URLs in config, `rejectUnauthorized: false`, `NODE_TLS_REJECT_UNAUTHORIZED=0`, `verify=False` (Python requests), `InsecureSkipVerify: true` (Go), missing HTTPS redirect in server config.
- **Fix:** HTTPS everywhere with redirect + HSTS (PLT-07); remove TLS-verification bypasses (fix the certificate instead); `Secure` cookies (AUTH-07).

### PLT-20 · Insecure deserialization & dangerous config parsing
- **What:** Parsing untrusted input with loaders that can instantiate objects or run code.
- **Exploit:** Attacker submits a crafted YAML/pickle/serialized payload and gets remote code execution.
- **Detect:** `pickle.loads`, `yaml.load(` without `SafeLoader` (Python), `node-serialize`, `serialize-javascript` output eval'd, `unserialize(` (PHP), `ObjectInputStream` (Java), `Marshal.load` (Ruby), `eval(JSON-ish string)`.
- **Fix:** Use data-only formats and safe parsers (`JSON.parse`, `yaml.safe_load`), validate with a schema afterwards, and never deserialize untrusted data into objects.

### PLT-21 · Broken or home-made encryption (padding oracle, unauthenticated modes)
- **What:** Data encrypted with AES-CBC (or ECB) without authentication, constant/reused IVs, custom crypto, or decryption endpoints that return different errors for bad padding vs bad data.
- **Exploit:** **Padding oracle:** attacker submits modified ciphertexts (e.g. an encrypted cookie or "secure" URL token) and uses the distinguishable "invalid padding" response to decrypt it and forge new valid ciphertexts — no key needed. ECB leaks patterns; reused IVs/nonces break confidentiality (and with GCM, authenticity).
- **Detect:** `createCipheriv('aes-…-cbc'` or `-ecb` with no HMAC over the ciphertext; `crypto.createCipher(` (deprecated, no IV); constant IV buffers or IVs derived from the key; nonces from counters persisted badly; try/catch around decrypt returning `"Invalid padding"`/distinct status codes; Python `AES.new(key, AES.MODE_CBC)` without HMAC; custom XOR "encryption"; encrypted data used as auth tokens.
- **Fix:** Never hand-roll crypto. Use **authenticated encryption** — AES-256-GCM with a fresh random 12-byte IV per message (`crypto.randomBytes(12)`), or XChaCha20-Poly1305 via libsodium/`@noble/ciphers`, or a maintained high-level library (`iron-session`/`@hapi/iron` for sealed cookies, `jose` JWE, Google Tink, AWS/GCP KMS envelope encryption). Return one generic error for any decryption failure. Prefer signed (HMAC) or server-stored tokens over encrypted client-side state. Existing CBC data: re-encrypt to GCM (migration — needs approval).

### PLT-22 · HTTP/2 Rapid Reset and protocol-level DDoS (hosting layer)
*(CVE-2023-44487 — the 398M requests/second attack Google Cloud mitigated)*
- **What:** HTTP/2 servers that keep doing work for streams the client immediately cancels (RST_STREAM floods), plus generally unpatched web servers/proxies and no upstream DDoS protection.
- **Exploit:** A small botnet opens and instantly resets streams at enormous rates, exhausting server CPU and taking the site down.
- **Detect:** Versions of anything terminating HTTP/2 that's in the project: `nginx` image/version in `Dockerfile`/compose, Caddy, Envoy, HAProxy, Node.js runtime version (`engines`, `.nvmrc`, Docker base image — Node had patches in Oct 2023), Go `net/http`/`x/net` version, Jetty/Tomcat/Netty, `h2`/`hyper`. Missing `http2_max_concurrent_streams`/stream limits in nginx config. If the app runs on managed hosting (Vercel, Netlify, Cloudflare, Render, Fly, Railway) with no own proxy ⇒ **hosting layer**: protocol patching and DDoS mitigation are the provider's; mark Unverified and tell the user to confirm DDoS protection/WAF/rate limiting is enabled on their plan.
- **Fix:** Upgrade every self-managed HTTP/2 terminator and runtime to a patched version; set conservative stream limits (nginx `http2_max_concurrent_streams 128;` plus `limit_req`/`limit_conn`); put the origin behind a DDoS-protecting CDN/WAF (Cloudflare, AWS Shield/CloudFront, GCP Cloud Armor, Vercel Firewall) and don't expose the origin IP directly. App-level rate limits (PLT-03) don't stop this — say so.

### PLT-23 · HTTP request smuggling (hosting layer + server config)
- **What:** A front-end (CDN/load balancer/proxy) and back-end server disagree on where one request ends and the next begins (`Content-Length` vs `Transfer-Encoding` — CL.TE/TE.CL/TE.TE, or HTTP/2→HTTP/1 downgrade issues).
- **Exploit:** Attacker smuggles a hidden request that gets prepended to the next user's request — hijacking their session, bypassing front-end access controls on `/admin`, or poisoning caches.
- **Detect:** Project-owned proxy configs (`nginx.conf`, `haproxy.cfg`, `Caddyfile`, `envoy.yaml`, Traefik) and server versions; custom HTTP parsing or raw-socket proxies in code; `proxy_http_version 1.0`, missing request normalization, back-ends that accept both `Content-Length` and `Transfer-Encoding`; old `http-proxy`/`node-http-proxy`, old Node/Gunicorn/Puma/Waitress versions. No proxy config in the repo ⇒ **hosting layer**: flag it as Unverified and say managed platforms handle front-end parsing.
- **Fix:** Keep every proxy and app server patched and on the same HTTP parsing behavior; use HTTP/2 end-to-end where supported or ensure the front end normalizes and rejects ambiguous requests (both CL and TE present, malformed chunking); `proxy_http_version 1.1` with keepalive configured consistently; don't rely on front-end-only path blocking for security — enforce auth in the app too (ACC-01).

### PLT-24 · Web cache poisoning and cache deception
- **What:** Cacheable responses that reflect unkeyed request input (`X-Forwarded-Host`, `X-Forwarded-Proto`, `X-Original-URL`, unkeyed query params, `Accept-Language`) — or private, per-user pages cached at a shared CDN.
- **Exploit:** **Poisoning:** attacker sends `X-Forwarded-Host: evil.com`, the page renders `<script src="https://evil.com/app.js">` or a poisoned redirect, and the CDN serves that to every visitor. **Deception:** attacker lures a victim to `/account/settings.css`; the CDN caches the victim's private page as a "static file" and the attacker fetches it.
- **Detect:** Code building absolute URLs from `req.headers['x-forwarded-host'|'host']`, `request.headers.get('host')`, `new URL(req.url).origin` in SSR pages/metadata/OG tags/redirects; `Cache-Control: public`/`s-maxage` on pages that read cookies/session; Next.js `revalidate`/ISR or `export const dynamic = 'force-static'` on user-specific pages; missing `Vary: Cookie`/`Authorization`; CDN rules caching by extension (`*.css`, `*.js`) regardless of route; `vercel.json`/`netlify.toml`/Cloudflare page rules. CDN cache-key settings not in repo ⇒ hosting layer, Unverified.
- **Fix:** Build absolute URLs from a configured `APP_URL`, never from request headers; mark per-user responses `Cache-Control: private, no-store`; set `Vary` correctly for anything that varies; never cache responses that set cookies; configure the CDN to cache only explicit static paths (`/_next/static/*`, `/assets/*`) and to strip or key on forwarding headers; return 404 for unknown extensions on dynamic routes.

### PLT-25 · Spoofed IP headers (X-Forwarded-For / X-Real-IP) ★ Quick
- **What:** The app reads the client IP from `X-Forwarded-For`, `X-Real-IP`, `True-Client-IP`, `CF-Connecting-IP` etc. without knowing those headers were set by its own trusted proxy — then uses that IP for rate limiting, IP allowlists, geo-blocking, fraud checks or audit logs.
- **Exploit:** Attacker sends `X-Forwarded-For: 1.2.3.<random>` on every request → each attempt appears to come from a new IP, defeating per-IP rate limits (brute force, OTP guessing); or sends `X-Forwarded-For: 10.0.0.1` to pass an "internal only" allowlist; or frames someone else in the audit log.
- **Detect:** `req.headers['x-forwarded-for']`, `headers().get('x-forwarded-for')`, `request.headers.get('x-real-ip')`, `.split(',')[0]` (takes the **attacker-controlled** leftmost value); Express `app.set('trust proxy', true)` (trusts everything); Django `REMOTE_ADDR` overwritten from XFF middleware; rate limiters keyed on these values; IP allowlists for admin/internal routes.
- **Fix:** Only trust forwarding headers set by your own proxy, and take the right hop: Express `app.set('trust proxy', 1)` (or the exact number of proxies / their CIDRs), then `req.ip`; on Vercel use `ipAddress(request)` from `@vercel/functions` (or `x-real-ip`, which Vercel overwrites); on Cloudflare use `CF-Connecting-IP` **and** block direct origin access; otherwise take the rightmost untrusted entry. Never use IP allowlists as the only control for admin routes; key rate limits on account identity as well as IP (PLT-03).

### PLT-26 · Dangling DNS / subdomain takeover (hosting layer)
- **What:** DNS records (CNAMEs) point to services you no longer own — a deleted Vercel/Netlify/Heroku app, S3 bucket, GitHub Pages site, Azure/Fastly endpoint.
- **Exploit:** Attacker claims the abandoned resource and serves content on `old.yourapp.com` — phishing under your domain, stealing cookies scoped to `.yourapp.com`, bypassing CSP/CORS allowlists that trust `*.yourapp.com`.
- **Detect:** DNS configs in repo (Terraform, `CNAME` files, `vercel.json` domains), CORS/CSP/cookie configs that trust wildcard subdomains (`*.yourapp.com`, `domain: '.yourapp.com'`). Live DNS ⇒ hosting layer, Unverified: tell the user to list CNAMEs in their DNS provider and confirm each target still exists and is theirs.
- **Fix:** Delete DNS records before deleting the resource they point to; remove stale records now; avoid wildcard trust (`*.domain`) in CORS/CSP/cookies — list exact hosts; scope cookies to the exact host (`__Host-` prefix).

### PLT-27 · Email domain spoofing and email-flow abuse (hosting layer + code)
- **What:** The sending domain lacks SPF/DKIM/DMARC enforcement; transactional email endpoints let users control recipients, subject or HTML; contact/invite forms send mail to arbitrary addresses.
- **Exploit:** Attacker sends phishing "from" `billing@yourapp.com` that passes as legitimate; or abuses your "invite a friend"/contact form to send spam with your reputation (and gets your email provider account suspended); or injects HTML/links into emails your system sends.
- **Detect:** Email-sending code (`resend.emails.send`, `sgMail.send`, `nodemailer`, `postmark`) where `to`, `subject`, `html` or `replyTo` come from request input without limits; user-provided names inserted into email HTML unescaped; no rate limit on invite/contact/share endpoints. DNS records ⇒ hosting layer, Unverified: check SPF, DKIM and `DMARC p=quarantine` or `p=reject` for the sending domain.
- **Fix:** Configure SPF + DKIM through your email provider and publish DMARC (`p=quarantine` → `p=reject`); fix `from` to your own address; allow user-controlled recipients only for authenticated, rate-limited, logged actions (e.g. 10 invites/hour); escape user content in email templates (React Email/MJML escape by default — avoid `dangerouslySetInnerHTML`); strip CR/LF from header fields.

### PLT-28 · Unrestricted "public" API keys (Google Maps/Firebase/Mapbox/Algolia)
- **What:** Keys that are meant to be public (Google Maps/Places, Firebase web API key, Mapbox, Algolia search-only, Sentry DSN) are shipped without referrer/app/API restrictions — or an Algolia **admin** key is used where a search-only key belongs.
- **Exploit:** Attacker copies the key and runs up thousands of dollars in Maps/Places/Geocoding calls on your billing account, or uses the Algolia admin key to read/delete indexes.
- **Detect:** `AIza…` keys, `pk.ey…` (Mapbox), Algolia app ID + key in client code; `algoliasearch(appId, ADMIN_KEY)` in browser code; key restrictions are console settings ⇒ Unverified.
- **Fix:** Restrict every browser key by HTTP referrer (your domains) and by API (only the APIs used); set billing quotas/alerts; use search-only/secured API keys for Algolia (generated server-side per user if results are private); keep admin keys server-side; enable Firebase App Check.

### PLT-29 · Missing resource limits (body size, timeouts, expensive operations)
- **What:** No request body size limit, no upstream timeouts, unlimited concurrency on expensive work (PDF generation, image processing, AI calls, exports, regex on large input).
- **Exploit:** Attacker sends 500 MB JSON bodies or thousands of slow requests to exhaust memory, workers and serverless budget ("denial of wallet").
- **Detect:** `express.json()` without `limit`, `bodyParser` defaults raised, Next.js `api.bodyParser.sizeLimit` set huge, server actions `bodySizeLimit` raised; `fetch` calls without `AbortSignal.timeout`; background jobs with no concurrency cap; serverless functions with max duration and no per-user quota.
- **Fix:** Explicit body limits (`express.json({ limit: '100kb' })`), per-route larger limits only where needed (uploads — see UPL-04), timeouts on all outbound calls (`AbortSignal.timeout(10_000)`), job queues with concurrency limits and per-user quotas, spend alerts on the hosting/AI provider.
