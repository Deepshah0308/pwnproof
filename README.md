<p align="center">
  <a href="https://Deepshah0308.github.io/exploitless/"><img src="docs/assets/og.png" alt="Exploitless: find the holes in your AI-built app first. Example audit report with critical, high and medium findings, each with a file and line." width="840"></a>
</p>

<h1 align="center">Exploitless</h1>

<p align="center">
  <b>Security audit and fix skill for vibe-coded apps.</b><br>
  115 checks. Every finding proven with a file and a line. Fixed Critical-first.<br>
  Works in Claude Code, Codex, Cursor, Copilot, Gemini CLI, OpenClaw, Hermes Agent, Lovable, Bolt and more.
</p>

<p align="center">
  <a href="https://Deepshah0308.github.io/exploitless/">Website</a> ·
  <a href="https://Deepshah0308.github.io/exploitless/guide/">Install guide</a> ·
  <a href="references/">All 115 checks</a> ·
  <a href="examples/sample-report.md">Sample report</a>
</p>

<p align="center">
  <img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-111827">
  <img alt="115 security checks" src="https://img.shields.io/badge/checks-115-111827">
  <img alt="Agent Skills standard" src="https://img.shields.io/badge/Agent%20Skills-SKILL.md-111827">
  <a href="https://github.com/Deepshah0308/exploitless/stargazers"><img alt="GitHub stars" src="https://img.shields.io/github/stars/Deepshah0308/exploitless?style=flat&color=111827"></a>
</p>

---

You built an app with AI in a weekend. It works. But AI coding tools ship the same security holes again and again: **secret keys in the browser bundle, Supabase tables with row level security off, Stripe webhooks nobody verifies, prices taken from the browser, and API routes that never check who's calling.**

Exploitless is a free, open-source [Agent Skill](https://agentskills.io) that makes your coding agent audit your app like an attacker would, then fix what it finds without breaking anything.

```bash
npx skills add Deepshah0308/exploitless
```

Then ask your agent: **"Run an Exploitless security audit on this app."**

## What it does

1. **Maps the app.** Stack, auth, database, payments, storage, AI providers, every route, server action, edge function and webhook, and which env vars reach the browser.
2. **Audits it against 115 checks.** Each check comes with literal search patterns (file globs, function names, env-var prefixes, dangerous APIs). The agent searches your code, then reads the surrounding code to confirm every hit.
3. **Reports findings in one table.** Severity, finding, location (`file:line`), how it's exploited, and the fix. Anything it can't confirm from code is labelled **Unverified**, with the exact setting to check.
4. **Fixes them in severity order.** Critical → Low, one category at a time, with your build and tests run after each.

```
| # | Severity | Finding                                   | Location                              | How it's exploited                                   |
|---|----------|-------------------------------------------|---------------------------------------|------------------------------------------------------|
| 1 | Critical | PAY-03 Stripe webhook not verified        | app/api/stripe/webhook/route.ts:12    | POST a fake checkout.session.completed, get Pro free |
| 2 | Critical | ACC-05 RLS disabled on public.invoices    | supabase/migrations/0003_invoices.sql | Use the public anon key to select every invoice      |
| 3 | High     | ACC-02 Invoice readable by any user       | app/api/invoices/[id]/route.ts:9      | Change /invoices/1041 to /invoices/1042              |
```

See a [full sample report](examples/sample-report.md).

## What it checks

It starts with the 14 attacks every vibe-coded app gets hit with first, each under its real vulnerability class:

| Attacker move | Vulnerability | Check |
|---|---|---|
| Types `/admin` into the address bar | Unprotected admin route | ACC-01 |
| Changes the account ID in the URL | IDOR / broken access control | ACC-02 |
| Finds your API key in dev tools | Secret key shipped to the client | PLT-01 |
| Edits the price to $0.01 | Client-side price trust | PAY-01 |
| Orders −1 items | Missing server-side range validation | PAY-02 |
| Fakes the "payment succeeded" request | Unverified payment webhook | PAY-03 |
| Redeems a coupon 100 times | Redemption race condition | PAY-04 |
| Signs up with `role: "admin"` | Mass assignment / privilege escalation | ACC-04 |
| Guesses the 6-digit login code | OTP brute force | AUTH-02 |
| Tells the support bot to issue a refund | Prompt injection with real powers | AI-01 |
| Puts a script in their username | Stored XSS | INJ-03 |
| Uploads `selfie.jpg.php` | Executable file upload | UPL-01 |
| Searches git history for DB passwords | Secrets committed to the repo | PLT-02 |
| Types `DROP TABLE users` into a search box | SQL injection | INJ-01 |

Then it goes much further:

| Checklist | Checks | Covers |
|---|---:|---|
| [Auth and access](references/checklist-auth-access.md) | 34 | Admin routes, IDOR, Supabase RLS, Firebase rules, service-role keys, multi-tenant isolation, private buckets, login brute force, OTP replay, reset tokens, email enumeration, password hashing, **JWT algorithm confusion**, cookies, sessions, OAuth email spoofing, **SAML bypass**, CSRF, **GraphQL batch brute force**, **timing attacks**, **Unicode homograph takeover**, **WebSocket hijacking**, share links, coding agents with prod access |
| [Platform](references/checklist-platform.md) | 29 | Keys in the client, secrets in git history, rate limiting, CORS, data over-exposure, unbounded lists, security headers, source maps, debug endpoints, exposed `.env`/`.git`, vulnerable and **hallucinated packages**, open databases, logs, audit trail, cron endpoints, **`Math.random()` tokens**, **padding oracle**, **HTTP/2 Rapid Reset**, **request smuggling**, **cache poisoning**, **spoofed `X-Forwarded-For`**, subdomain takeover, email spoofing |
| [Injection and uploads](references/checklist-injection-uploads.md) | 22 | SQL and Supabase filter injection, NoSQL operators, stored and DOM XSS, SSRF, path traversal, command and template injection, open redirects, schema validation, **prototype pollution**, **XXE**, **ReDoS**, CRLF; uploads: executable files, MIME trust, SVG script, size limits, EXIF, zip slip, malware |
| [Payments and logic](references/checklist-payments-logic.md) | 15 | Price tampering, quantities, webhooks, coupon races, idempotency, UI-only quotas, refunds, trial farming, balance races, subscription downgrade, float money, referral abuse, step skipping, checkout metadata, gift cards |
| [AI and LLM](references/checklist-ai-llm.md) | 15 | Direct and indirect prompt injection, cross-user RAG leakage, LLM output XSS, secrets in system prompts, cost abuse, model keys in the browser, insecure output handling, over-privileged agents and MCP servers, open AI proxies, memory poisoning, unsafe model loading, code execution |

Every check has four parts: **what it is · how it's exploited · how to detect it in code · how to fix it** with the concrete secure pattern for Next.js, Supabase, Firebase, Stripe and common backends.

## Install

### One command (recommended)

```bash
npx skills add Deepshah0308/exploitless
```

The [`skills` CLI](https://github.com/vercel-labs/skills) detects your agents and installs into each.

### Installer script

```bash
git clone https://github.com/Deepshah0308/exploitless.git && cd exploitless
./install.sh                 # every agent found on this machine
./install.sh claude codex    # specific agents
./install.sh --project       # into the current project (commit it for your team)
```

Windows: `.\install.ps1` with the same arguments.

### Per tool

| Tool | Install | Folder it reads |
|---|---|---|
| **Claude Code** | `./install.sh claude` | `~/.claude/skills/` or `.claude/skills/` |
| **OpenAI Codex** | `./install.sh codex` | `~/.agents/skills/` or `.agents/skills/` |
| **Cursor** | `./install.sh cursor` | `~/.cursor/skills/` or `.cursor/skills/` |
| **GitHub Copilot** | `./install.sh copilot` | `~/.copilot/skills/` or `.github/skills/` |
| **Gemini CLI** | `./install.sh gemini` | `~/.gemini/skills/` |
| **OpenClaw** | `openclaw skills install git:Deepshah0308/exploitless` | `~/.openclaw/skills/` or workspace `skills/` |
| **Hermes Agent** | `./install.sh hermes` | `~/.hermes/skills/security/` |
| **Cline · OpenCode · Kiro** | `./install.sh cline` (or `opencode`, `kiro`) | their `skills/` folder |
| **Windsurf** | skill + [workflow adapter](adapters/windsurf/exploitless.md) | `.windsurf/workflows/` |
| **Lovable · Bolt · v0 · Replit · Base44** | paste [Exploitless Lite](adapters/web-builders/exploitless-lite.md) | Skills / project instructions ([how](adapters/web-builders/README.md)) |

Full instructions: **[install guide](https://Deepshah0308.github.io/exploitless/guide/)**.

## Use

```text
Run an Exploitless security audit on this app.
Audit this app for security vulnerabilities before I launch, then fix them.
Quick Exploitless scan.                              (35 highest-yield checks)
Use Exploitless to check just the payment flow.
Exploitless audit, report only, don't change anything.
```

## Rules it won't break

- **Evidence or it didn't happen.** No file and line, no finding. Unconfirmed issues are labelled Unverified.
- **Rotate first.** A leaked key stays leaked after you delete it. You get the rotation list before anything else.
- **Never prints or commits a secret value.**
- **Asks before migrations, auth-provider changes, git history rewrites and production config.**
- **Never fixes by disabling security.** No turning off RLS, CSRF, signature checks or tests.
- **Smallest correct change,** preferring the framework's or provider's built-in protection.
- **Marks every guard** with a `// SECURITY:` comment saying what breaks if it's removed, because future AI edits tend to delete code they don't understand.
- **Honest about the hosting layer.** DDoS, request smuggling and DNS issues get fixed where your config lives and flagged where it doesn't.

## Why this exists

AI coding tools made it possible to ship a SaaS in a weekend. They didn't make it safe. The same mistakes show up in app after app: a `service_role` key in a `NEXT_PUBLIC_` variable, `using (true)` on every RLS policy, a webhook that trusts whatever JSON arrives. They're easy to find if you know where to look, and attackers do.

Exploitless packages what a security reviewer would check into a skill your own agent can run, so you can find the holes before launch instead of after someone tweets about them.

It doesn't replace a professional penetration test for apps that hold money or sensitive data. It catches the common, high-impact mistakes, and makes that pentest cheaper.

## Repo layout

```
exploitless/
├── SKILL.md                      # workflow, operating rules, severity guide, fix protocol
├── references/                   # the 115 checks, loaded one file at a time during the audit
│   ├── checklist-platform.md
│   ├── checklist-auth-access.md
│   ├── checklist-payments-logic.md
│   ├── checklist-injection-uploads.md
│   └── checklist-ai-llm.md
├── agents/openai.yaml            # Codex app metadata
├── adapters/                     # Windsurf, Copilot prompt, Cursor rule, AGENTS.md, Lovable/Bolt/v0/Replit
├── install.sh · install.ps1      # installers for macOS/Linux and Windows
├── examples/sample-report.md
└── docs/                         # the website (GitHub Pages)
```

## Contributing

New checks are the most valuable contribution. Use the four-part format (What · Exploit · Detect · Fix), with detection patterns an agent can actually run. See [CONTRIBUTING.md](CONTRIBUTING.md).

If Exploitless found something real in your app, a ⭐ helps other builders find it too.

## License

[MIT](LICENSE)
