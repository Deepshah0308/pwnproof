<!-- Paste into your project's AGENTS.md (Codex, Cursor, Jules, Amp, OpenCode, Hermes, Zed and others read it). -->

## Security audits (Exploitless)

When asked to audit, secure, harden or check this app for vulnerabilities, follow
`.agents/skills/exploitless/SKILL.md` and its `references/` checklists: Map → Audit → Report → Fix.

Standing security rules for every change in this repo:
- Never trust the browser for prices, quantities, roles, user IDs, plans or file types; recompute and authorize on the server.
- Every API route, server action and edge function verifies the session server-side and scopes queries to the session user/tenant.
- Secrets never go in client code or `NEXT_PUBLIC_`/`VITE_` variables; never print or commit secret values.
- Payment access is granted only from signature-verified webhooks.
- Do not remove code marked `SECURITY:` — it guards against a specific exploit.
