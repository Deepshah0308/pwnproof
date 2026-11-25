# Contributing to Exploitless

Thanks for helping make AI-built apps safer. The most useful contributions are **new checks**, **sharper detection patterns** and **reports of false positives**.

## Adding a check

1. Pick the checklist in `references/` that fits. Use the next free ID (e.g. `PAY-16`).
2. Use the four-part format exactly:

   ```markdown
   ### PAY-16 · Short name of the vulnerability
   - **What:** One or two sentences: what the mistake is.
   - **Exploit:** A concrete attack in one or two sentences.
   - **Detect:** What to search for: file globs, function names, env-var prefixes, config keys, dangerous APIs. Things an agent can grep for, then read around.
   - **Fix:** The concrete secure pattern (code if it helps), not "be careful". Note stack differences (Next.js / Supabase / Firebase / Stripe / others).
   ```

3. Mark it `★ Quick` only if it's high-impact and common in AI-built apps.
4. If it's mainly infrastructure (proxy, CDN, DNS), say what to check in project config and what's hosting-layer only.
5. Run `scripts/sync-count.sh`. It recounts the checks and updates every place that states the number (README, SKILL.md, site, adapters, badge). The social image doesn't contain the number, so it never needs redrawing.
6. If the check belongs in the compact web-builder version, add one line to `adapters/web-builders/exploitless-lite.md` (keep it under 10,000 characters).

## Ground rules

- Defensive only: no working exploit payloads beyond the one-line scenario needed to explain the risk.
- No vendor marketing. Recommend a library or service only when it's the standard secure choice.
- Fixes must keep the operating rules in `SKILL.md`: never disable security, smallest correct change, ask before migrations.

## Reporting a false positive

Open an issue with the code pattern that was wrongly flagged (no secrets, please), the check ID and why it's safe.
