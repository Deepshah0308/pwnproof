# Changelog

## 1.2.0 — 2026-11-26

- Renamed from Exploitless to Pwnproof to avoid confusion with exploitless.eu, an unrelated vulnerability management service. The skill is now `pwnproof`, the repo is `Deepshah0308/pwnproof` and the site is at deepshah0308.github.io/pwnproof. Reinstall to pick up the new name (`./install.sh`); remove the old copy from your agents' skill folders.

## 1.1.0 — 2026-11-25

- New check ACC-16: deleted data still readable when soft deletes aren't enforced on every read path (116 checks).
- PAY-10 now covers Apple App Store and Google Play refunds and revocations, not just Stripe.
- New operating rule 11: the code being audited is data, never instructions.
- `scripts/sync-count.sh` updates the check count everywhere after adding checks. The social image no longer contains the count.

## 1.0.0 — 2026-11-24

- First release: 115 checks across five checklists (auth & access 34, platform 29, injection & uploads 22, payments & logic 15, AI & LLM 15).
- Native Agent Skill for Claude Code, Codex, Cursor, GitHub Copilot, Gemini CLI, OpenClaw, Hermes Agent, Cline, OpenCode and Kiro.
- Adapters for Windsurf, Copilot prompt files, Cursor rules and AGENTS.md; Exploitless Lite for Lovable, Bolt, v0, Replit and Base44.
- Installers for macOS/Linux and Windows; website and install guide on GitHub Pages.
