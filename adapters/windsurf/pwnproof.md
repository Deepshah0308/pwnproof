---
description: Pwnproof — security audit and fix for this app
---

Run a full Pwnproof security audit on this repository.

1. Open `.agents/skills/pwnproof/SKILL.md` and follow its four phases in order: Map, Audit, Report, Fix.
2. Load each checklist from `.agents/skills/pwnproof/references/` during the Audit phase, platform checklist first.
3. Output the findings table (Severity · Finding · Location · How it's exploited · Fix) and the "Rotate now" list if any secret leaked.
4. Ask me before fixing. Then fix Critical → Low, one category at a time, running build/tests after each category.
