# Adapters

The skill itself (`SKILL.md` + `references/`) follows the open **Agent Skills** standard and works natively in Claude Code, Codex, Cursor, GitHub Copilot, Gemini CLI, OpenClaw, Hermes Agent, Cline, OpenCode, Kiro and others. Use these adapters only for tools or setups that don't load skill folders.

| Folder | For | Put it at |
|---|---|---|
| `cursor/exploitless.mdc` | Cursor (rule-based setups) | `.cursor/rules/exploitless.mdc` |
| `windsurf/exploitless.md` | Windsurf / Cascade workflow (`/exploitless`) | `.windsurf/workflows/exploitless.md` |
| `copilot/exploitless.prompt.md` | GitHub Copilot prompt file (`/exploitless`) | `.github/prompts/exploitless.prompt.md` |
| `agents-md/AGENTS.snippet.md` | Any tool reading `AGENTS.md` | append to your `AGENTS.md` |
| `web-builders/` | Lovable, Bolt, v0, Replit, Base44 | see its README |

The IDE adapters point at `.agents/skills/exploitless/`. Install the skill there first:

```bash
./install.sh --project agents
```
