# Exploitless for Lovable, Bolt, v0, Replit and Base44

Browser-based builders don't read skill folders from your repo, so they get **Exploitless Lite** (`exploitless-lite.md`, about 6.7k characters, under Lovable's 10k-character instructions limit). It keeps the rules, the four phases and the 42 highest-yield checks for AI-built apps.

| Builder | Where to paste `exploitless-lite.md` |
|---|---|
| **Lovable** | Workspace **Settings → Skills → Add** (name: `exploitless`, description: first line of the file), or **Project settings → Instructions/Knowledge** |
| **Bolt.new** | **Account settings → Skills** (new skill), or **Project settings → Knowledge → Project instructions** |
| **v0** | Project **Instructions** / Rules |
| **Replit Agent** | Commit as `replit.md` (or append to it) in the project root |
| **Base44, Firebase Studio, others** | The project's custom instructions / knowledge field |

Then send this prompt:

```
Run an Exploitless security audit on this app. Map it, audit it against every check,
show me the findings table sorted by severity, and wait for my OK before fixing.
```

**Your code is on GitHub?** Pull the repo locally and run the full 116-check skill with Claude Code, Codex, Cursor or any agent in the main README. It catches more than Lite.
