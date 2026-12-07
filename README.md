# peekaboo

Agents use secrets by name, never by value. See [PRD.md](PRD.md).

```bash
pbpaste | peekaboo add es-prod          # store (or: peekaboo add es-prod → hidden prompt)
peekaboo ls                               # names only
peekaboo run --env ES_KEY=es-prod -- 'curl -H "Authorization: ApiKey $ES_KEY" "$ES/_search"'
peekaboo run --env es-prod -- uv run fetch_logs.py     # ES_PROD in the script's env
<command that prints a token> | peekaboo add name        # store without showing it
peekaboo scrub                            # dry run: what leaked, where
peekaboo scrub --apply                    # offline cleanup (close agents + other terminals first)
```

Keep the command after `--` in single quotes so `$VAR` expands inside peekaboo, not in your shell.

## Install

macOS only (secrets live in the Keychain).

```bash
curl --proto '=https' --tlsv1.2 -LsSf https://github.com/pnisarg/peekaboo/releases/latest/download/peekaboo-installer.sh | sh
```

Installs to `~/.cargo/bin`. Or build from source: `cargo install --locked --git https://github.com/pnisarg/peekaboo`.

Then:

```bash
peekaboo install claude   # UserPromptSubmit / PreToolUse / SessionStart hooks in ~/.claude/settings.json
peekaboo install codex    # same hooks in ~/.codex/hooks.json (Codex asks to trust them)
peekaboo install pi       # ~/.pi/agent/extensions/peekaboo.ts (also redacts every tool result)
```

## Limits

- Guards against accidents, not a determined agent: a child process holds the value while it runs.
- Claude Code keeps a blocked prompt out of the model's context but still writes it to the session file; `scrub` cleans it up.
- `scrub --apply` doesn't rewrite other tools' SQLite databases (Codex state/logs, Claude chat-history); it reports them. Rotate those keys.
- Backups from `--apply` are plaintext (0700) and deleted on the first peekaboo run after 24 hours.
