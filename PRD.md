# peekaboo — PRD

**Goal:** agents (Claude Code, Codex, Pi) use secrets without seeing them; clean up secrets that already leaked.
Personal tool. Guards against accidental leaks; not a sandbox.

## Use
- `peekaboo add NAME` — hidden prompt or stdin (`pbpaste | peekaboo add es-prod`) → macOS Keychain.
- `peekaboo ls` (names only) · `peekaboo rm NAME`.
- `peekaboo run --env VAR=NAME -- 'cmd using $VAR'` — value goes only into that command's environment;
  stdout/stderr are streamed through redaction (raw, base64, URL-encoded). Exit code passes through.

## Hooks (advisory guardrails)
- Claude + Codex (same wire format): `peekaboo hook claude|codex`.
  - UserPromptSubmit: block prompts containing a stored value or secret-shaped string.
  - PreToolUse: deny commands containing secrets, env dumps, `.env`/key-file reads, Keychain reads,
    and `peekaboo run` with an unquoted `$VAR`.
  - SessionStart: tell the agent which names exist and how to use them; warn if the agent's own env holds secrets.
- Pi extension: same checks, plus stored values are redacted from every tool result.

## Scrub
- `peekaboo scrub` — dry run: which stored secrets and secret-shaped strings leaked, where. Rotate first.
- `peekaboo scrub --apply` — offline: refuses while agents, shells or sessiongrep/crosscheck run.
  Field-aware JSONL rewrite, atomic rename, mtime kept. Backups in 0700 dir, deleted on the first run after 24h.
  crosscheck DB: UPDATE + checkpoint + VACUUM. sessiongrep index: deleted and rebuilt.
  Codex/Claude SQLite metadata: report only. Report lists rewritten, skipped and unresolved — never "clean".
- Synthetic resume test per harness before trusting `--apply`.
