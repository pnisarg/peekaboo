//! Hook handlers. Claude Code and Codex share a wire format; Pi talks to us through a
//! small extension. Hooks fail open: an error never blocks the user.

use std::io::Read;
use std::path::Path;
use std::sync::OnceLock;

use anyhow::Result;
use regex::Regex;
use serde_json::{json, Value};

use crate::patterns::Matcher;
use crate::vault;

pub fn run(flavor: &str) -> Result<()> {
    let mut input = String::new();
    std::io::stdin().read_to_string(&mut input)?;
    let Ok(v) = serde_json::from_str::<Value>(&input) else {
        return Ok(());
    };
    let out = match flavor {
        "pi" => pi(&v),
        _ => claude_like(&v),
    };
    if let Some(out) = out {
        println!("{out}");
    }
    Ok(())
}

fn matcher() -> Matcher {
    Matcher::new(&vault::all(), true)
}

fn claude_like(v: &Value) -> Option<Value> {
    match v["hook_event_name"].as_str()? {
        "UserPromptSubmit" => {
            let reason = check_prompt(v["prompt"].as_str()?, &matcher())?;
            Some(json!({ "decision": "block", "reason": reason }))
        }
        "PreToolUse" => {
            let reason = check_tool(
                v["tool_name"].as_str().unwrap_or(""),
                &v["tool_input"],
                &matcher(),
            )?;
            Some(json!({ "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "deny",
                "permissionDecisionReason": reason
            }}))
        }
        "SessionStart" => {
            let mut out = json!({ "hookSpecificOutput": {
                "hookEventName": "SessionStart",
                "additionalContext": session_context()
            }});
            if let Some(w) = env_warning() {
                out["systemMessage"] = json!(w);
            }
            Some(out)
        }
        _ => None,
    }
}

/// Pi protocol: {"event": "prompt"|"tool_call"|"tool_result"|"context", ...}.
fn pi(v: &Value) -> Option<Value> {
    match v["event"].as_str()? {
        "prompt" => check_prompt(v["text"].as_str()?, &matcher())
            .map(|r| json!({ "block": true, "reason": r })),
        "tool_call" => check_tool(v["tool"].as_str().unwrap_or(""), &v["input"], &matcher())
            .map(|r| json!({ "block": true, "reason": r })),
        "tool_result" => {
            // Stored values only: redacting pattern matches in output would break legit work.
            let m = Matcher::new(&vault::all(), false);
            if !m.has_known() {
                return None;
            }
            let mut content = v["content"].clone();
            redact_strings(&mut content, &m).then(|| json!({ "content": content }))
        }
        "context" => Some(json!({ "context": session_context(), "warning": env_warning() })),
        _ => None,
    }
}

fn redact_strings(v: &mut Value, m: &Matcher) -> bool {
    match v {
        Value::String(s) => {
            let (out, hits) = m.redact(s);
            if hits.is_empty() {
                return false;
            }
            *s = out;
            true
        }
        Value::Array(a) => a
            .iter_mut()
            .fold(false, |acc, x| redact_strings(x, m) || acc),
        Value::Object(o) => o
            .values_mut()
            .fold(false, |acc, x| redact_strings(x, m) || acc),
        _ => false,
    }
}

fn labels(hits: &[crate::patterns::Hit]) -> String {
    let mut l: Vec<String> = hits.iter().map(|h| h.label.clone()).collect();
    l.dedup();
    l.join(", ")
}

pub fn check_prompt(text: &str, m: &Matcher) -> Option<String> {
    let hits = m.find(text);
    (!hits.is_empty()).then(|| {
        format!(
            "peekaboo: that message contains what looks like a secret ({}), so it wasn't sent. \
             Store it in a terminal with `pbpaste | peekaboo add <name>` and refer to it by name.",
            labels(&hits)
        )
    })
}

pub fn check_tool(tool: &str, input: &Value, m: &Matcher) -> Option<String> {
    if let Some(path) = ["file_path", "path", "notebook_path"]
        .iter()
        .find_map(|k| input[*k].as_str())
    {
        let reads = matches!(
            tool.to_ascii_lowercase().as_str(),
            "read" | "grep" | "view" | "cat"
        );
        if reads && is_secret_file(path) {
            return Some(format!(
                "peekaboo: {path} looks like a secrets file. Don't read it into the conversation; \
                 store the values with `peekaboo add` and use `peekaboo run --env VAR=<name> -- '…'`."
            ));
        }
    }
    let cmd = command_text(input)?;
    check_command(&cmd, m)
}

/// Shell command from Claude's Bash (`command`), Codex's shell tools (`command` as a
/// string or argv array, or `cmd`), or Pi's bash.
fn command_text(input: &Value) -> Option<String> {
    for k in ["command", "cmd"] {
        match &input[k] {
            Value::String(s) => return Some(s.clone()),
            Value::Array(a) => {
                let parts: Vec<&str> = a.iter().filter_map(Value::as_str).collect();
                if !parts.is_empty() {
                    return Some(parts.join(" "));
                }
            }
            _ => {}
        }
    }
    None
}

fn re(s: &str) -> Regex {
    Regex::new(s).expect("valid regex")
}

struct Rules {
    keychain: Regex,
    printers: Regex,
    kubectl_secret: Regex,
    env_dump: Regex,
    echo_secret_var: Regex,
    readers: Regex,
}

fn rules() -> &'static Rules {
    static R: OnceLock<Rules> = OnceLock::new();
    R.get_or_init(|| Rules {
        keychain: re(r"\bsecurity\s+(find-(generic|internet)-password\b.*\s-[wg]\b|dump-keychain\b.*\s-d\b)"),
        printers: re(r"\b(gh\s+auth\s+token|gcloud\s+auth\s+print-(access|identity)-token|aws\s+configure\s+get\s+\S*secret|az\s+account\s+get-access-token|az\s+\S+.*\s(keys\s+list|list-keys|show-connection-string)|pi\s+auth\s+print-(api-key|bearer-token))\b"),
        kubectl_secret: re(r"\bkubectl\b.*\bget\s+secrets?\b.*(-o\s*=?\s*(yaml|json|jsonpath|go-template)|--output)"),
        env_dump: re(r"^\s*(env|printenv|export\s+-p|declare\s+-[xp]|set)\s*$"),
        echo_secret_var: re(r"(?i)\b(echo|printf|printenv)\b.*\$\{?[A-Z0-9_]*(KEY|TOKEN|SECRET|PASSWORD|PASSWD)[A-Z0-9_]*\}?"),
        readers: re(r"^\s*(sudo\s+)?(cat|less|more|head|tail|bat|grep|rg|egrep|sed|awk|cut|strings|xxd|od|base64|jq|yq|sort|nl|tac|open)\b"),
    })
}

pub fn check_command(cmd: &str, m: &Matcher) -> Option<String> {
    let hits = m.find(cmd);
    if !hits.is_empty() {
        return Some(format!(
            "peekaboo: this command contains a secret ({}). Use `peekaboo run --env VAR=<name> -- '… $VAR …'` \
             so the value never appears in the command. Names: {}.",
            labels(&hits),
            names_or_none()
        ));
    }
    if let Some(reason) = check_peekaboo_run(cmd) {
        return Some(reason);
    }
    // Output of `peekaboo run` is redacted; leave its inner command alone.
    if cmd.contains("peekaboo run") {
        return None;
    }
    let r = rules();
    let piped_into_add = cmd.contains("peekaboo add");
    if r.keychain.is_match(cmd) {
        return Some("peekaboo: reading Keychain values prints secrets into the conversation. Use `peekaboo run --env VAR=<name> -- '…'`.".into());
    }
    if !piped_into_add && (r.printers.is_match(cmd) || r.kubectl_secret.is_match(cmd)) {
        return Some(
            "peekaboo: this prints credentials into the conversation. Pipe it into storage instead, e.g. `<command> | peekaboo add <name>`, then use `peekaboo run --env VAR=<name> -- '…'`.".into(),
        );
    }
    for seg in segments(cmd) {
        if r.env_dump.is_match(seg) {
            return Some("peekaboo: dumping the environment can print secrets. Ask for the specific non-secret variable you need.".into());
        }
        if r.echo_secret_var.is_match(seg) {
            return Some("peekaboo: printing a secret-looking variable puts its value in the conversation. Use it inside `peekaboo run --env VAR=<name> -- '…'` instead.".into());
        }
        if r.readers.is_match(seg) {
            let words: Vec<&str> = seg.split_whitespace().filter(|w| *w != "sudo").collect();
            let mut positional: Vec<&str> = words
                .iter()
                .skip(1)
                .map(|t| t.trim_matches(['"', '\'']))
                .filter(|t| !t.starts_with('-'))
                .collect();
            // grep/rg/sed/awk: the first positional is a pattern or script, not a file.
            if matches!(
                words.first().copied(),
                Some("grep" | "rg" | "egrep" | "sed" | "awk" | "jq" | "yq")
            ) && !positional.is_empty()
            {
                positional.remove(0);
            }
            if let Some(f) = positional.into_iter().find(|t| is_secret_file(t)) {
                return Some(format!(
                    "peekaboo: {f} looks like a secrets file. Store the values with `peekaboo add` and use `peekaboo run --env VAR=<name> -- '…'`."
                ));
            }
        }
        if let Some(f) = seg
            .split('<')
            .nth(1)
            .map(|s| s.split_whitespace().next().unwrap_or(""))
        {
            if is_secret_file(f.trim_matches(['"', '\''])) {
                return Some(format!(
                    "peekaboo: {f} looks like a secrets file; don't read it into the conversation."
                ));
            }
        }
    }
    None
}

/// `peekaboo run --env X=… -- curl … $X` without single quotes: the outer shell expands
/// $X to nothing before peekaboo runs.
fn check_peekaboo_run(cmd: &str) -> Option<String> {
    let start = cmd.find("peekaboo run")?;
    let rest = &cmd[start..];
    let (head, tail) = rest.split_once(" -- ")?;
    let vars: Vec<String> = head
        .split_whitespace()
        .collect::<Vec<_>>()
        .windows(2)
        .filter(|w| w[0] == "--env" || w[0] == "-e")
        .filter_map(|w| crate::run::parse_env(w[1]).ok().map(|(var, _)| var))
        .collect();
    let tail = tail.trim_start();
    if tail.starts_with('\'') {
        return None;
    }
    let uses = vars
        .iter()
        .find(|v| tail.contains(&format!("${v}")) || tail.contains(&format!("${{{v}}}")))?;
    Some(format!(
        "peekaboo: ${uses} isn't in single quotes, so your shell expands it to nothing before peekaboo runs. \
         Wrap everything after `--` in single quotes: peekaboo run --env … -- '… ${uses} …'"
    ))
}

fn segments(cmd: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut last = 0;
    let b = cmd.as_bytes();
    let mut i = 0;
    while i < b.len() {
        let sep = match b[i] {
            b';' | b'\n' => 1,
            b'|' | b'&' if i + 1 < b.len() && b[i + 1] == b[i] => 2,
            b'|' => 1,
            _ => 0,
        };
        if sep > 0 {
            out.push(&cmd[last..i]);
            i += sep;
            last = i;
        } else {
            i += 1;
        }
    }
    out.push(&cmd[last..]);
    out.into_iter()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect()
}

pub fn is_secret_file(path: &str) -> bool {
    static RE: OnceLock<(Regex, Regex)> = OnceLock::new();
    let (name_re, path_re) = RE.get_or_init(|| {
        (
            re(r"(?i)^(\.env(\.[\w.-]+)?|\.envrc|.*\.(pem|p12|pfx|keystore|jks)|id_(rsa|ed25519|ecdsa|dsa)|\.netrc|\.git-credentials|\.pypirc|\.npmrc|[\w.-]*(_|-|^)(key|token|secret|password|credentials?)(\.txt)?)$"),
            re(r"(\.aws/credentials|\.codex/auth\.json|\.pi/agent/auth\.json|\.claude/\.credentials\.json|\.config/gh/hosts\.yml|\.docker/config\.json|\.kube/config)$"),
        )
    });
    let name = Path::new(path)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(path);
    let lower = name.to_ascii_lowercase();
    let example = lower.starts_with(".env")
        && [".example", ".sample", ".template", ".dist", ".defaults"]
            .iter()
            .any(|x| lower.ends_with(x));
    (!example && name_re.is_match(name)) || path_re.is_match(path)
}

fn names_or_none() -> String {
    let n: Vec<String> = vault::names().into_iter().map(|e| e.name).collect();
    if n.is_empty() {
        "none stored yet".into()
    } else {
        n.join(", ")
    }
}

pub fn session_context() -> String {
    format!(
        "peekaboo: secrets are available by name, never by value. Stored names: {}.\n\
         - To use one: `peekaboo run --env VAR=<name> -- 'command using $VAR'` (keep the single quotes). Output is redacted.\n\
         - To store a credential a command prints: `<command> | peekaboo add <name>`.\n\
         - Never ask the user to paste a secret into the chat; ask them to run `pbpaste | peekaboo add <name>` in a terminal.",
        names_or_none()
    )
}

/// Secret-looking variables in the agent's own environment (launched with them exported).
pub fn env_warning() -> Option<String> {
    const HARNESS: &[&str] = &[
        "ANTHROPIC_API_KEY",
        "ANTHROPIC_AUTH_TOKEN",
        "OPENAI_API_KEY",
        "CLAUDE_CODE_OAUTH_TOKEN",
    ];
    let m = Matcher::new(&vault::all(), true);
    let name_re = re(r"(?i)(KEY|TOKEN|SECRET|PASSWORD|PASSWD)");
    let mut found: Vec<String> = std::env::vars()
        .filter(|(k, _)| {
            !HARNESS.contains(&k.as_str())
                && !k.starts_with("CLAUDE_CODE_")
                && !k.starts_with("CODEX_")
                && !k.starts_with("HERDR_")
        })
        .filter(|(k, v)| {
            let looks = name_re.is_match(k)
                && v.len() >= 12
                && v.chars().any(|c| c.is_ascii_digit())
                && v.chars().any(|c| c.is_ascii_alphabetic());
            looks || !m.find(v).is_empty()
        })
        .map(|(k, _)| k)
        .collect();
    found.sort();
    (!found.is_empty()).then(|| {
        format!(
            "⚠ peekaboo: this agent was started with secret-looking variables in its environment: {}. \
             It can read them. Store them with `peekaboo add` and unset them before launching agents.",
            found.join(", ")
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn m() -> Matcher {
        Matcher::new(
            &[("es-prod".into(), "ZmFrZS1rZXktZm9yLXRl0123".into())],
            true,
        )
    }

    #[test]
    fn denies_dangerous_commands() {
        let m = m();
        for c in [
            "curl -H 'Authorization: ApiKey ZmFrZS1rZXktZm9yLXRl0123' https://es",
            "cat .env",
            "grep KEY .env.local",
            "env",
            "ls && printenv",
            "echo $ROUTER_ELASTIC_KEY",
            "kubectl -n prod get secret db -o yaml",
            "security find-generic-password -s peekaboo -a es-prod -w",
            "gh auth token",
            "cat ~/scratchpad/es_key",
            "peekaboo run --env ES_KEY=es-prod -- curl -H \"Authorization: ApiKey $ES_KEY\" https://es",
        ] {
            assert!(check_command(c, &m).is_some(), "should deny: {c}");
        }
    }

    #[test]
    fn allows_normal_and_correct_commands() {
        let m = m();
        for c in [
            "git status && cargo test",
            "cat .env.example",
            "env FOO=1 cargo run",
            "printenv PATH",
            "kubectl get secrets -n prod",
            "grep -r token src/",
            "cat src/tokenizer.rs",
            "peekaboo run --env ES_KEY=es-prod -- 'curl -H \"Authorization: ApiKey $ES_KEY\" https://es'",
            "gh auth token | peekaboo add gh",
            "peekaboo run --env es-prod -- uv run fetch_logs.py",
        ] {
            assert!(check_command(c, &m).is_none(), "should allow: {c}");
        }
    }

    #[test]
    fn secret_files() {
        for p in [
            ".env",
            "/x/.env.production",
            "id_rsa",
            "/Users/n/.aws/credentials",
            "es_key",
            "api-token.txt",
            "/Users/n/.codex/auth.json",
        ] {
            assert!(is_secret_file(p), "{p}");
        }
        for p in [
            ".env.example",
            "keyboard.rs",
            "tokenizer.py",
            "secrets.go",
            "README.md",
            "id_rsa.pub",
        ] {
            assert!(!is_secret_file(p), "{p}");
        }
    }

    #[test]
    fn read_tool_on_env_file_is_denied() {
        assert!(check_tool("Read", &json!({"file_path": "/repo/.env"}), &m()).is_some());
        assert!(check_tool("Read", &json!({"file_path": "/repo/src/main.rs"}), &m()).is_none());
    }

    #[test]
    fn prompts_with_secrets_are_blocked() {
        assert!(check_prompt("here's the key: ZmFrZS1rZXktZm9yLXRl0123", &m()).is_some());
        assert!(check_prompt("use the es-prod key to fetch logs", &m()).is_none());
    }
}
