//! Wire peekaboo's hooks into Claude Code, Codex and Pi. Idempotent; backs up configs.

use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use serde_json::{json, Value};

use crate::vault::home;

const PI_EXTENSION: &str = include_str!("../extensions/pi/peekaboo.ts");

fn bin() -> Result<String> {
    let p = std::env::current_exe()?.canonicalize()?;
    Ok(p.to_string_lossy().to_string())
}

fn backup(path: &Path) -> Result<Option<PathBuf>> {
    if !path.exists() {
        return Ok(None);
    }
    let b = path.with_extension(format!(
        "{}.peekaboo-bak",
        path.extension().and_then(|s| s.to_str()).unwrap_or("bak")
    ));
    std::fs::copy(path, &b)?;
    Ok(Some(b))
}

/// Add `{matcher?, hooks:[{type:"command", command, timeout}]}` under hooks.<event>
/// unless a hook with this command is already there.
fn ensure_hook(root: &mut Value, event: &str, matcher: Option<&str>, command: &str) -> bool {
    if !root["hooks"].is_object() {
        root["hooks"] = json!({});
    }
    let list = root["hooks"]
        .as_object_mut()
        .unwrap()
        .entry(event)
        .or_insert_with(|| json!([]));
    if !list.is_array() {
        *list = json!([]);
    }
    let exists = list.as_array().unwrap().iter().any(|g| {
        g["hooks"]
            .as_array()
            .is_some_and(|hs| hs.iter().any(|h| h["command"].as_str() == Some(command)))
    });
    if exists {
        return false;
    }
    let mut group = json!({ "hooks": [{ "type": "command", "command": command, "timeout": 10 }] });
    if let Some(m) = matcher {
        group["matcher"] = json!(m);
    }
    list.as_array_mut().unwrap().push(group);
    true
}

fn edit_json(path: &Path, f: impl FnOnce(&mut Value) -> bool) -> Result<String> {
    let mut v: Value = if path.exists() {
        serde_json::from_str(&std::fs::read_to_string(path)?)
            .with_context(|| format!("parsing {}", path.display()))?
    } else {
        json!({})
    };
    if !f(&mut v) {
        return Ok(format!("{}: already set up", path.display()));
    }
    let b = backup(path)?;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    std::fs::write(path, serde_json::to_string_pretty(&v)? + "\n")?;
    Ok(format!(
        "{}: hooks added{}",
        path.display(),
        b.map(|b| format!(" (backup: {})", b.display()))
            .unwrap_or_default()
    ))
}

pub fn install(target: &str) -> Result<String> {
    let bin = bin()?;
    match target {
        "claude" => {
            let cmd = format!("{bin} hook claude");
            edit_json(&home().join(".claude/settings.json"), |v| {
                let a = ensure_hook(v, "UserPromptSubmit", None, &cmd);
                let b = ensure_hook(v, "PreToolUse", Some("Bash|Read|Grep"), &cmd);
                let c = ensure_hook(v, "SessionStart", None, &cmd);
                a || b || c
            })
        }
        "codex" => {
            let cmd = format!("{bin} hook codex");
            let msg = edit_json(&home().join(".codex/hooks.json"), |v| {
                let a = ensure_hook(v, "UserPromptSubmit", None, &cmd);
                let b = ensure_hook(v, "PreToolUse", None, &cmd);
                let c = ensure_hook(v, "SessionStart", None, &cmd);
                a || b || c
            })?;
            Ok(format!(
                "{msg}\nCodex asks you to trust new hooks the next time it starts."
            ))
        }
        "pi" => {
            let path = home().join(".pi/agent/extensions/peekaboo.ts");
            let body = PI_EXTENSION.replace("\"PEEKABOO_BIN\"", &serde_json::to_string(&bin)?);
            if std::fs::read_to_string(&path).ok().as_deref() == Some(body.as_str()) {
                return Ok(format!("{}: already set up", path.display()));
            }
            std::fs::write(&path, body)?;
            Ok(format!(
                "{}: extension written (restart Pi to load it)",
                path.display()
            ))
        }
        other => bail!("unknown target '{other}' (claude, codex or pi)"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ensure_hook_is_idempotent_and_keeps_existing_hooks() {
        let mut v = json!({ "hooks": { "SessionStart": [{ "hooks": [{ "type": "command", "command": "herdr" }] }] } });
        assert!(ensure_hook(&mut v, "SessionStart", None, "pb hook claude"));
        assert!(!ensure_hook(&mut v, "SessionStart", None, "pb hook claude"));
        assert_eq!(v["hooks"]["SessionStart"].as_array().unwrap().len(), 2);
        assert!(ensure_hook(
            &mut v,
            "PreToolUse",
            Some("Bash"),
            "pb hook claude"
        ));
        assert_eq!(v["hooks"]["PreToolUse"][0]["matcher"], "Bash");
    }
}
