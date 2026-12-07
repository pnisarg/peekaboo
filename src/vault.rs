//! Secrets live in the macOS Keychain (service "peekaboo", account = name).
//! A names-only index keeps `ls` and the hooks from enumerating the Keychain.

use std::path::PathBuf;

use anyhow::{bail, Context, Result};
use security_framework::passwords::{
    delete_generic_password, get_generic_password, set_generic_password,
};
use serde::{Deserialize, Serialize};

pub fn data_dir() -> PathBuf {
    match std::env::var_os("PEEKABOO_HOME") {
        Some(p) => PathBuf::from(p),
        None => home().join(".local/share/peekaboo"),
    }
}

pub fn home() -> PathBuf {
    dirs::home_dir().unwrap_or_else(|| PathBuf::from("."))
}

fn service() -> String {
    std::env::var("PEEKABOO_SERVICE").unwrap_or_else(|_| "peekaboo".into())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Entry {
    pub name: String,
    pub added_at: String,
}

fn index_path() -> PathBuf {
    data_dir().join("names.json")
}

pub fn names() -> Vec<Entry> {
    std::fs::read_to_string(index_path())
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

fn save_names(entries: &[Entry]) -> Result<()> {
    let dir = data_dir();
    std::fs::create_dir_all(&dir)?;
    set_private(&dir)?;
    std::fs::write(index_path(), serde_json::to_string_pretty(entries)?)?;
    Ok(())
}

pub fn set_private(path: &std::path::Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let mode = if path.is_dir() { 0o700 } else { 0o600 };
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))?;
    Ok(())
}

pub fn validate_name(name: &str) -> Result<()> {
    let ok = !name.is_empty()
        && name.len() <= 64
        && name
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphanumeric())
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'));
    if !ok {
        bail!("bad name '{name}': use letters, digits, '-', '_' or '.', e.g. es-prod");
    }
    Ok(())
}

/// `es-prod` → `ES_PROD`.
pub fn default_env_var(name: &str) -> String {
    name.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_uppercase()
            } else {
                '_'
            }
        })
        .collect()
}

pub fn add(name: &str, value: &str) -> Result<bool> {
    validate_name(name)?;
    let value = value.trim_end_matches(['\n', '\r']);
    if value.trim().is_empty() {
        bail!("empty value; nothing stored");
    }
    set_generic_password(&service(), name, value.as_bytes()).context("writing to Keychain")?;
    let mut entries = names();
    let existed = entries.iter().any(|e| e.name == name);
    if !existed {
        entries.push(Entry {
            name: name.into(),
            added_at: chrono::Utc::now().format("%Y-%m-%d").to_string(),
        });
        entries.sort_by(|a, b| a.name.cmp(&b.name));
    }
    save_names(&entries)?;
    Ok(existed)
}

pub fn remove(name: &str) -> Result<()> {
    let mut entries = names();
    let before = entries.len();
    entries.retain(|e| e.name != name);
    let _ = delete_generic_password(&service(), name);
    if entries.len() == before {
        bail!("no secret named '{name}'");
    }
    save_names(&entries)
}

pub fn get(name: &str) -> Result<String> {
    if let Some(v) = test_secrets()
        .into_iter()
        .find(|(n, _)| n == name)
        .map(|(_, v)| v)
    {
        return Ok(v);
    }
    if !names().iter().any(|e| e.name == name) {
        bail!("no secret named '{name}' (see peekaboo ls; add it with peekaboo add {name})");
    }
    let bytes = get_generic_password(&service(), name)
        .with_context(|| format!("reading '{name}' from Keychain"))?;
    String::from_utf8(bytes).context("secret isn't UTF-8")
}

/// Every stored (name, value). Unreadable entries are skipped: callers use this for
/// matching, and a Keychain hiccup must not break a hook.
pub fn all() -> Vec<(String, String)> {
    let mut out = test_secrets();
    for e in names() {
        if out.iter().any(|(n, _)| *n == e.name) {
            continue;
        }
        if let Ok(bytes) = get_generic_password(&service(), &e.name) {
            if let Ok(v) = String::from_utf8(bytes) {
                out.push((e.name, v));
            }
        }
    }
    out
}

/// For tests only: `PEEKABOO_TEST_SECRETS="name=value,name2=value2"` bypasses Keychain.
fn test_secrets() -> Vec<(String, String)> {
    std::env::var("PEEKABOO_TEST_SECRETS")
        .ok()
        .map(|s| {
            s.split(',')
                .filter_map(|kv| kv.split_once('='))
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect()
        })
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_and_env_vars() {
        assert!(validate_name("es-prod").is_ok());
        assert!(validate_name("-bad").is_err());
        assert!(validate_name("has space").is_err());
        assert_eq!(default_env_var("es-prod"), "ES_PROD");
        assert_eq!(default_env_var("litellm.staging"), "LITELLM_STAGING");
    }
}
