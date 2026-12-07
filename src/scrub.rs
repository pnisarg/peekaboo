//! Find secrets that already leaked (dry run) and redact them offline (`--apply`).

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{bail, Context, Result};
use serde_json::Value;

use crate::patterns::{Hit, Matcher};
use crate::procs;
use crate::vault::{self, home};

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Kind {
    /// One JSON object per line; rewritten field by field.
    Jsonl,
    /// Plain text, rewritten in place (byte-exact outside the secrets).
    Text,
    /// crosscheck's SQLite db: UPDATE + checkpoint + VACUUM.
    CrosscheckDb,
    /// Other tools' SQLite files: reported, never written.
    ReportOnly,
}

#[derive(Debug, Clone)]
pub struct Target {
    pub path: PathBuf,
    pub kind: Kind,
    pub group: &'static str,
}

const MAX_TEXT: u64 = 50 * 1024 * 1024;
const MAX_JSONL: u64 = 2 * 1024 * 1024 * 1024;

fn walk(root: &Path, group: &'static str, kind: Kind, ext: Option<&str>, out: &mut Vec<Target>) {
    if !root.exists() {
        return;
    }
    for e in walkdir::WalkDir::new(root)
        .follow_links(false)
        .into_iter()
        .filter_map(|e| e.ok())
    {
        if !e.file_type().is_file() {
            continue;
        }
        let p = e.path();
        if let Some(x) = ext {
            if p.extension().and_then(|s| s.to_str()) != Some(x) {
                continue;
            }
        }
        out.push(Target {
            path: p.to_path_buf(),
            kind,
            group,
        });
    }
}

fn file(path: PathBuf, group: &'static str, kind: Kind, out: &mut Vec<Target>) {
    if path.is_file() {
        out.push(Target { path, kind, group });
    }
}

pub fn targets() -> Vec<Target> {
    let h = home();
    let mut t = Vec::new();
    let histfile = std::env::var("HISTFILE")
        .map(PathBuf::from)
        .unwrap_or_else(|_| h.join(".zsh_history"));
    file(histfile, "zsh history", Kind::Text, &mut t);
    file(h.join(".bash_history"), "bash history", Kind::Text, &mut t);

    walk(
        &h.join(".claude/projects"),
        "claude transcripts",
        Kind::Jsonl,
        Some("jsonl"),
        &mut t,
    );
    file(
        h.join(".claude/history.jsonl"),
        "claude prompt history",
        Kind::Jsonl,
        &mut t,
    );
    walk(
        &h.join(".claude/paste-cache"),
        "claude paste cache",
        Kind::Text,
        None,
        &mut t,
    );
    walk(
        &h.join(".claude/file-history"),
        "claude file history",
        Kind::Text,
        None,
        &mut t,
    );
    walk(
        &h.join(".claude/shell-snapshots"),
        "claude shell snapshots",
        Kind::Text,
        None,
        &mut t,
    );
    if let Ok(rd) = std::fs::read_dir("/private/tmp") {
        for e in rd.filter_map(|e| e.ok()) {
            if e.file_name().to_string_lossy().starts_with("claude-") {
                walk(&e.path(), "claude scratchpads", Kind::Text, None, &mut t);
            }
        }
    }
    file(
        h.join(".claude/chat-history.db"),
        "claude chat-history db",
        Kind::ReportOnly,
        &mut t,
    );

    walk(
        &h.join(".codex/sessions"),
        "codex transcripts",
        Kind::Jsonl,
        Some("jsonl"),
        &mut t,
    );
    walk(
        &h.join(".codex/archived_sessions"),
        "codex transcripts",
        Kind::Jsonl,
        Some("jsonl"),
        &mut t,
    );
    file(
        h.join(".codex/history.jsonl"),
        "codex prompt history",
        Kind::Jsonl,
        &mut t,
    );
    file(
        h.join(".codex/session_index.jsonl"),
        "codex session index",
        Kind::Jsonl,
        &mut t,
    );
    if let Ok(rd) = std::fs::read_dir(h.join(".codex")) {
        for e in rd.filter_map(|e| e.ok()) {
            let n = e.file_name().to_string_lossy().to_string();
            if n.ends_with(".sqlite") || n.ends_with(".sqlite-wal") {
                t.push(Target {
                    path: e.path(),
                    kind: Kind::ReportOnly,
                    group: "codex metadata db",
                });
            }
        }
    }

    walk(
        &h.join(".pi/agent/sessions"),
        "pi transcripts",
        Kind::Jsonl,
        Some("jsonl"),
        &mut t,
    );
    file(
        h.join(".pi/agent/run-history.jsonl"),
        "pi run history",
        Kind::Jsonl,
        &mut t,
    );

    let cc = h.join(".local/share/crosscheck");
    walk(
        &cc.join("pi-sessions"),
        "crosscheck",
        Kind::Jsonl,
        Some("jsonl"),
        &mut t,
    );
    walk(&cc.join("runs"), "crosscheck", Kind::Text, None, &mut t);
    file(
        cc.join("crosscheck.db"),
        "crosscheck",
        Kind::CrosscheckDb,
        &mut t,
    );
    t
}

fn sessiongrep_index() -> PathBuf {
    home().join(".local/share/sessiongrep/index.db")
}

/// Bytes → String with each byte as one char (Latin-1). Round-trips exactly, so files
/// that aren't valid UTF-8 (zsh metafied history) can be rewritten safely: secrets are ASCII.
fn latin1(bytes: &[u8]) -> String {
    bytes.iter().map(|&b| b as char).collect()
}

fn unlatin1(s: &str) -> Vec<u8> {
    s.chars().map(|c| c as u32 as u8).collect()
}

enum Content {
    /// Text and whether it was valid UTF-8 (else Latin-1 mapped).
    Text(String, bool),
    /// Images and other binary files: out of scope, not reported as skipped.
    Binary,
    TooBig,
}

fn read_text(path: &Path, kind: Kind) -> Result<Content> {
    let limit = if kind == Kind::Jsonl {
        MAX_JSONL
    } else {
        MAX_TEXT
    };
    if std::fs::metadata(path)?.len() > limit {
        return Ok(Content::TooBig);
    }
    let bytes = std::fs::read(path)?;
    if bytes[..bytes.len().min(8192)].contains(&0) {
        return Ok(Content::Binary);
    }
    Ok(match String::from_utf8(bytes) {
        Ok(s) => Content::Text(s, true),
        Err(e) => Content::Text(latin1(e.as_bytes()), false),
    })
}

/// Raw scan of a binary file (SQLite + WAL), in overlapping chunks.
fn scan_raw(path: &Path, m: &Matcher) -> Vec<Hit> {
    let Ok(mut f) = std::fs::File::open(path) else {
        return Vec::new();
    };
    let mut hits = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut carry: Vec<u8> = Vec::new();
    // Offset (in latin1-string bytes) of the start of `carry` within the whole file.
    let mut base = 0usize;
    let mut buf = vec![0u8; 8 << 20];
    loop {
        let n = match f.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => n,
        };
        let mut chunk = std::mem::take(&mut carry);
        chunk.extend_from_slice(&buf[..n]);
        for h in m.find(&latin1(&chunk)) {
            // The overlap is scanned twice; count each hit once.
            if seen.insert((base + h.start, h.label.clone())) {
                hits.push(h);
            }
        }
        let keep_from = chunk.len().saturating_sub(4096);
        base += latin1(&chunk[..keep_from]).len();
        carry = chunk[keep_from..].to_vec();
    }
    hits
}

pub struct Found {
    pub target: Target,
    pub hits: Vec<Hit>,
    pub skipped: Option<String>,
}

pub fn scan(targets: &[Target], m: &Matcher) -> Vec<Found> {
    targets
        .iter()
        .map(|t| {
            let (hits, skipped) = match t.kind {
                Kind::ReportOnly | Kind::CrosscheckDb => {
                    let mut h = scan_raw(&t.path, m);
                    if t.kind == Kind::CrosscheckDb {
                        h.extend(scan_raw(
                            &PathBuf::from(format!("{}-wal", t.path.display())),
                            m,
                        ));
                    }
                    (h, None)
                }
                Kind::Jsonl | Kind::Text => match read_text(&t.path, t.kind) {
                    Ok(Content::Text(s, _)) => (m.find(&s), None),
                    Ok(Content::Binary) => (Vec::new(), None),
                    Ok(Content::TooBig) => (Vec::new(), Some("too big".to_string())),
                    Err(e) => (Vec::new(), Some(format!("unreadable: {e}"))),
                },
            };
            Found {
                target: t.clone(),
                hits,
                skipped,
            }
        })
        .collect()
}

pub fn report(found: &[Found], verbose: bool) -> String {
    let mut out = Vec::new();
    // label → (hits, files, groups)
    let mut by_label: BTreeMap<String, (usize, BTreeSet<PathBuf>, BTreeSet<&str>, bool)> =
        BTreeMap::new();
    let mut by_group: BTreeMap<&str, (usize, usize)> = BTreeMap::new();
    for f in found {
        if f.hits.is_empty() {
            continue;
        }
        let g = by_group.entry(f.target.group).or_default();
        g.0 += f.hits.len();
        g.1 += 1;
        for h in &f.hits {
            let e = by_label.entry(h.label.clone()).or_default();
            e.0 += 1;
            e.1.insert(f.target.path.clone());
            e.2.insert(f.target.group);
            e.3 = h.name.is_some();
        }
    }
    let line = |label: &str, v: &(usize, BTreeSet<PathBuf>, BTreeSet<&str>, bool)| {
        let groups: Vec<&str> = v.2.iter().copied().collect();
        format!(
            "  {label} — {} hit{} in {} file{} ({})",
            v.0,
            if v.0 == 1 { "" } else { "s" },
            v.1.len(),
            if v.1.len() == 1 { "" } else { "s" },
            groups.join(", ")
        )
    };
    let stored: Vec<_> = by_label.iter().filter(|(_, v)| v.3).collect();
    let mut unknown: Vec<_> = by_label.iter().filter(|(_, v)| !v.3).collect();
    unknown.sort_by(|a, b| b.1 .0.cmp(&a.1 .0));
    if stored.is_empty() && unknown.is_empty() {
        out.push("No secret-shaped strings found in the places peekaboo checks.".into());
    }
    if !stored.is_empty() {
        out.push("Stored secrets found (rotate these):".into());
        out.extend(stored.iter().map(|(l, v)| line(l, v)));
    }
    if !unknown.is_empty() {
        out.push(format!(
            "Secret-shaped strings ({} distinct; some may be false positives):",
            unknown.len()
        ));
        let show = if verbose {
            unknown.len()
        } else {
            unknown.len().min(15)
        };
        out.extend(unknown.iter().take(show).map(|(l, v)| line(l, v)));
        if show < unknown.len() {
            out.push(format!("  … {} more (--verbose)", unknown.len() - show));
        }
    }
    out.push("Where:".into());
    for (g, (hits, files)) in &by_group {
        out.push(format!(
            "  {g}: {hits} hits in {files} file{}",
            if *files == 1 { "" } else { "s" }
        ));
    }
    let report_only: usize = found
        .iter()
        .filter(|f| f.target.kind == Kind::ReportOnly)
        .map(|f| f.hits.len())
        .sum();
    if report_only > 0 {
        out.push(format!("Not rewritten by --apply (other tools' databases): {report_only} hits — rotation is the only fix there."));
    }
    let skipped: Vec<&Found> = found.iter().filter(|f| f.skipped.is_some()).collect();
    if !skipped.is_empty() {
        out.push(format!(
            "Skipped {} file(s) (too big or unreadable){}",
            skipped.len(),
            if verbose { ":" } else { "; --verbose to list" }
        ));
        if verbose {
            for f in skipped {
                out.push(format!(
                    "  {} — {}",
                    f.target.path.display(),
                    f.skipped.as_deref().unwrap_or("")
                ));
            }
        }
    }
    if verbose {
        out.push("Files:".into());
        for f in found.iter().filter(|f| !f.hits.is_empty()) {
            out.push(format!("  {} ({})", f.target.path.display(), f.hits.len()));
        }
    }
    out.join("\n")
}

// ---------- apply ----------

pub struct Applied {
    pub rewritten: Vec<(PathBuf, usize)>,
    pub unresolved: Vec<(PathBuf, String)>,
    pub skipped: Vec<(PathBuf, String)>,
}

fn backup(root: &Path, path: &Path) -> Result<()> {
    let rel = path.strip_prefix("/").unwrap_or(path);
    let dst = root.join(rel);
    std::fs::create_dir_all(dst.parent().context("backup path")?)?;
    std::fs::copy(path, &dst)?;
    vault::set_private(&dst)?;
    Ok(())
}

/// Temp file + rename, keeping permissions and mtime.
fn write_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    let meta = std::fs::metadata(path)?;
    let mtime = filetime::FileTime::from_last_modification_time(&meta);
    let tmp = path.with_file_name(format!(
        ".peekaboo-tmp-{}",
        path.file_name().and_then(|s| s.to_str()).unwrap_or("f")
    ));
    {
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    std::fs::set_permissions(&tmp, meta.permissions())?;
    std::fs::rename(&tmp, path)?;
    filetime::set_file_mtime(path, mtime)?;
    Ok(())
}

fn secretish_key(k: &str) -> bool {
    let k = k.to_ascii_lowercase();
    [
        "api_key", "apikey", "api-key", "secret", "token", "password", "passwd",
    ]
    .iter()
    .any(|x| k.contains(x))
        && !k.contains("tokens") // usage counters like input_tokens
}

/// Redact strings inside a JSON value. Values under secret-named keys are redacted too,
/// since a raw-line match like `"token": "…"` spans the key and the value.
fn redact_json(v: &mut Value, m: &Matcher, under_secret_key: bool) -> usize {
    match v {
        Value::String(s) => {
            let (out, hits) = m.redact(s);
            let mut n = hits.len();
            let mut out = out;
            if n == 0
                && under_secret_key
                && s.len() >= 20
                && s.chars().any(|c| c.is_ascii_digit())
                && s.chars().any(|c| c.is_ascii_alphabetic())
                && !s.contains(' ')
            {
                out = "[peekaboo:redacted]".into();
                n = 1;
            }
            if n > 0 {
                *s = out;
            }
            n
        }
        Value::Array(a) => a.iter_mut().map(|x| redact_json(x, m, false)).sum(),
        Value::Object(o) => o
            .iter_mut()
            .map(|(k, x)| redact_json(x, m, secretish_key(k)))
            .sum(),
        _ => 0,
    }
}

fn apply_jsonl(text: &str, m: &Matcher) -> (String, usize, usize) {
    let mut out = String::with_capacity(text.len());
    let (mut replaced, mut unresolved) = (0, 0);
    for line in text.split_inclusive('\n') {
        let body = line.trim_end_matches(['\n', '\r']);
        let ending = &line[body.len()..];
        if m.find(body).is_empty() {
            out.push_str(line);
            continue;
        }
        let new_body = match serde_json::from_str::<Value>(body) {
            Ok(mut v) => {
                replaced += redact_json(&mut v, m, false);
                serde_json::to_string(&v).unwrap_or_else(|_| body.to_string())
            }
            Err(_) => {
                let (s, hits) = m.redact(body);
                replaced += hits.len();
                s
            }
        };
        unresolved += m.find(&new_body).len();
        out.push_str(&new_body);
        out.push_str(ending);
    }
    (out, replaced, unresolved)
}

fn apply_crosscheck_db(path: &Path, m: &Matcher) -> Result<usize> {
    let conn = rusqlite::Connection::open(path)?;
    let mut n = 0;
    for (table, cols) in [
        ("messages", &["content"][..]),
        (
            "findings",
            &["title", "failure", "evidence", "fix", "status_note"][..],
        ),
        ("runs", &["summary"][..]),
    ] {
        for col in cols {
            let rows: Vec<(i64, String)> = {
                let mut stmt = match conn.prepare(&format!(
                    "select rowid, {col} from {table} where {col} is not null"
                )) {
                    Ok(s) => s,
                    Err(_) => continue, // table missing in this version
                };
                let rows = stmt
                    .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
                    .filter_map(|r| r.ok())
                    .collect();
                rows
            };
            for (id, text) in rows {
                let (out, hits) = m.redact(&text);
                if !hits.is_empty() {
                    conn.execute(
                        &format!("update {table} set {col} = ?1 where rowid = ?2"),
                        rusqlite::params![out, id],
                    )?;
                    n += hits.len();
                }
            }
        }
    }
    conn.execute_batch("pragma wal_checkpoint(TRUNCATE); vacuum;")?;
    Ok(n)
}

pub fn apply(targets: &[Target], m: &Matcher, backup_root: &Path) -> Applied {
    let mut a = Applied {
        rewritten: Vec::new(),
        unresolved: Vec::new(),
        skipped: Vec::new(),
    };
    for t in targets {
        let res: Result<Option<(usize, usize)>> = (|| match t.kind {
            Kind::ReportOnly => Ok(None),
            Kind::CrosscheckDb => {
                let pre = scan_raw(&t.path, m).len();
                if pre == 0 {
                    return Ok(None);
                }
                backup(backup_root, &t.path)?;
                let n = apply_crosscheck_db(&t.path, m)?;
                Ok(Some((n, scan_raw(&t.path, m).len())))
            }
            Kind::Jsonl | Kind::Text => {
                let (text, utf8) = match read_text(&t.path, t.kind)? {
                    Content::Text(s, u) => (s, u),
                    Content::Binary => return Ok(None),
                    Content::TooBig => bail!("too big"),
                };
                if m.find(&text).is_empty() {
                    return Ok(None);
                }
                let (new, n, left) = if t.kind == Kind::Jsonl && utf8 {
                    apply_jsonl(&text, m)
                } else {
                    let (s, hits) = m.redact(&text);
                    let left = m.find(&s).len();
                    (s, hits.len(), left)
                };
                backup(backup_root, &t.path)?;
                let bytes = if utf8 {
                    new.into_bytes()
                } else {
                    unlatin1(&new)
                };
                write_atomic(&t.path, &bytes)?;
                Ok(Some((n, left)))
            }
        })();
        match res {
            Ok(Some((n, left))) => {
                a.rewritten.push((t.path.clone(), n));
                if left > 0 {
                    a.unresolved
                        .push((t.path.clone(), format!("{left} match(es) left")));
                }
            }
            Ok(None) => {}
            Err(e) => a.skipped.push((t.path.clone(), format!("{e:#}"))),
        }
    }
    a
}

/// sessiongrep's index is a disposable cache: delete it and rebuild, rather than
/// DELETE rows (which leaves text in free pages).
fn rebuild_sessiongrep(m: &Matcher) -> Option<String> {
    let db = sessiongrep_index();
    if !db.exists() {
        return None;
    }
    for suffix in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{}{suffix}", db.display()));
    }
    let ok = Command::new("sessiongrep")
        .arg("reindex")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);
    if !ok {
        return Some(
            "sessiongrep index deleted; rebuild failed — run `sessiongrep reindex`".into(),
        );
    }
    let left =
        scan_raw(&db, m).len() + scan_raw(&PathBuf::from(format!("{}-wal", db.display())), m).len();
    Some(if left == 0 {
        "sessiongrep index deleted and rebuilt; no matches found in it now".into()
    } else {
        format!("sessiongrep index rebuilt, but {left} match(es) came back (likely from Codex's own metadata, which peekaboo doesn't rewrite)")
    })
}

pub fn purge_old_backups() {
    let dir = vault::data_dir().join("backups");
    let Ok(rd) = std::fs::read_dir(&dir) else {
        return;
    };
    let cutoff = std::time::SystemTime::now() - std::time::Duration::from_secs(24 * 3600);
    for e in rd.filter_map(|e| e.ok()) {
        let old = e
            .metadata()
            .and_then(|m| m.modified())
            .map(|t| t < cutoff)
            .unwrap_or(false);
        if old {
            let _ = std::fs::remove_dir_all(e.path());
        }
    }
}

pub fn run(apply_now: bool, only: &[PathBuf], verbose: bool) -> Result<String> {
    let m = Matcher::new(&vault::all(), true);
    let targets: Vec<Target> = if only.is_empty() {
        targets()
    } else {
        only.iter()
            .map(|p| {
                let p = std::fs::canonicalize(p)
                    .with_context(|| format!("no such file {}", p.display()))?;
                let kind = if p.extension().and_then(|s| s.to_str()) == Some("jsonl") {
                    Kind::Jsonl
                } else {
                    Kind::Text
                };
                Ok(Target {
                    path: p,
                    kind,
                    group: "selected files",
                })
            })
            .collect::<Result<_>>()?
    };

    if !apply_now {
        let found = scan(&targets, &m);
        let mut out = vec![
            format!(
                "peekaboo scan · {}",
                chrono::Local::now().format("%Y-%m-%d %H:%M")
            ),
            report(&found, verbose),
        ];
        let sg = sessiongrep_index();
        if only.is_empty() && sg.exists() {
            let n = scan_raw(&sg, &m).len();
            out.push(format!(
                "sessiongrep index: {n} hits — deleted and rebuilt on --apply."
            ));
        }
        out.push("Next: rotate the keys above, close every Claude/Codex/Pi session and other terminals, then run `peekaboo scrub --apply`.".into());
        return Ok(out.join("\n"));
    }

    if only.is_empty() {
        let w = procs::writers();
        if !w.is_empty() {
            let list: Vec<String> = w
                .iter()
                .map(|p| {
                    format!(
                        "  {} (pid {}): {}",
                        p.what,
                        p.pid,
                        p.args.chars().take(80).collect::<String>()
                    )
                })
                .collect();
            bail!(
                "these may write to files peekaboo would rewrite; close them first (or run from a fresh terminal with nothing else open):\n{}",
                list.join("\n")
            );
        }
    }
    let ts = chrono::Local::now().format("%Y%m%d-%H%M%S").to_string();
    let backup_root = vault::data_dir().join("backups").join(&ts);
    std::fs::create_dir_all(&backup_root)?;
    vault::set_private(&vault::data_dir().join("backups"))?;
    vault::set_private(&backup_root)?;

    let a = apply(&targets, &m, &backup_root);
    let total: usize = a.rewritten.iter().map(|(_, n)| n).sum();
    let mut out = vec![format!(
        "Rewrote {} file(s), {total} secret(s) replaced.",
        a.rewritten.len()
    )];
    if verbose {
        for (p, n) in &a.rewritten {
            out.push(format!("  {} ({n})", p.display()));
        }
    }
    if !a.unresolved.is_empty() {
        out.push(format!("Unresolved in {} file(s):", a.unresolved.len()));
        for (p, why) in &a.unresolved {
            out.push(format!("  {} — {why}", p.display()));
        }
    }
    if !a.skipped.is_empty() {
        out.push(format!("Skipped {} file(s):", a.skipped.len()));
        for (p, why) in &a.skipped {
            out.push(format!("  {} — {why}", p.display()));
        }
    }
    if only.is_empty() {
        if let Some(s) = rebuild_sessiongrep(&m) {
            out.push(s);
        }
        let report_only: usize = scan(
            &targets
                .iter()
                .filter(|t| t.kind == Kind::ReportOnly)
                .cloned()
                .collect::<Vec<_>>(),
            &m,
        )
        .iter()
        .map(|f| f.hits.len())
        .sum();
        if report_only > 0 {
            out.push(format!("Still present in other tools' databases (not rewritten): {report_only} hits. Rotating those keys is the fix."));
        }
    }
    out.push(format!(
        "Backups (plaintext, 0700): {} — deleted on the first peekaboo run after 24 hours.",
        backup_root.display()
    ));
    Ok(out.join("\n"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jsonl_rewrite_is_field_aware_and_keeps_other_lines() {
        let m = Matcher::new(&[("es".into(), "ZmFrZS1rZXktZm9yLXRl0123".into())], true);
        let text = concat!(
            "{\"type\":\"user\",\"message\":{\"content\":\"key is ZmFrZS1rZXktZm9yLXRl0123\"}}\n",
            "{\"type\":\"assistant\",\"text\":\"nothing here\"}\n",
            "{\"tool\":{\"token\":\"abc123def456ghi789jkl0\"}}\n"
        );
        let (out, n, left) = apply_jsonl(text, &m);
        assert_eq!(n, 2);
        assert_eq!(left, 0);
        let lines: Vec<&str> = out.lines().collect();
        assert!(lines[0].contains("[peekaboo:es]"));
        assert_eq!(
            lines[1],
            "{\"type\":\"assistant\",\"text\":\"nothing here\"}"
        );
        assert!(lines[2].contains("[peekaboo:redacted]"));
        for l in lines {
            serde_json::from_str::<Value>(l).unwrap();
        }
    }

    #[test]
    fn latin1_round_trips_non_utf8() {
        let bytes = b": 1700000000:0;echo \x83\xa1 export X_KEY=abcd1234efgh5678\n".to_vec();
        let s = latin1(&bytes);
        assert_eq!(unlatin1(&s), bytes);
        let m = Matcher::new(&[], true);
        let (red, hits) = m.redact(&s);
        assert_eq!(hits.len(), 1);
        let back = unlatin1(&red);
        assert!(back.starts_with(b": 1700000000:0;echo \x83\xa1 export X_KEY=[peekaboo:redacted]"));
    }

    #[test]
    fn apply_rewrites_files_with_backup_and_mtime() {
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("t.jsonl");
        std::fs::write(&f, "{\"a\":\"sk-proj-abc123def456ghi789jkl0\"}\n").unwrap();
        let old = filetime::FileTime::from_unix_time(1_700_000_000, 0);
        filetime::set_file_mtime(&f, old).unwrap();
        let m = Matcher::new(&[], true);
        let backups = dir.path().join("b");
        let a = apply(
            &[Target {
                path: f.clone(),
                kind: Kind::Jsonl,
                group: "t",
            }],
            &m,
            &backups,
        );
        assert_eq!(a.rewritten.len(), 1);
        assert!(std::fs::read_to_string(&f)
            .unwrap()
            .contains("[peekaboo:redacted]"));
        assert_eq!(
            filetime::FileTime::from_last_modification_time(&std::fs::metadata(&f).unwrap()),
            old
        );
        let b = backups.join(f.strip_prefix("/").unwrap());
        assert!(std::fs::read_to_string(b).unwrap().contains("sk-proj-"));
    }
}
