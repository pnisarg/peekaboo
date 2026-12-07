//! Processes that may write to the files scrub rewrites.

use std::collections::HashSet;
use std::path::Path;
use std::process::Command;

#[derive(Debug, Clone)]
pub struct Proc {
    pub pid: u32,
    pub what: String,
    pub args: String,
}

/// Running agents, sessiongrep/crosscheck, and other interactive shells (which rewrite
/// history on exit). Our own ancestors are excluded.
pub fn writers() -> Vec<Proc> {
    let Ok(out) = Command::new("/bin/ps")
        .args(["-axww", "-o", "pid=,ppid=,args="])
        .output()
    else {
        return Vec::new();
    };
    let text = String::from_utf8_lossy(&out.stdout);
    let rows: Vec<(u32, u32, String)> = text
        .lines()
        .filter_map(|l| {
            let mut it = l.split_whitespace();
            let pid = it.next()?.parse().ok()?;
            let ppid = it.next()?.parse().ok()?;
            Some((pid, ppid, it.collect::<Vec<_>>().join(" ")))
        })
        .collect();
    let me = std::process::id();
    let mut ancestors = HashSet::from([me]);
    let mut cur = me;
    for _ in 0..64 {
        match rows.iter().find(|(p, _, _)| *p == cur) {
            Some((_, pp, _)) if *pp > 1 => {
                ancestors.insert(*pp);
                cur = *pp;
            }
            _ => break,
        }
    }
    rows.into_iter()
        .filter(|(pid, _, _)| !ancestors.contains(pid))
        .filter_map(|(pid, _, args)| {
            classify(&args).map(|what| Proc {
                pid,
                what: what.into(),
                args,
            })
        })
        .collect()
}

pub fn classify(args: &str) -> Option<&'static str> {
    let argv0 = args.split_whitespace().next().unwrap_or("");
    let base = Path::new(argv0)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    if base == "claude"
        || argv0.contains("/claude/versions/")
        || args.contains("@anthropic-ai/claude-code")
    {
        Some("claude")
    } else if base == "codex" || args.contains("@openai/codex") {
        Some("codex")
    } else if base == "pi" || args.contains("pi-coding-agent") {
        Some("pi")
    } else if base == "sessiongrep" || base == "sessiongrep-mcp" {
        Some("sessiongrep")
    } else if base == "crosscheck" {
        Some("crosscheck")
    } else if base == "-zsh"
        || ((base == "zsh" || base == "-zsh")
            && (args.contains(" -i") || args.contains(" -l") || args.trim() == argv0))
    {
        Some("zsh (interactive)")
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies() {
        assert_eq!(
            classify("/Users/n/.local/share/claude/versions/2.1.322 --session-id x"),
            Some("claude")
        );
        assert_eq!(classify("-zsh"), Some("zsh (interactive)"));
        assert_eq!(classify("/bin/zsh -c source snapshot && git status"), None);
        assert_eq!(
            classify("/Users/n/.cargo/bin/sessiongrep-mcp"),
            Some("sessiongrep")
        );
        assert_eq!(classify("/usr/bin/vim notes.md"), None);
    }
}
