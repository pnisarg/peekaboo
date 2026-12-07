//! What counts as a secret: stored values (exact, plus base64 / URL-encoded forms) and
//! secret-shaped strings found by pattern.

use std::sync::OnceLock;

use aho_corasick::{AhoCorasick, MatchKind};
use base64::Engine;
use regex::Regex;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hit {
    /// Byte range of the secret itself (not the surrounding `export X=` etc.).
    pub start: usize,
    pub end: usize,
    /// "stored" or the pattern kind, e.g. "openai/litellm key".
    pub kind: &'static str,
    /// Stored secret name, when it's a known value.
    pub name: Option<String>,
    /// Safe label for reports: name, or kind + last 4 characters.
    pub label: String,
}

impl Hit {
    pub fn replacement(&self) -> String {
        match &self.name {
            Some(n) => format!("[peekaboo:{n}]"),
            None => "[peekaboo:redacted]".into(),
        }
    }
}

struct Pattern {
    kind: &'static str,
    re: Regex,
    /// Capture group holding the secret (0 = whole match).
    group: usize,
    /// Require letters and digits in the secret (cuts false positives on generic patterns).
    mixed: bool,
}

fn patterns() -> &'static [Pattern] {
    static P: OnceLock<Vec<Pattern>> = OnceLock::new();
    P.get_or_init(|| {
        let p = |kind, re: &str, group, mixed| Pattern { kind, re: Regex::new(re).expect("valid regex"), group, mixed };
        vec![
            p("private key", r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----", 0, false),
            p("anthropic key", r"sk-ant-[A-Za-z0-9_-]{20,}", 0, false),
            p("openai/litellm key", r"\bsk-[A-Za-z0-9_-]{20,}", 0, true),
            p("github token", r"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,})", 0, false),
            p("slack token", r"\bxox[abprs]-[A-Za-z0-9-]{10,}", 0, false),
            p("aws access key", r"\bAKIA[0-9A-Z]{16}\b", 0, false),
            p("aws secret key", r"(?i)aws_secret_access_key\s*[=:]\s*[\x22']?([A-Za-z0-9/+=]{40})", 1, false),
            p("tailscale key", r"\btskey-[A-Za-z0-9-]{20,}", 0, false),
            p("google api key", r"\bAIza[0-9A-Za-z_-]{35}\b", 0, false),
            p("jwt", r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}", 0, false),
            p("azure storage key", r"AccountKey=([A-Za-z0-9+/=]{60,})", 1, false),
            p("auth header", r"\b(?:ApiKey|Bearer|Basic)\s+([A-Za-z0-9._~+/=-]{24,})", 1, true),
            p("url password", r"\b[a-z][a-z0-9+.-]*://[^/\s:@\x22']+:([^/\s:@\x22']{8,})@", 1, true),
            p(
                "exported secret",
                r"export\s+[A-Za-z0-9_]*(?i:key|token|secret|password|passwd|pwd)[A-Za-z0-9_]*=[\x22']?([^\s\x22'$\\]{12,})",
                1,
                true,
            ),
            p(
                "secret assignment",
                r#"(?i)["']?[a-z0-9_]*(?:api[_-]?key|secret|token|password|passwd)["']?\s*[:=]\s*["']([^"'\s]{20,})["']"#,
                1,
                true,
            ),
        ]
    })
}

/// Template values like `${PASSWORD}`, `<token>`, `your-key-here`.
fn placeholder(s: &str) -> bool {
    let l = s.to_ascii_lowercase();
    s.contains(['$', '{', '}', '<', '>', '*', '\\'])
        || s.contains("...")
        || s.contains('…')
        || [
            "example",
            "placeholder",
            "changeme",
            "your_",
            "your-",
            "xxxx",
            "redacted",
            "dummy",
        ]
        .iter()
        .any(|w| l.contains(w))
}

/// Known look-alikes, e.g. SSH key types `sk-ssh-ed25519-cert-v01`.
fn not_a_key(kind: &str, s: &str) -> bool {
    (kind == "openai/litellm key" && (s.starts_with("sk-ssh-") || s.starts_with("sk-ecdsa-")))
        || (kind == "aws access key" && s.ends_with("EXAMPLE"))
}

fn mixed(s: &str) -> bool {
    s.chars().any(|c| c.is_ascii_digit()) && s.chars().any(|c| c.is_ascii_alphabetic())
}

fn tail(s: &str) -> String {
    let chars: Vec<char> = s.chars().collect();
    chars[chars.len().saturating_sub(4)..].iter().collect()
}

/// Forms of a stored value worth catching in output.
pub fn variants(value: &str) -> Vec<String> {
    let b = value.as_bytes();
    let mut v = vec![
        value.to_string(),
        base64::engine::general_purpose::STANDARD.encode(b),
        base64::engine::general_purpose::STANDARD_NO_PAD.encode(b),
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b),
        percent_encode(value),
    ];
    v.sort();
    v.dedup();
    v.retain(|s| s.len() >= 6);
    v
}

fn percent_encode(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                (b as char).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect()
}

/// Matches stored values and patterns in text.
pub struct Matcher {
    known: Option<AhoCorasick>,
    /// Pattern index → stored name.
    known_names: Vec<String>,
    pub use_patterns: bool,
}

impl Matcher {
    pub fn new(secrets: &[(String, String)], use_patterns: bool) -> Self {
        let mut pats = Vec::new();
        let mut names = Vec::new();
        for (name, value) in secrets {
            if value.len() < 6 {
                continue; // too short to match safely
            }
            for v in variants(value) {
                pats.push(v);
                names.push(name.clone());
            }
        }
        let known = (!pats.is_empty()).then(|| {
            AhoCorasick::builder()
                .match_kind(MatchKind::LeftmostLongest)
                .build(&pats)
                .expect("valid patterns")
        });
        Self {
            known,
            known_names: names,
            use_patterns,
        }
    }

    pub fn has_known(&self) -> bool {
        self.known.is_some()
    }

    /// Non-overlapping hits, stored values first.
    pub fn find(&self, text: &str) -> Vec<Hit> {
        let mut hits: Vec<Hit> = Vec::new();
        if let Some(ac) = &self.known {
            for m in ac.find_iter(text) {
                let name = self.known_names[m.pattern().as_usize()].clone();
                hits.push(Hit {
                    start: m.start(),
                    end: m.end(),
                    kind: "stored",
                    label: name.clone(),
                    name: Some(name),
                });
            }
        }
        if self.use_patterns {
            for p in patterns() {
                for c in p.re.captures_iter(text) {
                    let Some(g) = c.get(p.group) else { continue };
                    let s = g.as_str();
                    if p.mixed && !mixed(s) {
                        continue;
                    }
                    if s.contains("[peekaboo:")
                        || (p.mixed && placeholder(s))
                        || not_a_key(p.kind, s)
                    {
                        continue;
                    }
                    if hits.iter().any(|h| g.start() < h.end && h.start < g.end()) {
                        continue;
                    }
                    hits.push(Hit {
                        start: g.start(),
                        end: g.end(),
                        kind: p.kind,
                        name: None,
                        label: format!("{} …{}", p.kind, tail(s)),
                    });
                }
            }
        }
        hits.sort_by_key(|h| h.start);
        hits
    }

    pub fn redact(&self, text: &str) -> (String, Vec<Hit>) {
        let hits = self.find(text);
        if hits.is_empty() {
            return (text.to_string(), hits);
        }
        let mut out = String::with_capacity(text.len());
        let mut last = 0;
        for h in &hits {
            out.push_str(&text[last..h.start]);
            out.push_str(&h.replacement());
            last = h.end;
        }
        out.push_str(&text[last..]);
        (out, hits)
    }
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
    fn finds_stored_values_and_their_encodings() {
        let m = m();
        let b64 = base64::engine::general_purpose::STANDARD.encode("ZmFrZS1rZXktZm9yLXRl0123");
        let (out, hits) = m.redact(&format!("key=ZmFrZS1rZXktZm9yLXRl0123 and {b64}"));
        assert_eq!(hits.len(), 2);
        assert_eq!(out, "key=[peekaboo:es-prod] and [peekaboo:es-prod]");
    }

    #[test]
    fn finds_patterns_without_eating_context() {
        let m = Matcher::new(&[], true);
        let (out, _) = m.redact("export ROUTER_ELASTIC_KEY=abcd1234efgh5678ijkl && echo hi");
        assert_eq!(
            out,
            "export ROUTER_ELASTIC_KEY=[peekaboo:redacted] && echo hi"
        );
        let (out, _) =
            m.redact(r#"curl -H "Authorization: ApiKey QWxhZGRpbjpvcGVuIHNlc2FtZTEyMzQ1Ng==" x"#);
        assert!(out.contains("ApiKey [peekaboo:redacted]"));
        let (out, hits) = m
            .redact("token sk-ant-api03-abcdefghijklmnopqrstuv and sk-proj-abc123def456ghi789jkl0");
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[0].kind, "anthropic key");
        assert!(!out.contains("sk-"));
    }

    #[test]
    fn ignores_ordinary_text() {
        let m = Matcher::new(&[], true);
        for s in [
            "task-runner-for-the-regression-benchmark",
            "Bearer $TOKEN",
            "export PATH=/usr/local/bin:/usr/bin:/bin",
            "\"input_tokens\": 12345",
            "commit 6f692838b303977074ed29dff439d45797059e56",
            "Authorization: Bearer <your-token-here>",
            "postgres://user:${PASSWORD}@db:5432/app",
            "postgresql://app:password@localhost/app",
            "sk-ssh-ed25519-cert-v01@openssh.com",
            "export OPENAI_API_KEY=your-key-here-1234",
        ] {
            assert!(m.find(s).is_empty(), "false positive on {s}");
        }
    }

    #[test]
    fn labels_use_last_four_only() {
        let m = Matcher::new(&[], true);
        let h = &m.find("ghp_abcdefghijklmnopqrstuvwxyz0123456789")[0];
        assert_eq!(h.label, "github token …6789");
    }
}
