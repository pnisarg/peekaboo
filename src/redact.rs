//! Streaming redaction for command output. Holds back just enough bytes that a secret
//! split across reads is still caught.

use std::io::{Read, Write};
use std::sync::mpsc;
use std::time::Duration;

use aho_corasick::{AhoCorasick, MatchKind};

use crate::patterns::variants;

#[derive(Clone)]
pub struct Redactions {
    ac: Option<AhoCorasick>,
    replacements: Vec<Vec<u8>>,
    max_len: usize,
}

impl Redactions {
    pub fn new(secrets: &[(String, String)]) -> Self {
        let mut pats = Vec::new();
        let mut repl = Vec::new();
        for (name, value) in secrets {
            if value.len() < 6 {
                continue;
            }
            for v in variants(value) {
                pats.push(v);
                repl.push(format!("[peekaboo:{name}]").into_bytes());
            }
        }
        let max_len = pats.iter().map(String::len).max().unwrap_or(0);
        let ac = (!pats.is_empty()).then(|| {
            AhoCorasick::builder()
                .match_kind(MatchKind::LeftmostLongest)
                .build(&pats)
                .expect("valid patterns")
        });
        Self {
            ac,
            replacements: repl,
            max_len,
        }
    }

    pub fn stream(&self) -> Stream<'_> {
        Stream {
            r: self,
            held: Vec::new(),
        }
    }
}

pub struct Stream<'a> {
    r: &'a Redactions,
    held: Vec<u8>,
}

impl Stream<'_> {
    /// Feed a chunk; returns the bytes that are safe to emit now.
    pub fn push(&mut self, chunk: &[u8]) -> Vec<u8> {
        self.held.extend_from_slice(chunk);
        let Some(ac) = &self.r.ac else {
            return std::mem::take(&mut self.held);
        };
        // Any secret starting before `safe` fits entirely in the buffer, so it's
        // already visible to the matcher; bytes from `safe` on might begin one.
        let safe = self
            .held
            .len()
            .saturating_sub(self.r.max_len.saturating_sub(1));
        let mut out = Vec::with_capacity(self.held.len());
        let mut last = 0;
        for m in ac.find_iter(&self.held) {
            if m.start() >= safe {
                break;
            }
            out.extend_from_slice(&self.held[last..m.start()]);
            out.extend_from_slice(&self.r.replacements[m.pattern().as_usize()]);
            last = m.end();
        }
        let emit_end = safe.max(last);
        out.extend_from_slice(&self.held[last..emit_end]);
        self.held.drain(..emit_end);
        out
    }

    /// Emit everything still held (end of stream or output went quiet).
    pub fn flush(&mut self) -> Vec<u8> {
        let buf = std::mem::take(&mut self.held);
        let Some(ac) = &self.r.ac else { return buf };
        let mut out = Vec::with_capacity(buf.len());
        let mut last = 0;
        for m in ac.find_iter(&buf) {
            out.extend_from_slice(&buf[last..m.start()]);
            out.extend_from_slice(&self.r.replacements[m.pattern().as_usize()]);
            last = m.end();
        }
        out.extend_from_slice(&buf[last..]);
        out
    }
}

/// Copy `src` to `dst` through redaction. When output goes quiet for a moment the
/// held tail is flushed, so the last line of a long-running command isn't stuck.
pub fn pump(r: Redactions, mut src: impl Read + Send + 'static, mut dst: impl Write) {
    let (tx, rx) = mpsc::channel::<Option<Vec<u8>>>();
    std::thread::spawn(move || {
        let mut buf = [0u8; 16 * 1024];
        loop {
            match src.read(&mut buf) {
                Ok(0) | Err(_) => {
                    let _ = tx.send(None);
                    break;
                }
                Ok(n) => {
                    if tx.send(Some(buf[..n].to_vec())).is_err() {
                        break;
                    }
                }
            }
        }
    });
    let mut s = r.stream();
    loop {
        match rx.recv_timeout(Duration::from_millis(300)) {
            Ok(Some(chunk)) => {
                let _ = dst.write_all(&s.push(&chunk));
                let _ = dst.flush();
            }
            Ok(None) | Err(mpsc::RecvTimeoutError::Disconnected) => {
                let _ = dst.write_all(&s.flush());
                let _ = dst.flush();
                break;
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                let _ = dst.write_all(&s.flush());
                let _ = dst.flush();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &str = "ZmFrZS1rZXktZm9yLXRlaUUwa3M";

    fn run(chunks: &[&[u8]]) -> String {
        let r = Redactions::new(&[("es".into(), SECRET.into())]);
        let mut s = r.stream();
        let mut out = Vec::new();
        for c in chunks {
            out.extend(s.push(c));
        }
        out.extend(s.flush());
        String::from_utf8(out).unwrap()
    }

    #[test]
    fn catches_secret_split_across_chunks() {
        let text = format!("token: {SECRET}\nok\n");
        let bytes = text.as_bytes();
        for cut in 1..bytes.len() {
            let out = run(&[&bytes[..cut], &bytes[cut..]]);
            assert_eq!(out, "token: [peekaboo:es]\nok\n", "cut at {cut}");
        }
    }

    #[test]
    fn catches_base64_form_byte_by_byte() {
        let b64 = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, SECRET);
        let text = format!("x {b64} y");
        let chunks: Vec<&[u8]> = text.as_bytes().chunks(1).collect();
        assert_eq!(run(&chunks), "x [peekaboo:es] y");
    }

    #[test]
    fn passes_through_without_secrets() {
        let r = Redactions::new(&[]);
        let mut s = r.stream();
        assert_eq!(s.push(b"hello"), b"hello");
    }
}
