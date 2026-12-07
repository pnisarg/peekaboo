//! `peekaboo run --env VAR=name -- 'cmd'`: the value goes only into the child's
//! environment, and its output is redacted on the way out.

use std::process::{Command, Stdio};

use anyhow::{bail, Context, Result};

use crate::redact::{pump, Redactions};
use crate::vault;

/// `VAR=name` or bare `name` (VAR defaults to NAME in upper snake case).
pub fn parse_env(spec: &str) -> Result<(String, String)> {
    let (var, name) = match spec.split_once('=') {
        Some((v, n)) => (v.to_string(), n.to_string()),
        None => (vault::default_env_var(spec), spec.to_string()),
    };
    let valid_var = !var.is_empty()
        && !var.starts_with(|c: char| c.is_ascii_digit())
        && var.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
    if !valid_var {
        bail!("bad variable name '{var}' in --env {spec}");
    }
    vault::validate_name(&name)?;
    Ok((var, name))
}

pub fn run(envs: &[String], cmd: &[String]) -> Result<i32> {
    if cmd.is_empty() {
        bail!("nothing to run: peekaboo run --env VAR=name -- 'command using $VAR'");
    }
    let mut vars = Vec::new();
    for spec in envs {
        let (var, name) = parse_env(spec)?;
        vars.push((var, vault::get(&name)?));
    }
    // Redact every stored secret, not just the injected ones.
    let mut secrets = vault::all();
    for (var, value) in &vars {
        if !secrets.iter().any(|(_, v)| v == value) {
            secrets.push((var.to_lowercase(), value.clone()));
        }
    }
    let redactions = Redactions::new(&secrets);

    // One argument = a shell command line, expanded inside the child where the vars exist.
    let mut command = if cmd.len() == 1 {
        let mut c = Command::new("/bin/sh");
        c.arg("-c").arg(&cmd[0]);
        c
    } else {
        let mut c = Command::new(&cmd[0]);
        c.args(&cmd[1..]);
        c
    };
    command
        .envs(vars.iter().map(|(k, v)| (k, v)))
        .stdin(Stdio::inherit())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command
        .spawn()
        .with_context(|| format!("couldn't start {}", cmd[0]))?;
    drop(vars);

    let out = child.stdout.take().context("stdout")?;
    let err = child.stderr.take().context("stderr")?;
    let r2 = redactions.clone();
    let t_out = std::thread::spawn(move || pump(redactions, out, std::io::stdout()));
    let t_err = std::thread::spawn(move || pump(r2, err, std::io::stderr()));
    let status = child.wait()?;
    let _ = t_out.join();
    let _ = t_err.join();

    use std::os::unix::process::ExitStatusExt;
    Ok(status
        .code()
        .unwrap_or_else(|| 128 + status.signal().unwrap_or(1)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_env_specs() {
        assert_eq!(
            parse_env("ES_KEY=es-prod").unwrap(),
            ("ES_KEY".into(), "es-prod".into())
        );
        assert_eq!(
            parse_env("es-prod").unwrap(),
            ("ES_PROD".into(), "es-prod".into())
        );
        assert!(parse_env("1BAD=x").is_err());
    }
}
