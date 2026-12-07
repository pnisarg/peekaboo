mod hook;
mod install;
mod patterns;
mod procs;
mod redact;
mod run;
mod scrub;
mod vault;

use std::io::{IsTerminal, Read};
use std::path::PathBuf;

use anyhow::Result;
use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(
    name = "peekaboo",
    version,
    about = "Let agents use secrets without seeing them"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Store a secret: hidden prompt, or pipe it in (`pbpaste | peekaboo add es-prod`)
    Add { name: String },
    /// List stored names (never values)
    Ls,
    /// Delete a stored secret
    Rm { name: String },
    /// Run a command with secrets in its environment; output is redacted.
    /// Example: peekaboo run --env ES_KEY=es-prod -- 'curl -H "Authorization: ApiKey $ES_KEY" …'
    Run {
        /// VAR=name, or just name (VAR becomes NAME in upper snake case)
        #[arg(long = "env", short = 'e', value_name = "VAR=NAME")]
        env: Vec<String>,
        /// One quoted shell command, or a program and its arguments
        #[arg(last = true, required = true)]
        cmd: Vec<String>,
    },
    /// Find secrets that already leaked (dry run), or redact them with --apply
    Scrub {
        /// Rewrite files (needs every agent session and other terminal closed)
        #[arg(long)]
        apply: bool,
        /// Only these files (skips the running-process check; for testing)
        #[arg(long, value_name = "PATH")]
        only: Vec<PathBuf>,
        /// List files and every distinct match
        #[arg(long, short = 'v')]
        verbose: bool,
    },
    /// Hook entry point (called by Claude Code, Codex or the Pi extension)
    Hook { flavor: String },
    /// Add peekaboo's hooks to claude, codex or pi
    Install { target: String },
}

fn read_secret(name: &str) -> Result<String> {
    if std::io::stdin().is_terminal() {
        Ok(rpassword::prompt_password(format!(
            "Value for {name} (hidden): "
        ))?)
    } else {
        let mut s = String::new();
        std::io::stdin().read_to_string(&mut s)?;
        Ok(s)
    }
}

fn main() {
    let cli = Cli::parse();
    if !matches!(cli.cmd, Cmd::Hook { .. }) {
        scrub::purge_old_backups();
    }
    let code = match run(cli) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("peekaboo: {e:#}");
            1
        }
    };
    std::process::exit(code);
}

fn run(cli: Cli) -> Result<i32> {
    match cli.cmd {
        Cmd::Add { name } => {
            vault::validate_name(&name)?;
            let value = read_secret(&name)?;
            let existed = vault::add(&name, &value)?;
            println!(
                "{} {name} in Keychain. Use it with: peekaboo run --env {}={name} -- '… ${} …'",
                if existed { "Updated" } else { "Stored" },
                vault::default_env_var(&name),
                vault::default_env_var(&name)
            );
        }
        Cmd::Ls => {
            let names = vault::names();
            if names.is_empty() {
                println!("No secrets stored. Add one: pbpaste | peekaboo add <name>");
            }
            for e in names {
                println!("{}  (added {})", e.name, e.added_at);
            }
        }
        Cmd::Rm { name } => {
            vault::remove(&name)?;
            println!("Removed {name}");
        }
        Cmd::Run { env, cmd } => return run::run(&env, &cmd),
        Cmd::Scrub {
            apply,
            only,
            verbose,
        } => println!("{}", scrub::run(apply, &only, verbose)?),
        Cmd::Hook { flavor } => {
            // Fail open: a broken hook must never block the user.
            if let Err(e) = hook::run(&flavor) {
                eprintln!("peekaboo hook: {e:#}");
            }
        }
        Cmd::Install { target } => println!("{}", install::install(&target)?),
    }
    Ok(0)
}
