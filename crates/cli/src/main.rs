// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The `isonomic-audit` command (port of R1's CLI).

use std::process::ExitCode;

use clap::{Parser, Subcommand};

mod commands;
mod style;
mod workspace;

#[derive(Parser)]
#[command(
    name = "isonomic-audit",
    version,
    about = "Find and investigate security issues in a codebase"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Register a codebase: writes .isonomic-audit/audit.toml and the project's data directory
    Init {
        /// The codebase to audit (default: the current directory)
        target_root: Option<String>,
        /// Override the project id (default: basename of <target-root>)
        #[arg(long)]
        id: Option<String>,
        /// Overwrite an existing project of the same id
        #[arg(long)]
        force: bool,
    },
    /// Run regex matchers across a project to find candidate vulnerability sites
    Scan {
        /// Project identifier (default: the only project in audit.toml; required if there are several)
        #[arg(long)]
        project_id: Option<String>,
        /// Override the project's root (rare: one-off scans against a different checkout)
        #[arg(long)]
        root: Option<String>,
        /// Comma-separated matcher slugs to run (default: all registered matchers)
        #[arg(long)]
        matchers: Option<String>,
    },
    /// Run the investigator over the candidate files and record findings
    Process(Box<commands::process::Options>),
    /// Re-check existing findings for false positives
    Revalidate(Box<commands::revalidate::Options>),
    /// Classify findings by priority (P0/P1/P2/skip): lightweight, no code reading
    Triage(Box<commands::triage::Options>),
    /// Add git history and ownership to files with findings
    Enrich(Box<commands::enrich::Options>),
    /// Show a project's files, findings and recent runs
    Status {
        /// Project identifier (default: the only project in audit.toml)
        #[arg(long)]
        project_id: Option<String>,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let result = match cli.command {
        Command::Init { target_root, id, force } => {
            commands::init::run(target_root.as_deref(), id.as_deref(), force)
        }
        Command::Scan { project_id, root, matchers } => {
            commands::scan::run(project_id.as_deref(), root.as_deref(), matchers.as_deref())
        }
        Command::Status { project_id } => commands::status::run(project_id.as_deref()),
        Command::Process(a) => exit(commands::process::run(*a)),
        Command::Revalidate(a) => exit(commands::revalidate::run(*a)),
        Command::Triage(a) => exit(commands::triage::run(*a)),
        Command::Enrich(a) => commands::enrich::run(*a),
    };
    report(result)
}

/// A command's exit code as the process result.
fn exit(r: anyhow::Result<i32>) -> anyhow::Result<()> {
    match r {
        Ok(0) => Ok(()),
        Ok(code) => std::process::exit(code.clamp(1, 255)),
        Err(e) => Err(e),
    }
}

fn report(result: anyhow::Result<()>) -> ExitCode {
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{}Error:{} {e:#}", style::RED(), style::RESET());
            ExitCode::FAILURE
        }
    }
}
