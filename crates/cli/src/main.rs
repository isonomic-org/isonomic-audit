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
    /// Read the config from this file instead of .isonomic-audit/audit.toml;
    /// relative paths in it resolve as if it were there
    #[arg(long, global = true, value_name = "FILE")]
    config: Option<std::path::PathBuf>,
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
        #[command(flatten)]
        direct: commands::scan_direct::DirectFlags,
    },
    /// Run the investigator over the candidate files and record findings
    Process(Box<commands::process::Options>),
    /// Re-check existing findings for false positives
    Revalidate(Box<commands::revalidate::Options>),
    /// Classify findings by priority (P0/P1/P2/skip): lightweight, no code reading
    Triage(Box<commands::triage::Options>),
    /// Add git history and ownership to files with findings
    Enrich(Box<commands::enrich::Options>),
    /// Generate a markdown and JSON report from the current analysis state
    Report(Box<commands::report::Options>),
    /// Export findings as JSON, a directory of markdown files, or SARIF
    Export(Box<commands::export::Options>),
    /// Findings, cost and token metrics across projects
    Metrics {
        /// Project identifier (omit for all projects)
        #[arg(long)]
        project_id: Option<String>,
        /// Minimum severity to include (default: LOW)
        #[arg(long, value_name = "SEVERITY")]
        min_severity: Option<String>,
    },
    /// Show a project's files, findings and recent runs
    Status {
        /// Project identifier (default: the only project in audit.toml)
        #[arg(long)]
        project_id: Option<String>,
    },
}

fn main() -> ExitCode {
    // One piece of analysis for a scan in progress; not a command.
    match std::env::args().nth(1).as_deref() {
        Some(isonomic_audit_sol::worker::ARGUMENT) => {
            return ExitCode::from(isonomic_audit_sol::worker::serve() as u8);
        }
        Some(isonomic_audit_sol::entry_points::ARGUMENT) => {
            return ExitCode::from(isonomic_audit_sol::entry_points::serve() as u8);
        }
        Some(isonomic_audit_sol::declared::ARGUMENT) => {
            return ExitCode::from(isonomic_audit_sol::declared::serve() as u8);
        }
        Some(isonomic_audit_rs::worker::ARGUMENT) => {
            return ExitCode::from(isonomic_audit_rs::worker::serve() as u8);
        }
        _ => {}
    }
    let cli = Cli::parse();
    let config_given = cli.config.is_some();
    if let Some(file) = cli.config {
        workspace::set_config_file(file);
    }
    let result = match cli.command {
        // init writes the checkout's own audit.toml; it never reads another.
        Command::Init { .. } if config_given => Err(anyhow::anyhow!(
            "--config is not accepted by init, which writes .isonomic-audit/audit.toml itself"
        )),
        Command::Init { target_root, id, force } => {
            commands::init::run(target_root.as_deref(), id.as_deref(), force)
        }
        Command::Scan { project_id, root, matchers, direct } => {
            let (p, r, m) = (project_id.as_deref(), root.as_deref(), matchers.as_deref());
            if direct.sources().is_direct() {
                commands::scan_direct::run(p, r, m, &direct)
            } else if direct.summary_out.is_some() {
                Err(anyhow::anyhow!("--summary-out needs a direct-mode file source"))
            } else {
                commands::scan::run(p, r, m)
            }
        }
        Command::Status { project_id } => commands::status::run(project_id.as_deref()),
        Command::Process(a) => exit(commands::process::run(*a).map(commands::budget::exit_code)),
        Command::Revalidate(a) => {
            exit(commands::revalidate::run(*a).map(commands::budget::exit_code))
        }
        Command::Triage(a) => exit(commands::triage::run(*a)),
        Command::Enrich(a) => commands::enrich::run(*a),
        Command::Report(a) => exit(commands::report::run(*a)),
        Command::Export(a) => commands::export::run(*a),
        Command::Metrics { project_id, min_severity } => {
            commands::metrics::run(project_id.as_deref(), min_severity.as_deref())
        }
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
