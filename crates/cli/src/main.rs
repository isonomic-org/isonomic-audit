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
    Process(Box<ProcessArgs>),
    /// Show a project's files, findings and recent runs
    Status {
        /// Project identifier (default: the only project in audit.toml)
        #[arg(long)]
        project_id: Option<String>,
    },
}

#[derive(clap::Args)]
struct ProcessArgs {
    /// Project identifier (default: the only project in audit.toml)
    #[arg(long)]
    project_id: Option<String>,
    /// Resume a specific run
    #[arg(long)]
    run_id: Option<String>,
    /// Model to use (default: defaultModel, else ai.model in audit.toml)
    #[arg(long)]
    model: Option<String>,
    /// Max conversation turns per batch (default: 40)
    #[arg(long)]
    max_turns: Option<u32>,
    /// Reasoning effort: minimal, low, medium, high, or xhigh
    #[arg(long)]
    thinking_level: Option<String>,
    /// Re-investigate files. No value = all files. Pass N as a wave marker: productive analyses are tagged with N, and re-running with the same N skips files already done. Bump N for another pass.
    #[arg(long, num_args = 0..=1, value_name = "N")]
    reinvestigate: Option<Option<String>>,
    /// Max number of files to process
    #[arg(long)]
    limit: Option<usize>,
    /// Batches to process in parallel (default: cores - 1)
    #[arg(long)]
    concurrency: Option<usize>,
    /// Only process files matching this path prefix
    #[arg(long, value_name = "PREFIX")]
    filter: Option<String>,
    /// Files per batch (default: 1)
    #[arg(long)]
    batch_size: Option<usize>,
    /// Override rootPath from project.json
    #[arg(long)]
    root: Option<String>,
    /// JSON file with an array of file paths to process (instead of all pending)
    #[arg(long, value_name = "PATH")]
    manifest: Option<String>,
    /// Only process files that have a candidate with one of these slugs
    #[arg(long, value_name = "CSV")]
    only_slugs: Option<String>,
    /// Skip files whose candidate slugs are all in this set
    #[arg(long, value_name = "CSV")]
    skip_slugs: Option<String>,
    /// Stop once the run has used this many input plus output tokens
    #[arg(long, value_name = "N")]
    max_tokens: Option<u64>,
    /// Stop once the run's reported cost reaches this many US dollars
    #[arg(long, value_name = "USD")]
    max_cost_usd: Option<f64>,
    /// Stop after this long, such as 900, 15m or 2h
    #[arg(long, value_name = "DURATION")]
    max_duration: Option<String>,
    /// Recorded exchanges to answer from (ai.mode = "replay")
    #[arg(long, value_name = "PATH", hide = true)]
    replay: Option<String>,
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
        Command::Process(a) => {
            let a = *a;
            match commands::process::run(commands::process::Options {
                project_id: a.project_id,
                run_id: a.run_id,
                model: a.model,
                max_turns: a.max_turns,
                thinking_level: a.thinking_level,
                reinvestigate: a.reinvestigate,
                limit: a.limit,
                concurrency: a.concurrency,
                filter: a.filter,
                batch_size: a.batch_size,
                root: a.root,
                manifest: a.manifest,
                only_slugs: a.only_slugs,
                skip_slugs: a.skip_slugs,
                max_tokens: a.max_tokens,
                max_cost_usd: a.max_cost_usd,
                max_duration: a.max_duration,
                replay: a.replay,
            }) {
                Ok(0) => Ok(()),
                Ok(code) => return ExitCode::from(code.clamp(1, 255) as u8),
                Err(e) => Err(e),
            }
        }
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{}Error:{} {e:#}", style::RED(), style::RESET());
            ExitCode::FAILURE
        }
    }
}
