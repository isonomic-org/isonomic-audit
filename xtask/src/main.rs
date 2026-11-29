// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Repository tasks. Run with `cargo xtask <command>`.
//!
//! - `deps`: every crate depends only on the allow-list (docs/dependencies.md).
//! - `sizes`: every source and document file stays under 20 KB.
//! - `r1-data <R1 checkout> [--full]`: rebuilds the R1 data fixtures (docs/parity.md).
//! - `scan-vectors <R1 checkout> [--extra=<dir>]...`: rebuilds the whole-scan
//!   fixtures and vectors (docs/parity.md).
//! - `prompts <R1 checkout>`: re-extracts R1's prompt data and the prompt
//!   samples (docs/parity.md).
//! - `repair-vectors <R1 checkout>`: rebuilds the JSON repair parity vectors.
//! - `parity-sol [--c2=<C2 checkout>] [--c3=<C3 checkout>] [--toolchain=<name>]
//!   [--check]`: runs the Solidity references over the fixture corpus
//!   (docs/parity.md). Local only.

mod checks;
mod paritysol;
mod prompts;
mod r1data;
mod scanvec;

use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let result = match args.first().map(String::as_str) {
        Some("deps") => checks::deps(),
        Some("sizes") => checks::sizes(),
        Some("ci") => checks::ci(),
        Some("r1-data") => r1data::run(&args[1..]),
        Some("scan-vectors") => scanvec::run(&args[1..]),
        Some("prompts") => prompts::run(&args[1..]),
        Some("repair-vectors") => prompts::repair_vectors(&args[1..]),
        Some("report-samples") => prompts::report_samples(&args[1..]),
        Some("parity-sol") => paritysol::run(&args[1..]),
        _ => Err("usage: cargo xtask <deps|sizes|ci|r1-data|scan-vectors|prompts|repair-vectors|report-samples|parity-sol>"
            .to_owned()),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(problems) => {
            eprintln!("{problems}");
            ExitCode::FAILURE
        }
    }
}
