// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Repository tasks. Run with `cargo xtask <command>`.
//!
//! - `deps`: every crate depends only on the allow-list (docs/dependencies.md).
//! - `sizes`: every source and document file stays under 20 KB.

mod checks;

use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let result = match args.first().map(String::as_str) {
        Some("deps") => checks::deps(),
        Some("sizes") => checks::sizes(),
        _ => Err("usage: cargo xtask <deps|sizes>".to_owned()),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(problems) => {
            eprintln!("{problems}");
            ExitCode::FAILURE
        }
    }
}
