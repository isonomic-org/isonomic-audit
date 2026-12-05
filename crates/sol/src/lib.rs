// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Solidity static analysis (spec 5.10): C2's linter, copied at its pin
//! into `linter/` and `sol/`, on C1's front end.

#![allow(elided_lifetimes_in_paths)]

pub mod analyzer;
pub mod chains;
pub mod declared;
pub mod entry_points;
pub mod host;
// Copied source keeps its own formatting (xtask/c2/vendor.py).
#[rustfmt::skip]
pub mod linter;
pub mod project;
pub mod run;
#[rustfmt::skip]
#[allow(clippy::crate_in_macro_def)]
pub mod sol;
pub mod syntax_lints;
pub mod worker;
