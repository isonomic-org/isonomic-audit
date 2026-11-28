// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Solidity static analysis (spec 5.10): C2's linter, copied at its pin
//! into `linter/` and `sol/`, on C1's front end.

#![allow(elided_lifetimes_in_paths)]

pub mod host;
pub mod linter;
pub mod run;
pub mod sol;
