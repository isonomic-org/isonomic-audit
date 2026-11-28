// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Source-level Rust analyzers for chain-facing and key-handling code
//! (spec 5.10): C8's ten general Rust detectors. C8 runs them inside the
//! compiler, which builds the project and so runs its build scripts; here
//! each reads the syntax tree or Cargo's files, and nothing is built.
//! What that changes is in docs/rs-not-ported.md.

pub mod analyzer;
pub mod detectors;
pub mod manifest;
pub mod source;
mod taint;
mod unwraps;
pub mod worker;
