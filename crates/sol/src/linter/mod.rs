// Copied from C2 (THIRD_PARTY_NOTICES.md) at 4be7c860532e: crates/lint/src/linter/mod.rs
// Copyright the C2 contributors.
// SPDX-License-Identifier: MIT OR Apache-2.0
use crate::host::compilers::Language;
use crate::host::config::DenyLevel;
use solar::sema::Compiler;
use std::path::PathBuf;

pub use solar_lint::{
    EarlyLintPass, EarlyLintVisitor, LateLintPass, LateLintVisitor, Lint, LintContext, LintPolicy,
    ProjectLintContext as ProjectLintEmitter, ProjectLintPass, ProjectSource, Suggestion,
    SuggestionKind,
};

/// Trait representing a linter for a language supported by Foundry.
pub trait Linter: Send + Sync {
    /// The target language.
    type Language: Language;
    /// The lint metadata type.
    type Lint: Lint;

    /// Runs all configured lints against an already parsed Solar compiler.
    fn lint(&self, input: &[PathBuf], deny: DenyLevel, compiler: &mut Compiler)
    -> crate::host::eyre::Result<()>;
}
