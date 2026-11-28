// Copied from C2 (THIRD_PARTY_NOTICES.md) at 4be7c860532e: crates/lint/src/sol/info/low_level_calls.rs
// Copyright the C2 contributors.
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::LowLevelCalls;
use crate::{
    linter::{EarlyLintPass, LintContext},
    sol::{Severity, SolLint, analysis::is_low_level_call},
};
use solar::ast::Expr;

declare_forge_lint!(
    LOW_LEVEL_CALLS,
    Severity::Info,
    "low-level-calls",
    "low-level call bypasses type checking"
);

impl<'ast> EarlyLintPass<'ast> for LowLevelCalls {
    fn check_expr(&mut self, ctx: &LintContext, expr: &'ast Expr<'ast>) {
        if is_low_level_call(expr) {
            ctx.emit(&LOW_LEVEL_CALLS, expr.span);
        }
    }
}
