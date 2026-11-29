// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! C3 `empty-require-revert` (low/empty_require_revert.rs): a `require`
//! with a condition and no reason, or a `revert()` with no arguments, so a
//! failure says nothing about its cause. C3 goes by the name: an
//! identifier `require` called with one argument or `revert` called with
//! none, so a function of the user's so named counts too, and a member
//! call (`x.require(c)`) does not. A reason string or a custom error as
//! the second argument of `require`, and a `revert` statement with a
//! custom error (`revert E()`), are not reported. C3 reports the name.
//!
//! The port reads the syntax tree: C3's test contract imports a library
//! that does not resolve here, and the test needs no types.

use super::{EmptyRequireRevert, Severity, SolLint};
use crate::linter::{EarlyLintPass, LintContext};
use solar::ast::{Expr, ExprKind};

declare_c3_lint!(
    EMPTY_REQUIRE_REVERT,
    Severity::Info,
    "empty-require-revert",
    "`require` or `revert` without a reason"
);

impl<'ast> EarlyLintPass<'ast> for EmptyRequireRevert {
    fn check_expr(&mut self, ctx: &LintContext, expr: &'ast Expr<'ast>) {
        if let ExprKind::Call(callee, args) = &expr.kind
            && let ExprKind::Ident(name) = &callee.kind
            && match name.as_str() {
                "require" => args.len() == 1,
                "revert" => args.is_empty(),
                _ => false,
            }
        {
            ctx.emit(&EMPTY_REQUIRE_REVERT, callee.span);
        }
    }
}
