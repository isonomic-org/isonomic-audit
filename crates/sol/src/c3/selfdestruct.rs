// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! C3 `selfdestruct` (high/selfdestruct.rs): a use of the name
//! `selfdestruct` in a Solidity expression, which is deprecated (from
//! Cancun it only sends the balance, except in the transaction that created
//! the contract). C3 reports every identifier with that name, so a call and
//! a bare reference both count; the `selfdestruct` instruction in inline
//! assembly and a member named `selfdestruct` do not.

use super::{Selfdestruct, Severity, SolLint};
use crate::linter::{EarlyLintPass, LintContext};
use solar::ast::{Expr, ExprKind};

declare_c3_lint!(SELFDESTRUCT, Severity::Med, "selfdestruct", "`selfdestruct` is deprecated");

impl<'ast> EarlyLintPass<'ast> for Selfdestruct {
    fn check_expr(&mut self, ctx: &LintContext, expr: &'ast Expr<'ast>) {
        if let ExprKind::Ident(ident) = &expr.kind
            && ident.name.as_str() == "selfdestruct"
        {
            ctx.emit(&SELFDESTRUCT, expr.span);
        }
    }
}
