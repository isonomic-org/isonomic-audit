// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! C3 `misused-boolean` (high/misused_boolean.rs): a boolean constant
//! where a condition is expected, so the outcome is fixed. C3 reports a
//! `||` or `&&` with either operand constant, and an `if` whose condition
//! is constant. A constant is the literal `true` or `false`, a bare name of
//! a `constant` variable of type `bool`, or `!` applied to one of these;
//! parentheses are not looked through. Loop conditions, `require` and the
//! conditional operator are not checked. C3 reports the operation or the
//! `if` statement.
//!
//! C1 lowers each loop condition to an `if` of its own; those are told
//! apart (`cfg::is_loop_condition`) and left out, as is inline assembly,
//! which C1 lowers to the same statements.

use super::{MisusedBoolean, Severity, SolLint, cfg::is_loop_condition, outside_assembly::walk_source};
use crate::linter::{LateLintPass, LintContext};
use solar::{
    ast::{ElementaryType, LitKind},
    sema::{
        Gcx,
        hir::{self, BinOpKind, ExprKind, SourceId, StmtKind, UnOpKind},
        ty::TyKind,
    },
};

declare_c3_lint!(
    MISUSED_BOOLEAN,
    Severity::Med,
    "misused-boolean",
    "boolean constant in a condition"
);

/// C3's `is_constant_boolean`.
fn constant(gcx: Gcx<'_>, expr: &hir::Expr<'_>) -> bool {
    match &expr.kind {
        ExprKind::Lit(lit) => matches!(lit.kind, LitKind::Bool(_)),
        ExprKind::Ident(_) => gcx.resolved_variable(expr).is_some_and(|vid| {
            let var = gcx.hir.variable(vid);
            var.is_constant()
                && matches!(gcx.type_of_item(vid.into()).kind, TyKind::Elementary(ElementaryType::Bool))
        }),
        ExprKind::Unary(op, inner) if op.kind == UnOpKind::Not => constant(gcx, inner),
        _ => false,
    }
}

impl<'gcx> LateLintPass<'gcx> for MisusedBoolean {
    fn check_nested_source(&mut self, ctx: &LintContext, gcx: Gcx<'gcx>, id: SourceId) {
        let (mut ops, mut ifs) = (Vec::new(), Vec::new());
        walk_source(
            gcx,
            id,
            |expr| {
                if let ExprKind::Binary(lhs, op, rhs) = &expr.kind
                    && matches!(op.kind, BinOpKind::Or | BinOpKind::And)
                    && (constant(gcx, lhs) || constant(gcx, rhs))
                {
                    ops.push(expr.span);
                }
            },
            |stmt| {
                if let StmtKind::If(cond, ..) = stmt.kind
                    && !is_loop_condition(stmt)
                    && constant(gcx, cond)
                {
                    ifs.push(stmt.span);
                }
            },
        );
        for span in ops.into_iter().chain(ifs) {
            ctx.emit(&MISUSED_BOOLEAN, span);
        }
    }
}
