// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! C3 `weak-randomness` (high/weak_randomness.rs): randomness drawn from
//! values a block producer controls or can predict. C3 reports three
//! shapes, each by name rather than by what the names resolve to:
//!
//! - `keccak256(x)`, the callee a bare name, whose first argument is a call
//!   of a member named `encodePacked` or `encode` (on any base) with an
//!   argument `block.timestamp` or `block.number`, or is a bare name of a
//!   variable declared by a statement whose initial value is such a call;
//! - `a % b` whose left operand is `block.timestamp`, `block.number` or a
//!   type conversion whose first argument is a call of the bare name
//!   `blockhash`, or is a bare name of a variable declared by a statement
//!   whose initial value is one of those;
//! - every `block.prevrandao`.
//!
//! `block` is matched by name and parentheses are not looked through.
//! A variable's initial value is the one it is declared with, whatever is
//! assigned later; for a statement that declares several variables it is
//! the whole right-hand side. Inline assembly is not looked into. C3
//! reports the call, the operation or the member access.

use super::{Severity, SolLint, WeakRandomness, outside_assembly::walk_source};
use crate::linter::{LateLintPass, LintContext};
use solar::sema::{
    Gcx,
    hir::{self, BinOpKind, ExprKind, ItemId, Res, SourceId, VarKind, Visit},
};
use std::ops::ControlFlow;

declare_c3_lint!(
    WEAK_RANDOMNESS,
    Severity::Med,
    "weak-randomness",
    "randomness drawn from block values"
);

/// A bare name: C3 matches identifiers by their text.
fn is_name(gcx: Gcx<'_>, expr: &hir::Expr<'_>, name: &str) -> bool {
    matches!(expr.kind, ExprKind::Ident(_))
        && gcx.sess.source_map().span_to_snippet(expr.span).is_ok_and(|s| s == name)
}

/// `block.timestamp` or `block.number`.
fn block_value(gcx: Gcx<'_>, expr: &hir::Expr<'_>) -> bool {
    matches!(&expr.kind, ExprKind::Member(base, m)
        if matches!(m.as_str(), "timestamp" | "number") && is_name(gcx, base, "block"))
}

/// C3's `check_encode`.
fn encodes_block_value(gcx: Gcx<'_>, expr: &hir::Expr<'_>) -> bool {
    let ExprKind::Call(callee, args) = &expr.kind else { return false };
    matches!(&callee.kind, ExprKind::Member(_, m) if matches!(m.as_str(), "encodePacked" | "encode"))
        && args.exprs().any(|a| block_value(gcx, a))
}

/// A type conversion: a call whose callee names an elementary type, a
/// contract or interface, or an enum, by a name or a path (`M.I(x)`).
fn is_conversion(gcx: Gcx<'_>, callee: &hir::Expr<'_>) -> bool {
    match callee.kind {
        ExprKind::Type(_) => true,
        ExprKind::Ident(_) | ExprKind::Member(..) => matches!(
            gcx.resolved_expr(callee),
            Some(Res::Item(ItemId::Contract(_) | ItemId::Enum(_)))
        ),
        _ => false,
    }
}

/// C3's `check_operand`.
fn predictable(gcx: Gcx<'_>, expr: &hir::Expr<'_>) -> bool {
    if block_value(gcx, expr) {
        return true;
    }
    let ExprKind::Call(callee, args) = &expr.kind else { return false };
    is_conversion(gcx, callee)
        && args.exprs().next().is_some_and(|a| {
            matches!(&a.kind, ExprKind::Call(inner, ..) if is_name(gcx, inner, "blockhash"))
        })
}

/// The initial value of the statement that declares the variable a bare
/// name refers to, if it is one: the variable's own initializer, or the
/// right-hand side of the multi-variable declaration that holds it.
fn initial_value<'gcx>(gcx: Gcx<'gcx>, expr: &hir::Expr<'_>) -> Option<&'gcx hir::Expr<'gcx>> {
    if !matches!(expr.kind, ExprKind::Ident(_)) {
        return None;
    }
    let vid = gcx.resolved_variable(expr)?;
    let var = gcx.hir.variable(vid);
    if var.kind != VarKind::Statement {
        return None;
    }
    if let Some(init) = var.initializer {
        return Some(init);
    }
    let ItemId::Function(fid) = var.parent? else { return None };
    let mut find = DeclMulti { gcx, vid, found: None };
    let _ = find.visit_nested_function(fid);
    find.found
}

/// Finds the multi-variable declaration of one variable.
struct DeclMulti<'gcx> {
    gcx: Gcx<'gcx>,
    vid: hir::VariableId,
    found: Option<&'gcx hir::Expr<'gcx>>,
}

impl<'gcx> Visit<'gcx> for DeclMulti<'gcx> {
    type BreakValue = ();

    fn hir(&self) -> &'gcx hir::Hir<'gcx> {
        &self.gcx.hir
    }

    fn visit_stmt(&mut self, stmt: &'gcx hir::Stmt<'gcx>) -> ControlFlow<()> {
        if let hir::StmtKind::DeclMulti(vars, init) = stmt.kind
            && vars.contains(&Some(self.vid))
        {
            self.found = Some(init);
            return ControlFlow::Break(());
        }
        self.walk_stmt(stmt)
    }
}

/// Whether C3 reports the expression.
fn weak(gcx: Gcx<'_>, expr: &hir::Expr<'_>) -> bool {
    match &expr.kind {
        ExprKind::Call(callee, args) if is_name(gcx, callee, "keccak256") => {
            args.exprs().next().is_some_and(|arg| match arg.kind {
                ExprKind::Call(..) => encodes_block_value(gcx, arg),
                _ => initial_value(gcx, arg).is_some_and(|v| encodes_block_value(gcx, v)),
            })
        }
        ExprKind::Binary(lhs, op, _) if op.kind == BinOpKind::Rem => {
            if matches!(lhs.kind, ExprKind::Ident(_)) {
                initial_value(gcx, lhs).is_some_and(|v| predictable(gcx, v))
            } else {
                predictable(gcx, lhs)
            }
        }
        ExprKind::Member(base, m) => m.as_str() == "prevrandao" && is_name(gcx, base, "block"),
        _ => false,
    }
}

impl<'gcx> LateLintPass<'gcx> for WeakRandomness {
    fn check_nested_source(&mut self, ctx: &LintContext, gcx: Gcx<'gcx>, id: SourceId) {
        let mut spans = Vec::new();
        walk_source(gcx, id, |expr| if weak(gcx, expr) { spans.push(expr.span) }, |_| {});
        for span in spans {
            ctx.emit(&WEAK_RANDOMNESS, span);
        }
    }
}
