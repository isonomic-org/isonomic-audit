// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! A walk of one source's semantic model that leaves inline assembly out.
//! C1 lowers Yul into the same statements and expressions as Solidity (a
//! Yul `if` to an `if`, a Yul `for` to a loop); C3 reads Yul as nodes of
//! their own, which its detectors over Solidity nodes do not see.

use solar::sema::{
    Gcx,
    hir::{self, FunctionId, SourceId, StmtKind, Visit},
};
use std::ops::ControlFlow;

struct Walk<'gcx, E, S> {
    gcx: Gcx<'gcx>,
    on_expr: E,
    on_stmt: S,
}

impl<'gcx, E, S> Visit<'gcx> for Walk<'gcx, E, S>
where
    E: FnMut(&'gcx hir::Expr<'gcx>),
    S: FnMut(&'gcx hir::Stmt<'gcx>),
{
    type BreakValue = ();

    fn hir(&self) -> &'gcx hir::Hir<'gcx> {
        &self.gcx.hir
    }

    fn visit_stmt(&mut self, stmt: &'gcx hir::Stmt<'gcx>) -> ControlFlow<()> {
        if matches!(stmt.kind, StmtKind::AssemblyBlock(..)) {
            return ControlFlow::Continue(());
        }
        (self.on_stmt)(stmt);
        self.walk_stmt(stmt)
    }

    fn visit_expr(&mut self, expr: &'gcx hir::Expr<'gcx>) -> ControlFlow<()> {
        (self.on_expr)(expr);
        self.walk_expr(expr)
    }
}

/// Calls `on_expr` on each expression and `on_stmt` on each statement of
/// the source, outside inline assembly.
pub(crate) fn walk_source<'gcx>(
    gcx: Gcx<'gcx>,
    source: SourceId,
    on_expr: impl FnMut(&'gcx hir::Expr<'gcx>),
    on_stmt: impl FnMut(&'gcx hir::Stmt<'gcx>),
) {
    let mut walk = Walk { gcx, on_expr, on_stmt };
    let _ = walk.visit_nested_source(source);
}

/// Calls `on_expr` on each expression of a function or modifier (its
/// parameters, modifiers and body), outside inline assembly.
pub(crate) fn walk_function<'gcx>(
    gcx: Gcx<'gcx>,
    fid: FunctionId,
    on_expr: impl FnMut(&'gcx hir::Expr<'gcx>),
) {
    let mut walk = Walk { gcx, on_expr, on_stmt: |_: &'gcx hir::Stmt<'gcx>| {} };
    let _ = walk.visit_nested_function(fid);
}
