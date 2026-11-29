// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! C3 `reentrancy-state-change` (high/reentrancy_state_change.rs): in an
//! implemented public or external function (a constructor, `receive` and
//! `fallback` too, in any kind of contract, though the compiler C3 reads
//! makes the constructor of an abstract contract internal), a node of the body's control
//! flow graph (`cfg`) that makes an external call and from which another
//! node that writes state can be reached. A write in the calling node
//! itself does not count; one before the call in a loop does, since the
//! loop leads back to it. Only a node the start of the body reaches is a
//! call site, so a call after a `return`, `break` or `continue` is none.
//! Calls into the function's own code are not followed, nor are its
//! modifiers.
//!
//! A node makes an external call when a call in it holds a member access
//! named `call`, one named `transfer`, `send` or `sendValue` on an
//! `address`, or one of external function type (C3's `is_extcallish`); the
//! member may be the callee or sit in the arguments. A node writes state as
//! C3's `ApproximateStorageChangeFinder` finds it (`StorageWrites`), a
//! write through a storage pointer included. An assembly block is one node
//! with no calls and no writes. C3 reports the calling node: the statement,
//! or the condition of an `if` or a loop.

use super::{ReentrancyStateChange, Severity, SolLint, StorageWrites, cfg::Cfg, cfg::Node};
use crate::linter::{LateLintPass, LintContext};
use solar::{
    ast::{ContractKind, ElementaryType, FunctionKind, Visibility},
    sema::{
        Gcx,
        hir::{self, ExprKind, FunctionId, Visit},
        ty::TyKind,
    },
};
use std::ops::ControlFlow;

declare_c3_lint!(
    REENTRANCY_STATE_CHANGE,
    Severity::Med,
    "reentrancy-state-change",
    "state is changed after an external call"
);

/// Breaks at a member access, inside a call, that C3 takes for an
/// external call.
struct ExternalCall<'gcx> {
    gcx: Gcx<'gcx>,
    /// How many calls the walk is inside.
    depth: usize,
}

impl<'gcx> ExternalCall<'gcx> {
    fn qualifies(&self, expr: &hir::Expr<'_>) -> bool {
        let ExprKind::Member(base, name) = &expr.kind else { return false };
        match name.as_str() {
            "call" => return true,
            "transfer" | "send" | "sendValue" if is_address(self.gcx, base) => return true,
            _ => {}
        }
        self.gcx
            .type_of_expr(expr.id)
            .is_some_and(|ty| matches!(ty.kind, TyKind::Fn(f) if f.is_external()))
    }
}

/// Whether C3 reads the expression's type string as starting with
/// `address`.
pub(crate) fn is_address(gcx: Gcx<'_>, expr: &hir::Expr<'_>) -> bool {
    gcx.type_of_expr(expr.id)
        .is_some_and(|ty| matches!(ty.kind, TyKind::Elementary(ElementaryType::Address(_))))
}

impl<'gcx> Visit<'gcx> for ExternalCall<'gcx> {
    type BreakValue = ();

    fn hir(&self) -> &'gcx hir::Hir<'gcx> {
        &self.gcx.hir
    }

    fn visit_stmt(&mut self, stmt: &'gcx hir::Stmt<'gcx>) -> ControlFlow<()> {
        if matches!(stmt.kind, hir::StmtKind::AssemblyBlock(..)) {
            return ControlFlow::Continue(());
        }
        self.walk_stmt(stmt)
    }

    fn visit_expr(&mut self, expr: &'gcx hir::Expr<'gcx>) -> ControlFlow<()> {
        if self.depth > 0 && self.qualifies(expr) {
            return ControlFlow::Break(());
        }
        let call = matches!(expr.kind, ExprKind::Call(..));
        self.depth += usize::from(call);
        let flow = self.walk_expr(expr);
        self.depth -= usize::from(call);
        flow
    }
}

/// Whether the node makes an external call, and whether it writes state.
fn facts<'gcx>(gcx: Gcx<'gcx>, node: Node<'gcx>) -> (bool, bool) {
    let mut ext = ExternalCall { gcx, depth: 0 };
    match node {
        Node::Join => (false, false),
        Node::Stmt(s) if matches!(s.kind, hir::StmtKind::AssemblyBlock(..)) => (false, false),
        Node::Stmt(s) => (ext.visit_stmt(s).is_break(), StorageWrites::in_stmt(gcx, s)),
        Node::Cond(e) => (ext.visit_expr(e).is_break(), StorageWrites::in_expr(gcx, e)),
    }
}

impl<'gcx> LateLintPass<'gcx> for ReentrancyStateChange {
    fn check_nested_function(&mut self, ctx: &LintContext, gcx: Gcx<'gcx>, fid: FunctionId) {
        let func = gcx.hir.function(fid);
        let Some(body) = func.body else { return };
        // The compiler C3 reads gives a constructor of an abstract contract
        // `internal` visibility.
        let abstract_ctor = func.kind == FunctionKind::Constructor
            && func.contract.is_some_and(|c| gcx.hir.contract(c).kind == ContractKind::AbstractContract);
        if func.is_yul
            || func.gettee.is_some()
            || abstract_ctor
            || !matches!(func.visibility, Visibility::Public | Visibility::External)
        {
            return;
        }
        let cfg = Cfg::of_body(body.stmts);
        let facts: Vec<(bool, bool)> = cfg.nodes.iter().map(|&n| facts(gcx, n)).collect();
        // C3 looks for call sites only among the nodes the body's start
        // reaches, so a call after a `return`, `break` or `continue` is none.
        let mut sites = cfg.reachable(cfg.entry);
        sites.sort_unstable();
        for site in sites {
            if !facts[site].0 {
                continue;
            }
            let changes = cfg.reachable(site).into_iter().any(|n| n != site && facts[n].1);
            if changes && let Some(span) = cfg.nodes[site].span() {
                ctx.emit(&REENTRANCY_STATE_CHANGE, span);
            }
        }
    }
}
