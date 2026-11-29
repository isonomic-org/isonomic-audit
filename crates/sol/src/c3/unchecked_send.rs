// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! C3 `unchecked-send` (high/unchecked_send.rs): `a.send(v)` on an
//! `address` or `address payable`, as a statement of its own directly in a
//! block, so the `bool` that tells whether the transfer happened is
//! dropped. C3 reads the shape from the compiler's syntax tree: the call's
//! parent is an expression statement whose parent is a block. A statement
//! in an `unchecked` block, the body of an `if` or a loop written without
//! braces, and a call in parentheses (`(a.send(v));`) have other parents
//! and are not reported; neither is a `send` whose result is assigned,
//! returned, passed on or tested. C3 reports the call.
//!
//! C1's semantic model gives the base's type; the statement's place is
//! read from the syntax tree, since the semantic model rewrites loops into
//! blocks of its own.

use super::{Severity, SolLint, UncheckedSend, ast_unit};
use crate::linter::{LateLintPass, LintContext};
use solar::{
    ast::{self, ElementaryType, visit::Visit},
    interface::Span,
    sema::{
        Gcx,
        hir::{self, ExprKind},
        ty::TyKind,
    },
};
use std::ops::ControlFlow;

declare_c3_lint!(
    UNCHECKED_SEND,
    Severity::High,
    "unchecked-send",
    "the result of `send` is not checked"
);

impl<'gcx> LateLintPass<'gcx> for UncheckedSend {
    fn check_expr(&mut self, ctx: &LintContext, gcx: Gcx<'gcx>, expr: &'gcx hir::Expr<'gcx>) {
        let ExprKind::Call(callee, ..) = &expr.kind else { return };
        let ExprKind::Member(base, member) = &callee.kind else { return };
        if member.as_str() != "send"
            || !gcx.type_of_expr(base.id).is_some_and(|ty| {
                matches!(ty.kind, TyKind::Elementary(ElementaryType::Address(_)))
            })
        {
            return;
        }
        let Some(unit) = ast_unit(gcx, expr.span) else { return };
        let mut find = StatementInBlock { span: expr.span, unchecked: false };
        if find.visit_source_unit(unit).is_break() {
            ctx.emit(&UNCHECKED_SEND, expr.span);
        }
    }
}

/// Breaks when an expression statement directly in a block, not an
/// `unchecked` one, is exactly the expression at `span`.
struct StatementInBlock {
    span: Span,
    /// Set for the block of the `unchecked` statement being walked.
    unchecked: bool,
}

impl<'ast> Visit<'ast> for StatementInBlock {
    type BreakValue = ();

    fn visit_stmt(&mut self, stmt: &'ast ast::Stmt<'ast>) -> ControlFlow<()> {
        if matches!(stmt.kind, ast::StmtKind::UncheckedBlock(_)) {
            self.unchecked = true;
        }
        self.walk_stmt(stmt)
    }

    fn visit_block(&mut self, block: &'ast ast::Block<'ast>) -> ControlFlow<()> {
        if !std::mem::take(&mut self.unchecked)
            && block.stmts.iter().any(
                |s| matches!(&s.kind, ast::StmtKind::Expr(e) if e.span == self.span),
            )
        {
            return ControlFlow::Break(());
        }
        self.walk_block(block)
    }
}
