// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! C3 `unchecked-return` (low/unchecked_return.rs): a call of a function
//! that returns values, as a statement of its own directly in a block, so
//! the values are dropped. The callee is a bare name or a member access
//! that names a function declaration: an internal, external, library or
//! inherited one alike (`f()`, `this.f()`, `token.transfer(a, v)`,
//! `L.f(x)`, `super.f()`). A public variable's getter, a function pointer,
//! a builtin and a callee with call options (`c.f{value: v}()`) name no
//! function declaration and are not reported. As for `unchecked-send`, C3
//! reads the statement's place from the compiler's syntax tree: an
//! expression statement whose parent is a block, so one in an `unchecked`
//! block, the body of an `if` or a loop written without braces, and a call
//! in parentheses are not reported. C3 reports the call.
//!
//! The statements' places are read once per source from the syntax tree,
//! since the semantic model rewrites loops into blocks of its own.

use super::{Severity, SolLint, UncheckedReturn, outside_assembly::walk_source};
use crate::linter::{LateLintPass, LintContext};
use solar::{
    ast::{self, visit::Visit},
    interface::Span,
    sema::{
        Gcx,
        hir::{ExprKind, SourceId},
    },
};
use std::{collections::HashSet, ops::ControlFlow};

declare_c3_lint!(
    UNCHECKED_RETURN,
    Severity::Low,
    "unchecked-return",
    "the values a function returns are not used"
);

/// The spans of the expression statements directly in a block that is not
/// an `unchecked` one.
#[derive(Default)]
struct InBlock {
    spans: HashSet<Span>,
    /// Set for the block of the `unchecked` statement being walked.
    unchecked: bool,
}

impl<'ast> Visit<'ast> for InBlock {
    type BreakValue = ();

    fn visit_stmt(&mut self, stmt: &'ast ast::Stmt<'ast>) -> ControlFlow<()> {
        if matches!(stmt.kind, ast::StmtKind::UncheckedBlock(_)) {
            self.unchecked = true;
        }
        self.walk_stmt(stmt)
    }

    fn visit_block(&mut self, block: &'ast ast::Block<'ast>) -> ControlFlow<()> {
        if !std::mem::take(&mut self.unchecked) {
            for stmt in block.stmts.iter() {
                if let ast::StmtKind::Expr(e) = &stmt.kind {
                    self.spans.insert(e.span);
                }
            }
        }
        self.walk_block(block)
    }
}

impl<'gcx> LateLintPass<'gcx> for UncheckedReturn {
    fn check_nested_source(&mut self, ctx: &LintContext, gcx: Gcx<'gcx>, id: SourceId) {
        let file = &gcx.hir.source(id).file;
        let Some(unit) = gcx.sources.get_file(file).and_then(|s| s.1.ast.as_ref()) else {
            return;
        };
        let mut in_block = InBlock::default();
        let _ = in_block.visit_source_unit(unit);
        let mut found = Vec::new();
        walk_source(
            gcx,
            id,
            |expr| {
                let ExprKind::Call(callee, ..) = &expr.kind else { return };
                if !matches!(callee.kind, ExprKind::Ident(_) | ExprKind::Member(..))
                    || !in_block.spans.contains(&expr.span)
                {
                    return;
                }
                let Some(fid) = gcx.resolved_function(callee) else { return };
                let func = gcx.hir.function(fid);
                if func.gettee.is_none() && !func.is_yul && !func.returns.is_empty() {
                    found.push(expr.span);
                }
            },
            |_| {},
        );
        for span in found {
            ctx.emit(&UNCHECKED_RETURN, span);
        }
    }
}
