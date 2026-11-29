// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! C3 `redundant-statement` (low/redundant_statement.rs): an expression
//! statement that is only a name (`x;`, `test;`, `assert;`) or an
//! elementary type (`uint;`), which does nothing. C3 reports it only when
//! the statement sits directly in a block: a function or modifier body, a
//! `{ ... }` statement, the block of an `if`, a loop or a `try` clause.
//! One in an `unchecked` block, or the body of an `if` or loop written
//! without braces, is not reported, nor is a parenthesized name (`(x);`,
//! a tuple in the compiler's AST) or a member access. C3 reports the name
//! or the type.

use super::{RedundantStatement, Severity, SolLint};
use crate::linter::{EarlyLintPass, LintContext};
use solar::{
    ast::{self, ExprKind, StmtKind, TypeKind, visit::Visit},
    interface::Span,
};
use std::ops::ControlFlow;

declare_c3_lint!(
    REDUNDANT_STATEMENT,
    Severity::Info,
    "redundant-statement",
    "statement that does nothing"
);

/// The redundant statements directly in a block of a source unit.
#[derive(Default)]
struct Found {
    spans: Vec<Span>,
    /// Set for the block of the `unchecked` statement being walked.
    unchecked: bool,
}

impl<'ast> Visit<'ast> for Found {
    type BreakValue = ();

    fn visit_stmt(&mut self, stmt: &'ast ast::Stmt<'ast>) -> ControlFlow<()> {
        if matches!(stmt.kind, StmtKind::UncheckedBlock(_)) {
            self.unchecked = true;
        }
        self.walk_stmt(stmt)
    }

    fn visit_block(&mut self, block: &'ast ast::Block<'ast>) -> ControlFlow<()> {
        if !std::mem::take(&mut self.unchecked) {
            for stmt in block.stmts.iter() {
                if let StmtKind::Expr(expr) = &stmt.kind
                    && match &expr.kind {
                        ExprKind::Ident(_) => true,
                        ExprKind::Type(ty) => matches!(ty.kind, TypeKind::Elementary(_)),
                        _ => false,
                    }
                {
                    self.spans.push(expr.span);
                }
            }
        }
        self.walk_block(block)
    }
}

impl<'ast> EarlyLintPass<'ast> for RedundantStatement {
    fn check_full_source_unit(&mut self, ctx: &LintContext<'ast, '_>, unit: &'ast ast::SourceUnit<'ast>) {
        let mut found = Found::default();
        let _ = found.visit_source_unit(unit);
        for span in found.spans {
            ctx.emit(&REDUNDANT_STATEMENT, span);
        }
    }
}
