// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! C3 `empty-block` (low/empty_block.rs), under the ID
//! `empty-block-in-function`, since C2's `empty-block` is a narrower lint:
//! a block with no statements (comments do not count) anywhere in a
//! function. In a function of kind `function` (free, in a contract, an
//! interface or a library, of any visibility, `virtual` or not) any empty
//! block counts, its whole body included, and C3 reports the function,
//! once however many empty blocks it holds. In a constructor, `receive` or
//! `fallback` an empty body is allowed, and an empty block nested inside
//! the body counts: C3 reports that block. Blocks in a modifier are not
//! read. An `unchecked` block is not a block to C3, so an empty one does
//! not count (an empty block inside one does); Yul blocks in inline
//! assembly are not read either.

use super::{EmptyBlockInFunction, Severity, SolLint};
use crate::linter::{EarlyLintPass, LintContext};
use solar::{
    ast::{self, FunctionKind, visit::Visit},
    interface::Span,
};
use std::ops::ControlFlow;

declare_c3_lint!(
    EMPTY_BLOCK_IN_FUNCTION,
    Severity::Info,
    "empty-block-in-function",
    "function holds an empty block"
);

/// The function the walk is in.
#[derive(Clone, Copy)]
struct Within<'ast> {
    kind: FunctionKind,
    header: Span,
    body: Option<&'ast ast::Block<'ast>>,
    reported: bool,
}

#[derive(Default)]
struct EmptyBlocks<'ast> {
    within: Option<Within<'ast>>,
    found: Vec<Span>,
}

impl<'ast> Visit<'ast> for EmptyBlocks<'ast> {
    type BreakValue = ();

    fn visit_item_function(&mut self, func: &'ast ast::ItemFunction<'ast>) -> ControlFlow<()> {
        let outer = self.within.replace(Within {
            kind: func.kind,
            header: func.header.span,
            body: func.body.as_ref(),
            reported: false,
        });
        let flow = self.walk_item_function(func);
        self.within = outer;
        flow
    }

    fn visit_stmt(&mut self, stmt: &'ast ast::Stmt<'ast>) -> ControlFlow<()> {
        if let ast::StmtKind::UncheckedBlock(block) = &stmt.kind {
            for s in block.stmts.iter() {
                self.visit_stmt(s)?;
            }
            return ControlFlow::Continue(());
        }
        self.walk_stmt(stmt)
    }

    fn visit_block(&mut self, block: &'ast ast::Block<'ast>) -> ControlFlow<()> {
        if block.stmts.is_empty()
            && let Some(within) = &mut self.within
        {
            match within.kind {
                FunctionKind::Function if !within.reported => {
                    within.reported = true;
                    self.found.push(within.header);
                }
                FunctionKind::Constructor | FunctionKind::Receive | FunctionKind::Fallback
                    if !within.body.is_some_and(|b| std::ptr::eq(b, block)) =>
                {
                    self.found.push(block.span);
                }
                _ => {}
            }
        }
        self.walk_block(block)
    }
}

impl<'ast> EarlyLintPass<'ast> for EmptyBlockInFunction {
    fn check_full_source_unit(&mut self, ctx: &LintContext<'ast, '_>, unit: &'ast ast::SourceUnit<'ast>) {
        let mut found = EmptyBlocks::default();
        let _ = found.visit_source_unit(unit);
        for span in found.found {
            ctx.emit(&EMPTY_BLOCK_IN_FUNCTION, span);
        }
    }
}
