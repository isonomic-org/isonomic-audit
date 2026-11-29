// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! C3 `constant-function-contains-assembly`
//! (low/constant_function_contains_assembly.rs): an implemented public or
//! external `view` or `pure` function that holds inline assembly, itself
//! or in a function or modifier C3's call graph reaches from it
//! (`reachable`), in a file whose first pragma allows a 0.4 compiler.
//! Before 0.5 such a function was not checked, and a caller built with 0.5
//! or later reaches it with `STATICCALL`. As in C3, a function whose name
//! starts with `_` is walked through but its own assembly does not count.

use super::{
    ALL_0_4, ConstantFunctionContainsAssembly, Severity, SolLint, ast_unit, pragma_allows,
    entry_and_reachable,
};
use crate::linter::{LateLintPass, LintContext};
use solar::{
    ast::{StateMutability, Visibility},
    sema::{
        Gcx,
        hir::{self, FunctionKind, StmtKind, Visit},
    },
};
use std::ops::ControlFlow;

declare_c3_lint!(
    CONSTANT_FUNCTION_CONTAINS_ASSEMBLY,
    Severity::Low,
    "constant-function-contains-assembly",
    "view or pure function contains assembly on a compiler before 0.5"
);

impl<'gcx> LateLintPass<'gcx> for ConstantFunctionContainsAssembly {
    fn check_nested_function(&mut self, ctx: &LintContext, gcx: Gcx<'gcx>, fid: hir::FunctionId) {
        let func = gcx.hir.function(fid);
        if func.body.is_none()
            || func.gettee.is_some()
            || !matches!(func.visibility, Visibility::Public | Visibility::External)
            || !matches!(func.state_mutability, StateMutability::View | StateMutability::Pure)
            || !ast_unit(gcx, func.span).is_some_and(|unit| pragma_allows(unit, &[ALL_0_4]))
        {
            return;
        }
        let has_assembly = entry_and_reachable(gcx, fid).into_iter().any(|f| {
            let callee = gcx.hir.function(f);
            let skipped = callee.kind != FunctionKind::Modifier
                && callee.name.is_some_and(|n| n.as_str().starts_with('_'));
            !skipped && (Assembly { hir: &gcx.hir }).visit_function(callee).is_break()
        });
        if has_assembly {
            ctx.emit(&CONSTANT_FUNCTION_CONTAINS_ASSEMBLY, func.span);
        }
    }
}

/// Breaks at the first inline assembly block.
struct Assembly<'gcx> {
    hir: &'gcx hir::Hir<'gcx>,
}

impl<'gcx> Visit<'gcx> for Assembly<'gcx> {
    type BreakValue = ();

    fn hir(&self) -> &'gcx hir::Hir<'gcx> {
        self.hir
    }

    fn visit_stmt(&mut self, stmt: &'gcx hir::Stmt<'gcx>) -> ControlFlow<()> {
        if matches!(stmt.kind, StmtKind::AssemblyBlock(..)) {
            return ControlFlow::Break(());
        }
        self.walk_stmt(stmt)
    }
}
