// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! C3 `constant-function-changes-state` (high/const_func_changes_state.rs):
//! an implemented public or external `view` function that writes state,
//! itself or in a function or modifier C3's call graph reaches from it
//! (`reachable`), in a file whose first pragma allows a 0.4 compiler.
//! Before 0.5 `view` was not enforced, and a caller built with 0.5 or
//! later reaches it with `STATICCALL`, which reverts on the write. Writes
//! are found as C3 finds them (`StorageWrites`). C3 reports the function.

use super::{
    ALL_0_4, ConstantFunctionChangesState, Severity, SolLint, StorageWrites, ast_unit,
    pragma_allows, entry_and_reachable,
};
use crate::linter::{LateLintPass, LintContext};
use solar::{
    ast::{StateMutability, Visibility},
    sema::{Gcx, hir},
};

declare_c3_lint!(
    CONSTANT_FUNCTION_CHANGES_STATE,
    Severity::Med,
    "constant-function-changes-state",
    "view function changes state on a compiler before 0.5"
);

impl<'gcx> LateLintPass<'gcx> for ConstantFunctionChangesState {
    fn check_nested_function(&mut self, ctx: &LintContext, gcx: Gcx<'gcx>, fid: hir::FunctionId) {
        let func = gcx.hir.function(fid);
        if func.body.is_none()
            || func.gettee.is_some()
            || !matches!(func.visibility, Visibility::Public | Visibility::External)
            || func.state_mutability != StateMutability::View
            || !ast_unit(gcx, func.span).is_some_and(|unit| pragma_allows(unit, &[ALL_0_4]))
        {
            return;
        }
        if entry_and_reachable(gcx, fid).into_iter().any(|f| StorageWrites::of(gcx, f).any()) {
            ctx.emit(&CONSTANT_FUNCTION_CHANGES_STATE, func.span);
        }
    }
}
