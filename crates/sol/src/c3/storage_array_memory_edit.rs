// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! C3 `storage-array-memory-edit` (high/storage_array_memory_edit.rs): a
//! call by name to a function that passes a storage reference (a state
//! variable, or a part of storage reached by index or member) for a
//! parameter in `memory` or `calldata`. The function gets a copy, so its
//! writes never reach storage. C3 reports the called name.

use super::{Severity, SolLint, StorageArrayMemoryEdit, is_storage_ref};
use crate::{
    linter::{LateLintPass, LintContext},
    sol::analysis::arg_for_param,
};
use solar::{
    ast::DataLocation,
    sema::{
        Gcx,
        hir::{self, ExprKind},
    },
};

declare_c3_lint!(
    STORAGE_ARRAY_MEMORY_EDIT,
    Severity::High,
    "storage-array-memory-edit",
    "storage reference passed to a memory parameter, so edits are lost"
);

impl<'gcx> LateLintPass<'gcx> for StorageArrayMemoryEdit {
    fn check_expr(&mut self, ctx: &LintContext, gcx: Gcx<'gcx>, expr: &'gcx hir::Expr<'gcx>) {
        let ExprKind::Call(callee, args) = &expr.kind else { return };
        if !matches!(callee.kind, ExprKind::Ident(_)) {
            return;
        }
        let Some(fid) = gcx.resolved_function(callee) else { return };
        let func = gcx.hir.function(fid);
        let lost = func.parameters.iter().any(|&param| {
            gcx.hir.variable(param).data_location != Some(DataLocation::Storage)
                && arg_for_param(gcx, fid, param, args).is_some_and(|arg| is_storage_ref(gcx, arg))
        });
        if lost {
            ctx.emit(&STORAGE_ARRAY_MEMORY_EDIT, callee.span);
        }
    }
}
