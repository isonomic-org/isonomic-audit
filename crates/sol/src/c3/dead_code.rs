// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! C3 `dead-code` (low/dead_code.rs): an implemented `internal` function,
//! not a constructor and not marked `override`, in a contract that is
//! neither abstract, an interface nor a library, that no identifier in the
//! project refers to. C3 counts the identifiers whose resolved declaration
//! is the function: a bare name, called or not (`f()`, `g = f`). A member
//! access is not an identifier, so a function used only as `super.f()` or
//! `C.f()` counts as unused; a `private` function is not checked. C3
//! reports the function.
//!
//! The port is a project pass: the names that resolve to a function are
//! collected once per run, over every source of the compilation, and only
//! functions in the project's own files are emitted.

use super::{DeadCode, Severity, SolLint};
use crate::linter::{Lint, ProjectLintEmitter, ProjectLintPass, ProjectSource};
use solar::{
    ast::{ContractKind, FunctionKind, Visibility},
    interface::source_map::FileName,
    sema::{
        Gcx,
        hir::{self, ExprKind, FunctionId, Visit},
    },
};
use std::{collections::HashSet, ops::ControlFlow};

declare_c3_lint!(DEAD_CODE, Severity::Info, "dead-code", "internal function is never used");

/// The functions a bare name in the HIR resolves to.
pub(crate) struct Used<'gcx> {
    gcx: Gcx<'gcx>,
    found: HashSet<FunctionId>,
}

impl<'gcx> Used<'gcx> {
    /// The functions a bare name resolves to, over every source of the
    /// compilation: C3's count of the identifiers that refer to one.
    pub(crate) fn in_project(gcx: Gcx<'gcx>) -> HashSet<FunctionId> {
        let mut used = Used { gcx, found: HashSet::new() };
        for source in gcx.hir.source_ids() {
            let _ = used.visit_nested_source(source);
        }
        used.found
    }
}

impl<'gcx> Visit<'gcx> for Used<'gcx> {
    type BreakValue = ();

    fn hir(&self) -> &'gcx hir::Hir<'gcx> {
        &self.gcx.hir
    }

    fn visit_expr(&mut self, expr: &'gcx hir::Expr<'gcx>) -> ControlFlow<()> {
        if let ExprKind::Ident(_) = expr.kind
            && let Some(fid) = self.gcx.resolved_function(expr)
        {
            self.found.insert(fid);
        }
        self.walk_expr(expr)
    }
}

/// A function C3 checks.
fn candidate(gcx: Gcx<'_>, fid: FunctionId) -> bool {
    let func = gcx.hir.function(fid);
    func.body.is_some()
        && !func.is_yul
        && !func.override_
        && func.visibility == Visibility::Internal
        && func.kind == FunctionKind::Function
        && func.contract.is_some_and(|c| gcx.hir.contract(c).kind == ContractKind::Contract)
}

impl<'ast> ProjectLintPass<'ast> for DeadCode {
    fn check_project(&mut self, ctx: &ProjectLintEmitter<'_, '_>, sources: &[ProjectSource<'ast>]) {
        if !ctx.is_lint_enabled(DEAD_CODE.id()) {
            return;
        }
        let gcx = ctx.gcx();
        let used = Used::in_project(gcx);
        for fid in gcx.hir.function_ids() {
            if !candidate(gcx, fid) || used.contains(&fid) {
                continue;
            }
            let func = gcx.hir.function(fid);
            let FileName::Real(path) = &gcx.hir.source(func.source).file.name else { continue };
            if let Some(source) = sources.iter().find(|s| &s.path == path) {
                ctx.emit(source, &DEAD_CODE, func.span);
            }
        }
    }
}
