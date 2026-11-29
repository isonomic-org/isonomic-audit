// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! C3 `unused-public-function` (low/unused_public_function.rs): a `public`
//! function that nothing in the project names, which could be `external`.
//! C3 checks every function declared `public` (in a contract, a library
//! too, implemented or not), other than a constructor, not marked `virtual`
//! and not marked `override`, outside an abstract contract, and counts the
//! identifiers whose resolved declaration is the function: a bare name,
//! called or not (`f()`, `g = f`, `f.selector`). A member access is not an
//! identifier, so a function used only as `this.f()`, `super.f()` or
//! `C.f()` counts as unused. C3 reports the function.
//!
//! The port is a project pass: the names that resolve to a function are
//! collected once per run, over every source of the compilation
//! (`dead_code::Used`), and only functions in the project's own files are
//! emitted.

use super::{Severity, SolLint, UnusedPublicFunction, dead_code::Used};
use crate::linter::{Lint, ProjectLintEmitter, ProjectLintPass, ProjectSource};
use solar::{
    ast::{ContractKind, FunctionKind, Visibility},
    interface::source_map::FileName,
    sema::{Gcx, hir::FunctionId},
};

declare_c3_lint!(
    UNUSED_PUBLIC_FUNCTION,
    Severity::Info,
    "unused-public-function",
    "public function is not used internally and could be external"
);

/// A function C3 checks.
fn candidate(gcx: Gcx<'_>, fid: FunctionId) -> bool {
    let func = gcx.hir.function(fid);
    func.visibility == Visibility::Public
        && !func.is_yul
        && func.gettee.is_none()
        && !matches!(func.kind, FunctionKind::Constructor | FunctionKind::Modifier)
        && !func.override_
        && !func.marked_virtual
        && func.contract.is_none_or(|c| gcx.hir.contract(c).kind != ContractKind::AbstractContract)
}

impl<'ast> ProjectLintPass<'ast> for UnusedPublicFunction {
    fn check_project(&mut self, ctx: &ProjectLintEmitter<'_, '_>, sources: &[ProjectSource<'ast>]) {
        if !ctx.is_lint_enabled(UNUSED_PUBLIC_FUNCTION.id()) {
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
                ctx.emit(source, &UNUSED_PUBLIC_FUNCTION, func.span);
            }
        }
    }
}
