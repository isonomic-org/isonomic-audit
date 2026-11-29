// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! C3 `void-constructor` (low/void_constructor.rs): a constructor's header
//! calls a base contract's constructor, and that base has none. As in C3,
//! a call in the inheritance list (`contract C is B()`) is not reported:
//! C3's AST does not tell it apart from a plain base.

use super::{Severity, SolLint, VoidConstructor};
use crate::linter::{LateLintPass, LintContext};
use solar::sema::{Gcx, hir};

declare_c3_lint!(
    VOID_CONSTRUCTOR,
    Severity::Low,
    "void-constructor",
    "call to a base constructor that is not defined"
);

impl<'gcx> LateLintPass<'gcx> for VoidConstructor {
    fn check_function(
        &mut self,
        ctx: &LintContext,
        gcx: Gcx<'gcx>,
        func: &'gcx hir::Function<'gcx>,
    ) {
        if !func.kind.is_constructor() {
            return;
        }
        for modifier in func.modifiers {
            if let Some(base) = modifier.id.as_contract()
                && gcx.hir.contract(base).ctor.is_none()
            {
                ctx.emit(&VOID_CONSTRUCTOR, modifier.span);
            }
        }
    }
}
