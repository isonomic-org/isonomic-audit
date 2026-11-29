// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! C3 `signed-integer-storage-array` (high/signed_integer_storage_array.rs):
//! an inline array with a negated element assigned to a state variable
//! that is a one-dimensional array of signed integers, in a file whose
//! first pragma allows a compiler from 0.4.0 to 0.5.9. Those compilers
//! stored wrong values in such an array. C3 reports the inline array.

use super::{ALL_0_4, Severity, SignedIntegerStorageArray, SolLint, ast_unit, pragma_allows};
use crate::linter::{LateLintPass, LintContext};
use solar::{
    ast::{ElementaryType, UnOpKind},
    sema::{
        Gcx,
        hir::{self, ExprKind, TypeKind},
    },
};

declare_c3_lint!(
    SIGNED_INTEGER_STORAGE_ARRAY,
    Severity::Med,
    "signed-integer-storage-array",
    "negative value in a signed integer storage array on a compiler before 0.5.10"
);

impl<'gcx> LateLintPass<'gcx> for SignedIntegerStorageArray {
    fn check_expr(&mut self, ctx: &LintContext, gcx: Gcx<'gcx>, expr: &'gcx hir::Expr<'gcx>) {
        let ExprKind::Assign(lhs, _, rhs) = &expr.kind else { return };
        let ExprKind::Array(elems) = &rhs.kind else { return };
        if !elems.iter().any(|e| matches!(&e.kind, ExprKind::Unary(op, _) if op.kind == UnOpKind::Neg))
        {
            return;
        }
        // C3 matches the type `int<N>[<M>] storage ref` of a bare name: a
        // state variable, one dimension, signed elements.
        if !matches!(lhs.kind, ExprKind::Ident(_)) {
            return;
        }
        let Some(vid) = gcx.resolved_variable(lhs) else { return };
        let var = gcx.hir.variable(vid);
        let signed = matches!(&var.ty.kind, TypeKind::Array(array)
            if matches!(array.element.kind, TypeKind::Elementary(ElementaryType::Int(_))));
        if !var.kind.is_state() || !signed {
            return;
        }
        if ast_unit(gcx, expr.span)
            .is_some_and(|unit| pragma_allows(unit, &[ALL_0_4, (5, 0..=9)]))
        {
            ctx.emit(&SIGNED_INTEGER_STORAGE_ARRAY, rhs.span);
        }
    }
}
