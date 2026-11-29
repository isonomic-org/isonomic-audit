// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! C3 `dynamic-array-length-assignment` (high/dynamic_array_length_assignment.rs):
//! a write to `.length` of a dynamic array in storage: assigned, compound
//! assigned, incremented, decremented or deleted. Before 0.6 this resized
//! the array in place, and a large length let later writes reach any
//! storage slot. As in C3 the array must be a storage reference (a state
//! variable or a part of storage), not a local storage pointer, and
//! `bytes` does not count.

use super::{DynamicArrayLengthAssignment, Severity, SolLint, is_storage_ref};
use crate::linter::{LateLintPass, LintContext};
use solar::{
    ast::UnOpKind,
    sema::{
        Gcx,
        hir::{self, ExprKind},
        ty::TyKind,
    },
};

declare_c3_lint!(
    DYNAMIC_ARRAY_LENGTH_ASSIGNMENT,
    Severity::Med,
    "dynamic-array-length-assignment",
    "length of a storage array is assigned directly"
);

impl<'gcx> LateLintPass<'gcx> for DynamicArrayLengthAssignment {
    fn check_expr(&mut self, ctx: &LintContext, gcx: Gcx<'gcx>, expr: &'gcx hir::Expr<'gcx>) {
        let target = match &expr.kind {
            ExprKind::Assign(lhs, ..) => *lhs,
            ExprKind::Delete(target) => *target,
            ExprKind::Unary(op, target)
                if matches!(
                    op.kind,
                    UnOpKind::PreInc | UnOpKind::PostInc | UnOpKind::PreDec | UnOpKind::PostDec
                ) =>
            {
                *target
            }
            _ => return,
        };
        let mut written = Vec::new();
        lvalues(target, &mut written);
        for lvalue in written {
            if let ExprKind::Member(base, name) = &lvalue.kind
                && name.as_str() == "length"
                && is_storage_ref(gcx, base)
                && gcx.type_of_expr(base.id).is_some_and(|ty| {
                    matches!(ty.kind, TyKind::Ref(inner, _) if matches!(inner.kind, TyKind::DynArray(_)))
                })
            {
                ctx.emit(&DYNAMIC_ARRAY_LENGTH_ASSIGNMENT, lvalue.span);
            }
        }
    }
}

/// The expressions an lvalue writes, through tuples.
fn lvalues<'a>(expr: &'a hir::Expr<'a>, out: &mut Vec<&'a hir::Expr<'a>>) {
    match &expr.kind {
        ExprKind::Tuple(elems) => elems.iter().flatten().for_each(|e| lvalues(e, out)),
        _ => out.push(expr),
    }
}
