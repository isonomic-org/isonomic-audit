// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! C3 `state-no-address-check` (low/state_no_address_check.rs): an
//! assignment to an address state variable from a parameter that the
//! function never compares, so `address(0)` can be stored. C3 checks every
//! function (any visibility, a constructor too, not a modifier):
//!
//! - the variables are the mutable state variables (not `constant`, not
//!   `immutable`) whose type string is `address` (not `address payable`)
//!   or holds `contract `: a contract or interface type, or a mapping, an
//!   array or a function type that names one, as key or as value;
//! - an assignment, of any operator, counts when its left side is a bare
//!   name of such a variable or holds a name of one anywhere (`m[k] = v`,
//!   `x[owner] = v` alike);
//! - its right side is a bare name of a parameter of the function, or
//!   holds one anywhere (`IERC20(p)`, `p + 1`);
//! - and that parameter is not named anywhere in a side of an `==` or `!=`
//!   in the function, before or after the assignment.
//!
//! Inline assembly is not looked into. C3 reports the assignment.

use super::{Severity, SolLint, StateNoAddressCheck, outside_assembly::walk_function};
use crate::linter::{LateLintPass, LintContext};
use solar::{
    ast::{ElementaryType, FunctionKind},
    sema::{
        Gcx,
        hir::{self, BinOpKind, ExprKind, FunctionId, VariableId},
        ty::{Ty, TyKind},
    },
};
use std::{collections::HashSet, ops::ControlFlow};

declare_c3_lint!(
    STATE_NO_ADDRESS_CHECK,
    Severity::Low,
    "state-no-address-check",
    "address state variable set without a check"
);

/// Whether C3's type string of `ty` names a type `pred` accepts: `ty`
/// itself, or one inside it (a reference's, an array's or a slice's
/// element, a mapping's key or value, a tuple's member, a function type's
/// parameter or return). A struct's fields are not part of its name.
pub(crate) fn names_type(ty: Ty<'_>, pred: &impl Fn(&TyKind<'_>) -> bool) -> bool {
    pred(&ty.kind)
        || match ty.kind {
            TyKind::Ref(inner, _)
            | TyKind::DynArray(inner)
            | TyKind::Array(inner, _)
            | TyKind::Slice(inner) => names_type(inner, pred),
            TyKind::Mapping(key, value) => names_type(key, pred) || names_type(value, pred),
            TyKind::Tuple(tys) => tys.iter().any(|&t| names_type(t, pred)),
            TyKind::Fn(f) => f.parameters.iter().chain(f.returns).any(|&t| names_type(t, pred)),
            _ => false,
        }
}

/// The variables named anywhere in `expr`.
fn names(gcx: Gcx<'_>, expr: &hir::Expr<'_>, out: &mut Vec<VariableId>) {
    let _ = expr.visit(&mut |e| {
        if matches!(e.kind, ExprKind::Ident(_))
            && let Some(vid) = gcx.resolved_variable(e)
        {
            out.push(vid);
        }
        ControlFlow::<()>::Continue(())
    });
}

/// A state variable C3 checks assignments to.
fn tracked(gcx: Gcx<'_>, vid: VariableId) -> bool {
    let var = gcx.hir.variable(vid);
    if !var.kind.is_state() || var.mutability.is_some() {
        return false;
    }
    let ty = gcx.type_of_item(vid.into());
    matches!(ty.kind, TyKind::Elementary(ElementaryType::Address(false)))
        || names_type(ty, &|k| matches!(k, TyKind::Contract(_)))
}

impl<'gcx> LateLintPass<'gcx> for StateNoAddressCheck {
    fn check_nested_function(&mut self, ctx: &LintContext, gcx: Gcx<'gcx>, fid: FunctionId) {
        let func = gcx.hir.function(fid);
        if func.is_yul || func.kind == FunctionKind::Modifier {
            return;
        }
        let mut checked = Vec::new();
        let mut assignments = Vec::new();
        walk_function(gcx, fid, |expr| match &expr.kind {
            ExprKind::Binary(lhs, op, rhs) if matches!(op.kind, BinOpKind::Eq | BinOpKind::Ne) => {
                names(gcx, lhs, &mut checked);
                names(gcx, rhs, &mut checked);
            }
            ExprKind::Assign(lhs, _, rhs) => assignments.push((expr.span, *lhs, *rhs)),
            _ => {}
        });
        let checked: HashSet<VariableId> = checked.into_iter().collect();
        for (span, lhs, rhs) in assignments {
            let mut left = Vec::new();
            names(gcx, lhs, &mut left);
            if !left.into_iter().any(|v| tracked(gcx, v)) {
                continue;
            }
            let mut right = Vec::new();
            names(gcx, rhs, &mut right);
            if right.into_iter().any(|v| !checked.contains(&v) && func.parameters.contains(&v)) {
                ctx.emit(&STATE_NO_ADDRESS_CHECK, span);
            }
        }
    }
}
