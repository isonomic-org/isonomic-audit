// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! C3 `nested-struct-in-mapping` (high/nested_struct_in_mapping.rs): a
//! variable of type `mapping(K => S)` where the struct `S` has a member
//! whose type names a struct, in a file whose first pragma's first
//! comparator is below 0.5. Before 0.5 such a public mapping compiled but
//! its getter returned wrong values. C3 reports the variable.

use super::{NestedStructInMapping, Severity, SolLint, ast_unit, first_pragma_below};
use crate::linter::{LateLintPass, LintContext};
use solar::sema::{
    Gcx,
    hir::{self, ItemId, TypeKind},
};

declare_c3_lint!(
    NESTED_STRUCT_IN_MAPPING,
    Severity::Med,
    "nested-struct-in-mapping",
    "mapping to a struct with a nested struct on a compiler before 0.5"
);

/// C3 looks for `struct` in the member's type string, so a struct anywhere
/// in the type counts: an array or mapping of structs, a function type
/// taking one.
fn names_struct(gcx: Gcx<'_>, ty: &hir::Type<'_>) -> bool {
    match &ty.kind {
        TypeKind::Custom(ItemId::Struct(_)) => true,
        TypeKind::Array(array) => names_struct(gcx, &array.element),
        TypeKind::Mapping(map) => names_struct(gcx, &map.key) || names_struct(gcx, &map.value),
        TypeKind::Function(f) => f
            .parameters
            .iter()
            .chain(f.returns.iter())
            .any(|&v| names_struct(gcx, &gcx.hir.variable(v).ty)),
        _ => false,
    }
}

impl<'gcx> LateLintPass<'gcx> for NestedStructInMapping {
    fn check_var(&mut self, ctx: &LintContext, gcx: Gcx<'gcx>, var: &'gcx hir::Variable<'gcx>) {
        let TypeKind::Mapping(map) = &var.ty.kind else { return };
        let TypeKind::Custom(ItemId::Struct(sid)) = map.value.kind else { return };
        let nested = gcx
            .hir
            .strukt(sid)
            .fields
            .iter()
            .any(|&field| names_struct(gcx, &gcx.hir.variable(field).ty));
        if nested && ast_unit(gcx, var.span).is_some_and(|unit| first_pragma_below(unit, 5)) {
            ctx.emit(&NESTED_STRUCT_IN_MAPPING, var.span);
        }
    }
}
