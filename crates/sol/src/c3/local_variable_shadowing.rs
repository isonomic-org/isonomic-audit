// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! C3 `local-variable-shadowing` (low/local_variable_shadowing.rs): in a
//! contract that is neither a library nor abstract, a variable that is not
//! a state variable (a parameter, a return, a local, a struct field) and
//! has the name of a state variable of the contract or one of its bases.
//! Event and error parameters are allowed, as in C3.

use super::{LocalVariableShadowing, Severity, SolLint};
use crate::linter::{LateLintPass, LintContext};
use solar::{
    ast::ContractKind,
    sema::{
        Gcx,
        hir::{self, VarKind},
    },
};
use std::collections::HashSet;

declare_c3_lint!(
    LOCAL_VARIABLE_SHADOWING,
    Severity::Low,
    "local-variable-shadowing",
    "local variable shadows a state variable"
);

impl<'gcx> LateLintPass<'gcx> for LocalVariableShadowing {
    fn check_nested_contract(&mut self, ctx: &LintContext, gcx: Gcx<'gcx>, cid: hir::ContractId) {
        let contract = gcx.hir.contract(cid);
        if matches!(contract.kind, ContractKind::Library | ContractKind::AbstractContract) {
            return;
        }
        let hir = &gcx.hir;
        let state: HashSet<_> = contract
            .linearized_bases
            .iter()
            .flat_map(|&base| hir.contract(base).variables())
            .filter_map(|v| hir.variable(v).name.map(|n| n.name))
            .collect();
        if state.is_empty() {
            return;
        }
        for vid in hir.variable_ids() {
            let var = hir.variable(vid);
            if var.contract != Some(cid)
                || matches!(
                    var.kind,
                    VarKind::State | VarKind::Global | VarKind::Event | VarKind::Error
                )
            {
                continue;
            }
            if var.name.is_some_and(|n| state.contains(&n.name)) {
                ctx.emit(&LOCAL_VARIABLE_SHADOWING, var.span);
            }
        }
    }
}
