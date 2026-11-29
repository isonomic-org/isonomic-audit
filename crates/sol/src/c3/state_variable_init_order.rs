// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! C3 `state-variable-init-order` (low/state_variable_init_order.rs): a
//! state variable whose initializer makes a call that reads (in the call
//! or in any function or modifier it reaches) a state variable written by
//! the constructor of another contract in the inheritance of a deployable
//! contract. Built through the IR pipeline, all initializers run before
//! any constructor, so the value read differs from the legacy pipeline,
//! which runs each contract's initializers just before its constructor.
//! Constructor writes are found as C3 finds them (`StorageWrites`). C3
//! reports the variable.

use super::{Names, Severity, SolLint, StateVariableInitOrder, StorageWrites, reachable};
use crate::linter::{LateLintPass, LintContext};
use solar::{
    ast::ContractKind,
    sema::{
        Gcx,
        hir::{self, ExprKind, Visit},
    },
};
use std::{collections::HashSet, ops::ControlFlow};

declare_c3_lint!(
    STATE_VARIABLE_INIT_ORDER,
    Severity::Low,
    "state-variable-init-order",
    "state variable's initial value relies on another contract's constructor"
);

impl<'gcx> LateLintPass<'gcx> for StateVariableInitOrder {
    fn check_var(&mut self, ctx: &LintContext, gcx: Gcx<'gcx>, var: &'gcx hir::Variable<'gcx>) {
        let (Some(owner), Some(init), true) = (var.contract, var.initializer, var.kind.is_state())
        else {
            return;
        };
        let read = read_by_calls(gcx, init);
        if read.is_empty() {
            return;
        }
        let hir = &gcx.hir;
        let relies = hir.contracts().filter(|c| c.kind == ContractKind::Contract).any(|deployed| {
            deployed.linearized_bases.contains(&owner)
                && deployed.linearized_bases.iter().any(|&base| {
                    base != owner
                        && hir.contract(base).ctor.is_some_and(|ctor| {
                            StorageWrites::of(gcx, ctor).state.iter().any(|v| read.contains(v))
                        })
                })
        });
        if relies {
            ctx.emit(&STATE_VARIABLE_INIT_ORDER, var.span);
        }
    }
}

/// The variables named by each call in `init` and by every function and
/// modifier such a call reaches.
fn read_by_calls<'gcx>(gcx: Gcx<'gcx>, init: &'gcx hir::Expr<'gcx>) -> HashSet<hir::VariableId> {
    let mut calls = Calls { hir: &gcx.hir, found: Vec::new() };
    let _ = calls.visit_expr(init);
    let mut read = HashSet::new();
    for call in calls.found {
        let mut names = Names::new(gcx);
        let _ = names.visit_expr(call);
        read.extend(names.variables);
        for entry in names.functions {
            for f in reachable(gcx, entry) {
                let mut inner = Names::new(gcx);
                let _ = inner.visit_nested_function(f);
                read.extend(inner.variables);
            }
        }
    }
    read
}

/// Every call expression, nested ones included.
struct Calls<'gcx> {
    hir: &'gcx hir::Hir<'gcx>,
    found: Vec<&'gcx hir::Expr<'gcx>>,
}

impl<'gcx> Visit<'gcx> for Calls<'gcx> {
    type BreakValue = ();

    fn hir(&self) -> &'gcx hir::Hir<'gcx> {
        self.hir
    }

    fn visit_expr(&mut self, expr: &'gcx hir::Expr<'gcx>) -> ControlFlow<()> {
        if matches!(expr.kind, ExprKind::Call(..)) {
            self.found.push(expr);
        }
        self.walk_expr(expr)
    }
}
