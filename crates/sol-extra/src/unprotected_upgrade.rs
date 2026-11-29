// Copyright 2026 Anud Inc.
// Ported from C4 (THIRD_PARTY_NOTICES.md) at 97c1d10d8107:
// detectors/statements/unprotected_upgradeable.py and
// `Contract.is_upgradeable` in core/declarations/contract.py.
// Copyright the C4 contributors.
// SPDX-License-Identifier: AGPL-3.0-only

//! C4 `unprotected-upgrade`: an upgradeable contract whose logic contract
//! anyone can initialize and then destroy. For each derived contract C4
//! reports the contract when all of these hold:
//!
//! - it is upgradeable: when a contract named `Initializable` is visible
//!   in its file (declared there or imported, directly or through another
//!   import), it inherits that contract; otherwise its name or a base's
//!   name contains `upgradeable`, `upgradable` or `initializable`, in any
//!   case;
//! - no constructor of it or its bases invokes a modifier named
//!   `initializer` or calls, itself or through what it reaches, a function
//!   named `_disableInitializers`;
//! - an entry point reaches a `delegatecall` on an address, or else a
//!   `selfdestruct` (the Yul builtin is not one);
//! - its functions with a modifier named `initializer` or
//!   `reinitializer`, those also invoking `onlyProxy` or
//!   `onlyDelegateCall` left out, write state, themselves or through what
//!   they reach, that no constructor writes.

use crate::model::{self, Call, calls, derived, entry_points, explore, functions};
use isonomic_audit_sol::{host::config::lint::Severity, sol::SolLint};
use solar::{
    ast::FunctionKind,
    sema::{
        Gcx,
        builtins::Builtin,
        hir::{ContractId, FunctionId, SourceId, VariableId},
    },
};
use solar_lint::{Lint, ProjectLintContext, ProjectLintPass, ProjectSource};
use std::collections::HashSet;

declare_c4_lint!(
    UNPROTECTED_UPGRADE,
    Severity::High,
    "unprotected-upgrade",
    "upgradeable contract whose initializer anyone can call before destroying it"
);

/// The sources visible from `source`: itself and what it imports,
/// transitively.
fn scope(gcx: Gcx<'_>, source: SourceId) -> HashSet<SourceId> {
    let mut seen = HashSet::from([source]);
    let mut todo = vec![source];
    while let Some(s) = todo.pop() {
        for &(_, imported) in gcx.hir.source(s).imports {
            if seen.insert(imported) {
                todo.push(imported);
            }
        }
    }
    seen
}

fn is_upgradeable(gcx: Gcx<'_>, cid: ContractId) -> bool {
    let contract = gcx.hir.contract(cid);
    let visible = scope(gcx, contract.source);
    let initializable: Vec<ContractId> = gcx
        .hir
        .contracts_enumerated()
        .filter(|(_, c)| c.name.as_str() == "Initializable" && visible.contains(&c.source))
        .map(|(id, _)| id)
        .collect();
    let bases = contract.linearized_bases;
    if !initializable.is_empty() {
        return bases.iter().skip(1).any(|b| initializable.contains(b));
    }
    bases.iter().any(|&b| {
        let name = gcx.hir.contract(b).name.as_str().to_lowercase();
        ["upgradeable", "upgradable", "initializable"].iter().any(|n| name.contains(n))
    })
}

fn constructors(gcx: Gcx<'_>, cid: ContractId) -> Vec<FunctionId> {
    functions(gcx, cid)
        .into_iter()
        .map(|f| f.id)
        .filter(|&f| gcx.hir.function(f).kind == FunctionKind::Constructor)
        .collect()
}

fn named(gcx: Gcx<'_>, fid: FunctionId, name: &str) -> bool {
    gcx.hir.function(fid).name.is_some_and(|n| n.as_str() == name)
}

fn has_initializing_protection(gcx: Gcx<'_>, cid: ContractId, ctors: &[FunctionId]) -> bool {
    ctors.iter().any(|&f| {
        model::modifier_names(gcx, f).iter().any(|m| m == "initializer")
            || explore(gcx, Some(cid), f).iter().skip(1).any(|&g| {
                gcx.hir.function(g).kind != FunctionKind::Modifier
                    && named(gcx, g, "_disableInitializers")
            })
    })
}

fn can_be_destroyed(gcx: Gcx<'_>, cid: ContractId) -> bool {
    entry_points(gcx, cid).into_iter().any(|f| {
        let reached = explore(gcx, Some(cid), f);
        let all: Vec<Call> = reached.iter().flat_map(|&g| calls(gcx, Some(cid), g)).collect();
        all.iter().any(|c| matches!(c, Call::Delegatecall))
            || all.iter().any(|c| matches!(c, Call::Builtin(Builtin::Selfdestruct)))
    })
}

fn written(gcx: Gcx<'_>, cid: ContractId, fid: FunctionId) -> HashSet<VariableId> {
    explore(gcx, Some(cid), fid)
        .into_iter()
        .flat_map(|g| model::state_variables_written(gcx, g))
        .collect()
}

impl<'ast> ProjectLintPass<'ast> for super::UnprotectedUpgrade {
    fn check_project(&mut self, ctx: &ProjectLintContext<'_, '_>, sources: &[ProjectSource<'ast>]) {
        if !ctx.is_lint_enabled(UNPROTECTED_UPGRADE.id()) {
            return;
        }
        let gcx = ctx.gcx();
        for cid in derived(gcx) {
            if !is_upgradeable(gcx, cid) {
                continue;
            }
            let ctors = constructors(gcx, cid);
            if has_initializing_protection(gcx, cid, &ctors) || !can_be_destroyed(gcx, cid) {
                continue;
            }
            let inits = functions(gcx, cid).into_iter().map(|f| f.id).filter(|&f| {
                let names = model::modifier_names(gcx, f);
                names.iter().any(|m| m == "initializer" || m == "reinitializer")
                    && !names.iter().any(|m| m == "onlyProxy" || m == "onlyDelegateCall")
            });
            let by_inits: HashSet<VariableId> = inits.flat_map(|f| written(gcx, cid, f)).collect();
            let by_ctors: HashSet<VariableId> =
                ctors.iter().flat_map(|&f| written(gcx, cid, f)).collect();
            if by_inits.difference(&by_ctors).next().is_some() {
                let contract = gcx.hir.contract(cid);
                model::emit(ctx, sources, &UNPROTECTED_UPGRADE, contract.source, contract.span);
            }
        }
    }
}
