// Copyright 2026 Anud Inc.
// Ported from C4 (THIRD_PARTY_NOTICES.md) at 97c1d10d8107:
// detectors/functions/permit_domain_signature_collision.py and
// `Contract.is_erc20` in core/declarations/contract.py.
// Copyright the C4 contributors.
// SPDX-License-Identifier: AGPL-3.0-only

//! C4 `domain-separator-collision`: in an ERC-20 token, an entry point
//! whose selector is that of `DOMAIN_SEPARATOR()`, the domain separator of
//! EIP-2612 permits, under another signature, or a `DOMAIN_SEPARATOR()`
//! that does not return `bytes32`. A contract is an ERC-20 token to C4
//! when its public and external functions and public state variables,
//! inherited ones included, have the nine signatures of the standard, the
//! optional `name()`, `symbol()` and `decimals()` among them. C4 checks
//! the derived contracts in order, the functions of each before its public
//! state variables, and reports the first entry point it finds and nothing
//! more in the run. The port reports the first one in the project's own
//! sources, so that a hit in a library does not hide one in the project.

use crate::model::{self, derived};
use isonomic_audit_sol::{host::config::lint::Severity, sol::SolLint};
use solar::{
    ast::ElementaryType,
    sema::{
        Gcx,
        hir::{ContractId, FunctionId, SourceId, TypeKind},
    },
};
use solar_lint::{Lint, ProjectLintContext, ProjectLintPass, ProjectSource};

declare_c4_lint!(
    DOMAIN_SEPARATOR_COLLISION,
    Severity::Med,
    "domain-separator-collision",
    "signature collides with `DOMAIN_SEPARATOR()`"
);

const DOMAIN_SEPARATOR: &str = "DOMAIN_SEPARATOR()";
/// The selector of `DOMAIN_SEPARATOR()`.
const SELECTOR: [u8; 4] = [0x36, 0x44, 0xe5, 0x15];

const ERC20: &[&str] = &[
    "totalSupply()",
    "balanceOf(address)",
    "transfer(address,uint256)",
    "transferFrom(address,address,uint256)",
    "approve(address,uint256)",
    "allowance(address,address)",
    "name()",
    "symbol()",
    "decimals()",
];

fn is_bytes32(ty: &solar::sema::hir::Type<'_>) -> bool {
    matches!(ty.kind, TypeKind::Elementary(ElementaryType::FixedBytes(size)) if size.bytes() == 32)
}

/// The colliding entry points of `cid`, in C4's order, if it is a token.
fn collisions(gcx: Gcx<'_>, cid: ContractId) -> Vec<(SourceId, solar::interface::Span)> {
    let entries: Vec<FunctionId> =
        gcx.interface_functions(cid).all().iter().map(|f| f.id).collect();
    let signature = |f: FunctionId| gcx.item_signature(f.into());
    let signatures: Vec<&str> = entries.iter().map(|&f| signature(f)).collect();
    let mut out = Vec::new();
    if !ERC20.iter().all(|s| signatures.contains(s)) {
        return out;
    }
    // Functions first, then the getters of public state variables.
    let (getters, funcs): (Vec<FunctionId>, Vec<FunctionId>) =
        entries.into_iter().partition(|&f| gcx.hir.function(f).gettee.is_some());
    for fid in funcs.into_iter().chain(getters) {
        let func = gcx.hir.function(fid);
        let sig = signature(fid);
        let collides = sig != DOMAIN_SEPARATOR && gcx.function_selector(fid).0 == SELECTOR;
        let wrong_return = sig == DOMAIN_SEPARATOR
            && match func.gettee {
                Some(var) => !is_bytes32(&gcx.hir.variable(var).ty),
                None => func.returns.first().is_none_or(|&r| !is_bytes32(&gcx.hir.variable(r).ty)),
            };
        if collides || wrong_return {
            out.push(match func.gettee {
                Some(var) => (gcx.hir.variable(var).source, gcx.hir.variable(var).span),
                None => (func.source, func.span),
            });
        }
    }
    out
}

impl<'ast> ProjectLintPass<'ast> for super::DomainSeparatorCollision {
    fn check_project(&mut self, ctx: &ProjectLintContext<'_, '_>, sources: &[ProjectSource<'ast>]) {
        if !ctx.is_lint_enabled(DOMAIN_SEPARATOR_COLLISION.id()) {
            return;
        }
        let gcx = ctx.gcx();
        // The first hit in the project's own sources: a hit C4 would find
        // first in a library is not reported, and must not hide this one.
        let first = derived(gcx)
            .into_iter()
            .flat_map(|c| collisions(gcx, c))
            .find(|&(source, _)| model::in_project(gcx, sources, source));
        if let Some((source, span)) = first {
            model::emit(ctx, sources, &DOMAIN_SEPARATOR_COLLISION, source, span);
        }
    }
}
