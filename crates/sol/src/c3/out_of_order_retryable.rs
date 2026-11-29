// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! C3 `out-of-order-retryable` (high/out_of_order_retryable.rs): an
//! implemented public or external function that, with what it reaches,
//! makes two or more calls to `createRetryableTicket`,
//! `outboundTransferCustomRefund` or `unsafeCreateRetryableTicket`. Those
//! tickets for the other chain can be retried in any order if they fail,
//! so the function must not rely on their order. C3 counts the calls whose
//! callee is a member access of one of those names, with call options
//! (`i.createRetryableTicket{value: v}(...)`) not being one, in the
//! function and in what C3's per-contract call graph visits from it
//! (`ContractGraph`), for each deployable contract whose graph holds the
//! function; it reports the function once if any count reaches two.

use super::{ContractGraph, OutOfOrderRetryable, Severity, SolLint, calls_in};
use crate::linter::{LateLintPass, LintContext};
use solar::{
    ast::{ContractKind, Visibility},
    sema::{
        Gcx,
        hir::{self, ExprKind},
    },
};

declare_c3_lint!(
    OUT_OF_ORDER_RETRYABLE,
    Severity::Med,
    "out-of-order-retryable",
    "more than one retryable ticket in one function"
);

const TICKETS: &[&str] =
    &["createRetryableTicket", "outboundTransferCustomRefund", "unsafeCreateRetryableTicket"];

fn tickets(gcx: Gcx<'_>, fid: hir::FunctionId) -> usize {
    calls_in(gcx, fid)
        .into_iter()
        .filter(|callee| {
            matches!(&callee.kind, ExprKind::Member(_, name) if TICKETS.contains(&name.as_str()))
        })
        .count()
}

impl<'gcx> LateLintPass<'gcx> for OutOfOrderRetryable {
    fn check_nested_function(&mut self, ctx: &LintContext, gcx: Gcx<'gcx>, fid: hir::FunctionId) {
        let func = gcx.hir.function(fid);
        if func.body.is_none()
            || func.is_yul
            || !matches!(func.visibility, Visibility::Public | Visibility::External)
        {
            return;
        }
        // A graph holds a contract's function only when the contract is in
        // the deployable one's inheritance; a library's public function can
        // be reached from any.
        let Some(owner) = func.contract else { return };
        let in_library = gcx.hir.contract(owner).kind == ContractKind::Library;
        let reported = ContractGraph::deployable(gcx)
            .filter(|&d| in_library || gcx.hir.contract(d).linearized_bases.contains(&owner))
            .any(|d| {
                let graph = ContractGraph::new(gcx, d);
                if !graph.contains(fid) {
                    return false;
                }
                let mut count = 0;
                for f in graph.visits(fid) {
                    count += tickets(gcx, f);
                    if count >= 2 {
                        return true;
                    }
                }
                false
            });
        if reported {
            ctx.emit(&OUT_OF_ORDER_RETRYABLE, func.span);
        }
    }
}
