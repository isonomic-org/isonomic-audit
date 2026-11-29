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
//!
//! The port is a project pass, so each deployable contract's graph is
//! built once per run, as in C3, and the count of each function's own
//! ticket calls is taken once; only functions in the project's own files
//! are emitted.

use super::{ContractGraph, OutOfOrderRetryable, Severity, SolLint, calls_in};
use crate::linter::{Lint, ProjectLintEmitter, ProjectLintPass, ProjectSource};
use solar::{
    ast::Visibility,
    interface::source_map::FileName,
    sema::{
        Gcx,
        hir::{self, ExprKind},
    },
};
use std::collections::{BTreeSet, HashMap};

declare_c3_lint!(
    OUT_OF_ORDER_RETRYABLE,
    Severity::Med,
    "out-of-order-retryable",
    "more than one retryable ticket in one function"
);

const TICKETS: &[&str] =
    &["createRetryableTicket", "outboundTransferCustomRefund", "unsafeCreateRetryableTicket"];

/// The ticket calls a function or modifier makes itself, counted once.
struct Tickets<'gcx> {
    gcx: Gcx<'gcx>,
    counted: HashMap<hir::FunctionId, usize>,
}

impl Tickets<'_> {
    fn of(&mut self, fid: hir::FunctionId) -> usize {
        let gcx = self.gcx;
        *self.counted.entry(fid).or_insert_with(|| {
            calls_in(gcx, fid)
                .into_iter()
                .filter(|callee| {
                    matches!(&callee.kind,
                        ExprKind::Member(_, name) if TICKETS.contains(&name.as_str()))
                })
                .count()
        })
    }
}

/// An implemented public or external function, as C3 lists them.
fn entry_candidate(gcx: Gcx<'_>, fid: hir::FunctionId) -> bool {
    let func = gcx.hir.function(fid);
    func.body.is_some()
        && !func.is_yul
        && matches!(func.visibility, Visibility::Public | Visibility::External)
}

impl<'ast> ProjectLintPass<'ast> for OutOfOrderRetryable {
    fn check_project(&mut self, ctx: &ProjectLintEmitter<'_, '_>, sources: &[ProjectSource<'ast>]) {
        if !ctx.is_lint_enabled(OUT_OF_ORDER_RETRYABLE.id()) {
            return;
        }
        let gcx = ctx.gcx();
        let mut tickets = Tickets { gcx, counted: HashMap::new() };
        let mut reported = BTreeSet::new();
        for deployable in ContractGraph::deployable(gcx) {
            let graph = ContractGraph::new(gcx, deployable);
            // A graph with no ticket call cannot report. One call can still
            // count twice: C3 visits the entry and then walks from it, so a
            // function that calls itself is counted again.
            if graph.nodes().all(|f| tickets.of(f) == 0) {
                continue;
            }
            for fid in graph.nodes() {
                if reported.contains(&fid) || !entry_candidate(gcx, fid) {
                    continue;
                }
                let mut count = 0;
                for f in graph.visits(fid) {
                    count += tickets.of(f);
                    if count >= 2 {
                        reported.insert(fid);
                        break;
                    }
                }
            }
        }
        for fid in reported {
            let func = gcx.hir.function(fid);
            let FileName::Real(path) = &gcx.hir.source(func.source).file.name else { continue };
            if let Some(source) = sources.iter().find(|s| &s.path == path) {
                ctx.emit(source, &OUT_OF_ORDER_RETRYABLE, func.span);
            }
        }
    }
}
