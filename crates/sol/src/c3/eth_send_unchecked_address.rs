// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! C3 `eth-send-unchecked-address` (high/eth_send_unchecked_address.rs):
//! an entry point of a deployable contract that sends ETH with no check on
//! any address on the way. C3 takes each entry point of each deployable
//! contract and walks its per-contract call graph (`ContractGraph`) for
//! every deployable contract whose graph holds the function: what it
//! visits from the function (`ContractGraph::visits`, the function's
//! modifiers and the calls they make included) must send ETH and hold no
//! binary operation, of any operator, with an operand whose type is
//! `address` or `address payable`. A function with a modifier named
//! `onlyOwner` or `requiresAuth`, or whose name holds `onlyRole`, is left
//! out.
//!
//! ETH is sent by call options that name `value` on a `call` member or on
//! something that is not a member access at all (`new C{value: v}()`), or
//! by a call of a member named `transfer`, `send` or `sendValue` on an
//! `address`. Inline assembly is not looked into. C3 reports the function.
//!
//! The port is a project pass, so each deployable contract's graph is
//! built once per run, and each function's own facts are found once; only
//! functions in the project's own files are emitted.

use super::{
    ContractGraph, EthSendUncheckedAddress, Severity, SolLint,
    reentrancy_state_change::is_address,
};
use crate::linter::{Lint, ProjectLintEmitter, ProjectLintPass, ProjectSource};
use solar::{
    interface::source_map::FileName,
    sema::{
        Gcx,
        hir::{self, ExprKind, FunctionId, Visit},
    },
};
use std::{
    collections::{BTreeSet, HashMap},
    ops::ControlFlow,
};

declare_c3_lint!(
    ETH_SEND_UNCHECKED_ADDRESS,
    Severity::Med,
    "eth-send-unchecked-address",
    "ETH is sent with no check on any address"
);

/// Whether a function or modifier sends ETH and whether it compares an
/// address, as C3's `AddressChecksAndCallWithValueTracker` sees one node.
#[derive(Default, Clone, Copy)]
struct Facts {
    sends: bool,
    checks: bool,
}

struct Finder<'gcx> {
    gcx: Gcx<'gcx>,
    out: Facts,
}

impl<'gcx> Visit<'gcx> for Finder<'gcx> {
    type BreakValue = ();

    fn hir(&self) -> &'gcx hir::Hir<'gcx> {
        &self.gcx.hir
    }

    fn visit_stmt(&mut self, stmt: &'gcx hir::Stmt<'gcx>) -> ControlFlow<()> {
        if matches!(stmt.kind, hir::StmtKind::AssemblyBlock(..)) {
            return ControlFlow::Continue(());
        }
        self.walk_stmt(stmt)
    }

    fn visit_expr(&mut self, expr: &'gcx hir::Expr<'gcx>) -> ControlFlow<()> {
        let gcx = self.gcx;
        match &expr.kind {
            ExprKind::CallOptions(callee, options)
                if options.args.iter().any(|a| a.name.as_str() == "value")
                    && !matches!(&callee.kind, ExprKind::Member(_, n) if n.as_str() != "call") =>
            {
                self.out.sends = true
            }
            ExprKind::Call(callee, ..)
                if matches!(&callee.kind, ExprKind::Member(base, n)
                    if matches!(n.as_str(), "transfer" | "send" | "sendValue")
                        && is_address(gcx, base)) =>
            {
                self.out.sends = true
            }
            ExprKind::Binary(lhs, _, rhs)
                if is_address(gcx, lhs.peel_parens()) || is_address(gcx, rhs.peel_parens()) =>
            {
                self.out.checks = true
            }
            _ => {}
        }
        self.walk_expr(expr)
    }
}

/// The modifier names C3 takes for an access check.
fn guarded(gcx: Gcx<'_>, fid: FunctionId) -> bool {
    let map = gcx.sess.source_map();
    gcx.hir.function(fid).modifiers.iter().any(|m| {
        // C3 reads the whole path of a qualified name.
        let span = if m.qualified { m.span.with_hi(m.name_span.hi()) } else { m.name_span };
        let name: String = map.span_to_snippet(span).unwrap_or_default();
        let name: String = name.chars().filter(|c| !c.is_whitespace()).collect();
        name.contains("onlyRole") || name == "onlyOwner" || name == "requiresAuth"
    })
}

impl<'ast> ProjectLintPass<'ast> for EthSendUncheckedAddress {
    fn check_project(&mut self, ctx: &ProjectLintEmitter<'_, '_>, sources: &[ProjectSource<'ast>]) {
        if !ctx.is_lint_enabled(ETH_SEND_UNCHECKED_ADDRESS.id()) {
            return;
        }
        let gcx = ctx.gcx();
        let graphs: Vec<ContractGraph<'_>> =
            ContractGraph::deployable(gcx).map(|c| ContractGraph::new(gcx, c)).collect();
        let entries: BTreeSet<FunctionId> = graphs.iter().flat_map(|g| g.entry_points()).collect();
        let mut facts: HashMap<FunctionId, Facts> = HashMap::new();
        let mut of = |fid: FunctionId| {
            *facts.entry(fid).or_insert_with(|| {
                let mut finder = Finder { gcx, out: Facts::default() };
                let _ = finder.visit_nested_function(fid);
                finder.out
            })
        };
        for fid in entries {
            if guarded(gcx, fid) {
                continue;
            }
            let reported = graphs.iter().filter(|g| g.contains(fid)).any(|g| {
                let (mut sends, mut checks) = (false, false);
                for f in g.visits(fid) {
                    let facts = of(f);
                    sends |= facts.sends;
                    checks |= facts.checks;
                }
                sends && !checks
            });
            if !reported {
                continue;
            }
            let func = gcx.hir.function(fid);
            let FileName::Real(path) = &gcx.hir.source(func.source).file.name else { continue };
            if let Some(source) = sources.iter().find(|s| &s.path == path) {
                ctx.emit(source, &ETH_SEND_UNCHECKED_ADDRESS, func.span);
            }
        }
    }
}
