// Copied from C2 (THIRD_PARTY_NOTICES.md) at 4be7c860532e: crates/lint/src/sol/low/reentrancy_events.rs
// Copyright the C2 contributors.
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{ReentrancyEvents, calls_loop::is_state_mutating_external_call};
use crate::{
    linter::{LateLintPass, LintContext},
    sol::{
        Severity, SolLint,
        analysis::{
            DEFAULT_HELPER_ANALYSIS_CACHE_LIMIT, HelperAnalysisCache, dispatched_function,
            for_each_child, is_exit_call, loop_stmts, loop_update,
        },
    },
};
use solar::{
    interface::Span,
    sema::{
        Gcx,
        builtins::Builtin,
        hir::{
            self, BinOpKind, Block, ContractId, Expr, ExprKind, Function, FunctionId, LoopSource,
            Stmt, StmtKind,
        },
    },
};
use std::collections::{HashMap, HashSet};

declare_forge_lint!(
    REENTRANCY_EVENTS,
    Severity::Low,
    "reentrancy-events",
    "event emitted after an external call; reentrancy can reorder or fabricate logs that off-chain consumers rely on"
);

impl<'gcx> LateLintPass<'gcx> for ReentrancyEvents {
    fn check_function(&mut self, ctx: &LintContext, gcx: Gcx<'gcx>, func: &'gcx Function<'gcx>) {
        let Some(body) = func.body else { return };
        Analyzer::new(ctx, gcx, func.contract).analyze_callable(func, body, false);
    }
}

type Placeholder<'gcx> = Option<(&'gcx [hir::Modifier<'gcx>], usize, Block<'gcx>)>;

/// How control can leave a piece of code. Each exit kind records whether an external call was
/// seen on some path reaching it; `None` means no path exits that way. Aborting paths
/// (`revert`, `require(false)`, ...) are simply absent, so they cannot taint later statements.
#[derive(Clone, Copy, Debug, Default)]
struct Exits {
    fallthrough: Option<bool>,
    return_: Option<bool>,
    break_: Option<bool>,
    continue_: Option<bool>,
}

impl Exits {
    fn fallthrough(tainted: bool) -> Self {
        Self { fallthrough: Some(tainted), ..Self::default() }
    }

    fn return_(tainted: bool) -> Self {
        Self { return_: Some(tainted), ..Self::default() }
    }

    fn break_(tainted: bool) -> Self {
        Self { break_: Some(tainted), ..Self::default() }
    }

    fn continue_(tainted: bool) -> Self {
        Self { continue_: Some(tainted), ..Self::default() }
    }

    fn merge(&mut self, other: Self) {
        self.fallthrough = join(self.fallthrough, other.fallthrough);
        self.return_ = join(self.return_, other.return_);
        self.break_ = join(self.break_, other.break_);
        self.continue_ = join(self.continue_, other.continue_);
    }

    /// State of the paths that return to the caller normally.
    fn normal(self) -> Option<bool> {
        join(self.fallthrough, self.return_)
    }
}

/// Joins two path states: reachable if either is, tainted if either is.
fn join(lhs: Option<bool>, rhs: Option<bool>) -> Option<bool> {
    match (lhs, rhs) {
        (Some(lhs), Some(rhs)) => Some(lhs || rhs),
        _ => lhs.or(rhs),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct InlineCallKey {
    func_id: FunctionId,
    external_call_seen: bool,
    suppress_inline_reports: bool,
}

struct Analyzer<'ctx, 's, 'c, 'gcx> {
    ctx: &'ctx LintContext<'s, 'c>,
    gcx: Gcx<'gcx>,
    /// Contract being analysed; `this.f()` and `super.f()` resolve against it, also inside
    /// inlined helpers (runtime `this`).
    enclosing_contract: Option<ContractId>,
    call_stack: Vec<FunctionId>,
    inline_cache: HelperAnalysisCache<InlineCallKey, Exits>,
    /// Whether a helper can ever perform an external call; used where a recursive edge is cut.
    external_call_reachability: HashMap<FunctionId, bool>,
    /// Set when a reachability walk hit a recursive edge, so a negative result is inconclusive.
    reachability_cut: bool,
    emitted: HashSet<Span>,
    /// Inside a helper entered with a clean state: the helper's own pass reports its emits.
    suppress_inline_reports: bool,
    /// Set by an inlined callee with no normal exit, so the enclosing statement aborts.
    expr_aborted: bool,
}

include!("reentrancy_events_parts/part1.rs");
