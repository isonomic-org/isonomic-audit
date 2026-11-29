// Copyright 2026 Anud Inc.
// Ported from C4 (THIRD_PARTY_NOTICES.md) at 97c1d10d8107:
// detectors/statements/msg_value_in_nonpayable.py.
// Copyright the C4 contributors.
// SPDX-License-Identifier: AGPL-3.0-only

//! C4 `msg-value-in-nonpayable`: a function that reads `msg.value`, in its
//! body, in a modifier it invokes or in the arguments it passes to one,
//! though no payable entry reaches it, so the value is always zero. For each derived contract C4 takes every
//! implemented function that is not payable itself, inherited ones
//! included, and the public and external functions that reach it through
//! internal calls (it among them when it is public or external); with no
//! payable one among them, it reports the function. A constructor counts
//! as public. The port reports a function once, however many derived
//! contracts have it.

use crate::model::{self, Exprs, derived, functions, internal_calls, is_public, modifiers};
use isonomic_audit_sol::{host::config::lint::Severity, sol::SolLint};
use solar::{
    ast::StateMutability,
    sema::{
        Gcx,
        builtins::Builtin,
        hir::{ContractId, FunctionId, Visit},
    },
};
use solar_lint::{Lint, ProjectLintContext, ProjectLintPass, ProjectSource};
use std::collections::{BTreeSet, HashMap, HashSet};

declare_c4_lint!(
    MSG_VALUE_IN_NONPAYABLE,
    Severity::High,
    "msg-value-in-nonpayable",
    "`msg.value` read where no payable function reaches"
);

/// Whether `fid` itself reads `msg.value`: in its body, or in the
/// arguments of a modifier or base constructor it invokes, which C4 makes
/// nodes of the function.
fn reads_msg_value(gcx: Gcx<'_>, fid: FunctionId) -> bool {
    let func = gcx.hir.function(fid);
    let Some(body) = func.body else { return false };
    let mut found = false;
    let mut walker = Exprs {
        gcx,
        f: |e: &_| found |= gcx.resolved_builtin(e) == Some(Builtin::MsgValue),
    };
    for m in func.modifiers {
        for arg in m.args.exprs() {
            let _ = walker.visit_expr(arg);
        }
    }
    for stmt in body.stmts {
        let _ = walker.visit_stmt(stmt);
    }
    found
}

fn payable(gcx: Gcx<'_>, fid: FunctionId) -> bool {
    gcx.hir.function(fid).state_mutability == StateMutability::Payable
}

/// For each function and modifier of `cid`, those that reach it through
/// internal calls, resolved in `cid`.
fn callers(gcx: Gcx<'_>, cid: ContractId) -> HashMap<FunctionId, HashSet<FunctionId>> {
    let mut nodes: Vec<FunctionId> = functions(gcx, cid).into_iter().map(|f| f.id).collect();
    nodes.extend(modifiers(gcx, cid));
    let mut reverse: HashMap<FunctionId, HashSet<FunctionId>> = HashMap::new();
    let mut seen = HashSet::new();
    while let Some(f) = nodes.pop() {
        if !seen.insert(f) {
            continue;
        }
        for g in internal_calls(gcx, Some(cid), f) {
            reverse.entry(g).or_default().insert(f);
            nodes.push(g);
        }
    }
    let mut out = HashMap::new();
    for &f in &seen {
        let mut all = HashSet::new();
        let mut todo: Vec<FunctionId> = reverse.get(&f).into_iter().flatten().copied().collect();
        while let Some(g) = todo.pop() {
            if all.insert(g) {
                todo.extend(reverse.get(&g).into_iter().flatten().copied());
            }
        }
        out.insert(f, all);
    }
    out
}

impl<'ast> ProjectLintPass<'ast> for super::MsgValueInNonPayable {
    fn check_project(&mut self, ctx: &ProjectLintContext<'_, '_>, sources: &[ProjectSource<'ast>]) {
        if !ctx.is_lint_enabled(MSG_VALUE_IN_NONPAYABLE.id()) {
            return;
        }
        let gcx = ctx.gcx();
        let mut reported = BTreeSet::new();
        for cid in derived(gcx) {
            let mut reach: Option<HashMap<FunctionId, HashSet<FunctionId>>> = None;
            for f in functions(gcx, cid) {
                let fid = f.id;
                if reported.contains(&fid) || gcx.hir.function(fid).body.is_none() {
                    continue;
                }
                let uses = reads_msg_value(gcx, fid)
                    || model::invoked_modifiers(gcx, Some(cid), fid)
                        .into_iter()
                        .any(|m| reads_msg_value(gcx, m));
                if !uses || payable(gcx, fid) {
                    continue;
                }
                let reach = reach.get_or_insert_with(|| callers(gcx, cid));
                let mut entries: Vec<FunctionId> =
                    reach.get(&fid).into_iter().flatten().copied().collect();
                entries.push(fid);
                let reached_by_payable =
                    entries.iter().any(|&g| is_public(gcx, g) && payable(gcx, g));
                if !reached_by_payable {
                    reported.insert(fid);
                }
            }
        }
        for fid in reported {
            let func = gcx.hir.function(fid);
            model::emit(ctx, sources, &MSG_VALUE_IN_NONPAYABLE, func.source, func.span);
        }
    }
}
