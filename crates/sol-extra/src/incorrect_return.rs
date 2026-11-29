// Copyright 2026 Anud Inc.
// Ported from C4 (THIRD_PARTY_NOTICES.md) at 97c1d10d8107:
// detectors/assembly/incorrect_return.py.
// Copyright the C4 contributors.
// SPDX-License-Identifier: AGPL-3.0-only

//! C4 `incorrect-return`: a function or modifier that calls, internally,
//! a function which itself or through what it reaches runs the Yul
//! builtin `return(p, s)`, with code still to run after the call. That
//! `return` ends the whole call, so the caller's code after it never runs
//! and the transaction returns those bytes instead.
//!
//! C4 reports the caller once for each such call whose node in its
//! control flow graph has a successor. In C4's graph a statement has none
//! when it is a `return`, or the last statement of the body outside any
//! branch or loop: the last statement of a branch or loop body is followed
//! by the node that ends the branch or loop, the condition of an `if` or
//! loop and the call of a `try` by their branches. A modifier invocation
//! has one when another modifier or a statement of the body follows.

use crate::model::{self, Call, calls, explore, expr_calls, has_node, invoked_modifiers};
use isonomic_audit_sol::{host::config::lint::Severity, sol::SolLint};
use solar::sema::{
    Gcx,
    builtins::Builtin,
    hir::{ContractId, Expr, FunctionId, LoopSource, Stmt, StmtKind},
};
use solar_lint::{Lint, ProjectLintContext, ProjectLintPass, ProjectSource};
use std::collections::{HashMap, HashSet};

declare_c4_lint!(
    INCORRECT_RETURN,
    Severity::High,
    "incorrect-return",
    "call of a function whose assembly `return` halts the caller"
);

/// The internal calls of `fid` whose node has a successor.
fn calls_followed(gcx: Gcx<'_>, cid: ContractId, fid: FunctionId) -> Vec<FunctionId> {
    let func = gcx.hir.function(fid);
    let mut out = Vec::new();
    let has_body = func.body.is_some_and(|b| has_node(b.stmts));
    let mods = invoked_modifiers(gcx, Some(cid), fid);
    for (i, &m) in mods.iter().enumerate() {
        if has_body || i + 1 < mods.len() {
            out.push(m);
        }
    }
    if let Some(body) = func.body {
        walk(gcx, cid, body.stmts, true, &mut out);
    }
    out
}

fn push<'gcx>(
    gcx: Gcx<'gcx>,
    cid: ContractId,
    expr: &'gcx Expr<'gcx>,
    followed: bool,
    out: &mut Vec<FunctionId>,
) {
    if followed {
        out.extend(expr_calls(gcx, Some(cid), expr).into_iter().filter_map(|c| match c {
            Call::Internal(f) => Some(f),
            _ => None,
        }));
    }
}

fn walk<'gcx>(
    gcx: Gcx<'gcx>,
    cid: ContractId,
    stmts: &'gcx [Stmt<'gcx>],
    tail: bool,
    out: &mut Vec<FunctionId>,
) {
    for (i, stmt) in stmts.iter().enumerate() {
        let last = tail && i + 1 == stmts.len();
        match &stmt.kind {
            StmtKind::Block(b) | StmtKind::UncheckedBlock(b) => walk(gcx, cid, b.stmts, last, out),
            StmtKind::If(cond, then, otherwise) => {
                push(gcx, cid, cond, true, out);
                walk(gcx, cid, std::slice::from_ref(*then), false, out);
                if let Some(otherwise) = otherwise {
                    walk(gcx, cid, std::slice::from_ref(*otherwise), false, out);
                }
            }
            StmtKind::Loop(b, source) => {
                walk(gcx, cid, b.stmts, false, out);
                if let LoopSource::For { update: Some(update) } = source {
                    walk(gcx, cid, std::slice::from_ref(*update), false, out);
                }
            }
            StmtKind::Try(t) => {
                push(gcx, cid, &t.expr, true, out);
                for clause in t.clauses {
                    walk(gcx, cid, clause.block.stmts, false, out);
                }
            }
            StmtKind::Return(e) => {
                if let Some(e) = e {
                    push(gcx, cid, e, false, out);
                }
            }
            StmtKind::DeclSingle(v) => {
                if let Some(init) = gcx.hir.variable(*v).initializer {
                    push(gcx, cid, init, !last, out);
                }
            }
            StmtKind::DeclMulti(_, e)
            | StmtKind::Expr(e)
            | StmtKind::Emit(e)
            | StmtKind::Revert(e) => push(gcx, cid, e, !last, out),
            // Yul calls no Solidity function.
            StmtKind::AssemblyBlock(..)
            | StmtKind::Switch(_)
            | StmtKind::Break
            | StmtKind::Continue
            | StmtKind::Placeholder
            | StmtKind::Err(_) => {}
        }
    }
}

/// Whether the body of `fid` itself runs the Yul `return`.
fn returns_in_assembly(gcx: Gcx<'_>, fid: FunctionId) -> bool {
    calls(gcx, None, fid).iter().any(|c| matches!(c, Call::Builtin(Builtin::YulReturn)))
}

impl<'ast> ProjectLintPass<'ast> for super::IncorrectReturn {
    fn check_project(&mut self, ctx: &ProjectLintContext<'_, '_>, sources: &[ProjectSource<'ast>]) {
        if !ctx.is_lint_enabled(INCORRECT_RETURN.id()) {
            return;
        }
        let gcx = ctx.gcx();
        let direct: HashSet<FunctionId> =
            gcx.hir.function_ids().filter(|&f| returns_in_assembly(gcx, f)).collect();
        if direct.is_empty() {
            return;
        }
        // Whether a function runs it, itself or through what it reaches.
        let mut halts: HashMap<(ContractId, FunctionId), bool> = HashMap::new();
        for cid in gcx.hir.contract_ids() {
            for fid in gcx.hir.contract(cid).functions() {
                let func = gcx.hir.function(fid);
                for callee in calls_followed(gcx, cid, fid) {
                    let halting = *halts.entry((cid, callee)).or_insert_with(|| {
                        explore(gcx, Some(cid), callee).iter().any(|g| direct.contains(g))
                    });
                    if halting {
                        model::emit(ctx, sources, &INCORRECT_RETURN, func.source, func.span);
                    }
                }
            }
        }
    }
}
