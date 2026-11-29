// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! C3 `costly-loop` (low/costly_loop.rs), under the ID
//! `loop-reaches-storage-write`, since C2's `costly-loop` is a narrower
//! lint: a `for`, `while` or `do while` loop that writes state, itself or
//! in a function its calls reach. C3 takes each loop and, for every
//! deployable contract whose per-contract call graph (`ContractGraph`)
//! holds the function or modifier the loop is in, walks that graph from
//! the loop: the loop itself, then what the calls in it resolve to
//! (`resolve_call`) and every node those lead to (`ContractGraph::reach`).
//! It reports the loop when any of them writes state as C3's
//! `ApproximateStorageChangeFinder` finds it (`StorageWrites`), a write
//! through a storage pointer included. A loop in a function no graph holds
//! (a constructor, a function only a constructor calls, one in a library
//! or an abstract contract that no deployable contract reaches) is not
//! checked. A `for` loop's initializer and update are part of the loop.
//! Loops in inline assembly are Yul loops, which C3 does not read. C3
//! reports the loop.
//!
//! The port is a project pass, so each deployable contract's graph is
//! built once per run, and each function's writes are found once; only
//! loops in the project's own files are emitted.

use super::{ContractGraph, LoopReachesStorageWrite, Severity, SolLint, StorageWrites};
use crate::linter::{Lint, ProjectLintEmitter, ProjectLintPass, ProjectSource};
use solar::{
    interface::source_map::FileName,
    sema::{
        Gcx,
        hir::{self, FunctionId, LoopSource, StmtKind, Visit},
    },
};
use std::{collections::HashMap, ops::ControlFlow};

declare_c3_lint!(
    LOOP_REACHES_STORAGE_WRITE,
    Severity::Low,
    "loop-reaches-storage-write",
    "loop writes state, itself or in a function it calls"
);

/// The loops of one function or modifier, outside inline assembly, each as
/// the statement that holds all of it: a `for` loop with an initializer is
/// lowered to a block of the initializer and the loop, with the same span.
struct Loops<'gcx> {
    gcx: Gcx<'gcx>,
    found: Vec<&'gcx hir::Stmt<'gcx>>,
}

impl<'gcx> Visit<'gcx> for Loops<'gcx> {
    type BreakValue = ();

    fn hir(&self) -> &'gcx hir::Hir<'gcx> {
        &self.gcx.hir
    }

    fn visit_stmt(&mut self, stmt: &'gcx hir::Stmt<'gcx>) -> ControlFlow<()> {
        if let StmtKind::Block(block) = &stmt.kind
            && let [init, lp] = block.stmts
            && matches!(lp.kind, StmtKind::Loop(_, LoopSource::For { .. }))
            && lp.span == stmt.span
        {
            self.found.push(stmt);
            self.visit_stmt(init)?;
            return self.walk_stmt(lp);
        }
        match &stmt.kind {
            StmtKind::AssemblyBlock(..) => ControlFlow::Continue(()),
            StmtKind::Loop(..) => {
                self.found.push(stmt);
                self.walk_stmt(stmt)
            }
            _ => self.walk_stmt(stmt),
        }
    }
}

impl<'ast> ProjectLintPass<'ast> for LoopReachesStorageWrite {
    fn check_project(&mut self, ctx: &ProjectLintEmitter<'_, '_>, sources: &[ProjectSource<'ast>]) {
        if !ctx.is_lint_enabled(LOOP_REACHES_STORAGE_WRITE.id()) {
            return;
        }
        let gcx = ctx.gcx();
        let graphs: Vec<ContractGraph<'_>> =
            ContractGraph::deployable(gcx).map(|c| ContractGraph::new(gcx, c)).collect();
        let mut writes: HashMap<FunctionId, bool> = HashMap::new();
        for fid in gcx.hir.function_ids() {
            let func = gcx.hir.function(fid);
            if func.is_yul || func.body.is_none() {
                continue;
            }
            let holding: Vec<&ContractGraph<'_>> = graphs.iter().filter(|g| g.contains(fid)).collect();
            if holding.is_empty() {
                continue;
            }
            let FileName::Real(path) = &gcx.hir.source(func.source).file.name else { continue };
            let Some(source) = sources.iter().find(|s| &s.path == path) else { continue };
            let mut loops = Loops { gcx, found: Vec::new() };
            let _ = loops.visit_nested_function(fid);
            for lp in loops.found {
                let callees = super::graph::calls_in_stmt(gcx, lp);
                let reported = StorageWrites::in_stmt(gcx, lp)
                    || holding.iter().any(|g| {
                        let surface: Vec<FunctionId> =
                            callees.iter().filter_map(|c| g.resolve_call(func.contract, c)).collect();
                        g.reach(surface).into_iter().any(|f| {
                            *writes.entry(f).or_insert_with(|| StorageWrites::of(gcx, f).any())
                        })
                    });
                if reported {
                    ctx.emit(source, &LOOP_REACHES_STORAGE_WRITE, lp.span);
                }
            }
        }
    }
}
