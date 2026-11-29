// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! C3 `state-change-without-event` (low/state_change_without_event.rs):
//! an implemented public or external function, not a constructor, that
//! writes state with no event emitted, so off-chain indexers cannot follow
//! the change. C3 walks its per-contract call graph (`ContractGraph`) for
//! each deployable contract whose graph holds the function: what it visits
//! from the function (`ContractGraph::visits`) is checked for an `emit`
//! statement, and its writes (`StorageWrites`, a write through a storage
//! pointer included) are summed over all those graphs. It reports the
//! function when some graph visits no `emit` and the sum holds a write. A
//! function in no graph (one only an abstract contract holds, say) is not
//! reported. C3 reports the function.
//!
//! The port is a project pass, so each deployable contract's graph is
//! built once per run, as in C3, and each function's own writes and emits
//! are found once; only functions in the project's own files are emitted.

use super::{ContractGraph, Severity, SolLint, StateChangeWithoutEvent, StorageWrites};
use crate::linter::{Lint, ProjectLintEmitter, ProjectLintPass, ProjectSource};
use solar::{
    ast::{FunctionKind, Visibility},
    interface::source_map::FileName,
    sema::{
        Gcx,
        hir::{self, FunctionId, Visit},
    },
};
use std::{
    collections::{BTreeSet, HashMap, HashSet},
    ops::ControlFlow,
};

declare_c3_lint!(
    STATE_CHANGE_WITHOUT_EVENT,
    Severity::Low,
    "state-change-without-event",
    "function changes state without emitting an event"
);

/// Breaks at an `emit` statement.
struct Emits<'gcx>(Gcx<'gcx>);

impl<'gcx> Visit<'gcx> for Emits<'gcx> {
    type BreakValue = ();

    fn hir(&self) -> &'gcx hir::Hir<'gcx> {
        &self.0.hir
    }

    fn visit_stmt(&mut self, stmt: &'gcx hir::Stmt<'gcx>) -> ControlFlow<()> {
        if matches!(stmt.kind, hir::StmtKind::Emit(_)) {
            return ControlFlow::Break(());
        }
        self.walk_stmt(stmt)
    }
}

/// Each function's or modifier's own writes and emits, found once.
struct Facts<'gcx> {
    gcx: Gcx<'gcx>,
    /// (writes state, emits an event)
    of: HashMap<FunctionId, (bool, bool)>,
}

impl Facts<'_> {
    fn of(&mut self, fid: FunctionId) -> (bool, bool) {
        let gcx = self.gcx;
        *self.of.entry(fid).or_insert_with(|| {
            let writes = StorageWrites::of(gcx, fid).any();
            let emits = Emits(gcx).visit_nested_function(fid).is_break();
            (writes, emits)
        })
    }
}

/// An implemented public or external function other than a constructor,
/// as C3 lists them.
fn entry_candidate(gcx: Gcx<'_>, fid: FunctionId) -> bool {
    let func = gcx.hir.function(fid);
    func.body.is_some()
        && !func.is_yul
        && func.gettee.is_none()
        && func.kind != FunctionKind::Constructor
        && func.kind != FunctionKind::Modifier
        && matches!(func.visibility, Visibility::Public | Visibility::External)
}

impl<'ast> ProjectLintPass<'ast> for StateChangeWithoutEvent {
    fn check_project(&mut self, ctx: &ProjectLintEmitter<'_, '_>, sources: &[ProjectSource<'ast>]) {
        if !ctx.is_lint_enabled(STATE_CHANGE_WITHOUT_EVENT.id()) {
            return;
        }
        let gcx = ctx.gcx();
        let mut facts = Facts { gcx, of: HashMap::new() };
        let mut writes = HashSet::new();
        let mut silent = HashSet::new();
        for deployable in ContractGraph::deployable(gcx) {
            let graph = ContractGraph::new(gcx, deployable);
            for fid in graph.nodes() {
                if !entry_candidate(gcx, fid) {
                    continue;
                }
                let (mut wrote, mut emitted) = (false, false);
                for f in graph.visits(fid) {
                    let (w, e) = facts.of(f);
                    wrote |= w;
                    emitted |= e;
                }
                if wrote {
                    writes.insert(fid);
                }
                if !emitted {
                    silent.insert(fid);
                }
            }
        }
        let reported: BTreeSet<FunctionId> = writes.intersection(&silent).copied().collect();
        for fid in reported {
            let func = gcx.hir.function(fid);
            let FileName::Real(path) = &gcx.hir.source(func.source).file.name else { continue };
            if let Some(source) = sources.iter().find(|s| &s.path == path) {
                ctx.emit(source, &STATE_CHANGE_WITHOUT_EVENT, func.span);
            }
        }
    }
}
