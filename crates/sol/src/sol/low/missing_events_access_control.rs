// Copied from C2 (THIRD_PARTY_NOTICES.md) at 4be7c860532e: crates/lint/src/sol/low/missing_events_access_control.rs
// Copyright the C2 contributors.
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::MissingEventsAccessControl;
use crate::{
    linter::{LateLintPass, LintContext},
    sol::{
        Severity, SolLint,
        analysis::{
            branch_always_exits, for_each_lhs_var, guard_vars, is_protected, is_sender_member,
            is_zero_value, lhs_local_var, loop_stmts, referenced_item, underlying_var,
        },
    },
};
use solar::{
    ast::{BinOpKind, ContractKind, DataLocation, StateMutability, Visibility},
    interface::{Span, data_structures::Never},
    sema::{
        Gcx,
        builtins::Builtin,
        hir::{
            self, EventId, Expr, ExprKind, FunctionId, ItemId, LoopSource, Stmt, StmtKind,
            VariableId, Visit,
        },
    },
};
use std::{
    collections::{HashMap, HashSet},
    iter,
    ops::ControlFlow,
};

declare_forge_lint!(
    MISSING_EVENTS_ACCESS_CONTROL,
    Severity::Low,
    "missing-events-access-control",
    "access control changes without an event"
);

impl<'gcx> LateLintPass<'gcx> for MissingEventsAccessControl {
    fn check_contract(
        &mut self,
        ctx: &LintContext,
        gcx: Gcx<'gcx>,
        contract: &'gcx hir::Contract<'gcx>,
    ) {
        if !matches!(contract.kind, ContractKind::Contract | ContractKind::AbstractContract) {
            return;
        }

        // Every state variable some access check in the contract depends on.
        let functions: Vec<_> = contract.all_functions().collect();
        let targets: HashSet<_> = functions.iter().flat_map(|&id| guard_vars(gcx, id)).collect();
        if targets.is_empty() {
            return;
        }

        for func_id in functions {
            let func = gcx.hir.function(func_id);
            let is_entry_point = func.kind.is_function()
                && matches!(func.visibility, Visibility::Public | Visibility::External)
                && !func.is_constructor()
                && !func.is_special()
                && !matches!(func.state_mutability, StateMutability::Pure | StateMutability::View);
            if !is_entry_point || !is_protected(gcx, func_id) {
                continue;
            }

            let guard_targets = guard_vars(gcx, func_id);
            let mut analyzer = WriteAnalyzer {
                gcx,
                targets: &targets,
                guard_targets: &guard_targets,
                state: State {
                    taint: func
                        .parameters
                        .iter()
                        .map(|&p| (p, Sources::from([Source::Var(p)])))
                        .collect(),
                    ..Default::default()
                },
                call_stack: Vec::new(),
                return_states: Vec::new(),
                terminal_states: Vec::new(),
                next_write_id: 0,
            };
            analyzer.analyze_function(func_id);

            let mut emitted = HashSet::new();
            for write in analyzer.state.writes {
                if write.evented || !emitted.insert(write.var_id) {
                    continue;
                }
                let name = gcx
                    .hir
                    .variable(write.var_id)
                    .name
                    .map_or_else(|| "state variable".to_string(), |name| name.to_string());
                ctx.emit_with_msg(
                    &MISSING_EVENTS_ACCESS_CONTROL,
                    write.span,
                    format!("`{name}` is changed without an event but is used for access control"),
                );
            }
        }
    }
}

/// Calls `f` on every index and slice bound along the spine of an lvalue.
fn for_each_lhs_index<'gcx>(expr: &'gcx Expr<'gcx>, f: &mut impl FnMut(&'gcx Expr<'gcx>)) {
    match &expr.peel_parens().kind {
        ExprKind::Index(base, index) => {
            for_each_lhs_index(base, f);
            if let Some(index) = index {
                f(index);
            }
        }
        ExprKind::Slice(base, start, end) => {
            for_each_lhs_index(base, f);
            for bound in start.iter().chain(end) {
                f(bound);
            }
        }
        ExprKind::Member(base, _) | ExprKind::Payable(base) | ExprKind::Unary(_, base) => {
            for_each_lhs_index(base, f)
        }
        ExprKind::Tuple(exprs) => exprs.iter().flatten().for_each(|e| for_each_lhs_index(e, f)),
        _ => {}
    }
}

// --- Writes without events --------------------------------------------------------------------

/// Where a written value may come from: an entry-point parameter or state variable, or the caller.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Source {
    Var(VariableId),
    Sender,
}

type Sources = HashSet<Source>;

#[derive(Clone)]
struct StateWrite {
    id: usize,
    var_id: VariableId,
    span: Span,
    sources: Sources,
    /// The written value is a literal zero/false, so no source is needed for an event to match.
    fixed_clear: bool,
    evented: bool,
}

#[derive(Clone, Default)]
struct State {
    /// Sources each local may currently hold.
    taint: HashMap<VariableId, Sources>,
    /// Storage-pointer locals and the state variable they alias.
    storage_aliases: HashMap<VariableId, VariableId>,
    writes: Vec<StateWrite>,
    /// Events emitted so far, not yet matched against every write reachable at this point.
    emits: Vec<(EventId, Sources)>,
}

/// Collects writes to `targets` reachable from an entry point and marks those an `emit` covers.
struct WriteAnalyzer<'a, 'gcx> {
    gcx: Gcx<'gcx>,
    targets: &'a HashSet<VariableId>,
    /// Targets checked by this entry point's own guards; clearing one of them is reportable even
    /// when the written value carries no source.
    guard_targets: &'a HashSet<VariableId>,
    state: State,
    call_stack: Vec<FunctionId>,
    /// State at each normal `return`, grouped by active inlined function call.
    return_states: Vec<Vec<State>>,
    /// State at each successful terminal exit, grouped by active inlined function call.
    terminal_states: Vec<Vec<State>>,
    next_write_id: usize,
}

impl<'gcx> WriteAnalyzer<'_, 'gcx> {
    fn analyze_function(&mut self, func_id: FunctionId) {
        if self.call_stack.contains(&func_id) {
            return;
        }
        let func = self.gcx.hir.function(func_id);
        let Some(body) = func.body else { return };
        self.call_stack.push(func_id);
        self.return_states.push(Vec::new());
        self.terminal_states.push(Vec::new());
        for modifier in func.modifiers {
            if let Some(modifier_id) = modifier.id.as_function() {
                let _ = self.visit_call_args(&modifier.args);
                self.analyze_call(modifier_id, |index| modifier.args.exprs().nth(index));
            }
        }
        for stmt in body.stmts {
            let _ = self.visit_stmt(stmt);
        }
        self.correlate_pending();
        let mut exits = self.return_states.pop().unwrap();
        let terminal_exits = self.terminal_states.pop().unwrap();
        if !exits.is_empty() || !terminal_exits.is_empty() {
            if !body.stmts.iter().any(|stmt| branch_always_exits(self.gcx, stmt)) {
                exits.push(self.state.clone());
            }
            for write in &mut self.state.writes {
                // An exit before this write does not require an event for it.
                let mut matching = exits
                    .iter()
                    .chain(&terminal_exits)
                    .filter_map(|state| state.writes.iter().find(|other| other.id == write.id));
                if let Some(first) = matching.next() {
                    write.evented = first.evented && matching.all(|other| other.evented);
                }
            }
            self.state.emits.retain(|event| exits.iter().all(|state| state.emits.contains(event)));
        }
        if let Some(parent) = self.terminal_states.last_mut() {
            parent.extend(terminal_exits);
        }
        self.call_stack.pop();
    }

    /// Inlines `callee_id` with its parameters bound to argument sources; locals and storage
    /// aliases are callee-private, pending writes flow back to the caller.
    fn analyze_call(
        &mut self,
        callee_id: FunctionId,
        mut argument: impl FnMut(usize) -> Option<&'gcx Expr<'gcx>>,
    ) {
        let params = self
            .gcx
            .hir
            .function(callee_id)
            .parameters
            .iter()
            .enumerate()
            .filter_map(|(index, &param)| {
                let sources = self.value_sources(argument(index)?);
                (!sources.is_empty()).then_some((param, sources))
            })
            .collect();
        let saved_taint = std::mem::replace(&mut self.state.taint, params);
        let saved_aliases = std::mem::take(&mut self.state.storage_aliases);
        self.analyze_function(callee_id);
        self.state.taint = saved_taint;
        self.state.storage_aliases = saved_aliases;
    }

    /// Sources flowing into `expr`: `msg.sender`, state variables and tainted locals.
    fn value_sources(&self, expr: &Expr<'_>) -> Sources {
        let mut out = Sources::new();
        let _ = expr.visit(&mut |e| {
            if is_sender_member(self.gcx, e) {
                out.insert(Source::Sender);
            }
            if let Some(var_id) = underlying_var(self.gcx, e) {
                if self.gcx.hir.variable(var_id).kind.is_state() {
                    out.insert(Source::Var(var_id));
                }
                if let Some(sources) = self.state.taint.get(&var_id) {
                    out.extend(sources);
                }
            }
            ControlFlow::<()>::Continue(())
        });
        out
    }

    /// State variables written through `lhs`, resolving storage pointers to their roots.
    fn lhs_state_vars(&self, lhs: &Expr<'_>) -> Vec<VariableId> {
        let mut vars = Vec::new();
        for_each_lhs_var(self.gcx, lhs, &mut |var_id| {
            let root = if self.gcx.hir.variable(var_id).kind.is_state() {
                Some(var_id)
            } else {
                self.state.storage_aliases.get(&var_id).copied()
            };
            if let Some(root) = root
                && !vars.contains(&root)
            {
                vars.push(root);
            }
        });
        vars
    }

    fn record_writes(&mut self, lhs: &Expr<'_>, sources: &Sources, fixed_clear: bool) {
        for var_id in self.lhs_state_vars(lhs) {
            if self.targets.contains(&var_id)
                && (!sources.is_empty() || (fixed_clear && self.guard_targets.contains(&var_id)))
            {
                self.state.writes.push(StateWrite {
                    id: self.next_write_id,
                    var_id,
                    span: lhs.span,
                    sources: sources.clone(),
                    fixed_clear,
                    evented: false,
                });
                self.next_write_id += 1;
            }
        }
    }

    fn set_taint(&mut self, var_id: VariableId, sources: Sources) {
        if sources.is_empty() {
            self.state.taint.remove(&var_id);
        } else {
            self.state.taint.insert(var_id, sources);
        }
    }

    /// Records `var_id = value`, tracking which state variable a storage pointer aliases.
    fn set_local(&mut self, var_id: VariableId, sources: Sources, value: &Expr<'_>) {
        self.set_taint(var_id, sources);
        let root = (self.gcx.hir.variable(var_id).data_location == Some(DataLocation::Storage))
            .then(|| self.lhs_state_vars(value).into_iter().next())
            .flatten();
        match root {
            Some(root) => self.state.storage_aliases.insert(var_id, root),
            None => self.state.storage_aliases.remove(&var_id),
        };
    }

    /// Records an `emit` as pending, to be matched against writes by `correlate_pending`. Emits
    /// are matched independent of statement order within the same straight-line scope, so an
    /// `emit` written before the state change it documents is still recognized.
    fn record_emit(&mut self, expr: &Expr<'_>) {
        let Some(event_id) = emitted_event_id(self.gcx, expr) else { return };
        let event_sources = self.value_sources(expr);
        self.state.emits.push((event_id, event_sources));
    }

    /// Matches every pending emit against every not-yet-evented write reachable so far: the
    /// event must mention the variable and share a source with the write (or the write must be
    /// a fixed clear).
    fn correlate_pending(&mut self) {
        correlate_pending(self.gcx, &mut self.state);
    }
}

include!("missing_events_access_control_parts/part1.rs");
