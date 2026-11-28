// Copied from C2 (THIRD_PARTY_NOTICES.md) at 4be7c860532e: crates/lint/src/sol/low/missing_events_arithmetic.rs
// Copyright the C2 contributors.
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::MissingEventsArithmetic;
use crate::{
    linter::{LateLintPass, LintContext},
    sol::{
        Severity, SolLint,
        analysis::{
            dispatched_function, is_protected, lhs_local_var, loop_stmts, state_lhs_vars,
            underlying_var,
        },
    },
};
use solar::{
    ast::{ContractKind, StateMutability},
    data_structures::map::FxIndexSet,
    interface::Span,
    sema::{
        Gcx,
        builtins::Builtin,
        hir::{
            self, BinOpKind, ContractId, ElementaryType, Expr, ExprKind, FunctionId, StmtKind,
            TypeKind, VariableId, Visit,
        },
    },
};
use std::{
    collections::{HashMap, HashSet},
    ops::ControlFlow,
};

declare_forge_lint!(
    MISSING_EVENTS_ARITHMETIC,
    Severity::Low,
    "missing-events-arithmetic",
    "critical arithmetic state changes without an event"
);

impl<'gcx> LateLintPass<'gcx> for MissingEventsArithmetic {
    fn check_nested_contract(
        &mut self,
        ctx: &LintContext,
        gcx: Gcx<'gcx>,
        contract_id: ContractId,
    ) {
        let contract = gcx.hir.contract(contract_id);
        if contract.kind != ContractKind::Contract || contract.linearization_failed() {
            return;
        }

        // State variables and their entry points are commonly split across a base/derived pair,
        // so candidates come from the whole inheritance chain.
        let candidates: HashSet<_> = contract
            .linearized_bases
            .iter()
            .flat_map(|&cid| gcx.hir.contract(cid).variables())
            .filter(|&id| {
                let var = gcx.hir.variable(id);
                var.kind.is_state()
                    && !var.is_constant()
                    && !var.is_immutable()
                    && matches!(
                        var.ty.kind,
                        TypeKind::Elementary(ElementaryType::Int(_) | ElementaryType::UInt(_))
                    )
            })
            .collect();
        if candidates.is_empty() {
            return;
        }

        // The externally reachable functions, with overridden base implementations resolved to
        // the most derived one.
        let (protected, unprotected): (Vec<_>, Vec<_>) = gcx
            .interface_functions(contract_id)
            .all()
            .iter()
            .map(|func| func.id)
            .partition(|&id| is_protected(gcx, id));
        let entry_points: Vec<_> = protected
            .into_iter()
            .filter(|&id| {
                !matches!(
                    gcx.hir.function(id).state_mutability,
                    StateMutability::Pure | StateMutability::View
                )
            })
            .collect();
        if entry_points.is_empty() {
            return;
        }

        // Candidates that flow into arithmetic reachable from an unprotected function.
        let mut uses = UseAnalyzer {
            gcx,
            contract_id,
            targets: &candidates,
            mode: Mode::Uses,
            taint: HashMap::new(),
            used: HashSet::new(),
            returned: HashSet::new(),
            call_stack: Vec::new(),
        };
        for func_id in unprotected {
            uses.taint.clear();
            uses.analyze_function(func_id);
        }
        if uses.used.is_empty() {
            return;
        }

        for func_id in entry_points {
            let mut analyzer =
                WriteAnalyzer { gcx, contract_id, targets: &uses.used, call_stack: Vec::new() };
            let mut emitted = HashSet::new();
            for write in analyzer.analyze_entry_point(func_id) {
                if !emitted.insert(write.var_id) {
                    continue;
                }
                let name = gcx
                    .hir
                    .variable(write.var_id)
                    .name
                    .map_or_else(|| "state variable".to_string(), |name| name.to_string());
                ctx.emit_with_msg(
                    &MISSING_EVENTS_ARITHMETIC,
                    write.span,
                    format!("`{name}` is changed without an event but is used in arithmetic"),
                );
            }
        }
    }
}

const fn is_arithmetic_op(kind: BinOpKind) -> bool {
    matches!(
        kind,
        BinOpKind::Add
            | BinOpKind::Sub
            | BinOpKind::Mul
            | BinOpKind::Div
            | BinOpKind::Rem
            | BinOpKind::Pow
    )
}

// --- Arithmetic uses --------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    /// Record target variables that reach arithmetic operators.
    Uses,
    /// Record target variables that reach `return` statements.
    Returns,
}

/// Finds target state variables that flow into arithmetic, following locals and internal calls.
struct UseAnalyzer<'a, 'gcx> {
    gcx: Gcx<'gcx>,
    contract_id: ContractId,
    targets: &'a HashSet<VariableId>,
    mode: Mode,
    /// Target state variables each local may currently hold.
    taint: HashMap<VariableId, HashSet<VariableId>>,
    used: HashSet<VariableId>,
    returned: HashSet<VariableId>,
    call_stack: Vec<FunctionId>,
}

impl<'gcx> UseAnalyzer<'_, 'gcx> {
    fn analyze_function(&mut self, func_id: FunctionId) {
        if self.call_stack.contains(&func_id) {
            return;
        }
        let Some(body) = self.gcx.hir.function(func_id).body else { return };
        self.call_stack.push(func_id);
        for stmt in body.stmts {
            let _ = self.visit_stmt(stmt);
        }
        self.call_stack.pop();
    }

    /// Analyzes `callee_id` with its parameters bound to the call's argument sources, restoring the
    /// caller's taint afterwards.
    fn analyze_call(&mut self, callee_id: FunctionId, call: &Expr<'gcx>) {
        if self.call_stack.contains(&callee_id) {
            return;
        }
        let params = self
            .gcx
            .hir
            .function(callee_id)
            .parameters
            .iter()
            .enumerate()
            .filter_map(|(index, &param)| {
                let sources = self.sources(self.gcx.call_arg(call, index)?);
                (!sources.is_empty()).then_some((param, sources))
            })
            .collect();
        let saved = std::mem::replace(&mut self.taint, params);
        self.analyze_function(callee_id);
        self.taint = saved;
    }

    /// Target state variables `expr` may evaluate to, including through helper return values.
    fn sources(&mut self, expr: &Expr<'gcx>) -> HashSet<VariableId> {
        let mut out = HashSet::new();
        let _ = expr.visit(&mut |e| {
            if let Some(var_id) = underlying_var(self.gcx, e) {
                if self.targets.contains(&var_id) {
                    out.insert(var_id);
                }
                if let Some(sources) = self.taint.get(&var_id) {
                    out.extend(sources);
                }
            }
            if let ExprKind::Call(callee, ..) = &e.kind
                && let Some(callee_id) = dispatched_function(self.gcx, self.contract_id, callee)
            {
                out.extend(self.return_sources(callee_id, e));
            }
            ControlFlow::<()>::Continue(())
        });
        out
    }

    fn return_sources(&mut self, callee_id: FunctionId, call: &Expr<'gcx>) -> HashSet<VariableId> {
        let outer_mode = std::mem::replace(&mut self.mode, Mode::Returns);
        let outer_returned = std::mem::take(&mut self.returned);
        self.analyze_call(callee_id, call);
        self.mode = outer_mode;
        std::mem::replace(&mut self.returned, outer_returned)
    }

    fn set_taint(&mut self, var_id: VariableId, sources: HashSet<VariableId>) {
        if sources.is_empty() {
            self.taint.remove(&var_id);
        } else {
            self.taint.insert(var_id, sources);
        }
    }
}

impl<'gcx> Visit<'gcx> for UseAnalyzer<'_, 'gcx> {
    type BreakValue = solar::interface::data_structures::Never;

    fn hir(&self) -> &'gcx hir::Hir<'gcx> {
        &self.gcx.hir
    }

    fn visit_stmt(&mut self, stmt: &'gcx hir::Stmt<'gcx>) -> ControlFlow<Self::BreakValue> {
        match stmt.kind {
            StmtKind::DeclSingle(var_id) => {
                if let Some(init) = self.gcx.hir.variable(var_id).initializer {
                    let sources = self.sources(init);
                    self.set_taint(var_id, sources);
                }
            }
            StmtKind::DeclMulti(vars, expr) => {
                let sources = self.sources(expr);
                for var_id in vars.iter().flatten() {
                    self.set_taint(*var_id, sources.clone());
                }
            }
            StmtKind::Return(Some(expr)) if self.mode == Mode::Returns => {
                let sources = self.sources(expr);
                self.returned.extend(sources);
            }
            _ => {}
        }
        self.walk_stmt(stmt)
    }

    fn visit_expr(&mut self, expr: &'gcx Expr<'gcx>) -> ControlFlow<Self::BreakValue> {
        match &expr.kind {
            ExprKind::Assign(lhs, _, rhs) => {
                if let Some(local) = lhs_local_var(self.gcx, lhs) {
                    let sources = self.sources(rhs);
                    self.set_taint(local, sources);
                }
            }
            ExprKind::Binary(lhs, op, rhs)
                if self.mode == Mode::Uses && is_arithmetic_op(op.kind) =>
            {
                let sources = self.sources(lhs);
                self.used.extend(sources);
                let sources = self.sources(rhs);
                self.used.extend(sources);
            }
            ExprKind::Call(callee, ..) if self.mode == Mode::Uses => {
                self.walk_expr(expr)?;
                if let Some(callee_id) = dispatched_function(self.gcx, self.contract_id, callee) {
                    self.analyze_call(callee_id, expr);
                }
                return ControlFlow::Continue(());
            }
            _ => {}
        }
        self.walk_expr(expr)
    }
}

// --- Writes without events --------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct StateWrite {
    var_id: VariableId,
    span: Span,
}

/// Analysis state along one control-flow path.
#[derive(Clone, Default)]
struct WriteState {
    /// Locals holding a value that is not a compile-time constant.
    dynamic: HashSet<VariableId>,
    /// Unique target writes not yet followed by an `emit`, in first-seen order.
    /// Deduplication prevents branch joins from multiplying identical pending writes.
    writes: FxIndexSet<StateWrite>,
}

fn merge(lhs: Option<WriteState>, rhs: Option<WriteState>) -> Option<WriteState> {
    match (lhs, rhs) {
        (Some(mut lhs), Some(rhs)) => {
            lhs.dynamic.extend(rhs.dynamic);
            lhs.writes.extend(rhs.writes);
            Some(lhs)
        }
        (lhs, rhs) => lhs.or(rhs),
    }
}

/// Paths leaving a statement: those continuing to the next statement and those that `return`ed
/// (which skip the rest of the body but still run the modifiers' trailing code).
#[derive(Default)]
struct Flow {
    fallthrough: Option<WriteState>,
    returned: Option<WriteState>,
}

impl Flow {
    const fn fallthrough(state: WriteState) -> Self {
        Self { fallthrough: Some(state), returned: None }
    }

    fn merge(self, other: Self) -> Self {
        Self {
            fallthrough: merge(self.fallthrough, other.fallthrough),
            returned: merge(self.returned, other.returned),
        }
    }

    fn merged(self) -> Option<WriteState> {
        merge(self.fallthrough, self.returned)
    }
}

/// Collects writes to target variables that no later `emit` on the same path covers.
struct WriteAnalyzer<'a, 'gcx> {
    gcx: Gcx<'gcx>,
    contract_id: ContractId,
    targets: &'a HashSet<VariableId>,
    call_stack: Vec<FunctionId>,
}

include!("missing_events_arithmetic_parts/part1.rs");
