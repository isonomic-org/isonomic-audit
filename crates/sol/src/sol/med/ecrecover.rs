// Copied from C2 (THIRD_PARTY_NOTICES.md) at 4be7c860532e: crates/lint/src/sol/med/ecrecover.rs
// Copyright the C2 contributors.
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::Ecrecover;
use crate::{
    linter::{LateLintPass, LintContext},
    sol::{
        Severity, SolLint,
        analysis::{is_exit_call, is_require_or_assert, loop_update, tuple_elems},
    },
};
use alloy_primitives::{U256, uint};
use solar::{
    ast::{BinOpKind, ElementaryType, UnOpKind},
    interface::{Span, Symbol, data_structures::Never},
    sema::{
        Gcx,
        builtins::Builtin,
        eval::ConstValue,
        hir::{
            self, Expr, ExprId, ExprKind, LoopSource, StateMutability, Stmt, StmtKind, TypeKind,
            VariableId, Visit,
        },
        ty::TyKind,
    },
};
use std::{
    collections::{HashMap, HashSet},
    mem,
    ops::ControlFlow,
};

declare_forge_lint!(
    ECRECOVER,
    Severity::Med,
    "ecrecover",
    "`ecrecover` call does not reject malleable signatures"
);

/// Largest canonical secp256k1 `s` value, `n / 2`.
const SECP256K1_HALF_ORDER: U256 =
    uint!(0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0_U256);

impl<'gcx> LateLintPass<'gcx> for Ecrecover {
    fn check_function(
        &mut self,
        ctx: &LintContext,
        gcx: Gcx<'gcx>,
        func: &'gcx hir::Function<'gcx>,
    ) {
        let Some(body) = func.body else { return };
        let mut analyzer = Analyzer {
            gcx,
            returns: func.returns,
            state: FlowState::default(),
            next_value: 0,
            hits: Vec::new(),
            deferred: HashMap::new(),
            loop_exits: Vec::new(),
            loop_next: None,
        };
        if analyzer.run_block(body.stmts) {
            analyzer.use_return_values();
        }
        for span in analyzer.hits {
            ctx.emit(&ECRECOVER, span);
        }
    }
}

/// A tracked place: a whole variable, or a struct field reached from a variable (`sig.s`).
///
/// A field that is only ever read has no `values` entry and resolves to `ValueId::Initial(key)`,
/// so the key carries an epoch that [`FlowState::set`] bumps whenever the whole base variable is
/// reassigned; otherwise a guard on `sig.s` would survive `sig = other;`. Writes through memory
/// or storage references also reset the fields of other variables in the same location.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum ValueKey {
    Var(VariableId),
    Field(VariableId, Symbol, u32),
}

impl ValueKey {
    const fn var(self) -> VariableId {
        match self {
            Self::Var(var) | Self::Field(var, ..) => var,
        }
    }
}

/// Symbolic identity of a value: a place's incoming value or the result of an assignment.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum ValueId {
    Initial(ValueKey),
    Assigned(u32),
}

/// An `ecrecover` result held in a local that has been neither observed nor validated yet.
#[derive(Clone, Copy, PartialEq, Eq)]
struct PendingRecovery {
    signature: Option<ValueId>,
    span: Span,
}

#[derive(Clone, Default)]
struct FlowState {
    values: HashMap<ValueKey, ValueId>,
    /// Values proven to be a canonical (low) `s`.
    low_s: HashSet<ValueId>,
    pending: HashMap<ValueId, Vec<PendingRecovery>>,
    /// Current field epoch per variable, see [`ValueKey`].
    field_epoch: HashMap<VariableId, u32>,
}

impl FlowState {
    fn value(&self, key: ValueKey) -> ValueId {
        self.values.get(&key).copied().unwrap_or(ValueId::Initial(key))
    }

    fn field_key(&self, var: VariableId, field: Symbol) -> ValueKey {
        ValueKey::Field(var, field, self.field_epoch.get(&var).copied().unwrap_or(0))
    }

    /// Sets the value of `key`. Setting a whole variable drops its tracked fields and starts a
    /// new field epoch.
    fn set(&mut self, key: ValueKey, value: ValueId) {
        if let ValueKey::Var(var) = key {
            self.reset_fields(var);
        }
        self.values.insert(key, value);
    }

    fn reset_fields(&mut self, var: VariableId) {
        self.values.retain(|key, _| !matches!(key, ValueKey::Field(base, ..) if *base == var));
        *self.field_epoch.entry(var).or_insert(0) += 1;
    }

    /// Variables with a tracked place or a proven initial value.
    fn tracked_vars(&self) -> HashSet<VariableId> {
        let initial = self.low_s.iter().filter_map(|value| match value {
            ValueId::Initial(key) => Some(key.var()),
            ValueId::Assigned(_) => None,
        });
        self.values.keys().map(|key| key.var()).chain(initial).collect()
    }

    fn add_pending(&mut self, value: ValueId, recovery: PendingRecovery) {
        let recoveries = self.pending.entry(value).or_default();
        if !recoveries.contains(&recovery) {
            recoveries.push(recovery);
        }
    }
}

/// A place written by an assignment, paired with the expression it receives.
type Pair<'gcx> = (Option<ValueKey>, Option<&'gcx Expr<'gcx>>);

struct Analyzer<'gcx> {
    gcx: Gcx<'gcx>,
    returns: &'gcx [VariableId],
    state: FlowState,
    next_value: u32,
    hits: Vec<Span>,
    /// `ecrecover` calls whose result is being stored into a local. Their recovery is captured
    /// here instead of being reported at the call site.
    deferred: HashMap<ExprId, Option<PendingRecovery>>,
    /// States reaching `break`/`continue` or the end of the innermost loop body.
    loop_exits: Vec<FlowState>,
    /// Update statement of the innermost `for` loop, which `continue` still executes.
    loop_next: Option<&'gcx Stmt<'gcx>>,
}

include!("ecrecover_parts/part1.rs");
include!("ecrecover_parts/part2.rs");
