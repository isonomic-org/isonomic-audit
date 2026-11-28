// Copied from C2 (THIRD_PARTY_NOTICES.md) at 4be7c860532e: crates/lint/src/sol/high/reentrancy.rs
// Copyright the C2 contributors.
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::ReentrancyEth;
use crate::{
    linter::{LateLintPass, LintContext},
    sol::{
        Severity, SolLint,
        analysis::{
            DEFAULT_HELPER_ANALYSIS_CACHE_LIMIT, HelperAnalysisCache, arg_for_param,
            branch_always_exits, cast_type, count_placeholders, expr_is_address, for_each_child,
            for_each_lhs_var, is_address_cast, is_builtin, is_require_or_assert, lhs_local_var,
            loop_update, state_lhs_vars, stmts_before_placeholder, tuple_elems,
        },
    },
};
use alloy_primitives::U256;
use solar::{
    ast::{BinOpKind, FunctionKind, LitKind, StateMutability, UnOpKind, Visibility},
    interface::{Span, Symbol, data_structures::Never, kw, sym},
    sema::{
        Gcx,
        builtins::Builtin,
        hir::{
            self, CallArgs, CallOptions, Expr, ExprKind, FunctionId, ItemId, LoopSource, Stmt,
            StmtKind, VariableId, Visit,
        },
        ty::{TyFnKind, TyKind},
    },
};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    ops::ControlFlow,
};

/// Gas stipend forwarded by `transfer`/`send`; a call capped at or below it cannot reenter.
const REENTRANCY_GAS_STIPEND: u64 = 2_300;

declare_forge_lint!(
    REENTRANCY_BALANCE,
    Severity::High,
    "reentrancy-balance",
    "external call can be reentered before a stale contract balance is checked"
);

declare_forge_lint!(
    REENTRANCY_ETH,
    Severity::High,
    "reentrancy-eth",
    "state read before ETH transfer is written after the transfer"
);

declare_forge_lint!(
    REENTRANCY_NO_ETH,
    Severity::Med,
    "reentrancy-no-eth",
    "state read before external call is written after the call"
);

impl<'gcx> LateLintPass<'gcx> for ReentrancyEth {
    fn check_function(
        &mut self,
        ctx: &LintContext,
        gcx: Gcx<'gcx>,
        func: &'gcx hir::Function<'gcx>,
    ) {
        let Some(body) = func.body.filter(|_| is_entry_point(func)) else { return };
        let mut analyzer = Analyzer::new(ctx, gcx, func);
        if analyzer.has_enabled_lints() {
            analyzer.analyze_callable(func, body, &mut FlowState::default());
        }
    }
}

/// Non-view functions an external caller can invoke: public/external functions, `fallback` and
/// `receive`.
fn is_entry_point(func: &hir::Function<'_>) -> bool {
    !is_view_or_pure(func.state_mutability)
        && !func.is_constructor()
        && (func.is_special()
            || (func.kind.is_function()
                && matches!(func.visibility, Visibility::Public | Visibility::External)))
}

const fn is_view_or_pure(mutability: StateMutability) -> bool {
    matches!(mutability, StateMutability::Pure | StateMutability::View)
}

type PathPredicates = BTreeMap<PathPredicate, bool>;
type PathAlternatives = BTreeSet<PathPredicates>;

/// Facts that hold along one execution path.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
struct FlowState {
    /// State variables read so far.
    state_reads: BTreeSet<VariableId>,
    /// Reentrant calls made after a state read, with the state read before each, awaiting a
    /// later write to that state.
    pending_calls: BTreeMap<(Span, ReentrantCallKind), BTreeSet<VariableId>>,
    /// Internal functions a function-typed local may point to.
    internal_function_targets: BTreeMap<VariableId, BTreeSet<FunctionId>>,
    /// Locals holding `address(this)`, with the path predicates under which they do.
    self_address_local_paths: BTreeMap<VariableId, PathAlternatives>,
    /// Locals derived from `address(this).balance`, with the predicates under which they are.
    balance_local_paths: BTreeMap<VariableId, PathAlternatives>,
    /// Supported arithmetic forms of local values; an empty set means unknown.
    balance_local_forms: BTreeMap<VariableId, BTreeSet<BalanceForm>>,
    /// Balance occurrences retained through arbitrary arithmetic on local values.
    balance_local_dependencies: BTreeMap<VariableId, BTreeSet<BalanceForm>>,
    /// Locals holding a comparison against a balance made stale by the given calls.
    balance_comparison_locals: BTreeMap<VariableId, BTreeSet<Span>>,
    /// External calls after which cached balance locals are stale.
    pending_balance_calls: BTreeMap<Span, PathAlternatives>,
    /// Reentrancy-guard locks written or bypassed while active.
    invalidated_balance_guards: BTreeSet<VariableId>,
    /// Boolean facts known to hold on this path.
    path_predicates: PathPredicates,
}

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
enum PathPredicate {
    Boolean(VariableId),
    Equality(Operand, Operand),
}

impl PathPredicate {
    fn mentions(self, f: impl Fn(VariableId) -> bool) -> bool {
        match self {
            Self::Boolean(var_id) => f(var_id),
            Self::Equality(lhs, rhs) => {
                [lhs, rhs].into_iter().any(|op| matches!(op, Operand::Variable(v) if f(v)))
            }
        }
    }
}

/// A local variable or constant appearing in a predicate or lock expression.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
enum Operand {
    Variable(VariableId),
    Number(U256),
    Boolean(bool),
}

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
enum ReentrantCallKind {
    Eth,
    NoEth,
}

/// One signed balance read, retaining the calls across which it was cached.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct BalanceTerm {
    negative: bool,
    stale_calls: BTreeSet<Span>,
}

/// A supported additive source pattern on one path. An empty term list is balance-independent.
/// At most two balance terms are retained: a stale/current comparison needs one of each. More
/// terms are rejected rather than cancelled, since Solidity arithmetic may wrap or revert.
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct BalanceForm {
    terms: Vec<BalanceTerm>,
    path: PathPredicates,
}

impl BalanceForm {
    fn combine(&self, rhs: &Self, subtract: bool) -> Option<Self> {
        if self.terms.len() + rhs.terms.len() > 2 || !paths_compatible(&self.path, &rhs.path) {
            return None;
        }
        let mut terms = self.terms.clone();
        terms.extend(rhs.terms.iter().cloned().map(|mut term| {
            term.negative ^= subtract;
            term
        }));
        Some(Self {
            terms,
            path: self.path.iter().chain(&rhs.path).map(|(p, v)| (*p, *v)).collect(),
        })
    }

    fn constrained(&self, active: &PathPredicates) -> Option<Self> {
        paths_compatible(&self.path, active).then(|| Self {
            terms: self.terms.clone(),
            path: self.path.iter().chain(active).map(|(p, v)| (*p, *v)).collect(),
        })
    }
}

/// Balance-related facts about a value flowing into a local, parameter or return slot.
#[derive(Clone, Debug, Default)]
struct BalanceValue {
    /// Supported arithmetic forms, separate from occurrence-based dependencies.
    forms: BTreeSet<BalanceForm>,
    /// Individual balance occurrences, without arithmetic signs or identities.
    dependencies: BTreeSet<BalanceForm>,
    /// Predicates under which the value derives from `address(this).balance`.
    balance_paths: PathAlternatives,
    /// Predicates under which the value is `address(this)`.
    self_address_paths: PathAlternatives,
    /// Calls whose stale balance the value compares against.
    stale_comparisons: BTreeSet<Span>,
}

impl BalanceValue {
    fn merge(&mut self, other: Self) {
        self.forms.extend(other.forms);
        self.dependencies.extend(other.dependencies);
        self.balance_paths.extend(other.balance_paths);
        self.self_address_paths.extend(other.self_address_paths);
        self.stale_comparisons.extend(other.stale_comparisons);
    }

    /// The same value seen from a path on which `predicates` hold.
    fn constrained(&self, predicates: &PathPredicates) -> Self {
        Self {
            forms: self.forms.iter().filter_map(|form| form.constrained(predicates)).collect(),
            dependencies: self
                .dependencies
                .iter()
                .filter_map(|form| form.constrained(predicates))
                .collect(),
            balance_paths: constrain_paths(&self.balance_paths, predicates),
            self_address_paths: constrain_paths(&self.self_address_paths, predicates),
            ..self.clone()
        }
    }
}

impl FlowState {
    fn push_call(&mut self, span: Span, kind: ReentrantCallKind) {
        if !self.state_reads.is_empty() {
            self.pending_calls.entry((span, kind)).or_default().extend(&self.state_reads);
        }
    }

    fn push_balance_call(&mut self, span: Span) {
        if self
            .balance_local_paths
            .values()
            .any(|paths| paths.iter().any(|path| paths_compatible(path, &self.path_predicates)))
        {
            self.pending_balance_calls
                .entry(span)
                .or_default()
                .insert(self.path_predicates.clone());
            for forms in self
                .balance_local_forms
                .values_mut()
                .chain(self.balance_local_dependencies.values_mut())
            {
                *forms = std::mem::take(forms)
                    .into_iter()
                    .map(|mut form| {
                        if paths_compatible(&form.path, &self.path_predicates) {
                            for term in &mut form.terms {
                                term.stale_calls.insert(span);
                            }
                        }
                        form
                    })
                    .collect();
            }
        }
    }

    fn merge(&mut self, other: &Self) {
        self.state_reads.extend(&other.state_reads);
        merge_maps(&mut self.pending_calls, &other.pending_calls);
        self.merge_balance(other);
    }

    fn merge_balance(&mut self, other: &Self) {
        merge_maps(&mut self.internal_function_targets, &other.internal_function_targets);
        merge_maps(&mut self.self_address_local_paths, &other.self_address_local_paths);
        merge_maps(&mut self.balance_local_paths, &other.balance_local_paths);
        merge_maps(&mut self.balance_local_forms, &other.balance_local_forms);
        merge_maps(&mut self.balance_local_dependencies, &other.balance_local_dependencies);
        merge_maps(&mut self.balance_comparison_locals, &other.balance_comparison_locals);
        self.invalidated_balance_guards.extend(&other.invalidated_balance_guards);
        merge_maps(&mut self.pending_balance_calls, &other.pending_balance_calls);
    }

    fn balance_only(&self) -> Self {
        Self { state_reads: BTreeSet::new(), pending_calls: BTreeMap::new(), ..self.clone() }
    }

    /// Records that `predicate` holds; returns `false` if that contradicts a known fact.
    fn constrain_path(&mut self, (predicate, value): (PathPredicate, bool)) -> bool {
        match self.path_predicates.get(&predicate) {
            Some(existing) => *existing == value,
            None => {
                self.path_predicates.insert(predicate, value);
                for paths in self.self_address_local_paths.values_mut() {
                    *paths = constrain_paths(paths, &self.path_predicates);
                }
                true
            }
        }
    }
}

fn merge_maps<K: Copy + Ord, V: Clone + Ord>(
    into: &mut BTreeMap<K, BTreeSet<V>>,
    from: &BTreeMap<K, BTreeSet<V>>,
) {
    for (key, values) in from {
        into.entry(*key).or_default().extend(values.iter().cloned());
    }
}

/// Replaces `state` with the union of the reachable `branches`, keeping only the path predicates
/// all of them agree on. Returns whether any branch was reachable.
fn join_branches(
    state: &mut FlowState,
    branches: impl IntoIterator<Item = Option<FlowState>>,
) -> bool {
    *state = FlowState::default();
    let mut predicates = None;
    for branch in branches.into_iter().flatten() {
        state.merge(&branch);
        predicates = Some(match predicates {
            Some(common) => common_path_predicates(&common, &branch.path_predicates),
            None => branch.path_predicates,
        });
    }
    let reachable = predicates.is_some();
    state.path_predicates = predicates.unwrap_or_default();
    reachable
}

struct Analyzer<'ctx, 's, 'c, 'gcx> {
    ctx: &'ctx LintContext<'s, 'c>,
    gcx: Gcx<'gcx>,
    emitted: HashSet<Span>,
    emitted_balance: HashSet<Span>,
    call_stack: Vec<FunctionId>,
    inline_cache: HelperAnalysisCache<InlineCallKey, (FlowState, Vec<BalanceValue>)>,
    /// First function on the given call stack reachable again from a callee, per callee.
    recursive_cuts: HashMap<(FunctionId, BTreeSet<FunctionId>), Option<FunctionId>>,
    direct_internal_calls: HashMap<FunctionId, Vec<FunctionId>>,
    reentrancy_eth_enabled: bool,
    reentrancy_no_eth_enabled: bool,
    reentrancy_balance_enabled: bool,
    /// Prunes branches that path predicates rule out; tied to the lint config so the ETH lints
    /// report the same whether or not an entry point reads a balance.
    prune_paths: bool,
    /// Set while re-running code only to refine the balance analysis.
    balance_only_analysis: bool,
    /// Balance facts about the return values of each analysed internal call site.
    call_balance_values: HashMap<Span, Vec<BalanceValue>>,
    /// Return-value accumulators of the internal calls currently being inlined.
    return_collectors: Vec<(FunctionId, Vec<BalanceValue>)>,
    /// Reentrancy-guard locks held by the modifiers wrapping the code being analysed.
    active_balance_guards: Vec<VariableId>,
    /// The lock guarding every entry point of each deployable contract, if any.
    balance_reentry_lock: Option<VariableId>,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct InlineCallKey {
    func_id: FunctionId,
    /// First active function that can cut recursion from this callee.
    recursive_cut: Option<FunctionId>,
    balance_only: bool,
    active_balance_guards: Vec<VariableId>,
    parameter_predicates: Vec<Option<(PathPredicate, bool)>>,
    state: FlowState,
}

/// What to analyse when a modifier's `_` is reached: the remaining modifiers, the function body
/// and the reentrancy-guard lock the current modifier holds.
type ModifierContinuation<'gcx> =
    (&'gcx [hir::Modifier<'gcx>], usize, hir::Block<'gcx>, Option<VariableId>);

include!("reentrancy_parts/part1.rs");
include!("reentrancy_parts/part2.rs");
include!("reentrancy_parts/part3.rs");
include!("reentrancy_parts/part4.rs");
