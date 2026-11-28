// Copied from C2 (THIRD_PARTY_NOTICES.md) at 4be7c860532e: crates/lint/src/sol/high/arbitrary_send_erc20.rs
// Copyright the C2 contributors.
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::ArbitrarySendErc20;
use crate::{
    linter::{LateLintPass, LintContext},
    sol::{
        Severity, SolLint,
        analysis::{
            arg_for_param, branch_always_exits, expr_is_address, is_address_like_cast,
            is_address_self, is_address_type, is_elementary, is_msg_sender, is_require_or_assert,
            loop_update, modifier_prefix, receiver_contract_id, state_lhs_vars, tuple_elems,
            underlying_var,
        },
    },
};
use solar::{
    ast::{BinOpKind, StateMutability, UnOpKind, Visibility},
    interface::{Span, Symbol, data_structures::Never},
    sema::{
        Gcx,
        hir::{
            self, CallArgs, ContractId, ContractKind, Expr, ExprKind, FunctionId, FunctionKind,
            Hir, ItemId, LoopSource, Modifier, Stmt, StmtKind, TypeKind, VariableId, Visit,
        },
    },
};
use std::{
    cell::RefCell,
    collections::{HashMap, HashSet},
    hash::Hash,
    ops::ControlFlow,
    rc::Rc,
};

declare_forge_lint!(
    ARBITRARY_SEND_ERC20,
    Severity::High,
    "arbitrary-send-erc20",
    "`transferFrom` uses an arbitrary `from`; require it to equal `msg.sender` or `address(this)`"
);

declare_forge_lint!(
    ARBITRARY_SEND_ERC20_PERMIT,
    Severity::High,
    "arbitrary-send-erc20-permit",
    "`transferFrom` uses an arbitrary `from` after `permit`"
);

/// Recursion budget for `_msgSender()`-style helper chains.
const HELPER_DEPTH: u8 = 3;

impl<'gcx> LateLintPass<'gcx> for ArbitrarySendErc20 {
    fn check_function(
        &mut self,
        ctx: &LintContext,
        gcx: Gcx<'gcx>,
        func: &'gcx hir::Function<'gcx>,
    ) {
        // Library functions forward `from` from their caller; the call site is flagged instead.
        if matches!(func.state_mutability, StateMutability::Pure | StateMutability::View)
            || func.is_constructor()
            || func.contract.is_some_and(|cid| gcx.hir.contract(cid).kind == ContractKind::Library)
        {
            return;
        }
        let Some(body) = func.body else { return };
        // A modifier prefix that always exits makes the body unreachable.
        if func.modifiers.iter().any(|m| {
            m.id.as_function()
                .and_then(|fid| modifier_prefix(&gcx.hir, fid))
                .is_some_and(|p| p.iter().any(|s| branch_always_exits(gcx, s)))
        }) {
            return;
        }
        let mut a = Analyzer::new(gcx);
        if let Some(cid) = func.contract {
            a.seed_immutable_facts(cid);
        }
        a.seed_callsite_facts(func);
        for m in func.modifiers {
            a.hoist_modifier_facts(m);
        }
        a.visit_stmts(body.stmts);
        for (span, lint) in a.hits {
            ctx.emit(lint, span);
        }
    }
}

/// Identifier correlating permit and sink token receivers: `token` or `cfg.token`.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum TokenKey {
    Var(VariableId),
    Field(VariableId, Symbol),
}

impl TokenKey {
    fn touches(self, v: VariableId) -> bool {
        match self {
            Self::Var(x) | Self::Field(x, _) => x == v,
        }
    }
}

/// An EIP-2612 permit with `spender == address(this)` seen earlier on the current path.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct PermitRecord {
    token: TokenKey,
    owner: VariableId,
}

/// Outstanding EIP-3156 repayment licensed by a prior `onFlashLoan` call.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct PendingRepayment {
    receiver: VariableId,
    token: VariableId,
    amount: VariableId,
    fee: VariableId,
}

/// An ERC20 `transferFrom`-shaped sink.
struct Sink<'gcx> {
    from: &'gcx Expr<'gcx>,
    to: &'gcx Expr<'gcx>,
    amount: &'gcx Expr<'gcx>,
    token: Option<TokenKey>,
}

/// Facts about an assignment's RHS, captured before any write.
#[derive(Clone, Copy, Default)]
struct Rhs {
    safe: bool,
    is_self: bool,
    alias: Option<VariableId>,
    sum: Option<(VariableId, VariableId)>,
}

/// Path-sensitive facts.
#[derive(Clone, Default)]
struct State {
    /// Locals and `immutable`/`constant` state proven equal to `msg.sender` or `address(this)`.
    /// Mutable storage may be rewritten between the check and the sink.
    safe_vars: HashSet<VariableId>,
    /// Subset of `safe_vars` proven equal to `address(this)`; recognises permit spenders.
    self_vars: HashSet<VariableId>,
    /// Permits seen on this path, keyed by canonical token / owner.
    permits: HashSet<PermitRecord>,
    /// Pending flash-loan repayments; each `onFlashLoan` call licenses one consumption.
    repayments: HashMap<PendingRepayment, u32>,
    /// `x = y` records `x -> canonical(y)`.
    aliases: HashMap<VariableId, VariableId>,
    /// `x = a + b` records `x -> (a, b)`, matched against flash-repayment sums.
    sum_of: HashMap<VariableId, (VariableId, VariableId)>,
}

impl State {
    fn meet(&self, other: &Self) -> Self {
        Self {
            safe_vars: self.safe_vars.intersection(&other.safe_vars).copied().collect(),
            self_vars: self.self_vars.intersection(&other.self_vars).copied().collect(),
            permits: self.permits.intersection(&other.permits).copied().collect(),
            repayments: self
                .repayments
                .iter()
                .filter_map(|(k, a)| other.repayments.get(k).map(|b| (*k, *a.min(b))))
                .collect(),
            aliases: common_entries(&self.aliases, &other.aliases),
            sum_of: common_entries(&self.sum_of, &other.sum_of),
        }
    }
}

fn common_entries<K: Eq + Hash + Copy, V: PartialEq + Copy>(
    a: &HashMap<K, V>,
    b: &HashMap<K, V>,
) -> HashMap<K, V> {
    a.iter().filter(|(k, v)| b.get(k) == Some(v)).map(|(k, v)| (*k, *v)).collect()
}

struct Analyzer<'gcx> {
    gcx: Gcx<'gcx>,
    /// Gates the `using ... for address` sink form on a Solady-shaped library being present.
    state: State,
    /// States at `break`/`continue` of each enclosing loop, innermost last.
    loop_exits: Vec<Vec<State>>,
    /// Repayment counts as they stood at the entry of each enclosing loop's body, innermost
    /// last. A repayment can only be consumed inside a loop if its count exceeds this floor,
    /// i.e. it was freshly minted since that loop was entered - a repayment already pending
    /// beforehand must not license a sink the single-pass body walk merely happens to contain,
    /// since at runtime that same sink may re-execute every iteration against the one license.
    /// Unlike `State`, this is never snapshotted or restored around `if`/`try` branches - see
    /// `invalidate`'s comment on why it must never be mutated in place mid-analysis.
    loop_repayment_floors: Vec<HashMap<PendingRepayment, u32>>,
    /// Every variable written on any path.
    written: HashSet<VariableId>,
    hits: Vec<(Span, &'static SolLint)>,
}

include!("arbitrary_send_erc20_parts/part1.rs");
include!("arbitrary_send_erc20_parts/part2.rs");
include!("arbitrary_send_erc20_parts/part3.rs");
