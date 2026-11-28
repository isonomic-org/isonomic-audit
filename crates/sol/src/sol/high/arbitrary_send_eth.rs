// Copied from C2 (THIRD_PARTY_NOTICES.md) at 4be7c860532e: crates/lint/src/sol/high/arbitrary_send_eth.rs
// Copyright the C2 contributors.
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::ArbitrarySendEth;
use crate::{
    linter::{LateLintPass, LintContext},
    sol::{
        Severity, SolLint,
        analysis::{
            DEFAULT_HELPER_ANALYSIS_CACHE_LIMIT, HelperAnalysisCache, arg_for_param,
            branch_always_exits, callee_no_arg_returns, function_no_arg_returns,
            is_address_like_cast, is_address_self, is_builtin, is_contract_cast, is_literal_zero,
            is_msg_sender, is_require_or_assert, is_sender_member, loop_stmts, loop_update,
            modifier_prefix, referenced_item, tuple_elems, underlying_var, var_is_address_like,
        },
    },
};
use solar::{
    ast::{BinOpKind, LitKind, StateMutability, UnOpKind},
    interface::{Span, data_structures::Never, sym},
    sema::{
        Gcx,
        builtins::Builtin,
        hir::{
            self, CallArgs, ContractId, ContractKind, ElementaryType, Expr, ExprKind, FunctionId,
            Hir, ItemId, LoopSource, Modifier, Res, Stmt, StmtKind, TypeKind, Variable, VariableId,
            Visit,
        },
        ty::TyKind,
    },
};
use std::{collections::HashSet, ops::ControlFlow};

declare_forge_lint!(
    ARBITRARY_SEND_ETH,
    Severity::High,
    "arbitrary-send-eth",
    "ETH is sent to a user-controlled destination; restrict the destination or the caller"
);

/// Recursion budget for `_msgSender()`-style helper chains.
const HELPER_DEPTH: u8 = 3;

/// Recursion budget for self-alias chains.
const SELF_ALIAS_DEPTH: u8 = 8;

/// Cap on inlined helper calls (covers `ctor → _init → _initInner → _initLeaf`).
const HELPER_CALL_DEPTH: usize = 4;

impl<'gcx> LateLintPass<'gcx> for ArbitrarySendEth {
    fn check_function(
        &mut self,
        ctx: &LintContext,
        gcx: Gcx<'gcx>,
        func: &'gcx hir::Function<'gcx>,
    ) {
        if matches!(func.state_mutability, StateMutability::Pure | StateMutability::View)
            || func.is_constructor()
            || func.contract.is_some_and(|cid| gcx.hir.contract(cid).kind == ContractKind::Library)
        {
            return;
        }
        let Some(body) = func.body else { return };

        // Modifier arguments are evaluated by the caller before any modifier guard runs.
        let mut args = Analyzer::new(gcx);
        for arg in func.modifiers.iter().flat_map(|m| m.args.exprs()) {
            let _ = args.visit_expr(arg);
        }
        for span in args.hits {
            ctx.emit(&ARBITRARY_SEND_ETH, span);
        }

        let mut a = Analyzer::new(gcx);
        for m in func.modifiers {
            a.hoist_modifier_facts(m);
        }
        a.visit_stmts(body.stmts);
        if !a.hits.is_empty() && !func.modifiers.iter().any(|m| a.guards.modifier_restricts(m)) {
            for span in a.hits {
                ctx.emit(&ARBITRARY_SEND_ETH, span);
            }
        }
    }
}

/// Path-sensitive facts.
#[derive(Clone, Default)]
struct State {
    /// Locals (and function pointers) proven to denote a safe destination on this path.
    safe_vars: HashSet<VariableId>,
    /// True once a caller-restricting guard has fired on this path.
    caller_restricted: bool,
}

impl State {
    fn meet(&self, other: &Self) -> Self {
        Self {
            safe_vars: self.safe_vars.intersection(&other.safe_vars).copied().collect(),
            caller_restricted: self.caller_restricted && other.caller_restricted,
        }
    }
}

struct Analyzer<'gcx> {
    gcx: Gcx<'gcx>,
    guards: CallerGuards<'gcx>,
    state: State,
    /// States at `break`/`continue` of each enclosing loop, innermost last.
    loop_exits: Vec<Vec<State>>,
    /// Every variable written on any path.
    written: HashSet<VariableId>,
    hits: Vec<Span>,
}

impl<'gcx> Analyzer<'gcx> {
    fn new(gcx: Gcx<'gcx>) -> Self {
        Self {
            gcx,
            guards: CallerGuards::new(gcx),
            state: State::default(),
            loop_exits: Vec::new(),
            written: HashSet::new(),
            hits: Vec::new(),
        }
    }

    /// Hoists `require(param == msg.sender)`-style guards from the prefix of modifier `m` onto
    /// the caller's argument variables.
    fn hoist_modifier_facts(&mut self, m: &'gcx Modifier<'gcx>) {
        let ItemId::Function(fid) = m.id else { return };
        let Some(prefix) = modifier_prefix(&self.gcx.hir, fid) else { return };
        let modifier = self.gcx.hir.function(fid);
        let mut a = Self::new(self.gcx);
        for stmt in prefix {
            a.stmt(stmt);
        }
        for &param in modifier.parameters {
            if a.state.safe_vars.contains(&param)
                && !a.written.contains(&param)
                && let Some(caller) = arg_for_param(self.gcx, fid, param, &m.args)
                    .and_then(|expr| underlying_var(self.gcx, expr))
                && self.is_safe_target(caller)
            {
                self.state.safe_vars.insert(caller);
            }
        }
    }

    /// True when `expr` denotes a destination that is fixed at deploy time or is the caller
    /// itself: `msg.sender`, `tx.origin`, `address(this)`, address or zero literals,
    /// `immutable`/`constant` state, tracked locals and `this.f` function pointers.
    fn is_safe(&self, expr: &'gcx Expr<'gcx>) -> bool {
        self.is_safe_inner(expr, HELPER_DEPTH)
    }

    fn is_safe_inner(&self, expr: &'gcx Expr<'gcx>, depth: u8) -> bool {
        let expr = peel_casts(self.gcx, expr);
        match &expr.kind {
            ExprKind::Member(base, _) => {
                is_sender_member(self.gcx, expr) || is_address_self(self.gcx, base)
            }
            ExprKind::Lit(_) => is_trusted_literal(expr),
            ExprKind::Ident(_) => {
                is_builtin(self.gcx, expr, sym::this)
                    || self.gcx.resolved_variable(expr).is_some_and(|v| self.is_safe_var(v))
            }
            ExprKind::Ternary(_, t, f) => {
                self.is_safe_inner(t, depth) && self.is_safe_inner(f, depth)
            }
            ExprKind::Call(callee, args) => {
                depth > 0
                    && args.exprs().next().is_none()
                    && callee_no_arg_returns(self.gcx, callee, |e| self.is_safe_inner(e, depth - 1))
            }
            _ => false,
        }
    }

    fn is_safe_var(&self, v: VariableId) -> bool {
        let var = self.gcx.hir.variable(v);
        self.state.safe_vars.contains(&v)
            || (var.kind.is_state() && (var.is_immutable() || var.is_constant()))
    }

    /// Only locals and `immutable`/`constant` state can carry a safe-fact: mutable storage may be
    /// rewritten between the check and the sink.
    fn is_safe_target(&self, v: VariableId) -> bool {
        let var = self.gcx.hir.variable(v);
        !var.kind.is_state() || var.is_immutable() || var.is_constant()
    }

    /// `target = rhs`; `rhs == None` is an unknown value.
    fn assign_var(&mut self, target: VariableId, rhs: Option<&'gcx Expr<'gcx>>) {
        self.written.insert(target);
        self.state.safe_vars.remove(&target);
        if !self.gcx.hir.variable(target).kind.is_state() && rhs.is_some_and(|r| self.is_safe(r)) {
            self.state.safe_vars.insert(target);
        }
    }

    /// Handles single and tuple LHS; tuple slots align with a tuple-literal RHS.
    fn assign_lhs(&mut self, lhs: &'gcx Expr<'gcx>, rhs: Option<&'gcx Expr<'gcx>>) {
        if let Some(elems) = tuple_elems(lhs) {
            let rhs = rhs.and_then(tuple_elems);
            for (i, lhs) in elems.iter().enumerate() {
                if let Some(lhs) = lhs {
                    self.assign_lhs(lhs, rhs.and_then(|r| r.get(i).copied().flatten()));
                }
            }
        } else if let Some(v) = underlying_var(self.gcx, lhs) {
            self.assign_var(v, rhs);
        }
    }

    /// Records variables proven equal to a safe destination by `pred` (`!pred` when `negate`).
    fn add_facts(&mut self, pred: &'gcx Expr<'gcx>, negate: bool) {
        match &pred.peel_parens().kind {
            ExprKind::Binary(lhs, op, rhs) => {
                let (eq, and, or) = if negate {
                    (BinOpKind::Ne, BinOpKind::Or, BinOpKind::And)
                } else {
                    (BinOpKind::Eq, BinOpKind::And, BinOpKind::Or)
                };
                if op.kind == and {
                    self.add_facts(lhs, negate);
                    self.add_facts(rhs, negate);
                } else if op.kind == or {
                    // Only facts established by both disjuncts hold.
                    let before = self.state.clone();
                    self.add_facts(lhs, negate);
                    let after_lhs = std::mem::replace(&mut self.state, before);
                    self.add_facts(rhs, negate);
                    self.state = after_lhs.meet(&self.state);
                } else if op.kind == eq {
                    for (a, b) in [(lhs, rhs), (rhs, lhs)] {
                        if self.is_safe(a)
                            && let Some(v) = underlying_var(self.gcx, b)
                            && self.is_safe_target(v)
                        {
                            self.state.safe_vars.insert(v);
                        }
                    }
                }
            }
            ExprKind::Unary(op, inner) if op.kind == UnOpKind::Not => {
                self.add_facts(inner, !negate);
            }
            _ => {}
        }
    }

    /// Applies a guard known to hold (`holds`) or fail on the current path.
    fn note_guard(&mut self, cond: &'gcx Expr<'gcx>, holds: bool) {
        self.add_facts(cond, !holds);
        if self.guards.cond_restricts(cond, holds) {
            self.state.caller_restricted = true;
        }
    }

    /// Visits `stmts` up to the first that cannot fall through; returns whether the end is
    /// reachable.
    fn visit_stmts(&mut self, stmts: &'gcx [Stmt<'gcx>]) -> bool {
        stmts.iter().all(|s| self.stmt(s))
    }

    /// Visits `stmt`, returning whether control can fall through it.
    fn stmt(&mut self, stmt: &'gcx Stmt<'gcx>) -> bool {
        match &stmt.kind {
            StmtKind::Block(b) | StmtKind::UncheckedBlock(b) => return self.visit_stmts(b.stmts),
            StmtKind::Break | StmtKind::Continue => {
                let state = self.state.clone();
                if let Some(exits) = self.loop_exits.last_mut() {
                    exits.push(state);
                }
                return false;
            }
            StmtKind::If(cond, then, else_) => {
                let _ = self.visit_expr(cond);
                let before = self.state.clone();
                self.note_guard(cond, true);
                let then_falls = self.stmt(then);
                let after_then = std::mem::replace(&mut self.state, before);
                self.note_guard(cond, false);
                let else_falls = else_.is_none_or(|e| self.stmt(e));
                match (then_falls, else_falls) {
                    (true, true) => self.state = after_then.meet(&self.state),
                    (true, false) => self.state = after_then,
                    _ => {}
                }
                return then_falls || else_falls;
            }
            StmtKind::Loop(block, source) => {
                // Only facts holding on every exit survive. `for`/`while` bodies may not run at
                // all; `do-while` bodies run at least once.
                let baseline = (!matches!(source, LoopSource::DoWhile)).then(|| self.state.clone());
                self.loop_exits.push(baseline.into_iter().collect());
                if self.visit_stmts(block.stmts)
                    && loop_update(*source).is_none_or(|update| self.stmt(update))
                {
                    let state = self.state.clone();
                    self.loop_exits.last_mut().expect("pushed above").push(state);
                }
                let exits = self.loop_exits.pop().expect("pushed above");
                let falls = !exits.is_empty();
                if let Some(joined) = exits.into_iter().reduce(|a, b| a.meet(&b)) {
                    self.state = joined;
                }
                return falls;
            }
            StmtKind::Try(t) => {
                let _ = self.visit_expr(&t.expr);
                let outer = self.state.clone();
                let mut joined = None::<State>;
                for clause in t.clauses {
                    self.state = outer.clone();
                    if self.visit_stmts(clause.block.stmts) {
                        joined = Some(
                            joined.map_or_else(|| self.state.clone(), |j| j.meet(&self.state)),
                        );
                    }
                }
                let falls = joined.is_some();
                self.state = joined.unwrap_or(outer);
                return falls;
            }
            StmtKind::DeclSingle(vid) => {
                if let Some(init) = self.gcx.hir.variable(*vid).initializer {
                    self.assign_var(*vid, Some(init));
                }
            }
            StmtKind::DeclMulti(vars, init) => {
                for (vid, rhs) in vars.iter().zip(tuple_elems(init).into_iter().flatten()) {
                    if let (Some(vid), Some(rhs)) = (vid, rhs) {
                        self.assign_var(*vid, Some(rhs));
                    }
                }
            }
            _ => {}
        }
        let _ = self.walk_stmt(stmt);
        !branch_always_exits(self.gcx, stmt)
    }
}

impl<'gcx> Visit<'gcx> for Analyzer<'gcx> {
    type BreakValue = Never;

    fn hir(&self) -> &'gcx Hir<'gcx> {
        &self.gcx.hir
    }

    fn visit_stmt(&mut self, stmt: &'gcx Stmt<'gcx>) -> ControlFlow<Never> {
        self.stmt(stmt);
        ControlFlow::Continue(())
    }

    fn visit_expr(&mut self, expr: &'gcx Expr<'gcx>) -> ControlFlow<Never> {
        match &expr.kind {
            // `rhs` may not execute: its facts and writes survive only if they also hold without
            // it, while `lhs` facts flow into `rhs`.
            ExprKind::Binary(lhs, op, rhs) if matches!(op.kind, BinOpKind::And | BinOpKind::Or) => {
                let _ = self.visit_expr(lhs);
                let skipped = self.state.clone();
                self.add_facts(lhs, op.kind == BinOpKind::Or);
                let _ = self.visit_expr(rhs);
                self.state = skipped.meet(&self.state);
            }
            ExprKind::Ternary(cond, t, f) => {
                let _ = self.visit_expr(cond);
                let before = self.state.clone();
                self.add_facts(cond, false);
                let _ = self.visit_expr(t);
                let after_t = std::mem::replace(&mut self.state, before);
                self.add_facts(cond, true);
                let _ = self.visit_expr(f);
                self.state = after_t.meet(&self.state);
            }
            ExprKind::Call(callee, args) if is_require_or_assert(self.gcx, callee) => {
                // Sinks inside the predicate run before the guard takes effect.
                let _ = self.walk_expr(expr);
                if let Some(cond) = args.exprs().next() {
                    self.note_guard(cond, true);
                }
            }
            ExprKind::Call(..) => {
                if !self.state.caller_restricted
                    && let Some(dest) = match_sink(self.gcx, expr)
                    && !self.is_safe(dest)
                {
                    self.hits.push(expr.span);
                }
                let _ = self.walk_expr(expr);
            }
            ExprKind::Assign(lhs, _, rhs) => {
                self.assign_lhs(lhs, Some(rhs));
                let _ = self.walk_expr(expr);
            }
            ExprKind::Delete(target) => {
                self.assign_lhs(target, None);
                let _ = self.walk_expr(expr);
            }
            _ => {
                let _ = self.walk_expr(expr);
            }
        }
        ControlFlow::Continue(())
    }
}

/// Destination of an ETH-sending call: `selfdestruct(x)`, `x.{call,send,transfer}`,
/// `f{value: v}()`, `IFoo(x).f{value: v}()` and common OpenZeppelin/Solady helpers. Sends to
/// `address(this)` or of a literal-zero amount are not sinks.
fn match_sink<'gcx>(gcx: Gcx<'gcx>, expr: &'gcx Expr<'gcx>) -> Option<&'gcx Expr<'gcx>> {
    let (callee, args, opts) = expr.as_call()?;
    if gcx.resolved_builtin(callee) == Some(Builtin::Selfdestruct) {
        return args.exprs().next().filter(|dest| !is_address_self(gcx, dest));
    }
    if opts.is_some_and(|o| {
        o.args.iter().any(|a| a.name.name == sym::value && !is_literal_zero(&a.value))
    }) {
        return match &callee.kind {
            ExprKind::Member(recv, _) => (!is_address_self(gcx, recv)).then_some(recv),
            _ => expr_is_function(gcx, callee).then_some(callee),
        };
    }
    let ExprKind::Member(recv, member) = &callee.kind else { return None };
    if matches!(
        gcx.resolved_builtin(callee),
        Some(Builtin::AddressPayableTransfer | Builtin::AddressPayableSend)
    ) {
        return (!is_address_self(gcx, recv) && !is_literal_zero(args.exprs().next()?))
            .then_some(recv);
    }
    match_eth_library_call(gcx, expr, recv, member.name.as_str(), args)
}

/// Destination of an OpenZeppelin `Address` / Solady `SafeTransferLib` ETH helper, called either
/// statically (`Lib.f(to, ...)`) or via `using ... for address` (`to.f(...)`).
fn match_eth_library_call<'gcx>(
    gcx: Gcx<'gcx>,
    call: &Expr<'gcx>,
    recv: &'gcx Expr<'gcx>,
    name: &str,
    args: &'gcx CallArgs<'gcx>,
) -> Option<&'gcx Expr<'gcx>> {
    // Amount position and accepted arities, in the static form.
    let (amount, arities): (Option<usize>, &[usize]) = match name {
        "sendValue" | "safeTransferETH" | "safeMoveETH" => (Some(1), &[2]),
        "forceSafeTransferETH" => (Some(1), &[2, 3]),
        "trySafeTransferETH" => (Some(1), &[3]),
        "functionCallWithValue" => (Some(2), &[3, 4]),
        "safeTransferAllETH" => (None, &[1]),
        "forceSafeTransferAllETH" => (None, &[1, 2]),
        "trySafeTransferAllETH" => (None, &[2]),
        _ => return None,
    };
    let using = gcx.resolved_call(call).is_some_and(|resolved| resolved.attached);
    let is_lib = matches!(referenced_item(gcx, recv), Some(ItemId::Contract(cid))
        if gcx.hir.contract(cid).kind == ContractKind::Library);
    if (!using && !is_lib) || !arities.contains(&(args.len() + usize::from(using))) {
        return None;
    }
    let dest = if using { recv } else { gcx.call_arg(call, 0)? };
    if let Some(i) = amount
        && is_literal_zero(gcx.call_arg(call, i - usize::from(using))?)
    {
        return None;
    }
    (!is_address_self(gcx, dest)).then_some(dest)
}

/// Recognises guards that restrict `msg.sender` to a deploy-time-fixed principal, backed by a
/// memoised analysis of which state variables may alias `address(this)`.
struct CallerGuards<'gcx> {
    gcx: Gcx<'gcx>,
    alias_cache: HelperAnalysisCache<(VariableId, u8), bool>,
    /// Functions currently being inlined, to stop recursion.
    stack: Vec<FunctionId>,
}

include!("arbitrary_send_eth_parts/part1.rs");
include!("arbitrary_send_eth_parts/part2.rs");
