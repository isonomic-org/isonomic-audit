// Copied from C2 (THIRD_PARTY_NOTICES.md) at 4be7c860532e: Part 3 of crates/lint/src/sol/med/unsafe_oz_erc721_mint.rs
// Copyright the C2 contributors.
// SPDX-License-Identifier: MIT OR Apache-2.0
impl GuardWalk {
    /// A guard ran: `coverage` is established, and also for later delegations when `future`.
    const fn cover(&mut self, coverage: GuardCoverage, future: bool) {
        self.coverage = self.coverage.combine_guards(coverage);
        if future {
            self.future_coverage = self.future_coverage.combine_guards(coverage);
        }
        self.pending = false;
    }

    /// The recipient or token was reassigned: every guard so far checked a value a later
    /// delegation no longer credits, and a mint already pending cannot be covered by a guard to
    /// come either.
    const fn retire(&mut self) {
        self.failed |= self.pending;
        self.coverage = GuardCoverage::None;
        self.future_coverage = GuardCoverage::None;
    }

    /// The path may leave the function successfully here.
    fn escape(&mut self) {
        self.failed |= self.pending;
        self.escaped |= !self.coverage.is_covered();
    }

    /// Retires code-length snapshots when `may_change_code()` holds; a callback acknowledgement
    /// is not a snapshot and stays. The check only runs when a snapshot exists.
    fn retire_code_snapshots_if(&mut self, may_change_code: impl FnOnce() -> bool) {
        let (coverage, future) =
            (self.coverage.relies_on_code_length(), self.future_coverage.relies_on_code_length());
        if (coverage || future) && may_change_code() {
            if coverage {
                self.coverage = GuardCoverage::None;
            }
            if future {
                self.future_coverage = GuardCoverage::None;
            }
        }
    }

    /// The state after either of two branches: coverage holds only when every path checked,
    /// while a pending or escaping path taints the whole.
    const fn merge(self, other: Self) -> Self {
        Self {
            coverage: self.coverage.merge_paths(other.coverage),
            future_coverage: self.future_coverage.merge_paths(other.future_coverage),
            pending: self.pending || other.pending,
            failed: self.failed || other.failed,
            escaped: self.escaped || other.escaped,
        }
    }
}

/// Reads a body in statement order and judges the delegated mints against the guards for
/// `recipient` and `token`. A code-less proof may cover a later delegation, but a callback must
/// run after ownership is established to match `_safeMint`: the receiver can inspect `ownerOf`,
/// balances, or reenter during the hook. Such a callback covers delegations still pending, the
/// revert undoing them, unless a statement in between may leave the function successfully,
/// keeping the unacknowledged token: `super._mint(to, id); if (id == 0) return; require(hook...)`
/// walks out with token zero standing.
///
/// The recognized guard shapes are a closed set, because a hook call that merely appears inside
/// a condition proves nothing about whether the revert depends on its answer. They are:
/// `require`/`assert` on an acceptance condition, `if (hook != selector) <exits>`,
/// `if (hook == selector) {} else <exits>`, and any of those reached through a function or
/// modifier. A callback helper receives both identities, the way OpenZeppelin factors
/// `_checkOnERC721Received` out of `_safeMint`; a code-less proof needs only the recipient.
///
/// Branches are read separately and merged. The branch a `to.code.length` test dedicates to
/// accounts starts covered, an account always accepting the token. A loop body may run zero
/// times, so nothing in one is credited, while the delegations and escapes it may hold still
/// count.
///
/// Everything else reports, a `try` whose `catch` may swallow the refusal included, and so are
/// an answer stored in a local and a helper returning it as a `bool`. Following the value
/// across statements would take a dataflow analysis this detector does not run.
struct GuardWalker<'a, 'gcx> {
    cx: Cx<'gcx>,
    recipient: VariableId,
    token: VariableId,
    /// The callees that are unsafe mints, and those among them that may change account code.
    delegations: &'a [FunctionId],
    unstable_code_delegations: &'a [FunctionId],
    seen: &'a mut Vec<FunctionId>,
}

impl<'gcx> GuardWalker<'_, 'gcx> {
    fn walk(&mut self, stmts: &'gcx [Stmt<'gcx>], walk: &mut GuardWalk) {
        let cx = self.cx;
        // Read in order: what a guard covers and what an exit walks out with depend on what
        // already ran.
        for stmt in stmts {
            let guard = match &stmt.kind {
                StmtKind::Expr(expr) => self.guard_expr_coverage(expr),
                _ => GuardCoverage::None,
            };
            match &stmt.kind {
                StmtKind::Block(block) | StmtKind::UncheckedBlock(block) => {
                    self.walk(block.stmts, walk);
                }
                StmtKind::Expr(expr) if guard.is_covered() => {
                    // A guard that also reassigns the recipient or the token cannot be trusted:
                    // evaluation order decides whether the hook read the value the mint credits.
                    // Nor can a guard that may leave the frame establish coverage: an assembly
                    // return in another argument can keep a pending mint before the builtin has
                    // a chance to revert.
                    if self.mutates(stmt) {
                        walk.retire();
                    } else if cx.may_return(stmt) {
                        walk.escape();
                    } else if guard.relies_on_code_length()
                        && self.guard_extra_args_may_change_account_code(expr)
                    {
                        if walk.future_coverage.relies_on_code_length() {
                            walk.future_coverage = GuardCoverage::None;
                        }
                    } else {
                        walk.cover(guard, guard == GuardCoverage::CodeLess);
                    }
                }
                StmtKind::If(cond, then, otherwise) => {
                    // The condition runs before either branch, so an assignment embedded in it,
                    // `if ((tokenId = tokenId + 1) > 0) {}`, retires coverage exactly as a bare
                    // assignment statement does, and prevents the comparison from covering.
                    let condition_mutates = cx.expr_mutates_var(cond, self.recipient)
                        || cx.expr_mutates_var(cond, self.token);
                    if condition_mutates {
                        walk.retire();
                    }
                    if walk.future_coverage.relies_on_code_length()
                        && self.may_change_account_code(slice::from_ref(stmt), Some(cond))
                    {
                        walk.future_coverage = GuardCoverage::None;
                    }
                    if cx.expr_contains_frame_ending_assembly(cond) {
                        walk.escape();
                    }
                    // The exiting branch must be the one a refusal takes, not the one an
                    // acceptance does. Continue reading the accepted branch from the covered
                    // state: it may still reassign the checked values before delegating.
                    let refusal_then = !condition_mutates
                        && self.is_hook_comparison(cond, BinOpKind::Ne)
                        && cx.branch_always_reverts(then);
                    let refusal_else = !condition_mutates
                        && self.is_hook_comparison(cond, BinOpKind::Eq)
                        && otherwise.is_some_and(|otherwise| cx.branch_always_reverts(otherwise));
                    if refusal_then || refusal_else {
                        walk.cover(GuardCoverage::Callback, false);
                        let accepted = if refusal_then { *otherwise } else { Some(*then) };
                        if let Some(accepted) = accepted {
                            self.walk(slice::from_ref(accepted), walk);
                        }
                        continue;
                    }
                    // Each branch is read on its own, from what already ran. The branch a
                    // `to.code.length` test dedicates to accounts starts covered with nothing
                    // pending: an account always accepts, so the mints already made are as
                    // satisfied on that path as the ones to come.
                    let mut then_walk = walk.clone();
                    let mut else_walk = walk.clone();
                    if self.is_code_length_test(cond, true) {
                        else_walk.cover(GuardCoverage::CodeLess, true);
                    } else if self.is_code_length_test(cond, false) {
                        then_walk.cover(GuardCoverage::CodeLess, true);
                    }
                    self.walk(slice::from_ref(then), &mut then_walk);
                    if let Some(otherwise) = otherwise {
                        self.walk(slice::from_ref(otherwise), &mut else_walk);
                    }
                    *walk = then_walk.merge(else_walk);
                }
                _ => {
                    // Reassignment runs first: an assignment inside a delegation's own arguments
                    // happens before the call.
                    if self.mutates(stmt) {
                        walk.retire();
                    }
                    // Unlike a callback acknowledgement, a code-length observation is only a
                    // snapshot. A later state-changing call can deploy code at that address, so
                    // it retires coverage for a subsequent delegation. A mint already discharged
                    // by the observation remains safe.
                    if walk.future_coverage.relies_on_code_length()
                        && self.may_change_account_code(slice::from_ref(stmt), None)
                    {
                        walk.future_coverage = GuardCoverage::None;
                    }
                    // An opaque statement: a delegation anywhere inside it mints, unchecked
                    // unless already covered, and a possible successful exit walks out with
                    // whatever is pending.
                    let delegations = self.delegations;
                    if !walk.future_coverage.is_covered()
                        && cx.any_in_stmts(
                            slice::from_ref(stmt),
                            |_| false,
                            |expr| {
                                cx.resolved_callee(expr).is_some_and(|id| delegations.contains(&id))
                            },
                        )
                    {
                        walk.pending = true;
                    }
                    if cx.may_return(stmt) {
                        walk.escape();
                    }
                }
            }
        }
    }

    fn mutates(&self, stmt: &'gcx Stmt<'gcx>) -> bool {
        self.cx.mutates_var(stmt, self.recipient) || self.cx.mutates_var(stmt, self.token)
    }

    /// [`Cx::stmts_may_change_account_code`] for the walked delegations, over a statement or
    /// only the given expression of it.
    fn may_change_account_code(
        &self,
        stmts: &'gcx [Stmt<'gcx>],
        expr: Option<&'gcx Expr<'gcx>>,
    ) -> bool {
        let (delegations, unstable) = (self.delegations, self.unstable_code_delegations);
        let mut seen = Vec::new();
        match expr {
            Some(expr) => {
                self.cx.expr_may_change_account_code(expr, delegations, unstable, &mut seen)
            }
            None => self.cx.stmts_may_change_account_code(stmts, delegations, unstable, &mut seen),
        }
    }

    /// A statement expression that guards the recipient and the token: `require`/`assert` on an
    /// acceptance condition, or an internal call handing both to a helper that does. Only the
    /// condition is read: a hook call sitting in the revert message decides nothing. An external
    /// helper would ask from a different contract and cannot establish that the recipient
    /// accepts the minting contract's callback.
    fn guard_expr_coverage(&mut self, expr: &'gcx Expr<'gcx>) -> GuardCoverage {
        let expr = expr.peel_parens();
        let ExprKind::Call(callee, args) = &expr.kind else { return GuardCoverage::None };
        if is_require_or_assert(self.cx.gcx, callee) {
            return args
                .exprs()
                .next()
                .map_or(GuardCoverage::None, |cond| self.acceptance_coverage(cond));
        }
        let Some(function_id) = self.cx.resolved_internal_callee(expr) else {
            return GuardCoverage::None;
        };
        let Some((recipient, token)) =
            self.cx.bound_guard_parameters(function_id, args, self.recipient, self.token)
        else {
            return GuardCoverage::None;
        };
        self.cx.body_guards(function_id, recipient, token, self.seen)
    }

    /// Whether a recognized `require`/`assert` has another argument that may change account
    /// code. The first argument is the closed-form acceptance condition itself; its receiver
    /// callback is part of the proof. Solidity does not guarantee that the other arguments run
    /// before the condition's code-length snapshot.
    fn guard_extra_args_may_change_account_code(&self, expr: &'gcx Expr<'gcx>) -> bool {
        let ExprKind::Call(callee, args) = &expr.peel_parens().kind else { return false };
        is_require_or_assert(self.cx.gcx, callee)
            && args.exprs().skip(1).any(|arg| self.may_change_account_code(&[], Some(arg)))
    }

    /// The condition of a `require`/`assert` that passes only if the recipient can receive the
    /// token: the recipient is proven code-less, the hook comparison succeeds, or the short
    /// circuit `to.code.length == 0 || hook == sel` accepts either case.
    fn acceptance_coverage(&self, cond: &'gcx Expr<'gcx>) -> GuardCoverage {
        let cond = cond.peel_parens();
        if self.is_code_length_test(cond, false) {
            return GuardCoverage::CodeLess;
        }
        if self.is_hook_comparison(cond, BinOpKind::Eq) {
            return GuardCoverage::Callback;
        }
        let ExprKind::Binary(lhs, op, rhs) = &cond.kind else { return GuardCoverage::None };
        let accepts = |skip, check| {
            self.is_code_length_test(skip, false) && self.is_hook_comparison(check, BinOpKind::Eq)
        };
        if op.kind == BinOpKind::Or && (accepts(lhs, rhs) || accepts(rhs, lhs)) {
            GuardCoverage::CallbackOrCodeLess
        } else {
            GuardCoverage::None
        }
    }

    /// `recipient.onERC721Received(..., token, ...)`: the hook, asked of the recipient itself and
    /// about the delegated token itself. An answer about a different id decides nothing for the
    /// minted one.
    fn is_hook_call_on(&self, expr: &'gcx Expr<'gcx>) -> bool {
        let expr = expr.peel_parens();
        let Some((callee, args, _)) = expr.as_call() else { return false };
        let ExprKind::Member(receiver, _) = &callee.peel_parens().kind else { return false };
        let Some(function_id) = self.cx.resolved_callee(expr) else { return false };
        self.cx.is_receiver_hook(function_id)
            && underlying_var(self.cx.gcx, receiver) == Some(self.recipient)
            && self.cx.arg(function_id, args, 2).and_then(|expr| underlying_var(self.cx.gcx, expr))
                == Some(self.token)
    }

    /// `recipient.onERC721Received(...) <op> x`, and nothing else. The comparison must be the
    /// whole expression: in `to == trusted || hook(to) == selector` the hook never runs for
    /// `trusted`. The other operand must be able to hold the accepting answer, and must not be a
    /// hook call itself, which would compare the recipient against itself.
    fn is_hook_comparison(&self, expr: &'gcx Expr<'gcx>, want: BinOpKind) -> bool {
        let ExprKind::Binary(lhs, op, rhs) = &expr.peel_parens().kind else { return false };
        let compares = |hook, answer| {
            self.is_hook_call_on(hook)
                && !self.is_hook_call_on(answer)
                && self.cx.is_received_selector(answer)
        };
        op.kind == want && (compares(lhs, rhs) || compares(rhs, lhs))
    }

    /// `recipient.code.length` compared against zero, for one polarity. Nothing else may ride
    /// along: in `to.code.length > 0 && id == 5` the second operand decides whether the branch
    /// runs.
    fn is_code_length_test(&self, expr: &'gcx Expr<'gcx>, has_code: bool) -> bool {
        let ExprKind::Binary(lhs, op, rhs) = &expr.peel_parens().kind else { return false };
        let is_code_length = |expr: &Expr<'_>| {
            let ExprKind::Member(code, length) = &expr.peel_parens().kind else { return false };
            let ExprKind::Member(base, member) = &code.peel_parens().kind else { return false };
            length.as_str() == "length"
                && member.as_str() == "code"
                && underlying_var(self.cx.gcx, base) == Some(self.recipient)
        };
        let literal = |expr: &Expr<'_>| match &expr.peel_parens().kind {
            ExprKind::Lit(lit) => match &lit.kind {
                LitKind::Number(value) => u8::try_from(*value).ok(),
                _ => None,
            },
            _ => None,
        };
        let (bound, flipped) = if is_code_length(lhs) {
            (literal(rhs), false)
        } else if is_code_length(rhs) {
            (literal(lhs), true)
        } else {
            return false;
        };
        let Some(bound) = bound else { return false };
        // `length > 0`, `length != 0` and `length >= 1` all say the recipient carries code;
        // `== 0`, `< 1` and `<= 0` all say it carries none. Each has a mirror with the operands
        // swapped.
        match (has_code, op.kind, flipped) {
            (true, BinOpKind::Ne, _)
            | (true, BinOpKind::Gt, false)
            | (true, BinOpKind::Lt, true)
            | (false, BinOpKind::Eq, _)
            | (false, BinOpKind::Le, false)
            | (false, BinOpKind::Ge, true) => bound == 0,
            (true, BinOpKind::Ge, false)
            | (true, BinOpKind::Le, true)
            | (false, BinOpKind::Lt, false)
            | (false, BinOpKind::Gt, true) => bound == 1,
            _ => false,
        }
    }
}

/// The representation of a selector-sized constant at one conversion step.
#[derive(Clone, Copy)]
enum SelectorEncoding {
    Literal,
    Integer(u16),
    FixedBytes(u8),
}

/// The ERC721 answer meaning the recipient accepts the token, `onERC721Received`'s selector.
const ERC721_RECEIVED: u64 = 0x150b_7a02;
