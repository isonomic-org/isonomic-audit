// Copied from C2 (THIRD_PARTY_NOTICES.md) at 4be7c860532e: Part 2 of crates/lint/src/sol/med/unsafe_oz_erc721_mint.rs
// Copyright the C2 contributors.
// SPDX-License-Identifier: MIT OR Apache-2.0
impl<'gcx> Cx<'gcx> {
    /// Whether a statement may leave the function while keeping what the transaction already
    /// did: a `return`, or the EVM `return`/`stop` an assembly block can hold. Only statements
    /// that provably cannot leave answer no.
    fn may_return(self, stmt: &'gcx Stmt<'gcx>) -> bool {
        self.contains_frame_ending_assembly(slice::from_ref(stmt), &mut Vec::new())
            || match &stmt.kind {
                StmtKind::Block(block) | StmtKind::UncheckedBlock(block) => {
                    block.stmts.iter().any(|stmt| self.may_return(stmt))
                }
                StmtKind::Loop(block, source) => {
                    loop_stmts(*block, *source).any(|stmt| self.may_return(stmt))
                }
                StmtKind::If(_, then, otherwise) => {
                    self.may_return(then) || otherwise.is_some_and(|stmt| self.may_return(stmt))
                }
                StmtKind::Return(_)
                | StmtKind::AssemblyBlock(..)
                | StmtKind::Try(_)
                | StmtKind::Switch(_) => true,
                _ => false,
            }
    }

    /// Whether a subtree can reach an assembly block in the same EVM frame, directly or through
    /// an internal call. An assembly `return` leaves the frame without running a later revert or
    /// what an outer modifier holds after its placeholder. Every assembly block is treated as
    /// capable of doing so.
    fn contains_frame_ending_assembly(
        self,
        stmts: &'gcx [Stmt<'gcx>],
        seen: &mut Vec<FunctionId>,
    ) -> bool {
        self.any_in_stmts(stmts, is_assembly, |expr| self.call_leaves_frame(expr, seen))
    }

    fn expr_contains_frame_ending_assembly(self, expr: &'gcx Expr<'gcx>) -> bool {
        let mut seen = Vec::new();
        self.any_in_expr(expr, |expr| self.call_leaves_frame(expr, &mut seen))
    }

    fn call_leaves_frame(self, expr: &Expr<'_>, seen: &mut Vec<FunctionId>) -> bool {
        self.is_unresolved_internal_pointer_call(expr)
            || self
                .resolved_internal_callee(expr)
                .is_some_and(|id| self.callable_contains_frame_ending_assembly(id, seen))
    }

    /// Whether a same-frame callable or one of its applied modifiers can reach assembly. The
    /// recursion set is a path stack so independent calls are summarized independently.
    fn callable_contains_frame_ending_assembly(
        self,
        function_id: FunctionId,
        seen: &mut Vec<FunctionId>,
    ) -> bool {
        if seen.contains(&function_id) {
            return false;
        }
        seen.push(function_id);
        let function = self.gcx.hir.function(function_id);
        let in_modifiers = function.modifiers.iter().any(|modifier| {
            matches!(modifier.id, ItemId::Function(id)
                if self.callable_contains_frame_ending_assembly(id, seen))
        });
        let in_body = function
            .body
            .as_ref()
            .is_some_and(|body| self.contains_frame_ending_assembly(body.stmts, seen));
        seen.pop();
        in_modifiers || in_body
    }

    /// Whether a statement assigns to `var`: `var = x`, `var += x`, `var++`, `delete var`, or
    /// `var` as a component of a tuple assignment. An assembly block is treated as an opaque
    /// assignment, since it can rewrite Solidity locals outside the HIR expression tree.
    /// Identity is by variable, not by value, so a guard that checked `var` says nothing once
    /// `var` is reassigned.
    fn mutates_var(self, stmt: &'gcx Stmt<'gcx>, var: VariableId) -> bool {
        self.any_in_stmts(slice::from_ref(stmt), is_assembly, |expr| {
            assigns_to(self.gcx, expr, var)
        })
    }

    fn expr_mutates_var(self, expr: &'gcx Expr<'gcx>, var: VariableId) -> bool {
        self.any_in_expr(expr, |expr| assigns_to(self.gcx, expr, var))
    }

    /// Whether a subtree may change the code installed at an account. Inline assembly is opaque
    /// and may deploy code even when it contains no HIR call expression.
    fn stmts_may_change_account_code(
        self,
        stmts: &'gcx [Stmt<'gcx>],
        delegations: &[FunctionId],
        unstable_code_delegations: &[FunctionId],
        seen: &mut Vec<FunctionId>,
    ) -> bool {
        self.any_in_stmts(stmts, is_assembly, |expr| {
            self.call_may_change_account_code(expr, delegations, unstable_code_delegations, seen)
        })
    }

    fn expr_may_change_account_code(
        self,
        expr: &'gcx Expr<'gcx>,
        delegations: &[FunctionId],
        unstable_code_delegations: &[FunctionId],
        seen: &mut Vec<FunctionId>,
    ) -> bool {
        self.any_in_expr(expr, |expr| {
            self.call_may_change_account_code(expr, delegations, unstable_code_delegations, seen)
        })
    }

    /// Whether a call may change the code installed at an account. Pure and view calls are
    /// stable (external ones execute through `STATICCALL`), while nonpayable/payable calls and
    /// contract creation can run `CREATE`/`CREATE2`. Calls to the delegated mint itself are
    /// excluded unless it is recursively unstable: the code-length proof is needed precisely
    /// until that call begins.
    fn call_may_change_account_code(
        self,
        expr: &Expr<'_>,
        delegations: &[FunctionId],
        unstable_code_delegations: &[FunctionId],
        seen: &mut Vec<FunctionId>,
    ) -> bool {
        let ExprKind::Call(callee, ..) = &expr.kind else { return false };
        let (callee, _) = callee.split_call_options();
        let resolved = self.resolved_callee(expr);
        if resolved.is_some_and(|id| delegations.contains(&id))
            && !resolved.is_some_and(|id| unstable_code_delegations.contains(&id))
        {
            return false;
        }
        if matches!(callee.kind, ExprKind::New(_)) {
            return true;
        }
        if !self.callee_fn(expr).is_some_and(|f| {
            matches!(f.state_mutability, StateMutability::NonPayable | StateMutability::Payable)
        }) {
            return false;
        }
        self.resolved_internal_callee(expr)
            .filter(|&id| !self.gcx.hir.function(id).virtual_)
            .is_none_or(|id| self.callable_may_change_account_code(id, seen))
    }

    /// Whether a statically known same-frame callable can create code, directly, through an
    /// applied modifier, or through another internal call. Recursion cycles alone do not create
    /// code; any opaque, virtual, or external state-changing call reached remains conservative.
    fn callable_may_change_account_code(
        self,
        function_id: FunctionId,
        seen: &mut Vec<FunctionId>,
    ) -> bool {
        if seen.contains(&function_id) {
            return false;
        }
        seen.push(function_id);
        let function = self.gcx.hir.function(function_id);
        let may_change = function.modifiers.iter().any(|modifier| {
            modifier.args.exprs().any(|arg| self.expr_may_change_account_code(arg, &[], &[], seen))
        }) || function.modifiers.iter().any(|modifier| {
            matches!(modifier.id, ItemId::Function(id)
                if self.callable_may_change_account_code(id, seen))
        }) || function
            .body
            .as_ref()
            .is_some_and(|body| self.stmts_may_change_account_code(body.stmts, &[], &[], seen));
        seen.pop();
        may_change
    }

    /// The callee parameters that receive the caller's recipient and token identities.
    fn bound_guard_parameters(
        self,
        function_id: FunctionId,
        args: &'gcx CallArgs<'gcx>,
        recipient: VariableId,
        token: VariableId,
    ) -> Option<(VariableId, VariableId)> {
        let parameters = self.gcx.hir.function(function_id).parameters;
        let bound_to = |var| {
            parameters
                .iter()
                .enumerate()
                .find(|&(index, _)| {
                    self.arg(function_id, args, index)
                        .and_then(|expr| underlying_var(self.gcx, expr))
                        == Some(var)
                })
                .map(|(_, &parameter)| parameter)
        };
        bound_to(recipient).zip(bound_to(token))
    }

    /// Guard coverage a callee's body establishes for the parameters the recipient and the token
    /// landed on: the callee guards when a guard ran before any possible successful exit. `seen`
    /// cuts recursion cycles.
    fn body_guards(
        self,
        function_id: FunctionId,
        recipient: VariableId,
        token: VariableId,
        seen: &mut Vec<FunctionId>,
    ) -> GuardCoverage {
        if seen.contains(&function_id) {
            return GuardCoverage::None;
        }
        seen.push(function_id);
        let function = self.gcx.hir.function(function_id);
        // A `virtual` callee may be replaced by an override that drops the guard, and a helper
        // carrying modifiers is not credited until their expansion is modeled: one may skip the
        // placeholder and let the helper return without ever running its body. The caller
        // relies on the values it passed in, so a body that mutates either bound parameter is
        // rejected too.
        let guarded = match &function.body {
            Some(body)
                if !function.virtual_
                    && function.modifiers.is_empty()
                    && !body.stmts.iter().any(|stmt| {
                        self.mutates_var(stmt, recipient) || self.mutates_var(stmt, token)
                    }) =>
            {
                let mut walk = GuardWalk::default();
                let mut walker = GuardWalker {
                    cx: self,
                    recipient,
                    token,
                    delegations: &[],
                    unstable_code_delegations: &[],
                    seen,
                };
                walker.walk(body.stmts, &mut walk);
                if walk.escaped {
                    GuardCoverage::None
                } else if walk.future_coverage == GuardCoverage::CodeLess {
                    GuardCoverage::CodeLess
                } else if walk.coverage == GuardCoverage::CodeLess {
                    // The code-less observation can discharge a mint that preceded the helper,
                    // but later work invalidated it for a mint after the helper. The mixed
                    // marker is treated by callers as discharge-only, like a callback.
                    GuardCoverage::CallbackOrCodeLess
                } else {
                    walk.coverage
                }
            }
            _ => GuardCoverage::None,
        };
        seen.pop();
        guarded
    }

    /// Coverage in effect when a function body starts after expanding its modifiers in
    /// declaration order. Prefixes are walked in execution order so calls in an inner modifier
    /// can retire an outer code-length snapshot. A proven tail guard is represented as stable
    /// callback coverage while walking the body: it runs after the body and can revert every
    /// mint the body made, unless assembly in the body or an inner modifier can bypass it.
    fn modifier_coverage_at_body(
        self,
        function: &'gcx hir::Function<'gcx>,
        recipient: VariableId,
        token: VariableId,
        seed: GuardCoverage,
    ) -> GuardWalk {
        let mut state = GuardWalk { coverage: seed, future_coverage: seed, ..GuardWalk::default() };
        let body_bypass = function
            .body
            .as_ref()
            .is_some_and(|body| self.contains_frame_ending_assembly(body.stmts, &mut Vec::new()));
        let mut has_tail_guard = false;
        for (index, modifier) in function.modifiers.iter().enumerate() {
            if modifier.args.exprs().any(|arg| {
                self.expr_mutates_var(arg, recipient) || self.expr_mutates_var(arg, token)
            }) {
                state.coverage = GuardCoverage::None;
                state.future_coverage = GuardCoverage::None;
                has_tail_guard = false;
            }
            state.retire_code_snapshots_if(|| {
                modifier
                    .args
                    .exprs()
                    .any(|arg| self.expr_may_change_account_code(arg, &[], &[], &mut Vec::new()))
            });
            let ItemId::Function(modifier_id) = modifier.id else { continue };
            let Some(body) = &self.gcx.hir.function(modifier_id).body else { continue };
            let Some((prefix, suffix)) = modifier_body_sides(body.stmts) else {
                // Without a single top-level placeholder, the precise prefix is unknown. Still
                // retire an inherited snapshot when any path through the modifier may change
                // code.
                state.retire_code_snapshots_if(|| {
                    self.stmts_may_change_account_code(body.stmts, &[], &[], &mut Vec::new())
                });
                continue;
            };
            let prefix_may_change_code =
                || self.stmts_may_change_account_code(prefix, &[], &[], &mut Vec::new());
            let Some((modifier_recipient, modifier_token)) =
                self.bound_guard_parameters(modifier_id, &modifier.args, recipient, token)
            else {
                state.retire_code_snapshots_if(prefix_may_change_code);
                continue;
            };
            let parameters_unchanged = !body.stmts.iter().any(|stmt| {
                self.mutates_var(stmt, modifier_recipient) || self.mutates_var(stmt, modifier_token)
            });
            let mut walker = GuardWalker {
                cx: self,
                recipient: modifier_recipient,
                token: modifier_token,
                delegations: &[],
                unstable_code_delegations: &[],
                seen: &mut Vec::new(),
            };
            if parameters_unchanged {
                walker.walk(prefix, &mut state);
            } else {
                state.retire_code_snapshots_if(prefix_may_change_code);
            }
            let inner_modifier_bypass = function.modifiers[index + 1..].iter().any(|inner| {
                matches!(inner.id, ItemId::Function(id)
                    if self.callable_contains_frame_ending_assembly(id, &mut Vec::new()))
            });
            if parameters_unchanged && !body_bypass && !inner_modifier_bypass {
                // The body has already minted when the suffix starts. Seed one pending
                // delegation: a guard anywhere before a successful suffix exit clears it, while a
                // call after that guard cannot make the earlier mint retroactively unsafe.
                let mut suffix_walk = GuardWalk { pending: true, ..GuardWalk::default() };
                walker.walk(suffix, &mut suffix_walk);
                has_tail_guard |= !suffix_walk.failed && !suffix_walk.pending;
            }
        }
        if has_tail_guard {
            state.cover(GuardCoverage::Callback, true);
        }
        GuardWalk {
            coverage: state.coverage,
            future_coverage: state.future_coverage,
            ..GuardWalk::default()
        }
    }
}

/// Breaks out of a subtree at the first statement or expression matching a predicate.
struct Finder<'gcx, S, E> {
    gcx: Gcx<'gcx>,
    stmt_matches: S,
    expr_matches: E,
}

impl<'gcx, S, E> Visit<'gcx> for Finder<'gcx, S, E>
where
    S: FnMut(&'gcx Stmt<'gcx>) -> bool,
    E: FnMut(&'gcx Expr<'gcx>) -> bool,
{
    type BreakValue = ();

    fn hir(&self) -> &'gcx Hir<'gcx> {
        &self.gcx.hir
    }

    fn visit_stmt(&mut self, stmt: &'gcx Stmt<'gcx>) -> ControlFlow<()> {
        if (self.stmt_matches)(stmt) { ControlFlow::Break(()) } else { self.walk_stmt(stmt) }
    }

    fn visit_expr(&mut self, expr: &'gcx Expr<'gcx>) -> ControlFlow<()> {
        if (self.expr_matches)(expr) { ControlFlow::Break(()) } else { self.walk_expr(expr) }
    }
}

/// How a path established that the recipient can receive the mint. Callback evidence remains
/// valid when summarizing a guard helper, while a code-less proof must be retired once a call
/// could deploy code at the recipient address. Whether the evidence can cover a future mint is
/// tracked separately by [`GuardWalk::future_coverage`].
#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum GuardCoverage {
    #[default]
    None,
    Callback,
    CodeLess,
    CallbackOrCodeLess,
}

impl GuardCoverage {
    fn is_covered(self) -> bool {
        self != Self::None
    }

    const fn relies_on_code_length(self) -> bool {
        matches!(self, Self::CodeLess | Self::CallbackOrCodeLess)
    }

    /// The coverage guaranteed after either branch. If one path relies on a code-less proof,
    /// the merged proof does too and remains invalidatable by a later call.
    const fn merge_paths(self, other: Self) -> Self {
        match (self, other) {
            (Self::None, _) | (_, Self::None) => Self::None,
            (Self::Callback, Self::Callback) => Self::Callback,
            (Self::CodeLess, Self::CodeLess) => Self::CodeLess,
            _ => Self::CallbackOrCodeLess,
        }
    }

    /// Coverage from guards that all execute. A callback check remains valid when a later call
    /// invalidates a separate code-length observation.
    const fn combine_guards(self, other: Self) -> Self {
        match (self, other) {
            (Self::Callback, _) | (_, Self::Callback) => Self::Callback,
            (Self::CallbackOrCodeLess, _) | (_, Self::CallbackOrCodeLess) => {
                Self::CallbackOrCodeLess
            }
            (Self::CodeLess, _) | (_, Self::CodeLess) => Self::CodeLess,
            _ => Self::None,
        }
    }
}

/// The straight-line reading of a body: `coverage` once a guard has run on the path, `pending`
/// while a delegated mint has run with no guard before or after it yet, `failed` once a path
/// may leave the function successfully with such a mint standing, `escaped` once one may leave
/// before any guard ran.
#[derive(Clone, Default)]
struct GuardWalk {
    /// The guards that have run on every path. This is used when summarizing a guard helper.
    coverage: GuardCoverage,
    /// Coverage that can satisfy a delegation encountered later. A code-less proof can precede
    /// the mint; callback coverage can only appear here when a modifier tail guarantees that the
    /// callback runs after the body.
    future_coverage: GuardCoverage,
    pending: bool,
    failed: bool,
    escaped: bool,
}
