// Copied from C2 (THIRD_PARTY_NOTICES.md) at 4be7c860532e: Part 1 of crates/lint/src/sol/high/reentrancy.rs
// Copyright the C2 contributors.
// SPDX-License-Identifier: MIT OR Apache-2.0
impl<'ctx, 's, 'c, 'gcx> Analyzer<'ctx, 's, 'c, 'gcx> {
    fn new(
        ctx: &'ctx LintContext<'s, 'c>,
        gcx: Gcx<'gcx>,
        entry: &'gcx hir::Function<'gcx>,
    ) -> Self {
        let prune_paths = ctx.is_lint_enabled(REENTRANCY_BALANCE.id);
        let reentrancy_balance_enabled = prune_paths && reaches_balance_read(gcx, entry);
        Self {
            ctx,
            gcx,
            emitted: HashSet::new(),
            emitted_balance: HashSet::new(),
            call_stack: Vec::new(),
            inline_cache: HelperAnalysisCache::new(DEFAULT_HELPER_ANALYSIS_CACHE_LIMIT),
            recursive_cuts: HashMap::new(),
            direct_internal_calls: HashMap::new(),
            reentrancy_eth_enabled: ctx.is_lint_enabled(REENTRANCY_ETH.id),
            reentrancy_no_eth_enabled: ctx.is_lint_enabled(REENTRANCY_NO_ETH.id),
            reentrancy_balance_enabled,
            prune_paths,
            balance_only_analysis: false,
            call_balance_values: HashMap::new(),
            return_collectors: Vec::new(),
            active_balance_guards: Vec::new(),
            balance_reentry_lock: reentrancy_balance_enabled
                .then(|| balance_reentry_lock(gcx, entry))
                .flatten(),
        }
    }

    const fn has_enabled_lints(&self) -> bool {
        self.reentrancy_eth_enabled
            || self.reentrancy_no_eth_enabled
            || self.reentrancy_balance_enabled
    }

    /// Analyses `func` (modifiers first, then `body`); returns whether it can fall through.
    fn analyze_callable(
        &mut self,
        func: &'gcx hir::Function<'gcx>,
        body: hir::Block<'gcx>,
        state: &mut FlowState,
    ) -> bool {
        self.analyze_modifier_chain(func.modifiers, 0, body, state)
    }

    fn analyze_modifier_chain(
        &mut self,
        modifiers: &'gcx [hir::Modifier<'gcx>],
        index: usize,
        body: hir::Block<'gcx>,
        state: &mut FlowState,
    ) -> bool {
        let Some(modifier) = modifiers.get(index) else {
            return self.analyze_block(body, None, state);
        };
        for arg in modifier.args.exprs() {
            self.analyze_expr(arg, state);
        }
        let Some((modifier_id, modifier_func, modifier_body)) = modifier
            .id
            .as_function()
            .filter(|id| !self.call_stack.contains(id))
            .map(|id| (id, self.gcx.hir.function(id)))
            .and_then(|(id, func)| Some((id, func, func.body?)))
        else {
            return self.analyze_modifier_chain(modifiers, index + 1, body, state);
        };

        self.seed_balance_parameters(modifier_id, &modifier.args, state);
        self.call_stack.push(modifier_id);
        let balance_guard = self
            .reentrancy_balance_enabled
            .then(|| standard_reentrancy_guard_lock(self.gcx, modifier_func))
            .flatten();
        let continuation = Some((modifiers, index + 1, body, balance_guard));
        let falls_through = self.analyze_block(modifier_body, continuation, state);
        self.call_stack.pop();
        self.clear_function_locals(modifier_id, state);
        falls_through
    }

    /// Analyzes one loop iteration: the body, then the `for` update if the body completes.
    fn analyze_iteration(
        &mut self,
        block: hir::Block<'gcx>,
        source: LoopSource<'gcx>,
        placeholder: Option<ModifierContinuation<'gcx>>,
        state: &mut FlowState,
    ) -> bool {
        self.analyze_block(block, placeholder, state)
            && loop_update(source)
                .is_none_or(|update| self.analyze_stmt(update, placeholder, state))
    }

    fn analyze_block(
        &mut self,
        block: hir::Block<'gcx>,
        placeholder: Option<ModifierContinuation<'gcx>>,
        state: &mut FlowState,
    ) -> bool {
        block.stmts.iter().all(|stmt| self.analyze_stmt(stmt, placeholder, state))
    }

    /// Analyses `stmt`; returns whether control can continue past it.
    fn analyze_stmt(
        &mut self,
        stmt: &'gcx Stmt<'gcx>,
        placeholder: Option<ModifierContinuation<'gcx>>,
        state: &mut FlowState,
    ) -> bool {
        match stmt.kind {
            StmtKind::DeclSingle(var_id) => {
                if let Some(init) = self.gcx.hir.variable(var_id).initializer {
                    self.analyze_expr(init, state);
                    self.update_internal_function_target(state, var_id, init);
                    if self.reentrancy_balance_enabled {
                        self.bind_locals(state, &[Some(var_id)], init, None);
                    }
                } else if self.reentrancy_balance_enabled {
                    self.set_self_address_paths(state, var_id, PathAlternatives::new());
                }
                true
            }
            StmtKind::DeclMulti(vars, expr) => {
                self.analyze_expr(expr, state);
                if self.reentrancy_balance_enabled {
                    self.bind_locals(state, vars, expr, None);
                }
                true
            }
            StmtKind::Expr(expr) | StmtKind::Emit(expr) => {
                self.analyze_expr(expr, state);
                true
            }
            StmtKind::Revert(expr) => {
                self.analyze_expr(expr, state);
                false
            }
            StmtKind::Block(block) | StmtKind::UncheckedBlock(block) => {
                self.analyze_block(block, placeholder, state)
            }
            StmtKind::Return(expr) => {
                if let Some(expr) = expr {
                    self.analyze_expr(expr, state);
                }
                if self.reentrancy_balance_enabled {
                    self.record_return(expr, state);
                }
                false
            }
            StmtKind::Break | StmtKind::Continue => false,
            StmtKind::Loop(block, source) => {
                let before_loop = state.clone();
                let mut body_state = state.clone();
                self.analyze_iteration(block, source, placeholder, &mut body_state);
                // One bounded second iteration exposes loop-carried balance checks while leaving
                // the established ETH and no-ETH analysis unchanged.
                let second_iteration = self.reentrancy_balance_enabled.then(|| {
                    let mut second = body_state.balance_only();
                    self.analyze_with_only_balance(|this| {
                        this.analyze_iteration(block, source, placeholder, &mut second)
                    });
                    second
                });
                join_branches(state, [Some(before_loop), Some(body_state)]);
                if let Some(second) = second_iteration {
                    state.path_predicates =
                        common_path_predicates(&state.path_predicates, &second.path_predicates);
                    state.merge_balance(&second);
                }
                true
            }
            StmtKind::If(cond, then_stmt, else_stmt) => {
                self.analyze_expr(cond, state);
                if self.reentrancy_balance_enabled
                    && (branch_stops_current_path(self.gcx, then_stmt)
                        || else_stmt.is_some_and(|expr| branch_stops_current_path(self.gcx, expr)))
                {
                    self.emit_balance_calls(cond, state);
                }
                let (mut then_state, mut else_state) = (state.clone(), state.clone());
                let (then_reachable, else_reachable) =
                    self.split_on(cond, &mut then_state, &mut else_state);
                let then_falls_through =
                    then_reachable && self.analyze_stmt(then_stmt, placeholder, &mut then_state);
                let else_falls_through = else_reachable
                    && else_stmt.is_none_or(|e| self.analyze_stmt(e, placeholder, &mut else_state));
                join_branches(
                    state,
                    [
                        then_falls_through.then_some(then_state),
                        else_falls_through.then_some(else_state),
                    ],
                )
            }
            StmtKind::Try(try_stmt) => {
                self.analyze_expr(&try_stmt.expr, state);
                let clauses = try_stmt
                    .clauses
                    .iter()
                    .map(|clause| {
                        let mut clause_state = state.clone();
                        self.analyze_block(clause.block, placeholder, &mut clause_state)
                            .then_some(clause_state)
                    })
                    .collect::<Vec<_>>();
                join_branches(state, clauses)
            }
            StmtKind::Placeholder => {
                let Some((modifiers, index, body, balance_guard)) = placeholder else {
                    return true;
                };
                if let Some(lock_var) = balance_guard {
                    state.invalidated_balance_guards.remove(&lock_var);
                    self.active_balance_guards.push(lock_var);
                }
                let falls_through = self.analyze_modifier_chain(modifiers, index, body, state);
                if balance_guard.is_some() {
                    self.active_balance_guards.pop();
                }
                falls_through
            }
            StmtKind::AssemblyBlock(..) | StmtKind::Switch(_) => {
                state.invalidated_balance_guards.extend(&self.active_balance_guards);
                state.internal_function_targets.clear();
                state.self_address_local_paths.clear();
                true
            }
            StmtKind::Err(_) => true,
        }
    }

    /// Constrains the branch states of a conditional on `cond`; returns whether each is reachable.
    fn split_on(
        &self,
        cond: &'gcx Expr<'gcx>,
        then_state: &mut FlowState,
        else_state: &mut FlowState,
    ) -> (bool, bool) {
        let predicate = self.prune_paths.then(|| path_predicate(self.gcx, cond)).flatten();
        let Some((predicate, value)) = predicate else { return (true, true) };
        (
            then_state.constrain_path((predicate, value)),
            else_state.constrain_path((predicate, !value)),
        )
    }

    fn analyze_expr(&mut self, expr: &'gcx Expr<'gcx>, state: &mut FlowState) {
        match &expr.kind {
            ExprKind::Assign(lhs, op, rhs) => {
                if op.is_some() {
                    self.analyze_expr(lhs, state);
                }
                self.analyze_expr(rhs, state);
                self.analyze_lhs_indices(lhs, state);
                self.record_write(lhs, state);
                if let Some(var_id) = lhs_local_var(self.gcx, lhs) {
                    if op.is_none() {
                        self.update_internal_function_target(state, var_id, rhs);
                    } else {
                        state.internal_function_targets.remove(&var_id);
                    }
                }
                if self.reentrancy_balance_enabled {
                    let targets = match tuple_elems(lhs) {
                        Some(elems) => elems
                            .iter()
                            .map(|e| e.and_then(|e| lhs_local_var(self.gcx, e)))
                            .collect(),
                        None => vec![lhs_local_var(self.gcx, lhs)],
                    };
                    self.bind_locals(state, &targets, rhs, op.map(|op| op.kind));
                }
            }
            ExprKind::Delete(inner) => {
                self.analyze_lhs_indices(inner, state);
                self.record_write(inner, state);
                if let Some(var_id) = lhs_local_var(self.gcx, inner) {
                    state.internal_function_targets.remove(&var_id);
                    if self.reentrancy_balance_enabled {
                        self.clear_local(state, var_id);
                    }
                }
            }
            ExprKind::Unary(op, inner) => {
                self.analyze_expr(inner, state);
                if op.kind.has_side_effects() {
                    self.record_write(inner, state);
                    if self.reentrancy_balance_enabled
                        && let Some(var_id) = lhs_local_var(self.gcx, inner)
                    {
                        self.set_self_address_paths(state, var_id, PathAlternatives::new());
                    }
                }
            }
            ExprKind::Call(callee, args) => {
                let (callee, opts) = callee.split_call_options();
                let mut operands = vec![callee];
                operands.extend(opts.iter().flat_map(|opts| opts.args).map(|opt| &opt.value));
                operands.extend(args.exprs());

                let before_operands = state.clone();
                for operand in &operands {
                    self.analyze_expr(operand, state);
                }
                // Solidity does not specify operand evaluation order. Reversing the operands
                // covers both relative orders for each pair without changing the shared
                // reentrancy analysis.
                if self.reentrancy_balance_enabled && operands.len() > 1 {
                    let mut reverse_state = before_operands.balance_only();
                    self.analyze_with_only_balance(|this| {
                        for operand in operands.iter().rev() {
                            this.analyze_expr(operand, &mut reverse_state);
                        }
                    });
                    state.merge_balance(&reverse_state);
                }

                if self.reentrancy_balance_enabled
                    && is_require_or_assert(self.gcx, callee)
                    && let Some(cond) = args.exprs().next()
                {
                    self.emit_balance_calls(cond, state);
                }

                for func_id in self.internal_callees(callee, state) {
                    let returns = self.analyze_internal_call(func_id, args, state);
                    self.merge_call_balance_values(expr.span, returns);
                }
                if !state.state_reads.is_empty()
                    && let Some(kind) = self.reentrant_call_kind(callee, opts)
                {
                    state.push_call(expr.span, kind);
                }
                if self.reentrancy_balance_enabled
                    && call_options_allow_reentrancy(self.gcx, opts)
                    && callee_can_reenter(self.gcx, callee)
                    && !self.balance_guard_blocks_call(state, callee)
                {
                    state.push_balance_call(expr.span);
                }
                if call_uses_delegate_context(self.gcx, callee) {
                    state.invalidated_balance_guards.extend(&self.active_balance_guards);
                }
            }
            ExprKind::Binary(lhs, op, rhs)
                if self.prune_paths && matches!(op.kind, BinOpKind::And | BinOpKind::Or) =>
            {
                self.analyze_expr(lhs, state);
                let rhs_outcome = op.kind == BinOpKind::And;
                let (mut short_state, mut rhs_state) = (state.clone(), state.clone());
                let short_reachable =
                    constrain_boolean_outcome(self.gcx, lhs, !rhs_outcome, &mut short_state);
                let rhs_reachable =
                    constrain_boolean_outcome(self.gcx, lhs, rhs_outcome, &mut rhs_state);
                if rhs_reachable {
                    self.analyze_expr(rhs, &mut rhs_state);
                }
                join_branches(
                    state,
                    [short_reachable.then_some(short_state), rhs_reachable.then_some(rhs_state)],
                );
            }
            ExprKind::Ternary(cond, true_expr, false_expr) => {
                self.analyze_expr(cond, state);
                let (mut true_state, mut false_state) = (state.clone(), state.clone());
                let (true_reachable, false_reachable) =
                    self.split_on(cond, &mut true_state, &mut false_state);
                if true_reachable {
                    self.analyze_expr(true_expr, &mut true_state);
                }
                if false_reachable {
                    self.analyze_expr(false_expr, &mut false_state);
                }
                join_branches(
                    state,
                    [true_reachable.then_some(true_state), false_reachable.then_some(false_state)],
                );
            }
            ExprKind::Ident(_) => state.state_reads.extend(
                self.gcx
                    .resolved_variable(expr)
                    .into_iter()
                    .filter(|v| self.gcx.hir.variable(*v).kind.is_state()),
            ),
            _ => for_each_child(expr, &mut |child| self.analyze_expr(child, state)),
        }
    }

    /// Evaluates the index and slice operands of an lvalue; the written root itself is no read.
    fn analyze_lhs_indices(&mut self, expr: &'gcx Expr<'gcx>, state: &mut FlowState) {
        match &expr.kind {
            ExprKind::Index(base, index) => {
                self.analyze_lhs_indices(base, state);
                if let Some(index) = index {
                    self.analyze_expr(index, state);
                }
            }
            ExprKind::Slice(base, start, end) => {
                self.analyze_lhs_indices(base, state);
                for bound in [start, end].into_iter().flatten() {
                    self.analyze_expr(bound, state);
                }
            }
            ExprKind::Member(base, _) | ExprKind::Payable(base) => {
                self.analyze_lhs_indices(base, state);
            }
            ExprKind::Tuple(exprs) => {
                for expr in exprs.iter().flatten() {
                    self.analyze_lhs_indices(expr, state);
                }
            }
            _ => {}
        }
    }

    /// Handles a write to `lhs`: reports pending reentrant calls that read the written state,
    /// invalidates written guard locks and forgets path facts about written locals.
    fn record_write(&mut self, lhs: &'gcx Expr<'gcx>, state: &mut FlowState) {
        let written = state_lhs_vars(self.gcx, lhs);
        self.emit_pending_calls(state, &written);
        state
            .invalidated_balance_guards
            .extend(written.iter().filter(|v| self.active_balance_guards.contains(v)));
        for_each_lhs_var(self.gcx, lhs, &mut |var_id| {
            if !self.gcx.hir.variable(var_id).kind.is_state() {
                forget_path_predicates(state, var_id);
            }
        });
    }
}
