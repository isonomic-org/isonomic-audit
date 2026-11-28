// Copied from C2 (THIRD_PARTY_NOTICES.md) at 4be7c860532e: Part 2 of crates/lint/src/sol/high/reentrancy.rs
// Copyright the C2 contributors.
// SPDX-License-Identifier: MIT OR Apache-2.0
impl<'ctx, 's, 'c, 'gcx> Analyzer<'ctx, 's, 'c, 'gcx> {
    fn analyze_internal_call(
        &mut self,
        func_id: FunctionId,
        args: &CallArgs<'gcx>,
        state: &mut FlowState,
    ) -> Vec<BalanceValue> {
        let func = self.gcx.hir.function(func_id);
        let Some(body) = func.body.filter(|_| !self.call_stack.contains(&func_id)) else {
            return Vec::new();
        };

        self.seed_balance_parameters(func_id, args, state);
        let parameter_predicates = if self.reentrancy_balance_enabled {
            func.parameters
                .iter()
                .map(|&param| {
                    arg_for_param(self.gcx, func_id, param, args)
                        .and_then(|arg| path_predicate(self.gcx, arg))
                })
                .collect()
        } else {
            Vec::new()
        };

        // The callee can neither read nor change other functions' balance-independent locals, so
        // they stay out of its cache key.
        let inert = take_inert_locals(&self.gcx.hir, func_id, state);
        let returns = self.inline_internal_call(func_id, func, body, parameter_predicates, state);
        state.balance_local_forms.extend(inert.0);
        state.balance_local_dependencies.extend(inert.1);
        returns
    }

    fn inline_internal_call(
        &mut self,
        func_id: FunctionId,
        func: &'gcx hir::Function<'gcx>,
        body: hir::Block<'gcx>,
        parameter_predicates: Vec<Option<(PathPredicate, bool)>>,
        state: &mut FlowState,
    ) -> Vec<BalanceValue> {
        let key = InlineCallKey {
            func_id,
            recursive_cut: self.first_recursive_cut(func_id),
            balance_only: self.balance_only_analysis,
            active_balance_guards: self.active_balance_guards.clone(),
            parameter_predicates: parameter_predicates.clone(),
            state: state.clone(),
        };
        if self.inline_cache.is_in_progress(&key) {
            self.clear_function_locals(func_id, state);
            return Vec::new();
        }
        if let Some((cached, returns)) = self.inline_cache.get(&key).cloned() {
            *state = if self.balance_only_analysis { cached.balance_only() } else { cached };
            return returns;
        }

        self.inline_cache.start(key.clone());
        if self.reentrancy_balance_enabled {
            let slots = vec![BalanceValue::default(); func.returns.len()];
            self.return_collectors.push((func_id, slots));
        }
        // Call-site results belong to this invocation; only its evaluation alternatives merge.
        let caller_balance_values = std::mem::take(&mut self.call_balance_values);
        self.call_stack.push(func_id);
        let mut after = state.clone();
        let falls_through = self.analyze_callable(func, body, &mut after);
        self.call_stack.pop();

        let mut returns = Vec::new();
        if self.reentrancy_balance_enabled {
            if falls_through {
                self.record_return(None, &after);
            }
            returns = self.return_collectors.pop().expect("return collector is active").1;
            remap_return_paths(
                &self.gcx.hir,
                func_id,
                func.parameters,
                &parameter_predicates,
                &mut returns,
            );
        }
        self.call_balance_values = caller_balance_values;
        self.clear_function_locals(func_id, &mut after);
        if self.balance_only_analysis {
            after = after.balance_only();
        }

        self.inline_cache.finish(key, (after.clone(), returns.clone()));
        *state = after;
        returns
    }

    /// Internal functions a call through `callee` may reach, following function-typed locals.
    fn internal_callees(
        &self,
        callee: &'gcx Expr<'gcx>,
        state: &FlowState,
    ) -> BTreeSet<FunctionId> {
        if let Some(targets) =
            lhs_local_var(self.gcx, callee).and_then(|v| state.internal_function_targets.get(&v))
        {
            return targets.clone();
        }
        static_internal_callee(self.gcx, callee).into_iter().collect()
    }

    fn update_internal_function_target(
        &self,
        state: &mut FlowState,
        var_id: VariableId,
        value: &'gcx Expr<'gcx>,
    ) {
        let targets = self.internal_callees(value, state);
        state.internal_function_targets.remove(&var_id);
        if !targets.is_empty() {
            state.internal_function_targets.insert(var_id, targets);
        }
    }

    fn merge_call_balance_values(&mut self, span: Span, values: Vec<BalanceValue>) {
        let stored = self.call_balance_values.entry(span).or_default();
        if stored.len() < values.len() {
            stored.resize_with(values.len(), BalanceValue::default);
        }
        for (stored, value) in stored.iter_mut().zip(values) {
            stored.merge(value);
        }
    }

    fn analyze_with_only_balance<T>(&mut self, f: impl FnOnce(&mut Self) -> T) -> T {
        let saved = (
            self.reentrancy_eth_enabled,
            self.reentrancy_no_eth_enabled,
            self.balance_only_analysis,
        );
        (self.reentrancy_eth_enabled, self.reentrancy_no_eth_enabled, self.balance_only_analysis) =
            (false, false, true);
        let result = f(self);
        (self.reentrancy_eth_enabled, self.reentrancy_no_eth_enabled, self.balance_only_analysis) =
            saved;
        result
    }

    fn first_recursive_cut(&mut self, func_id: FunctionId) -> Option<FunctionId> {
        if self.call_stack.is_empty() {
            return None;
        }
        let key = (func_id, self.call_stack.iter().copied().collect::<BTreeSet<_>>());
        if let Some(cut) = self.recursive_cuts.get(&key) {
            return *cut;
        }
        let cut = self.first_recursive_cut_from(func_id, &key.1, &mut HashSet::new());
        self.recursive_cuts.insert(key, cut);
        cut
    }

    /// Depth-first search from `func_id` for the first callee that is currently `active`.
    fn first_recursive_cut_from(
        &mut self,
        func_id: FunctionId,
        active: &BTreeSet<FunctionId>,
        seen: &mut HashSet<FunctionId>,
    ) -> Option<FunctionId> {
        if !seen.insert(func_id) {
            return None;
        }
        self.direct_internal_calls(func_id).into_iter().find_map(|callee| {
            if active.contains(&callee) {
                Some(callee)
            } else {
                self.first_recursive_cut_from(callee, active, seen)
            }
        })
    }

    /// Internal functions and modifiers `func_id` invokes directly.
    fn direct_internal_calls(&mut self, func_id: FunctionId) -> Vec<FunctionId> {
        if let Some(calls) = self.direct_internal_calls.get(&func_id) {
            return calls.clone();
        }
        let mut collector = CallCollector { gcx: self.gcx, calls: BTreeSet::new() };
        let _ = collector.visit_function(self.gcx.hir.function(func_id));
        let calls = collector.calls.into_iter().collect::<Vec<_>>();
        self.direct_internal_calls.insert(func_id, calls.clone());
        calls
    }

    fn emit_pending_calls(&mut self, state: &FlowState, written_vars: &[VariableId]) {
        for (&(span, kind), reads) in &state.pending_calls {
            let Some(var_id) = written_vars.iter().find(|v| reads.contains(v)) else { continue };
            if !self.emitted.insert(span) {
                continue;
            }
            let (lint, what) = match kind {
                ReentrantCallKind::Eth => (&REENTRANCY_ETH, "uncapped ETH transfer"),
                ReentrantCallKind::NoEth => (&REENTRANCY_NO_ETH, "external call"),
            };
            let name = self
                .gcx
                .hir
                .variable(*var_id)
                .name
                .map_or_else(|| "state".to_string(), |name| name.to_string());
            let msg = format!("{what} can be reentered before `{name}` is updated");
            self.ctx.emit_with_msg(lint, span, msg);
        }
    }

    /// Reports pending balance calls whose stale balance `guard` compares against.
    fn emit_balance_calls(&mut self, guard: &'gcx Expr<'gcx>, state: &FlowState) {
        for (&span, call) in &state.pending_balance_calls {
            if !self.emitted_balance.contains(&span)
                && self.guard_has_stale_balance_comparison(guard, span, call, state)
            {
                self.ctx.emit(&REENTRANCY_BALANCE, span);
                self.emitted_balance.insert(span);
            }
        }
    }

    /// True if `expr` compares a balance read before the pending `call` against one read after.
    fn guard_has_stale_balance_comparison(
        &self,
        expr: &'gcx Expr<'gcx>,
        span: Span,
        call: &PathAlternatives,
        state: &FlowState,
    ) -> bool {
        let expr = expr.peel_parens();
        let recurse = |e, s| self.guard_has_stale_balance_comparison(e, span, call, s);
        match &expr.kind {
            ExprKind::Binary(lhs, op, rhs) if matches!(op.kind, BinOpKind::And | BinOpKind::Or) => {
                if recurse(lhs, state) {
                    return true;
                }
                let mut rhs_state = state.clone();
                constrain_boolean_outcome(self.gcx, lhs, op.kind == BinOpKind::And, &mut rhs_state)
                    && recurse(rhs, &rhs_state)
            }
            ExprKind::Binary(lhs, op, rhs) => {
                let is_comparison = matches!(
                    op.kind,
                    BinOpKind::Lt
                        | BinOpKind::Le
                        | BinOpKind::Gt
                        | BinOpKind::Ge
                        | BinOpKind::Eq
                        | BinOpKind::Ne
                );
                (is_comparison && {
                    let lhs_dependencies = self.balance_operand_dependencies(lhs, state);
                    let rhs_dependencies = self.balance_operand_dependencies(rhs, state);
                    let direct = lhs_dependencies.iter().any(|lhs| {
                        rhs_dependencies.iter().any(|rhs| {
                            paths_compatible(&lhs.path, &rhs.path)
                                && call.iter().any(|path| {
                                    paths_compatible(path, &lhs.path)
                                        && paths_compatible(path, &rhs.path)
                                })
                                && lhs.terms.iter().any(|a| {
                                    rhs.terms.iter().any(|b| {
                                        a.stale_calls.contains(&span)
                                            != b.stale_calls.contains(&span)
                                    })
                                })
                        })
                    });
                    let lhs = self.balance_forms(lhs, state);
                    let rhs = self.balance_forms(rhs, state);
                    direct
                        || lhs.iter().any(|lhs| {
                            rhs.iter().filter_map(|rhs| lhs.combine(rhs, true)).any(|form| {
                                let [a, b] = form.terms.as_slice() else { return false };
                                a.negative != b.negative
                                    && a.stale_calls.contains(&span)
                                        != b.stale_calls.contains(&span)
                                    && call.iter().any(|path| paths_compatible(path, &form.path))
                            })
                        })
                }) || recurse(lhs, state)
                    || recurse(rhs, state)
            }
            ExprKind::Unary(_, inner) | ExprKind::Payable(inner) => recurse(inner, state),
            ExprKind::Ternary(cond, true_expr, false_expr) => {
                [*cond, *true_expr, *false_expr].into_iter().any(|e| recurse(e, state))
            }
            ExprKind::Call(..) => match cast_args(expr) {
                Some(args) => args.exprs().any(|arg| recurse(arg, state)),
                None => self.call_balance_values.get(&expr.span).is_some_and(|values| {
                    values.iter().any(|value| value.stale_comparisons.contains(&span))
                }),
            },
            ExprKind::Ident(_) => self.gcx.resolved_variable(expr).is_some_and(|var_id| {
                state
                    .balance_comparison_locals
                    .get(&var_id)
                    .is_some_and(|calls| calls.contains(&span))
            }),
            _ => false,
        }
    }

    /// Binds the components of `rhs` to the local `targets` they are assigned to.
    fn bind_locals(
        &mut self,
        state: &mut FlowState,
        targets: &[Option<VariableId>],
        rhs: &'gcx Expr<'gcx>,
        op: Option<BinOpKind>,
    ) {
        if targets.iter().all(Option::is_none) {
            return;
        }
        let values = self.balance_values(rhs, state);
        for (var_id, value) in targets.iter().zip(values) {
            let Some(var_id) = *var_id else { continue };
            self.set_balance_local(state, var_id, &value, op);
            let paths =
                if op.is_some() { PathAlternatives::new() } else { value.self_address_paths };
            self.set_self_address_paths(state, var_id, paths);
        }
    }

    fn set_self_address_paths(
        &self,
        state: &mut FlowState,
        var_id: VariableId,
        paths: PathAlternatives,
    ) {
        state.self_address_local_paths.remove(&var_id);
        if !paths.is_empty() {
            state.self_address_local_paths.insert(var_id, paths);
        }
    }

    /// Makes `var_id` hold `value`; a compound assignment also keeps what the local held before.
    fn set_balance_local(
        &self,
        state: &mut FlowState,
        var_id: VariableId,
        value: &BalanceValue,
        op: Option<BinOpKind>,
    ) {
        let forms = match op {
            None => value.forms.clone(),
            Some(op @ (BinOpKind::Add | BinOpKind::Sub)) => state
                .balance_local_forms
                .get(&var_id)
                .into_iter()
                .flatten()
                .flat_map(|lhs| {
                    value.forms.iter().filter_map(move |rhs| lhs.combine(rhs, op == BinOpKind::Sub))
                })
                .collect(),
            Some(_) => BTreeSet::new(),
        };
        state.balance_local_forms.insert(var_id, forms);
        let mut dependencies = value.dependencies.clone();
        let mut balance_paths = value.balance_paths.clone();
        let mut stale_comparisons = value.stale_comparisons.clone();
        if op.is_some() {
            dependencies.extend(
                state
                    .balance_local_dependencies
                    .get(&var_id)
                    .into_iter()
                    .flatten()
                    .filter_map(|form| form.constrained(&state.path_predicates)),
            );
            balance_paths
                .extend(state.balance_local_paths.get(&var_id).into_iter().flatten().cloned());
            stale_comparisons
                .extend(state.balance_comparison_locals.get(&var_id).into_iter().flatten());
        }
        state.balance_local_dependencies.insert(var_id, dependencies);
        state.balance_local_paths.remove(&var_id);
        state.balance_comparison_locals.remove(&var_id);
        if !balance_paths.is_empty() {
            state.balance_local_paths.insert(var_id, balance_paths);
        }
        if !stale_comparisons.is_empty() {
            state.balance_comparison_locals.insert(var_id, stale_comparisons);
        }
    }

    /// Balance facts of each component of `rhs`, one per destructuring target.
    fn balance_values(&self, rhs: &'gcx Expr<'gcx>, state: &FlowState) -> Vec<BalanceValue> {
        if let Some(elems) = tuple_elems(rhs) {
            return elems
                .iter()
                .map(|e| e.map(|e| self.balance_dependency(e, state)).unwrap_or_default())
                .collect();
        }
        match self.call_balance_values.get(&rhs.peel_parens().span) {
            Some(values) if !values.is_empty() => {
                values.iter().map(|v| v.constrained(&state.path_predicates)).collect()
            }
            _ => vec![self.balance_dependency(rhs, state)],
        }
    }

    fn balance_dependency(&self, expr: &'gcx Expr<'gcx>, state: &FlowState) -> BalanceValue {
        let pending = &state.pending_balance_calls;
        BalanceValue {
            forms: self.balance_forms(expr, state),
            dependencies: self.balance_operand_dependencies(expr, state),
            balance_paths: self.expr_balance_paths(expr, state),
            self_address_paths: self.self_address_path(expr, state),
            stale_comparisons: pending
                .iter()
                .filter(|(span, call)| {
                    self.guard_has_stale_balance_comparison(expr, **span, call, state)
                })
                .map(|(span, _)| *span)
                .collect(),
        }
    }

    /// Predicates under which `expr` evaluates to `address(this)`.
    fn self_address_path(&self, expr: &Expr<'_>, state: &FlowState) -> PathAlternatives {
        let expr = expr.peel_parens();
        match &expr.kind {
            ExprKind::Payable(inner) => self.self_address_path(inner, state),
            ExprKind::Call(callee, args)
                if callee.split_call_options().1.is_none()
                    && is_address_cast(callee)
                    && args.len() == 1 =>
            {
                self.self_address_path(args.exprs().next().expect("one argument"), state)
            }
            ExprKind::Call(..) => self
                .call_balance_values
                .get(&expr.span)
                .and_then(|values| values.first())
                .map(|value| constrain_paths(&value.self_address_paths, &state.path_predicates))
                .unwrap_or_default(),
            ExprKind::Ident(_) if is_builtin(self.gcx, expr, sym::this) => {
                BTreeSet::from([state.path_predicates.clone()])
            }
            ExprKind::Ident(_) => self
                .gcx
                .resolved_variable(expr)
                .into_iter()
                .filter_map(|v| state.self_address_local_paths.get(&v))
                .flat_map(|paths| constrain_paths(paths, &state.path_predicates))
                .collect(),
            _ => PathAlternatives::new(),
        }
    }

    /// Predicates under which `expr` is `<self address>.balance`.
    fn self_balance_paths(&self, expr: &Expr<'_>, state: &FlowState) -> PathAlternatives {
        match &expr.peel_parens().kind {
            ExprKind::Member(base, member) if member.name == kw::Balance => {
                self.self_address_path(base, state)
            }
            _ => PathAlternatives::new(),
        }
    }
}
