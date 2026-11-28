// Copied from C2 (THIRD_PARTY_NOTICES.md) at 4be7c860532e: Part 3 of crates/lint/src/sol/high/reentrancy.rs
// Copyright the C2 contributors.
// SPDX-License-Identifier: MIT OR Apache-2.0
impl<'ctx, 's, 'c, 'gcx> Analyzer<'ctx, 's, 'c, 'gcx> {
    /// Predicates under which `expr` derives from the contract's own balance.
    fn expr_balance_paths(&self, expr: &'gcx Expr<'gcx>, state: &FlowState) -> PathAlternatives {
        let expr = expr.peel_parens();
        let self_balance = self.self_balance_paths(expr, state);
        if !self_balance.is_empty() {
            return self_balance;
        }
        let recurse = |e| self.expr_balance_paths(e, state);
        match &expr.kind {
            ExprKind::Ident(_) => self
                .gcx
                .resolved_variable(expr)
                .into_iter()
                .filter_map(|v| state.balance_local_paths.get(&v))
                .flat_map(|paths| constrain_paths(paths, &state.path_predicates))
                .collect(),
            ExprKind::Unary(_, inner) | ExprKind::Payable(inner) => recurse(inner),
            ExprKind::Binary(lhs, _, rhs) => [*lhs, *rhs].into_iter().flat_map(recurse).collect(),
            ExprKind::Ternary(cond, true_expr, false_expr) => {
                [*cond, *true_expr, *false_expr].into_iter().flat_map(recurse).collect()
            }
            ExprKind::Call(..) => match cast_args(expr) {
                Some(args) => args.exprs().flat_map(recurse).collect(),
                None => self
                    .call_balance_values
                    .get(&expr.span)
                    .into_iter()
                    .flatten()
                    .flat_map(|value| constrain_paths(&value.balance_paths, &state.path_predicates))
                    .collect(),
            },
            _ => PathAlternatives::new(),
        }
    }

    /// Retains balance occurrences across comparison operands without assuming arithmetic
    /// identities.
    fn balance_operand_dependencies(
        &self,
        expr: &'gcx Expr<'gcx>,
        state: &FlowState,
    ) -> BTreeSet<BalanceForm> {
        let recurse = |expr| self.balance_operand_dependencies(expr, state);
        match &expr.peel_parens().kind {
            ExprKind::Binary(lhs, _, rhs) => [*lhs, *rhs].into_iter().flat_map(recurse).collect(),
            ExprKind::Unary(_, inner) | ExprKind::Payable(inner) => recurse(inner),
            ExprKind::Ternary(cond, true_expr, false_expr) => {
                let mut then_state = state.clone();
                let mut else_state = state.clone();
                let (then_reachable, else_reachable) =
                    self.split_on(cond, &mut then_state, &mut else_state);
                [(true_expr, then_state, then_reachable), (false_expr, else_state, else_reachable)]
                    .into_iter()
                    .filter(|(_, _, reachable)| *reachable)
                    .flat_map(|(expr, state, _)| self.balance_operand_dependencies(expr, &state))
                    .collect()
            }
            ExprKind::Call(..) if let Some(args) = cast_args(expr) => {
                args.exprs().flat_map(recurse).collect()
            }
            ExprKind::Ident(_) => self
                .gcx
                .resolved_variable(expr)
                .into_iter()
                .filter_map(|var| state.balance_local_dependencies.get(&var))
                .flatten()
                .filter_map(|form| form.constrained(&state.path_predicates))
                .collect(),
            ExprKind::Call(..) => self
                .call_balance_values
                .get(&expr.peel_parens().span)
                .into_iter()
                .flatten()
                .flat_map(|value| &value.dependencies)
                .filter_map(|form| form.constrained(&state.path_predicates))
                .collect(),
            _ => self.balance_forms(expr, state),
        }
    }

    /// Preserves balance terms through addition/subtraction and value-preserving integer casts.
    /// Other operators may form independent offsets, but cannot transform balance terms.
    /// Unsupported expressions return no forms, rather than an independent offset.
    fn balance_forms(&self, expr: &'gcx Expr<'gcx>, state: &FlowState) -> BTreeSet<BalanceForm> {
        let expr = expr.peel_parens();
        let paths = self.self_balance_paths(expr, state);
        if !paths.is_empty() {
            return paths
                .into_iter()
                .map(|path| BalanceForm {
                    terms: vec![BalanceTerm { negative: false, stale_calls: BTreeSet::new() }],
                    path,
                })
                .collect();
        }
        let independent = || {
            BTreeSet::from([BalanceForm {
                path: state.path_predicates.clone(),
                ..BalanceForm::default()
            }])
        };
        match &expr.kind {
            ExprKind::Lit(_) => independent(),
            ExprKind::Ident(_) => {
                let Some(var) = self.gcx.resolved_variable(expr) else {
                    return BTreeSet::new();
                };
                match state.balance_local_forms.get(&var) {
                    Some(forms) => forms
                        .iter()
                        .filter_map(|form| form.constrained(&state.path_predicates))
                        .collect(),
                    None => independent(),
                }
            }
            ExprKind::Ternary(cond, true_expr, false_expr) => {
                let mut then_state = state.clone();
                let mut else_state = state.clone();
                let (then_reachable, else_reachable) =
                    self.split_on(cond, &mut then_state, &mut else_state);
                [(true_expr, then_state, then_reachable), (false_expr, else_state, else_reachable)]
                    .into_iter()
                    .filter(|(_, _, reachable)| *reachable)
                    .flat_map(|(expr, state, _)| self.balance_forms(expr, &state))
                    .collect()
            }
            ExprKind::Binary(lhs, op, rhs) => {
                let lhs = self.balance_forms(lhs, state);
                let rhs = self.balance_forms(rhs, state);
                lhs.iter()
                    .flat_map(|lhs| {
                        rhs.iter().filter_map(|rhs| {
                            if matches!(op.kind, BinOpKind::Add | BinOpKind::Sub)
                                || (lhs.terms.is_empty() && rhs.terms.is_empty())
                            {
                                lhs.combine(rhs, op.kind == BinOpKind::Sub)
                            } else {
                                None
                            }
                        })
                    })
                    .collect()
            }
            ExprKind::Call(callee, args) if cast_type(callee).is_some() && args.len() == 1 => {
                let inner = args.exprs().next().expect("one argument");
                let preserving = match (
                    self.gcx.type_of_expr(inner.peel_parens().id),
                    self.gcx.type_of_expr(expr.peel_parens().id),
                ) {
                    (Some(from), Some(to)) => {
                        from.is_integer()
                            && to.is_integer()
                            && from.is_signed() == to.is_signed()
                            && from.convert_implicit_to(to, self.gcx)
                    }
                    _ => false,
                };
                self.balance_forms(inner, state)
                    .into_iter()
                    .filter(|form| preserving || form.terms.is_empty())
                    .collect()
            }
            ExprKind::Call(..) => self
                .call_balance_values
                .get(&expr.span)
                .into_iter()
                .flatten()
                .flat_map(|value| {
                    value.forms.iter().filter_map(|form| form.constrained(&state.path_predicates))
                })
                .collect(),
            _ => BTreeSet::new(),
        }
    }

    /// Binds the balance facts of the call arguments to the callee's parameters.
    fn seed_balance_parameters(
        &mut self,
        func_id: FunctionId,
        args: &CallArgs<'gcx>,
        state: &mut FlowState,
    ) {
        if !self.reentrancy_balance_enabled {
            return;
        }
        for &param in self.gcx.hir.function(func_id).parameters {
            match arg_for_param(self.gcx, func_id, param, args) {
                Some(arg) => self.bind_locals(state, &[Some(param)], arg, None),
                None => self.clear_local(state, param),
            }
        }
    }

    fn clear_local(&self, state: &mut FlowState, var_id: VariableId) {
        self.set_balance_local(state, var_id, &BalanceValue::default(), None);
        self.set_self_address_paths(state, var_id, PathAlternatives::new());
    }

    /// Accumulates the values returned by `return expr;` (or the named return variables when
    /// the function falls through) into the innermost return collector.
    fn record_return(&mut self, expr: Option<&'gcx Expr<'gcx>>, state: &FlowState) {
        let Some(&(func_id, _)) = self.return_collectors.last() else { return };
        let values = match expr {
            Some(expr) => self.balance_values(expr, state),
            None => self
                .gcx
                .hir
                .function(func_id)
                .returns
                .iter()
                .map(|&var_id| self.local_value(var_id, state))
                .collect(),
        };
        let (_, stored) = self.return_collectors.last_mut().expect("return collector is active");
        for (stored, value) in stored.iter_mut().zip(values) {
            stored.merge(value);
        }
    }

    /// The balance facts currently recorded for the local `var_id`.
    fn local_value(&self, var_id: VariableId, state: &FlowState) -> BalanceValue {
        BalanceValue {
            forms: state.balance_local_forms.get(&var_id).cloned().unwrap_or_default(),
            dependencies: state
                .balance_local_dependencies
                .get(&var_id)
                .cloned()
                .unwrap_or_default(),
            balance_paths: state.balance_local_paths.get(&var_id).cloned().unwrap_or_default(),
            self_address_paths: state
                .self_address_local_paths
                .get(&var_id)
                .cloned()
                .unwrap_or_default(),
            stale_comparisons: state
                .balance_comparison_locals
                .get(&var_id)
                .cloned()
                .unwrap_or_default(),
        }
    }

    /// Drops every fact about locals of `func_id` once its inlined body is left.
    fn clear_function_locals(&self, func_id: FunctionId, state: &mut FlowState) {
        let owned = owned_by(&self.gcx.hir, func_id);
        state.internal_function_targets.retain(|v, _| !owned(*v));
        state.self_address_local_paths.retain(|v, _| !owned(*v));
        state.balance_local_paths.retain(|v, _| !owned(*v));
        state.balance_local_forms.retain(|v, _| !owned(*v));
        state.balance_local_dependencies.retain(|v, _| !owned(*v));
        state.balance_comparison_locals.retain(|v, _| !owned(*v));
        state.path_predicates.retain(|predicate, _| !predicate.mentions(&owned));
    }

    fn reentrant_call_kind(
        &self,
        callee: &'gcx Expr<'gcx>,
        opts: Option<&CallOptions<'gcx>>,
    ) -> Option<ReentrantCallKind> {
        if self.reentrancy_eth_enabled && is_uncapped_value_call(self.gcx, callee, opts) {
            Some(ReentrantCallKind::Eth)
        } else if self.reentrancy_no_eth_enabled
            && !call_sends_eth(self.gcx, opts)
            && callee_can_reenter(self.gcx, callee)
        {
            Some(ReentrantCallKind::NoEth)
        } else {
            None
        }
    }

    /// True if the contract-wide reentrancy lock is held and intact around the call.
    fn balance_guard_blocks_call(&self, state: &FlowState, callee: &'gcx Expr<'gcx>) -> bool {
        !call_uses_delegate_context(self.gcx, callee)
            && self.balance_reentry_lock.is_some_and(|lock| {
                self.active_balance_guards.contains(&lock)
                    && !state.invalidated_balance_guards.contains(&lock)
            })
    }
}

/// Collects the internal functions and modifiers a function invokes directly.
struct CallCollector<'gcx> {
    gcx: Gcx<'gcx>,
    calls: BTreeSet<FunctionId>,
}

impl<'gcx> Visit<'gcx> for CallCollector<'gcx> {
    type BreakValue = Never;

    fn hir(&self) -> &'gcx hir::Hir<'gcx> {
        &self.gcx.hir
    }

    fn visit_modifier(
        &mut self,
        modifier: &'gcx hir::Modifier<'gcx>,
    ) -> ControlFlow<Self::BreakValue> {
        self.calls.extend(modifier.id.as_function());
        self.visit_call_args(&modifier.args)
    }

    fn visit_expr(&mut self, expr: &'gcx Expr<'gcx>) -> ControlFlow<Self::BreakValue> {
        collect_internal_calls(self.gcx, expr, &mut self.calls);
        ControlFlow::Continue(())
    }
}

fn collect_internal_calls(gcx: Gcx<'_>, expr: &Expr<'_>, calls: &mut BTreeSet<FunctionId>) {
    if let ExprKind::Call(callee, ..) = &expr.kind {
        calls.extend(static_internal_callee(gcx, callee));
    }
    for_each_child(expr, &mut |child| collect_internal_calls(gcx, child, calls));
}

/// Internal function statically named by `callee`: a bare identifier or `super.f`.
fn static_internal_callee(gcx: Gcx<'_>, callee: &Expr<'_>) -> Option<FunctionId> {
    let callee = callee.peel_parens();
    let direct = match &callee.kind {
        ExprKind::Ident(_) => true,
        ExprKind::Member(base, _) => is_builtin(gcx, base, sym::super_),
        _ => false,
    };
    let TyKind::Fn(function) = gcx.type_of_expr(callee.id).filter(|_| direct)?.kind else {
        return None;
    };
    function.is_internal().then_some(function.function_id).flatten()
}

/// The variables of `func_id`.
fn owned_by(hir: &hir::Hir<'_>, func_id: FunctionId) -> impl Fn(VariableId) -> bool {
    move |var_id| hir.variable(var_id).parent == Some(ItemId::Function(func_id))
}

/// The boolean fact `expr` establishes when it evaluates to `true`: a local flag, its negation,
/// or an `==`/`!=` between locals and literals.
fn path_predicate(gcx: Gcx<'_>, expr: &Expr<'_>) -> Option<(PathPredicate, bool)> {
    match &expr.peel_parens().kind {
        ExprKind::Ident(_) => Some((PathPredicate::Boolean(lhs_local_var(gcx, expr)?), true)),
        ExprKind::Unary(op, inner) if op.kind == UnOpKind::Not => {
            path_predicate(gcx, inner).map(|(predicate, value)| (predicate, !value))
        }
        ExprKind::Binary(lhs, op, rhs) if matches!(op.kind, BinOpKind::Eq | BinOpKind::Ne) => {
            let (lhs, rhs) = (predicate_operand(gcx, lhs)?, predicate_operand(gcx, rhs)?);
            let predicate = PathPredicate::Equality(lhs.min(rhs), lhs.max(rhs));
            Some((predicate, op.kind == BinOpKind::Eq))
        }
        _ => None,
    }
}

fn predicate_operand(gcx: Gcx<'_>, expr: &Expr<'_>) -> Option<Operand> {
    match &expr.peel_parens().kind {
        ExprKind::Ident(_) => Some(Operand::Variable(lhs_local_var(gcx, expr)?)),
        ExprKind::Lit(lit) => match lit.kind {
            LitKind::Number(value) => Some(Operand::Number(value)),
            LitKind::Bool(value) => Some(Operand::Boolean(value)),
            _ => None,
        },
        _ => None,
    }
}

/// Records in `state` that `expr` evaluated to `outcome`; returns `false` if that is impossible.
fn constrain_boolean_outcome(
    gcx: Gcx<'_>,
    expr: &Expr<'_>,
    outcome: bool,
    state: &mut FlowState,
) -> bool {
    if let Some((predicate, value)) = path_predicate(gcx, expr) {
        return state.constrain_path((predicate, value == outcome));
    }
    match &expr.peel_parens().kind {
        // `a && b` being true (or `a || b` being false) fixes both operands.
        ExprKind::Binary(lhs, op, rhs)
            if op.kind == if outcome { BinOpKind::And } else { BinOpKind::Or } =>
        {
            constrain_boolean_outcome(gcx, lhs, outcome, state)
                && constrain_boolean_outcome(gcx, rhs, outcome, state)
        }
        _ => true,
    }
}

fn common_path_predicates(lhs: &PathPredicates, rhs: &PathPredicates) -> PathPredicates {
    lhs.iter().filter(|(p, v)| rhs.get(p) == Some(v)).map(|(p, v)| (*p, *v)).collect()
}

fn paths_compatible(lhs: &PathPredicates, rhs: &PathPredicates) -> bool {
    lhs.iter().all(|(p, v)| rhs.get(p).is_none_or(|other| other == v))
}

/// Keeps the `paths` compatible with `active`, extended by the active predicates.
fn constrain_paths(paths: &PathAlternatives, active: &PathPredicates) -> PathAlternatives {
    paths
        .iter()
        .filter(|path| paths_compatible(path, active))
        .map(|path| path.iter().chain(active).map(|(p, v)| (*p, *v)).collect())
        .collect()
}

/// Rewrites the callee-local predicates in the returned `values` into the caller's terms.
fn remap_return_paths(
    hir: &hir::Hir<'_>,
    func_id: FunctionId,
    parameters: &[VariableId],
    parameter_predicates: &[Option<(PathPredicate, bool)>],
    values: &mut [BalanceValue],
) {
    let owned = owned_by(hir, func_id);
    let remap = |mut path: PathPredicates| {
        for (&parameter, &argument) in parameters.iter().zip(parameter_predicates) {
            let Some(parameter_value) = path.remove(&PathPredicate::Boolean(parameter)) else {
                continue;
            };
            if let Some((predicate, argument_value)) = argument {
                let mapped = parameter_value == argument_value;
                if path.get(&predicate).is_some_and(|existing| *existing != mapped) {
                    return None;
                }
                path.insert(predicate, mapped);
            }
        }
        path.retain(|predicate, _| !predicate.mentions(&owned));
        Some(path)
    };
    for value in values {
        value.balance_paths =
            std::mem::take(&mut value.balance_paths).into_iter().filter_map(remap).collect();
        value.self_address_paths =
            std::mem::take(&mut value.self_address_paths).into_iter().filter_map(remap).collect();
        for forms in [&mut value.forms, &mut value.dependencies] {
            *forms = std::mem::take(forms)
                .into_iter()
                .filter_map(|form| Some(BalanceForm { path: remap(form.path)?, ..form }))
                .collect();
        }
    }
}
