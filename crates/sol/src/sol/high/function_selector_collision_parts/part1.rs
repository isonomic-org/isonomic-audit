// Copied from C2 (THIRD_PARTY_NOTICES.md) at 4be7c860532e: Part 1 of crates/lint/src/sol/high/function_selector_collision.rs
// Copyright the C2 contributors.
// SPDX-License-Identifier: MIT OR Apache-2.0
impl<'gcx> DelegateTargetCollector<'gcx> {
    fn visit_modifier_chain(&mut self, cont: Continuation<'gcx>) {
        let previous_inputs =
            std::mem::replace(&mut self.current_inputs, cont.body_input.into_iter().collect());
        if let Some(invocation) = cont.modifiers.get(cont.index) {
            for arg in invocation.args.exprs() {
                let _ = self.visit_expr(arg);
            }
            if let Some(modifier_id) =
                self.gcx.resolve_modifier_target(self.contract_id, invocation)
                && let Some(modifier_body) = self.gcx.hir.function(modifier_id).body
            {
                let modifier = self.gcx.hir.function(modifier_id);
                let params: Vec<_> = modifier
                    .parameters
                    .iter()
                    .map(|&var| CalldataInput { var, modifier: Some(cont.index) })
                    .collect();
                // Parameters bound to a full-calldata argument inherit its provenance.
                let bindings: Vec<_> = params
                    .iter()
                    .filter_map(|&param| {
                        let arg =
                            arg_for_param(self.gcx, modifier_id, param.var, &invocation.args)?;
                        Some((param, full_calldata_source(self.gcx, arg, &self.current_inputs)?))
                    })
                    .collect();
                for path in &mut self.paths {
                    path.clear_inputs(&params);
                    for &(param, source) in &bindings {
                        if source.is_some_and(|source| !path.input_unmodified(source)) {
                            path.mark_input_modified(param);
                        }
                    }
                }
                let inputs = bindings.iter().map(|&(input, _)| input).collect();
                let next = Continuation { index: cont.index + 1, ..cont };
                self.visit_block(modifier_body, Some(next), inputs);
                for path in &mut self.paths {
                    path.clear_inputs(&params);
                }
                if let Some(returns) = self.return_controls.last_mut() {
                    for path in returns {
                        path.clear_inputs(&params);
                    }
                }
            } else {
                self.visit_modifier_chain(Continuation { index: cont.index + 1, ..cont });
            }
        } else {
            self.visit_block(cont.body, None, self.current_inputs.clone());
        }
        self.current_inputs = previous_inputs;
    }

    fn visit_block(
        &mut self,
        block: hir::Block<'gcx>,
        placeholder: Option<Continuation<'gcx>>,
        inputs: Vec<CalldataInput>,
    ) {
        let previous = std::mem::replace(&mut self.placeholder, placeholder);
        let previous_inputs = std::mem::replace(&mut self.current_inputs, inputs);
        for stmt in block.stmts {
            let _ = self.visit_stmt(stmt);
        }
        self.placeholder = previous;
        self.current_inputs = previous_inputs;
    }

    /// Runs the continuation once per distinct incoming path state, memoizing the outcome.
    fn visit_continuation(&mut self, cont: Continuation<'gcx>) {
        let mut output_paths = Vec::new();
        for input in std::mem::take(&mut self.paths) {
            let key = (cont.index, input);
            if let Some(cached) = self.continuation_cache.get(&key) {
                extend_unique(&mut output_paths, cached.iter().cloned());
                continue;
            }
            self.paths.push(key.1.clone());
            self.return_controls.push(Vec::new());
            self.visit_modifier_chain(cont);
            let mut result = std::mem::take(&mut self.paths);
            let returns = self.return_controls.pop().expect("return control stack is not empty");
            extend_unique(&mut result, returns);
            self.continuation_cache.insert(key, result.clone());
            extend_unique(&mut output_paths, result);
        }
        self.paths = output_paths;
    }

    /// Records `contract` as a delegatecall target reachable under the current paths' selector
    /// filters (only paths on which `required_input` still holds the full calldata count).
    fn record_target(&mut self, contract: ContractId, required_input: Option<CalldataInput>) {
        let mut filters = Vec::new();
        extend_unique(
            &mut filters,
            self.paths
                .iter()
                .filter(|path| required_input.is_none_or(|input| path.input_unmodified(input)))
                .map(|path| path.selector_filter.clone()),
        );
        if filters.is_empty() {
            return;
        }
        let target = match self.targets.iter().position(|target| target.contract == contract) {
            Some(index) => &mut self.targets[index],
            None => {
                self.targets.push(DelegateTarget { contract, filters: Vec::new() });
                self.targets.last_mut().expect("target was just pushed")
            }
        };
        if target.filters.contains(&SelectorFilter::default()) {
            return;
        }
        extend_unique(&mut target.filters, filters);
        if target.filters.len() > MAX_LOOP_PATH_STATES {
            target.filters = vec![SelectorFilter::default()];
        }
    }

    /// Splits the live paths into those where `expr` is true and those where it is false.
    fn visit_condition(&mut self, expr: &'gcx Expr<'gcx>) -> (Vec<PathState>, Vec<PathState>) {
        match &expr.peel_parens().kind {
            ExprKind::Lit(lit) => {
                let paths = std::mem::take(&mut self.paths);
                match lit.kind {
                    LitKind::Bool(true) => (paths, Vec::new()),
                    LitKind::Bool(false) => (Vec::new(), paths),
                    _ => (paths.clone(), paths),
                }
            }
            ExprKind::Unary(op, inner) if op.kind == UnOpKind::Not => {
                let (true_paths, false_paths) = self.visit_condition(inner);
                (false_paths, true_paths)
            }
            ExprKind::Binary(lhs, op, rhs) if matches!(op.kind, BinOpKind::And | BinOpKind::Or) => {
                let (lhs_true, lhs_false) = self.visit_condition(lhs);
                if op.kind == BinOpKind::And {
                    self.paths = lhs_true;
                    let (rhs_true, mut rhs_false) = self.visit_condition(rhs);
                    extend_unique(&mut rhs_false, lhs_false);
                    (rhs_true, rhs_false)
                } else {
                    self.paths = lhs_false;
                    let (mut rhs_true, rhs_false) = self.visit_condition(rhs);
                    extend_unique(&mut rhs_true, lhs_true);
                    (rhs_true, rhs_false)
                }
            }
            ExprKind::Ternary(condition, true_expr, false_expr) => {
                let (condition_true, condition_false) = self.visit_condition(condition);
                self.paths = condition_true;
                let (mut true_paths, mut false_paths) = self.visit_condition(true_expr);
                self.paths = condition_false;
                let (false_arm_true, false_arm_false) = self.visit_condition(false_expr);
                extend_unique(&mut true_paths, false_arm_true);
                extend_unique(&mut false_paths, false_arm_false);
                (true_paths, false_paths)
            }
            _ => {
                let _ = self.visit_expr(expr);
                let paths = std::mem::take(&mut self.paths);
                let guard = selector_guard(self.gcx, expr);
                let branch = |condition_is_true: bool| {
                    paths
                        .iter()
                        .filter_map(|path| {
                            let mut path = path.clone();
                            if let Some((selector, matches)) = guard {
                                path.selector_filter = path
                                    .selector_filter
                                    .with_guard(selector, matches == condition_is_true)?;
                            }
                            Some(path)
                        })
                        .collect()
                };
                (branch(true), branch(false))
            }
        }
    }

    /// Visits loop-body statements: `break` paths are added to `exits`, and the paths reaching
    /// the next iteration (fall-through and `continue`) are returned.
    fn visit_loop_stmts(
        &mut self,
        stmts: &'gcx [Stmt<'gcx>],
        exits: &mut Vec<PathState>,
    ) -> Vec<PathState> {
        self.loop_controls.push(LoopControl::default());
        for stmt in stmts {
            let _ = self.visit_stmt(stmt);
        }
        let mut next = std::mem::take(&mut self.paths);
        let control = self.loop_controls.pop().expect("loop control stack is not empty");
        extend_unique(exits, control.breaks);
        extend_unique(&mut next, control.continues);
        next
    }

    /// Collapses `paths` to one unconstrained state keeping only the inputs modified on all of
    /// them.
    fn widen_loop_paths(paths: &mut Vec<PathState>) {
        let Some(first) = paths.first() else { return };
        let mut modified_inputs = first.modified_inputs.clone();
        modified_inputs
            .retain(|input| paths.iter().skip(1).all(|path| path.modified_inputs.contains(input)));
        *paths = vec![PathState { selector_filter: SelectorFilter::default(), modified_inputs }];
    }

    /// One iteration of a `for` loop with an update statement: `if (cond) { body } else break`
    /// followed by the update, which `continue` also reaches. Returns the back-edge paths and the
    /// loop-exit paths.
    fn visit_for_iteration(
        &mut self,
        block: &hir::Block<'gcx>,
        update: &'gcx Stmt<'gcx>,
    ) -> Option<(Vec<PathState>, Vec<PathState>)> {
        let [stmt] = block.stmts else { return None };
        let (condition, body, else_stmt) = match &stmt.kind {
            StmtKind::If(condition, then_stmt, else_stmt) => {
                (Some(*condition), *then_stmt, *else_stmt)
            }
            _ => (None, stmt, None),
        };

        let mut exits = Vec::new();
        if let Some(condition) = condition {
            let (true_paths, false_paths) = self.visit_condition(condition);
            self.paths = false_paths;
            if let Some(else_stmt) = else_stmt {
                let fallthrough =
                    self.visit_loop_stmts(std::slice::from_ref(else_stmt), &mut exits);
                extend_unique(&mut exits, fallthrough);
            } else {
                extend_unique(&mut exits, std::mem::take(&mut self.paths));
            }
            self.paths = true_paths;
        }

        self.paths = self.visit_loop_stmts(std::slice::from_ref(body), &mut exits);
        let _ = self.visit_stmt(update);
        Some((std::mem::take(&mut self.paths), exits))
    }

    /// Iterates the loop body to a fixpoint over the set of distinct entry states.
    fn visit_loop(&mut self, block: &hir::Block<'gcx>, source: LoopSource<'gcx>) {
        let mut pending = std::mem::take(&mut self.paths);
        let mut seen = HashSet::new();
        let mut exits = Vec::new();

        loop {
            pending.retain(|path| seen.insert(path.clone()));
            if pending.is_empty() {
                break;
            }

            self.paths = std::mem::take(&mut pending);
            let next = if let LoopSource::For { update: Some(update) } = source
                && let Some((next, for_exits)) = self.visit_for_iteration(block, update)
            {
                extend_unique(&mut exits, for_exits);
                next
            } else if matches!(source, LoopSource::DoWhile)
                && let Some((condition, body)) = block.stmts.split_last()
            {
                // `continue` in a do-while body still evaluates the condition.
                self.paths = self.visit_loop_stmts(body, &mut exits);
                self.visit_loop_stmts(std::slice::from_ref(condition), &mut exits)
            } else {
                self.visit_loop_stmts(block.stmts, &mut exits)
            };
            extend_unique(&mut pending, next);
            if seen.len() + pending.len() > MAX_LOOP_PATH_STATES {
                Self::widen_loop_paths(&mut pending);
            }
            if exits.len() > MAX_LOOP_PATH_STATES {
                Self::widen_loop_paths(&mut exits);
            }
        }

        self.paths = exits;
    }

    /// Visits two alternative branches from the given entry paths and joins their outcomes.
    fn visit_branches(
        &mut self,
        true_paths: Vec<PathState>,
        true_branch: impl FnOnce(&mut Self),
        false_paths: Vec<PathState>,
        false_branch: impl FnOnce(&mut Self),
    ) {
        self.paths = true_paths;
        true_branch(self);
        let mut joined = std::mem::take(&mut self.paths);
        self.paths = false_paths;
        false_branch(self);
        joined.append(&mut self.paths);
        self.paths = joined;
        dedup(&mut self.paths);
    }
}
