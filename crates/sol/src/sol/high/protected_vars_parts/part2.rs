// Copied from C2 (THIRD_PARTY_NOTICES.md) at 4be7c860532e: Part 2 of crates/lint/src/sol/high/protected_vars.rs
// Copyright the C2 contributors.
// SPDX-License-Identifier: MIT OR Apache-2.0
impl<'gcx> EntryAnalyzer<'gcx> {
    /// Analyzes an expression, returning whether its evaluation can complete.
    fn analyze_expr(&mut self, expression: &'gcx hir::Expr<'gcx>) -> bool {
        match &expression.peel_parens().kind {
            ExprKind::Assign(lhs, operator, rhs) => {
                if !(self.analyze_expr(rhs) && self.analyze_expr(lhs)) {
                    return false;
                }
                self.apply_assignment(lhs, rhs, operator.is_some());
                true
            }
            ExprKind::Delete(inner) => {
                if !self.analyze_expr(inner) {
                    return false;
                }
                self.record_write(inner);
                true
            }
            ExprKind::Unary(operator, inner) => {
                if !self.analyze_expr(inner) {
                    return false;
                }
                if operator.kind.has_side_effects() {
                    self.record_write(inner);
                }
                true
            }
            ExprKind::Call(callee, args) => {
                let (callee, options) = callee.split_call_options();
                if !(self.analyze_expr(callee)
                    && options
                        .iter()
                        .flat_map(|options| options.args)
                        .all(|option| self.analyze_expr(&option.value))
                    && args.exprs().all(|argument| self.analyze_expr(argument)))
                {
                    return false;
                }

                if let ExprKind::Member(base, _) = &callee.peel_parens().kind
                    && let Some(
                        builtin @ (Builtin::ArrayPush0 | Builtin::ArrayPush | Builtin::ArrayPop),
                    ) = self.gcx.resolved_builtin(callee)
                {
                    self.record_write(base);
                    if builtin == Builtin::ArrayPush0 {
                        let roots = self.storage_roots(base);
                        self.store_call_returns(expression.id, vec![roots]);
                    }
                }

                if self.gcx.resolved_builtin(callee) == Some(Builtin::YulSstore)
                    && let Some(slot) = args.exprs().next()
                {
                    let roots = self.slot_roots(slot);
                    self.record_roots(roots);
                }

                if let Some((_, function_id, receiver)) = self.resolved_internal_call(callee) {
                    self.guards.insert(function_id);
                    let arguments = receiver
                        .into_iter()
                        .chain(
                            (0..args.len())
                                .filter_map(|index| self.gcx.call_arg(expression, index)),
                        )
                        .collect::<Vec<_>>();
                    let summary = self.analyze_call(function_id, &arguments);
                    self.store_call_returns(expression.id, summary.returns);
                    return summary.completes;
                }
                true
            }
            ExprKind::CallOptions(callee, options) => {
                self.analyze_expr(callee)
                    && options.args.iter().all(|option| self.analyze_expr(&option.value))
            }
            ExprKind::Binary(lhs, operator, rhs) => {
                self.analyze_expr(lhs)
                    && if matches!(operator.kind, BinOpKind::And | BinOpKind::Or) {
                        // The right operand may be skipped.
                        self.analyze_alternatives([Some(*rhs), None], None, |this, rhs| {
                            rhs.is_none_or(|rhs| this.analyze_expr(rhs))
                        })
                    } else {
                        self.analyze_expr(rhs)
                    }
            }
            ExprKind::Index(base, index) => {
                self.analyze_expr(base) && index.is_none_or(|index| self.analyze_expr(index))
            }
            ExprKind::Slice(base, start, end) => {
                self.analyze_expr(base)
                    && start.is_none_or(|start| self.analyze_expr(start))
                    && end.is_none_or(|end| self.analyze_expr(end))
            }
            ExprKind::Member(base, _) | ExprKind::YulMember(base, _) | ExprKind::Payable(base) => {
                self.analyze_expr(base)
            }
            ExprKind::Ternary(condition, if_true, if_false) => {
                self.analyze_expr(condition)
                    && self.analyze_alternatives([*if_true, *if_false], None, |this, arm| {
                        this.analyze_expr(arm)
                    })
            }
            ExprKind::Array(expressions) => {
                expressions.iter().all(|expression| self.analyze_expr(expression))
            }
            ExprKind::Tuple(expressions) => {
                expressions.iter().flatten().all(|expression| self.analyze_expr(expression))
            }
            ExprKind::New(_)
            | ExprKind::TypeCall(_)
            | ExprKind::Type(_)
            | ExprKind::Ident(_)
            | ExprKind::Lit(_)
            | ExprKind::Err(_) => true,
        }
    }

    fn record_write(&mut self, expression: &hir::Expr<'_>) {
        self.record_roots(self.storage_roots(expression));
    }

    fn record_roots(&mut self, roots: StorageRoots) {
        for variable_id in roots {
            self.writes
                .entry(variable_id)
                .and_modify(|guards| guards.retain(|guard| self.guards.contains(guard)))
                .or_insert_with(|| self.guards.clone());
        }
    }

    fn set_storage_alias(&mut self, variable_id: VariableId, roots: StorageRoots) {
        let variable = self.gcx.hir.variable(variable_id);
        if !variable.kind.is_state()
            && variable.data_location == Some(DataLocation::Storage)
            && !roots.is_empty()
        {
            self.aliases.storage.insert(variable_id, roots);
        } else {
            self.aliases.storage.remove(&variable_id);
        }
    }

    fn set_slot_alias(&mut self, variable_id: VariableId, roots: StorageRoots) {
        if roots.is_empty() {
            self.aliases.slots.remove(&variable_id);
        } else {
            self.aliases.slots.insert(variable_id, roots);
        }
    }

    /// Storage pointer locals alias the roots they are bound to; inside assembly, Yul locals also
    /// track the slots they hold.
    fn alias_local(&mut self, variable_id: VariableId, roots: StorageRoots) {
        if self.assembly_depth > 0 {
            self.set_slot_alias(variable_id, roots.clone());
        }
        self.set_storage_alias(variable_id, roots);
    }

    fn alias_local_from_expr(&mut self, variable_id: VariableId, expression: &hir::Expr<'_>) {
        if self.assembly_depth > 0 {
            let roots = self.slot_roots(expression);
            self.set_slot_alias(variable_id, roots);
        }
        let roots = self.storage_roots(expression);
        self.set_storage_alias(variable_id, roots);
    }

    fn apply_assignment(
        &mut self,
        lhs: &'gcx hir::Expr<'gcx>,
        rhs: &'gcx hir::Expr<'gcx>,
        compound: bool,
    ) {
        let lhs = lhs.peel_parens();
        if compound {
            return self.record_write(lhs);
        }
        match &lhs.kind {
            // `pointer.slot := x` retargets a storage pointer.
            ExprKind::YulMember(base, member)
                if member.as_str() == "slot"
                    && let Some(local) = lhs_local_var(self.gcx, base) =>
            {
                let roots = self.slot_roots(rhs);
                self.set_storage_alias(local, roots);
            }
            ExprKind::Tuple(expressions) => {
                for (index, expression) in expressions.iter().enumerate() {
                    let Some(expression) = expression else { continue };
                    if let Some(local) = lhs_local_var(self.gcx, expression) {
                        let roots = self.storage_roots_for_output(rhs, index, expressions.len());
                        self.alias_local(local, roots);
                    } else {
                        self.record_write(expression);
                    }
                }
            }
            _ => match lhs_local_var(self.gcx, lhs) {
                Some(local) => self.alias_local_from_expr(local, rhs),
                None => self.record_write(lhs),
            },
        }
    }

    fn set_return_aliases(&mut self, expression: &'gcx hir::Expr<'gcx>) {
        let Some(&function_id) = self.stack.last() else { return };
        let outputs = self.gcx.hir.function(function_id).returns.len();
        let roots: Vec<_> = (0..outputs)
            .map(|index| self.storage_roots_for_output(expression, index, outputs))
            .collect();
        self.extend_returns(roots);
    }

    fn capture_named_returns(&mut self) {
        let Some(&function_id) = self.stack.last() else { return };
        let function = self.gcx.hir.function(function_id);
        let aliases = if function.is_yul { &self.aliases.slots } else { &self.aliases.storage };
        let roots: Vec<_> = function
            .returns
            .iter()
            .map(|return_id| aliases.get(return_id).cloned().unwrap_or_default())
            .collect();
        self.extend_returns(roots);
    }

    fn extend_returns(&mut self, roots: Vec<StorageRoots>) {
        if let Some(frame) = self.return_stack.last_mut() {
            for (returned, roots) in frame.iter_mut().zip(roots) {
                returned.extend(roots);
            }
        }
    }

    /// Storage roots flowing into output `index` of `outputs` from `expression`.
    fn storage_roots_for_output(
        &self,
        expression: &hir::Expr<'_>,
        index: usize,
        outputs: usize,
    ) -> StorageRoots {
        match &expression.peel_parens().kind {
            ExprKind::Tuple(expressions) if outputs > 1 => expressions
                .get(index)
                .copied()
                .flatten()
                .map_or_else(StorageRoots::new, |expression| self.storage_roots(expression)),
            ExprKind::Call(..) => self
                .call_returns
                .get(&expression.id)
                .and_then(|returns| returns.get(index))
                .cloned()
                .unwrap_or_default(),
            _ if outputs == 1 && index == 0 => self.storage_roots(expression),
            _ => StorageRoots::new(),
        }
    }

    fn store_call_returns(&mut self, expression_id: ExprId, returns: Vec<StorageRoots>) {
        if returns.is_empty() {
            return;
        }
        let stored = self.call_returns.entry(expression_id).or_default();
        if stored.len() < returns.len() {
            stored.resize_with(returns.len(), StorageRoots::new);
        }
        for (stored, returned) in stored.iter_mut().zip(returns) {
            stored.extend(returned);
        }
    }

    /// Call arguments in declaration order of `declared_id`'s parameters, the attached receiver
    /// first.
    fn ordered_call_arguments(
        &self,
        declared_id: FunctionId,
        arguments: CallArgs<'gcx>,
        receiver: Option<&'gcx hir::Expr<'gcx>>,
    ) -> Vec<&'gcx hir::Expr<'gcx>> {
        let names = self.gcx.callable_param_names(CallableParamSource::Function {
            id: declared_id,
            skips_receiver: receiver.is_some(),
        });
        let arguments = (0..names.len())
            .filter_map(|index| arguments.argument_for_parameter(index, Some(&names)));
        receiver.into_iter().chain(arguments).collect()
    }

    /// `(declared, dispatched, attached receiver)` for a call that executes contract code in this
    /// storage context: bare identifiers, `using for` attached calls, library calls and
    /// `super.`/`Base.`/`Lib.` qualified calls.
    fn resolved_internal_call(
        &self,
        callee: &'gcx hir::Expr<'gcx>,
    ) -> Option<(FunctionId, FunctionId, Option<&'gcx hir::Expr<'gcx>>)> {
        let resolved = self.gcx.resolved_callee(callee.peel_parens().id)?;
        let function_id = resolved.res.as_function()?;
        let attached = resolved.attached;
        match &callee.peel_parens().kind {
            ExprKind::Ident(_) => Some((function_id, self.dispatch_function(function_id), None)),
            ExprKind::Member(base, _) if attached => Some((function_id, function_id, Some(base))),
            ExprKind::Member(base, _)
                if self.is_library_function(function_id)
                    || is_static_internal_base(self.gcx, base) =>
            {
                Some((function_id, function_id, None))
            }
            _ => None,
        }
    }

    fn is_library_function(&self, function_id: FunctionId) -> bool {
        self.gcx
            .hir
            .function(function_id)
            .contract
            .is_some_and(|contract_id| self.gcx.hir.contract(contract_id).kind.is_library())
    }

    /// The most-derived override of a virtual function or modifier in the analyzed hierarchy.
    fn dispatch_function(&self, function_id: FunctionId) -> FunctionId {
        self.gcx.resolve_virtual_function(self.bases[0], function_id)
    }

    /// State variables an lvalue may write: state roots, aliased storage pointers and
    /// storage-returning calls.
    fn storage_roots(&self, expression: &hir::Expr<'_>) -> StorageRoots {
        let mut roots = StorageRoots::new();
        self.collect_storage_roots(expression, &mut roots);
        roots
    }

    fn collect_storage_roots(&self, expression: &hir::Expr<'_>, roots: &mut StorageRoots) {
        let expression = expression.peel_parens();
        match &expression.kind {
            ExprKind::Ident(_) => {
                if let Some(variable_id) = self.gcx.resolved_variable(expression) {
                    if self.gcx.hir.variable(variable_id).kind.is_state() {
                        roots.insert(variable_id);
                    } else if let Some(aliases) = self.aliases.storage.get(&variable_id) {
                        roots.extend(aliases);
                    }
                }
            }
            ExprKind::Index(base, _)
            | ExprKind::Slice(base, ..)
            | ExprKind::Member(base, _)
            | ExprKind::YulMember(base, _)
            | ExprKind::Payable(base)
            | ExprKind::Unary(_, base)
            | ExprKind::Delete(base) => self.collect_storage_roots(base, roots),
            ExprKind::Tuple(expressions) => {
                for expression in expressions.iter().flatten() {
                    self.collect_storage_roots(expression, roots);
                }
            }
            ExprKind::Ternary(_, if_true, if_false) => {
                self.collect_storage_roots(if_true, roots);
                self.collect_storage_roots(if_false, roots);
            }
            ExprKind::Call(..) => {
                roots.extend(self.call_returns.get(&expression.id).into_iter().flatten().flatten());
            }
            _ => {}
        }
    }

    /// State variables whose slot a Yul expression may evaluate to.
    fn slot_roots(&self, expression: &hir::Expr<'_>) -> StorageRoots {
        let mut roots = StorageRoots::new();
        self.collect_slot_roots(expression, &mut roots);
        roots
    }

    fn collect_slot_roots(&self, expression: &hir::Expr<'_>, roots: &mut StorageRoots) {
        let expression = expression.peel_parens();
        match &expression.kind {
            ExprKind::Ident(_) => {
                if let Some(variable_id) = self.gcx.resolved_variable(expression)
                    && let Some(aliases) = self.aliases.slots.get(&variable_id)
                {
                    roots.extend(aliases);
                }
            }
            ExprKind::YulMember(base, member) if member.as_str() == "slot" => {
                self.collect_storage_roots(base, roots);
            }
            ExprKind::Call(..) if self.call_returns.contains_key(&expression.id) => {
                roots.extend(self.call_returns[&expression.id].iter().flatten());
            }
            // Any other expression may propagate a slot computed from its operands.
            ExprKind::Call(callee, args) => {
                let (callee, options) = callee.split_call_options();
                self.collect_slot_roots(callee, roots);
                for option in options.iter().flat_map(|options| options.args) {
                    self.collect_slot_roots(&option.value, roots);
                }
                for argument in args.exprs() {
                    self.collect_slot_roots(argument, roots);
                }
            }
            ExprKind::Assign(lhs, _, rhs) | ExprKind::Binary(lhs, _, rhs) => {
                self.collect_slot_roots(lhs, roots);
                self.collect_slot_roots(rhs, roots);
            }
            ExprKind::Index(base, index) => {
                for expression in [Some(*base), *index].into_iter().flatten() {
                    self.collect_slot_roots(expression, roots);
                }
            }
            ExprKind::Slice(base, start, end) => {
                for expression in [Some(*base), *start, *end].into_iter().flatten() {
                    self.collect_slot_roots(expression, roots);
                }
            }
            ExprKind::Ternary(condition, if_true, if_false) => {
                for expression in [condition, if_true, if_false] {
                    self.collect_slot_roots(expression, roots);
                }
            }
            ExprKind::Member(base, _)
            | ExprKind::YulMember(base, _)
            | ExprKind::Payable(base)
            | ExprKind::Unary(_, base)
            | ExprKind::Delete(base) => self.collect_slot_roots(base, roots),
            ExprKind::Array(expressions) => {
                for expression in *expressions {
                    self.collect_slot_roots(expression, roots);
                }
            }
            ExprKind::Tuple(expressions) => {
                for expression in expressions.iter().flatten() {
                    self.collect_slot_roots(expression, roots);
                }
            }
            _ => {}
        }
    }
}

/// `super.f`, `Base.f` or `Lib.f`: a statically dispatched internal call.
fn is_static_internal_base(gcx: Gcx<'_>, base: &hir::Expr<'_>) -> bool {
    is_builtin(gcx, base, sym::super_)
        || matches!(
            gcx.resolved_expr(base),
            Some(Res::Item(ItemId::Contract(_)) | Res::Namespace(_))
        )
}
