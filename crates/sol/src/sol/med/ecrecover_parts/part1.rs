// Copied from C2 (THIRD_PARTY_NOTICES.md) at 4be7c860532e: Part 1 of crates/lint/src/sol/med/ecrecover.rs
// Copyright the C2 contributors.
// SPDX-License-Identifier: MIT OR Apache-2.0
impl<'gcx> Analyzer<'gcx> {
    const fn fresh_value(&mut self) -> ValueId {
        self.next_value += 1;
        ValueId::Assigned(self.next_value)
    }

    fn join(&mut self, left: FlowState, right: FlowState) -> FlowState {
        // Keep the highest epoch so a field read after the join never reuses an identity that
        // was reset in either branch.
        let mut field_epoch = left.field_epoch.clone();
        for (var, epoch) in &right.field_epoch {
            let entry = field_epoch.entry(*var).or_insert(0);
            *entry = (*entry).max(*epoch);
        }
        let mut joined = FlowState {
            low_s: left.low_s.intersection(&right.low_s).copied().collect(),
            field_epoch,
            ..FlowState::default()
        };
        let mut merged = HashMap::new();
        let keys: HashSet<_> = left.values.keys().chain(right.values.keys()).copied().collect();
        for key in keys {
            let (l, r) = (left.value(key), right.value(key));
            let value = if l == r {
                l
            } else {
                let value = *merged.entry((l, r)).or_insert_with(|| self.fresh_value());
                if left.low_s.contains(&l) && right.low_s.contains(&r) {
                    joined.low_s.insert(value);
                }
                value
            };
            joined.values.insert(key, value);
            for recovery in left.pending.get(&l).into_iter().chain(right.pending.get(&r)).flatten()
            {
                joined.add_pending(value, *recovery);
            }
        }
        joined
    }

    /// Continues from the join of `states`; returns `false` when no path continues.
    fn join_all(&mut self, states: Vec<FlowState>) -> bool {
        let Some(joined) = states.into_iter().reduce(|l, r| self.join(l, r)) else { return false };
        self.state = joined;
        true
    }

    fn emit_hit(&mut self, span: Span) {
        if !self.hits.contains(&span) {
            self.hits.push(span);
        }
    }

    fn use_value(&mut self, value: ValueId) {
        for recovery in self.state.pending.remove(&value).unwrap_or_default() {
            self.emit_hit(recovery.span);
        }
    }

    fn use_return_values(&mut self) {
        for &var in self.returns {
            self.use_value(self.state.value(ValueKey::Var(var)));
        }
    }

    fn use_all_pending(&mut self) {
        for recoveries in mem::take(&mut self.state.pending).into_values() {
            for recovery in recoveries {
                self.emit_hit(recovery.span);
            }
        }
    }

    /// Drops pending recoveries whose signature has since been proven canonical.
    fn validate_pending(&mut self) {
        let low_s = &self.state.low_s;
        self.state.pending.retain(|_, recoveries| {
            recoveries.retain(|r| !r.signature.is_some_and(|s| low_s.contains(&s)));
            !recoveries.is_empty()
        });
    }

    fn current_value(&self, expr: &Expr<'_>) -> Option<ValueId> {
        match &expr.peel_parens().kind {
            ExprKind::Assign(lhs, None, _) => self.current_value(lhs),
            _ => self.place_key(expr).map(|key| self.state.value(key)),
        }
    }

    /// The tracked place an expression denotes: a variable or a `var.field` member, through
    /// parens and `uint256(..)`/`bytes32(..)` casts.
    fn place_key(&self, expr: &Expr<'_>) -> Option<ValueKey> {
        match &expr.peel_parens().kind {
            ExprKind::Call(callee, args) if is_transparent_cast(callee) && args.len() == 1 => {
                self.place_key(args.exprs().next()?)
            }
            ExprKind::Member(base, field) => {
                var_of(self.gcx, base).map(|var| self.state.field_key(var, field.name))
            }
            _ => var_of(self.gcx, expr).map(ValueKey::Var),
        }
    }

    /// Memory and storage variables passed by reference to an internal function (including the
    /// receiver of a `using for` call), which the callee may write through.
    fn reference_args(
        &self,
        callee: &'gcx Expr<'gcx>,
        args: &'gcx hir::CallArgs<'gcx>,
    ) -> Vec<VariableId> {
        let callee = callee.peel_parens();
        let Some(TyKind::Fn(function)) = self.gcx.type_of_expr(callee.id).map(|ty| ty.kind) else {
            return Vec::new();
        };
        if !function.is_internal() {
            return Vec::new();
        }
        let receiver = match &callee.kind {
            ExprKind::Member(base, _)
                if self.gcx.resolved_callee(callee.id).is_some_and(|c| c.attached) =>
            {
                Some(*base)
            }
            _ => None,
        };
        receiver
            .into_iter()
            .chain(args.exprs())
            .filter_map(|expr| var_of(self.gcx, expr))
            .filter(|&var| {
                matches!(
                    self.gcx.hir.variable(var).data_location,
                    Some(hir::DataLocation::Memory | hir::DataLocation::Storage)
                )
            })
            .collect()
    }

    fn is_local(&self, var: VariableId) -> bool {
        self.gcx.hir.variable(var).is_local_variable()
    }

    /// The call expression and signature argument of a builtin `ecrecover` call.
    fn ecrecover_call(
        &self,
        expr: &'gcx Expr<'gcx>,
    ) -> Option<(&'gcx Expr<'gcx>, &'gcx Expr<'gcx>)> {
        let expr = expr.peel_parens();
        let ExprKind::Call(callee, args) = &expr.kind else { return None };
        let callee = self.gcx.resolved_builtin(callee.peel_parens());
        (callee == Some(Builtin::EcRecover) && args.len() == 4)
            .then_some(expr)
            .zip(args.exprs().nth(3))
    }

    fn pending_recovery(&self, expr: &'gcx Expr<'gcx>) -> Option<PendingRecovery> {
        let (call, signature) = self.ecrecover_call(expr)?;
        (!self.is_proven_low_s(signature))
            .then(|| PendingRecovery { signature: self.current_value(signature), span: call.span })
    }

    /// The arms of `cond ? then : otherwise` that may execute.
    fn live_arms<T>(&self, cond: &Expr<'_>, then: T, otherwise: T) -> impl Iterator<Item = T> {
        match self.const_bool(cond) {
            Some(true) => [Some(then), None],
            Some(false) => [None, Some(otherwise)],
            None => [Some(then), Some(otherwise)],
        }
        .into_iter()
        .flatten()
    }

    /// `ecrecover` calls whose result becomes the value of `expr`.
    fn result_calls(&self, expr: &'gcx Expr<'gcx>, out: &mut Vec<ExprId>) {
        let expr = expr.peel_parens();
        if self.ecrecover_call(expr).is_some() {
            out.push(expr.id);
        }
        match &expr.kind {
            ExprKind::Ternary(cond, then, otherwise) => {
                for arm in self.live_arms(cond, *then, *otherwise) {
                    self.result_calls(arm, out);
                }
            }
            ExprKind::Assign(_, None, rhs) => self.result_calls(rhs, out),
            _ => {}
        }
    }

    fn const_value(&self, expr: &Expr<'_>) -> Option<U256> {
        let expr = expr.peel_parens();
        match &expr.kind {
            ExprKind::Call(callee, args) if is_transparent_cast(callee) && args.len() == 1 => {
                self.const_value(args.exprs().next()?)
            }
            // Fold arithmetic with wrapping semantics so `unchecked` bounds evaluate.
            ExprKind::Binary(lhs, op, rhs)
                if matches!(op.kind, BinOpKind::Add | BinOpKind::Sub | BinOpKind::Mul) =>
            {
                let (lhs, rhs) = (self.const_value(lhs)?, self.const_value(rhs)?);
                Some(match op.kind {
                    BinOpKind::Add => lhs.wrapping_add(rhs),
                    BinOpKind::Sub => lhs.wrapping_sub(rhs),
                    _ => lhs.wrapping_mul(rhs),
                })
            }
            _ if self.gcx.resolved_builtin(expr) == Some(Builtin::TypeMax) => {
                let TyKind::Elementary(ElementaryType::UInt(size)) =
                    self.gcx.type_of_expr(expr.id)?.kind
                else {
                    return None;
                };
                Some(U256::MAX >> (256 - size.bits()))
            }
            _ => self.gcx.const_eval().eval_int(expr).ok()?.as_u256(),
        }
    }

    fn const_bool(&self, expr: &Expr<'_>) -> Option<bool> {
        match self.gcx.const_eval().eval_expr(expr).ok()? {
            ConstValue::Bool(value) => Some(*value),
            _ => None,
        }
    }

    fn is_proven_low_s(&self, expr: &'gcx Expr<'gcx>) -> bool {
        self.const_value(expr).is_some_and(|value| value <= SECP256K1_HALF_ORDER)
            || self.current_value(expr).is_some_and(|value| self.state.low_s.contains(&value))
            || matches!(&expr.peel_parens().kind, ExprKind::Ternary(cond, then, otherwise)
                if self.live_arms(cond, *then, *otherwise).all(|arm| self.is_proven_low_s(arm)))
    }

    /// The `(value, proven low)` a variable takes when assigned `rhs`.
    fn assigned(&self, rhs: Option<&'gcx Expr<'gcx>>) -> (Option<ValueId>, bool) {
        (
            rhs.and_then(|rhs| self.current_value(rhs)),
            rhs.is_some_and(|rhs| self.is_proven_low_s(rhs)),
        )
    }

    fn assign(&mut self, key: ValueKey, (value, low_s): (Option<ValueId>, bool)) {
        let value = value.unwrap_or_else(|| self.fresh_value());
        if low_s {
            self.state.low_s.insert(value);
        }
        if let ValueKey::Field(var, field, _) = key {
            // Writing through a memory or storage reference may write any other variable of
            // that location too.
            if let Some(location) = self.aliasable_location(var) {
                for other in self.state.tracked_vars() {
                    if other != var && self.aliasable_location(other) == Some(location) {
                        self.state.reset_fields(other);
                    }
                }
            }
            let key = self.state.field_key(var, field);
            self.state.set(key, value);
        } else {
            self.state.set(key, value);
        }
    }

    /// The data location through which `var` may alias other variables.
    fn aliasable_location(&self, var: VariableId) -> Option<hir::DataLocation> {
        let var = self.gcx.hir.variable(var);
        if var.kind.is_state() && var.mutability.is_none() {
            return Some(hir::DataLocation::Storage);
        }
        var.data_location
            .filter(|loc| matches!(loc, hir::DataLocation::Memory | hir::DataLocation::Storage))
    }

    /// Pairs every place written by `lhs` with the expression it receives.
    fn pairs(
        &self,
        lhs: &'gcx Expr<'gcx>,
        rhs: Option<&'gcx Expr<'gcx>>,
        out: &mut Vec<Pair<'gcx>>,
    ) {
        let Some(elems) = tuple_elems(lhs) else { return out.push((self.place_key(lhs), rhs)) };
        let rhs_elems = rhs.and_then(tuple_elems);
        for (i, lhs) in elems.iter().enumerate() {
            let rhs = rhs_elems.and_then(|elems| elems.get(i).copied().flatten());
            match lhs {
                Some(lhs) => self.pairs(lhs, rhs, out),
                None => out.push((None, rhs)),
            }
        }
    }

    /// Assigns every pair, reading all right-hand sides first so tuple swaps are exact.
    fn assign_pairs(&mut self, pairs: &[Pair<'gcx>]) {
        let assigned: Vec<_> =
            pairs.iter().filter_map(|(key, rhs)| Some(((*key)?, self.assigned(*rhs)))).collect();
        for (key, assigned) in assigned {
            self.assign(key, assigned);
        }
    }

    fn assign_lhs(&mut self, lhs: &'gcx Expr<'gcx>, rhs: Option<&'gcx Expr<'gcx>>) {
        let mut pairs = Vec::new();
        self.pairs(lhs, rhs, &mut pairs);
        self.assign_pairs(&pairs);
    }

    /// Models a statement-level store of `rhs` into `pairs`. Recoveries stored into locals stay
    /// pending until the local is read or the signature validated; any other destination
    /// observes the result immediately.
    fn store(&mut self, pairs: &[Pair<'gcx>], rhs: Option<&'gcx Expr<'gcx>>) {
        let mut calls = Vec::new();
        for &(key, rhs) in pairs {
            let local = key.filter(|key| self.is_local(key.var()));
            let mut result_calls = Vec::new();
            if let Some(rhs) = rhs {
                self.result_calls(rhs, &mut result_calls);
            }
            for call in result_calls {
                match local {
                    Some(_) => self.deferred.insert(call, None),
                    None => self.deferred.remove(&call),
                };
                calls.push((call, local));
            }
        }
        let local_target = matches!(pairs, [(Some(key), _)] if self.is_local(key.var()));
        if let Some(rhs) = rhs {
            match &rhs.peel_parens().kind {
                ExprKind::Assign(lhs, None, inner) if local_target => self.store_expr(lhs, inner),
                // Copying a variable into a local does not observe its value.
                _ if local_target && self.current_value(rhs).is_some() => {}
                _ => {
                    let _ = self.visit_expr(rhs);
                }
            }
        }
        self.assign_pairs(pairs);
        for (call, key) in calls {
            if let (Some(key), Some(Some(recovery))) = (key, self.deferred.remove(&call)) {
                let value = self.state.value(key);
                self.state.add_pending(value, recovery);
            }
        }
    }

    fn store_expr(&mut self, lhs: &'gcx Expr<'gcx>, rhs: &'gcx Expr<'gcx>) {
        let mut pairs = Vec::new();
        self.pairs(lhs, Some(rhs), &mut pairs);
        self.store(&pairs, Some(rhs));
    }

    /// Visits an lvalue without treating the written variables as reads.
    fn visit_lhs(&mut self, lhs: &'gcx Expr<'gcx>) {
        if let Some(elems) = tuple_elems(lhs) {
            for elem in elems.iter().flatten() {
                self.visit_lhs(elem);
            }
        } else if self.place_key(lhs).is_none() {
            let _ = self.visit_expr(lhs);
        }
    }

    /// Forgets mutable state variables and storage pointers, which any state-mutating call may
    /// have written.
    fn invalidate_mutable_state(&mut self) {
        for var in self.state.tracked_vars() {
            let variable = self.gcx.hir.variable(var);
            if (variable.kind.is_state() && variable.mutability.is_none())
                || variable.data_location == Some(hir::DataLocation::Storage)
            {
                self.assign(ValueKey::Var(var), (None, false));
            }
        }
    }

    fn has_side_effect(&self, expr: &'gcx Expr<'gcx>) -> bool {
        SideEffects(self).visit_expr(expr).is_break()
    }

    fn assume(&mut self, predicate: &'gcx Expr<'gcx>, negate: bool) {
        self.add_facts(predicate, negate);
        self.validate_pending();
    }

    fn add_facts(&mut self, predicate: &'gcx Expr<'gcx>, negate: bool) {
        // Facts are derived from the current values, which a side effect may have replaced.
        if self.has_side_effect(predicate) {
            return;
        }
        match &predicate.peel_parens().kind {
            ExprKind::Ternary(cond, then, otherwise) => {
                if let Some(value) = self.const_bool(cond) {
                    self.add_facts(if value { then } else { otherwise }, negate);
                }
            }
            ExprKind::Unary(op, inner) if op.kind == UnOpKind::Not => {
                self.add_facts(inner, !negate);
            }
            ExprKind::Binary(lhs, op, rhs) if matches!(op.kind, BinOpKind::And | BinOpKind::Or) => {
                let is_and = op.kind == BinOpKind::And;
                // A constant operand either decides the result or defers to the other operand.
                for (side, other) in [(lhs, rhs), (rhs, lhs)] {
                    if let Some(value) = self.const_bool(side) {
                        if is_and == value {
                            self.add_facts(other, negate);
                        }
                        return;
                    }
                }
                if is_and == negate {
                    // Only facts established by both operands hold.
                    let baseline = self.state.low_s.clone();
                    self.add_facts(lhs, negate);
                    let from_lhs = mem::replace(&mut self.state.low_s, baseline.clone());
                    self.add_facts(rhs, negate);
                    let from_rhs = mem::replace(&mut self.state.low_s, baseline);
                    self.state.low_s.extend(from_lhs.intersection(&from_rhs));
                } else {
                    self.add_facts(lhs, negate);
                    self.add_facts(rhs, negate);
                }
            }
            ExprKind::Binary(lhs, op, rhs) => {
                let op = if negate { negate_comparison(op.kind) } else { op.kind };
                for (candidate, bound, op) in [(lhs, rhs, op), (rhs, lhs, reverse_comparison(op))] {
                    let (Some(value), Some(bound)) =
                        (self.current_value(candidate), self.const_value(bound))
                    else {
                        continue;
                    };
                    let proves_low = match op {
                        BinOpKind::Lt => bound <= SECP256K1_HALF_ORDER + U256::ONE,
                        BinOpKind::Le | BinOpKind::Eq => bound <= SECP256K1_HALF_ORDER,
                        _ => false,
                    };
                    if proves_low {
                        self.state.low_s.insert(value);
                    }
                }
            }
            _ => {}
        }
    }

    /// Runs `then` and `otherwise` under the respective assumptions on the already visited
    /// `cond`, then continues from the join of the arms that did not exit.
    fn branch(
        &mut self,
        cond: &'gcx Expr<'gcx>,
        then: impl FnOnce(&mut Self) -> bool,
        otherwise: impl FnOnce(&mut Self) -> bool,
    ) -> bool {
        if let Some(value) = self.const_bool(cond) {
            self.assume(cond, !value);
            return if value { then(self) } else { otherwise(self) };
        }
        let baseline = self.state.clone();
        self.assume(cond, false);
        let then_live = then(self);
        let after_then = mem::replace(&mut self.state, baseline);
        self.assume(cond, true);
        let else_live = otherwise(self);
        if then_live && else_live {
            let after_else = mem::take(&mut self.state);
            self.state = self.join(after_then, after_else);
        } else if then_live {
            self.state = after_then;
        }
        then_live || else_live
    }

    fn run_block(&mut self, stmts: &'gcx [Stmt<'gcx>]) -> bool {
        stmts.iter().all(|stmt| self.run_stmt(stmt))
    }
}
