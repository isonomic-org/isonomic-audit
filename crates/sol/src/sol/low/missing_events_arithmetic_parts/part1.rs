// Copied from C2 (THIRD_PARTY_NOTICES.md) at 4be7c860532e: Part 1 of crates/lint/src/sol/low/missing_events_arithmetic.rs
// Copyright the C2 contributors.
// SPDX-License-Identifier: MIT OR Apache-2.0
impl<'gcx> WriteAnalyzer<'_, 'gcx> {
    fn analyze_entry_point(&mut self, func_id: FunctionId) -> FxIndexSet<StateWrite> {
        let func = self.gcx.hir.function(func_id);
        let state = WriteState {
            dynamic: func.parameters.iter().copied().collect(),
            writes: FxIndexSet::default(),
        };
        let mut state = self.analyze_function(func_id, state).merged();
        // Modifier code after `_` runs once the body finished, innermost modifier first, and may
        // still emit for the body's writes.
        for modifier in func.modifiers.iter().rev() {
            let Some(body) =
                modifier.id.as_function().and_then(|id| self.gcx.hir.function(id).body)
            else {
                continue;
            };
            let Some(pos) = body.stmts.iter().position(|s| matches!(s.kind, StmtKind::Placeholder))
            else {
                continue;
            };
            let suffix = &body.stmts[pos + 1..];
            state = state.and_then(|state| self.analyze_stmts(suffix, state).merged());
        }
        state.map(|state| state.writes).unwrap_or_default()
    }

    fn analyze_function(&mut self, func_id: FunctionId, state: WriteState) -> Flow {
        if self.call_stack.contains(&func_id) {
            return Flow::fallthrough(state);
        }
        let Some(body) = self.gcx.hir.function(func_id).body else {
            return Flow::fallthrough(state);
        };
        self.call_stack.push(func_id);
        let flow = self.analyze_stmts(body.stmts, state);
        self.call_stack.pop();
        flow
    }

    fn analyze_stmts(
        &mut self,
        stmts: impl IntoIterator<Item = &'gcx hir::Stmt<'gcx>>,
        state: WriteState,
    ) -> Flow {
        let mut flow = Flow::fallthrough(state);
        for stmt in stmts {
            let Some(state) = flow.fallthrough.take() else { break };
            let next = self.analyze_stmt(stmt, state);
            flow.fallthrough = next.fallthrough;
            flow.returned = merge(flow.returned, next.returned);
        }
        flow
    }

    fn analyze_stmt(&mut self, stmt: &'gcx hir::Stmt<'gcx>, mut state: WriteState) -> Flow {
        match stmt.kind {
            StmtKind::DeclSingle(var_id) => {
                if let Some(init) = self.gcx.hir.variable(var_id).initializer {
                    self.analyze_expr(init, &mut state);
                    self.set_dynamic(&mut state, var_id, init);
                }
                Flow::fallthrough(state)
            }
            StmtKind::DeclMulti(vars, expr) => {
                self.analyze_expr(expr, &mut state);
                for var_id in vars.iter().flatten() {
                    self.set_dynamic(&mut state, *var_id, expr);
                }
                Flow::fallthrough(state)
            }
            StmtKind::Block(block) | StmtKind::UncheckedBlock(block) => {
                self.analyze_stmts(block.stmts, state)
            }
            StmtKind::Loop(block, source) => self.analyze_stmts(loop_stmts(block, source), state),
            StmtKind::If(cond, then_stmt, else_stmt) => {
                self.analyze_expr(cond, &mut state);
                let then_flow = self.analyze_stmt(then_stmt, state.clone());
                let else_flow = match else_stmt {
                    Some(else_stmt) => self.analyze_stmt(else_stmt, state),
                    None => Flow::fallthrough(state),
                };
                then_flow.merge(else_flow)
            }
            StmtKind::Try(try_stmt) => {
                self.analyze_expr(&try_stmt.expr, &mut state);
                try_stmt.clauses.iter().fold(Flow::default(), |flow, clause| {
                    flow.merge(self.analyze_stmts(clause.block.stmts, state.clone()))
                })
            }
            StmtKind::Expr(expr) => {
                self.analyze_expr(expr, &mut state);
                Flow::fallthrough(state)
            }
            StmtKind::Revert(expr) => {
                self.analyze_expr(expr, &mut state);
                Flow::default()
            }
            StmtKind::Emit(expr) => {
                self.analyze_expr(expr, &mut state);
                state.writes.clear();
                Flow::fallthrough(state)
            }
            StmtKind::Return(expr) => {
                if let Some(expr) = expr {
                    self.analyze_expr(expr, &mut state);
                }
                Flow { fallthrough: None, returned: Some(state) }
            }
            _ => Flow::fallthrough(state),
        }
    }

    fn analyze_expr(&mut self, expr: &'gcx Expr<'gcx>, state: &mut WriteState) {
        let _ = expr.visit(&mut |e| {
            match &e.kind {
                ExprKind::Assign(lhs, op, rhs) => {
                    let dynamic = self.is_dynamic(state, rhs);
                    if dynamic || op.is_some_and(|op| is_arithmetic_op(op.kind)) {
                        self.record_writes(state, lhs);
                    }
                    if let Some(local) = lhs_local_var(self.gcx, lhs) {
                        self.set_dynamic(state, local, rhs);
                    }
                }
                ExprKind::Unary(op, inner) if op.kind.has_side_effects() => {
                    self.record_writes(state, inner);
                }
                ExprKind::Call(callee, ..) => {
                    if let Some(callee_id) = dispatched_function(self.gcx, self.contract_id, callee)
                    {
                        self.analyze_call(callee_id, e, state);
                    }
                }
                _ => {}
            }
            ControlFlow::<()>::Continue(())
        });
    }

    /// Inlines `callee_id` with its parameters marked dynamic when the matching argument is; the
    /// callee's pending writes (and any `emit` clearing them) flow back into the caller.
    fn analyze_call(&mut self, callee_id: FunctionId, call: &Expr<'gcx>, state: &mut WriteState) {
        let callee_state = WriteState {
            dynamic: self
                .gcx
                .hir
                .function(callee_id)
                .parameters
                .iter()
                .enumerate()
                .filter(|(index, _)| {
                    self.gcx.call_arg(call, *index).is_some_and(|arg| self.is_dynamic(state, arg))
                })
                .map(|(_, &param)| param)
                .collect(),
            writes: state.writes.clone(),
        };
        if let Some(merged) = self.analyze_function(callee_id, callee_state).merged() {
            state.writes = merged.writes;
        }
    }

    fn record_writes(&self, state: &mut WriteState, lhs: &Expr<'_>) {
        for var_id in state_lhs_vars(self.gcx, lhs) {
            if self.targets.contains(&var_id) {
                state.writes.insert(StateWrite { var_id, span: lhs.span });
            }
        }
    }

    fn set_dynamic(&self, state: &mut WriteState, var_id: VariableId, value: &Expr<'_>) {
        if self.is_dynamic(state, value) {
            state.dynamic.insert(var_id);
        } else {
            state.dynamic.remove(&var_id);
        }
    }

    /// True unless `expr` is a compile-time constant: reads of mutable state, dynamic locals,
    /// calls and `block`/`msg`/`tx` members are all dynamic.
    fn is_dynamic(&self, state: &WriteState, expr: &Expr<'_>) -> bool {
        expr.visit(&mut |e| {
            let dynamic = match &e.kind {
                ExprKind::Call(..) => true,
                ExprKind::Member(base, _) => {
                    matches!(
                        self.gcx.resolved_builtin(base),
                        Some(Builtin::Block | Builtin::Msg | Builtin::Tx)
                    )
                }
                _ => underlying_var(self.gcx, e).is_some_and(|var_id| {
                    let var = self.gcx.hir.variable(var_id);
                    state.dynamic.contains(&var_id)
                        || (var.kind.is_state() && !var.is_constant() && !var.is_immutable())
                }),
            };
            if dynamic { ControlFlow::Break(()) } else { ControlFlow::Continue(()) }
        })
        .is_break()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use solar::interface::BytePos;

    #[test]
    fn merge_deduplicates_writes_in_order() {
        let first = StateWrite { var_id: VariableId::new(0), span: Span::DUMMY };
        let another_span =
            StateWrite { var_id: first.var_id, span: Span::new(BytePos(1), BytePos(2)) };
        let another_var = StateWrite { var_id: VariableId::new(1), span: first.span };
        let lhs = WriteState { writes: [first].into_iter().collect(), ..Default::default() };
        let rhs = WriteState {
            writes: [first, another_span, another_var].into_iter().collect(),
            ..Default::default()
        };
        let mut state = merge(Some(lhs), Some(rhs)).unwrap();
        let expected = [first, another_span, another_var].map(|write| (write.var_id, write.span));

        // Each join must retain one copy per write site, even after repeated branching.
        for _ in 0..32 {
            assert_eq!(
                state.writes.iter().map(|write| (write.var_id, write.span)).collect::<Vec<_>>(),
                expected,
            );
            state = merge(Some(state.clone()), Some(state)).unwrap();
        }
    }
}
