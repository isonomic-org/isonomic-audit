// Copied from C2 (THIRD_PARTY_NOTICES.md) at 4be7c860532e: Part 2 of crates/lint/src/sol/med/ecrecover.rs
// Copyright the C2 contributors.
// SPDX-License-Identifier: MIT OR Apache-2.0
impl<'gcx> Analyzer<'gcx> {
    /// Runs `stmt`; returns `false` when control cannot continue past it.
    fn run_stmt(&mut self, stmt: &'gcx Stmt<'gcx>) -> bool {
        match &stmt.kind {
            StmtKind::Block(block) | StmtKind::UncheckedBlock(block) => self.run_block(block.stmts),
            StmtKind::If(cond, then, otherwise) => {
                let _ = self.visit_expr(cond);
                self.branch(
                    cond,
                    |this| this.run_stmt(then),
                    |this| otherwise.is_none_or(|otherwise| this.run_stmt(otherwise)),
                )
            }
            StmtKind::Loop(block, source) => self.run_loop(block, *source),
            StmtKind::Try(stmt_try) => {
                let _ = self.visit_expr(&stmt_try.expr);
                let after_call = self.state.clone();
                let mut live = Vec::new();
                for clause in stmt_try.clauses {
                    self.state = after_call.clone();
                    if self.run_block(clause.block.stmts) {
                        live.push(self.state.clone());
                    }
                }
                self.join_all(live)
            }
            StmtKind::Break | StmtKind::Continue => {
                if matches!(stmt.kind, StmtKind::Continue)
                    && let Some(next) = self.loop_next
                {
                    self.run_stmt(next);
                }
                self.loop_exits.push(self.state.clone());
                false
            }
            StmtKind::DeclSingle(var) => {
                let init = self.gcx.hir.variable(*var).initializer;
                self.store(&[(Some(ValueKey::Var(*var)), init)], init);
                true
            }
            StmtKind::DeclMulti(vars, init) => {
                let pairs: Vec<_> = match tuple_elems(init) {
                    Some(elems) => vars
                        .iter()
                        .zip(elems)
                        .map(|(var, rhs)| (var.map(ValueKey::Var), *rhs))
                        .collect(),
                    None => vars.iter().map(|var| (var.map(ValueKey::Var), None)).collect(),
                };
                self.store(&pairs, Some(init));
                true
            }
            StmtKind::Expr(expr) => {
                match &expr.peel_parens().kind {
                    ExprKind::Assign(lhs, None, rhs) => self.store_expr(lhs, rhs),
                    _ => {
                        let _ = self.visit_expr(expr);
                    }
                }
                !is_exit_call(self.gcx, expr)
            }
            StmtKind::AssemblyBlock(..) | StmtKind::Err(_) => {
                // Inline assembly is opaque and may observe any local before changing it. Flush
                // deferred recoveries before discarding facts so assembly cannot hide a warning.
                self.use_all_pending();
                self.state = FlowState::default();
                true
            }
            StmtKind::Return(None) => {
                self.use_return_values();
                false
            }
            StmtKind::Return(Some(expr)) | StmtKind::Revert(expr) => {
                let _ = self.visit_expr(expr);
                false
            }
            _ => {
                let _ = self.walk_stmt(stmt);
                true
            }
        }
    }

    fn run_loop(&mut self, block: &'gcx hir::Block<'gcx>, source: LoopSource<'gcx>) -> bool {
        let next = loop_update(source);
        let outer_exits = mem::take(&mut self.loop_exits);
        let outer_next = mem::replace(&mut self.loop_next, next);
        // `do { .. } while (false)` runs exactly once. Any other loop may carry the effects of
        // one iteration into the next, so run the body once silently and start over from the
        // join of the entry state with every state reaching the back edge.
        let single_iteration = matches!(source, LoopSource::DoWhile)
            && matches!(block.stmts.last().map(|stmt| &stmt.kind),
                Some(StmtKind::If(cond, ..)) if self.const_bool(cond) == Some(false));
        if !single_iteration {
            let entry = self.state.clone();
            let hits = self.hits.len();
            self.run_loop_body(block);
            self.hits.truncate(hits);
            let mut states = mem::take(&mut self.loop_exits);
            states.push(entry);
            self.join_all(states);
        }
        self.run_loop_body(block);
        let exits = mem::replace(&mut self.loop_exits, outer_exits);
        self.loop_next = outer_next;
        self.join_all(exits)
    }

    fn run_loop_body(&mut self, block: &'gcx hir::Block<'gcx>) {
        if self.run_block(block.stmts) && self.loop_next.is_none_or(|next| self.run_stmt(next)) {
            self.loop_exits.push(self.state.clone());
        }
    }
}

impl<'gcx> Visit<'gcx> for Analyzer<'gcx> {
    type BreakValue = Never;

    fn hir(&self) -> &'gcx hir::Hir<'gcx> {
        &self.gcx.hir
    }

    fn visit_expr(&mut self, expr: &'gcx Expr<'gcx>) -> ControlFlow<Never> {
        match &expr.kind {
            ExprKind::Ident(_) => {
                if let Some(value) = self.current_value(expr) {
                    self.use_value(value);
                }
            }
            ExprKind::Binary(lhs, op, rhs) if matches!(op.kind, BinOpKind::And | BinOpKind::Or) => {
                let _ = self.visit_expr(lhs);
                let run_rhs = |this: &mut Self| {
                    let _ = this.visit_expr(rhs);
                    true
                };
                let skip_rhs = |_: &mut Self| true;
                if op.kind == BinOpKind::And {
                    self.branch(lhs, run_rhs, skip_rhs);
                } else {
                    self.branch(lhs, skip_rhs, run_rhs);
                }
            }
            ExprKind::Ternary(cond, then, otherwise) => {
                let _ = self.visit_expr(cond);
                self.branch(
                    cond,
                    |this| {
                        let _ = this.visit_expr(then);
                        true
                    },
                    |this| {
                        let _ = this.visit_expr(otherwise);
                        true
                    },
                );
            }
            ExprKind::Call(callee, args) if is_require_or_assert(self.gcx, callee) => {
                let _ = self.walk_expr(expr);
                if let Some(cond) = args.exprs().next() {
                    self.assume(cond, false);
                }
            }
            ExprKind::Assign(lhs, None, rhs) => {
                self.visit_lhs(lhs);
                let _ = self.visit_expr(rhs);
                self.assign_lhs(lhs, Some(rhs));
            }
            ExprKind::Assign(lhs, Some(_), _) => {
                let _ = self.walk_expr(expr);
                self.assign_lhs(lhs, None);
            }
            ExprKind::Delete(target) => {
                self.visit_lhs(target);
                if let Some(key) = self.place_key(target) {
                    self.assign(key, (None, true));
                }
            }
            ExprKind::Unary(op, target) if op.kind.has_side_effects() => {
                let _ = self.walk_expr(expr);
                if let Some(key) = self.place_key(target) {
                    self.assign(key, (None, false));
                }
            }
            ExprKind::Call(callee, args) => {
                let _ = self.walk_expr(expr);
                if call_may_mutate_state(self.gcx, callee) {
                    self.invalidate_mutable_state();
                }
                for var in self.reference_args(callee, args) {
                    self.assign(ValueKey::Var(var), (None, false));
                }
                if let Some(recovery) = self.pending_recovery(expr) {
                    match self.deferred.get_mut(&expr.id) {
                        Some(captured) => *captured = Some(recovery),
                        None => self.emit_hit(recovery.span),
                    }
                }
            }
            _ => {
                let _ = self.walk_expr(expr);
            }
        }
        ControlFlow::Continue(())
    }
}

/// Finds writes and state-mutating calls that run when an expression is evaluated.
struct SideEffects<'a, 'gcx>(&'a Analyzer<'gcx>);

impl<'gcx> Visit<'gcx> for SideEffects<'_, 'gcx> {
    type BreakValue = ();

    fn hir(&self) -> &'gcx hir::Hir<'gcx> {
        &self.0.gcx.hir
    }

    fn visit_expr(&mut self, expr: &'gcx Expr<'gcx>) -> ControlFlow<()> {
        match &expr.kind {
            ExprKind::Assign(..) | ExprKind::Delete(_) => ControlFlow::Break(()),
            ExprKind::Unary(op, _) if op.kind.has_side_effects() => ControlFlow::Break(()),
            ExprKind::Call(callee, ..) if call_may_mutate_state(self.0.gcx, callee) => {
                ControlFlow::Break(())
            }
            ExprKind::Ternary(cond, then, otherwise) => {
                self.visit_expr(cond)?;
                for arm in self.0.live_arms(cond, *then, *otherwise) {
                    self.visit_expr(arm)?;
                }
                ControlFlow::Continue(())
            }
            ExprKind::Binary(lhs, op, _)
                if matches!(op.kind, BinOpKind::And | BinOpKind::Or)
                    && self
                        .0
                        .const_bool(lhs)
                        .is_some_and(|value| (op.kind == BinOpKind::And) != value) =>
            {
                self.visit_expr(lhs)
            }
            _ => self.walk_expr(expr),
        }
    }
}

/// The variable an expression denotes, through parens and `uint256(..)`/`bytes32(..)` casts.
fn var_of(gcx: Gcx<'_>, expr: &Expr<'_>) -> Option<VariableId> {
    match &expr.peel_parens().kind {
        ExprKind::Ident(_) => gcx.resolved_variable(expr),
        ExprKind::Call(callee, args) if is_transparent_cast(callee) && args.len() == 1 => {
            args.exprs().next().and_then(|expr| var_of(gcx, expr))
        }
        _ => None,
    }
}

fn is_transparent_cast(callee: &Expr<'_>) -> bool {
    matches!(
        &callee.peel_parens().kind,
        ExprKind::Type(hir::Type {
            kind: TypeKind::Elementary(
                ElementaryType::UInt(size) | ElementaryType::FixedBytes(size)
            ),
            ..
        }) if size.bits() == 256
    )
}

const fn negate_comparison(op: BinOpKind) -> BinOpKind {
    match op {
        BinOpKind::Lt => BinOpKind::Ge,
        BinOpKind::Le => BinOpKind::Gt,
        BinOpKind::Gt => BinOpKind::Le,
        BinOpKind::Ge => BinOpKind::Lt,
        BinOpKind::Eq => BinOpKind::Ne,
        BinOpKind::Ne => BinOpKind::Eq,
        _ => op,
    }
}

const fn reverse_comparison(op: BinOpKind) -> BinOpKind {
    match op {
        BinOpKind::Lt => BinOpKind::Gt,
        BinOpKind::Le => BinOpKind::Ge,
        BinOpKind::Gt => BinOpKind::Lt,
        BinOpKind::Ge => BinOpKind::Le,
        _ => op,
    }
}

fn call_may_mutate_state(gcx: Gcx<'_>, callee: &Expr<'_>) -> bool {
    let callee = callee.peel_parens();
    if matches!(callee.kind, ExprKind::Type(_)) {
        return false;
    }
    if let Some(ty) = gcx.type_of_expr(callee.id)
        && let TyKind::Fn(function) = ty.peel_refs().kind
    {
        return function.state_mutability > StateMutability::View;
    }
    gcx.resolved_builtin(callee).is_none()
}
