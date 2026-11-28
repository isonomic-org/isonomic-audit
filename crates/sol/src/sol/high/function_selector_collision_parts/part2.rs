// Copied from C2 (THIRD_PARTY_NOTICES.md) at 4be7c860532e: Part 2 of crates/lint/src/sol/high/function_selector_collision.rs
// Copyright the C2 contributors.
// SPDX-License-Identifier: MIT OR Apache-2.0
impl<'gcx> Visit<'gcx> for DelegateTargetCollector<'gcx> {
    type BreakValue = Never;

    fn hir(&self) -> &'gcx hir::Hir<'gcx> {
        &self.gcx.hir
    }

    fn visit_expr(&mut self, expr: &'gcx Expr<'gcx>) -> ControlFlow<Never> {
        if self.paths.is_empty() {
            return ControlFlow::Continue(());
        }
        match &expr.kind {
            ExprKind::Ternary(condition, true_expr, false_expr) => {
                let (true_paths, false_paths) = self.visit_condition(condition);
                self.visit_branches(
                    true_paths,
                    |this| _ = this.visit_expr(true_expr),
                    false_paths,
                    |this| _ = this.visit_expr(false_expr),
                );
            }
            ExprKind::Binary(_, op, _) if matches!(op.kind, BinOpKind::And | BinOpKind::Or) => {
                let (mut true_paths, false_paths) = self.visit_condition(expr);
                extend_unique(&mut true_paths, false_paths);
                self.paths = true_paths;
                dedup(&mut self.paths);
            }
            ExprKind::Call(callee, args) => {
                let (callee, opts) = callee.split_call_options();
                let _ = self.visit_expr(callee);
                for arg in opts.iter().flat_map(|opts| opts.args) {
                    let _ = self.visit_expr(&arg.value);
                }
                let mut args = args.exprs();
                if is_require_or_assert(self.gcx, callee) {
                    let Some(condition) = args.next() else { return ControlFlow::Continue(()) };
                    let args: Vec<_> = args.collect();
                    let (true_paths, false_paths) = self.visit_condition(condition);
                    // Remaining arguments are evaluated before `require`/`assert` decides
                    // whether to revert, so their targets and side effects apply on both paths;
                    // only the passing paths continue.
                    self.paths = true_paths;
                    for &arg in &args {
                        let _ = self.visit_expr(arg);
                    }
                    let continuing_paths = std::mem::take(&mut self.paths);
                    self.paths = false_paths;
                    for arg in args {
                        let _ = self.visit_expr(arg);
                    }
                    self.paths = continuing_paths;
                } else {
                    for arg in args {
                        let _ = self.visit_expr(arg);
                    }
                    if let Some((target, required_input)) =
                        delegated_contract(self.gcx, &self.current_inputs, expr)
                    {
                        self.record_target(target, required_input);
                    }
                }
            }
            _ => {
                let mutated_inputs: Vec<_> = match &expr.peel_parens().kind {
                    ExprKind::Assign(lhs, _, _) => self
                        .current_inputs
                        .iter()
                        .copied()
                        .filter(|input| lvalue_contains_var(self.gcx, lhs, input.var))
                        .collect(),
                    _ => Vec::new(),
                };
                let _ = self.walk_expr(expr);
                for path in &mut self.paths {
                    for &input in &mutated_inputs {
                        path.mark_input_modified(input);
                    }
                }
            }
        }
        ControlFlow::Continue(())
    }

    fn visit_stmt(&mut self, stmt: &'gcx Stmt<'gcx>) -> ControlFlow<Never> {
        if self.paths.is_empty() {
            return ControlFlow::Continue(());
        }
        match &stmt.kind {
            StmtKind::If(condition, then_stmt, else_stmt) => {
                let (true_paths, false_paths) = self.visit_condition(condition);
                self.visit_branches(
                    true_paths,
                    |this| _ = this.visit_stmt(then_stmt),
                    false_paths,
                    |this| {
                        if let Some(else_stmt) = else_stmt {
                            let _ = this.visit_stmt(else_stmt);
                        }
                    },
                );
            }
            StmtKind::Try(try_) => {
                let _ = self.visit_expr(&try_.expr);
                let paths = std::mem::take(&mut self.paths);
                let mut joined = Vec::new();
                for clause in try_.clauses {
                    self.paths = paths.clone();
                    for &var in clause.args {
                        let _ = self.visit_nested_var(var);
                    }
                    for stmt in clause.block.stmts {
                        let _ = self.visit_stmt(stmt);
                    }
                    joined.append(&mut self.paths);
                }
                self.paths = joined;
                dedup(&mut self.paths);
            }
            StmtKind::Loop(block, source) => self.visit_loop(block, *source),
            StmtKind::Break | StmtKind::Continue => {
                let paths = std::mem::take(&mut self.paths);
                if let Some(control) = self.loop_controls.last_mut() {
                    let destination = if matches!(stmt.kind, StmtKind::Break) {
                        &mut control.breaks
                    } else {
                        &mut control.continues
                    };
                    extend_unique(destination, paths);
                }
            }
            StmtKind::Placeholder => {
                if let Some(cont) = self.placeholder {
                    self.visit_continuation(cont);
                }
            }
            StmtKind::Return(expr) => {
                if let Some(expr) = expr {
                    let _ = self.visit_expr(expr);
                }
                let paths = std::mem::take(&mut self.paths);
                let returns =
                    self.return_controls.last_mut().expect("return control stack is not empty");
                extend_unique(returns, paths);
            }
            StmtKind::AssemblyBlock(..) => {
                // Inline assembly may rewrite any calldata parameter in scope.
                for path in &mut self.paths {
                    for &input in &self.current_inputs {
                        path.mark_input_modified(input);
                    }
                }
            }
            _ => {
                let _ = self.walk_stmt(stmt);
                if branch_always_exits(self.gcx, stmt) {
                    self.paths.clear();
                }
            }
        }
        ControlFlow::Continue(())
    }
}

/// `msg.sig == F.selector` / `msg.sig != F.selector` as `(selector, matches)`.
fn selector_guard(gcx: Gcx<'_>, expr: &Expr<'_>) -> Option<(Selector, bool)> {
    let ExprKind::Binary(lhs, op, rhs) = &expr.peel_parens().kind else { return None };
    let matches = match op.kind {
        BinOpKind::Eq => true,
        BinOpKind::Ne => false,
        _ => return None,
    };
    let selector = if gcx.resolved_builtin(lhs) == Some(Builtin::MsgSig) {
        rhs
    } else if gcx.resolved_builtin(rhs) == Some(Builtin::MsgSig) {
        lhs
    } else {
        return None;
    };
    let selector = selector.peel_parens();
    let ExprKind::Member(function, member) = &selector.kind else { return None };
    if member.name != sym::selector
        || gcx.resolved_builtin(selector) != Some(Builtin::FunctionSelector)
    {
        return None;
    }
    let function = gcx.resolved_function(function)?;
    Some((gcx.function_selector(function), matches))
}

/// The statically typed implementation contract of a proxy-style `<addr>.delegatecall(<full
/// calldata>)`, with the calldata input that must be unmodified for the forwarding to be complete.
fn delegated_contract<'gcx>(
    gcx: Gcx<'gcx>,
    full_calldata_inputs: &[CalldataInput],
    expr: &'gcx Expr<'gcx>,
) -> Option<(ContractId, Option<CalldataInput>)> {
    let (callee, args, _) = expr.peel_parens().as_call()?;
    let ExprKind::Member(receiver, member) = &callee.kind else { return None };
    let required_input = full_calldata_source(gcx, args.exprs().next()?, full_calldata_inputs)?;
    if member.name != kw::Delegatecall
        || gcx.resolved_builtin(callee) != Some(Builtin::AddressDelegatecall)
        || !expr_is_address(gcx, receiver)
    {
        return None;
    }
    typed_contract_behind_address_cast(gcx, receiver).map(|contract| (contract, required_input))
}

fn typed_contract_behind_address_cast<'gcx>(
    gcx: Gcx<'gcx>,
    expr: &'gcx Expr<'gcx>,
) -> Option<ContractId> {
    let expr = expr.peel_parens();
    if let Some(id) = gcx.type_of_expr(expr.id).and_then(ty_contract_id) {
        return Some(id);
    }
    match &expr.kind {
        ExprKind::Call(callee, args) if is_address_cast(callee) => {
            args.exprs().next().and_then(|arg| typed_contract_behind_address_cast(gcx, arg))
        }
        ExprKind::Payable(inner) => typed_contract_behind_address_cast(gcx, inner),
        _ => None,
    }
}

/// `Some(None)` for `msg.data`, `Some(Some(input))` for a known full-calldata input, `None`
/// otherwise.
fn full_calldata_source(
    gcx: Gcx<'_>,
    expr: &Expr<'_>,
    full_calldata_inputs: &[CalldataInput],
) -> Option<Option<CalldataInput>> {
    if gcx.resolved_builtin(expr) == Some(Builtin::MsgData) {
        return Some(None);
    }
    let ExprKind::Ident(_) = &expr.peel_parens().kind else { return None };
    let id = gcx.resolved_variable(expr)?;
    full_calldata_inputs.iter().copied().find(|input| input.var == id).map(Some)
}
