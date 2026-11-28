// Copied from C2 (THIRD_PARTY_NOTICES.md) at 4be7c860532e: Part 1 of crates/lint/src/sol/med/cheatcode_environment.rs
// Copyright the C2 contributors.
// SPDX-License-Identifier: MIT OR Apache-2.0
impl<'gcx> Checker<'_, '_, 'gcx> {
    const fn step(&mut self) -> bool {
        if self.remaining == 0 {
            return false;
        }
        self.remaining -= 1;
        true
    }

    fn use_value(&self, value: &Value) {
        for read in &value.reads {
            if read.changed.is_some() {
                self.emit(*read);
            }
        }
        for part in &value.tuple {
            self.use_value(part);
        }
    }

    fn emit(&self, read: Read) {
        let Some(mutation) = read.changed else { return };
        let lint = &ENVIRONMENT_READ_ACROSS_MUTATION;
        // The primary read can belong to an inherited helper in another source. Use its
        // policy, not the mutation's, and never emit diagnostics for dependency-only files.
        let Some(source) = self.sources.iter().find(|source| source.file.contains(read.span.lo()))
        else {
            return;
        };
        if !source.policy.is_lint_enabled(lint.id)
            || source.policy.is_lint_suppressed(lint.id, read.span)
        {
            return;
        }
        let name = read.environment.name();
        let setter = self.gcx.hir.function(mutation.function).name.unwrap();
        let advice = read.environment.getter().map_or_else(
            || "capture it through an external helper call instead".to_string(),
            |getter| format!("capture it with `{getter}` instead"),
        );
        self.gcx
            .sess
            .dcx
            .diag::<()>(lint.level(), format!("`{name}` may be reused across `vm.{setter}`"))
            .code(DiagId::new_str(lint.id))
            .span(read.span)
            .span_label(mutation.span, format!("`vm.{setter}` changes this environment here"))
            .help(advice)
            .help(lint.help)
            .emit();
    }

    fn read(&mut self, environment: Environment, span: Span, state: &mut State) -> Value {
        if !self.step() || state.flow == Flow::Halt {
            return Value::default();
        }
        for read in &state.seen.reads {
            if read.environment == environment && read.changed.is_some() {
                self.emit(*read);
            }
        }
        let value = Value {
            reads: vec![Read {
                environment,
                span,
                changed: None,
                // The decreasing step budget gives repeated evaluations distinct identities.
                origin: self.remaining,
            }],
            ..Value::default()
        };
        state.seen.merge(&value);
        value
    }

    /// Runs the next modifier, substituting the remaining function at each placeholder.
    fn layer(&mut self, func: &'gcx Function<'gcx>, index: usize, mut state: State) -> Vec<State> {
        if !self.step() || state.flow == Flow::Halt {
            return Vec::new();
        }
        if let Some(modifier) = func.modifiers.get(index) {
            let Some(id) = self.contract.map_or_else(
                || modifier.id.as_function(),
                |contract| self.gcx.resolve_modifier_target(contract, modifier),
            ) else {
                return Vec::new();
            };
            let definition = self.gcx.hir.function(id);
            let Some(body) = definition.body else { return Vec::new() };
            let values: Vec<_> = definition
                .parameters
                .iter()
                .map(|&param| {
                    let value = arg_for_param(self.gcx, id, param, &modifier.args)
                        .map(|arg| self.expr(arg, &mut state))
                        .unwrap_or_default();
                    (param, value)
                })
                .collect();
            state.locals.extend(values);
            self.block(body.stmts, vec![state], Some((func, index + 1)))
        } else if let Some(body) = func.body {
            self.block(body.stmts, vec![state], None)
        } else {
            Vec::new()
        }
    }

    fn return_values(&self, func: &Function<'_>, state: &State) -> Value {
        let values: Vec<_> = func
            .returns
            .iter()
            .map(|var| state.locals.get(var).cloned().unwrap_or_default())
            .collect();
        if values.len() == 1 {
            values.into_iter().next().unwrap_or_default()
        } else {
            Value { tuple: values, ..Value::default() }
        }
    }

    fn block(
        &mut self,
        stmts: &'gcx [Stmt<'gcx>],
        mut states: Vec<State>,
        continuation: Option<(&'gcx Function<'gcx>, usize)>,
    ) -> Vec<State> {
        for stmt in stmts {
            let mut next = Vec::new();
            for state in states {
                if state.flow == Flow::Next {
                    next.extend(self.stmt(stmt, state, continuation));
                } else {
                    next.push(state);
                }
                if next.len() >= MAX_PATHS {
                    break;
                }
            }
            next.truncate(MAX_PATHS);
            states = next;
        }
        states
    }

    fn stmt(
        &mut self,
        stmt: &'gcx Stmt<'gcx>,
        mut state: State,
        continuation: Option<(&'gcx Function<'gcx>, usize)>,
    ) -> Vec<State> {
        if !self.step() || state.flow == Flow::Halt {
            return Vec::new();
        }
        match &stmt.kind {
            StmtKind::Block(block) => {
                return self.block(block.stmts, vec![state], continuation);
            }
            StmtKind::UncheckedBlock(block) => {
                let previous = std::mem::replace(&mut state.unchecked, true);
                let mut states = self.block(block.stmts, vec![state], continuation);
                for state in &mut states {
                    state.unchecked = previous;
                }
                return states;
            }
            StmtKind::DeclSingle(var) => {
                let value = self
                    .gcx
                    .hir
                    .variable(*var)
                    .initializer
                    .map(|expr| self.expr(expr, &mut state))
                    .unwrap_or_else(|| self.default_value(*var));
                state.locals.insert(*var, value);
            }
            StmtKind::DeclMulti(vars, expr) => {
                let value = self.expr(expr, &mut state);
                for (index, var) in vars.iter().enumerate() {
                    if let Some(var) = var {
                        state.locals.insert(*var, value.part(index));
                    }
                }
            }
            StmtKind::If(cond, then, otherwise) => {
                let known = self.expr(cond, &mut state).scalar.and_then(Scalar::as_bool);
                let mut states = Vec::new();
                if known != Some(false) {
                    states.extend(self.stmt(then, state.clone(), continuation));
                }
                if known != Some(true) {
                    states.extend(otherwise.map_or_else(
                        || vec![state.clone()],
                        |stmt| self.stmt(stmt, state.clone(), continuation),
                    ));
                }
                return states;
            }
            StmtKind::Loop(body, source) => {
                // HIR includes the loop condition and its break edge in the body.
                let mut active = vec![state];
                let mut exits = Vec::new();
                for _ in 0..MAX_LOOP_ITERATIONS {
                    let iteration = self.block(body.stmts, active, continuation);
                    active = Vec::new();
                    for mut state in iteration {
                        match state.flow {
                            Flow::Break => {
                                state.flow = Flow::Next;
                                exits.push(state);
                            }
                            Flow::Next | Flow::Continue => {
                                state.flow = Flow::Next;
                                if let Some(update) = loop_update(*source) {
                                    active.extend(self.stmt(update, state, continuation));
                                } else {
                                    active.push(state);
                                }
                            }
                            _ => exits.push(state),
                        }
                    }
                    active.truncate(MAX_PATHS);
                    exits.truncate(MAX_PATHS);
                }
                // Check the final for/while condition without executing another body. A loop
                // exhausted exactly at the iteration budget still reaches following statements.
                if !matches!(source, hir::LoopSource::DoWhile)
                    && let [stmt] = body.stmts
                    && let StmtKind::If(cond, _, Some(otherwise)) = &stmt.kind
                    && matches!(otherwise.kind, StmtKind::Break)
                {
                    for mut state in active {
                        let known = self.expr(cond, &mut state).scalar.and_then(Scalar::as_bool);
                        if known != Some(true) && state.flow == Flow::Next {
                            exits.push(state);
                        }
                    }
                    exits.truncate(MAX_PATHS);
                }
                // Only observed exit edges reach following statements. Do not manufacture an
                // exit from an infinite loop or treat an unvisited iteration as execution.
                return exits;
            }
            StmtKind::Return(expr) => {
                if let Some(expr) = expr {
                    let value = self.expr(expr, &mut state);
                    if state.flow == Flow::Halt {
                        return vec![state];
                    }
                    for (index, var) in state.return_parameters.iter().enumerate() {
                        let part = if state.return_parameters.len() == 1 {
                            value.clone()
                        } else {
                            value.part(index)
                        };
                        state.locals.insert(*var, part);
                    }
                }
                state.flow = Flow::Return;
            }
            StmtKind::Break => state.flow = Flow::Break,
            StmtKind::Continue => state.flow = Flow::Continue,
            StmtKind::Revert(expr) => {
                self.expr(expr, &mut state);
                state.flow = Flow::Halt;
            }
            StmtKind::Expr(expr) | StmtKind::Emit(expr) => {
                self.expr(expr, &mut state);
                if is_exit_call(self.gcx, expr) {
                    state.flow = Flow::Halt;
                }
            }
            StmtKind::Try(try_stmt) => {
                // Argument evaluation happens in the caller even when the external call fails.
                // Effects of a reverted cheatcode call itself must not reach a catch clause.
                let mut failure = state.clone();
                for_each_child(&try_stmt.expr, &mut |child| {
                    self.expr(child, &mut failure);
                });
                self.expr(&try_stmt.expr, &mut state);
                return try_stmt
                    .clauses
                    .iter()
                    .enumerate()
                    .flat_map(|(index, clause)| {
                        let input = if index == 0 { &state } else { &failure };
                        self.block(clause.block.stmts, vec![input.clone()], continuation)
                    })
                    .take(MAX_PATHS)
                    .collect();
            }
            StmtKind::Placeholder => {
                if let Some((func, index)) = continuation {
                    let mut states = self.layer(func, index, state);
                    for state in &mut states {
                        if state.flow == Flow::Return {
                            state.flow = Flow::Next;
                        }
                    }
                    return states;
                }
            }
            // Assembly can both overwrite locals and terminate the frame. Stop this path rather
            // than carrying facts across unmodeled instructions.
            StmtKind::AssemblyBlock(..) | StmtKind::Switch(_) | StmtKind::Err(_) => {
                return Vec::new();
            }
        }
        vec![state]
    }

    fn bind(&self, lhs: &Expr<'_>, value: Value, state: &mut State) {
        match &lhs.peel_parens().kind {
            ExprKind::Tuple(parts) => {
                for (index, part) in parts.iter().enumerate() {
                    if let Some(part) = part {
                        self.bind(part, value.part(index), state);
                    }
                }
            }
            _ => {
                if let Some(var) = self.gcx.resolved_variable(lhs)
                    && !self.gcx.hir.variable(var).is_state_variable()
                {
                    state.locals.insert(var, value);
                }
            }
        }
    }

    /// Evaluate destination components without reading an overwritten local.
    fn destination(&mut self, expr: &'gcx Expr<'gcx>, state: &mut State) {
        let expr = expr.peel_parens();
        if let ExprKind::Tuple(parts) = &expr.kind {
            for part in parts.iter().flatten() {
                self.destination(part, state);
            }
        } else if self.gcx.resolved_variable(expr).is_none() {
            for_each_child(expr, &mut |child| {
                self.expr(child, state);
            });
        }
    }

    fn expr(&mut self, expr: &'gcx Expr<'gcx>, state: &mut State) -> Value {
        let mut value = self.expr_inner(expr, state);
        value.refresh(state);
        self.use_value(&value);
        value.scalar = value.scalar.or_else(|| {
            self.gcx.const_eval().eval_expr(expr).ok().and_then(|value| {
                value.as_bool().map(Scalar::Bool).or_else(|| value.as_u256().map(Scalar::Uint))
            })
        });
        // Only exact unsigned and boolean values participate in branch pruning.
        value.scalar =
            value.scalar.filter(|scalar| match (scalar, self.gcx.type_of_expr(expr.id)) {
                (Scalar::Uint(value), Some(ty)) => match ty.kind {
                    TyKind::Elementary(ElementaryType::UInt(size)) => {
                        value.bit_len() <= size.bits() as usize
                    }
                    TyKind::IntLiteral(false, ..) => true,
                    _ => false,
                },
                (Scalar::Bool(_), Some(ty)) => {
                    matches!(ty.kind, TyKind::Elementary(ElementaryType::Bool))
                }
                _ => false,
            });
        value
    }
}
