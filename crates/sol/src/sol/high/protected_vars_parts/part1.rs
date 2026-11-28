// Copied from C2 (THIRD_PARTY_NOTICES.md) at 4be7c860532e: Part 1 of crates/lint/src/sol/high/protected_vars.rs
// Copyright the C2 contributors.
// SPDX-License-Identifier: MIT OR Apache-2.0
impl<'gcx> EntryAnalyzer<'gcx> {
    fn analyze_function(&mut self, function_id: FunctionId) -> CallSummary {
        let function = self.gcx.hir.function(function_id);
        let empty_returns = || function.returns.iter().map(|_| StorageRoots::new()).collect();
        let Some(body) = function.body else {
            return CallSummary {
                returns: empty_returns(),
                guards: self.guards.clone(),
                completes: true,
            };
        };
        self.stack.push(function_id);
        self.return_stack.push(empty_returns());
        self.return_flow.push(None);
        let completes = self.analyze_modifier_chain(function.modifiers, 0, body);
        if completes && !body.stmts.iter().any(|expr| branch_always_exits(self.gcx, expr)) {
            self.capture_named_returns();
        }
        let returned = self.return_flow.pop().expect("return flow frame").is_some();
        let returns = self.return_stack.pop().expect("return frame");
        self.stack.pop();
        CallSummary { returns, guards: self.guards.clone(), completes: completes || returned }
    }

    /// Analyzes the modifier at `index` (or the body once the chain is exhausted). Returns whether
    /// control can complete normally.
    fn analyze_modifier_chain(
        &mut self,
        modifiers: &'gcx [hir::Modifier<'gcx>],
        index: usize,
        body: hir::Block<'gcx>,
    ) -> bool {
        let Some(modifier) = modifiers.get(index) else {
            let previous_returns = self.return_flow.last_mut().and_then(Option::take);
            let falls_through = self.analyze_block(body);
            let mut completions = self.return_flow.last_mut().and_then(Option::take);

            // Returns from the function body resume in each enclosing modifier postlude. They
            // therefore become ordinary placeholder completions here and must not also escape
            // the whole modifier chain through `return_flow`: a reverting postlude can still
            // prevent the call from completing. Keep only returns captured in modifier prefixes
            // outside the body continuation.
            *self.return_flow.last_mut().expect("return flow frame") = previous_returns;

            if falls_through {
                join(&mut completions, self.flow_state());
            }
            let Some(state) = completions else { return false };
            self.set_flow_state(state);
            return true;
        };
        if !modifier.args.exprs().all(|argument| self.analyze_expr(argument)) {
            return false;
        }

        let Some(declared_id) = modifier.id.as_function() else { return false };
        let Some(modifier_id) = self.gcx.resolve_modifier_target(self.bases[0], modifier) else {
            return false;
        };
        self.guards.insert(modifier_id);
        let arguments = self.ordered_call_arguments(declared_id, modifier.args, None);
        let bound = self.argument_aliases(modifier_id, &arguments);
        for parameter in self.gcx.hir.function(modifier_id).parameters {
            self.aliases.storage.remove(parameter);
        }
        self.aliases.storage.extend(bound.storage);

        let Some(modifier_body) = self.gcx.hir.function(modifier_id).body else { return false };
        self.modifier_continuations.push(ModifierContinuation { modifiers, next: index + 1, body });
        let completes = self.analyze_block(modifier_body);
        self.modifier_continuations.pop();
        completes
    }

    fn analyze_call(
        &mut self,
        function_id: FunctionId,
        arguments: &[&'gcx hir::Expr<'gcx>],
    ) -> CallSummary {
        let bound = self.argument_aliases(function_id, arguments);
        let saved_aliases = std::mem::replace(&mut self.aliases, bound);

        let function = self.gcx.hir.function(function_id);
        let context = CallContext::new(function_id, function, &self.aliases, &self.guards);
        let cached = if self.seen_calls.contains(&context) {
            // Recursive call: assume the summary so far, or a non-completing call.
            Some(self.call_summaries.get(&context).cloned().unwrap_or_else(|| CallSummary {
                returns: Vec::new(),
                guards: self.guards.clone(),
                completes: false,
            }))
        } else if self.evaluated_calls.contains(&context) {
            self.call_summaries.get(&context).cloned()
        } else {
            None
        };
        let summary = match cached {
            Some(summary) => {
                self.guards = summary.guards.clone();
                summary
            }
            None => {
                self.seen_calls.insert(context.clone());
                self.evaluated_calls.insert(context.clone());
                let summary = self.analyze_function(function_id);
                self.seen_calls.remove(&context);
                self.call_summaries.insert(context, summary.clone());
                summary
            }
        };
        self.aliases = saved_aliases;
        summary
    }

    /// Aliases of `function_id`'s parameters when bound to `arguments` under the current state.
    fn argument_aliases(
        &self,
        function_id: FunctionId,
        arguments: &[&'gcx hir::Expr<'gcx>],
    ) -> AliasState {
        let function = self.gcx.hir.function(function_id);
        let mut bound = AliasState::default();
        for (&parameter, &argument) in function.parameters.iter().zip(arguments) {
            if self.gcx.hir.variable(parameter).data_location == Some(DataLocation::Storage) {
                let roots = self.storage_roots(argument);
                if !roots.is_empty() {
                    bound.storage.insert(parameter, roots);
                }
            }
            if function.is_yul {
                let roots = self.slot_roots(argument);
                if !roots.is_empty() {
                    bound.slots.insert(parameter, roots);
                }
            }
        }
        bound
    }

    fn analyze_block(&mut self, block: hir::Block<'gcx>) -> bool {
        block.stmts.iter().all(|statement| self.analyze_stmt(statement))
    }

    /// Analyzes each alternative from the current state and joins the states of those that
    /// complete (plus `merged`, the state of any implicit fall-through path). Returns whether any
    /// path completes.
    fn analyze_alternatives<T: Copy>(
        &mut self,
        alternatives: impl IntoIterator<Item = T>,
        mut merged: Option<FlowState>,
        analyze: impl Fn(&mut Self, T) -> bool,
    ) -> bool {
        let before = self.flow_state();
        for alternative in alternatives {
            self.set_flow_state(before.clone());
            if analyze(self, alternative) {
                join(&mut merged, self.flow_state());
            }
        }
        let Some(merged) = merged else { return false };
        self.set_flow_state(merged);
        true
    }

    /// Analyzes a statement, returning whether control can continue past it.
    fn analyze_stmt(&mut self, statement: &'gcx hir::Stmt<'gcx>) -> bool {
        match statement.kind {
            StmtKind::DeclSingle(variable_id) => {
                let Some(initializer) = self.gcx.hir.variable(variable_id).initializer else {
                    return true;
                };
                if !self.analyze_expr(initializer) {
                    return false;
                }
                self.alias_local_from_expr(variable_id, initializer);
                true
            }
            StmtKind::DeclMulti(variables, expression) => {
                if !self.analyze_expr(expression) {
                    return false;
                }
                for (index, variable_id) in variables.iter().enumerate() {
                    if let Some(variable_id) = variable_id {
                        let roots =
                            self.storage_roots_for_output(expression, index, variables.len());
                        self.alias_local(*variable_id, roots);
                    }
                }
                true
            }
            StmtKind::Emit(expression) | StmtKind::Expr(expression) => {
                self.analyze_expr(expression) && !branch_always_exits(self.gcx, statement)
            }
            StmtKind::Revert(expression) => {
                self.analyze_expr(expression);
                false
            }
            StmtKind::Return(Some(expression)) => {
                if self.analyze_expr(expression) {
                    self.set_return_aliases(expression);
                    self.capture_return_flow();
                }
                false
            }
            StmtKind::Return(None) => {
                self.capture_named_returns();
                self.capture_return_flow();
                false
            }
            StmtKind::Block(block) | StmtKind::UncheckedBlock(block) => self.analyze_block(block),
            StmtKind::AssemblyBlock(block, _) => {
                self.assembly_depth += 1;
                let continues = self.analyze_block(block);
                self.assembly_depth -= 1;
                continues
            }
            StmtKind::Loop(block, source) => self.analyze_loop(block, source),
            StmtKind::If(condition, then_statement, else_statement) => {
                self.analyze_expr(condition)
                    && self.analyze_alternatives(
                        [Some(then_statement), else_statement],
                        None,
                        |this, arm| arm.is_none_or(|arm| this.analyze_stmt(arm)),
                    )
            }
            StmtKind::Try(try_statement) => {
                self.analyze_expr(&try_statement.expr)
                    && self.analyze_alternatives(try_statement.clauses, None, |this, clause| {
                        this.analyze_block(clause.block)
                    })
            }
            StmtKind::Switch(switch) => {
                if !self.analyze_expr(switch.selector) {
                    return false;
                }
                // A value matching no `case` falls through unless a `default` (stored last, with
                // no constant) is present.
                let has_default = switch.cases.last().is_some_and(|case| case.constant.is_none());
                let fallthrough = (!has_default).then(|| self.flow_state());
                self.analyze_alternatives(switch.cases, fallthrough, |this, case| {
                    this.analyze_block(case.body)
                })
            }
            StmtKind::Break | StmtKind::Continue => {
                let state = self.flow_state();
                if let Some(flow) = self.loop_flow.last_mut() {
                    let destination = if matches!(statement.kind, StmtKind::Break) {
                        &mut flow.breaks
                    } else {
                        &mut flow.continues
                    };
                    join(destination, state);
                }
                false
            }
            StmtKind::Placeholder => self
                .modifier_continuations
                .last()
                .copied()
                .is_none_or(|c| self.analyze_modifier_chain(c.modifiers, c.next, c.body)),
            StmtKind::Err(_) => true,
        }
    }

    /// Iterates the loop body from the joined loop-head state until the alias/guard state stops
    /// changing. Returns whether the loop can be left normally.
    fn analyze_loop(&mut self, block: hir::Block<'gcx>, source: LoopSource<'gcx>) -> bool {
        let mut head = self.flow_state();
        let mut exits = None;
        loop {
            self.set_flow_state(head.clone());
            let (mut breaks, continues, completes) = self.analyze_loop_stmts(|this| {
                this.analyze_block(block)
                    && loop_update(source).is_none_or(|update| this.analyze_stmt(update))
            });
            let mut backedges = completes.then(|| self.flow_state());
            // `continue` in a do-while still evaluates the lowered `if (!cond) break;`.
            let epilogue = matches!(source, LoopSource::DoWhile)
                .then(|| block.stmts.last())
                .flatten()
                .filter(|epilogue| is_loop_termination_if(epilogue));
            match (continues, epilogue) {
                (Some(state), Some(epilogue)) => {
                    self.set_flow_state(state);
                    let (epilogue_breaks, epilogue_continues, completes) =
                        self.analyze_loop_stmts(|this| this.analyze_stmt(epilogue));
                    if completes {
                        join(&mut backedges, self.flow_state());
                    }
                    breaks = breaks.into_iter().chain(epilogue_breaks).reduce(|a, b| a.merge(&b));
                    backedges =
                        backedges.into_iter().chain(epilogue_continues).reduce(|a, b| a.merge(&b));
                }
                (Some(state), None) => join(&mut backedges, state),
                (None, _) => {}
            }
            if let Some(breaks) = breaks {
                join(&mut exits, breaks);
            }
            let Some(backedges) = backedges else { break };
            let next = head.merge(&backedges);
            if next == head {
                break;
            }
            head = next;
        }
        let Some(exits) = exits else { return false };
        self.set_flow_state(exits);
        true
    }

    /// Runs `analyze` inside a fresh loop frame, returning the `break` state, the `continue` state
    /// and whether the body completed.
    fn analyze_loop_stmts(
        &mut self,
        analyze: impl FnOnce(&mut Self) -> bool,
    ) -> (Option<FlowState>, Option<FlowState>, bool) {
        self.loop_flow.push(LoopFlow::default());
        let completes = analyze(self);
        let flow = self.loop_flow.pop().expect("loop flow frame");
        (flow.breaks, flow.continues, completes)
    }

    fn flow_state(&self) -> FlowState {
        FlowState { aliases: self.aliases.clone(), guards: self.guards.clone() }
    }

    fn set_flow_state(&mut self, state: FlowState) {
        self.aliases = state.aliases;
        self.guards = state.guards;
    }

    fn capture_return_flow(&mut self) {
        let state = self.flow_state();
        if let Some(exits) = self.return_flow.last_mut() {
            join(exits, state);
        }
    }
}
