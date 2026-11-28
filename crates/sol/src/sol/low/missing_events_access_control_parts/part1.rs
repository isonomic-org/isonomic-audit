// Copied from C2 (THIRD_PARTY_NOTICES.md) at 4be7c860532e: Part 1 of crates/lint/src/sol/low/missing_events_access_control.rs
// Copyright the C2 contributors.
// SPDX-License-Identifier: MIT OR Apache-2.0
impl<'gcx> Visit<'gcx> for WriteAnalyzer<'_, 'gcx> {
    type BreakValue = Never;

    fn hir(&self) -> &'gcx hir::Hir<'gcx> {
        &self.gcx.hir
    }

    fn visit_stmt(&mut self, stmt: &'gcx Stmt<'gcx>) -> ControlFlow<Never> {
        match stmt.kind {
            StmtKind::DeclSingle(var_id) => {
                if let Some(init) = self.gcx.hir.variable(var_id).initializer {
                    self.visit_expr(init)?;
                    let sources = self.value_sources(init);
                    self.set_local(var_id, sources, init);
                }
            }
            StmtKind::DeclMulti(vars, expr) => {
                self.visit_expr(expr)?;
                let sources = self.value_sources(expr);
                for var_id in vars.iter().flatten() {
                    self.set_taint(*var_id, sources.clone());
                }
            }
            StmtKind::If(cond, then_stmt, else_stmt) => {
                self.visit_expr(cond)?;
                let base = self.state.clone();
                self.visit_stmt(then_stmt)?;
                self.correlate_pending();
                let then_state = std::mem::replace(&mut self.state, base.clone());
                if let Some(else_stmt) = else_stmt {
                    self.visit_stmt(else_stmt)?;
                    self.correlate_pending();
                }
                let else_state = std::mem::take(&mut self.state);
                self.state = merge_branches(
                    base,
                    then_state,
                    else_state,
                    branch_always_exits(self.gcx, then_stmt),
                    else_stmt.is_some_and(|expr| branch_always_exits(self.gcx, expr)),
                );
            }
            StmtKind::Emit(expr) => {
                self.visit_expr(expr)?;
                self.record_emit(expr);
            }
            StmtKind::Return(expr) => {
                if let Some(expr) = expr {
                    self.visit_expr(expr)?;
                }
                let mut state = self.state.clone();
                correlate_pending(self.gcx, &mut state);
                self.return_states.last_mut().unwrap().push(state);
            }
            StmtKind::Loop(block, source) => {
                // A loop body may not run to completion on the iteration containing an emit — a
                // `for`/`while` may run zero times, and even a `do-while` (which always starts
                // its body) can `break`/`continue`/`revert` past the emit on that first pass — so
                // an emit inside any loop must not survive to satisfy a write after the loop, and
                // must not retroactively mark a write from BEFORE the loop as evented either.
                let n = self.state.writes.len();
                let evented_before: Vec<bool> =
                    self.state.writes.iter().map(|w| w.evented).collect();
                let emits_before = self.state.emits.clone();
                if let LoopSource::For { update: Some(update) } = source
                    && let [stmt] = block.stmts
                    && let StmtKind::If(cond, body, Some(exit)) = stmt.kind
                    && matches!(exit.kind, StmtKind::Break)
                {
                    // Solar lowers the loop condition to `if (cond) body else break`.
                    // The update belongs to the continuing arm, so correlate its writes
                    // with body events before discarding that arm's pending emits.
                    self.visit_expr(cond)?;
                    let base = self.state.clone();
                    self.visit_stmt(body)?;
                    self.visit_stmt(update)?;
                    self.correlate_pending();
                    let body_state = std::mem::take(&mut self.state);
                    self.state = merge_branches(base.clone(), body_state, base, false, false);
                } else {
                    for stmt in loop_stmts(block, source) {
                        self.visit_stmt(stmt)?;
                    }
                }
                self.correlate_pending();
                for (write, was_evented) in self.state.writes[..n].iter_mut().zip(evented_before) {
                    write.evented = was_evented;
                }
                self.state.emits = emits_before;
            }
            StmtKind::Try(try_stmt) => {
                self.visit_expr(&try_stmt.expr)?;
                // Clauses are mutually exclusive: at most one runs. Each gets its own isolated
                // copy of the pre-try state so one clause's emit can neither satisfy another
                // clause's write nor a write from before the try; `merge_try_clauses` recombines
                // them the same way `merge_branches` recombines an `if`'s two arms.
                let base = self.state.clone();
                let mut clause_states = Vec::with_capacity(try_stmt.clauses.len());
                let mut continues = Vec::with_capacity(try_stmt.clauses.len());
                for clause in try_stmt.clauses {
                    self.state = base.clone();
                    for stmt in clause.block.stmts {
                        self.visit_stmt(stmt)?;
                    }
                    self.correlate_pending();
                    clause_states.push(std::mem::take(&mut self.state));
                    continues.push(
                        !clause.block.stmts.iter().any(|stmt| branch_always_exits(self.gcx, stmt)),
                    );
                }
                self.state = merge_try_clauses(base, clause_states, continues);
            }
            _ => return self.walk_stmt(stmt),
        }
        ControlFlow::Continue(())
    }

    fn visit_expr(&mut self, expr: &'gcx Expr<'gcx>) -> ControlFlow<Never> {
        match &expr.kind {
            ExprKind::Assign(lhs, op, rhs) => {
                self.visit_expr(rhs)?;
                self.visit_expr(lhs)?;
                let mut sources = self.value_sources(rhs);
                for_each_lhs_index(lhs, &mut |index| sources.extend(self.value_sources(index)));
                if op.is_some() {
                    sources.extend(self.value_sources(lhs));
                }
                let local = lhs_local_var(self.gcx, lhs);
                let rebinds_storage = op.is_none()
                    && local.is_some_and(|var_id| {
                        self.gcx.hir.variable(var_id).data_location == Some(DataLocation::Storage)
                    })
                    && self
                        .gcx
                        .type_of_expr(rhs.peel_parens().id)
                        .is_some_and(|ty| ty.loc() == Some(DataLocation::Storage));
                if !rebinds_storage {
                    self.record_writes(lhs, &sources, is_zero_value(rhs));
                }
                if let Some(local) = local {
                    self.set_local(local, sources, rhs);
                }
                ControlFlow::Continue(())
            }
            ExprKind::Delete(inner) => {
                let mut sources = Sources::new();
                for_each_lhs_index(inner, &mut |index| sources.extend(self.value_sources(index)));
                self.record_writes(inner, &sources, true);
                self.walk_expr(expr)
            }
            ExprKind::Call(callee, ..) => {
                self.walk_expr(expr)?;
                if matches!(callee.peel_parens().kind, ExprKind::Ident(_))
                    && let Some(callee_id) = self.gcx.resolved_function(callee)
                {
                    let gcx = self.gcx;
                    self.analyze_call(callee_id, |index| gcx.call_arg(expr, index));
                }
                if self.gcx.resolved_builtin(callee) == Some(Builtin::Selfdestruct) {
                    let mut state = self.state.clone();
                    correlate_pending(self.gcx, &mut state);
                    self.terminal_states.last_mut().unwrap().push(state);
                }
                ControlFlow::Continue(())
            }
            ExprKind::Binary(lhs, op, rhs) if matches!(op.kind, BinOpKind::And | BinOpKind::Or) => {
                self.visit_expr(lhs)?;
                self.correlate_pending();
                let base = self.state.clone();
                self.visit_expr(rhs)?;
                self.correlate_pending();
                let rhs_state = std::mem::take(&mut self.state);
                // The RHS may be skipped, so its events cannot cover writes on that path.
                self.state = merge_branches(base.clone(), rhs_state, base, false, false);
                ControlFlow::Continue(())
            }
            ExprKind::Ternary(cond, then_expr, else_expr) => {
                self.visit_expr(cond)?;
                self.correlate_pending();
                let base = self.state.clone();
                self.visit_expr(then_expr)?;
                self.correlate_pending();
                let then_state = std::mem::replace(&mut self.state, base.clone());
                self.visit_expr(else_expr)?;
                self.correlate_pending();
                let else_state = std::mem::take(&mut self.state);
                self.state = merge_branches(base, then_state, else_state, false, false);
                ControlFlow::Continue(())
            }
            _ => self.walk_expr(expr),
        }
    }
}

/// Joins the two arms of an `if`: a pending write stays covered only if both arms emitted for it,
/// while taint and aliases come from whichever arms can continue past the `if`. Emits recorded
/// inside either arm are dropped rather than carried past the merge: `correlate_pending` already
/// resolved them against that arm's own writes before this runs, and code after the `if` executes
/// whichever branch ran (or neither), so an emit conditional on one arm must not retroactively
/// satisfy a write reachable only outside it.
fn merge_branches(
    base: State,
    then_state: State,
    else_state: State,
    then_exits: bool,
    else_exits: bool,
) -> State {
    let emits = base.emits.clone();
    let mut writes = base.writes;
    for (i, write) in writes.iter_mut().enumerate() {
        write.evented = then_state.writes[i].evented && else_state.writes[i].evented;
    }
    let n = writes.len();
    writes.extend_from_slice(&then_state.writes[n..]);
    writes.extend_from_slice(&else_state.writes[n..]);

    let (taint, storage_aliases) = match (then_exits, else_exits) {
        (true, true) => (base.taint, base.storage_aliases),
        (true, false) => (else_state.taint, else_state.storage_aliases),
        (false, true) => (then_state.taint, then_state.storage_aliases),
        (false, false) => {
            let mut taint = then_state.taint;
            for (var_id, sources) in else_state.taint {
                taint.entry(var_id).or_default().extend(sources);
            }
            let storage_aliases = then_state
                .storage_aliases
                .into_iter()
                .filter(|(alias, root)| else_state.storage_aliases.get(alias) == Some(root))
                .collect();
            (taint, storage_aliases)
        }
    };
    State { taint, storage_aliases, writes, emits }
}

/// Joins mutually exclusive try/catch clauses. Pre-existing writes need an event in every
/// clause, including exiting clauses: a `return` preserves writes, unlike a `revert`.
/// Taint and aliases only merge from continuing clauses; clause-local emits are discarded.
fn merge_try_clauses(base: State, clause_states: Vec<State>, continues: Vec<bool>) -> State {
    let n = base.writes.len();
    let mut writes = base.writes;
    for (i, write) in writes.iter_mut().enumerate() {
        write.evented = clause_states.iter().all(|state| state.writes[i].evented);
    }
    for state in &clause_states {
        writes.extend_from_slice(&state.writes[n..]);
    }

    let continuing = || clause_states.iter().zip(&continues).filter(|&(_, &c)| c).map(|(s, _)| s);

    let (taint, storage_aliases) = match continuing().next() {
        None => (base.taint, base.storage_aliases),
        Some(first) => {
            let mut taint = HashMap::new();
            for state in continuing() {
                for (&var_id, sources) in &state.taint {
                    taint
                        .entry(var_id)
                        .or_insert_with(Sources::new)
                        .extend(sources.iter().copied());
                }
            }
            let mut storage_aliases = first.storage_aliases.clone();
            for state in continuing().skip(1) {
                storage_aliases
                    .retain(|alias, root| state.storage_aliases.get(alias) == Some(root));
            }
            (taint, storage_aliases)
        }
    };

    State { taint, storage_aliases, writes, emits: base.emits }
}

fn emitted_event_id(gcx: Gcx<'_>, expr: &Expr<'_>) -> Option<EventId> {
    let ExprKind::Call(callee, ..) = &expr.peel_parens().kind else { return None };
    match referenced_item(gcx, callee)? {
        ItemId::Event(event_id) => Some(event_id),
        _ => None,
    }
}

/// Whether the event name or one of its parameter names mentions the state variable: its
/// normalized name, its singular form, or a role keyword it contains.
fn event_mentions_state_var(gcx: Gcx<'_>, event_id: EventId, var_id: VariableId) -> bool {
    let Some(var_name) = gcx.hir.variable(var_id).name else { return false };
    let var_name = normalize(var_name.as_str());
    let mut keywords = vec![var_name.as_str()];
    keywords.extend(var_name.strip_suffix('s').filter(|singular| !singular.is_empty()));
    let roles = ["owner", "admin", "guardian", "manager", "role"];
    keywords.extend(roles.into_iter().filter(|role| var_name.contains(role)));

    let event = gcx.hir.event(event_id);
    let param_names = event.parameters.iter().filter_map(|&p| gcx.hir.variable(p).name);
    iter::once(event.name).chain(param_names).any(|name| {
        let name = normalize(name.as_str());
        keywords.iter().any(|keyword| !keyword.is_empty() && name.contains(keyword))
    })
}

fn normalize(name: &str) -> String {
    name.chars().filter(char::is_ascii_alphanumeric).map(|c| c.to_ascii_lowercase()).collect()
}

fn correlate_pending(gcx: Gcx<'_>, state: &mut State) {
    for (event_id, event_sources) in &state.emits {
        for write in &mut state.writes {
            if !write.evented
                && (write.fixed_clear || !write.sources.is_disjoint(event_sources))
                && event_mentions_state_var(gcx, *event_id, write.var_id)
            {
                write.evented = true;
            }
        }
    }
}
