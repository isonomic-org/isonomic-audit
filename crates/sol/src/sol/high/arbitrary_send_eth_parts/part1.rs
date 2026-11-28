// Copied from C2 (THIRD_PARTY_NOTICES.md) at 4be7c860532e: Part 1 of crates/lint/src/sol/high/arbitrary_send_eth.rs
// Copyright the C2 contributors.
// SPDX-License-Identifier: MIT OR Apache-2.0
impl<'gcx> CallerGuards<'gcx> {
    fn new(gcx: Gcx<'gcx>) -> Self {
        Self {
            gcx,
            alias_cache: HelperAnalysisCache::new(DEFAULT_HELPER_ANALYSIS_CACHE_LIMIT),
            stack: Vec::new(),
        }
    }

    /// True when modifier `m` reverts unless `msg.sender` is a trusted principal.
    fn modifier_restricts(&mut self, m: &Modifier<'_>) -> bool {
        let ItemId::Function(fid) = m.id else { return false };
        modifier_prefix(&self.gcx.hir, fid)
            .is_some_and(|prefix| prefix.into_iter().any(|s| self.stmt_restricts(s)))
    }

    fn stmt_restricts(&mut self, stmt: &'gcx Stmt<'gcx>) -> bool {
        match &stmt.kind {
            StmtKind::Expr(e) => self.expr_restricts(e),
            StmtKind::Block(b) | StmtKind::UncheckedBlock(b) => {
                b.stmts.iter().any(|s| self.stmt_restricts(s))
            }
            StmtKind::If(cond, then, else_) => {
                let then_exits = branch_always_exits(self.gcx, then);
                let else_exits = else_.is_some_and(|e| branch_always_exits(self.gcx, e));
                // `if (!guard) revert;` restricts by itself; otherwise every non-exiting branch
                // must restrict.
                (then_exits != else_exits && self.cond_restricts(cond, else_exits))
                    || ((then_exits || self.stmt_restricts(then))
                        && (else_exits || else_.is_some_and(|e| self.stmt_restricts(e))))
            }
            _ => false,
        }
    }

    /// `require(guard)` / `assert(guard)`, or a call to an internal helper whose body restricts
    /// the caller and cannot `return` early.
    fn expr_restricts(&mut self, expr: &'gcx Expr<'gcx>) -> bool {
        let ExprKind::Call(callee, args) = &expr.peel_parens().kind else { return false };
        if is_require_or_assert(self.gcx, callee) {
            return args.exprs().next().is_some_and(|c| self.cond_restricts(c, true));
        }
        self.gcx
            .resolved_function(callee)
            .filter(|_| matches!(callee.peel_parens().kind, ExprKind::Ident(_)))
            .is_some_and(|fid| {
                if self.stack.contains(&fid) {
                    return false;
                }
                let Some(body) = self.gcx.hir.function(fid).body else { return false };
                // A trailing bare `return;` is a normal exit and cannot bypass an earlier guard.
                let mut stmts = body.stmts;
                while let [rest @ .., last] = stmts
                    && matches!(last.kind, StmtKind::Return(None))
                {
                    stmts = rest;
                }
                if stmts.iter().any(stmt_contains_return) {
                    return false;
                }
                self.stack.push(fid);
                let restricts = stmts.iter().any(|s| self.stmt_restricts(s));
                self.stack.pop();
                restricts
            })
    }

    /// True when `cond` (holding iff `holds`) entails `msg.sender == <trusted>` on every path.
    fn cond_restricts(&mut self, cond: &'gcx Expr<'gcx>, holds: bool) -> bool {
        match &cond.peel_parens().kind {
            ExprKind::Binary(lhs, op, rhs) => {
                let (eq, any, all) = if holds {
                    (BinOpKind::Eq, BinOpKind::And, BinOpKind::Or)
                } else {
                    (BinOpKind::Ne, BinOpKind::Or, BinOpKind::And)
                };
                if op.kind == any {
                    self.cond_restricts(lhs, holds) || self.cond_restricts(rhs, holds)
                } else if op.kind == all {
                    self.cond_restricts(lhs, holds) && self.cond_restricts(rhs, holds)
                } else if op.kind == eq {
                    [(lhs, rhs), (rhs, lhs)].into_iter().any(|(a, b)| {
                        is_msg_sender_like(self.gcx, a, HELPER_DEPTH)
                            && self.is_trusted_principal(b, HELPER_DEPTH)
                    })
                } else {
                    false
                }
            }
            ExprKind::Unary(op, inner) if op.kind == UnOpKind::Not => {
                self.cond_restricts(inner, !holds)
            }
            _ => false,
        }
    }

    /// Conservatively recognises deploy-time-fixed caller principals: address/zero literals and
    /// state (or statically indexed state) that cannot alias `address(this)`, possibly behind a
    /// no-arg getter. Parameters, locals, `msg.sender`, `tx.origin` and `this` are rejected.
    fn is_trusted_principal(&mut self, expr: &'gcx Expr<'gcx>, depth: u8) -> bool {
        let expr = peel_casts(self.gcx, expr);
        match &expr.kind {
            ExprKind::Lit(_) => is_trusted_literal(expr),
            ExprKind::Ident(_) => self.gcx.resolved_variable(expr).is_some_and(|v| {
                self.gcx.hir.variable(v).kind.is_state()
                    && !self.state_var_aliases_self(v, SELF_ALIAS_DEPTH)
            }),
            ExprKind::Member(base, _) => self.is_trusted_principal(base, depth),
            ExprKind::Index(base, idx) => {
                self.is_trusted_principal(base, depth)
                    && idx.is_none_or(|i| index_is_static(self.gcx, i))
            }
            ExprKind::Call(callee, args) => {
                depth > 0
                    && args.exprs().next().is_none()
                    && callee_no_arg_returns(self.gcx, callee, |e| {
                        self.is_trusted_principal(e, depth - 1)
                    })
            }
            _ => false,
        }
    }

    /// True when state variable `v` may hold `address(this)`: through its initializer or an
    /// assignment in any function of its contract or a derived contract.
    fn state_var_aliases_self(&mut self, v: VariableId, depth: u8) -> bool {
        let var = self.gcx.hir.variable(v);
        if depth == 0 || !var.kind.is_state() {
            return false;
        }
        let key = (v, depth);
        if let Some(cached) = self.alias_cache.get(&key) {
            return *cached;
        }
        if self.alias_cache.is_in_progress(&key) {
            return false;
        }
        self.alias_cache.start(key);
        let aliases = var
            .initializer
            .is_some_and(|init| self.rhs_carries_self(var, init, depth - 1, &HashSet::new()))
            || var.contract.is_some_and(|cid| {
                self.gcx.hir.contracts_enumerated().any(|(c, contract)| {
                    (c == cid || contract.linearized_bases.contains(&cid))
                        && self.contract_assigns_self(c, v, depth - 1)
                })
            });
        self.alias_cache.finish(key, aliases);
        aliases
    }

    /// Whether assigning `rhs` to `target` may plant `address(this)` in it: an address-typed
    /// target must receive `address(this)` itself, an aggregate may embed it anywhere.
    fn rhs_carries_self(
        &mut self,
        target: &Variable<'_>,
        rhs: &'gcx Expr<'gcx>,
        depth: u8,
        locals: &HashSet<VariableId>,
    ) -> bool {
        if var_is_address_like(target) {
            self.expr_resolves_to_self(rhs, depth)
                || lhs_root_var(self.gcx, rhs).is_some_and(|v| locals.contains(&v))
        } else {
            self.expr_may_contain_self(rhs, depth, locals)
        }
    }

    /// True when `expr` may embed `address(this)` (or a local carrying it) anywhere.
    fn expr_may_contain_self(
        &mut self,
        expr: &'gcx Expr<'gcx>,
        depth: u8,
        locals: &HashSet<VariableId>,
    ) -> bool {
        if self.expr_resolves_to_self(expr, depth)
            || lhs_root_var(self.gcx, expr).is_some_and(|v| locals.contains(&v))
        {
            return true;
        }
        if depth == 0 {
            return false;
        }
        let children: Vec<&'gcx Expr<'gcx>> = match &peel_casts(self.gcx, expr).kind {
            ExprKind::Call(_, args) => args.exprs().collect(),
            ExprKind::Ternary(_, t, f) => vec![t, f],
            ExprKind::Tuple(elems) => elems.iter().copied().flatten().collect(),
            ExprKind::Array(elems) => elems.iter().collect(),
            _ => Vec::new(),
        };
        children.into_iter().any(|e| self.expr_may_contain_self(e, depth - 1, locals))
    }

    /// True when `expr` may evaluate to `address(this)`.
    fn expr_resolves_to_self(&mut self, expr: &'gcx Expr<'gcx>, depth: u8) -> bool {
        let expr = peel_casts(self.gcx, expr);
        if is_address_self(self.gcx, expr) {
            return true;
        }
        if depth == 0 {
            return false;
        }
        match &expr.kind {
            ExprKind::Ident(_) | ExprKind::Member(..) | ExprKind::Index(..) => {
                lhs_root_var(self.gcx, expr).is_some_and(|v| self.state_var_aliases_self(v, depth))
            }
            ExprKind::Call(callee, args) if args.exprs().next().is_none() => {
                self.gcx.resolved_function(callee).is_some_and(|fid| {
                    function_no_arg_returns(self.gcx, fid, &mut |e| {
                        self.expr_resolves_to_self(e, depth - 1)
                    })
                })
            }
            ExprKind::Call(callee, args) => identity_helper_arg(self.gcx, callee, args)
                .is_some_and(|a| self.expr_resolves_to_self(a, depth - 1)),
            ExprKind::Ternary(_, t, f) => {
                self.expr_resolves_to_self(t, depth - 1) || self.expr_resolves_to_self(f, depth - 1)
            }
            ExprKind::Assign(_, _, rhs) => self.expr_resolves_to_self(rhs, depth - 1),
            _ => false,
        }
    }

    /// Scans every function of `cid` for an assignment that may plant `address(this)` in `v`.
    fn contract_assigns_self(&mut self, cid: ContractId, v: VariableId, depth: u8) -> bool {
        self.gcx.hir.contract(cid).all_functions().any(|fid| {
            let mut scan = SelfAssignScan {
                guards: &mut *self,
                target: v,
                depth,
                found: false,
                stack: Vec::new(),
                locals: HashSet::new(),
            };
            scan.scan_function(fid, None);
            scan.found
        })
    }
}

/// Scans one function, its modifiers / base constructors and inlined internal helpers for an
/// assignment that may plant `address(this)` into `target`.
struct SelfAssignScan<'a, 'gcx> {
    guards: &'a mut CallerGuards<'gcx>,
    target: VariableId,
    depth: u8,
    found: bool,
    stack: Vec<FunctionId>,
    /// Locals that may (path-insensitively) carry `address(this)`.
    locals: HashSet<VariableId>,
}

impl<'gcx> SelfAssignScan<'_, 'gcx> {
    fn may_contain_self(&mut self, expr: &'gcx Expr<'gcx>) -> bool {
        self.guards.expr_may_contain_self(expr, self.depth, &self.locals)
    }

    fn note_local(&mut self, v: VariableId, rhs: &'gcx Expr<'gcx>) {
        if !self.guards.gcx.hir.variable(v).kind.is_state() && self.may_contain_self(rhs) {
            self.locals.insert(v);
        }
    }

    fn assign(&mut self, lhs: &'gcx Expr<'gcx>, rhs: &'gcx Expr<'gcx>) {
        if let Some(elems) = tuple_elems(lhs) {
            let rhs = tuple_elems(rhs);
            for (i, lhs) in elems.iter().enumerate() {
                if let Some(lhs) = lhs
                    && let Some(rhs) = rhs.and_then(|r| r.get(i).copied().flatten())
                {
                    self.assign(lhs, rhs);
                }
            }
        } else if let Some(v) = lhs_root_var(self.guards.gcx, lhs) {
            if v == self.target {
                let var = self.guards.gcx.hir.variable(v);
                self.found |= self.guards.rhs_carries_self(var, rhs, self.depth, &self.locals);
            } else {
                self.note_local(v, rhs);
            }
        }
    }

    /// Scans `fid`, seeding its parameters from `args` when given.
    fn scan_function(&mut self, fid: FunctionId, args: Option<&'gcx CallArgs<'gcx>>) {
        if self.found || self.stack.len() >= HELPER_CALL_DEPTH || self.stack.contains(&fid) {
            return;
        }
        let f = self.guards.gcx.hir.function(fid);
        let Some(body) = f.body else { return };
        let saved = self.locals.clone();
        for &param in f.parameters {
            if let Some(arg) =
                args.and_then(|args| arg_for_param(self.guards.gcx, fid, param, args))
                && self.may_contain_self(arg)
            {
                self.locals.insert(param);
            }
        }
        self.stack.push(fid);
        for m in f.modifiers {
            if let Some(invoked) = invoked_function(&self.guards.gcx.hir, m) {
                self.scan_function(invoked, Some(&m.args));
            }
        }
        for stmt in body.stmts {
            let _ = self.visit_stmt(stmt);
        }
        self.stack.pop();
        self.locals = saved;
    }
}

impl<'gcx> Visit<'gcx> for SelfAssignScan<'_, 'gcx> {
    type BreakValue = Never;

    fn hir(&self) -> &'gcx Hir<'gcx> {
        &self.guards.gcx.hir
    }

    fn visit_stmt(&mut self, stmt: &'gcx Stmt<'gcx>) -> ControlFlow<Never> {
        if self.found {
            return ControlFlow::Continue(());
        }
        match &stmt.kind {
            StmtKind::DeclSingle(vid) => {
                if let Some(init) = self.guards.gcx.hir.variable(*vid).initializer {
                    self.note_local(*vid, init);
                }
            }
            StmtKind::DeclMulti(vars, init) => {
                for (vid, rhs) in vars.iter().zip(tuple_elems(init).into_iter().flatten()) {
                    if let (Some(vid), Some(rhs)) = (vid, rhs) {
                        self.note_local(*vid, rhs);
                    }
                }
            }
            _ => {}
        }
        self.walk_stmt(stmt)
    }

    fn visit_expr(&mut self, expr: &'gcx Expr<'gcx>) -> ControlFlow<Never> {
        if self.found {
            return ControlFlow::Continue(());
        }
        match &expr.peel_parens().kind {
            ExprKind::Assign(lhs, _, rhs) => self.assign(lhs, rhs),
            ExprKind::Call(callee, args) => match &callee.peel_parens().kind {
                // `target.push(<self>)` on an array / bytes state variable.
                ExprKind::Member(recv, member) => {
                    if member.name.as_str() == "push"
                        && lhs_root_var(self.guards.gcx, recv) == Some(self.target)
                        && expr_is_array_or_bytes(self.guards.gcx, recv)
                        && args.exprs().any(|a| self.may_contain_self(a))
                    {
                        self.found = true;
                    }
                }
                _ => {
                    if let Some(fid) = self.guards.gcx.resolved_function(callee) {
                        self.scan_function(fid, Some(args));
                    }
                }
            },
            _ => {}
        }
        self.walk_expr(expr)
    }
}

/// The function invoked by a modifier or base-constructor invocation.
fn invoked_function(hir: &Hir<'_>, m: &Modifier<'_>) -> Option<FunctionId> {
    match m.id {
        ItemId::Function(fid) => Some(fid),
        ItemId::Contract(cid) => hir.contract(cid).ctor,
        _ => None,
    }
}

/// Argument returned verbatim (modulo casts) by an identity helper call `id(x)` / `Lib.id(x)`.
fn identity_helper_arg<'gcx>(
    gcx: Gcx<'gcx>,
    callee: &'gcx Expr<'gcx>,
    args: &'gcx CallArgs<'gcx>,
) -> Option<&'gcx Expr<'gcx>> {
    gcx.resolved_function(callee).and_then(|fid| {
        let f = gcx.hir.function(fid);
        let [stmt] = f.body?.stmts else { return None };
        let StmtKind::Return(Some(ret)) = &stmt.kind else { return None };
        let param = underlying_var(gcx, peel_casts(gcx, ret))?;
        (f.parameters.len() == args.len() && f.returns.len() == 1 && f.parameters.contains(&param))
            .then(|| arg_for_param(gcx, fid, param, args))
            .flatten()
    })
}

/// Variable at the root of an lvalue, through member / index accesses and address casts.
fn lhs_root_var(gcx: Gcx<'_>, lhs: &Expr<'_>) -> Option<VariableId> {
    match &lhs.peel_parens().kind {
        ExprKind::Member(base, _) | ExprKind::Index(base, _) | ExprKind::Payable(base) => {
            lhs_root_var(gcx, base)
        }
        ExprKind::Call(callee, args) if is_address_like_cast(gcx, callee) => {
            args.exprs().next().and_then(|expr| lhs_root_var(gcx, expr))
        }
        _ => underlying_var(gcx, lhs),
    }
}

/// True when an index expression only depends on literals and state: no locals, parameters,
/// builtins (`msg.sender`) or non-cast calls.
fn index_is_static(gcx: Gcx<'_>, expr: &Expr<'_>) -> bool {
    expr.visit(&mut |e| match &e.kind {
        ExprKind::Lit(_)
        | ExprKind::Type(_)
        | ExprKind::Payable(_)
        | ExprKind::Unary(..)
        | ExprKind::Binary(..)
        | ExprKind::Member(..)
        | ExprKind::Index(..)
        | ExprKind::Ternary(..)
        | ExprKind::Tuple([Some(_)]) => ControlFlow::Continue(()),
        ExprKind::Ident(_)
            if gcx.resolved_expr(e).is_some_and(|res| match res {
                Res::Item(ItemId::Variable(v)) => gcx.hir.variable(v).kind.is_state(),
                Res::Builtin(_) => false,
                _ => true,
            }) =>
        {
            ControlFlow::Continue(())
        }
        ExprKind::Call(callee, ..)
            if matches!(callee.peel_parens().kind, ExprKind::Type(_))
                || is_contract_cast(gcx, callee) =>
        {
            ControlFlow::Continue(())
        }
        _ => ControlFlow::Break(()),
    })
    .is_continue()
}

/// True when any statement of a helper body is a `return` (bare or valued).
fn stmt_contains_return(stmt: &Stmt<'_>) -> bool {
    match &stmt.kind {
        StmtKind::Return(_) => true,
        StmtKind::Block(b) | StmtKind::UncheckedBlock(b) => {
            b.stmts.iter().any(stmt_contains_return)
        }
        StmtKind::Loop(b, source) => loop_stmts(*b, *source).any(stmt_contains_return),
        StmtKind::If(_, t, e) => {
            stmt_contains_return(t) || e.is_some_and(|e| stmt_contains_return(e))
        }
        StmtKind::Try(t) => {
            t.clauses.iter().any(|c| c.block.stmts.iter().any(stmt_contains_return))
        }
        _ => false,
    }
}

/// `msg.sender` modulo parens, casts, `payable(..)` and no-arg helpers such as `_msgSender()`.
fn is_msg_sender_like<'gcx>(gcx: Gcx<'gcx>, expr: &'gcx Expr<'gcx>, depth: u8) -> bool {
    let expr = peel_casts(gcx, expr);
    is_msg_sender(gcx, expr)
        || matches!(&expr.kind, ExprKind::Call(callee, args)
            if depth > 0
                && args.exprs().next().is_none()
                && callee_no_arg_returns(gcx, callee, |e| is_msg_sender_like(gcx, e, depth - 1)))
}
