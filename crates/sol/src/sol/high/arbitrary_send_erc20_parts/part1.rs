// Copied from C2 (THIRD_PARTY_NOTICES.md) at 4be7c860532e: Part 1 of crates/lint/src/sol/high/arbitrary_send_erc20.rs
// Copyright the C2 contributors.
// SPDX-License-Identifier: MIT OR Apache-2.0
impl<'gcx> Analyzer<'gcx> {
    fn new(gcx: Gcx<'gcx>) -> Self {
        Self {
            gcx,
            state: State::default(),
            loop_exits: Vec::new(),
            loop_repayment_floors: Vec::new(),
            written: HashSet::new(),
            hits: Vec::new(),
        }
    }

    /// Seeds facts about `immutable`/`constant` state of `cid` from declaration initializers and
    /// the constructor body.
    fn seed_immutable_facts(&mut self, cid: ContractId) {
        for v in self.gcx.hir.contract(cid).variables() {
            let var = self.gcx.hir.variable(v);
            if (var.is_immutable() || var.is_constant())
                && let Some(init) = var.initializer
            {
                if self.is_safe(init) {
                    self.state.safe_vars.insert(v);
                }
                if self.is_self_expr(init) {
                    self.state.self_vars.insert(v);
                }
            }
        }
        if let Some(ctor) = self.gcx.hir.contract(cid).ctor
            && let Some(body) = self.gcx.hir.function(ctor).body
        {
            let mut a = Self::new(self.gcx);
            a.visit_stmts(body.stmts);
            let is_state = |v: &&VariableId| self.gcx.hir.variable(**v).kind.is_state();
            self.state.safe_vars.extend(a.state.safe_vars.iter().filter(is_state));
            self.state.self_vars.extend(a.state.self_vars.iter().filter(is_state));
        }
    }

    /// Seeds parameters of an internal function or modifier that every invocation site in the
    /// compilation unit passes a safe argument for.
    fn seed_callsite_facts(&mut self, func: &'gcx hir::Function<'gcx>) {
        if !is_internal_only(func) {
            return;
        }
        let index = callsite_index(self.gcx);
        let Some((fid, _)) =
            self.gcx.hir.functions_enumerated().find(|(_, f)| std::ptr::eq(*f, func))
        else {
            return;
        };
        let Some(Some(facts)) = index.get(&fid) else { return };
        for (&param, &(safe, is_self)) in func.parameters.iter().zip(facts) {
            if safe {
                self.state.safe_vars.insert(param);
            }
            if is_self {
                self.state.self_vars.insert(param);
            }
        }
    }

    /// Hoists `require(param == msg.sender | address(this))` guards from the prefix of modifier
    /// `m` onto the caller's argument variables.
    fn hoist_modifier_facts(&mut self, m: &'gcx Modifier<'gcx>) {
        let Some(fid) = m.id.as_function() else { return };
        let Some(prefix) = modifier_prefix(&self.gcx.hir, fid) else { return };
        let modifier = self.gcx.hir.function(fid);
        let mut a = Self::new(self.gcx);
        for stmt in prefix {
            a.stmt(stmt);
        }
        for &param in modifier.parameters {
            // A fact about a rewritten parameter says nothing about the caller's variable.
            if !a.written.contains(&param)
                && let Some(caller) = arg_for_param(self.gcx, fid, param, &m.args)
                    .and_then(|expr| underlying_var(self.gcx, expr))
                && self.is_safe_target(caller)
            {
                if a.state.safe_vars.contains(&param) {
                    self.state.safe_vars.insert(caller);
                }
                if a.state.self_vars.contains(&param) {
                    self.state.self_vars.insert(caller);
                }
            }
        }
    }

    /// `msg.sender`, `address(this)` or a tracked-safe variable.
    fn is_safe(&self, expr: &Expr<'_>) -> bool {
        origin_matches(self.gcx, expr, HELPER_DEPTH, &self.state.safe_vars, |gcx, e| {
            is_msg_sender(gcx, e) || is_address_self(gcx, e)
        })
    }

    /// `address(this)` or a tracked self alias.
    fn is_self_expr(&self, expr: &Expr<'_>) -> bool {
        origin_matches(self.gcx, expr, HELPER_DEPTH, &self.state.self_vars, is_address_self)
    }

    fn is_safe_target(&self, v: VariableId) -> bool {
        let var = self.gcx.hir.variable(v);
        !var.kind.is_state() || var.is_immutable() || var.is_constant()
    }

    /// Follows the alias chain to its root; bounded to guard against cycles.
    fn canonical(&self, v: VariableId) -> VariableId {
        let mut cur = v;
        for _ in 0..8 {
            match self.state.aliases.get(&cur) {
                Some(next) if *next != cur => cur = *next,
                _ => break,
            }
        }
        cur
    }

    fn canonical_key(&self, key: TokenKey) -> TokenKey {
        match key {
            TokenKey::Var(v) => TokenKey::Var(self.canonical(v)),
            TokenKey::Field(v, name) => TokenKey::Field(self.canonical(v), name),
        }
    }

    /// Drops every fact about `v`.
    fn invalidate(&mut self, v: VariableId) {
        let s = &mut self.state;
        s.safe_vars.remove(&v);
        s.self_vars.remove(&v);
        s.aliases.retain(|k, dst| *k != v && *dst != v);
        s.sum_of.retain(|k, (a, b)| *k != v && *a != v && *b != v);
        s.permits.retain(|p| !p.token.touches(v) && p.owner != v);
        s.repayments.retain(|r, _| ![r.receiver, r.token, r.amount, r.fee].contains(&v));
        // Deliberately NOT purged here: `loop_repayment_floors` is shared, mutate-in-place
        // analyzer state, not part of `State` - unlike everything above, it isn't snapshotted
        // and restored around `if`/`try` branches. Purging a floor entry here would leak across
        // sibling branches (e.g. a `then` that reassigns `v` would permanently drop the floor
        // before the `else` branch, sharing the same loop, is ever analyzed), turning a real
        // repeated-pull vulnerability into a false negative. Reassigning a repayment's own key
        // variable mid-loop and re-minting is a rare enough shape that the resulting false
        // positive (see `badFlashLoanReassignThenRemintInLoop`) is the safer trade-off.
    }

    fn eval_rhs(&self, rhs: Option<&Expr<'_>>) -> Rhs {
        let Some(rhs) = rhs else { return Rhs::default() };
        Rhs {
            safe: self.is_safe(rhs),
            is_self: self.is_self_expr(rhs),
            alias: underlying_var(self.gcx, rhs).map(|v| self.canonical(v)),
            sum: sum_operands(self.gcx, rhs),
        }
    }

    fn assign_var(&mut self, target: VariableId, rhs: Rhs) {
        self.written.insert(target);
        self.invalidate(target);
        if !self.is_safe_target(target) {
            return;
        }
        if rhs.safe {
            self.state.safe_vars.insert(target);
        }
        if rhs.is_self {
            self.state.self_vars.insert(target);
        }
        if let Some(alias) = rhs.alias
            && alias != target
        {
            self.state.aliases.insert(target, alias);
        }
        if let Some(sum) = rhs.sum {
            self.state.sum_of.insert(target, sum);
        }
    }

    /// Handles single and tuple LHS; `rhs == None` is an unknown value (`delete`).
    fn assign_lhs(&mut self, lhs: &Expr<'_>, rhs: Option<&Expr<'_>>) {
        // Writing `cfg.token` drops permits keyed on that field.
        if let ExprKind::Member(base, ident) = &lhs.peel_parens().kind
            && let Some(base) = underlying_var(self.gcx, base)
        {
            let key = TokenKey::Field(self.canonical(base), ident.name);
            self.state.permits.retain(|p| p.token != key);
        }
        if let Some(elems) = tuple_elems(lhs) {
            let rhs = rhs.and_then(tuple_elems);
            // Evaluate every slot before writing any, so `(x, y) = (y, x)` stays consistent.
            let slots: Vec<_> = elems
                .iter()
                .enumerate()
                .map(|(i, l)| (*l, self.eval_rhs(rhs.and_then(|r| r.get(i).copied().flatten()))))
                .collect();
            for (lhs, rhs) in slots {
                if let Some(v) = lhs.and_then(|expr| underlying_var(self.gcx, expr)) {
                    self.assign_var(v, rhs);
                }
            }
        } else if let Some(v) = underlying_var(self.gcx, lhs) {
            let rhs = self.eval_rhs(rhs);
            self.assign_var(v, rhs);
        }
    }

    /// Records variables proven safe by `pred` (`!pred` when `negate`).
    fn add_facts(&mut self, pred: &Expr<'_>, negate: bool) {
        match &pred.peel_parens().kind {
            ExprKind::Binary(lhs, op, rhs) => {
                let (eq, and, or) = if negate {
                    (BinOpKind::Ne, BinOpKind::Or, BinOpKind::And)
                } else {
                    (BinOpKind::Eq, BinOpKind::And, BinOpKind::Or)
                };
                if op.kind == and {
                    self.add_facts(lhs, negate);
                    self.add_facts(rhs, negate);
                } else if op.kind == or {
                    // Only facts established by both disjuncts hold.
                    let before = self.state.clone();
                    self.add_facts(lhs, negate);
                    let after_lhs = std::mem::replace(&mut self.state, before);
                    self.add_facts(rhs, negate);
                    self.state = after_lhs.meet(&self.state);
                } else if op.kind == eq {
                    for (a, b) in [(lhs, rhs), (rhs, lhs)] {
                        if let Some(v) = underlying_var(self.gcx, b)
                            && self.is_safe_target(v)
                        {
                            if self.is_safe(a) {
                                self.state.safe_vars.insert(v);
                            }
                            if self.is_self_expr(a) {
                                self.state.self_vars.insert(v);
                            }
                        }
                    }
                }
            }
            ExprKind::Unary(op, inner) if op.kind == UnOpKind::Not => {
                self.add_facts(inner, !negate);
            }
            _ => {}
        }
    }

    /// EIP-2612 `token.permit(owner, <self>, ...)` or the OpenZeppelin-style wrapper
    /// `Lib.safePermit(token, owner, <self>, ...)`.
    fn match_permit_call(&self, expr: &Expr<'gcx>) -> Option<PermitRecord> {
        let ExprKind::Call(callee, ..) = &expr.kind else { return None };
        let ExprKind::Member(recv, ident) = &callee.peel_parens().kind else { return None };
        let (token, owner, spender) = match ident.name.as_str() {
            "permit" => {
                let a = canonical_args(self.gcx, expr, 7)?;
                (*recv, a[0], a[1])
            }
            "safePermit"
                if receiver_contract_id(self.gcx, recv).is_some_and(|cid| {
                    self.gcx.hir.contract(cid).kind == ContractKind::Library
                }) =>
            {
                let a = canonical_args(self.gcx, expr, 8)?;
                (a[0], a[1], a[2])
            }
            _ => return None,
        };
        if !self.is_self_expr(spender) {
            return None;
        }
        Some(PermitRecord {
            token: self.canonical_key(token_key(self.gcx, token)?),
            owner: self.canonical(underlying_var(self.gcx, owner)?),
        })
    }

    fn permit_covers(&self, sink: &Sink<'_>) -> bool {
        let (Some(token), Some(owner)) = (sink.token, underlying_var(self.gcx, sink.from)) else {
            return false;
        };
        self.state.permits.contains(&PermitRecord {
            token: self.canonical_key(token),
            owner: self.canonical(owner),
        })
    }

    /// `expr` is `amount + fee` (either order), or a local bound to that sum.
    fn amount_matches(&self, expr: &Expr<'_>, amount: VariableId, fee: VariableId) -> bool {
        let sum = sum_operands(self.gcx, expr).or_else(|| {
            underlying_var(self.gcx, expr).and_then(|v| self.state.sum_of.get(&v).copied())
        });
        matches!(sum, Some(pair) if pair == (amount, fee) || pair == (fee, amount))
    }

    /// Consumes one pending repayment matched by a sink pulling `amount + fee` from the flash-loan
    /// receiver back to `address(this)`.
    fn consume_repayment(&mut self, sink: &Sink<'_>) -> bool {
        let (Some(from), Some(TokenKey::Var(token))) =
            (underlying_var(self.gcx, sink.from), sink.token)
        else {
            return false;
        };
        if !self.is_self_expr(sink.to) {
            return false;
        }
        let candidates: Vec<PendingRepayment> = self
            .state
            .repayments
            .keys()
            .copied()
            .filter(|r| {
                r.receiver == from
                    && r.token == token
                    && self.amount_matches(sink.amount, r.amount, r.fee)
            })
            .collect();
        // `amount + fee` and `fee + amount` both match, so an outer (pre-loop) repayment and an
        // in-loop fresh one can both structurally match the same sink. Prefer one this loop
        // hasn't already spent its entry-floor allowance on, rather than an arbitrary HashMap
        // iteration order picking the stale one and rejecting a genuinely fresh license.
        let floor = self.loop_repayment_floors.last();
        let is_fresh = |r: &PendingRepayment, repayments: &HashMap<PendingRepayment, u32>| {
            let count = repayments.get(r).copied().unwrap_or(0);
            let floor = floor.and_then(|f| f.get(r)).copied().unwrap_or(0);
            count > floor
        };
        let Some(rep) = candidates.into_iter().find(|r| is_fresh(r, &self.state.repayments)) else {
            return false;
        };
        match self.state.repayments.get_mut(&rep) {
            Some(count) if *count > 1 => *count -= 1,
            _ => {
                self.state.repayments.remove(&rep);
            }
        }
        true
    }

    /// Visits `stmts` up to the first that cannot fall through; returns whether the end is
    /// reachable.
    fn visit_stmts(&mut self, stmts: &'gcx [Stmt<'gcx>]) -> bool {
        stmts.iter().all(|s| self.stmt(s))
    }
}
