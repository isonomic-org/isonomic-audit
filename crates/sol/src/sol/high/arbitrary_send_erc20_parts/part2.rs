// Copied from C2 (THIRD_PARTY_NOTICES.md) at 4be7c860532e: Part 2 of crates/lint/src/sol/high/arbitrary_send_erc20.rs
// Copyright the C2 contributors.
// SPDX-License-Identifier: MIT OR Apache-2.0
impl<'gcx> Analyzer<'gcx> {
    /// Visits `stmt`, returning whether control can fall through it.
    fn stmt(&mut self, stmt: &'gcx Stmt<'gcx>) -> bool {
        match &stmt.kind {
            StmtKind::Block(b) | StmtKind::UncheckedBlock(b) => return self.visit_stmts(b.stmts),
            StmtKind::Break | StmtKind::Continue => {
                let state = self.state.clone();
                if let Some(exits) = self.loop_exits.last_mut() {
                    exits.push(state);
                }
                return false;
            }
            StmtKind::If(cond, then, else_) => {
                let _ = self.visit_expr(cond);
                let before = self.state.clone();
                self.add_facts(cond, false);
                let then_falls = self.stmt(then);
                let after_then = std::mem::replace(&mut self.state, before);
                self.add_facts(cond, true);
                let else_falls = else_.is_none_or(|e| self.stmt(e));
                match (then_falls, else_falls) {
                    (true, true) => self.state = after_then.meet(&self.state),
                    (true, false) => self.state = after_then,
                    _ => {}
                }
                return then_falls || else_falls;
            }
            StmtKind::Loop(block, source) => {
                // Only facts holding on every exit survive. `for`/`while` bodies may not run at
                // all; `do-while` bodies run at least once.
                let baseline = (!matches!(source, LoopSource::DoWhile)).then(|| self.state.clone());
                self.loop_exits.push(baseline.into_iter().collect());
                // The body is walked as a single static pass, but a real loop may run it many
                // times. Record the repayment counts as they stand on entry so `consume_repayment`
                // can refuse to spend a repayment that was already pending beforehand - such a
                // license must not cover a sink the single-pass body walk merely happens to
                // contain, since at runtime that sink may re-execute every iteration against the
                // one license. A repayment minted (and consumed) inside this same body pass is
                // unaffected, since its count exceeds the floor recorded here; repayments the body
                // never touches at all pass through the eventual `meet` unchanged, so code after
                // the loop still sees them.
                //
                // This has no notion of a loop shape that provably runs its body at most once
                // (`do { .. } while (false)`, `while (cond) { ..; break; }`), so those flag a
                // pull they can't actually repeat. Accepted: a narrow false positive on an
                // otherwise-safe idiom, traded for never missing a real repeated-pull drain.
                self.loop_repayment_floors.push(self.state.repayments.clone());
                if self.visit_stmts(block.stmts)
                    && loop_update(*source).is_none_or(|update| self.stmt(update))
                {
                    let state = self.state.clone();
                    self.loop_exits.last_mut().expect("pushed above").push(state);
                }
                self.loop_repayment_floors.pop().expect("pushed above");
                let exits = self.loop_exits.pop().expect("pushed above");
                let falls = !exits.is_empty();
                if let Some(joined) = exits.into_iter().reduce(|a, b| a.meet(&b)) {
                    self.state = joined;
                }
                return falls;
            }
            StmtKind::Try(t) => {
                // Only the success clause sees the effects of the tried call.
                let before = self.state.clone();
                let _ = self.visit_expr(&t.expr);
                let after_call = self.state.clone();
                let mut joined = None::<State>;
                for (i, clause) in t.clauses.iter().enumerate() {
                    self.state = if i == 0 { after_call.clone() } else { before.clone() };
                    if self.visit_stmts(clause.block.stmts) {
                        joined = Some(
                            joined.map_or_else(|| self.state.clone(), |j| j.meet(&self.state)),
                        );
                    }
                }
                let falls = joined.is_some();
                self.state = joined.unwrap_or(after_call);
                return falls;
            }
            StmtKind::DeclSingle(vid) => {
                if let Some(init) = self.gcx.hir.variable(*vid).initializer {
                    let rhs = self.eval_rhs(Some(init));
                    self.assign_var(*vid, rhs);
                }
            }
            StmtKind::DeclMulti(vars, init) => {
                for (vid, rhs) in vars.iter().zip(tuple_elems(init).into_iter().flatten()) {
                    if let (Some(vid), Some(rhs)) = (vid, rhs) {
                        let rhs = self.eval_rhs(Some(rhs));
                        self.assign_var(*vid, rhs);
                    }
                }
            }
            _ => {}
        }
        let _ = self.walk_stmt(stmt);
        !branch_always_exits(self.gcx, stmt)
    }
}

impl<'gcx> Visit<'gcx> for Analyzer<'gcx> {
    type BreakValue = Never;

    fn hir(&self) -> &'gcx Hir<'gcx> {
        &self.gcx.hir
    }

    fn visit_stmt(&mut self, stmt: &'gcx Stmt<'gcx>) -> ControlFlow<Never> {
        self.stmt(stmt);
        ControlFlow::Continue(())
    }

    fn visit_expr(&mut self, expr: &'gcx Expr<'gcx>) -> ControlFlow<Never> {
        match &expr.kind {
            // `rhs` may not execute: its facts and writes survive only if they also hold without
            // it, while `lhs` facts flow into `rhs`. Sinks in `rhs` are still reported.
            ExprKind::Binary(lhs, op, rhs) if matches!(op.kind, BinOpKind::And | BinOpKind::Or) => {
                let _ = self.visit_expr(lhs);
                let skipped = self.state.clone();
                self.add_facts(lhs, op.kind == BinOpKind::Or);
                let _ = self.visit_expr(rhs);
                self.state = skipped.meet(&self.state);
            }
            ExprKind::Call(callee, args) if is_require_or_assert(self.gcx, callee) => {
                // Sinks inside the predicate run before the guard takes effect.
                let _ = self.walk_expr(expr);
                if let Some(cond) = args.exprs().next() {
                    self.add_facts(cond, false);
                }
            }
            ExprKind::Call(callee, ..) => {
                if let Some(rep) = match_flash_loan_call(self.gcx, expr) {
                    *self.state.repayments.entry(rep).or_insert(0) += 1;
                } else if let Some(permit) = self.match_permit_call(expr) {
                    self.state.permits.insert(permit);
                } else if let Some(sink) = match_sink(self.gcx, expr)
                    && !self.is_safe(sink.from)
                    && !self.consume_repayment(&sink)
                {
                    // A prior permit does not make the sink safe: a non-permit token with a
                    // fallback (e.g. WETH) silently accepts the permit.
                    let lint = if self.permit_covers(&sink) {
                        &ARBITRARY_SEND_ERC20_PERMIT
                    } else {
                        &ARBITRARY_SEND_ERC20
                    };
                    self.hits.push((expr.span, lint));
                }
                // Arguments are evaluated before the callee runs: walk them first, then drop facts
                // about state the callee writes.
                let _ = self.walk_expr(expr);
                if let Some(fid) = self.gcx.resolved_function(callee)
                    && matches!(callee.peel_parens().kind, ExprKind::Ident(_))
                {
                    for v in state_writes(self.gcx, fid) {
                        self.invalidate(v);
                    }
                }
            }
            ExprKind::Assign(lhs, _, rhs) => {
                self.assign_lhs(lhs, Some(rhs));
                let _ = self.walk_expr(expr);
            }
            ExprKind::Delete(target) => {
                self.assign_lhs(target, None);
                let _ = self.walk_expr(expr);
            }
            _ => {
                let _ = self.walk_expr(expr);
            }
        }
        ControlFlow::Continue(())
    }
}

/// True when `expr` is `base(..)` or a variable in `vars`, through parens, `payable(..)`, casts,
/// ternaries whose both arms qualify and no-arg helpers whose body returns such an expression.
fn origin_matches(
    gcx: Gcx<'_>,
    expr: &Expr<'_>,
    depth: u8,
    vars: &HashSet<VariableId>,
    base: fn(Gcx<'_>, &Expr<'_>) -> bool,
) -> bool {
    let expr = expr.peel_parens();
    match &expr.kind {
        ExprKind::Payable(inner) => return origin_matches(gcx, inner, depth, vars, base),
        ExprKind::Call(callee, args) if is_address_like_cast(gcx, callee) => {
            return args.exprs().next().is_some_and(|e| origin_matches(gcx, e, depth, vars, base));
        }
        _ => {}
    }
    base(gcx, expr)
        || match &expr.kind {
            ExprKind::Ident(_) => gcx.resolved_variable(expr).is_some_and(|v| vars.contains(&v)),
            ExprKind::Ternary(_, t, f) => {
                origin_matches(gcx, t, depth, vars, base)
                    && origin_matches(gcx, f, depth, vars, base)
            }
            ExprKind::Call(callee, args) if depth > 0 && args.exprs().next().is_none() => gcx
                .resolved_function(callee)
                .filter(|_| matches!(callee.peel_parens().kind, ExprKind::Ident(_)))
                .is_some_and(|fid| {
                    let f = gcx.hir.function(fid);
                    f.parameters.is_empty()
                        && matches!(f.body.map(|b| b.stmts), Some([stmt])
                            if matches!(&stmt.kind, StmtKind::Return(Some(e))
                                if origin_matches(gcx, e, depth - 1, vars, base)))
                }),
            _ => false,
        }
}

/// `a + b` with both operands variables.
fn sum_operands(gcx: Gcx<'_>, expr: &Expr<'_>) -> Option<(VariableId, VariableId)> {
    match &expr.peel_parens().kind {
        ExprKind::Binary(lhs, op, rhs) if op.kind == BinOpKind::Add => {
            underlying_var(gcx, lhs).zip(underlying_var(gcx, rhs))
        }
        _ => None,
    }
}

/// `token` or `cfg.token` receiver key, through casts and `payable(..)`.
fn token_key(gcx: Gcx<'_>, expr: &Expr<'_>) -> Option<TokenKey> {
    if let Some(v) = underlying_var(gcx, expr) {
        return Some(TokenKey::Var(v));
    }
    match &expr.peel_parens().kind {
        ExprKind::Member(base, ident) => {
            Some(TokenKey::Field(underlying_var(gcx, base)?, ident.name))
        }
        _ => None,
    }
}

/// Call arguments in declaration order, with the expected arity.
fn canonical_args<'gcx>(
    gcx: Gcx<'gcx>,
    expr: &Expr<'gcx>,
    arity: usize,
) -> Option<Vec<&'gcx Expr<'gcx>>> {
    let ExprKind::Call(_, args) = &expr.kind else { return None };
    if args.len() != arity {
        return None;
    }
    (0..arity).map(|index| gcx.call_arg(expr, index)).collect()
}

/// EIP-3156 `receiver.onFlashLoan(initiator, token, amount, fee, data)` on a receiver type
/// declaring the exact signature. Literal arguments yield `None`.
fn match_flash_loan_call<'gcx>(gcx: Gcx<'gcx>, expr: &Expr<'gcx>) -> Option<PendingRepayment> {
    let ExprKind::Call(callee, ..) = &expr.kind else { return None };
    let ExprKind::Member(recv, ident) = &callee.peel_parens().kind else { return None };
    if ident.name.as_str() != "onFlashLoan" {
        return None;
    }
    let a = canonical_args(gcx, expr, 5)?;
    let cid = receiver_contract_id(gcx, recv)?;
    if !interface_has_function(
        gcx,
        cid,
        "onFlashLoan(address,address,uint256,uint256,bytes)",
        &["address", "address", "uint256", "uint256", "bytes"],
        &["bytes32"],
    ) {
        return None;
    }
    Some(PendingRepayment {
        receiver: underlying_var(gcx, recv)?,
        token: underlying_var(gcx, a[1])?,
        amount: underlying_var(gcx, a[2])?,
        fee: underlying_var(gcx, a[3])?,
    })
}

/// `recv.transferFrom(from, to, amt)` / `recv.safeTransferFrom(from, to, amt)` on a contract
/// declaring ERC20's `transferFrom(address,address,uint256) returns (bool)` (ERC721's same-named
/// overload is excluded), `addr.safeTransferFrom(..)` via `using SafeTransferLib for address`,
/// or the library form `Lib.safeTransferFrom(token, from, to, amt)`.
fn match_sink<'gcx>(gcx: Gcx<'gcx>, expr: &'gcx Expr<'gcx>) -> Option<Sink<'gcx>> {
    let ExprKind::Call(callee, ..) = &expr.kind else { return None };
    let ExprKind::Member(recv, ident) = &callee.peel_parens().kind else { return None };
    let name = ident.name.as_str();
    if matches!(name, "transferFrom" | "safeTransferFrom")
        && let Some(a) = canonical_args(gcx, expr, 3)
    {
        let erc20 = receiver_contract_id(gcx, recv).is_some_and(|cid| has_transfer_from(gcx, cid));
        let attached = gcx.resolved_call(expr).is_some_and(|resolved| {
            resolved.attached
                && resolved
                    .res
                    .as_function()
                    .and_then(|fid| gcx.hir.function(fid).contract)
                    .is_some_and(|cid| library_has_safe_transfer_from(gcx, cid))
        });
        if erc20 || (name == "safeTransferFrom" && attached && expr_is_address(gcx, recv)) {
            return Some(Sink { from: a[0], to: a[1], amount: a[2], token: token_key(gcx, recv) });
        }
    }
    if name == "safeTransferFrom"
        && let Some(a) = canonical_args(gcx, expr, 4)
        && let Some(cid) = receiver_contract_id(gcx, recv)
        && gcx.hir.contract(cid).kind == ContractKind::Library
        && library_has_safe_transfer_from(gcx, cid)
    {
        return Some(Sink { from: a[1], to: a[2], amount: a[3], token: token_key(gcx, a[0]) });
    }
    None
}

/// State variables written by `fid` or by the internal functions it calls (one level deep).
fn state_writes<'gcx>(gcx: Gcx<'gcx>, fid: FunctionId) -> HashSet<VariableId> {
    let mut w = StateWrites { gcx, out: HashSet::new(), callees: Vec::new() };
    w.scan(fid);
    for callee in std::mem::take(&mut w.callees) {
        w.scan(callee);
    }
    w.out
}

struct StateWrites<'gcx> {
    gcx: Gcx<'gcx>,
    out: HashSet<VariableId>,
    callees: Vec<FunctionId>,
}

impl StateWrites<'_> {
    fn scan(&mut self, fid: FunctionId) {
        if let Some(body) = self.gcx.hir.function(fid).body {
            for stmt in body.stmts {
                let _ = self.visit_stmt(stmt);
            }
        }
    }
}

impl<'gcx> Visit<'gcx> for StateWrites<'gcx> {
    type BreakValue = Never;

    fn hir(&self) -> &'gcx Hir<'gcx> {
        &self.gcx.hir
    }

    fn visit_expr(&mut self, expr: &'gcx Expr<'gcx>) -> ControlFlow<Never> {
        match &expr.kind {
            ExprKind::Assign(lhs, ..) | ExprKind::Delete(lhs) => {
                self.out.extend(state_lhs_vars(self.gcx, lhs));
            }
            ExprKind::Call(callee, ..)
                if matches!(callee.peel_parens().kind, ExprKind::Ident(_)) =>
            {
                self.callees.extend(self.gcx.resolved_function(callee));
            }
            _ => {}
        }
        self.walk_expr(expr)
    }
}

/// Internal functions and modifiers are only reachable from the compilation unit, so their
/// parameters can be proven safe from the invocation sites seen there.
const fn is_internal_only(f: &hir::Function<'_>) -> bool {
    !f.parameters.is_empty()
        && (matches!(f.kind, FunctionKind::Modifier)
            || (f.kind.is_function()
                && matches!(f.visibility, Visibility::Private | Visibility::Internal)))
}

/// Per internal function, whether every call site passes a statically safe / self argument for
/// each parameter; `None` when some call site could not be matched to the parameters.
type CallsiteFacts = HashMap<FunctionId, Option<Vec<(bool, bool)>>>;

thread_local! {
    static CALLSITE_INDEX: RefCell<Option<(usize, Rc<CallsiteFacts>)>> = const { RefCell::new(None) };
}

/// The call-site index of `hir`, built once per compilation unit.
fn callsite_index<'gcx>(gcx: Gcx<'gcx>) -> Rc<CallsiteFacts> {
    let key = std::ptr::from_ref(&gcx.hir) as usize;
    CALLSITE_INDEX.with(|cell| {
        let mut slot = cell.borrow_mut();
        if let Some((cached_key, index)) = &*slot
            && *cached_key == key
        {
            return index.clone();
        }
        let mut c = CallsiteCollector { gcx, out: HashMap::new() };
        for (_, func) in gcx.hir.functions_enumerated() {
            for m in func.modifiers {
                if let ItemId::Function(fid) = m.id {
                    c.record(fid, &m.args);
                }
            }
            for stmt in func.body.map_or(&[][..], |b| b.stmts) {
                let _ = c.visit_stmt(stmt);
            }
        }
        let index = Rc::new(c.out);
        *slot = Some((key, index.clone()));
        index
    })
}

struct CallsiteCollector<'gcx> {
    gcx: Gcx<'gcx>,
    out: CallsiteFacts,
}

impl<'gcx> CallsiteCollector<'gcx> {
    fn record(&mut self, fid: FunctionId, args: &'gcx CallArgs<'gcx>) {
        let f = self.gcx.hir.function(fid);
        if !is_internal_only(f) {
            return;
        }
        let call_args =
            f.parameters.iter().map(|&p| arg_for_param(self.gcx, fid, p, args)).collect();
        let entry =
            self.out.entry(fid).or_insert_with(|| Some(vec![(true, true); f.parameters.len()]));
        let (Some(facts), Some(call_args)) = (entry.as_mut(), call_args) else {
            *entry = None;
            return;
        };
        let none = HashSet::new();
        for ((safe, is_self), arg) in facts.iter_mut().zip::<Vec<_>>(call_args) {
            *safe &= origin_matches(self.gcx, arg, HELPER_DEPTH, &none, |gcx, e| {
                is_msg_sender(gcx, e) || is_address_self(gcx, e)
            });
            *is_self &= origin_matches(self.gcx, arg, HELPER_DEPTH, &none, is_address_self);
        }
    }
}

impl<'gcx> Visit<'gcx> for CallsiteCollector<'gcx> {
    type BreakValue = Never;

    fn hir(&self) -> &'gcx Hir<'gcx> {
        &self.gcx.hir
    }

    fn visit_expr(&mut self, expr: &'gcx Expr<'gcx>) -> ControlFlow<Never> {
        if let ExprKind::Call(callee, args) = &expr.kind
            && matches!(callee.peel_parens().kind, ExprKind::Ident(_))
            && let Some(fid) = self.gcx.resolved_function(callee)
        {
            self.record(fid, args);
        }
        self.walk_expr(expr)
    }
}

/// ERC20's `transferFrom(address,address,uint256) returns (bool)`.
fn has_transfer_from(gcx: Gcx<'_>, cid: ContractId) -> bool {
    interface_has_function(
        gcx,
        cid,
        "transferFrom(address,address,uint256)",
        &["address", "address", "uint256"],
        &["bool"],
    )
}
