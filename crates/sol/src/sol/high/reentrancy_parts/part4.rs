// Copied from C2 (THIRD_PARTY_NOTICES.md) at 4be7c860532e: Part 4 of crates/lint/src/sol/high/reentrancy.rs
// Copyright the C2 contributors.
// SPDX-License-Identifier: MIT OR Apache-2.0
/// Takes out the balance forms and dependencies that are balance-independent and belong to locals
/// of functions other than `func_id`, whose paths do not mention `func_id`'s locals.
fn take_inert_locals(
    hir: &hir::Hir<'_>,
    func_id: FunctionId,
    state: &mut FlowState,
) -> (BTreeMap<VariableId, BTreeSet<BalanceForm>>, BTreeMap<VariableId, BTreeSet<BalanceForm>>) {
    let owned = owned_by(hir, func_id);
    let take = |map: &mut BTreeMap<VariableId, BTreeSet<BalanceForm>>| {
        let (inert, kept) = std::mem::take(map).into_iter().partition(|(var_id, forms)| {
            !owned(*var_id)
                && forms.iter().all(|form| {
                    form.terms.is_empty() && !form.path.keys().any(|p| p.mentions(&owned))
                })
        });
        *map = kept;
        inert
    };
    (take(&mut state.balance_local_forms), take(&mut state.balance_local_dependencies))
}

/// Drops every path fact that mentions the (re)assigned local `var_id`.
fn forget_path_predicates(state: &mut FlowState, var_id: VariableId) {
    let mentions = |predicate: &PathPredicate| predicate.mentions(|v| v == var_id);
    state.path_predicates.retain(|p, _| !mentions(p));
    let strip = |paths: &mut PathAlternatives| {
        *paths = paths
            .iter()
            .map(|path| path.iter().filter(|(p, _)| !mentions(p)).map(|(p, v)| (*p, *v)).collect())
            .collect();
    };
    for forms in
        state.balance_local_forms.values_mut().chain(state.balance_local_dependencies.values_mut())
    {
        *forms = std::mem::take(forms)
            .into_iter()
            .map(|mut form| {
                form.path.retain(|p, _| !mentions(p));
                form
            })
            .collect();
    }
    state.balance_local_paths.values_mut().for_each(strip);
    state.self_address_local_paths.values_mut().for_each(strip);
    state.pending_balance_calls.values_mut().for_each(strip);
}

/// Arguments of a plain type conversion such as `uint256(x)` or `address(x)`.
fn cast_args<'a>(expr: &'a Expr<'a>) -> Option<&'a CallArgs<'a>> {
    let (callee, args, opts) = expr.peel_parens().as_call()?;
    (opts.is_none() && matches!(callee.kind, ExprKind::Type(_) | ExprKind::TypeCall(_)))
        .then_some(args)
}

fn call_option<'a>(opts: Option<&'a CallOptions<'a>>, name: Symbol) -> Option<&'a Expr<'a>> {
    opts?.args.iter().find(|opt| opt.name.name == name).map(|opt| &opt.value)
}

fn call_sends_eth(gcx: Gcx<'_>, opts: Option<&CallOptions<'_>>) -> bool {
    call_option(opts, sym::value).is_some_and(|value| !is_zero_value(gcx, value))
}

/// `.call{value: v}(...)` with a non-zero value and no gas cap other than `gasleft()`.
fn is_uncapped_value_call(gcx: Gcx<'_>, callee: &Expr<'_>, opts: Option<&CallOptions<'_>>) -> bool {
    matches!(&callee.peel_parens().kind, ExprKind::Member(_, member) if member.name == kw::Call)
        && call_sends_eth(gcx, opts)
        && call_option(opts, kw::Gas).is_none_or(|gas| {
            matches!(&gas.peel_parens().kind, ExprKind::Call(callee, args)
                if callee.split_call_options().1.is_none()
                    && args.is_empty()
                    && is_builtin(gcx, callee, sym::gasleft))
        })
}

/// True unless a `gas:` option provably leaves the callee too little gas to reenter.
fn call_options_allow_reentrancy(gcx: Gcx<'_>, opts: Option<&CallOptions<'_>>) -> bool {
    let Some(gas) = call_option(opts, kw::Gas) else { return true };
    let sends_eth = call_sends_eth(gcx, opts);
    match const_value(gcx, gas, None, &mut BTreeSet::new()) {
        Some(Operand::Number(gas)) => {
            gas > U256::from(REENTRANCY_GAS_STIPEND) || (sends_eth && !gas.is_zero())
        }
        _ => true,
    }
}

fn is_zero_value(gcx: Gcx<'_>, expr: &Expr<'_>) -> bool {
    matches!(const_value(gcx, expr, None, &mut BTreeSet::new()), Some(Operand::Number(n)) if n.is_zero())
}

/// `break`/`continue` or anything that exits the function, so the current path stops here.
fn branch_stops_current_path(gcx: Gcx<'_>, stmt: &Stmt<'_>) -> bool {
    match &stmt.kind {
        StmtKind::Break | StmtKind::Continue => true,
        StmtKind::Block(block) | StmtKind::UncheckedBlock(block) => {
            block.stmts.iter().any(|expr| branch_stops_current_path(gcx, expr))
        }
        StmtKind::If(_, then_stmt, Some(else_stmt)) => {
            branch_stops_current_path(gcx, then_stmt) && branch_stops_current_path(gcx, else_stmt)
        }
        _ => branch_always_exits(gcx, stmt),
    }
}

/// The lock state variable of a standard reentrancy guard modifier: it rejects re-entry, sets
/// the lock, runs `_` exactly once and restores the lock right after.
fn standard_reentrancy_guard_lock(
    gcx: Gcx<'_>,
    modifier: &hir::Function<'_>,
) -> Option<VariableId> {
    if !matches!(modifier.kind, FunctionKind::Modifier) || !modifier.modifiers.is_empty() {
        return None;
    }
    let stmts = modifier.body?.stmts;
    if count_placeholders(stmts) != 1 {
        return None;
    }
    let mut activation = Vec::new();
    stmts_before_placeholder(stmts, &mut activation)?;
    let (lock_var, entered) = guard_activation(gcx, &activation, &mut BTreeSet::new())?;
    let index = stmts.iter().position(|s| count_placeholders(std::slice::from_ref(s)) == 1)?;
    let (restored_var, restored) = guard_restoration(gcx, stmts.get(index + 1)?)?;
    (lock_var == restored_var && entered != restored).then_some(lock_var)
}

/// The lock and value set by the last of `stmts` (directly or via an argument-less helper), if
/// an earlier statement rejects that value.
fn guard_activation(
    gcx: Gcx<'_>,
    stmts: &[&Stmt<'_>],
    seen: &mut BTreeSet<FunctionId>,
) -> Option<(VariableId, Operand)> {
    let (activation, prefix) = stmts.split_last()?;
    if let Some((lock_var, entered)) = state_lock_assignment(gcx, activation) {
        return prefix
            .iter()
            .any(|stmt| stmt_rejects_lock_value(gcx, stmt, lock_var, entered))
            .then_some((lock_var, entered));
    }
    let helper_id = simple_internal_call(gcx, activation)?;
    let helper = gcx.hir.function(helper_id);
    if !helper.modifiers.is_empty() || !seen.insert(helper_id) {
        return None;
    }
    let body = helper.body?.stmts.iter().collect::<Vec<_>>();
    let result = guard_activation(gcx, &body, seen);
    seen.remove(&helper_id);
    result
}

/// The lock and value restored by `stmt` (directly or via a single-statement helper).
fn guard_restoration(gcx: Gcx<'_>, stmt: &Stmt<'_>) -> Option<(VariableId, Operand)> {
    state_lock_assignment(gcx, stmt).or_else(|| {
        let helper = gcx.hir.function(simple_internal_call(gcx, stmt)?);
        let [stmt] = helper.modifiers.is_empty().then_some(helper.body?.stmts)? else {
            return None;
        };
        state_lock_assignment(gcx, stmt)
    })
}

/// `f();` naming exactly one function.
fn simple_internal_call(gcx: Gcx<'_>, stmt: &Stmt<'_>) -> Option<FunctionId> {
    let StmtKind::Expr(expr) = stmt.kind else { return None };
    let (callee, args, opts) = expr.peel_parens().as_call()?;
    (opts.is_none() && args.is_empty() && matches!(callee.kind, ExprKind::Ident(_)))
        .then(|| gcx.resolved_function(callee))
        .flatten()
}

/// `lock = <constant>;` on a state variable.
fn state_lock_assignment(gcx: Gcx<'_>, stmt: &Stmt<'_>) -> Option<(VariableId, Operand)> {
    let StmtKind::Expr(expr) = stmt.kind else { return None };
    let ExprKind::Assign(lhs, None, rhs) = &expr.peel_parens().kind else { return None };
    let ExprKind::Ident(_) = &lhs.peel_parens().kind else { return None };
    let lock_var = gcx.resolved_variable(lhs).filter(|&v| gcx.hir.variable(v).kind.is_state())?;
    Some((lock_var, const_value(gcx, rhs, None, &mut BTreeSet::new())?))
}

/// True if `stmt` reverts whenever `lock_var` holds `entered`.
fn stmt_rejects_lock_value(
    gcx: Gcx<'_>,
    stmt: &Stmt<'_>,
    lock_var: VariableId,
    entered: Operand,
) -> bool {
    let eval = |cond| match const_value(gcx, cond, Some((lock_var, entered)), &mut BTreeSet::new())
    {
        Some(Operand::Boolean(value)) => Some(value),
        _ => None,
    };
    match stmt.kind {
        StmtKind::Expr(expr) => {
            let ExprKind::Call(callee, args) = &expr.peel_parens().kind else { return false };
            is_require_or_assert(gcx, callee)
                && args.exprs().next().is_some_and(|cond| eval(cond) == Some(false))
        }
        StmtKind::If(cond, then_stmt, else_stmt) => match eval(cond) {
            Some(true) => branch_always_exits(gcx, then_stmt),
            Some(false) => else_stmt.is_some_and(|expr| branch_always_exits(gcx, expr)),
            None => false,
        },
        _ => false,
    }
}

/// Constant-folds `expr` over literals, `constant` variables, casts, `!` and `==`/`!=`; `lock`
/// supplies the value of the lock variable.
fn const_value(
    gcx: Gcx<'_>,
    expr: &Expr<'_>,
    lock: Option<(VariableId, Operand)>,
    seen: &mut BTreeSet<VariableId>,
) -> Option<Operand> {
    let expr = expr.peel_parens();
    match &expr.kind {
        ExprKind::Lit(lit) => match lit.kind {
            LitKind::Bool(value) => Some(Operand::Boolean(value)),
            LitKind::Number(value) => Some(Operand::Number(value)),
            _ => None,
        },
        ExprKind::Ident(_) => {
            let var_id = gcx.resolved_variable(expr)?;
            if let Some((lock_var, entered)) = lock
                && lock_var == var_id
            {
                return Some(entered);
            }
            let var = gcx.hir.variable(var_id);
            if !var.is_constant() || !seen.insert(var_id) {
                return None;
            }
            let value = const_value(gcx, var.initializer?, lock, seen);
            seen.remove(&var_id);
            value
        }
        ExprKind::Unary(op, inner) if op.kind == UnOpKind::Not => {
            match const_value(gcx, inner, lock, seen)? {
                Operand::Boolean(value) => Some(Operand::Boolean(!value)),
                _ => None,
            }
        }
        ExprKind::Binary(lhs, op, rhs) if matches!(op.kind, BinOpKind::Eq | BinOpKind::Ne) => {
            let lhs = const_value(gcx, lhs, lock, seen)?;
            let rhs = const_value(gcx, rhs, lock, seen)?;
            Some(Operand::Boolean((lhs == rhs) == (op.kind == BinOpKind::Eq)))
        }
        ExprKind::Call(..) => {
            let args = cast_args(expr).filter(|args| args.len() == 1)?;
            const_value(gcx, args.exprs().next()?, lock, seen)
        }
        _ => None,
    }
}

/// Whether `entry`, or a modifier or internal function it can reach, reads a `.balance`.
///
/// The balance analysis only reports stale reads of the contract's own balance, so it can skip
/// entry points that never read one.
fn reaches_balance_read<'gcx>(gcx: Gcx<'gcx>, entry: &'gcx hir::Function<'gcx>) -> bool {
    struct Finder<'gcx> {
        gcx: Gcx<'gcx>,
        pending: Vec<FunctionId>,
    }

    impl<'gcx> Visit<'gcx> for Finder<'gcx> {
        type BreakValue = ();

        fn hir(&self) -> &'gcx hir::Hir<'gcx> {
            &self.gcx.hir
        }

        fn visit_modifier(&mut self, modifier: &'gcx hir::Modifier<'gcx>) -> ControlFlow<()> {
            self.pending.extend(modifier.id.as_function());
            self.visit_call_args(&modifier.args)
        }

        fn visit_expr(&mut self, expr: &'gcx Expr<'gcx>) -> ControlFlow<()> {
            if let ExprKind::Member(_, member) = &expr.kind
                && member.name == kw::Balance
            {
                return ControlFlow::Break(());
            }
            self.pending.extend(static_internal_callee(self.gcx, expr));
            self.walk_expr(expr)
        }
    }

    let mut finder = Finder { gcx, pending: Vec::new() };
    if finder.visit_function(entry).is_break() {
        return true;
    }
    let mut seen = HashSet::new();
    while let Some(id) = finder.pending.pop() {
        if seen.insert(id) && finder.visit_function(gcx.hir.function(id)).is_break() {
            return true;
        }
    }
    false
}

/// The reentrancy-guard lock, if any, that protects every entry point of every deployable
/// contract exposing `entry`.
fn balance_reentry_lock<'gcx>(
    gcx: Gcx<'gcx>,
    entry: &'gcx hir::Function<'gcx>,
) -> Option<VariableId> {
    let entry_id = gcx.hir.function_ids().find(|&id| std::ptr::eq(gcx.hir.function(id), entry))?;
    let defining_contract = entry.contract?;
    guard_locks(gcx, entry).into_iter().find(|&lock_var| {
        let mut deployed = false;
        for contract_id in gcx.hir.contract_ids() {
            let contract = gcx.hir.contract(contract_id);
            if !contract.can_be_deployed()
                || contract.is_abstract()
                || !contract.linearized_bases.contains(&defining_contract)
            {
                continue;
            }
            let interface = gcx.interface_functions(contract_id);
            let special = || [contract.fallback, contract.receive].into_iter().flatten();
            if !interface.iter().any(|f| f.id == entry_id) && !special().any(|id| id == entry_id) {
                continue;
            }
            deployed = true;
            let guarded = interface
                .iter()
                .map(|f| gcx.hir.function(f.id))
                .filter(|f| !is_view_or_pure(f.state_mutability))
                .chain(special().map(|id| gcx.hir.function(id)))
                .all(|f| guard_locks(gcx, f).contains(&lock_var));
            if !guarded {
                return false;
            }
        }
        deployed
    })
}

/// Locks of the standard reentrancy guards among `function`'s modifiers.
fn guard_locks(gcx: Gcx<'_>, function: &hir::Function<'_>) -> Vec<VariableId> {
    function
        .modifiers
        .iter()
        .filter(|modifier| modifier.args.is_empty())
        .filter_map(|modifier| modifier.id.as_function())
        .filter_map(|id| standard_reentrancy_guard_lock(gcx, gcx.hir.function(id)))
        .collect()
}

/// `delegatecall`/`callcode`, which run the callee in the caller's storage context.
fn call_uses_delegate_context(gcx: Gcx<'_>, callee: &Expr<'_>) -> bool {
    let callee = callee.peel_parens();
    gcx.resolved_builtin(callee) == Some(Builtin::AddressDelegatecall)
        || matches!(&callee.kind, ExprKind::Member(_, member) if member.name == kw::Callcode)
        || gcx.type_of_expr(callee.id).is_some_and(
            |ty| matches!(ty.kind, TyKind::Fn(function) if function.is_delegate_call()),
        )
}

/// An external call that hands control to another contract: a low-level `call`/`callcode`/
/// `delegatecall` on an address, or a state-changing external function call.
fn callee_can_reenter<'gcx>(gcx: Gcx<'gcx>, callee: &Expr<'gcx>) -> bool {
    let callee = callee.peel_parens();
    match gcx.resolved_builtin(callee) {
        Some(Builtin::AddressCall | Builtin::AddressDelegatecall) => return true,
        Some(Builtin::AddressStaticcall) => return false,
        _ => {}
    }
    match &callee.kind {
        ExprKind::Member(receiver, member)
            if expr_is_address(gcx, receiver) && member.name == kw::Callcode =>
        {
            true
        }
        ExprKind::Member(receiver, _) if is_builtin(gcx, receiver, sym::super_) => false,
        _ => {
            let Some(TyKind::Fn(function)) = gcx.type_of_expr(callee.id).map(|ty| ty.kind) else {
                return false;
            };
            matches!(
                function.kind,
                TyFnKind::External | TyFnKind::Declaration | TyFnKind::DelegateCall
            ) && !is_view_or_pure(function.state_mutability)
        }
    }
}
