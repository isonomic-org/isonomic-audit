// Copied from C2 (THIRD_PARTY_NOTICES.md) at 4be7c860532e: Part 2 of crates/lint/src/sol/med/cheatcode_environment.rs
// Copyright the C2 contributors.
// SPDX-License-Identifier: MIT OR Apache-2.0
impl<'gcx> Checker<'_, '_, 'gcx> {
    fn expr_inner(&mut self, expr: &'gcx Expr<'gcx>, state: &mut State) -> Value {
        if !self.step() || state.flow == Flow::Halt {
            return Value::default();
        }
        let expr = expr.peel_parens();
        if let Some(environment) =
            self.gcx.resolved_builtin(expr).and_then(Environment::from_builtin)
            && !matches!(environment, Environment::BlockHash | Environment::BlobHash)
        {
            return self.read(environment, expr.span, state);
        }
        if let Some(var) = self.gcx.resolved_variable(expr)
            && let Some(value) = state.locals.get(&var)
        {
            self.use_value(value);
            return value.clone();
        }
        if self.constant_word(expr, 0) == Some(CHEATCODE_ADDRESS) {
            return Value { cheatcode: true, ..Value::default() };
        }
        match &expr.kind {
            ExprKind::Assign(lhs, op, rhs) => {
                let mut value = self.expr(rhs, state);
                if let Some(op) = op {
                    let left = self.expr(lhs, state);
                    let scalar = self.binary_scalar(lhs, op.kind, left.scalar, value.scalar, state);
                    value.merge(&left);
                    value.scalar = scalar;
                    value.cheatcode = false;
                }
                if op.is_none() {
                    self.destination(lhs, state);
                }
                value.refresh(state);
                self.bind(lhs, value.clone(), state);
                value
            }
            ExprKind::Delete(lhs) => {
                self.destination(lhs, state);
                let value = self
                    .gcx
                    .resolved_variable(lhs)
                    .map(|var| self.default_value(var))
                    .unwrap_or_default();
                self.bind(lhs, value, state);
                Value::default()
            }
            ExprKind::Unary(op, inner) if op.kind.has_side_effects() => {
                let before = self.expr(inner, state);
                let mut value = before.clone();
                let binary = if matches!(op.kind, UnOpKind::PreInc | UnOpKind::PostInc) {
                    BinOpKind::Add
                } else {
                    BinOpKind::Sub
                };
                value.scalar = self.binary_scalar(
                    inner,
                    binary,
                    value.scalar,
                    Some(Scalar::Uint(U256::ONE)),
                    state,
                );
                value.cheatcode = false;
                self.bind(inner, value.clone(), state);
                if op.kind.is_prefix() { value } else { before }
            }
            ExprKind::Unary(op, inner) => {
                let mut value = self.expr(inner, state);
                value.scalar = match (op.kind, value.scalar) {
                    (UnOpKind::Not, Some(Scalar::Bool(value))) => Some(Scalar::Bool(!value)),
                    _ => None,
                };
                value.cheatcode = false;
                value
            }
            ExprKind::Payable(inner) => self.expr(inner, state),
            ExprKind::Tuple(parts) => Value {
                tuple: parts
                    .iter()
                    .map(|part| part.map(|part| self.expr(part, state)).unwrap_or_default())
                    .collect(),
                ..Value::default()
            },
            ExprKind::Ternary(cond, yes, no) => {
                match self.expr(cond, state).scalar.and_then(Scalar::as_bool) {
                    Some(true) => self.expr(yes, state),
                    Some(false) => self.expr(no, state),
                    None => {
                        let mut alternate = state.clone();
                        let mut value = self.expr(yes, state);
                        let other = self.expr(no, &mut alternate);
                        if state.flow == Flow::Halt {
                            *state = alternate;
                            value = other;
                        } else if alternate.flow != Flow::Halt {
                            if value != other {
                                value = Value::default();
                            }
                            state.merge(&alternate);
                        }
                        value
                    }
                }
            }
            ExprKind::Binary(lhs, op, rhs) if matches!(op.kind, BinOpKind::And | BinOpKind::Or) => {
                let mut value = self.expr(lhs, state);
                let known = value.scalar.and_then(Scalar::as_bool);
                let skip = op.kind == BinOpKind::Or;
                if known == Some(skip) {
                    return value;
                }
                let before = state.clone();
                let right = self.expr(rhs, state);
                let scalar = self.binary_scalar(expr, op.kind, value.scalar, right.scalar, state);
                value.merge(&right);
                value.scalar = scalar;
                if known.is_none() {
                    if state.flow == Flow::Halt {
                        *state = before;
                    } else {
                        state.merge(&before);
                    }
                }
                value.cheatcode = false;
                value
            }
            ExprKind::Binary(lhs, op, rhs) => {
                let mut value = self.expr(lhs, state);
                let right = self.expr(rhs, state);
                let scalar = self.binary_scalar(expr, op.kind, value.scalar, right.scalar, state);
                value.merge(&right);
                value.scalar = scalar;
                value.cheatcode = false;
                value
            }
            ExprKind::Call(callee, args) => {
                let (callee, opts) = callee.split_call_options();
                let mut receiver = if let ExprKind::Member(receiver, _) = &callee.peel_parens().kind
                {
                    self.expr(receiver, state)
                } else {
                    Value::default()
                };
                for option in opts.iter().flat_map(|opts| opts.args) {
                    self.expr(&option.value, state);
                }
                let mut arguments: Vec<_> =
                    args.exprs().map(|arg| (arg.id, self.expr(arg, state))).collect();
                receiver.refresh(state);
                self.use_value(&receiver);
                for (_, value) in &mut arguments {
                    value.refresh(state);
                    self.use_value(value);
                }
                if let Some(environment) =
                    self.gcx.resolved_builtin(callee).and_then(Environment::from_builtin)
                    && matches!(environment, Environment::BlockHash | Environment::BlobHash)
                {
                    let mut value = self.read(environment, expr.span, state);
                    // A hash result also depends on its raw environment-derived index.
                    for (_, argument) in &arguments {
                        value.merge(argument);
                    }
                    value.cheatcode = false;
                    return value;
                }
                if receiver.cheatcode
                    && let Some((function, environments)) = self.mutation(callee)
                {
                    for &environment in environments {
                        state.change(environment, Mutation { span: expr.span, function });
                    }
                    return Value::default();
                }
                if matches!(
                    self.gcx.type_of_expr(callee.id).map(|ty| ty.kind),
                    Some(TyKind::Type(_))
                ) {
                    let mut value =
                        arguments.into_iter().next().map(|(_, value)| value).unwrap_or_default();
                    // Only address-preserving casts keep a proven cheatcode receiver.
                    value.cheatcode &= self.cast_bits(callee).is_some_and(|bits| bits >= 160);
                    return value;
                }
                let target = if let Some(contract) = self.contract {
                    dispatched_function(self.gcx, contract, callee)
                } else if matches!(callee.kind, ExprKind::Ident(_)) {
                    self.gcx.resolved_function(callee)
                } else {
                    None
                };
                if let Some(target) = target
                    && matches!(self.gcx.type_of_expr(callee.id).map(|ty| ty.kind), Some(TyKind::Fn(f)) if f.is_internal())
                {
                    let func = self.gcx.hir.function(target);
                    let bindings = func
                        .parameters
                        .iter()
                        .enumerate()
                        .map(|(index, &param)| {
                            let value = self
                                .gcx
                                .call_arg(expr, index)
                                .and_then(|arg| arguments.iter().find(|(id, _)| *id == arg.id))
                                .map(|(_, value)| value.clone())
                                .unwrap_or_default();
                            (param, value)
                        })
                        .collect();
                    return self.call(target, bindings, state);
                }
                // External return data and getter results are materialized at the call boundary.
                Value::default()
            }
            _ => {
                let mut value = Value::default();
                for_each_child(expr, &mut |child| value.merge(&self.expr(child, state)));
                value.cheatcode = false;
                value
            }
        }
    }

    fn default_value(&self, var: VariableId) -> Value {
        let scalar = match self.gcx.type_of_item(var.into()).kind {
            TyKind::Elementary(ElementaryType::UInt(_)) => Some(Scalar::Uint(U256::ZERO)),
            TyKind::Elementary(ElementaryType::Bool) => Some(Scalar::Bool(false)),
            _ => None,
        };
        Value { scalar, ..Value::default() }
    }

    fn binary_scalar(
        &self,
        expr: &Expr<'_>,
        op: BinOpKind,
        lhs: Option<Scalar>,
        rhs: Option<Scalar>,
        state: &mut State,
    ) -> Option<Scalar> {
        let (lhs, rhs) = (lhs?, rhs?);
        if matches!(op, BinOpKind::Add | BinOpKind::Sub)
            && let (Scalar::Uint(lhs), Scalar::Uint(rhs)) = (lhs, rhs)
            && let TyKind::Elementary(ElementaryType::UInt(size)) =
                self.gcx.type_of_expr(expr.id)?.kind
        {
            let (value, overflow) = if op == BinOpKind::Add {
                lhs.overflowing_add(rhs)
            } else {
                lhs.overflowing_sub(rhs)
            };
            if !state.unchecked && (overflow || value.bit_len() > size.bits() as usize) {
                state.flow = Flow::Halt;
                return None;
            }
            return Some(Scalar::Uint(value & (U256::MAX >> (256 - size.bits() as usize))));
        }
        lhs.binary(op, rhs)
    }

    fn mutation(&self, callee: &Expr<'_>) -> Option<(FunctionId, &'static [Environment])> {
        let function = self.gcx.resolved_function(callee)?;
        // Match the ABI signature, including overloads, rather than just the method name.
        let environments: &'static [Environment] = match self.gcx.item_signature(function.into()) {
            "roll(uint256)" => &[Environment::Number, Environment::BlockHash],
            "warp(uint256)" => &[Environment::Timestamp],
            "chainId(uint256)" => &[Environment::ChainId],
            "coinbase(address)" => &[Environment::Coinbase],
            "difficulty(uint256)" | "prevrandao(bytes32)" | "prevrandao(uint256)" => {
                &[Environment::Difficulty, Environment::Prevrandao]
            }
            "fee(uint256)" => &[Environment::BaseFee],
            "blobBaseFee(uint256)" => &[Environment::BlobBaseFee],
            "txGasPrice(uint256)" => &[Environment::GasPrice],
            "setBlockhash(uint256,bytes32)" => &[Environment::BlockHash],
            "blobhashes(bytes32[])" => &[Environment::BlobHash],
            "selectFork(uint256)"
            | "createSelectFork(string)"
            | "createSelectFork(string,uint256)"
            | "createSelectFork(string,bytes32)" => Environment::ALL,
            "rollFork(uint256)"
            | "rollFork(bytes32)"
            | "rollFork(uint256,uint256)"
            | "rollFork(uint256,bytes32)" => Environment::BLOCK,
            "revertTo(uint256)"
            | "revertToState(uint256)"
            | "revertToAndDelete(uint256)"
            | "revertToStateAndDelete(uint256)" => Environment::ALL,
            _ => return None,
        };
        Some((function, environments))
    }

    /// Evaluates the constant-address forms used by cheatcode declarations.
    fn constant_word(&self, expr: &Expr<'_>, depth: usize) -> Option<U256> {
        if depth >= 16 {
            return None;
        }
        let expr = expr.peel_parens();
        if let Ok(value) = self.gcx.const_eval().eval_expr(expr) {
            return value.as_word();
        }
        if let Some(id) = self.gcx.resolved_variable(expr) {
            let var = self.gcx.hir.variable(id);
            return var
                .is_constant()
                .then_some(var.initializer)
                .flatten()
                .and_then(|init| self.constant_word(init, depth + 1));
        }
        match &expr.kind {
            ExprKind::Call(callee, args)
                if callee.split_call_options().1.is_none() && args.exprs().count() == 1 =>
            {
                let arg = args.exprs().next()?;
                if self.gcx.resolved_builtin(callee) == Some(Builtin::Keccak256) {
                    let ConstValue::Bytes(bytes, _) = self.gcx.const_eval().eval_expr(arg).ok()?
                    else {
                        return None;
                    };
                    return Some(keccak256(bytes.as_byte_str()).into());
                }
                let bits = self.cast_bits(callee)?;
                let value = self.constant_word(arg, depth + 1)?;
                Some(value & (U256::MAX >> (256 - bits)))
            }
            ExprKind::Payable(inner) => self.constant_word(inner, depth + 1),
            _ => None,
        }
    }

    fn cast_bits(&self, callee: &Expr<'_>) -> Option<usize> {
        let TyKind::Type(ty) = self.gcx.type_of_expr(callee.id)?.kind else { return None };
        match ty.kind {
            TyKind::Contract(_) | TyKind::Elementary(ElementaryType::Address(_)) => Some(160),
            TyKind::Elementary(ElementaryType::UInt(size) | ElementaryType::Int(size)) => {
                Some(size.bits() as usize)
            }
            // A bytesN cast can change alignment. Only bytes32 preserves the complete word.
            TyKind::Elementary(ElementaryType::FixedBytes(size)) if size.bits() == 256 => Some(256),
            _ => None,
        }
    }

    fn call(
        &mut self,
        id: FunctionId,
        bindings: Vec<(VariableId, Value)>,
        state: &mut State,
    ) -> Value {
        let func = self.gcx.hir.function(id);
        if func.body.is_none()
            || self.stack.len() >= MAX_CALL_DEPTH
            || self.stack.contains(&func.span)
        {
            return Value::default();
        }
        self.stack.push(func.span);
        let mut input = state.clone();
        // An unchecked block does not change arithmetic in a called function.
        input.unchecked = false;
        let caller_returns = std::mem::replace(&mut input.return_parameters, func.returns.to_vec());
        input.locals.extend(bindings);
        for var in func.returns {
            input.locals.insert(*var, self.default_value(*var));
        }
        let mut output = self
            .layer(func, 0, input)
            .into_iter()
            .filter(|s| matches!(s.flow, Flow::Next | Flow::Return));
        let mut value = Value::default();
        if let Some(mut first) = output.next() {
            value = self.return_values(func, &first);
            self.use_value(&value);
            let mut ambiguous = false;
            for other in output {
                let returned = self.return_values(func, &other);
                self.use_value(&returned);
                ambiguous |= value != returned;
                first.merge(&other);
            }
            // Component-wise joins can invent tuples that no execution returns, e.g.
            // `(block.number, nonVm)` and `(0, vm)`. Keep only an unambiguous return value.
            if ambiguous {
                value = Value::default();
            }
            first.flow = Flow::Next;
            first.unchecked = state.unchecked;
            first.return_parameters = caller_returns;
            *state = first;
        } else {
            state.flow = Flow::Halt;
        }
        self.stack.pop();
        value
    }
}
