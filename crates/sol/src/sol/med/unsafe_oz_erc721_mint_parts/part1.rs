// Copied from C2 (THIRD_PARTY_NOTICES.md) at 4be7c860532e: Part 1 of crates/lint/src/sol/med/unsafe_oz_erc721_mint.rs
// Copyright the C2 contributors.
// SPDX-License-Identifier: MIT OR Apache-2.0
impl<'gcx> Cx<'gcx> {
    /// Whether an internal/private function is reached from a user `_mint` override of a
    /// derived contract, making it part of the mint primitive rather than a call site.
    fn is_override_delegation_helper(self, function: &'gcx hir::Function<'gcx>) -> bool {
        if !is_internal(function) || (function.override_ && named(function, "_mint")) {
            return false;
        }
        let Some(contract_id) = function.contract else { return false };
        let Some(function_id) = self
            .gcx
            .hir
            .contract(contract_id)
            .all_functions()
            .find(|&id| std::ptr::eq(self.gcx.hir.function(id), function))
        else {
            return false;
        };
        self.gcx.hir.contract_ids().any(|candidate| {
            let candidate = self.gcx.hir.contract(candidate);
            candidate.linearized_bases.contains(&contract_id)
                && candidate.all_functions().any(|id| {
                    let f = self.gcx.hir.function(id);
                    f.override_
                        && named(f, "_mint")
                        && self.function_reaches(id, function_id, &mut Vec::new())
                })
        })
    }

    /// Whether `function_id` calls `target`, directly or through internal functions.
    fn function_reaches(
        self,
        function_id: FunctionId,
        target: FunctionId,
        seen: &mut Vec<FunctionId>,
    ) -> bool {
        if seen.contains(&function_id) {
            return false;
        }
        seen.push(function_id);
        let Some(body) = self.gcx.hir.function(function_id).body else { return false };
        self.calls(body.stmts).iter().any(|&(callee, ..)| {
            callee == target
                || (is_internal(self.gcx.hir.function(callee))
                    && self.function_reaches(callee, target, seen))
        })
    }

    /// Whether `function_id` is a `_mint` whose execution skips the receiver check: the
    /// canonical OZ declaration (exact OZ contract name AND an OpenZeppelin source path, so a
    /// local contract reusing a name like `ERC721Consecutive` stays out), or a user override
    /// whose body calls a `_mint` that is itself unsafe (the capped/pausable pattern forwarding
    /// through `super._mint`). An override whose successful paths prove the recipient code-less
    /// or reject it after the delegation is a safe wrapper like canonical `_safeMint`. `seen`
    /// cuts override cycles, which never reach the canonical declaration.
    fn unsafe_mint_target(
        self,
        function_id: FunctionId,
        helper: bool,
        seen: &mut Vec<FunctionId>,
    ) -> Option<UnsafeMintTarget> {
        if seen.contains(&function_id) {
            return None;
        }
        seen.push(function_id);
        let function = self.gcx.hir.function(function_id);
        let is_mint = named(function, "_mint");
        if !(is_mint || (helper && is_internal(function))) {
            return None;
        }
        let contract = self.gcx.hir.contract(function.contract?);
        if contract.kind.is_library() {
            return None;
        }
        let canonical = is_canonical_erc721(contract.name.as_str())
            && source_in_package(&self.gcx.hir, function.source, OPENZEPPELIN_ROOTS);
        if canonical && named(function, "_safeMint") {
            return None;
        }
        // Most extensions (`ERC721Enumerable`, ...) inherit `_mint` rather than redeclare it, so
        // resolution still lands here.
        if canonical && is_mint {
            return Some(UnsafeMintTarget {
                preserves_recipient: true,
                preserves_token: true,
                preserves_code_length: true,
            });
        }
        if !(function.override_ || helper) {
            return None;
        }
        let body = function.body.as_ref()?;
        // The minted recipient is the override's first address-typed parameter.
        let recipient =
            function.parameters.iter().copied().find(|&vid| is_address_type(&self.gcx.hir, vid));
        let calls = self.calls(body.stmts);
        // Each distinct callee is judged once, with its own copy of `seen`: a cycle is a property
        // of one path, and two siblings sharing a transitive target would otherwise silence the
        // second.
        let mut unsafe_targets = Vec::new();
        let mut unstable_code_targets = Vec::new();
        let mut judged = Vec::new();
        let (mut targets_preserve_recipient, mut targets_preserve_token) = (true, true);
        for &(callee, ..) in &calls {
            if judged.contains(&callee) {
                continue;
            }
            judged.push(callee);
            if let Some(target) = self.unsafe_mint_target(callee, true, &mut seen.clone()) {
                unsafe_targets.push(callee);
                if !target.preserves_code_length {
                    unstable_code_targets.push(callee);
                }
                targets_preserve_recipient &= target.preserves_recipient;
                targets_preserve_token &= target.preserves_token;
            }
        }
        let delegations: Vec<_> =
            calls.iter().filter(|(callee, ..)| unsafe_targets.contains(callee)).collect();
        if delegations.is_empty() {
            return None;
        }
        // A guard covers the recipient it names, and no other. The recipient is what every
        // delegation binds to the callee's first parameter, the token what it binds to the
        // second, as the canonical `_mint(address to, uint256 tokenId)` orders them.
        let forwards = |index: usize, var: Option<VariableId>| {
            var.is_some_and(|var| {
                delegations.iter().all(|&&(callee, args, _)| {
                    self.arg(callee, args, index).and_then(|expr| underlying_var(self.gcx, expr))
                        == Some(var)
                })
            })
        };
        let only_to_recipient = forwards(0, recipient);
        // The token every delegation credits, when they all name the same variable: the
        // recipient may accept one token and refuse another, so a guard is only about the token
        // it was asked about. A token that is not a plain variable, or a mutable state variable
        // that an intervening call may move under the guard's feet, cannot be matched.
        let mut token = None;
        let mut token_consistent = true;
        for &&(callee, args, _) in &delegations {
            let minted = self.arg(callee, args, 1).and_then(|expr| underlying_var(self.gcx, expr));
            match minted.filter(|&minted| keeps_its_value(self.gcx, minted)) {
                Some(minted) => {
                    token_consistent &= token.is_none_or(|token| token == minted);
                    token = Some(minted);
                }
                None => token_consistent = false,
            }
        }
        // Modifier expansion may supply a code-less proof before the body or a callback guard
        // after it. The body is still read in order because reassigning the recipient or token
        // can make either guard name a different value from the delegation.
        let guarded = |recipient, token, seed| {
            let mut walk = self.modifier_coverage_at_body(function, recipient, token, seed);
            let mut walker = GuardWalker {
                cx: self,
                recipient,
                token,
                delegations: &unsafe_targets,
                unstable_code_delegations: &unstable_code_targets,
                seen: &mut Vec::new(),
            };
            walker.walk(body.stmts, &mut walk);
            !walk.failed && !walk.pending
        };
        // A proof that the recipient has no code is independent of the token being minted, so
        // the recipient stands in both identity slots: a callback guard cannot type-check with
        // an address as its token. This lets an address-only helper or modifier establish
        // coverage and permits computed or remapped token arguments.
        if only_to_recipient
            && targets_preserve_recipient
            && let Some(recipient) = recipient
            && guarded(recipient, recipient, GuardCoverage::None)
        {
            return None;
        }
        if only_to_recipient
            && token_consistent
            && targets_preserve_recipient
            && targets_preserve_token
            && let Some(recipient) = recipient
            && let Some(token) = token
            && guarded(recipient, token, GuardCoverage::None)
        {
            return None;
        }
        // A guard in an outer override needs every intermediate override to preserve the
        // identities it relies on: the recipient for a code-less proof, and both recipient and
        // token for a callback. This summary is propagated only to callers; the current
        // override's own guard above may legitimately check a remapped local value.
        let preserves = |index: usize| {
            function.parameters.get(index).is_some_and(|&var| {
                !body.stmts.iter().any(|stmt| self.mutates_var(stmt, var))
                    && !function.modifiers.iter().any(|modifier| {
                        modifier.args.exprs().any(|arg| self.expr_mutates_var(arg, var))
                    })
                    && forwards(index, Some(var))
            })
        };
        // A caller's code-less proof remains valid through this override only when no path can
        // change account code before reaching a delegated mint.
        let preserves_code_length = recipient
            .is_some_and(|recipient| guarded(recipient, recipient, GuardCoverage::CodeLess));
        Some(UnsafeMintTarget {
            preserves_recipient: targets_preserve_recipient && preserves(0),
            preserves_token: targets_preserve_token && preserves(1),
            preserves_code_length,
        })
    }

    /// Runs `stmt_matches`/`expr_matches` over a subtree and reports whether either held.
    fn any_in_stmts(
        self,
        stmts: &'gcx [Stmt<'gcx>],
        stmt_matches: impl FnMut(&'gcx Stmt<'gcx>) -> bool,
        expr_matches: impl FnMut(&'gcx Expr<'gcx>) -> bool,
    ) -> bool {
        let mut finder = Finder { gcx: self.gcx, stmt_matches, expr_matches };
        stmts.iter().any(|stmt| finder.visit_stmt(stmt).is_break())
    }

    fn any_in_expr(
        self,
        expr: &'gcx Expr<'gcx>,
        expr_matches: impl FnMut(&'gcx Expr<'gcx>) -> bool,
    ) -> bool {
        Finder { gcx: self.gcx, stmt_matches: |_| false, expr_matches }.visit_expr(expr).is_break()
    }

    /// Every resolved call in a subtree, in source order.
    fn calls(self, stmts: &'gcx [Stmt<'gcx>]) -> Vec<Call<'gcx>> {
        let mut calls = Vec::new();
        self.any_in_stmts(
            stmts,
            |_| false,
            |expr| {
                if let ExprKind::Call(_, args) = &expr.kind
                    && let Some(function_id) = self.resolved_callee(expr)
                {
                    calls.push((function_id, args, expr.span));
                }
                false
            },
        );
        calls
    }

    /// The function a call expression dispatches to, as the type checker resolved it.
    fn resolved_callee(self, expr: &Expr<'_>) -> Option<FunctionId> {
        let ExprKind::Call(callee, ..) = &expr.kind else { return None };
        self.gcx.resolved_function(callee)
    }

    fn callee_fn(self, expr: &Expr<'_>) -> Option<&'gcx TyFn<'gcx>> {
        let ExprKind::Call(callee, ..) = &expr.kind else { return None };
        match self.gcx.type_of_expr(callee.peel_parens().id)?.kind {
            TyKind::Fn(function_ty) => Some(function_ty),
            _ => None,
        }
    }

    /// The declaration a call executes in the current EVM frame. A public function called by
    /// name is internal here, while `this.f()` and other external calls run in another frame
    /// whose assembly `return` cannot bypass the caller's later statements.
    fn resolved_internal_callee(self, expr: &Expr<'_>) -> Option<FunctionId> {
        let function_ty = self.callee_fn(expr)?;
        function_ty.is_internal().then_some(function_ty.function_id).flatten()
    }

    /// Whether a call dispatches through an internal function-pointer variable whose target is
    /// not available from the callee type. Such a target may contain assembly that leaves the
    /// frame, so exit analysis must treat the call conservatively.
    fn is_unresolved_internal_pointer_call(self, expr: &Expr<'_>) -> bool {
        let ExprKind::Call(callee, ..) = &expr.kind else { return false };
        self.callee_fn(expr).is_some_and(|f| f.is_internal() && f.function_id.is_none())
            && matches!(callee.peel_parens().kind, ExprKind::Ident(_))
            && self.gcx.resolved_variable(callee).is_some()
    }

    /// The argument a call binds to the callee's parameter at `index`, positional or named.
    fn arg(
        self,
        function_id: FunctionId,
        args: &'gcx CallArgs<'gcx>,
        index: usize,
    ) -> Option<&'gcx Expr<'gcx>> {
        let function = self.gcx.hir.function(function_id);
        arg_for_param(self.gcx, function_id, *function.parameters.get(index)?, args)
    }

    /// Whether a resolved declaration is the ERC721 receiver hook: the exact name, the exact
    /// `(address, address, uint256, bytes)` shape, and an externally callable declaration of a
    /// non-library contract. A same-name function of an unrelated interface answers on a
    /// different selector, and an attached library or free function runs in the minting
    /// contract without any external call.
    fn is_receiver_hook(self, function_id: FunctionId) -> bool {
        let function = self.gcx.hir.function(function_id);
        let Some(contract) = function.contract else { return false };
        let &[from, to, id, data] = function.parameters else { return false };
        let kind = |vid: VariableId| &self.gcx.hir.variable(vid).ty.kind;
        named(function, "onERC721Received")
            && !self.gcx.hir.contract(contract).kind.is_library()
            && matches!(function.visibility, Visibility::Public | Visibility::External)
            && is_address_type(&self.gcx.hir, from)
            && is_address_type(&self.gcx.hir, to)
            && matches!(kind(id), TypeKind::Elementary(ElementaryType::UInt(_)))
            && matches!(kind(data), TypeKind::Elementary(ElementaryType::Bytes))
    }

    /// Whether an expression is the accepting answer, `onERC721Received`'s selector: the
    /// literal, a conversion of it, a `constant` holding it, or a `selector` member resolving to
    /// the receiver hook itself. The member is resolved rather than matched by name: spelled on
    /// a same-name function of another shape, `.selector` is a different value. An `immutable`
    /// or a state variable is unknown here and does not exempt.
    fn is_received_selector(self, expr: &Expr<'gcx>) -> bool {
        let expr = expr.peel_parens();
        match &expr.kind {
            ExprKind::Lit(lit) => {
                matches!(&lit.kind, LitKind::Number(value) if *value == U256::from(ERC721_RECEIVED))
            }
            ExprKind::Call(callee, args)
                if matches!(callee.peel_parens().kind, ExprKind::Type(..)) =>
            {
                args.len() == 1
                    && args.exprs().next().is_some_and(|inner| {
                        self.selector_cast_preserves(expr, inner)
                            && self.is_received_selector(inner)
                    })
            }
            ExprKind::Member(base, member) => {
                member.as_str() == "selector"
                    && self.gcx.resolved_function(base).is_some_and(|id| self.is_receiver_hook(id))
            }
            // A constant is worth what it holds.
            ExprKind::Ident(_) => self.gcx.resolved_variable(expr).is_some_and(|vid| {
                let variable = self.gcx.hir.variable(vid);
                variable.is_constant()
                    && variable.initializer.is_some_and(|init| self.is_received_selector(init))
            }),
            _ => false,
        }
    }

    /// Whether a cast preserves the recognized selector's value and byte alignment. A recognized
    /// integer is exactly the positive selector, so any integer width of at least 32 bits keeps
    /// it. Fixed bytes are left-aligned while integers are right-aligned, so crossing between
    /// them is only trusted at the four-byte boundary.
    fn selector_cast_preserves(self, cast: &Expr<'_>, inner: &Expr<'_>) -> bool {
        let encoding = |expr: &Expr<'_>| match self.gcx.type_of_expr(expr.peel_parens().id)?.kind {
            TyKind::IntLiteral(..) => Some(SelectorEncoding::Literal),
            TyKind::Elementary(ElementaryType::Int(size) | ElementaryType::UInt(size)) => {
                Some(SelectorEncoding::Integer(size.bits()))
            }
            TyKind::Elementary(ElementaryType::FixedBytes(size)) => {
                Some(SelectorEncoding::FixedBytes(size.bytes()))
            }
            _ => None,
        };
        matches!(
            (encoding(inner), encoding(cast)),
            (
                Some(SelectorEncoding::Literal | SelectorEncoding::Integer(_)),
                Some(SelectorEncoding::Integer(32..) | SelectorEncoding::FixedBytes(4))
            ) | (Some(SelectorEncoding::FixedBytes(4)), Some(SelectorEncoding::Integer(32)))
                | (
                    Some(SelectorEncoding::FixedBytes(4..)),
                    Some(SelectorEncoding::FixedBytes(4..))
                )
        )
    }

    /// Whether executing `stmt` always reverts, undoing everything the transaction did. Only a
    /// revert counts, see [`Self::may_return`] for the escapes that leave the transaction
    /// standing.
    fn branch_always_reverts(self, stmt: &'gcx Stmt<'gcx>) -> bool {
        match &stmt.kind {
            StmtKind::Revert(_) => !self.may_return(stmt),
            StmtKind::Expr(expr) => is_revert_call(self.gcx, expr) && !self.may_return(stmt),
            // Read in order: a `revert` further down is only reached when nothing before it can
            // leave the function on its own.
            StmtKind::Block(block) | StmtKind::UncheckedBlock(block) => block
                .stmts
                .iter()
                .find_map(|stmt| {
                    self.branch_always_reverts(stmt)
                        .then_some(true)
                        .or_else(|| self.may_return(stmt).then_some(false))
                })
                .unwrap_or(false),
            StmtKind::If(cond, then, Some(otherwise)) => {
                !self.expr_contains_frame_ending_assembly(cond)
                    && self.branch_always_reverts(then)
                    && self.branch_always_reverts(otherwise)
            }
            _ => false,
        }
    }
}
