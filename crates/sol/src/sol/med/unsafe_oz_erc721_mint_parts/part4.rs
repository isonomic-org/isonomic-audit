// Copied from C2 (THIRD_PARTY_NOTICES.md) at 4be7c860532e: Part 4 of crates/lint/src/sol/med/unsafe_oz_erc721_mint.rs
// Copyright the C2 contributors.
// SPDX-License-Identifier: MIT OR Apache-2.0
/// The OpenZeppelin contracts whose `_mint` skips the receiver check. `ERC721` and
/// `ERC721Upgradeable` declare the unchecked `_mint`; in the v4 line, `ERC721Consecutive` and
/// `ERC721ConsecutiveUpgradeable` override it with a construction guard that forwards to the
/// base through `super._mint`, still without a receiver check. In v5 the Consecutive extension
/// overrides `_update` instead, and the two extra names match nothing.
fn is_canonical_erc721(name: &str) -> bool {
    matches!(
        name,
        "ERC721" | "ERC721Upgradeable" | "ERC721Consecutive" | "ERC721ConsecutiveUpgradeable"
    )
}

fn named(function: &hir::Function<'_>, name: &str) -> bool {
    function.name.is_some_and(|n| n.as_str() == name)
}

const fn is_internal(function: &hir::Function<'_>) -> bool {
    matches!(function.visibility, Visibility::Internal | Visibility::Private)
}

const fn is_assembly(stmt: &Stmt<'_>) -> bool {
    matches!(stmt.kind, StmtKind::AssemblyBlock(..))
}

/// Whether the variable cannot change between the delegation and the callback guard. An
/// intervening call can reenter and mutate a state variable after the mint reads it but before
/// the guard does. A local, a parameter, a `constant` or an `immutable` cannot be moved that way.
fn keeps_its_value(gcx: Gcx<'_>, variable: VariableId) -> bool {
    let variable = gcx.hir.variable(variable);
    !variable.kind.is_state() || variable.mutability.is_some()
}

/// Whether an expression writes `var`: `var = x`, `var += x`, `var++` or `delete var`, directly
/// or as one component of a tuple.
fn assigns_to(gcx: Gcx<'_>, expr: &Expr<'_>, var: VariableId) -> bool {
    let Some(target) = write_target(expr) else { return false };
    let mut hit = false;
    for_each_lhs_var(gcx, target, &mut |vid| hit |= vid == var);
    hit
}

/// `revert(...)`, `require(false, ...)` and `assert(false)`.
fn is_revert_call(gcx: Gcx<'_>, expr: &Expr<'_>) -> bool {
    let ExprKind::Call(callee, args) = &expr.peel_parens().kind else { return false };
    is_builtin(gcx, callee, kw::Revert)
        || (is_require_or_assert(gcx, callee) && args.exprs().next().is_some_and(is_literal_false))
}

/// The statements before and after a modifier's single top-level placeholder. More complicated
/// expansion shapes are left uncredited rather than guessing which paths execute the body.
fn modifier_body_sides<'gcx>(
    stmts: &'gcx [Stmt<'gcx>],
) -> Option<(&'gcx [Stmt<'gcx>], &'gcx [Stmt<'gcx>])> {
    let placeholders =
        stmts.iter().enumerate().filter(|(_, stmt)| matches!(stmt.kind, StmtKind::Placeholder));
    let index = unique(placeholders.map(|(index, _)| index))?;
    Some((&stmts[..index], &stmts[index + 1..]))
}
