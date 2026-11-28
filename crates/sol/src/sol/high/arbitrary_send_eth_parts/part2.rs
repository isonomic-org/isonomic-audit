// Copied from C2 (THIRD_PARTY_NOTICES.md) at 4be7c860532e: Part 2 of crates/lint/src/sol/high/arbitrary_send_eth.rs
// Copyright the C2 contributors.
// SPDX-License-Identifier: MIT OR Apache-2.0
/// Looks through parens, `payable(..)`, address-like casts and integer casts.
fn peel_casts<'a>(gcx: Gcx<'_>, expr: &'a Expr<'a>) -> &'a Expr<'a> {
    let expr = expr.peel_parens();
    match &expr.kind {
        ExprKind::Payable(inner) => peel_casts(gcx, inner),
        ExprKind::Call(callee, args)
            if is_address_like_cast(gcx, callee) || is_numeric_cast(callee) =>
        {
            args.exprs().next().map_or(expr, |expr| peel_casts(gcx, expr))
        }
        _ => expr,
    }
}

/// `uint<N>(..)` / `int<N>(..)` cast head.
fn is_numeric_cast(callee: &Expr<'_>) -> bool {
    matches!(
        &callee.peel_parens().kind,
        ExprKind::Type(hir::Type {
            kind: TypeKind::Elementary(ElementaryType::UInt(_) | ElementaryType::Int(_)),
            ..
        })
    )
}

/// An address literal or the integer literal `0`.
fn is_trusted_literal(expr: &Expr<'_>) -> bool {
    matches!(&expr.kind, ExprKind::Lit(lit) if matches!(lit.kind, LitKind::Address(_)))
        || is_literal_zero(expr)
}

fn expr_is_function<'gcx>(gcx: Gcx<'gcx>, expr: &'gcx Expr<'gcx>) -> bool {
    gcx.type_of_expr(expr.peel_parens().id)
        .is_some_and(|ty| matches!(ty.peel_refs().kind, TyKind::Fn(_)))
}

fn expr_is_array_or_bytes<'gcx>(gcx: Gcx<'gcx>, expr: &'gcx Expr<'gcx>) -> bool {
    gcx.type_of_expr(expr.peel_parens().id).is_some_and(|ty| {
        matches!(
            ty.peel_refs().kind,
            TyKind::Array(..) | TyKind::DynArray(_) | TyKind::Elementary(ElementaryType::Bytes)
        )
    })
}
