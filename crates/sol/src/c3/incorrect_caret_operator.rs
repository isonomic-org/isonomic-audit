// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! C3 `incorrect-caret-operator` (high/incorrect_caret_operator.rs): `^`
//! (bitwise xor) with an operand that is a decimal number literal, or a
//! constant initialized with one, where a power (`**`) was likely meant.
//! Hexadecimal literals are left out, since they usually go with bitwise
//! operations. An operand in parentheses is not looked into, as in C3.

use super::{IncorrectCaretOperator, Severity, SolLint};
use crate::linter::{LateLintPass, LintContext};
use solar::{
    ast::{BinOpKind, LitKind, VarMut},
    sema::{
        Gcx,
        hir::{self, ExprKind},
    },
};

declare_c3_lint!(
    INCORRECT_CARET_OPERATOR,
    Severity::High,
    "incorrect-caret-operator",
    "`^` is bitwise xor, not a power"
);

/// A decimal number literal, as C3 tells it: a number whose text does not
/// start with `0x`.
fn decimal_literal(expr: &hir::Expr<'_>) -> bool {
    matches!(&expr.kind, ExprKind::Lit(lit)
        if matches!(lit.kind, LitKind::Number(_) | LitKind::BigNumber(_) | LitKind::Rational(..))
            && !lit.symbol.as_str().starts_with("0x"))
}

impl<'gcx> LateLintPass<'gcx> for IncorrectCaretOperator {
    fn check_expr(&mut self, ctx: &LintContext, gcx: Gcx<'gcx>, expr: &'gcx hir::Expr<'gcx>) {
        let ExprKind::Binary(lhs, op, rhs) = &expr.kind else { return };
        if op.kind != BinOpKind::BitXor {
            return;
        }
        let suspect = [lhs, rhs].into_iter().any(|side| {
            decimal_literal(side)
                || (matches!(side.kind, ExprKind::Ident(_))
                    && gcx.resolved_variable(side).is_some_and(|vid| {
                        let var = gcx.hir.variable(vid);
                        var.mutability == Some(VarMut::Constant)
                            && var.initializer.is_some_and(decimal_literal)
                    }))
        });
        if suspect {
            ctx.emit(&INCORRECT_CARET_OPERATOR, expr.span);
        }
    }
}
