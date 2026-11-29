// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! C3 `large-numeric-literal` (low/large_numeric_literal.rs): a number
//! literal written out in full where scientific notation would read better.
//! C3 takes each Solidity number literal as written (without its unit, so
//! `10000 ether` counts), drops the `_` separators, and reports it when it
//! ends in `0000` and neither starts with `0x` nor holds an `e`. A decimal
//! such as `1.0000` counts; one in scientific notation with a capital
//! `E` (`1E4`) is not excluded. Literals in inline assembly are Yul
//! literals, which C3 does not read. C3 reports the literal.

use super::{LargeNumericLiteral, Severity, SolLint};
use crate::linter::{EarlyLintPass, LintContext};
use solar::{
    ast::{self, LitKind, visit::Visit},
    interface::Span,
};
use std::ops::ControlFlow;

declare_c3_lint!(
    LARGE_NUMERIC_LITERAL,
    Severity::Info,
    "large-numeric-literal",
    "large number literal could use scientific notation"
);

/// C3's test on a number literal's text.
fn large(text: &str) -> bool {
    let text = text.replace('_', "");
    text.ends_with("0000") && !text.starts_with("0x") && !text.contains('e')
}

#[derive(Default)]
struct Literals(Vec<Span>);

impl<'ast> Visit<'ast> for Literals {
    type BreakValue = ();

    fn visit_expr(&mut self, expr: &'ast ast::Expr<'ast>) -> ControlFlow<()> {
        if let ast::ExprKind::Lit(lit, _) = &expr.kind
            && matches!(
                lit.kind,
                LitKind::Number(_) | LitKind::BigNumber(_) | LitKind::Rational(..) | LitKind::Address(_)
            )
            && large(lit.symbol.as_str())
        {
            self.0.push(lit.span);
        }
        self.walk_expr(expr)
    }
}

impl<'ast> EarlyLintPass<'ast> for LargeNumericLiteral {
    fn check_full_source_unit(&mut self, ctx: &LintContext<'ast, '_>, unit: &'ast ast::SourceUnit<'ast>) {
        let mut found = Literals::default();
        let _ = found.visit_source_unit(unit);
        for span in found.0 {
            ctx.emit(&LARGE_NUMERIC_LITERAL, span);
        }
    }
}
