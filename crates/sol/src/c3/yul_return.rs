// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! C3 `yul-return` (high/yul_return.rs): a call of the Yul `return`
//! builtin in inline assembly. It halts the whole call, so nothing after
//! it runs, the code after the assembly block included. C3 reports every
//! Yul function call so named, wherever it sits in the block (in a Yul
//! function, a branch or a loop of the block too), at the call.
//!
//! C3 reads the Yul from the compiler's AST, which compilers before 0.6
//! do not give: they export an assembly block as a string, so C3 sees no
//! call in it. The port reports only in a file whose first
//! `pragma solidity` allows a 0.6 or later release, or that has none.

use super::{Severity, SolLint, YulReturn, pragma_allows, solidity_pragma};
use crate::linter::{EarlyLintPass, LintContext};
use solar::{
    ast::{self, visit::Visit, yul},
    interface::Span,
};
use std::ops::{ControlFlow, RangeInclusive};

declare_c3_lint!(
    YUL_RETURN,
    Severity::High,
    "yul-return",
    "`return` in inline assembly halts the whole call"
);

/// The span of every Yul call named `return`.
#[derive(Default)]
struct Returns(Vec<Span>);

impl<'ast> Visit<'ast> for Returns {
    type BreakValue = ();

    fn visit_yul_expr(&mut self, expr: &'ast yul::Expr<'ast>) -> ControlFlow<()> {
        if let yul::ExprKind::Call(call) = &expr.kind
            && call.name.as_str() == "return"
        {
            self.0.push(expr.span);
        }
        self.walk_yul_expr(expr)
    }
}

/// Versions from 0.6 on, whose AST holds the Yul of an assembly block:
/// every `0.minor.patch` up to 0.20.99, past the releases so far.
fn with_yul_ast() -> Vec<(u32, RangeInclusive<u32>)> {
    (6..=20).map(|minor| (minor, 0..=99)).collect()
}

impl<'ast> EarlyLintPass<'ast> for YulReturn {
    fn check_full_source_unit(&mut self, ctx: &LintContext<'ast, '_>, unit: &'ast ast::SourceUnit<'ast>) {
        if solidity_pragma(unit).is_some() && !pragma_allows(unit, &with_yul_ast()) {
            return;
        }
        let mut found = Returns::default();
        let _ = found.visit_source_unit(unit);
        for span in found.0 {
            ctx.emit(&YUL_RETURN, span);
        }
    }
}
