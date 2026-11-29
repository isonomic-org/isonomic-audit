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
//! `pragma solidity` allows a 0.6 or later release (any later 0.x or 1.x
//! release too), or that has none.

use super::{Severity, SolLint, YulReturn, solidity_pragma};
use crate::linter::{EarlyLintPass, LintContext};
use solar::{
    ast::{
        self, SemverReq, SemverReqComponentKind, SemverVersion, SemverVersionNumber,
        visit::Visit, yul,
    },
    interface::Span,
};
use std::ops::ControlFlow;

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

/// Whether the requirement allows a release from 0.6.0 on, whose AST
/// holds the Yul of an assembly block, with no upper limit (a later 0.x or
/// a 1.x too). For each `&&` group of comparators the lowest version it
/// allows at or above 0.6.0, if any, is 0.6.0 itself or sits at one of the
/// group's bounds: the bound, or the next patch, minor or major release
/// after it. So trying those versions decides it.
pub(crate) fn allows_yul_ast(req: &SemverReq<'_>) -> bool {
    let at_least = |v: (u32, u32, u32)| v >= (0, 6, 0);
    let mut tries = vec![(0, 6, 0)];
    for con in req.dis.iter() {
        for c in con.components.iter() {
            let bounds = match &c.kind {
                SemverReqComponentKind::Op(_, v) => vec![v],
                SemverReqComponentKind::Range(l, r) => vec![l, r],
            };
            for v in bounds {
                let num = |n: Option<&SemverVersionNumber>| match n {
                    Some(SemverVersionNumber::Number(n)) => *n,
                    _ => 0,
                };
                let (ma, mi, pa) = (num(Some(&v.major)), num(v.minor.as_ref()), num(v.patch.as_ref()));
                tries.extend([(ma, mi, pa), (ma, mi, pa + 1), (ma, mi + 1, 0), (ma + 1, 0, 0)]);
            }
        }
    }
    tries.into_iter().filter(|&v| at_least(v)).any(|(ma, mi, pa)| {
        req.matches(&SemverVersion {
            span: Span::DUMMY,
            major: SemverVersionNumber::Number(ma),
            minor: Some(SemverVersionNumber::Number(mi)),
            patch: Some(SemverVersionNumber::Number(pa)),
        })
    })
}

impl<'ast> EarlyLintPass<'ast> for YulReturn {
    fn check_full_source_unit(&mut self, ctx: &LintContext<'ast, '_>, unit: &'ast ast::SourceUnit<'ast>) {
        if solidity_pragma(unit).is_some_and(|req| !allows_yul_ast(req)) {
            return;
        }
        let mut found = Returns::default();
        let _ = found.visit_source_unit(unit);
        for span in found.0 {
            ctx.emit(&YUL_RETURN, span);
        }
    }
}
