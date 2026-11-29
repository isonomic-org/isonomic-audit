// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! C3 `block-timestamp-deadline` (low/block_timestamp_deadline.rs):
//! `block.timestamp` passed as the deadline of a swap, which then never
//! expires, so a validator can hold the transaction back and run it when
//! the price suits. C3 reports two shapes:
//!
//! - a call of a router member named after one of the nine swap functions
//!   of the second router version (`swapExactTokensForTokens` and its kin)
//!   whose last argument is `block.timestamp`;
//! - a struct constructor named after one of the four parameter structs of
//!   the third version (`ExactInputSingleParams`, `ExactInputParams`,
//!   `ExactOutputSingleParams`, `ExactOutputParams`) with `block.timestamp`
//!   among its arguments.
//!
//! As in C3, the callee must be a plain member access (a call with options,
//! `r.swapExactETHForTokens{value: v}(...)`, is not one) or a plain name
//! (`Router.ExactInputParams(...)` is not one), and the argument must be
//! `block.timestamp` itself, not in parentheses. C3's test contract for the
//! second version imports interfaces C1 cannot resolve here, so the port
//! reads the syntax tree; it takes a call by one of the four struct names
//! for a struct constructor, which C3 tells from the compiler's types
//! (`docs/sol-c3-gap.md`).

use super::{BlockTimestampDeadline, Severity, SolLint};
use crate::linter::{EarlyLintPass, LintContext};
use solar::ast::{CallArgsKind, Expr, ExprKind};

declare_c3_lint!(
    BLOCK_TIMESTAMP_DEADLINE,
    Severity::Low,
    "block-timestamp-deadline",
    "`block.timestamp` as a swap deadline offers no protection"
);

const SWAPS: &[&str] = &[
    "swapExactTokensForTokens",
    "swapTokensForExactTokens",
    "swapExactETHForTokens",
    "swapTokensForExactETH",
    "swapExactTokensForETH",
    "swapETHForExactTokens",
    "swapExactTokensForTokensSupportingFeeOnTransferTokens",
    "swapExactETHForTokensSupportingFeeOnTransferTokens",
    "swapExactTokensForETHSupportingFeeOnTransferTokens",
];

const PARAMS: &[&str] =
    &["ExactInputSingleParams", "ExactInputParams", "ExactOutputSingleParams", "ExactOutputParams"];

fn is_block_timestamp(expr: &Expr<'_>) -> bool {
    matches!(&expr.kind, ExprKind::Member(base, member)
        if member.as_str() == "timestamp"
            && matches!(&base.kind, ExprKind::Ident(id) if id.as_str() == "block"))
}

impl<'ast> EarlyLintPass<'ast> for BlockTimestampDeadline {
    fn check_expr(&mut self, ctx: &LintContext, expr: &'ast Expr<'ast>) {
        let ExprKind::Call(callee, args) = &expr.kind else { return };
        // The arguments as written, values only for named ones.
        let values: Vec<&Expr<'_>> = match &args.kind {
            CallArgsKind::Unnamed(exprs) => exprs.iter().map(|e| &**e).collect(),
            CallArgsKind::Named(named) => named.iter().map(|a| &*a.value).collect(),
        };
        let found = match &callee.kind {
            ExprKind::Member(_, name) if SWAPS.contains(&name.as_str()) => {
                values.last().is_some_and(|last| is_block_timestamp(last))
            }
            ExprKind::Ident(name) if PARAMS.contains(&name.as_str()) => {
                values.iter().any(|v| is_block_timestamp(v))
            }
            _ => false,
        };
        if found {
            ctx.emit(&BLOCK_TIMESTAMP_DEADLINE, expr.span);
        }
    }
}
