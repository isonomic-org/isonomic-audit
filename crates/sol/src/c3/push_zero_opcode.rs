// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! C3 `push-zero-opcode` (low/push_0_opcode.rs): a `pragma solidity` that
//! C3 takes to allow 0.8.20 or later, whose default target emits `PUSH0`,
//! which some chains do not support. C3's own test of the requirement is
//! kept as written, though it misses some such pragmas (`0.8.24`) and
//! takes some others (`>=0.8.0 <0.8.20`): with one comparator, `^` or `~`
//! on 0.8 or later, any `>` or `>=`, or exactly 0.8.20; with two, a `<` or
//! `<=` second bound above 0.8.19. Every `pragma solidity` of the file is
//! checked and reported.

use super::{PushZeroOpcode, Severity, SolLint};
use crate::linter::{EarlyLintPass, LintContext};
use solar::ast::{
    Item, ItemKind, PragmaTokens, SemverOp, SemverReq, SemverReqComponentKind, SemverVersion,
    SemverVersionNumber,
};

declare_c3_lint!(
    PUSH_ZERO_OPCODE,
    Severity::Low,
    "push-zero-opcode",
    "solidity pragma allows 0.8.20 or later, which emits PUSH0"
);

impl<'ast> EarlyLintPass<'ast> for PushZeroOpcode {
    fn check_item(&mut self, ctx: &LintContext, item: &'ast Item<'ast>) {
        if let ItemKind::Pragma(pragma) = &item.kind
            && let PragmaTokens::Version(name, req) = &pragma.tokens
            && name.as_str() == "solidity"
            && allows_above_0_8_19(req)
        {
            ctx.emit(&PUSH_ZERO_OPCODE, item.span);
        }
    }
}

/// A version number as C3's semver parse leaves it: absent or a wildcard
/// is no number.
fn number(n: Option<&SemverVersionNumber>) -> Option<u64> {
    match n {
        Some(SemverVersionNumber::Number(n)) => Some(u64::from(*n)),
        _ => None,
    }
}

fn parts(v: &SemverVersion) -> (Option<u64>, Option<u64>, Option<u64>) {
    (number(Some(&v.major)), number(v.minor.as_ref()), number(v.patch.as_ref()))
}

/// C3's `version_req_allows_above_0_8_19`, on the comparators of a
/// requirement with no `||`. A hyphen range does not parse in C3 and
/// counts as no match.
fn allows_above_0_8_19(req: &SemverReq<'_>) -> bool {
    let [con] = &req.dis[..] else { return false };
    let mut comparators = Vec::new();
    for c in con.components.iter() {
        match &c.kind {
            SemverReqComponentKind::Op(op, v) => comparators.push((op.unwrap_or(SemverOp::Exact), v)),
            SemverReqComponentKind::Range(..) => return false,
        }
    }
    match comparators[..] {
        [(op, v)] => {
            let (major, minor, patch) = parts(v);
            match op {
                SemverOp::Tilde | SemverOp::Caret => {
                    major.is_some_and(|m| m > 0) || minor >= Some(8)
                }
                SemverOp::Greater | SemverOp::GreaterEq => true,
                SemverOp::Exact => major == Some(0) && minor == Some(8) && patch == Some(20),
                _ => false,
            }
        }
        [_, (op, v)] => {
            let (major, minor, patch) = parts(v);
            matches!(op, SemverOp::Less | SemverOp::LessEq)
                && (major.is_some_and(|m| m > 0)
                    || minor > Some(8)
                    || (minor == Some(8) && patch >= Some(20)))
        }
        _ => false,
    }
}
