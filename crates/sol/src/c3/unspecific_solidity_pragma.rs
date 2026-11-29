// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! C3 `unspecific-solidity-pragma` (low/unspecific_solidity_pragma.rs): a
//! `pragma solidity` with a `^`, `>`, `>=`, `<` or `<=` comparator, which
//! lets the file build on more than one compiler. As in C3, a `~` or a
//! hyphen range is not reported, and a file that defines a library is
//! skipped, since a library is meant to build on its users' compilers.

use super::{Severity, SolLint, UnspecificSolidityPragma};
use crate::linter::{EarlyLintPass, LintContext};
use solar::ast::{ItemKind, PragmaTokens, SemverOp, SemverReqComponentKind, SourceUnit};

declare_c3_lint!(
    UNSPECIFIC_SOLIDITY_PRAGMA,
    Severity::Info,
    "unspecific-solidity-pragma",
    "solidity pragma allows a range of compilers"
);

impl<'ast> EarlyLintPass<'ast> for UnspecificSolidityPragma {
    fn check_full_source_unit(
        &mut self,
        ctx: &LintContext<'ast, '_>,
        unit: &'ast SourceUnit<'ast>,
    ) {
        if unit.items.iter().any(|item| {
            matches!(&item.kind, ItemKind::Contract(c) if c.kind.is_library())
        }) {
            return;
        }
        for item in unit.items.iter() {
            let ItemKind::Pragma(pragma) = &item.kind else { continue };
            let PragmaTokens::Version(name, req) = &pragma.tokens else { continue };
            if name.as_str() != "solidity" {
                continue;
            }
            let wide = req.dis.iter().flat_map(|con| con.components.iter()).any(|c| {
                matches!(
                    c.kind,
                    SemverReqComponentKind::Op(
                        Some(
                            SemverOp::Caret
                                | SemverOp::Greater
                                | SemverOp::GreaterEq
                                | SemverOp::Less
                                | SemverOp::LessEq
                        ),
                        _
                    )
                )
            });
            if wide {
                ctx.emit(&UNSPECIFIC_SOLIDITY_PRAGMA, item.span);
            }
        }
    }
}
