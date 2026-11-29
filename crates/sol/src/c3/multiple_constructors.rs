// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! C3 `multiple-constructors` (high/multiple_constructors.rs): a contract
//! with more than one constructor. Before 0.5 a function named after its
//! contract was a constructor too, and the compiler's AST C3 reads marks it
//! so; C1's syntax tree keeps it a function, so the port counts it here.

use super::{MultipleConstructors, Severity, SolLint};
use crate::linter::{EarlyLintPass, LintContext};
use solar::ast::{FunctionKind, ItemContract, ItemKind};

declare_c3_lint!(
    MULTIPLE_CONSTRUCTORS,
    Severity::Med,
    "multiple-constructors",
    "contract has more than one constructor"
);

impl<'ast> EarlyLintPass<'ast> for MultipleConstructors {
    fn check_item_contract(&mut self, ctx: &LintContext, contract: &'ast ItemContract<'ast>) {
        let constructors = contract
            .body
            .iter()
            .filter(|item| match &item.kind {
                ItemKind::Function(f) => match f.kind {
                    FunctionKind::Constructor => true,
                    FunctionKind::Function => {
                        f.header.name.is_some_and(|n| n.name == contract.name.name)
                    }
                    _ => false,
                },
                _ => false,
            })
            .count();
        if constructors > 1 {
            ctx.emit(&MULTIPLE_CONSTRUCTORS, contract.name.span);
        }
    }
}
