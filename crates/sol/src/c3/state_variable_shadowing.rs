// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! C3 `state-variable-shadowing` (high/state_variable_shadowing.rs): a
//! state variable, not constant, declared again under the same name in a
//! base contract at any depth, in a file whose pragma allows a compiler
//! older than 0.6 (from 0.6 this is a compile error). C3 reports the
//! variable in the derived contract.
//!
//! C1 rejects such a file in semantic analysis, so the port works on the
//! syntax tree and resolves bases by name among the contracts of the same
//! file. A base in another file is not seen; `docs/sol-c3-gap.md` lists
//! the difference.

use super::{Severity, SolLint, StateVariableShadowing, first_pragma_below};
use crate::linter::{EarlyLintPass, LintContext};
use solar::{
    ast::{ItemContract, ItemKind, SourceUnit, VarMut, VariableDefinition},
    interface::Symbol,
};
use std::collections::{HashMap, HashSet};

declare_c3_lint!(
    STATE_VARIABLE_SHADOWING,
    Severity::Med,
    "state-variable-shadowing",
    "state variable shadows one in a base contract"
);

fn shadowable<'a, 'ast>(
    c: &'a ItemContract<'ast>,
) -> impl Iterator<Item = &'a VariableDefinition<'ast>> {
    c.body.iter().filter_map(|item| match &item.kind {
        ItemKind::Variable(v) if v.mutability != Some(VarMut::Constant) => Some(v),
        _ => None,
    })
}

impl<'ast> EarlyLintPass<'ast> for StateVariableShadowing {
    fn check_full_source_unit(
        &mut self,
        ctx: &LintContext<'ast, '_>,
        unit: &'ast SourceUnit<'ast>,
    ) {
        if !first_pragma_below(unit, 6) {
            return;
        }
        let contracts: HashMap<Symbol, &ItemContract<'_>> = unit
            .items
            .iter()
            .filter_map(|item| match &item.kind {
                ItemKind::Contract(c) => Some((c.name.name, c)),
                _ => None,
            })
            .collect();
        for contract in contracts.values() {
            // Every base at any depth, each once (a cycle does not compile,
            // but must not loop here).
            let mut seen = HashSet::new();
            let mut todo: Vec<Symbol> = contract.bases.iter().map(|b| b.name.last().name).collect();
            let mut inherited = HashSet::new();
            while let Some(name) = todo.pop() {
                if !seen.insert(name) {
                    continue;
                }
                let Some(base) = contracts.get(&name) else { continue };
                inherited.extend(shadowable(base).filter_map(|v| v.name.map(|n| n.name)));
                todo.extend(base.bases.iter().map(|b| b.name.last().name));
            }
            for var in shadowable(contract) {
                if var.name.is_some_and(|n| inherited.contains(&n.name)) {
                    ctx.emit(&STATE_VARIABLE_SHADOWING, var.span);
                }
            }
        }
    }
}
