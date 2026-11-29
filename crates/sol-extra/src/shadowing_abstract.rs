// Copyright 2026 Anud Inc.
// Ported from C4 (THIRD_PARTY_NOTICES.md) at 97c1d10d8107:
// detectors/shadowing/abstract.py and
// detectors/shadowing/common.py. Copyright the C4 contributors.
// SPDX-License-Identifier: AGPL-3.0-only

//! C4 `shadowing-abstract`: a state variable that shadows one of a base
//! contract which implements nothing. For each contract, C4 takes the
//! bases none of whose functions and modifiers, inherited ones included,
//! has a body, and reports each state variable the contract declares
//! with the name of one those bases declare. A storage gap is left out: a
//! private `uint256` array named `__gap` that is the last state variable
//! the contract declares.
//!
//! Compilers from 0.6 on reject a state variable that redeclares a visible
//! one, and C1 rejects it whatever the version, so the port has two
//! passes. Where the base's variable is private, the file passes semantic
//! analysis, and a pass over the semantic model finds the bases, in any
//! file; it reads the variables a contract of the project declares from
//! the syntax tree. Where it is not private, C1 rejects the file and only
//! the syntax tree is there: a pass over it resolves the bases by name
//! among the contracts of the same file, and leaves out a base whose own
//! bases are not all in the file, since it cannot tell whether they
//! implement anything (`docs/sol-c4-gap.md`).

use crate::model::{self, inheritance};
use isonomic_audit_sol::{host::config::lint::Severity, sol::SolLint};
use solar::{
    ast::{self, ElementaryType, ItemContract, ItemKind, SourceUnit, VariableDefinition, Visibility},
    interface::{Span, Symbol},
    sema::{Gcx, hir::ContractId},
};
use solar_lint::{
    EarlyLintPass, Lint, LintContext, ProjectLintContext, ProjectLintPass, ProjectSource,
};
use std::collections::HashMap;

declare_c4_lint!(
    SHADOWING_ABSTRACT,
    Severity::Med,
    "shadowing-abstract",
    "state variable shadows one of a base contract that implements nothing"
);

/// Whether no function or modifier of `cid` or its bases has a body.
fn implements_nothing(gcx: Gcx<'_>, cid: ContractId) -> bool {
    gcx.hir.contract(cid).linearized_bases.iter().all(|&b| {
        gcx.hir.contract(b).functions().all(|f| gcx.hir.function(f).body.is_none())
    })
}

fn name(var: &VariableDefinition<'_>) -> Option<Symbol> {
    var.name.map(|n| n.name)
}

fn private(var: &VariableDefinition<'_>) -> bool {
    var.visibility == Some(Visibility::Private)
}

/// The state variables a contract declares, in order.
fn vars<'a, 'ast>(contract: &'a ItemContract<'ast>) -> Vec<&'a VariableDefinition<'ast>> {
    contract
        .body
        .iter()
        .filter_map(|i| match &i.kind {
            ItemKind::Variable(var) => Some(var),
            _ => None,
        })
        .collect()
}

/// The variables of `own` that shadow one of `fathers`, a storage gap
/// left out: a private `uint256` array named `__gap` declared last.
fn shadowing<'a, 'ast>(
    own: &[&'a VariableDefinition<'ast>],
    fathers: &[Symbol],
) -> Vec<&'a VariableDefinition<'ast>> {
    let gap = |var: &VariableDefinition<'_>| {
        let uint256_array = match &var.ty.kind {
            ast::TypeKind::Array(array) => matches!(
                array.element.kind,
                ast::TypeKind::Elementary(ElementaryType::UInt(size)) if size.bits() == 256
            ),
            _ => false,
        };
        name(var).is_some_and(|n| n.as_str() == "__gap") && uint256_array && private(var)
    };
    own.iter()
        .enumerate()
        .filter(|(i, var)| !(i + 1 == own.len() && gap(var)))
        .filter(|(_, var)| name(var).is_some_and(|n| fathers.contains(&n)))
        .map(|(_, var)| *var)
        .collect()
}

impl<'ast> ProjectLintPass<'ast> for super::ShadowingAbstract {
    fn check_project(&mut self, ctx: &ProjectLintContext<'_, '_>, sources: &[ProjectSource<'ast>]) {
        if !ctx.is_lint_enabled(SHADOWING_ABSTRACT.id()) {
            return;
        }
        let gcx = ctx.gcx();
        let mut declared: HashMap<Span, &ItemContract<'ast>> = HashMap::new();
        for source in sources {
            for item in source.ast.items.iter() {
                if let ItemKind::Contract(contract) = &item.kind {
                    declared.insert(item.span, contract);
                }
            }
        }
        // A base's private variables: as declared when it is in the
        // project, else from the semantic model.
        let private_names = |cid: ContractId| -> Vec<Symbol> {
            let contract = gcx.hir.contract(cid);
            match declared.get(&contract.span) {
                Some(c) => vars(c).into_iter().filter(|v| private(v)).filter_map(name).collect(),
                None => contract
                    .variables()
                    .map(|v| gcx.hir.variable(v))
                    .filter(|v| v.visibility == Some(Visibility::Private))
                    .filter_map(|v| v.name.map(|n| n.name))
                    .collect(),
            }
        };
        for cid in gcx.hir.contract_ids() {
            let contract = gcx.hir.contract(cid);
            let Some(item) = declared.get(&contract.span) else { continue };
            let fathers: Vec<Symbol> = inheritance(gcx, cid)
                .iter()
                .filter(|&&b| implements_nothing(gcx, b))
                .flat_map(|&b| private_names(b))
                .collect();
            for var in shadowing(&vars(item), &fathers) {
                model::emit(ctx, sources, &SHADOWING_ABSTRACT, contract.source, var.span);
            }
        }
    }
}

/// The contracts of a file, by name.
fn by_name<'a, 'ast>(unit: &'a SourceUnit<'ast>) -> HashMap<Symbol, &'a ItemContract<'ast>> {
    unit.items
        .iter()
        .filter_map(|i| match &i.kind {
            ItemKind::Contract(c) => Some((c.name.name, c)),
            _ => None,
        })
        .collect()
}

/// The bases of `contract` at any depth, if all of them are in the file.
fn ancestors<'a, 'ast>(
    contracts: &HashMap<Symbol, &'a ItemContract<'ast>>,
    contract: &ItemContract<'ast>,
) -> Option<Vec<&'a ItemContract<'ast>>> {
    let mut out: Vec<&ItemContract<'ast>> = Vec::new();
    let mut todo: Vec<Symbol> =
        contract.bases.iter().map(|b| b.name.last().name).collect();
    while let Some(base) = todo.pop() {
        let found = *contracts.get(&base)?;
        if out.iter().any(|c| c.name.name == base) || found.name.name == contract.name.name {
            continue;
        }
        todo.extend(found.bases.iter().map(|b| b.name.last().name));
        out.push(found);
    }
    Some(out)
}

fn implements_nothing_ast<'a, 'ast>(
    contracts: &HashMap<Symbol, &'a ItemContract<'ast>>,
    c: &'a ItemContract<'ast>,
) -> bool {
    let Some(mut all) = ancestors(contracts, c) else { return false };
    all.push(c);
    all.iter().all(|c| {
        c.body.iter().all(|i| !matches!(&i.kind, ItemKind::Function(f) if f.body.is_some()))
    })
}

impl<'ast> EarlyLintPass<'ast> for super::ShadowingAbstractRejected {
    fn check_full_source_unit(&mut self, ctx: &LintContext<'ast, '_>, unit: &'ast SourceUnit<'ast>) {
        let contracts = by_name(unit);
        for item in unit.items.iter() {
            let ItemKind::Contract(contract) = &item.kind else { continue };
            let Some(bases) = ancestors(&contracts, contract) else { continue };
            let fathers: Vec<Symbol> = bases
                .iter()
                .filter(|b| implements_nothing_ast(&contracts, b))
                .flat_map(|b| vars(b).into_iter().filter(|v| !private(v)).filter_map(name))
                .collect();
            for var in shadowing(&vars(contract), &fathers) {
                ctx.emit(&SHADOWING_ABSTRACT, var.span);
            }
        }
    }
}
