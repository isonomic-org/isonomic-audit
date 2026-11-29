// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! C3 `function-pointer-in-constructor` (low/function_pointer_in_constructor.rs):
//! a variable of function type, or an array of them, declared in a
//! constructor (a parameter or a local), in a file whose first pragma allows
//! a compiler from 0.4.0 to 0.5.8, where calling such a pointer could run
//! the wrong code. A function named after its contract counts as a
//! constructor, as it does in the compiler C3 reads.

use super::{FunctionPointerInConstructor, Severity, SolLint, solidity_pragma};
use crate::linter::{EarlyLintPass, LintContext};
use solar::{
    ast::{
        FunctionKind, ItemFunction, ItemKind, SemverVersion, SemverVersionNumber, SourceUnit,
        Type, TypeKind, VariableDefinition, visit::Visit,
    },
    interface::Span,
};
use std::ops::ControlFlow;

declare_c3_lint!(
    FUNCTION_POINTER_IN_CONSTRUCTOR,
    Severity::Low,
    "function-pointer-in-constructor",
    "function pointer declared in a constructor on a compiler before 0.5.9"
);

/// C3's `version_req_allows_below_0_5_9`: 0.4.0 to 0.4.26 and 0.5.0 to 0.5.8.
fn allows_below_0_5_9(unit: &SourceUnit<'_>) -> bool {
    let Some(req) = solidity_pragma(unit) else { return false };
    let version = |minor, patch| SemverVersion {
        span: Span::DUMMY,
        major: SemverVersionNumber::Number(0),
        minor: Some(SemverVersionNumber::Number(minor)),
        patch: Some(SemverVersionNumber::Number(patch)),
    };
    (0..=26).any(|p| req.matches(&version(4, p))) || (0..=8).any(|p| req.matches(&version(5, p)))
}

impl<'ast> EarlyLintPass<'ast> for FunctionPointerInConstructor {
    fn check_full_source_unit(
        &mut self,
        ctx: &LintContext<'ast, '_>,
        unit: &'ast SourceUnit<'ast>,
    ) {
        if !allows_below_0_5_9(unit) {
            return;
        }
        for item in unit.items.iter() {
            let ItemKind::Contract(contract) = &item.kind else { continue };
            for inner in contract.body.iter() {
                if let ItemKind::Function(f) = &inner.kind
                    && (f.kind == FunctionKind::Constructor
                        || (f.kind == FunctionKind::Function
                            && f.header.name.is_some_and(|n| n.name == contract.name.name)))
                {
                    check_constructor(ctx, f);
                }
            }
        }
    }
}

fn check_constructor<'ast>(ctx: &LintContext<'_, '_>, func: &'ast ItemFunction<'ast>) {
    let mut found = Found(Vec::new());
    let _ = found.visit_item_function(func);
    for span in found.0 {
        ctx.emit(&FUNCTION_POINTER_IN_CONSTRUCTOR, span);
    }
}

struct Found(Vec<Span>);

impl<'ast> Visit<'ast> for Found {
    type BreakValue = ();

    fn visit_variable_definition(
        &mut self,
        var: &'ast VariableDefinition<'ast>,
    ) -> ControlFlow<()> {
        if is_function_or_array_of(&var.ty) {
            self.0.push(var.span);
        }
        // Not into the function type's own parameters: C3 reads declarations
        // whose type is a function, and those are not.
        ControlFlow::Continue(())
    }
}

/// C3 matches a type string that starts with `function `, which covers
/// arrays of function pointers too.
fn is_function_or_array_of(ty: &Type<'_>) -> bool {
    match &ty.kind {
        TypeKind::Array(array) => is_function_or_array_of(&array.element),
        _ => ty.is_function(),
    }
}
