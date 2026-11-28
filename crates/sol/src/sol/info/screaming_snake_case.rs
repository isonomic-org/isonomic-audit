// Copied from C2 (THIRD_PARTY_NOTICES.md) at 4be7c860532e: crates/lint/src/sol/info/screaming_snake_case.rs
// Copyright the C2 contributors.
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::ScreamingSnakeCase;
use crate::{
    linter::{EarlyLintPass, LintContext},
    sol::{
        Severity, SolLint,
        naming::{check_screaming_snake_case, emit_rename},
    },
};
use solar::ast::{VarMut, VariableDefinition};

declare_forge_lint!(
    SCREAMING_SNAKE_CASE_CONSTANT,
    Severity::Info,
    "screaming-snake-case-const",
    "constant name is not `SCREAMING_SNAKE_CASE`"
);

declare_forge_lint!(
    SCREAMING_SNAKE_CASE_IMMUTABLE,
    Severity::Info,
    "screaming-snake-case-immutable",
    "immutable name is not `SCREAMING_SNAKE_CASE`"
);

impl<'ast> EarlyLintPass<'ast> for ScreamingSnakeCase {
    fn check_variable_definition(
        &mut self,
        ctx: &LintContext,
        var: &'ast VariableDefinition<'ast>,
    ) {
        if let (Some(name), Some(mutability)) = (var.name, var.mutability)
            && let Some(expected) = check_screaming_snake_case(name.as_str())
        {
            let lint = match mutability {
                VarMut::Constant => &SCREAMING_SNAKE_CASE_CONSTANT,
                VarMut::Immutable => &SCREAMING_SNAKE_CASE_IMMUTABLE,
            };
            emit_rename(ctx, lint, name.span, expected);
        }
    }
}
