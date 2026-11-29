// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! C3 `builtin-symbol-shadowing` (low/builtin_symbol_shadowing.rs): a
//! variable, function, modifier or event named after a built-in symbol or a
//! reserved word. C3's list, in its order.

use super::{BuiltinSymbolShadowing, Severity, SolLint};
use crate::linter::{EarlyLintPass, LintContext};
use solar::ast::{FunctionKind, Item, ItemKind, VariableDefinition};

declare_c3_lint!(
    BUILTIN_SYMBOL_SHADOWING,
    Severity::Low,
    "builtin-symbol-shadowing",
    "name shadows a built-in symbol"
);

const DENY_LIST: &[&str] = &[
    "assert",
    "require",
    "revert",
    "block",
    "blockhash",
    "gasleft",
    "msg",
    "now",
    "tx",
    "this",
    "addmod",
    "mulmod",
    "keccak256",
    "sha256",
    "sha3",
    "ripemd160",
    "ecrecover",
    "selfdestruct",
    "suicide",
    "abi",
    "fallback",
    "receive",
    "abstract",
    "after",
    "alias",
    "apply",
    "auto",
    "case",
    "catch",
    "copyof",
    "default",
    "define",
    "final",
    "immutable",
    "implements",
    "in",
    "inline",
    "let",
    "macro",
    "match",
    "mutable",
    "null",
    "of",
    "override",
    "partial",
    "promise",
    "reference",
    "relocatable",
    "sealed",
    "sizeof",
    "static",
    "supports",
    "switch",
    "try",
    "type",
    "typedef",
    "typeof",
    "unchecked",
];

fn denied(name: &str) -> bool {
    DENY_LIST.contains(&name)
}

impl<'ast> EarlyLintPass<'ast> for BuiltinSymbolShadowing {
    fn check_variable_definition(
        &mut self,
        ctx: &LintContext,
        var: &'ast VariableDefinition<'ast>,
    ) {
        if var.name.is_some_and(|n| denied(n.as_str())) {
            ctx.emit(&BUILTIN_SYMBOL_SHADOWING, var.span);
        }
    }

    fn check_item(&mut self, ctx: &LintContext, item: &'ast Item<'ast>) {
        let name = match &item.kind {
            // C3 reads function and modifier definitions; constructors,
            // fallback and receive have no name.
            ItemKind::Function(f)
                if matches!(f.kind, FunctionKind::Function | FunctionKind::Modifier) =>
            {
                f.header.name
            }
            ItemKind::Event(e) => Some(e.name),
            _ => None,
        };
        if name.is_some_and(|n| denied(n.as_str())) {
            ctx.emit(&BUILTIN_SYMBOL_SHADOWING, item.span);
        }
    }
}
