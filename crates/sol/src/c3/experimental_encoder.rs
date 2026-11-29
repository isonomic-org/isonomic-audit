// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! C3 `experimental-encoder` (high/experimental_encoder.rs): a pragma one
//! of whose words is `experimental`, such as `pragma experimental
//! ABIEncoderV2;`. Several compiler bugs came from the experimental
//! encoder; from 0.8 it is the default and needs no pragma. C3 reports the
//! pragma.

use super::{ExperimentalEncoder, Severity, SolLint};
use crate::linter::{EarlyLintPass, LintContext};
use solar::ast::{Item, ItemKind, PragmaTokens};

declare_c3_lint!(
    EXPERIMENTAL_ENCODER,
    Severity::Med,
    "experimental-encoder",
    "experimental pragma in use"
);

impl<'ast> EarlyLintPass<'ast> for ExperimentalEncoder {
    fn check_item(&mut self, ctx: &LintContext, item: &'ast Item<'ast>) {
        let ItemKind::Pragma(pragma) = &item.kind else { return };
        let experimental = match &pragma.tokens {
            PragmaTokens::Custom(name, value) => {
                name.as_str() == "experimental"
                    || value.as_ref().is_some_and(|v| v.as_str() == "experimental")
            }
            PragmaTokens::Verbatim(tokens) => tokens
                .iter()
                .any(|t| t.ident().is_some_and(|i| i.as_str() == "experimental")),
            PragmaTokens::Version(..) => false,
        };
        if experimental {
            ctx.emit(&EXPERIMENTAL_ENCODER, item.span);
        }
    }
}
