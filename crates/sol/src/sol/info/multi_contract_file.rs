// Copied from C2 (THIRD_PARTY_NOTICES.md) at 4be7c860532e: crates/lint/src/sol/info/multi_contract_file.rs
// Copyright the C2 contributors.
// SPDX-License-Identifier: MIT OR Apache-2.0
use crate::{
    linter::{EarlyLintPass, Lint, LintContext},
    sol::{Severity, SolLint},
};
use crate::host::config::lint::LintSpecificConfig;
use solar::ast;
use std::sync::Arc;

declare_forge_lint!(
    MULTI_CONTRACT_FILE,
    Severity::Info,
    "multi-contract-file",
    "file contains multiple contracts, interfaces or libraries"
);

#[derive(Debug)]
pub(super) struct MultiContractFilePass {
    config: Arc<LintSpecificConfig>,
}

impl MultiContractFilePass {
    pub(super) const fn new(config: Arc<LintSpecificConfig>) -> Self {
        Self { config }
    }
}

impl<'ast> EarlyLintPass<'ast> for MultiContractFilePass {
    fn check_full_source_unit(
        &mut self,
        ctx: &LintContext<'ast, '_>,
        unit: &'ast ast::SourceUnit<'ast>,
    ) {
        if !ctx.is_lint_enabled(MULTI_CONTRACT_FILE.id()) {
            return;
        }
        // Every non-exempted contract-like item is flagged when there is more than one.
        let spans: Vec<_> = unit
            .items
            .iter()
            .filter_map(|item| match &item.kind {
                ast::ItemKind::Contract(c) if !self.config.is_exempted(&c.kind) => {
                    Some(c.name.span)
                }
                _ => None,
            })
            .collect();
        if spans.len() > 1 {
            for span in spans {
                ctx.emit(&MULTI_CONTRACT_FILE, span);
            }
        }
    }
}
