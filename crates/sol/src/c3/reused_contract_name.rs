// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! C3 `reused-contract-name` (high/reused_contract_name.rs): two or more
//! contracts, interfaces or libraries with the same name anywhere in the
//! compiled sources. Every one of them is reported; as for C2's project
//! lints, only those in the project's own files are emitted.

use super::{ReusedContractName, Severity, SolLint};
use crate::linter::{Lint, ProjectLintEmitter, ProjectLintPass, ProjectSource};
use solar::interface::source_map::FileName;
use std::collections::HashMap;

declare_c3_lint!(
    REUSED_CONTRACT_NAME,
    Severity::Med,
    "reused-contract-name",
    "contract name is used by more than one contract"
);

impl<'ast> ProjectLintPass<'ast> for ReusedContractName {
    fn check_project(&mut self, ctx: &ProjectLintEmitter<'_, '_>, sources: &[ProjectSource<'ast>]) {
        if !ctx.is_lint_enabled(REUSED_CONTRACT_NAME.id()) {
            return;
        }
        let hir = &ctx.gcx().hir;
        let mut by_name: HashMap<&str, Vec<_>> = HashMap::new();
        for cid in hir.contract_ids() {
            by_name.entry(hir.contract(cid).name.as_str()).or_default().push(cid);
        }
        let mut found: Vec<_> =
            by_name.into_values().filter(|ids| ids.len() > 1).flatten().collect();
        found.sort();
        for cid in found {
            let contract = hir.contract(cid);
            let FileName::Real(path) = &hir.source(contract.source).file.name else { continue };
            if let Some(source) = sources.iter().find(|s| &s.path == path) {
                ctx.emit(source, &REUSED_CONTRACT_NAME, contract.span);
            }
        }
    }
}
