// Copyright 2026 Anud Inc.
// Ported from C4 (THIRD_PARTY_NOTICES.md) at 97c1d10d8107:
// detectors/examples/backdoor.py. Copyright the C4 contributors.
// SPDX-License-Identifier: AGPL-3.0-only

//! C4 `backdoor`: a function whose name contains `backdoor`. C4 looks at
//! every function of every derived contract, inherited ones included, and
//! reports each such function for each derived contract that has it; the
//! port reports a function once.

use crate::model::{self, derived, functions};
use isonomic_audit_sol::{host::config::lint::Severity, sol::SolLint};
use solar_lint::{Lint, ProjectLintContext, ProjectLintPass, ProjectSource};
use std::collections::BTreeSet;

declare_c4_lint!(BACKDOOR, Severity::High, "backdoor", "function named as a backdoor");

impl<'ast> ProjectLintPass<'ast> for super::Backdoor {
    fn check_project(&mut self, ctx: &ProjectLintContext<'_, '_>, sources: &[ProjectSource<'ast>]) {
        if !ctx.is_lint_enabled(BACKDOOR.id()) {
            return;
        }
        let gcx = ctx.gcx();
        let mut found = BTreeSet::new();
        for cid in derived(gcx) {
            for f in functions(gcx, cid) {
                let func = gcx.hir.function(f.id);
                if func.name.is_some_and(|n| n.as_str().contains("backdoor")) {
                    found.insert(f.id);
                }
            }
        }
        for fid in found {
            let func = gcx.hir.function(fid);
            model::emit(ctx, sources, &BACKDOOR, func.source, func.span);
        }
    }
}
