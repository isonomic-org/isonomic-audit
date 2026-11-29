// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! C3 `centralization-risk` (low/centralization_risk.rs): a contract that
//! inherits one of the usual access-control bases (`Owned`, `Ownable`,
//! `Ownable2Step`, `AccessControl`, `AccessControlCrossChain`,
//! `AccessControlEnumerable`, `Auth`, `RolesAuthority`,
//! `MultiRolesAuthority`), and every use of the `onlyOwner` or
//! `requiresAuth` modifier or of one whose name contains `onlyRole`. An
//! owner with such rights has to be trusted. C3 matches the name as
//! written, the whole path for a qualified one (`B.onlyRole` contains
//! `onlyRole`; `B.Ownable` is not `Ownable`), and reports the base or the
//! modifier use.

use super::{CentralizationRisk, Severity, SolLint};
use crate::linter::{EarlyLintPass, LintContext};
use solar::ast::{ItemContract, ItemFunction};

declare_c3_lint!(
    CENTRALIZATION_RISK,
    Severity::Info,
    "centralization-risk",
    "privileged roles must be trusted"
);

const BASES: &[&str] = &[
    "Owned",
    "Ownable",
    "Ownable2Step",
    "AccessControl",
    "AccessControlCrossChain",
    "AccessControlEnumerable",
    "Auth",
    "RolesAuthority",
    "MultiRolesAuthority",
];

impl<'ast> EarlyLintPass<'ast> for CentralizationRisk {
    fn check_item_contract(&mut self, ctx: &LintContext, contract: &'ast ItemContract<'ast>) {
        for base in contract.bases.iter() {
            if BASES.contains(&base.name.to_string().as_str()) {
                ctx.emit(&CENTRALIZATION_RISK, base.span());
            }
        }
    }

    fn check_item_function(&mut self, ctx: &LintContext, func: &'ast ItemFunction<'ast>) {
        for modifier in func.header.modifiers.iter() {
            let name = modifier.name.to_string();
            if name == "onlyOwner" || name == "requiresAuth" || name.contains("onlyRole") {
                ctx.emit(&CENTRALIZATION_RISK, modifier.span());
            }
        }
    }
}
