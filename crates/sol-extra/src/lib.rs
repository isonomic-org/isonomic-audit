// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: AGPL-3.0-only

//! C4's Solidity detectors that neither C2 nor the C3 ports have
//! (`docs/sol-c4-gap.md`), ported from C4 at `97c1d10d8107` onto C2's lint
//! framework (spec 5.10, track B3). C4 is under the GNU Affero General
//! Public License, version 3, and so is this crate; nothing in the
//! workspace depends on it but the binary, which calls [`install`] before
//! any lint runs.
//!
//! Each port keeps C4's detector ID and must report the instances C4
//! reports on its own test contracts (`tests/c4_parity.rs`). C4 runs its
//! detectors on an intermediate representation of its own; the ports read
//! C1's semantic model, through the notions of C4's they need
//! (`model.rs`).

use isonomic_audit_sol::{
    host::config::lint::LintSpecificConfig,
    sol::{
        SolLint,
        extension::{self, Extension},
    },
};
use solar_lint::LintRegistry;
use std::sync::Arc;

/// Declares a ported lint. The help text points at the gap list, which
/// records C4's own severity and what the port covers.
macro_rules! declare_c4_lint {
    ($id:ident, $severity:expr, $str_id:expr, $desc:expr) => {
        pub static $id: SolLint = isonomic_audit_sol::sol::extension::lint(
            $str_id,
            $severity,
            $desc,
            "docs/sol-c4-gap.md",
        );
    };
}

/// Declares the port modules, their passes (`project` or `early`), the
/// lint list and the function that registers the passes.
macro_rules! ports {
    ($($module:ident ($lint:ident): $($pass:ident $kind:ident),+;)*) => {
        $(
            mod $module;
            use $module::$lint;

            $(
                #[derive(Debug, Default, Clone, Copy)]
                pub struct $pass;
            )+
        )*

        /// Every port's lint.
        pub const REGISTERED_LINTS: &[SolLint] = &[$($lint),*];

        fn register_lints(registry: &mut LintRegistry, _config: &Arc<LintSpecificConfig>) {
            $(
                const $lint: &[&str] = &[extension::id(&$module::$lint)];
                $( ports!(@register registry, $kind, $lint, $pass); )+
            )*
        }
    };
    (@register $registry:ident, project, $ids:ident, $pass:ident) => {
        $registry.register_project_pass($ids, $pass::default)
    };
    (@register $registry:ident, early, $ids:ident, $pass:ident) => {
        $registry.register_early_pass($ids, $pass::default)
    };
}

mod model;

ports!(
    backdoor (BACKDOOR): Backdoor project;
    domain_separator_collision (DOMAIN_SEPARATOR_COLLISION): DomainSeparatorCollision project;
    incorrect_return (INCORRECT_RETURN): IncorrectReturn project;
    msg_value_in_nonpayable (MSG_VALUE_IN_NONPAYABLE): MsgValueInNonPayable project;
    shadowing_abstract (SHADOWING_ABSTRACT):
        ShadowingAbstract project, ShadowingAbstractRejected early;
    unprotected_upgrade (UNPROTECTED_UPGRADE): UnprotectedUpgrade project;
);

/// Adds the ports to every lint run in this process. Call it once, before
/// the first run; a later call does nothing. Returns whether this call
/// installed them.
pub fn install() -> bool {
    extension::install(Extension {
        lints: REGISTERED_LINTS,
        register: register_lints,
        syntax_lints: &["shadowing-abstract"],
    })
}
