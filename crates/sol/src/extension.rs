// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The hook through which another crate adds lints to the run: the C4
//! ports in `crates/sol-extra`, which carry a licence of their own and can
//! be left out of the build without touching this crate. A child of C2's
//! `sol` module, wired in by `xtask/c2/vendor.py`, so it can build
//! `SolLint` values for the other crate.
//!
//! The binary installs the extension once, before any lint runs; the lint
//! list and the registry read it from then on. With nothing installed the
//! run is C2's lints and the C3 ports alone.

use super::{Severity, SolLint};
use crate::host::config::lint::LintSpecificConfig;
use solar_lint::LintRegistry;
use std::sync::{Arc, OnceLock};

/// Adds an extension's passes to a registry.
pub type Register = fn(&mut LintRegistry, &Arc<LintSpecificConfig>);

/// What another crate adds to the run.
#[derive(Clone, Copy, Debug)]
pub struct Extension {
    /// Its lints, which join the lint list (IDs, severities, inline
    /// suppression comments).
    pub lints: &'static [SolLint],
    /// Adds its passes to the registry of each run.
    pub register: Register,
    /// Those of its lints that read the syntax tree alone, so they also
    /// run on a file whose imports do not resolve.
    pub syntax_lints: &'static [&'static str],
}

static INSTALLED: OnceLock<Extension> = OnceLock::new();

/// Installs `extension`. Only the first call takes effect; it returns
/// whether this call was the one. Call it before the first lint run: the
/// list of lint IDs is fixed on first use.
pub fn install(extension: Extension) -> bool {
    INSTALLED.set(extension).is_ok()
}

/// The installed extension's lints.
pub fn lints() -> impl Iterator<Item = &'static SolLint> {
    INSTALLED.get().map_or(&[][..], |e| e.lints).iter()
}

/// Adds the installed extension's passes to `registry`.
pub fn register(registry: &mut LintRegistry, config: &Arc<LintSpecificConfig>) {
    if let Some(extension) = INSTALLED.get() {
        (extension.register)(registry, config);
    }
}

/// The installed extension's syntax-level lints.
pub fn syntax_lints() -> &'static [&'static str] {
    INSTALLED.get().map_or(&[], |e| e.syntax_lints)
}

/// A lint's ID, in a constant.
pub const fn id(lint: &SolLint) -> &'static str {
    lint.id
}

/// A lint's metadata, for a crate that cannot build `SolLint` itself.
pub const fn lint(
    id: &'static str,
    severity: Severity,
    description: &'static str,
    help: &'static str,
) -> SolLint {
    SolLint { id, severity, description, help }
}
