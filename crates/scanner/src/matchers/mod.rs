// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The built-in matchers: R1's port, kept diffable in `r1/`, and the
//! Isonomic pack.

pub mod isonomic;
pub mod r1;

use std::sync::Arc;

use isonomic_audit_core::registry::Matcher;

/// The built-in set: R1's matchers, then the Isonomic pack.
pub fn builtin() -> Vec<Arc<dyn Matcher>> {
    let mut v = r1::all();
    v.extend(isonomic::all());
    v
}
