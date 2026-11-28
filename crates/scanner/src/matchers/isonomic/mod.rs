// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The Isonomic pack: what R1's matchers do not cover in our own code.
//! Same shape as the R1 port, kept apart so that port stays diffable.

mod rs_command_from_input;
mod rs_desktop_ipc_entry;
mod rs_panic_on_auth_path;
mod rs_path_join_input;
mod rs_secret_compare;
mod rs_socket_handler;
mod rs_unsafe_ffi;

use std::sync::Arc;

use isonomic_audit_core::registry::Matcher;

/// Paths a Rust pack matcher skips: integration tests, benches, examples.
pub(crate) fn skip_rust_path(file_path: &str) -> bool {
    crate::jre!(r"(?:^|\/)(?:tests|benches|examples)\/").is_match(file_path)
}

/// Every Isonomic pack matcher.
pub fn all() -> Vec<Arc<dyn Matcher>> {
    vec![
        Arc::new(rs_unsafe_ffi::RsUnsafeFfi),
        Arc::new(rs_command_from_input::RsCommandFromInput),
        Arc::new(rs_path_join_input::RsPathJoinInput),
        Arc::new(rs_secret_compare::RsSecretCompare),
        Arc::new(rs_panic_on_auth_path::RsPanicOnAuthPath),
        Arc::new(rs_desktop_ipc_entry::RsDesktopIpcEntry),
        Arc::new(rs_socket_handler::RsSocketHandler),
    ]
}
