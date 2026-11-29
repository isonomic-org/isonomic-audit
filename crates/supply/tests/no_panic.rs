// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The readers take any text without a panic: lockfiles and submodule
//! files come from the repository being scanned.

use isonomic_audit_supply::advisory::Database;
use isonomic_audit_supply::database::{add_crate_advisory, add_open};
use isonomic_audit_supply::libraries::{foundry_lock, gitmodules, join, package_json};
use isonomic_audit_supply::lockfile::{cargo_lock, package_lock};
use proptest::prelude::*;

fn all(text: &str) {
    let _ = cargo_lock(text);
    let _ = package_lock(text);
    let _ = gitmodules(text);
    let _ = foundry_lock(text);
    let _ = package_json(text);
    let _ = join("lib", text);
    let mut db = Database::default();
    add_crate_advisory(&mut db, text);
    if let Ok(value) = serde_json::from_str(text) {
        add_open(&mut db, &value);
    }
}

proptest! {
    #[test]
    fn any_text(text in any::<String>()) {
        all(&text);
    }

    #[test]
    fn text_shaped_like_the_files(
        text in r#"[\[\]{}":=,\n a-z0-9_/.\-]{0,400}"#,
    ) {
        all(&text);
        all(&format!("{{\"lockfileVersion\": 3, \"packages\": {{\"node_modules/{text}\": {{}}}}}}"));
        all(&format!("[submodule \"{text}\"]\npath = {text}\n"));
        all(&format!("[[package]]\nname = \"{text}\"\nversion = \"{text}\"\n"));
    }
}
