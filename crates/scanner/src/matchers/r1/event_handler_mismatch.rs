// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/event-handler-mismatch.ts`.

use crate::prelude::*;

pub struct EventHandlerMismatch;

impl Matcher for EventHandlerMismatch {
    fn slug(&self) -> &str {
        "event-handler-mismatch"
    }

    fn description(&self) -> &str {
        "Event handlers where function name contradicts event name"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Normal
    }

    fn file_patterns(&self) -> &[&str] {
        &[
            "**/event-consumer*.{ts,js}",
            "**/handler*.{ts,js}",
            "**/subscriber*.{ts,js}",
            "**/consumer*.{ts,js}",
            "**/dispatch*.{ts,js}",
            "**/listener*.{ts,js}",
            "**/webhook*.{ts,js}",
            "**/*.{ts,js}",
        ]
    }

    fn examples(&self) -> &[&str] {
        &[
            "switch (event.type) {\n  case \"user.removed\":\n    return userAdded(event.payload);\n  case \"user.added\":\n    return userRemoved(event.payload);\n}",
            "switch (event) {\n  case \"team.deleted\":\n    return createTeam(event.id);\n}",
            "switch (eventType) {\n  case \"membership.added\":\n    return removeMembership(id);\n}",
            "switch (event.type) {\n  case \"post.created\":\n    return deletePost(post.id);\n}",
            "switch (event.kind) {\n  case \"record.updated\":\n    return createRecord(input);\n}",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"\.(test|spec|mock|stub)\.", "i").is_match(file_path)
            || jre!(r"node_modules|\.next|dist\/").is_match(file_path)
        {
            return Vec::new();
        }
        if !jre!(
            r#"switch\s*\(.*event|case\s+['"].*\.(created|updated|deleted|removed|added)"#,
            "i"
        )
        .is_match(content)
        {
            return Vec::new();
        }
        const OPPOSITES: [(&str, &[&str]); 5] = [
            ("removed", &["add", "create", "insert", "Added"]),
            ("deleted", &["add", "create", "insert", "Added"]),
            ("added", &["remove", "delete", "destroy", "Removed", "Deleted"]),
            ("created", &["remove", "delete", "destroy", "Removed", "Deleted"]),
            ("updated", &["create", "delete", "Created", "Deleted"]),
        ];
        let case = jre!(r#"case\s+['"]([\w.]+)['"]"#);
        let lines = lines(content);
        let mut out = Vec::new();
        for (i, line) in lines.iter().enumerate() {
            let Some(c) = case.captures(line) else { continue };
            let name = &c[1];
            let lower = name.to_lowercase();
            let Some((_, wrongs)) = OPPOSITES.iter().find(|(a, _)| lower.contains(a)) else {
                continue;
            };
            let window = span(&lines, i + 1, i + 6);
            if let Some(wrong) = wrongs.iter().find(|w| call_re(w).is_match(&window)) {
                let label = format!(
                    "Event \"{name}\" calls function matching \"{wrong}\" — possible copy-paste bug"
                );
                out.push(hit_win("event-handler-mismatch", &lines, i, 1, 6, &label));
            }
        }
        out
    }
}

/// R1's `new RegExp(`\\b\\w*${wrong}\\w*\\s*\\(`, "i")`, compiled once per word.
fn call_re(word: &str) -> &'static regex::Regex {
    use std::collections::HashMap;
    use std::sync::{Mutex, OnceLock};
    static CACHE: OnceLock<Mutex<HashMap<String, &'static regex::Regex>>> = OnceLock::new();
    let mut map = CACHE.get_or_init(Default::default).lock().unwrap_or_else(|e| e.into_inner());
    map.entry(word.to_string()).or_insert_with(|| {
        Box::leak(Box::new(crate::jsre::must(&format!(r"\b\w*{word}\w*\s*\("), "i")))
    })
}
