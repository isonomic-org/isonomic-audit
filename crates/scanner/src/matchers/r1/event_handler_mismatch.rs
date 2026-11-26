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
        // PORT-PENDING: statement const matches: CandidateMatch[] = [];
        let _ = (content, file_path);
        Vec::new()
    }
}
