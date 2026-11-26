// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/drizzle-mass-assignment.ts`.

use crate::prelude::*;

pub struct DrizzleMassAssignment;

impl Matcher for DrizzleMassAssignment {
    fn slug(&self) -> &str {
        "drizzle-mass-assignment"
    }

    fn description(&self) -> &str {
        "Drizzle insert/update spreading request body — column-level mass assignment risk"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Precise
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.ts", "**/*.tsx", "**/*.js", "**/*.mjs"]
    }

    fn requires(&self) -> Option<&MatcherGate> {
        static GATE: MatcherGate =
            MatcherGate { tech: &["drizzle"], sentinel_files: &[], sentinel_contains: None };
        Some(&GATE)
    }
    fn examples(&self) -> &[&str] {
        &[
            "import { users } from \"drizzle-orm\";\nawait db.insert(users).values(req.body);",
            "import { users } from \"drizzle-orm\";\nawait db.insert(users).values({ ...req.body });",
            "import { posts } from \"drizzle-orm\";\nawait db.insert(posts).values(payload);",
            "import { posts } from \"drizzle-orm\";\nawait db.insert(posts).values({ ...input });",
            "import { users } from \"drizzle-orm\";\nawait db.update(users).set(body);",
            "import { users } from \"drizzle-orm\";\nawait db.update(users).set({ ...request.body });",
            "import { users } from \"@repo/db\";\nawait db.insert(users).values({ ...formData });",
            "import { users } from \"drizzle-orm\";\nawait db.update(users).set({ ...data });",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        // PORT-PENDING: statement const HAS_DRIZZLE = /\bfrom\s+["'](?:dri
        let _ = (content, file_path);
        Vec::new()
    }
}
