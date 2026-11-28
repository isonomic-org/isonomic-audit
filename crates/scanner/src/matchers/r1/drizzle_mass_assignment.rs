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
        if jre!(r"\.(test|spec)\.(ts|tsx|js|jsx|mjs|cjs)$").is_match(file_path)
            || jre!(r"\.d\.ts$").is_match(file_path)
            || jre!(r"node_modules").is_match(file_path)
        {
            return Vec::new();
        }
        if !jre!(r#"\bfrom\s+["'](?:drizzle-orm[^"']*|@repo\/db[^"']*)["']"#).is_match(content) {
            return Vec::new();
        }
        // R1 splices UNTRUSTED's source into each pattern.
        const U: &str = r"(?:req(?:uest)?\.body|body|payload|input|formData|data|json|args|params)";
        let patterns = [
            (
                jre_dyn!(format!(r"\.values\s*\(\s*{U}\s*\)"), ""),
                ".values(untrusted) — direct mass assignment",
            ),
            (
                jre_dyn!(format!(r"\.values\s*\(\s*\{{\s*\.\.\.{U}\b"), ""),
                ".values({ ...untrusted }) — spread mass assignment",
            ),
            (
                jre_dyn!(format!(r"\.set\s*\(\s*{U}\s*\)"), ""),
                ".set(untrusted) — update mass assignment",
            ),
            (
                jre_dyn!(format!(r"\.set\s*\(\s*\{{\s*\.\.\.{U}\b"), ""),
                ".set({ ...untrusted }) — spread update mass assignment",
            ),
        ];
        first_per_line("drizzle-mass-assignment", &patterns, content, 2, 3)
    }
}
