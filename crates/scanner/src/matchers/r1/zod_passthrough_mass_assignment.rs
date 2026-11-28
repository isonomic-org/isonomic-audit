// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/zod-passthrough-mass-assignment.ts`.

use crate::prelude::*;

pub struct ZodPassthroughMassAssignment;

impl Matcher for ZodPassthroughMassAssignment {
    fn slug(&self) -> &str {
        "zod-passthrough-mass-assignment"
    }

    fn description(&self) -> &str {
        "Zod schema with .passthrough() — verify parsed output isn't passed to DB write unfiltered"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Normal
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.ts", "**/*.tsx", "**/*.js", "**/*.mjs"]
    }

    fn examples(&self) -> &[&str] {
        &[
            "import { z } from \"zod\";\nconst schema = z.object({ name: z.string() }).passthrough();",
            "import { z } from \"zod\";\nconst input = z.object({ id: z.string() }).passthrough();\nconst parsed = input.parse(req.body);\nawait db.insert(users).values(parsed);",
            "import { z } from \"zod\";\nconst schema = z.object({}).passthrough();\nawait db.update(users).set(parsed);",
            "import { z } from \"zod\";\nexport const userInput = z.object({ name: z.string() }).strict().passthrough();",
            "import { z } from \"zod\";\nconst s = z\n  .object({ name: z.string() })\n  .passthrough();",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"\.(test|spec)\.(ts|tsx|js|jsx|mjs|cjs)$").is_match(file_path)
            || jre!(r"\.d\.ts$").is_match(file_path)
            || jre!(r"node_modules").is_match(file_path)
        {
            return Vec::new();
        }
        let passthrough = jre!(r"\.\s*passthrough\s*\(");
        if !jre!(r#"\bfrom\s+["']zod[^"']*["']|\bz\.\s*object\s*\("#).is_match(content)
            || !passthrough.is_match(content)
        {
            return Vec::new();
        }
        let write =
            jre!(r"\.\s*insert\s*\([^)]+\)\.\s*values\s*\(|\.\s*update\s*\([^)]+\)\.\s*set\s*\(")
                .is_match(content);
        let label = if write {
            ".passthrough() in file with DB insert/update — mass-assignment risk"
        } else {
            ".passthrough() — verify parsed output trust boundary"
        };
        per_line_win("zod-passthrough-mass-assignment", &[(passthrough, label)], content, 2, 4)
    }
}
