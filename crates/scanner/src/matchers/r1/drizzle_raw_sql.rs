// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/drizzle-raw-sql.ts`.

use crate::prelude::*;

pub struct DrizzleRawSql;

impl Matcher for DrizzleRawSql {
    fn slug(&self) -> &str {
        "drizzle-raw-sql"
    }

    fn description(&self) -> &str {
        "Drizzle `sql.raw()` / `sql.unsafe()` or risky interpolation — SQL injection bypass"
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
            "import { sql } from \"drizzle-orm\";\nawait db.execute(sql.raw(userQuery));",
            "import { sql } from \"drizzle-orm\";\nawait db.execute(sql.unsafe(userQuery));",
            "import { eq } from \"drizzle-orm\";\nawait db.execute(sql`SELECT * FROM users WHERE name = ${\"a\" + b}`);",
            "import { sql } from \"drizzle-orm\";\nconst orderBy = \"name\";\nawait db.execute(sql`SELECT * FROM users ORDER BY ${`${orderBy}`}`);",
            "import { db } from \"@repo/db\";\ndb.execute(sql.raw(\"SELECT * FROM \" + tableName));",
            "import { drizzle } from \"drizzle-orm/node-postgres\";\nawait conn.execute(sql.unsafe(`DROP TABLE ${name}`));",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        // PORT-PENDING: statement const HAS_DRIZZLE =       /\bfrom\s+["']
        let _ = (content, file_path);
        Vec::new()
    }
}
