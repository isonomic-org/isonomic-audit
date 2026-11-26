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
        if jre!(r"\.(test|spec)\.(ts|tsx|js|jsx|mjs|cjs)$").is_match(file_path)
            || jre!(r"\.d\.ts$").is_match(file_path)
            || jre!(r"node_modules").is_match(file_path)
        {
            return Vec::new();
        }
        if !jre!(
            r#"\bfrom\s+["'](?:drizzle-orm[^"']*|@repo\/db[^"']*|drizzle-zod|drizzle-kit)["']"#
        )
        .is_match(content)
        {
            return Vec::new();
        }
        let patterns = [
            (jre!(r"\bsql\.\s*raw\s*\("), "sql.raw() — bypasses parameterization"),
            (jre!(r"\bsql\.\s*unsafe\s*\("), "sql.unsafe() — bypasses parameterization"),
            (
                jre!(r"\bsql`[^`]*\$\{[^}]*\+[^}]*\}"),
                "sql`` interpolates concatenated string — verify parameter binding",
            ),
            (
                jre!(r"\bsql`[^`]*\$\{`[^`]*\$\{"),
                "sql`` interpolates concatenated string — verify parameter binding",
            ),
        ];
        first_per_line("drizzle-raw-sql", &patterns, content, 1, 3)
    }
}
