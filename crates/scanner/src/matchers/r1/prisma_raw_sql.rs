// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/prisma-raw-sql.ts`.
// generated

use crate::prelude::*;

pub struct PrismaRawSql;

impl Matcher for PrismaRawSql {
    fn slug(&self) -> &str {
        "prisma-raw-sql"
    }

    fn description(&self) -> &str {
        "Prisma raw SQL ($queryRaw / $executeRaw / *Unsafe) — verify parameterization and source of inputs"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Precise
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.{ts,tsx,js,jsx,mjs,cjs}"]
    }

    fn requires(&self) -> Option<&MatcherGate> {
        static GATE: MatcherGate =
            MatcherGate { tech: &["prisma"], sentinel_files: &[], sentinel_contains: None };
        Some(&GATE)
    }
    fn examples(&self) -> &[&str] {
        &[
            "await prisma.$queryRawUnsafe(`SELECT * FROM users WHERE name = '${name}'`);",
            "await prisma.$executeRawUnsafe(\"DELETE FROM users WHERE id = \" + id);",
            "await prisma.$queryRaw(query);",
            "await prisma.$executeRaw(query);",
            "await prisma.$queryRaw`SELECT * FROM users WHERE name = ${name}`;",
            "await prisma.$executeRaw`UPDATE users SET name = ${name}`;",
            "await prisma.$queryRaw(Prisma.raw(`SELECT * FROM ${tableName}`));",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"\.(test|spec)\.(ts|tsx|js|jsx|mjs|cjs)$").is_match(file_path) {
            return Vec::new();
        }
        if jre!(r"\.d\.ts$").is_match(file_path) {
            return Vec::new();
        }
        regex_matcher(
            "prisma-raw-sql",
            &[
                (
                    jre!(r"\$queryRawUnsafe\s*\("),
                    "$queryRawUnsafe — string-built SQL, no parameterization",
                ),
                (
                    jre!(r"\$executeRawUnsafe\s*\("),
                    "$executeRawUnsafe — string-built SQL, no parameterization",
                ),
                (
                    jre!(r"\$queryRaw\s*\("),
                    "$queryRaw called as function (not tagged template) — verify parameterization",
                ),
                (
                    jre!(r"\$executeRaw\s*\("),
                    "$executeRaw called as function (not tagged template) — verify parameterization",
                ),
                (
                    jre!(r"\$queryRaw\s*`[^`]*\$\{"),
                    "$queryRaw template with interpolation — verify Prisma.raw isn't mixed in",
                ),
                (
                    jre!(r"\$executeRaw\s*`[^`]*\$\{"),
                    "$executeRaw template with interpolation — verify Prisma.raw isn't mixed in",
                ),
                (
                    jre!(r"Prisma\.raw\s*\("),
                    "Prisma.raw — bypasses parameterization, must not include user input",
                ),
            ],
            content,
        )
    }
}
