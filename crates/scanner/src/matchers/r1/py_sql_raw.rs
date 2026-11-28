// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/py-sql-raw.ts`.
// generated

use crate::prelude::*;

pub struct PySqlRaw;

impl Matcher for PySqlRaw {
    fn slug(&self) -> &str {
        "py-sql-raw"
    }

    fn description(&self) -> &str {
        "Raw SQL across popular Python DB drivers (SQLAlchemy, psycopg, pymysql, sqlite3, asyncpg, Django ORM raw) — f-string / %-format / .format / + interpolation is SQL injection"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Normal
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.py"]
    }

    fn requires(&self) -> Option<&MatcherGate> {
        static GATE: MatcherGate =
            MatcherGate { tech: &["python"], sentinel_files: &[], sentinel_contains: None };
        Some(&GATE)
    }
    fn examples(&self) -> &[&str] {
        &[
            "cursor.execute(f\"SELECT * FROM users WHERE id = {user_id}\")",
            "cursor.execute(\"SELECT * FROM users WHERE id = %s\" % user_id)",
            "cursor.execute(\"DELETE FROM x WHERE y = '\" + name + \"'\")",
            "cursor.execute(\"SELECT * FROM t WHERE col = '{}'\".format(val))",
            "engine.execute(text(f\"SELECT * FROM users WHERE name = '{name}'\"))",
            "session.execute(f\"UPDATE users SET role = '{role}'\")",
            "text(f\"SELECT id FROM users WHERE email = '{email}'\")",
            "User.objects.raw(f\"SELECT * FROM users WHERE name = '{name}'\")",
            "User.objects.extra(where=[f\"name = '{name}'\"])",
            "await conn.execute(f\"DELETE FROM users WHERE id = {user_id}\")",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"\b(?:tests?|migrations)\b", "i").is_match(file_path) {
            return Vec::new();
        }
        regex_matcher(
            "py-sql-raw",
            &[
                (
                    jre!(r#"\bengine\.execute\s*\(\s*(?:text\s*\(\s*)?f['"]"#),
                    "SQLAlchemy engine.execute with f-string — SQL injection",
                ),
                (
                    jre!(r#"\bsession\.execute\s*\(\s*(?:text\s*\(\s*)?f['"]"#),
                    "SQLAlchemy session.execute with f-string — SQL injection",
                ),
                (
                    jre!(r#"\btext\s*\(\s*f['"]"#),
                    "SQLAlchemy text() with f-string — bypasses parameterization",
                ),
                (
                    jre!(r#"\bsession\.execute\s*\(\s*(?:"[^"]{0,400}"|'[^']{0,400}')\s*%"#),
                    "SQLAlchemy session.execute with %-formatting — SQL injection",
                ),
                (
                    jre!(r#"\bcursor\.execute\s*\(\s*f['"]"#),
                    "cursor.execute with f-string — SQL injection",
                ),
                (
                    jre!(r#"\bcursor\.execute\s*\(\s*(?:"[^"]{0,400}"|'[^']{0,400}')\s*%"#),
                    "cursor.execute with %-formatting — SQL injection",
                ),
                (
                    jre!(
                        r#"\bcursor\.execute\s*\(\s*(?:"[^"]{0,400}"|'[^']{0,400}')\s*\.format\s*\("#
                    ),
                    "cursor.execute with .format() — SQL injection",
                ),
                (
                    jre!(r#"\bcursor\.execute\s*\(\s*(?:"[^"]{0,400}"|'[^']{0,400}')\s*\+"#),
                    "cursor.execute with string concatenation — SQL injection",
                ),
                (
                    jre!(r#"\bawait\s+conn\.(?:execute|fetch|fetchrow|fetchval)\s*\(\s*f['"]"#),
                    "asyncpg conn.execute/fetch* with f-string — SQL injection",
                ),
                (
                    jre!(r#"\b\w+\.objects\.raw\s*\(\s*f['"]"#),
                    "Django Model.objects.raw with f-string — SQL injection",
                ),
                (
                    jre!(r#"\b\w+\.objects\.raw\s*\(\s*(?:"[^"]{0,400}"|'[^']{0,400}')\s*%"#),
                    "Django Model.objects.raw with %-formatting — SQL injection",
                ),
                (
                    jre!(r#"\b\w+\.objects\.extra\s*\(\s*where\s*=\s*\[\s*f?['"]"#),
                    "Django Model.objects.extra(where=...) — string-built WHERE clause",
                ),
                (
                    jre!(r#"\bconnection\.cursor\(\)\.execute\s*\(\s*f['"]"#),
                    "Django connection.cursor().execute with f-string — SQL injection",
                ),
                (
                    jre!(r#"\bdb\.execute\s*\(\s*f['"]\s*(?:SELECT|INSERT|UPDATE|DELETE)"#),
                    "db.execute with f-string SQL — SQL injection",
                ),
            ],
            content,
        )
    }
}
