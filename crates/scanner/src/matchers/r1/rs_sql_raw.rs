// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/rs-sql-raw.ts`.
// generated

use crate::prelude::*;

pub struct RsSqlRaw;

impl Matcher for RsSqlRaw {
    fn slug(&self) -> &str {
        "rs-sql-raw"
    }

    fn description(&self) -> &str {
        "Raw SQL escape hatches in Rust DB crates (sqlx::query with format!, diesel sql_query, sea-orm Statement::from_string) — note that sqlx::query!() macro is compile-time-checked and SAFE"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Normal
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.rs"]
    }

    fn requires(&self) -> Option<&MatcherGate> {
        static GATE: MatcherGate =
            MatcherGate { tech: &["rust"], sentinel_files: &[], sentinel_contains: None };
        Some(&GATE)
    }
    fn examples(&self) -> &[&str] {
        &[
            "sqlx::query(&format!(\"SELECT * FROM users WHERE id = {}\", id)).fetch_one(&pool).await?",
            "sqlx::query_as::<_, User>(&format!(\"SELECT * FROM users WHERE name = '{}'\", name)).fetch_all(&pool).await?",
            "sqlx::query(&format!(\"DELETE FROM users WHERE id = {}\", id)).execute(&pool).await?",
            "diesel::sql_query(format!(\"SELECT * FROM users WHERE id = {}\", id)).load(conn)?",
            "Statement::from_string(DbBackend::Postgres, format!(\"SELECT * FROM x WHERE y = '{}'\", y))",
            "conn.execute(&format!(\"DELETE FROM users WHERE id = {}\", id), [])?",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"\/(tests|examples)\/").is_match(file_path) {
            return Vec::new();
        }
        regex_matcher(
            "rs-sql-raw",
            &[
                (
                    jre!(r"\bsqlx::query\s*\(\s*&?format!\s*\("),
                    "sqlx::query(&format!(...)) — runtime, unsafe",
                ),
                (
                    jre!(r"\bsqlx::query_as\s*::<[^>]+>\s*\(\s*&?format!\s*\("),
                    "sqlx::query_as::<...>(&format!(...)) — runtime, unsafe",
                ),
                (
                    jre!(r"\bsqlx::query\s*\(\s*&?String::from\s*\(\s*format!"),
                    "sqlx::query(String::from(format!(...))) — runtime, unsafe",
                ),
                (jre!(r"\bsql_query\s*\(\s*format!\s*\("), "diesel::sql_query(format!(...))"),
                (
                    jre!(r"\bsql_query\s*\(\s*&?String::from\s*\(\s*format!"),
                    "diesel::sql_query(String::from(format!(...)))",
                ),
                (jre!(r"\bStatement::from_string\s*\("), "sea-orm Statement::from_string"),
                (
                    jre!(r"\bStatement::from_sql_and_values\s*\(\s*\w+,\s*format!\s*\("),
                    "sea-orm Statement::from_sql_and_values with format!",
                ),
                (
                    jre!(r"\bconn\.execute\s*\(\s*&?format!\s*\("),
                    "rusqlite conn.execute(&format!(...))",
                ),
                (
                    jre!(r"\bconn\.prepare\s*\(\s*&?format!\s*\("),
                    "rusqlite conn.prepare(&format!(...))",
                ),
                (
                    jre!(r#"format!\s*\(\s*"\s*(?:SELECT|INSERT|UPDATE|DELETE)"#),
                    "format!() with SQL keyword as first arg",
                ),
            ],
            content,
        )
    }
}
