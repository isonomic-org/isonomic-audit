// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/rb-sql-raw.ts`.
// generated

use crate::prelude::*;

pub struct RbSqlRaw;

impl Matcher for RbSqlRaw {
    fn slug(&self) -> &str {
        "rb-sql-raw"
    }

    fn description(&self) -> &str {
        "Raw SQL across Ruby DB libraries (ActiveRecord raw, Sequel.lit, pg gem) — string interpolation is SQL injection"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Normal
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.rb"]
    }

    fn requires(&self) -> Option<&MatcherGate> {
        static GATE: MatcherGate =
            MatcherGate { tech: &["ruby"], sentinel_files: &[], sentinel_contains: None };
        Some(&GATE)
    }
    fn examples(&self) -> &[&str] {
        &[
            "User.find_by_sql(\"SELECT * FROM users WHERE name = '#{name}'\")",
            "User.where(\"name = '#{name}'\")",
            "User.where(\"id = #{user_id}\")",
            "User.connection.execute(\"DELETE FROM users WHERE id = #{id}\")",
            "ActiveRecord::Base.connection.execute(\"UPDATE users SET role = '#{role}'\")",
            "DB[:users].where(\"name = '#{q}'\")",
            "DB.fetch(\"SELECT * FROM t WHERE col = '#{val}'\")",
            "Sequel.lit(\"name = '#{user_input}'\")",
            "conn.exec(\"SELECT * FROM users WHERE id = #{user_id}\")",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"\/(test|spec)\/").is_match(file_path) {
            return Vec::new();
        }
        regex_matcher(
            "rb-sql-raw",
            &[
                (
                    jre!(r#"\bfind_by_sql\s*\(\s*"[^"]{0,400}#\{"#, "m"),
                    "find_by_sql with #{} interpolation (SQL injection)",
                ),
                (
                    jre!(r#"\.where\s*\(\s*"[^"]{0,400}#\{"#, "m"),
                    ".where with #{} interpolation (SQL injection)",
                ),
                (
                    jre!(r#"\.find_by_sql\s*\(\s*\[\s*"[^"]{0,400}#\{"#, "m"),
                    "find_by_sql array form with #{} (SQL injection)",
                ),
                (
                    jre!(r#"\.connection\.execute\s*\(\s*"[^"]{0,400}#\{"#, "m"),
                    "connection.execute with #{} interpolation (SQL injection)",
                ),
                (
                    jre!(r"\bActiveRecord::Base\.connection\.execute\s*\("),
                    "ActiveRecord::Base.connection.execute (raw SQL surface)",
                ),
                (
                    jre!(r#"\bSequel\.lit\s*\(\s*"[^"]{0,400}#\{"#, "m"),
                    "Sequel.lit with #{} interpolation (SQL injection)",
                ),
                (
                    jre!(r#"\bDB\.fetch\s*\(\s*"[^"]{0,400}#\{"#, "m"),
                    "Sequel DB.fetch with #{} interpolation (SQL injection)",
                ),
                (
                    jre!(r#"\bDB\[:\w+\]\.where\s*\(\s*"[^"]{0,400}#\{"#, "m"),
                    "Sequel DB[:t].where with #{} interpolation (SQL injection)",
                ),
                (
                    jre!(r#"\bconn\.exec\s*\(\s*"[^"]{0,400}#\{"#, "m"),
                    "pg gem conn.exec with #{} interpolation (SQL injection)",
                ),
                (jre!(r"\bPG::Connection\.new"), "PG::Connection.new (informational signal)"),
                (
                    jre!(r#""\s*(?:SELECT|INSERT|UPDATE|DELETE)[^"]{0,400}#\{"#, "m"),
                    "Raw SQL string with #{} interpolation (SQL injection)",
                ),
            ],
            content,
        )
    }
}
