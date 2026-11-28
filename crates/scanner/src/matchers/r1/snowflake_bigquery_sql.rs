// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/snowflake-bigquery-sql.ts`.

use crate::prelude::*;

pub struct SnowflakeBigquerySql;

impl Matcher for SnowflakeBigquerySql {
    fn slug(&self) -> &str {
        "snowflake-bigquery-sql"
    }

    fn description(&self) -> &str {
        "Snowflake / BigQuery / ClickHouse SQL via template/string interpolation"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Precise
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.ts", "**/*.tsx", "**/*.js", "**/*.mjs"]
    }

    fn examples(&self) -> &[&str] {
        &[
            "import snowflake from \"snowflake-sdk\";\nconnection.execute({ sqlText: `SELECT * FROM users WHERE id = ${id}` });",
            "import snowflake from \"snowflake-sdk\";\nconnection.execute({ sqlText: \"SELECT * FROM users WHERE id = \" + id });",
            "import { BigQuery } from \"@google-cloud/bigquery\";\nawait bigquery.query(`SELECT * FROM users WHERE id = ${id}`);",
            "import { BigQuery } from \"@google-cloud/bigquery\";\nawait bigquery.createQueryJob({ query: `SELECT * FROM ${tableName}` });",
            "import { createClient } from \"@clickhouse/client\";\nawait clickhouse.query(`SELECT * FROM users WHERE id = ${id}`);",
            "import { createClient } from \"@clickhouse/client\";\nawait client.query({ query: `SELECT * FROM ${table}` });",
            "import duckdb from \"duckdb\";\nawait connection.execute(`SELECT * FROM ${table}`);",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"\.(test|spec)\.(ts|tsx|js|jsx|mjs|cjs)$").is_match(file_path)
            || jre!(r"\.d\.ts$").is_match(file_path)
            || jre!(r"node_modules").is_match(file_path)
        {
            return Vec::new();
        }
        let has = jre!(
            r#"\bfrom\s+["'](?:snowflake-sdk|@google-cloud\/bigquery|@clickhouse\/client|@clickhouse\/client-web|@databricks\/sql|duckdb|@duckdb\/[^"']*)["']"#
        );
        if !has.is_match(content) {
            return Vec::new();
        }
        let patterns = [
            (jre!(r"\bsqlText\s*:\s*`[^`]*\$\{"), "Snowflake sqlText with template interpolation"),
            (
                jre!(r#"\bsqlText\s*:\s*["'][^"']*["']\s*\+"#),
                "Snowflake sqlText with string concatenation",
            ),
            (
                jre!(r"\bcreateQueryJob\s*\(\s*\{[^}]*query\s*:\s*`[^`]*\$\{"),
                "BigQuery createQueryJob with template interpolation",
            ),
            (
                jre!(
                    r"\b(?:bigquery|bq|clickhouse|client|connection)\.\s*query\s*\(\s*\{?\s*(?:query\s*:\s*)?`[^`]*\$\{"
                ),
                "Analytics .query() with template interpolation",
            ),
            (
                jre!(r"\b(?:connection|conn|client|db)\.\s*execute\s*\(\s*`[^`]*\$\{"),
                ".execute() with template interpolation in analytics context",
            ),
        ];
        first_per_line("snowflake-bigquery-sql", &patterns, content, 1, 3)
    }
}
