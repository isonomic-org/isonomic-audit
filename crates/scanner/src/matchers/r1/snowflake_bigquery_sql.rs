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
        // PORT-PENDING: statement const HAS_ANALYTICS =       /\bfrom\s+["
        let _ = (content, file_path);
        Vec::new()
    }
}
