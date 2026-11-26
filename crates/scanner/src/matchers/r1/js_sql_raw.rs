// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/js-sql-raw.ts`.
// generated

use crate::prelude::*;

pub struct JsSqlRaw;

impl Matcher for JsSqlRaw {
    fn slug(&self) -> &str {
        "js-sql-raw"
    }

    fn description(&self) -> &str {
        "Raw SQL escape hatches across popular JS/TS DB drivers (pg, mysql2, TypeORM, Sequelize, Knex, Kysely, postgres.js, better-sqlite3) — interpolated input is SQL injection"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Normal
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.{ts,tsx,js,jsx,mjs,cjs}"]
    }

    fn examples(&self) -> &[&str] {
        &[
            "client.query(\"SELECT * FROM users WHERE id = \" + userId)",
            "pool.query(`SELECT * FROM users WHERE id = ${id}`)",
            "await conn.query(\"DELETE FROM x WHERE y = '\" + name + \"'\")",
            "repo.query(`UPDATE users SET role = '${role}' WHERE id = ${id}`)",
            "sequelize.query(`SELECT * FROM t WHERE col = '${input}'`)",
            "Sequelize.literal(`COUNT(*) FILTER (WHERE x = ${x})`)",
            "knex.raw(`SELECT * FROM users WHERE id = ${id}`)",
            "qb.whereRaw(\"col = '\" + value + \"'\")",
            "db.selectFrom(\"users\").where(sql.raw(\"col = \" + x))",
            "sql.unsafe(`SELECT * FROM x WHERE y = ${y}`)",
            "db.prepare(`SELECT * FROM users WHERE name = '${name}'`)",
            "@Query(`SELECT * FROM x WHERE y = '${z}'` + suffix)",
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
            "js-sql-raw",
            &[
                (
                    jre!(
                        r#"\b(?:client|pool|conn)\.query\s*\(\s*['"`]\s*(?:SELECT|INSERT|UPDATE|DELETE|CREATE|DROP)\b[^)]{0,400}\$\{"#,
                        "i"
                    ),
                    "node-postgres/pg: client/pool/conn.query with template-literal interpolation — SQL injection",
                ),
                (
                    jre!(r#"\.query\s*\(\s*['"`][^'"`]{0,200}['"`]\s*\+"#),
                    ".query('...') with string concatenation — SQL injection",
                ),
                (
                    jre!(r#"\bmysql\.createConnection\s*\(|require\(\s*['"]mysql2?['"]\s*\)"#),
                    "mysql/mysql2 driver in use — verify all query() calls use placeholders, not concatenation",
                ),
                (
                    jre!(
                        r"\b(?:repo|repository|entityManager|manager|connection|dataSource|getRepository\(\w+\))\.query\s*\("
                    ),
                    "TypeORM repository/manager.query — raw SQL, must use parameter array not interpolation",
                ),
                (
                    jre!(r#"@Query\s*\(\s*['"`][^'"`]{0,400}['"`]\s*\+"#),
                    "TypeORM @Query with string concatenation — SQL injection",
                ),
                (
                    jre!(r"\bsequelize\.query\s*\(\s*`?[^`)]{0,400}\$\{"),
                    "Sequelize sequelize.query with template-literal interpolation — pass replacements/bind instead",
                ),
                (
                    jre!(r"Sequelize\.literal\s*\("),
                    "Sequelize.literal — bypasses escaping; must not include user input",
                ),
                (
                    jre!(r#"Sequelize\.fn\s*\(\s*['"`][A-Z]+['"`]\s*,\s*\$\{"#),
                    "Sequelize.fn with template-literal interpolation — SQL injection",
                ),
                (
                    jre!(r#"\.raw\s*\(\s*['"`][^'"`]{0,400}\$\{"#),
                    "Knex .raw with template-literal interpolation — SQL injection",
                ),
                (
                    jre!(r"\.whereRaw\s*\("),
                    "Knex .whereRaw — verify bindings are passed as second argument, not interpolated",
                ),
                (
                    jre!(r"\.orderByRaw\s*\("),
                    "Knex .orderByRaw — verify bindings are passed as second argument, not interpolated",
                ),
                (
                    jre!(r"\.havingRaw\s*\("),
                    "Knex .havingRaw — verify bindings are passed as second argument, not interpolated",
                ),
                (
                    jre!(r"\bsql\.raw\s*\("),
                    "Kysely sql.raw — bypasses parameterization, must not include user input",
                ),
                (
                    jre!(r"\bsql\.lit\s*\("),
                    "Kysely sql.lit — inserts literal SQL, must not include user input",
                ),
                (
                    jre!(r"\bsql\.unsafe\s*\("),
                    "postgres.js sql.unsafe — bypasses parameterization, must not include user input",
                ),
                (
                    jre!(r"\bdb\.prepare\s*\(\s*`[^`]{0,400}\$\{"),
                    "better-sqlite3 db.prepare with template-literal interpolation — use bound parameters",
                ),
                (
                    jre!(r"\bdb\.exec\s*\(\s*`[^`]{0,400}\$\{"),
                    "better-sqlite3 db.exec with template-literal interpolation — db.exec cannot bind, refactor to prepare()",
                ),
                (
                    jre!(
                        r#"\bquery\s*\(\s*['"`]\s*(?:SELECT|INSERT|UPDATE|DELETE)\b[^)]{0,400}['"`]\s*\+"#,
                        "i"
                    ),
                    "Generic .query('SELECT/INSERT/...') with string concatenation — SQL injection",
                ),
            ],
            content,
        )
    }
}
