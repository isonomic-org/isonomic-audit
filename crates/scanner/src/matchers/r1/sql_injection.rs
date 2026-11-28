// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/sql-injection.ts`.
// generated

use crate::prelude::*;

pub struct SqlInjection;

impl Matcher for SqlInjection {
    fn slug(&self) -> &str {
        "sql-injection"
    }

    fn description(&self) -> &str {
        "Raw SQL string concatenation or interpolation"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Precise
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.{ts,tsx,js,jsx}"]
    }

    fn examples(&self) -> &[&str] {
        &[
            "const q = `SELECT * FROM users WHERE id = ${id}`;",
            "const q = `INSERT INTO logs (msg) VALUES (${msg})`;",
            "const q = `UPDATE users SET name = ${name} WHERE id = 1`;",
            "const q = `DELETE FROM items WHERE id = ${id}`;",
            "const q = \"SELECT * FROM t WHERE id =\" + id;",
            "const q = \"INSERT INTO t VALUES (\" + v + \")\";",
            "const q = \"UPDATE t SET x = \" + v;",
            "const q = \"DELETE FROM t WHERE id =\" + id;",
            "db.query(`SELECT ${col} FROM t`);",
            "knex.raw(`SELECT ${col} FROM t`);",
            "const c = `SELECT * FROM t WHERE name LIKE ${pat}`;",
            "const c = `SELECT * FROM t WHERE name LIKE '%${pat}%'`;",
            "const c = `SELECT * FROM t WHERE name RLIKE ${pat}`;",
            "executeQuery(`SELECT * FROM t WHERE id = ${id}`);",
            "sql.raw(rawString)",
            "const r = sql`SELECT * FROM t WHERE id = ${id}`;",
        ]
    }

    fn matches(&self, content: &str, _file_path: &str) -> Vec<CandidateMatch> {
        regex_matcher(
            "sql-injection",
            &[
                (
                    jre!(r"`\s*SELECT\s+[^`]{0,400}\$\{"),
                    "template literal SELECT with interpolation",
                ),
                (
                    jre!(r"`\s*INSERT\s+[^`]{0,400}\$\{"),
                    "template literal INSERT with interpolation",
                ),
                (
                    jre!(r"`\s*UPDATE\s+[^`]{0,400}\$\{"),
                    "template literal UPDATE with interpolation",
                ),
                (
                    jre!(r"`\s*DELETE\s+[^`]{0,400}\$\{"),
                    "template literal DELETE with interpolation",
                ),
                (jre!(r#"['"]SELECT\s+[^'"]{0,400}['"]\s*\+"#), "string concat SELECT"),
                (jre!(r#"['"]INSERT\s+[^'"]{0,400}['"]\s*\+"#), "string concat INSERT"),
                (jre!(r#"['"]UPDATE\s+[^'"]{0,400}['"]\s*\+"#), "string concat UPDATE"),
                (jre!(r#"['"]DELETE\s+[^'"]{0,400}['"]\s*\+"#), "string concat DELETE"),
                (jre!(r"query\s*\(\s*`[^`]*\$\{"), "query() with interpolation"),
                (jre!(r"\.raw\s*\(\s*`[^`]*\$\{"), ".raw() with interpolation"),
                (jre!(r#"LIKE\s+['"]?%?\$\{"#), "LIKE with interpolation"),
                (jre!(r#"LIKE\s+['"]%\$\{"#), "LIKE '%${...}%' pattern"),
                (jre!(r#"RLIKE\s+['"]?\$\{"#), "RLIKE with interpolation"),
                (
                    jre!(r"executeQuery\w*\s*\(\s*`[^`]*\$\{"),
                    "executeQuery with template interpolation",
                ),
                (jre!(r"sql\.raw\s*\("), "sql.raw() — raw SQL (verify parameterized)"),
                (
                    jre!(r"sql`[^`]{0,400}\$\{[^}]{0,200}\}"),
                    "sql tagged template with interpolation",
                ),
            ],
            content,
        )
    }
}
