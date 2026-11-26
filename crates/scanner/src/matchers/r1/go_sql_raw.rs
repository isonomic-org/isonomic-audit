// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/go-sql-raw.ts`.
// generated

use crate::prelude::*;

pub struct GoSqlRaw;

impl Matcher for GoSqlRaw {
    fn slug(&self) -> &str {
        "go-sql-raw"
    }

    fn description(&self) -> &str {
        "Raw SQL across Go DB libraries (database/sql, GORM, sqlx, pgx) — fmt.Sprintf or + concatenation into queries is SQL injection"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Normal
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.go"]
    }

    fn requires(&self) -> Option<&MatcherGate> {
        static GATE: MatcherGate =
            MatcherGate { tech: &["go"], sentinel_files: &[], sentinel_contains: None };
        Some(&GATE)
    }
    fn examples(&self) -> &[&str] {
        &[
            "rows, err := db.Query(\"SELECT * FROM users WHERE id = \" + userId)",
            "db.QueryRow(fmt.Sprintf(\"SELECT * FROM x WHERE y = '%s'\", name))",
            "db.Exec(\"DELETE FROM users WHERE id = \" + id)",
            "db.Raw(\"SELECT * FROM users WHERE id = \" + id).Scan(&user)",
            "db.Raw(fmt.Sprintf(\"UPDATE users SET role = '%s'\", role)).Exec()",
            "db.Where(\"name = '\" + name + \"'\").First(&user)",
            "db.Where(fmt.Sprintf(\"id = %d\", id)).First(&u)",
            "err := sqlxDb.Select(&users, \"SELECT * FROM users WHERE name = '\" + name + \"'\")",
            "row := pool.QueryRow(ctx, \"SELECT id FROM users WHERE email = '\" + email + \"'\")",
            "conn.QueryRowContext(ctx, fmt.Sprintf(\"SELECT * FROM t WHERE id = %d\", id))",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"_test\.go$").is_match(file_path) {
            return Vec::new();
        }
        regex_matcher(
            "go-sql-raw",
            &[
                (
                    jre!(
                        r#"\bdb\.(?:Query|QueryRow|Exec|QueryContext|QueryRowContext|ExecContext)\s*\(\s*"[^"]{0,400}"\s*\+"#
                    ),
                    "database/sql Query/Exec with string concat",
                ),
                (
                    jre!(r"\bdb\.(?:Query|QueryRow|Exec)\s*\(\s*fmt\.Sprintf\s*\("),
                    "database/sql Query/Exec with fmt.Sprintf",
                ),
                (jre!(r"\bdb\.Raw\s*\(\s*fmt\.Sprintf\s*\("), "GORM db.Raw with fmt.Sprintf"),
                (jre!(r#"\bdb\.Raw\s*\(\s*"[^"]{0,400}"\s*\+"#), "GORM db.Raw with string concat"),
                (jre!(r"\bdb\.Exec\s*\(\s*fmt\.Sprintf\s*\("), "GORM db.Exec with fmt.Sprintf"),
                (jre!(r"\bdb\.Where\s*\(\s*fmt\.Sprintf\s*\("), "GORM db.Where with fmt.Sprintf"),
                (
                    jre!(r#"\bdb\.Where\s*\(\s*"[^"]{0,400}=\s*'?\s*"\s*\+"#),
                    "GORM db.Where with string concat",
                ),
                (
                    jre!(
                        r#"\bdb\.(?:Select|Get|QueryxContext|NamedQuery)\s*\(\s*&?\w*,?\s*"[^"]{0,400}"\s*\+"#
                    ),
                    "sqlx Select/Get/Queryx with string concat",
                ),
                (
                    jre!(r"\bsqlx\.MustExec\s*\(\s*\w+\s*,\s*fmt\.Sprintf"),
                    "sqlx.MustExec with fmt.Sprintf",
                ),
                (
                    jre!(
                        r#"\b(?:conn|pool)\.Query(?:Row)?(?:Context)?\s*\(\s*\w*,?\s*"[^"]{0,400}"\s*\+"#
                    ),
                    "pgx conn/pool.Query with string concat",
                ),
                (
                    jre!(r"\b(?:conn|pool)\.Query(?:Row)?(?:Context)?\s*\(\s*\w*,?\s*fmt\.Sprintf"),
                    "pgx conn/pool.Query with fmt.Sprintf",
                ),
                (jre!(r"\bpgx\.Connect\s*\("), "pgx.Connect (informational signal)"),
                (
                    jre!(r#""\s*(?:SELECT|INSERT|UPDATE|DELETE)[^"]{0,400}"\s*\+\s*\w"#),
                    "SQL keyword string literal followed by concat",
                ),
            ],
            content,
        )
    }
}
