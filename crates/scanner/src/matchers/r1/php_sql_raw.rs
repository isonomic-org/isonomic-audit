// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/php-sql-raw.ts`.

use crate::prelude::*;

pub struct PhpSqlRaw;

impl Matcher for PhpSqlRaw {
    fn slug(&self) -> &str {
        "php-sql-raw"
    }

    fn description(&self) -> &str {
        "Raw SQL across PHP DB drivers (PDO, mysqli, Doctrine ORM/DBAL) — string concatenation is SQL injection"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Normal
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.php"]
    }

    fn requires(&self) -> Option<&MatcherGate> {
        static GATE: MatcherGate =
            MatcherGate { tech: &["php"], sentinel_files: &[], sentinel_contains: None };
        Some(&GATE)
    }
    fn examples(&self) -> &[&str] {
        &[
            "<?php\n$result = $pdo->query(\"SELECT * FROM users WHERE id = \" . $id);",
            "$pdo->exec(\"DELETE FROM users WHERE name = '\" . $name . \"'\");",
            "$stmt = $pdo->prepare(\"SELECT * FROM t WHERE col = '\" . $col . \"'\");",
            "mysqli_query($conn, \"SELECT * FROM users WHERE id = \" . $userId);",
            "$conn->executeQuery(\"UPDATE users SET role = '\" . $role . \"' WHERE id = \" . $id);",
            "$conn->executeStatement(\"DELETE FROM users WHERE id = \" . $id);",
            "$em->createQuery(\"SELECT u FROM App\\User u WHERE u.name = '\" . $name . \"'\");",
            "$em->createNativeQuery(\"SELECT * FROM users WHERE id = \" . $id, $rsm);",
            "$sql = \"INSERT INTO logs (msg) VALUES ('\" . $msg . \"')\";",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"\/(tests|vendor)\/").is_match(file_path) {
            return Vec::new();
        }
        // Quoted-string class, spliced into the patterns as R1 does.
        const Q: &str = r#"(?:"[^"]{0,400}"|'[^']{0,400}')"#;
        let patterns = [
            (
                jre_dyn!(format!(r"\$\w+->query\s*\(\s*{Q}\s*\.\s*\$"), ""),
                "PDO->query with string concat (SQL injection)",
            ),
            (
                jre_dyn!(format!(r"\$\w+->exec\s*\(\s*{Q}\s*\.\s*\$"), ""),
                "PDO->exec with string concat (SQL injection)",
            ),
            (
                jre_dyn!(format!(r"\$\w+->prepare\s*\(\s*{Q}\s*\.\s*\$"), ""),
                "PDO->prepare with concat (defeats parameterization)",
            ),
            (jre!(r"new\s+PDO\s*\("), "PDO connection (informational)"),
            (
                jre_dyn!(format!(r"mysqli_query\s*\(\s*[^,]+,\s*{Q}\s*\.\s*\$"), ""),
                "mysqli_query with string concat (SQL injection)",
            ),
            (
                jre!(r"mysqli_real_escape_string"),
                "mysqli_real_escape_string (informational — manual escaping)",
            ),
            (
                jre_dyn!(format!(r"\$\w+->executeQuery\s*\(\s*{Q}\s*\.\s*\$"), ""),
                "Doctrine DBAL executeQuery with concat (SQL injection)",
            ),
            (
                jre_dyn!(format!(r"\$\w+->executeStatement\s*\(\s*{Q}\s*\.\s*\$"), ""),
                "Doctrine DBAL executeStatement with concat (SQL injection)",
            ),
            (
                jre_dyn!(format!(r"\$\w+->createQuery\s*\(\s*{Q}\s*\.\s*\$"), ""),
                "Doctrine ORM createQuery (DQL) with concat (injection)",
            ),
            (
                jre_dyn!(format!(r"\$\w+->createNativeQuery\s*\(\s*{Q}\s*\.\s*\$"), ""),
                "Doctrine ORM createNativeQuery with concat (SQL injection)",
            ),
            (
                jre!(
                    r#"(?:"\s*(?:SELECT|INSERT|UPDATE|DELETE)\s+[^"]{0,400}"|'\s*(?:SELECT|INSERT|UPDATE|DELETE)\s+[^']{0,400}')\s*\.\s*\$\w+"#
                ),
                "Raw SQL string with concat (SQL injection)",
            ),
        ];
        regex_matcher("php-sql-raw", &patterns, content)
    }
}
