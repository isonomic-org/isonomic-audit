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
        // PORT-PENDING: statement const QSTR = `(?:"[^"]{0,400}"|'[^']{0,4
        let _ = (content, file_path);
        Vec::new()
    }
}
