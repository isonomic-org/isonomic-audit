// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/jvm-sql-raw.ts`.
// generated

use crate::prelude::*;

pub struct JvmSqlRaw;

impl Matcher for JvmSqlRaw {
    fn slug(&self) -> &str {
        "jvm-sql-raw"
    }

    fn description(&self) -> &str {
        "Raw SQL across JVM DB libraries (JDBC, JPA/Hibernate, Spring JdbcTemplate, MyBatis, jOOQ, Exposed) — string concatenation or interpolation is SQL injection"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Normal
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.{java,kt}"]
    }

    fn requires(&self) -> Option<&MatcherGate> {
        static GATE: MatcherGate =
            MatcherGate { tech: &["jvm"], sentinel_files: &[], sentinel_contains: None };
        Some(&GATE)
    }
    fn examples(&self) -> &[&str] {
        &[
            "stmt.executeQuery(\"SELECT * FROM users WHERE id = \" + userId);",
            "stmt.executeQuery(\"SELECT * FROM x WHERE y = '\" + name + \"'\")",
            "stmt.executeUpdate(\"DELETE FROM users WHERE id = \" + id)",
            "Connection conn = DriverManager.getConnection(url);",
            "connection.prepareStatement(\"SELECT * FROM users WHERE name = '\" + name + \"'\")",
            "em.createNativeQuery(\"SELECT * FROM users WHERE id = \" + id)",
            "em.createQuery(\"FROM User u WHERE u.name = '\" + name + \"'\")",
            "session.createSQLQuery(\"SELECT * FROM x WHERE col = '\" + col + \"'\")",
            "jdbcTemplate.query(\"SELECT * FROM users WHERE id = \" + id, mapper)",
            "jdbcTemplate.update(\"UPDATE users SET role = '\" + role + \"' WHERE id = \" + id)",
            "@Select(\"SELECT * FROM users WHERE id = ${id}\")",
            "val rows = exec(\"SELECT * FROM users WHERE name = '${name}'\")",
            "val sql = \"SELECT * FROM t WHERE col = '${input}'\"",
            "DSL.field(\"a.\" + col)",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"\/(test|tests)\/").is_match(file_path) {
            return Vec::new();
        }
        regex_matcher(
            "jvm-sql-raw",
            &[
                (
                    jre!(r#"\b(?:Statement|stmt)\.executeQuery\s*\(\s*"[^"]{0,400}"\s*\+"#),
                    "Statement.executeQuery(\"...\" + ...) — concat into JDBC query",
                ),
                (
                    jre!(
                        r#"\b(?:Statement|stmt)\.execute(?:Update|Query|LargeUpdate)?\s*\(\s*"[^"]{0,400}"\s*\+"#
                    ),
                    "Statement.execute*(\"...\" + ...) — concat into JDBC statement",
                ),
                (
                    jre!(
                        r"\.createStatement\s*\(\s*\)\s*\.execute(?:Query|Update|LargeUpdate)?\s*\("
                    ),
                    "createStatement().execute*(...) — JDBC Statement (no parameterization)",
                ),
                (
                    jre!(r#"\b\w*[Cc]on(?:nection)?\.prepareStatement\s*\(\s*"[^"]{0,400}"\s*\+"#),
                    "<conn>.prepareStatement(\"...\" + ...) — concat defeats parameterization",
                ),
                (
                    jre!(r"\bDriverManager\.getConnection\s*\("),
                    "DriverManager.getConnection(...) — JDBC in use (informational)",
                ),
                (
                    jre!(
                        r#"\b(?:em|entityManager|session)\.createNativeQuery\s*\(\s*"[^"]{0,400}"\s*\+"#
                    ),
                    "createNativeQuery(\"...\" + ...) — concat into JPA/Hibernate native SQL",
                ),
                (
                    jre!(
                        r#"\b(?:em|entityManager|session)\.createQuery\s*\(\s*"[^"]{0,400}"\s*\+"#
                    ),
                    "createQuery(\"...\" + ...) — concat into HQL/JPQL (still injectable)",
                ),
                (
                    jre!(r#"\bsession\.createSQLQuery\s*\(\s*"[^"]{0,400}"\s*\+"#),
                    "session.createSQLQuery(\"...\" + ...) — concat into Hibernate SQL",
                ),
                (
                    jre!(
                        r#"\bjdbcTemplate\.(?:query|update|queryForObject|queryForList|execute|batchUpdate)\s*\(\s*"[^"]{0,400}"\s*\+"#
                    ),
                    "jdbcTemplate.<op>(\"...\" + ...) — concat into Spring JdbcTemplate",
                ),
                (
                    jre!(
                        r#"\bnamedParameterJdbcTemplate\.(?:query|update)\s*\(\s*"[^"]{0,400}"\s*\+"#
                    ),
                    "namedParameterJdbcTemplate.<op>(\"...\" + ...) — concat defeats named params",
                ),
                (
                    jre!(r#"@Select\s*\(\s*"[^"]{0,400}\$\{"#),
                    "@Select(\"...${...}\") — MyBatis ${param} is unsafe (use #{param})",
                ),
                (
                    jre!(
                        r#"\bselectList\s*\(\s*"[^"]{0,400}"\s*\+|\bselectOne\s*\(\s*"[^"]{0,400}"\s*\+"#
                    ),
                    "selectList/selectOne(\"...\" + ...) — concat into MyBatis statement id",
                ),
                (
                    jre!(r#"\bDSL\.field\s*\(\s*"[^"]{0,400}"\s*\+"#),
                    "DSL.field(\"...\" + ...) — jOOQ raw field with concat",
                ),
                (
                    jre!(r#"\bdsl\.execute\s*\(\s*"[^"]{0,400}"\s*\+"#),
                    "dsl.execute(\"...\" + ...) — concat into jOOQ raw execute",
                ),
                (jre!(r"\bDSL\.sql\s*\("), "DSL.sql(...) — jOOQ raw SQL escape hatch"),
                (
                    jre!(r#"\bexec\s*\(\s*"[^"]{0,400}\$\{"#),
                    "exec(\"...${...}\") — Exposed exec with Kotlin template interpolation",
                ),
                (
                    jre!(r"\bTransactionManager\.current\(\)\.exec\s*\("),
                    "TransactionManager.current().exec(...) — Exposed raw exec",
                ),
                (
                    jre!(r#""\s*(?:SELECT|INSERT|UPDATE|DELETE)[^"]{0,400}\$\{"#),
                    "\"SELECT/INSERT/UPDATE/DELETE ...${...}\" — Kotlin string template into raw SQL",
                ),
            ],
            content,
        )
    }
}
