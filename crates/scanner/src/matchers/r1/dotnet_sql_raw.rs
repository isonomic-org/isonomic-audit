// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/dotnet-sql-raw.ts`.
// generated

use crate::prelude::*;

pub struct DotnetSqlRaw;

impl Matcher for DotnetSqlRaw {
    fn slug(&self) -> &str {
        "dotnet-sql-raw"
    }

    fn description(&self) -> &str {
        "Raw SQL across .NET DB libraries (ADO.NET SqlCommand, Dapper, EF Core FromSqlRaw) — string concat / interpolation is SQL injection (FromSqlInterpolated parameterizes correctly; only FromSqlRaw with concat or $\"...\" is unsafe)"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Normal
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.cs"]
    }

    fn requires(&self) -> Option<&MatcherGate> {
        static GATE: MatcherGate =
            MatcherGate { tech: &["dotnet"], sentinel_files: &[], sentinel_contains: None };
        Some(&GATE)
    }
    fn examples(&self) -> &[&str] {
        &[
            "var cmd = new SqlCommand(\"SELECT * FROM users WHERE id = \" + userId, conn);",
            "var cmd = new SqlCommand($\"SELECT * FROM users WHERE id = {userId}\", conn);",
            "command.CommandText = \"DELETE FROM users WHERE id = \" + id;",
            "command.CommandText = $\"UPDATE users SET role = '{role}'\";",
            "var users = connection.Query<User>($\"SELECT * FROM users WHERE name = '{name}'\");",
            "connection.Execute(\"DELETE FROM users WHERE id = \" + id);",
            "var rows = connection.QueryAsync<int>($\"SELECT id FROM users WHERE id = {id}\");",
            "var blogs = ctx.Blogs.FromSqlRaw($\"SELECT * FROM Blogs WHERE Id = {id}\").ToList();",
            "ctx.Database.ExecuteSqlRaw(\"DELETE FROM Users WHERE Id = \" + id);",
            "// SAFE: ctx.Blogs.FromSqlInterpolated($\"SELECT * FROM Blogs WHERE Id = {id}\").ToList();",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"\/(Tests|UnitTests|IntegrationTests)\/").is_match(file_path) {
            return Vec::new();
        }
        regex_matcher(
            "dotnet-sql-raw",
            &[
                (
                    jre!(r#"\bnew\s+SqlCommand\s*\(\s*"[^"]{0,400}"\s*\+"#),
                    "new SqlCommand(\"...\" + concat)",
                ),
                (
                    jre!(r#"\bnew\s+SqlCommand\s*\(\s*\$"[^"]{0,400}\{"#),
                    "new SqlCommand($\"...{interp}...\")",
                ),
                (
                    jre!(r#"\bcommand\.CommandText\s*=\s*"[^"]{0,400}"\s*\+"#),
                    "command.CommandText = \"...\" + concat",
                ),
                (
                    jre!(r#"\bcommand\.CommandText\s*=\s*\$"[^"]{0,400}\{"#),
                    "command.CommandText = $\"...{interp}...\"",
                ),
                (
                    jre!(
                        r#"\bconnection\.(?:Query|QueryAsync|QueryFirst|QueryFirstOrDefault|QueryFirstAsync|Execute|ExecuteAsync|ExecuteScalar|ExecuteScalarAsync)\s*(?:<[^>]+>)?\s*\(\s*\$"[^"]{0,400}\{"#
                    ),
                    "Dapper connection.Query/Execute with $\"...{interp}...\"",
                ),
                (
                    jre!(
                        r#"\bconnection\.(?:Query|Execute|ExecuteScalar)\s*(?:<[^>]+>)?\s*\(\s*"[^"]{0,400}"\s*\+"#
                    ),
                    "Dapper connection.Query/Execute with string concat",
                ),
                (
                    jre!(r#"\bFromSqlRaw\s*\(\s*\$"[^"]{0,400}\{"#),
                    "FromSqlRaw with $\"...\" — unsafe; use FromSqlInterpolated",
                ),
                (
                    jre!(r#"\bFromSqlRaw\s*\(\s*"[^"]{0,400}"\s*\+"#),
                    "FromSqlRaw with string concat",
                ),
                (jre!(r#"\bExecuteSqlRaw\s*\(\s*\$""#), "ExecuteSqlRaw with $\"...\""),
                (
                    jre!(r#"\bExecuteSqlRaw\s*\(\s*"[^"]{0,400}"\s*\+"#),
                    "ExecuteSqlRaw with string concat",
                ),
                (
                    jre!(r#"\$"\s*(?:SELECT|INSERT|UPDATE|DELETE)[^"]{0,400}\{"#),
                    "interpolated SQL string with embedded {expr}",
                ),
            ],
            content,
        )
    }
}
