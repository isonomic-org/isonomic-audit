// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/unverified-lookup.ts`.

use crate::prelude::*;

pub struct UnverifiedLookup;

impl Matcher for UnverifiedLookup {
    fn slug(&self) -> &str {
        "unverified-lookup"
    }

    fn description(&self) -> &str {
        "DB lookups by ID without a nearby ownership check — cross-tenant risk"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Precise
    }

    fn file_patterns(&self) -> &[&str] {
        &[
            "**/services/**/endpoints/**/*.ts",
            "**/services/**/endpoint/**/*.ts",
            "**/services/**/src/index.ts",
            "**/apps/**/route.ts",
            "**/apps/**/route.*.ts",
            "**/app/api/**/*.ts",
            "**/src/**/*.ts",
        ]
    }

    fn examples(&self) -> &[&str] {
        &[
            "const project = await getProjectById(projectId);\nreturn Response.json(project);",
            "const team = await getTeamById(teamId);\nreturn Response.json(team);",
            "const user = await getUserById(userId);\nreturn Response.json(user);",
            "const deployment = await getDeploymentById(id);\nreturn Response.json(deployment);",
            "const installation = await getInstallationById(id);\nreturn Response.json(installation);",
            "const data = await db.findUnique({ where: { id } });\nreturn Response.json(data);",
            "const data = await db.findFirst({ where: { id } });\nreturn Response.json(data);",
            "const r = await repo.findOneById(id);\nreturn Response.json(r);",
            "const r = await repo.findByUid(uid);\nreturn Response.json(r);",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"\.(test|spec)\.", "i").is_match(file_path) {
            return Vec::new();
        }
        let lookups = [
            jre!(r"get\w+By(Id|Uid)\s*\("),
            jre!(r"find(One)?By(Id|Uid)\s*\("),
            jre!(r"getTeamById\s*\("),
            jre!(r"getUserById\s*\("),
            jre!(r"getProjectById\s*\("),
            jre!(r"getDeploymentById\s*\("),
            jre!(r"getInstallationById\s*\("),
            jre!(r"\.findUnique\s*\("),
            jre!(r"\.findFirst\s*\("),
        ];
        let ownership = [
            jre!(r"===?\s*auth\.|auth\.\w+\s*===?"),
            jre!(r"ownerId\s*===?|===?\s*ownerId"),
            jre!(r"\.teamId\s*===?|===?\s*\.teamId"),
            jre!(r"\.userId\s*===?|===?\s*\.userId"),
            jre!(r"throw.*403|throw.*Forbidden|throw.*Unauthorized"),
            jre!(r"auth\.can\s*\("),
            jre!(r"if\s*\(\s*!\s*(installation|project|team|deployment)\."),
        ];
        let lines = lines(content);
        let mut out = Vec::new();
        for (i, line) in lines.iter().enumerate() {
            if !lookups.iter().any(|p| p.is_match(line)) {
                continue;
            }
            let window = span(&lines, i, i + 15);
            if !ownership.iter().any(|p| p.is_match(&window)) {
                out.push(hit_win(
                    "unverified-lookup",
                    &lines,
                    i,
                    1,
                    4,
                    "DB lookup by ID without ownership check in next 15 lines",
                ));
            }
        }
        out
    }

}
