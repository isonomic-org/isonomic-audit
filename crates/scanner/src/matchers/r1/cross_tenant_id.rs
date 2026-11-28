// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/cross-tenant-id.ts`.

use crate::prelude::*;

pub struct CrossTenantId;

impl Matcher for CrossTenantId {
    fn slug(&self) -> &str {
        "cross-tenant-id"
    }

    fn description(&self) -> &str {
        "User-supplied IDs used in DB lookups without ownership verification — cross-tenant risk"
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
        ]
    }

    fn examples(&self) -> &[&str] {
        &[
            "const t = await getTeamById(parsed.body.teamId);",
            "const u = await getUserById(req.params.userId);",
            "const i = await getInstallationByUid(parsed.query.installationUid);",
            "const teamId = parsed.body.teamId;",
            "const ownerId = req.params.ownerId;",
            "const userId = parsed.query.userId;",
            "const installationId = parsed.body.installationId;",
            "const configurationId = parsed.body.configurationId;",
            "const integrationConfigurationId = req.body.integrationConfigurationId;",
            "const t = getTeamById(install.ownerId);",
            "const t = getTeamById(record.teamId);",
            "const r = await findById(parsed.params.id);",
            "const r = await findOneById(req.body.id);",
            "const r = await findByUid(parsed.body.uid);",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"\.(test|spec)\.", "i").is_match(file_path) {
            return Vec::new();
        }
        per_line(
            "cross-tenant-id",
            &[
                (
                    jre!(
                        r"get\w+By(Id|Uid)\s*\(\s*(parsed\.(body|query|params)|req\.(body|query|params))"
                    ),
                    "DB lookup with user-supplied ID from request",
                ),
                (
                    jre!(
                        r"(teamId|ownerId|userId|installationId|configurationId|integrationConfigurationId)\s*[:=]\s*(parsed|req)\.(body|query|params)"
                    ),
                    "Tenant/user ID extracted from request input",
                ),
                (
                    jre!(r"getTeamById\s*\(\s*\w+\.(ownerId|teamId)"),
                    "getTeamById with potentially unverified ownerId",
                ),
                (
                    jre!(r"find(One)?By(Id|Uid)\s*\(\s*(parsed|req)\."),
                    "findById with user-supplied ID",
                ),
            ],
            content,
        )
    }
}
