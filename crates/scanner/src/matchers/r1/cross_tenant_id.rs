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
        // PORT-PENDING: statement const matches: CandidateMatch[] = [];
        let _ = (content, file_path);
        Vec::new()
    }
}
