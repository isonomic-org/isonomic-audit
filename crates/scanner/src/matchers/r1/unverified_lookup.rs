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
        // PORT-PENDING: statement const matches: CandidateMatch[] = [];
        let _ = (content, file_path);
        Vec::new()
    }
}
