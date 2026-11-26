// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/tf-module-unpinned.ts`.

use crate::prelude::*;

pub struct TfModuleUnpinned;

impl Matcher for TfModuleUnpinned {
    fn slug(&self) -> &str {
        "tf-module-unpinned"
    }

    fn description(&self) -> &str {
        "Terraform module references a remote git/github source without a commit-SHA pin"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Precise
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.tf"]
    }

    fn requires(&self) -> Option<&MatcherGate> {
        static GATE: MatcherGate =
            MatcherGate { tech: &["terraform"], sentinel_files: &[], sentinel_contains: None };
        Some(&GATE)
    }
    fn examples(&self) -> &[&str] {
        &[
            "module \"vpc\" {\n  source = \"github.com/terraform-aws-modules/terraform-aws-vpc\"\n}",
            "module \"k8s\" {\n  source = \"git::https://github.com/some-org/k8s-module.git\"\n}",
            "module \"iam\" {\n  source = \"git::ssh://git@github.com/org/iam.git?ref=main\"\n}",
            "module \"registry\" {\n  source = \"terraform-aws-modules/eks/aws\"\n}",
            "module \"external\" {\n  source = \"https://example.com/modules/foo.tar.gz\"\n}",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        // PORT-PENDING: statement const lines = content.split("\n");
        let _ = (content, file_path);
        Vec::new()
    }
}
