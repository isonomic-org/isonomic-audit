// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/tf-iam-wildcard.ts`.

use crate::prelude::*;

pub struct TfIamWildcard;

impl Matcher for TfIamWildcard {
    fn slug(&self) -> &str {
        "tf-iam-wildcard"
    }

    fn description(&self) -> &str {
        "Terraform IAM/KMS/S3/SNS policy with wildcard Action/Resource/Principal"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Precise
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.tf", "**/*.tf.json", "**/*.hcl"]
    }

    fn requires(&self) -> Option<&MatcherGate> {
        static GATE: MatcherGate =
            MatcherGate { tech: &["terraform"], sentinel_files: &[], sentinel_contains: None };
        Some(&GATE)
    }
    fn examples(&self) -> &[&str] {
        &[
            "    actions = [\"*\"]",
            "\"Action\": \"*\",",
            "    resources = [\"*\"]",
            "\"Resource\": \"*\",",
            "\"Principal\": \"*\",",
            "\"AWS\": \"*\"",
            "    identifiers = [\"*\"]",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        // PORT-PENDING: statement const lines = content.split("\n");
        let _ = (content, file_path);
        Vec::new()
    }
}
