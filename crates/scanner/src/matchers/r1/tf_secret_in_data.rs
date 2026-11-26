// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/tf-secret-in-data.ts`.

use crate::prelude::*;

pub struct TfSecretInData;

impl Matcher for TfSecretInData {
    fn slug(&self) -> &str {
        "tf-secret-in-data"
    }

    fn description(&self) -> &str {
        "kubernetes_secret resource with hardcoded plaintext value in data block"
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
            "resource \"kubernetes_secret\" \"db\" {\n  metadata { name = \"db\" }\n  data = {\n    password = \"supersecret-plaintext-value\"\n  }\n}",
            "resource \"kubernetes_secret_v1\" \"api\" {\n  metadata { name = \"api\" }\n  data = {\n    api_key = \"AKIAIOSFODNN7EXAMPLE\"\n  }\n}",
            "resource \"kubernetes_secret\" \"tokens\" {\n  metadata { name = \"tokens\" }\n  data = {\n    token = \"REDACTED-plaintext-token-value-goes-here\"\n  }\n}",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        // PORT-PENDING: statement const lines = content.split("\n");
        let _ = (content, file_path);
        Vec::new()
    }
}
