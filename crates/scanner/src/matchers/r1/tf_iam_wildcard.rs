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

    fn matches(&self, content: &str, _file_path: &str) -> Vec<CandidateMatch> {
        let patterns = [
            (jre!(r#"^\s*actions\s*=\s*\[\s*['"]\*['"]\s*\]"#, "i"), r#"actions = ["*"]"#),
            (jre!(r#"['"]Action['"]\s*:\s*['"]\*['"]"#, "i"), r#"Action = "*" (JSON)"#),
            (jre!(r#"^\s*resources\s*=\s*\[\s*['"]\*['"]\s*\]"#, "i"), r#"resources = ["*"]"#),
            (jre!(r#"['"]Resource['"]\s*:\s*['"]\*['"]"#, "i"), r#"Resource = "*" (JSON)"#),
            (jre!(r#"['"]Principal['"]\s*:\s*['"]\*['"]"#, "i"), r#"Principal = "*" (JSON)"#),
            (jre!(r#"['"]AWS['"]\s*:\s*['"]\*['"]"#, "i"), r#""AWS": "*" trust"#),
            (jre!(r#"\bidentifiers\s*=\s*\[\s*['"]\*['"]\s*\]"#, "i"), r#"identifiers = ["*"]"#),
            (
                jre!(r#"\bassume_role_policy\s*=\s*[^"]*\bAWS['"]\s*:\s*['"]\*['"]"#, "i"),
                "assume_role with AWS:*",
            ),
        ];
        labeled_lines("tf-iam-wildcard", &patterns, content, 4)
    }
}
