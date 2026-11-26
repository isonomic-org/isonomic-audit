// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/tf-public-ingress.ts`.

use crate::prelude::*;

pub struct TfPublicIngress;

impl Matcher for TfPublicIngress {
    fn slug(&self) -> &str {
        "tf-public-ingress"
    }

    fn description(&self) -> &str {
        "Terraform security-group / NACL / EKS ingress allowing 0.0.0.0/0 on non-HTTPS ports"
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
            "ingress {\n  from_port = 22\n  to_port = 22\n  protocol = \"tcp\"\n  cidr_blocks = [\"0.0.0.0/0\"]\n}",
            "ingress {\n  from_port = 3306\n  to_port = 3306\n  protocol = \"tcp\"\n  cidr_blocks = [\"0.0.0.0/0\"]\n}",
            "resource \"aws_security_group_rule\" \"open\" {\n  type = \"ingress\"\n  from_port = 5432\n  to_port = 5432\n  cidr_blocks = [\"0.0.0.0/0\"]\n}",
            "vpc_config {\n  endpoint_public_access = true\n  subnet_ids = var.subnets\n}",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        // PORT-PENDING: statement const lines = content.split("\n");
        let _ = (content, file_path);
        Vec::new()
    }
}
