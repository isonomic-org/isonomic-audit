// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/tf-iac-surface.ts`.

use crate::prelude::*;

pub struct TfIacSurface;

impl Matcher for TfIacSurface {
    fn slug(&self) -> &str {
        "tf-iac-surface"
    }

    fn description(&self) -> &str {
        "Terraform/HCL/Sentinel file declaring security-critical infrastructure resources"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Normal
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.tf", "**/*.tf.json", "**/*.hcl", "**/*.sentinel"]
    }

    fn requires(&self) -> Option<&MatcherGate> {
        static GATE: MatcherGate =
            MatcherGate { tech: &["terraform"], sentinel_files: &[], sentinel_contains: None };
        Some(&GATE)
    }
    fn examples(&self) -> &[&str] {
        &[
            "resource \"aws_iam_role\" \"service\" {",
            "resource \"aws_iam_policy_attachment\" \"admin\" {",
            "resource \"aws_kms_key\" \"main\" {",
            "resource \"aws_eks_cluster\" \"main\" {",
            "resource \"aws_security_group\" \"web\" {",
            "resource \"aws_network_acl\" \"main\" {",
            "resource \"aws_vpc_endpoint\" \"s3\" {",
            "resource \"aws_s3_bucket_policy\" \"logs\" {",
            "resource \"aws_route53_record\" \"www\" {",
            "resource \"aws_secretsmanager_secret\" \"db\" {",
            "resource \"aws_lb_listener\" \"https\" {",
            "resource \"kubernetes_cluster_role\" \"admin\" {",
            "resource \"helm_release\" \"prom\" {",
            "data \"aws_iam_policy_document\" \"doc\" {",
            "import \"tfplan\"",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        // PORT-PENDING: statement const PATTERNS: { regex: RegExp; label:
        let _ = (content, file_path);
        Vec::new()
    }
}
