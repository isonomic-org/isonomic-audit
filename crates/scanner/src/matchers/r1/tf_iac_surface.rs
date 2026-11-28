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
        if jre!(r"\.terraform\/").is_match(file_path) {
            return Vec::new();
        }
        let patterns = [
            (
                jre!(
                    r#"^\s*resource\s+"aws_iam_(?:role|policy|user|group|policy_attachment|access_key|service_linked_role|openid_connect_provider|saml_provider|role_policy|role_policy_attachment|user_policy|group_policy)"\s+"#,
                    "m"
                ),
                "aws_iam_*",
            ),
            (
                jre!(r#"^\s*resource\s+"aws_kms_(?:key|alias|grant|key_policy)"\s+"#, "m"),
                "aws_kms_*",
            ),
            (
                jre!(
                    r#"^\s*resource\s+"aws_eks_(?:cluster|node_group|fargate_profile|access_entry|access_policy_association|identity_provider_config|addon|pod_identity_association)"\s+"#,
                    "m"
                ),
                "aws_eks_*",
            ),
            (
                jre!(r#"^\s*resource\s+"aws_security_group(?:_rule)?"\s+"#, "m"),
                "aws_security_group",
            ),
            (
                jre!(r#"^\s*resource\s+"aws_network_acl(?:_rule|_association)?"\s+"#, "m"),
                "aws_network_acl_*",
            ),
            (
                jre!(
                    r#"^\s*resource\s+"aws_vpc(?:_peering_connection|_endpoint|_endpoint_policy)?"\s+"#,
                    "m"
                ),
                "aws_vpc_*",
            ),
            (
                jre!(
                    r#"^\s*resource\s+"aws_s3_bucket(?:_policy|_public_access_block|_versioning|_server_side_encryption_configuration|_acl|_lifecycle_configuration|_logging|_object_lock_configuration|_replication_configuration)?"\s+"#,
                    "m"
                ),
                "aws_s3_bucket_*",
            ),
            (
                jre!(
                    r#"^\s*resource\s+"aws_route53_(?:record|zone|zone_association|delegation_set|health_check)"\s+"#,
                    "m"
                ),
                "aws_route53_*",
            ),
            (
                jre!(
                    r#"^\s*resource\s+"aws_secretsmanager_(?:secret|secret_version|secret_policy|secret_rotation)"\s+"#,
                    "m"
                ),
                "aws_secretsmanager_*",
            ),
            (
                jre!(r#"^\s*resource\s+"aws_lb_listener(?:_rule|_certificate)?"\s+"#, "m"),
                "aws_lb_listener_*",
            ),
            (
                jre!(
                    r#"^\s*resource\s+"kubernetes_(?:secret|cluster_role|cluster_role_binding|role|role_binding|service_account|network_policy|pod_security_policy|namespace|config_map)(?:_v1)?"\s+"#,
                    "m"
                ),
                "kubernetes_*",
            ),
            (jre!(r#"^\s*resource\s+"helm_release"\s+"#, "m"), "helm_release"),
            (
                jre!(r#"^\s*data\s+"aws_iam_policy_document"\s+"#, "m"),
                "aws_iam_policy_document data",
            ),
            (jre!(r"^\s*(?:rule|policy|main)\s*=\s*function\s*\(", "m"), "Sentinel rule/policy"),
            (jre!(r#"^\s*import\s+"tfplan(?:-functions)?""#, "m"), "Sentinel tfplan import"),
        ];
        labeled_lines_win("tf-iac-surface", &patterns, content, 4, 1, 4)
    }
}
