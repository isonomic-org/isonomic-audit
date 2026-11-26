// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/tf-encryption-missing.ts`.

use crate::prelude::*;

pub struct TfEncryptionMissing;

impl Matcher for TfEncryptionMissing {
    fn slug(&self) -> &str {
        "tf-encryption-missing"
    }

    fn description(&self) -> &str {
        "Terraform storage resource (S3/RDS/EBS/DynamoDB/SNS/SQS) without encryption-at-rest config"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Normal
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.tf", "**/*.tf.json"]
    }

    fn requires(&self) -> Option<&MatcherGate> {
        static GATE: MatcherGate =
            MatcherGate { tech: &["terraform"], sentinel_files: &[], sentinel_contains: None };
        Some(&GATE)
    }
    fn examples(&self) -> &[&str] {
        &[
            "resource \"aws_s3_bucket\" \"logs\" {\n  bucket = \"my-logs\"\n}",
            "resource \"aws_db_instance\" \"db\" {\n  engine = \"postgres\"\n}",
            "resource \"aws_rds_cluster\" \"main\" {\n  engine = \"aurora-postgresql\"\n}",
            "resource \"aws_ebs_volume\" \"data\" {\n  size = 100\n}",
            "resource \"aws_dynamodb_table\" \"users\" {\n  name = \"users\"\n  hash_key = \"id\"\n}",
            "resource \"aws_sns_topic\" \"alerts\" {\n  name = \"alerts\"\n}",
            "resource \"aws_sqs_queue\" \"jobs\" {\n  name = \"jobs\"\n}",
            "resource \"aws_elasticache_replication_group\" \"cache\" {\n  replication_group_id = \"cache\"\n}",
        ]
    }

    fn matches(&self, content: &str, _file_path: &str) -> Vec<CandidateMatch> {
        // (resource line, encryption attribute anywhere in the file, label)
        let resources = [
            (
                jre!(r#"^\s*resource\s+"aws_s3_bucket"\s+"#, "i"),
                jre!(
                    r"aws_s3_bucket_server_side_encryption_configuration|server_side_encryption_configuration\s*\{",
                    "i"
                ),
                "S3 bucket without encryption",
            ),
            (
                jre!(r#"^\s*resource\s+"aws_(?:rds_cluster|db_instance|db_cluster)"\s+"#, "i"),
                jre!(r"\bstorage_encrypted\s*=\s*true\b", "i"),
                "RDS/Aurora without encryption",
            ),
            (
                jre!(r#"^\s*resource\s+"aws_ebs_volume"\s+"#, "i"),
                jre!(r"\bencrypted\s*=\s*true\b", "i"),
                "EBS volume without encryption",
            ),
            (
                jre!(r#"^\s*resource\s+"aws_dynamodb_table"\s+"#, "i"),
                jre!(r"\bserver_side_encryption\s*\{[^}]*enabled\s*=\s*true", "is"),
                "DynamoDB without encryption",
            ),
            (
                jre!(r#"^\s*resource\s+"aws_sns_topic"\s+"#, "i"),
                jre!(r"\bkms_master_key_id\s*=", "i"),
                "SNS topic without encryption",
            ),
            (
                jre!(r#"^\s*resource\s+"aws_sqs_queue"\s+"#, "i"),
                jre!(r"\bkms_master_key_id\s*=|\bsqs_managed_sse_enabled\s*=\s*true", "i"),
                "SQS queue without encryption",
            ),
            (
                jre!(r#"^\s*resource\s+"aws_elasticache_replication_group"\s+"#, "i"),
                jre!(r"\bat_rest_encryption_enabled\s*=\s*true", "i"),
                "ElastiCache without encryption",
            ),
        ];
        let lines = lines(content);
        let mut hit_lines = Vec::new();
        let mut labels: Vec<&str> = Vec::new();
        let mut first = None;
        for (i, line) in lines.iter().enumerate() {
            let found =
                resources.iter().find(|(re, enc, _)| re.is_match(line) && !enc.is_match(content));
            if let Some((_, _, label)) = found {
                hit_lines.push(line_no(i));
                if !labels.contains(label) {
                    labels.push(label);
                }
                first.get_or_insert_with(|| around(&lines, i, 1, 6));
            }
        }
        match first {
            Some(snippet) => {
                let label = labels.iter().take(4).copied().collect::<Vec<_>>().join(", ");
                vec![CandidateMatch::new("tf-encryption-missing", &hit_lines, snippet, &label)]
            }
            None => Vec::new(),
        }
    }
}
