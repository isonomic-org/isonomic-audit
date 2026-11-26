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

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        // PORT-PENDING: statement const lines = content.split("\n");
        let _ = (content, file_path);
        Vec::new()
    }
}
