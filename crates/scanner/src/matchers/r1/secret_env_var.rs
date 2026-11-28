// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/secret-env-var.ts`.
// generated

use crate::prelude::*;

pub struct SecretEnvVar;

impl Matcher for SecretEnvVar {
    fn slug(&self) -> &str {
        "secret-env-var"
    }

    fn description(&self) -> &str {
        "Direct access to secret environment variables — review handling and exposure"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Precise
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.{lua,go,ts,js}"]
    }

    fn examples(&self) -> &[&str] {
        &[
            "local s = os.getenv(\"API_SECRET\")",
            "local s = os.getenv(\"HMAC_SECRET\")",
            "local k = os.getenv(\"DB_MASTER_KEY\")",
            "local k = os.getenv(\"KMS_MASTER_KEY\")",
            "local a = os.getenv(\"AWS_SECRET_ACCESS_KEY\")",
            "local p = os.getenv(\"RSA_PRIVATE_KEY\")",
            "s := os.Getenv(\"API_SECRET\")",
            "k := os.Getenv(\"DB_MASTER_KEY\")",
            "a := os.Getenv(\"AWS_SECRET_ACCESS_KEY\")",
            "const s = process.env.JWT_SECRET;",
            "const j = process.env.JWE_SECRET;",
            "const p = process.env.PURGE_API_SECRET;",
            "const c = process.env.COSMOSDB_MASTER_KEY;",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"_test\.|_spec\.|\.test\.|\.spec\.").is_match(file_path) {
            return Vec::new();
        }
        regex_matcher(
            "secret-env-var",
            &[
                (jre!(r#"os\.getenv\s*\(\s*["'][^"']{0,80}SECRET"#), "Lua os.getenv for SECRET"),
                (
                    jre!(r#"os\.getenv\s*\(\s*["'][^"']{0,80}MASTER_KEY"#),
                    "Lua os.getenv for MASTER_KEY",
                ),
                (
                    jre!(r#"os\.getenv\s*\(\s*["'][^"']{0,80}AWS_SECRET"#),
                    "Lua os.getenv for AWS_SECRET",
                ),
                (
                    jre!(r#"os\.getenv\s*\(\s*["'][^"']{0,80}PRIVATE_KEY"#),
                    "Lua os.getenv for PRIVATE_KEY",
                ),
                (jre!(r#"os\.Getenv\s*\(\s*"[^"]{0,80}SECRET"#), "Go os.Getenv for SECRET"),
                (jre!(r#"os\.Getenv\s*\(\s*"[^"]{0,80}MASTER_KEY"#), "Go os.Getenv for MASTER_KEY"),
                (jre!(r#"os\.Getenv\s*\(\s*"[^"]{0,80}AWS_SECRET"#), "Go os.Getenv for AWS_SECRET"),
                (
                    jre!(
                        r"process\.env\.\w*(JWT_SECRET|JWE_SECRET|PURGE_API_SECRET|COSMOSDB_MASTER_KEY)"
                    ),
                    "Secret env var access",
                ),
            ],
            content,
        )
    }
}
