// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/k8s-secret-reference.ts`.

use crate::prelude::*;

pub struct K8sSecretReference;

impl Matcher for K8sSecretReference {
    fn slug(&self) -> &str {
        "k8s-secret-reference"
    }

    fn description(&self) -> &str {
        "K8s manifest references a Secret (secretKeyRef, secretName, ExternalSecret, etc.)"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Normal
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.yaml", "**/*.yml"]
    }

    fn examples(&self) -> &[&str] {
        &[
            "env:\n  - name: DB_PASSWORD\n    valueFrom:\n      secretKeyRef:\n        name: db\n        key: password",
            "volumes:\n  - name: certs\n    secret:\n      secretName: tls-certs",
            "apiVersion: v1\nkind: Secret\nmetadata:\n  name: db\ntype: Opaque",
            "apiVersion: external-secrets.io/v1beta1\nkind: ExternalSecret\nmetadata:\n  name: db",
            "metadata:\n  annotations:\n    vault.hashicorp.com/agent-inject: \"true\"",
            "spec:\n  containers:\n    - image: ghcr.io/example/secrets-init-container:v1\n      name: init",
            "apiVersion: v1\nkind: Secret\nstringData:\n  password: hunter2-very-secret",
            "env:\n  - name: API_TOKEN\n    value: \"AKIAIOSFODNN7EXAMPLE_aws_access_key\"",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"(?:^|\/)(?:node_modules|vendor|charts|\.github)\/").is_match(file_path) {
            return Vec::new();
        }
        let patterns = [
            (jre!(r"^\s*-?\s*secretKeyRef\s*:"), "env.valueFrom.secretKeyRef"),
            (jre!(r"^\s*secretName\s*:\s*\S"), "volumes.secret.secretName"),
            (
                jre!(
                    r"^\s*kind\s*:\s*(?:Secret|ExternalSecret|SealedSecret|ClusterSecretStore|SecretStore)\b"
                ),
                "Secret kind manifest",
            ),
            (jre!(r"\bexternal-secrets\.io\/"), "external-secrets.io CRD"),
            (jre!(r"\bvault\.hashicorp\.com\/agent-inject\b"), "vault-injector annotation"),
            (jre!(r"\bsecrets-init-container\b"), "secrets-init-container reference"),
            (jre!(r"^\s*stringData\s*:"), "Secret stringData (plaintext in manifest!)"),
            (
                jre!(r#"^\s*value\s*:\s*(?:['"]?[A-Za-z0-9+/=_-]{24,})"#),
                "env.value literal (possibly a secret)",
            ),
        ];
        labeled_lines("k8s-secret-reference", &patterns, content, 5)
    }
}
