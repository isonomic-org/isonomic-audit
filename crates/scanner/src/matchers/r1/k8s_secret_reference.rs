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
        // PORT-PENDING: statement const lines = content.split("\n");
        let _ = (content, file_path);
        Vec::new()
    }
}
