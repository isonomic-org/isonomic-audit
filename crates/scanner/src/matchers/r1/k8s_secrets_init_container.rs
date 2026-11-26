// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/k8s-secrets-init-container.ts`.

use crate::prelude::*;

pub struct K8sSecretsInitContainer;

impl Matcher for K8sSecretsInitContainer {
    fn slug(&self) -> &str {
        "k8s-secrets-init-container"
    }

    fn description(&self) -> &str {
        "K8s manifest uses the secrets-init-container decryption pipeline"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Precise
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.yaml", "**/*.yml"]
    }

    fn examples(&self) -> &[&str] {
        &[
            "initContainers:\n  - name: init\n    image: ghcr.io/example/secrets-init-container:v1",
            "env:\n    name: ENCRYPTED_V1_DATABASE_URL\n    value: \"...\"",
            "env:\n    name: ENCRYPTED_V2_API_TOKEN\n    value: \"...\"",
            "volumeMounts:\n  - name: decrypted\n    mountPath: /usr/share",
            "volumes:\n  - name: decrypted-env\n    emptyDir:\n      medium: Memory",
            "secretKeyRef:\n  name: encrypted-v1-database\n  key: payload",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"(?:^|\/)(?:node_modules|vendor|charts|\.github)\/").is_match(file_path) {
            return Vec::new();
        }
        let patterns = [
            (jre!(r"\bsecrets-init-container\b"), "secrets-init-container image reference"),
            (
                jre!(r"^\s*name\s*:\s*ENCRYPTED_V[12]_[A-Z0-9_]+"),
                "ENCRYPTED_V*_ env var (init-container consumer)",
            ),
            (
                jre!(r#"^\s*mountPath\s*:\s*["']?\/usr\/share["']?\s*$"#),
                "/usr/share decrypted-env mount",
            ),
            (jre!(r"\bdecrypted-env\b"), "decrypted-env volume reference"),
            (jre!(r"^\s*name\s*:\s*encrypted-v[12]-\S+"), "encrypted-v{1,2}-* secret name"),
        ];
        labeled_lines("k8s-secrets-init-container", &patterns, content, 5)
    }
}
