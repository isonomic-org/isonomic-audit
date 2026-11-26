// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/secrets-plaintext-exposure.ts`.

use crate::prelude::*;

pub struct SecretsPlaintextExposure;

impl Matcher for SecretsPlaintextExposure {
    fn slug(&self) -> &str {
        "secrets-plaintext-exposure"
    }

    fn description(&self) -> &str {
        "Decrypted plaintext flowing into logs, HTTP responses, errors, or traces"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Precise
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.ts", "**/*.tsx", "**/*.js", "**/*.mjs", "**/*.go"]
    }

    fn examples(&self) -> &[&str] {
        &[
            "console.log(plaintext);",
            "console.info(decryptedValue);",
            "console.warn(decryptedSecret);",
            "console.error(decryptedEnv);",
            "console.debug(decryptResponse.plaintext);",
            "logger.info({ plaintext });",
            "logger.error(\"got\", decryptedSecret);",
            "log.Info(\"plaintext=\", plaintext)",
            "log.Printf(\"got %s\", plaintext)",
            "ngx.log(ngx.ERR, plaintext)",
            "zap.String(\"v\", plaintext)",
            "fmt.Errorf(\"err: %s\", plaintext)",
            "fmt.Println(decryptedValue)",
            "span.setAttribute(\"v\", plaintext);",
            "span.recordException(decryptedSecret);",
            "res.json({ value: decryptResponse.plaintext });",
            "response.send(plaintext);",
            "reply.send(decryptedValue);",
            "ctx.body(plaintext);",
            "throw new Error(`failed: ${plaintext}`);",
            "new Error(plaintext);",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        // PORT-PENDING: statement const lines = content.split("\n");
        let _ = (content, file_path);
        Vec::new()
    }
}
