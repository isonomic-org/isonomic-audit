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
        if jre!(r"\.(test|spec)\.(ts|tsx|js|jsx|mjs|cjs)$").is_match(file_path)
            || jre!(r"_test\.go$").is_match(file_path)
            || jre!(r"\.d\.ts$").is_match(file_path)
            || jre!(r"(?:^|\/)__(?:tests|mocks)__\/").is_match(file_path)
        {
            return Vec::new();
        }
        let plaintext = jre!(
            r"\b(?:plaintext|decryptedValue|decryptedSecret|decryptedEnv|decryptResponse\.plaintext|nowDecryptResponse\.plaintext|decrypted\w*)\b"
        );
        let sink = jre!(
            r"\b(?:console\.(?:log|info|warn|error|debug)|logger\.(?:info|warn|error|debug|fatal|trace)|log\.(?:Info|Warn|Error|Debug|Printf|Println)|ngx\.log|zap\.(?:String|Any|Error)|fmt\.(?:Errorf|Printf|Println)|span\.(?:setAttribute|setAttributes|addEvent|recordException)|res\.(?:send|json|write|end)|response\.(?:send|json|write|end)|reply\.(?:send|code)|ctx\.(?:body|reply)|throw\s+new\s+\w*Error|new\s+Error)\s*\("
        );
        let lines = lines(content);
        let mut hit_lines = Vec::new();
        let mut first = None;
        for (i, line) in lines.iter().enumerate() {
            if !sink.is_match(line) {
                continue;
            }
            let window = span(&lines, i, i + 4);
            if !plaintext.is_match(&window) {
                continue;
            }
            if jre!(r"plaintext\s*\.\s*length\b").is_match(&window)
                && !jre!(r"plaintext\s*[,)]").is_match(&window)
            {
                continue;
            }
            hit_lines.push(line_no(i));
            first.get_or_insert_with(|| around(&lines, i, 1, 4));
        }
        match first {
            Some(snippet) => vec![CandidateMatch::new(
                "secrets-plaintext-exposure",
                &hit_lines,
                snippet,
                "plaintext reference inside logger/response/error/span call",
            )],
            None => Vec::new(),
        }
    }
}
