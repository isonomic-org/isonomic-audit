// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/js-nextjs-image-optimizer.ts`.

use crate::prelude::*;

pub struct JsNextjsImageOptimizer;

impl Matcher for JsNextjsImageOptimizer {
    fn slug(&self) -> &str {
        "framework-image-optimizer"
    }

    fn description(&self) -> &str {
        "Next.js image-optimizer and private-IP allow-list code (SSRF risk surface)"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Precise
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.ts", "**/*.tsx", "**/*.js", "**/*.mjs"]
    }

    fn requires(&self) -> Option<&MatcherGate> {
        static GATE: MatcherGate =
            MatcherGate { tech: &["nextjs"], sentinel_files: &[], sentinel_contains: None };
        Some(&GATE)
    }
    fn examples(&self) -> &[&str] {
        &[
            "await imageOptimizer({ req, res, parsedUrl, nextConfig });",
            "const buf = await optimizeImage(input, { width });",
            "const remotePatterns = config.images.remotePatterns;",
            "if (config.domains.includes(host)) return true;",
            "const loaderFile = require(config.images.loaderFile);",
            "if (isPrivateIP(addr)) throw new Error('blocked');",
            "const m = host.match(IP_ADDRESS_REGEX);",
            "if (matchRemotePattern(p, parsed)) return true;",
            "if (matchHost(p.hostname, parsed.hostname)) return true;",
            "if (host === '169.254.169.254') throw new Error('metadata blocked');",
            "if (ip === '127.0.0.1' || ip === '0.0.0.0') return false;",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"\.(test|spec)\.(ts|tsx|js|jsx|mjs|cjs)$").is_match(file_path)
            || jre!(r"\.d\.ts$").is_match(file_path)
        {
            return Vec::new();
        }
        let by_path = jre!(r"(?:^|\/)(?:image-optimizer|image-blur-svg|is-private-ip|match-remote-pattern|match-host|image-config|image-config-context\.shared-runtime|image-content-disposition|require-fonts|next-image-loader)\.[tj]sx?$").is_match(file_path);
        // R1 labels each hint by the first 40 characters of its source.
        const HINTS: [&str; 5] = [
            r"\bimageOptimizer\s*\(|\boptimizeImage\s*\(",
            r"\b(?:remotePatterns|domains|loaderFile)\b",
            r"\bisPrivateIP\s*\(|\bIP_ADDRESS_REGEX\b",
            r"\bmatchRemotePattern\s*\(|\bmatchHost\s*\(",
            r"\b(?:169\.254\.169\.254|0\.0\.0\.0|127\.0\.0\.1|::1|::ffff:)",
        ];
        let res = [jre!(HINTS[0]), jre!(HINTS[1]), jre!(HINTS[2]), jre!(HINTS[3]), jre!(HINTS[4])];
        let labels: Vec<String> = HINTS.iter().map(|s| s.chars().take(40).collect()).collect();
        let patterns: Vec<(&regex::Regex, &str)> =
            res.iter().zip(&labels).map(|(r, l)| (*r, l.as_str())).collect();
        let found = labeled_lines("framework-image-optimizer", &patterns, content, 3);
        if found.is_empty() && by_path {
            return vec![CandidateMatch::new(
                "framework-image-optimizer",
                &[1],
                span(&lines(content), 0, 5),
                "image optimizer file (path)",
            )];
        }
        found
    }
}
