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
        // PORT-PENDING: statement const PATH_HINT =       /(?:^|\/)(?:imag
        let _ = (content, file_path);
        Vec::new()
    }
}
