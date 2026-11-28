// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/ios-url-scheme.ts`.
// generated

use crate::prelude::*;

pub struct IosUrlScheme;

impl Matcher for IosUrlScheme {
    fn slug(&self) -> &str {
        "ios-url-scheme"
    }

    fn description(&self) -> &str {
        "iOS URL scheme / universal-link entry points and handlers (gated on iOS)"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Noisy
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/Info.plist", "**/*.swift", "**/*.m"]
    }

    fn requires(&self) -> Option<&MatcherGate> {
        static GATE: MatcherGate =
            MatcherGate { tech: &["ios"], sentinel_files: &[], sentinel_contains: None };
        Some(&GATE)
    }
    fn examples(&self) -> &[&str] {
        &[
            "<key>CFBundleURLSchemes</key>\n<array>\n  <string>myapp</string>\n</array>",
            "<key>CFBundleURLSchemes</key>",
            "<key>NSUserActivityTypes</key>\n<array><string>com.example.action</string></array>",
            "<key>NSUserActivityTypes</key>",
            "func application(_ app: UIApplication, open url: URL, options: [UIApplication.OpenURLOptionsKey: Any] = [:]) -> Bool { return true }",
            "func application(_ application: UIApplication, open url: URL) -> Bool { return false }",
            "func scene(_ scene: UIScene, openURLContexts URLContexts: Set<UIOpenURLContext>) {}",
            "let webView = WKWebView(frame: .zero)",
            "let view = UIWebView()",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"\/(Tests|tests|build)\/", "i").is_match(file_path) {
            return Vec::new();
        }
        regex_matcher(
            "ios-url-scheme",
            &[
                (
                    jre!(r"<key>CFBundleURLSchemes<\/key>"),
                    "CFBundleURLSchemes — registers URL handler",
                ),
                (jre!(r"<key>NSUserActivityTypes<\/key>"), "NSUserActivityTypes — universal links"),
                (
                    jre!(r"func\s+application\s*\([^)]*open\s+url\s*:\s*URL"),
                    "application(_:open url:) — URL entry point",
                ),
                (
                    jre!(r"func\s+scene\s*\([^)]*openURLContexts\b"),
                    "scene(_:openURLContexts:) — scene URL entry",
                ),
                (
                    jre!(r"\bWKWebView\b|\bUIWebView\b"),
                    "WebView surface — review JS bridge / file:// loads",
                ),
            ],
            content,
        )
    }
}
