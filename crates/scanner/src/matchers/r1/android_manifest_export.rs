// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/android-manifest-export.ts`.
// generated

use crate::prelude::*;

pub struct AndroidManifestExport;

impl Matcher for AndroidManifestExport {
    fn slug(&self) -> &str {
        "android-manifest-export"
    }

    fn description(&self) -> &str {
        "Exported Android components (Activity / Service / Receiver / Provider) — IPC entry points (gated on android)"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Noisy
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/AndroidManifest.xml"]
    }

    fn requires(&self) -> Option<&MatcherGate> {
        static GATE: MatcherGate =
            MatcherGate { tech: &["android"], sentinel_files: &[], sentinel_contains: None };
        Some(&GATE)
    }
    fn examples(&self) -> &[&str] {
        &[
            "<activity android:name=\".MainActivity\" android:exported=\"true\"/>",
            "<service android:name=\".SyncService\" android:exported=\"true\"/>",
            "<receiver android:name=\".BootReceiver\" android:exported=\"true\"/>",
            "<provider android:name=\".DataProvider\" android:exported=\"true\" android:authorities=\"com.example\"/>",
            "<intent-filter>\n    <action android:name=\"android.intent.action.VIEW\"/>\n</intent-filter>",
            "<activity android:name=\".X\" android:permission=\"com.example.PERM\"/>",
            "<service android:name=\".S\" android:permission=\"android.permission.BIND_JOB_SERVICE\"/>",
            "<data android:scheme=\"myapp\"/>",
            "<data android:scheme=\"https\" android:host=\"example.com\"/>",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"\/build\/").is_match(file_path) {
            return Vec::new();
        }
        regex_matcher(
            "android-manifest-export",
            &[
                (
                    jre!(
                        r#"<(?:activity|service|receiver|provider)\b[^>]*android:exported="true""#
                    ),
                    "exported component — confirm permissions",
                ),
                (jre!(r"<intent-filter\b"), "intent-filter — implicitly exported on pre-31 SDK"),
                (jre!(r#"android:permission="[^"]+""#), "android:permission= guard"),
                (
                    jre!(r"<data\s+android:scheme="),
                    "deeplink scheme — review URL handling for SSRF/XSS",
                ),
            ],
            content,
        )
    }
}
