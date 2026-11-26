// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Desktop entry points that take input from outside the window: UI-framework
//! actions and URL handlers, deep links, and local IPC channels.

use super::skip_rust_path;
use crate::prelude::*;

pub struct RsDesktopIpcEntry;

impl Matcher for RsDesktopIpcEntry {
    fn slug(&self) -> &str {
        "rs-desktop-ipc-entry"
    }
    fn description(&self) -> &str {
        "Desktop UI actions, URL and deep-link handlers, and local IPC channels"
    }
    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Noisy
    }
    fn file_patterns(&self) -> &[&str] {
        &["**/*.rs"]
    }
    fn examples(&self) -> &[&str] {
        &[
            "actions!(workspace, [Open, Save]);",
            "impl_actions!(editor, [GoToLine]);",
            "cx.on_action(|_: &Quit, cx| cx.quit());",
            ".on_action(cx.listener(Self::open_file))",
            "cx.on_open_urls(|urls, cx| handle(urls, cx));",
            "cx.open_url(&link);",
            "let (tx, rx) = ipc_channel::ipc::channel()?;",
            "let server = IpcOneShotServer::new()?;",
            "fn handle_deep_link(url: &str) {",
        ]
    }
    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if skip_rust_path(file_path) {
            return Vec::new();
        }
        regex_matcher(
            "rs-desktop-ipc-entry",
            &[
                (jre!(r"\b(?:impl_)?actions!\s*\("), "UI action declaration"),
                (jre!(r"\.on_action\s*\("), "UI action handler"),
                (jre!(r"\.on_open_urls\s*\(|\bopen_urls\b"), "URL open handler"),
                (jre!(r"\.open_url\s*\("), "opens a URL"),
                (
                    jre!(r"deep_?link|DeepLink|register_url_scheme|CFBundleURLSchemes"),
                    "deep link handling",
                ),
                (
                    jre!(
                        r"\bipc_channel::|\bIpcOneShotServer\b|\bIpcReceiver\b|\binterprocess::|\bNSXPCConnection\b|\bxpc_connection"
                    ),
                    "local IPC channel",
                ),
            ],
            content,
        )
    }
}
