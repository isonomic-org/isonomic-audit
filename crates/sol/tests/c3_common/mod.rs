// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! What the C3 parity and review tests share.

use std::path::PathBuf;

/// Every instance of `id`, as sorted (file, line) pairs; a line may repeat,
/// since C3's tests assert counts.
pub fn instances(json: &[u8], root: &std::path::Path, id: &str) -> Vec<(String, u64)> {
    let mut out = Vec::new();
    for line in String::from_utf8_lossy(json).lines() {
        let Ok(v) = serde_json::from_str::<serde_json::Value>(line) else { continue };
        if v["code"]["code"].as_str() != Some(id) {
            continue;
        }
        let spans = v["spans"].as_array().cloned().unwrap_or_default();
        let Some(span) = spans.iter().find(|s| s["is_primary"].as_bool() == Some(true)) else {
            continue;
        };
        let file = span["file_name"].as_str().unwrap_or_default();
        let file = PathBuf::from(file);
        // Paths come relative to the working directory or absolute.
        let file = file
            .strip_prefix(root)
            .or_else(|_| file.strip_prefix("testdata-c3"))
            .unwrap_or(&file)
            .to_string_lossy()
            .into_owned();
        out.push((file, span["line_start"].as_u64().unwrap_or_default()));
    }
    out.sort();
    out
}
