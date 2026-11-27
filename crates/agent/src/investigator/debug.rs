// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! R1's `writeParseFailureDebug` and `formatJsonRepairFailureDebugText`.

use std::fs;
use std::path::{Path, PathBuf};

use isonomic_audit_core::clock::iso_from_ms;
use isonomic_audit_core::types::FileRecord;

/// Writes the raw answer that failed to parse to
/// `<debug dir>/parse-error-<phase>-<timestamp>.txt`. Best effort: a
/// failure here never masks the parse error.
pub fn write_parse_failure_debug(
    debug_dir: Option<&Path>,
    now_ms: i64,
    phase: &str,
    agent_type: &str,
    text: &str,
    error: &str,
    batch: &[FileRecord],
) -> Option<PathBuf> {
    let dir = debug_dir?;
    let iso = iso_from_ms(now_ms);
    let file = dir.join(format!("parse-error-{phase}-{}.txt", iso.replace([':', '.'], "-")));
    let files = if batch.is_empty() {
        "  (none)".to_owned()
    } else {
        batch.iter().map(|b| format!("  - {}", b.file_path)).collect::<Vec<_>>().join("\n")
    };
    let header = format!(
        "# isonomic-audit parse-failure debug dump\n# phase: {phase}\n# agentType: {agent_type}\n\
         # timestamp: {iso}\n# error: Error: {error}\n# batch ({} files):\n{files}\n\
         # --- raw agent output begins on next line ---\n",
        batch.len()
    );
    fs::create_dir_all(dir).ok()?;
    fs::write(&file, header + text).ok()?;
    Some(file)
}

/// Both answers, when the JSON repair turn also failed.
pub fn repair_failure_text(original: &str, repair: &str) -> String {
    format!(
        "# original malformed agent output\n{original}\n\n# JSON repair follow-up output\n{repair}"
    )
}
