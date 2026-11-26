// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Per-language coverage: R1's `computeLanguageStats`.

use std::collections::HashMap;
use std::path::Path;

use isonomic_audit_core::types::FileRecord;

use super::ScanError;
use crate::glob::Glob;
use crate::walk::{IgnoreSet, filter_files, walk_files};

/// Per-language counts, as R1's `LanguageStats`.
#[derive(Clone, Debug, PartialEq)]
pub struct LanguageStats {
    pub language: &'static str,
    pub scanned_files: usize,
    pub candidates: usize,
    pub match_rate: f64,
}

const LANGUAGE_EXTENSIONS: &[(&str, &[&str])] = &[
    ("typescript", &[".ts", ".tsx", ".cts", ".mts"]),
    ("javascript", &[".js", ".jsx", ".cjs", ".mjs"]),
    ("python", &[".py"]),
    ("ruby", &[".rb"]),
    ("php", &[".php"]),
    ("go", &[".go"]),
    ("rust", &[".rs"]),
    ("java", &[".java"]),
    ("kotlin", &[".kt", ".kts"]),
    ("csharp", &[".cs"]),
    ("lua", &[".lua"]),
    ("terraform", &[".tf"]),
];

/// Node's `path.extname(p).toLowerCase()`.
fn extname(p: &str) -> String {
    let base = p.rsplit('/').next().unwrap_or(p);
    match base.rfind('.') {
        Some(i) if i > 0 => base[i..].to_lowercase(),
        _ => String::new(),
    }
}

fn language_of(p: &str) -> Option<&'static str> {
    let ext = extname(p);
    LANGUAGE_EXTENSIONS.iter().find(|(_, exts)| exts.contains(&ext.as_str())).map(|(l, _)| *l)
}

pub(super) fn language_stats(
    root: &Path,
    records: &[FileRecord],
    data_globs: &[String],
    ignore_paths: &[String],
) -> Result<Vec<LanguageStats>, ScanError> {
    const BASE: &[&str] = &["**/node_modules/**", "**/.git/**", "**/.isonomic-audit/data/**"];
    const REST: &[&str] = &[
        "**/dist/**",
        "**/build/**",
        "**/.next/**",
        "**/coverage/**",
        "**/.turbo/**",
        "**/vendor/**",
        "**/__tests__/**",
        "**/test/**",
        "**/tests/**",
        "**/*.test.*",
        "**/*.spec.*",
        "**/fixtures/**",
    ];
    let ignore: Vec<String> = BASE
        .iter()
        .map(|s| (*s).to_owned())
        .chain(data_globs.iter().cloned())
        .chain(REST.iter().map(|s| (*s).to_owned()))
        .chain(ignore_paths.iter().cloned())
        .collect();
    let files = walk_files(root, &IgnoreSet::new(&ignore)?);
    let mut by_lang: HashMap<&str, usize> = HashMap::new();
    for r in records {
        if let Some(l) = language_of(&r.file_path) {
            *by_lang.entry(l).or_default() += 1;
        }
    }
    let mut out = Vec::new();
    for (lang, exts) in LANGUAGE_EXTENSIONS {
        let globs: Vec<Glob> =
            exts.iter().filter_map(|e| Glob::new(&format!("**/*{e}"), false).ok()).collect();
        let scanned = filter_files(&files, &globs).len();
        if scanned == 0 {
            continue;
        }
        let candidates = by_lang.get(lang).copied().unwrap_or(0);
        out.push(LanguageStats {
            language: lang,
            scanned_files: scanned,
            candidates,
            match_rate: candidates as f64 / scanned as f64,
        });
    }
    Ok(out)
}
