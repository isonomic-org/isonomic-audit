// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! What `report --maturity` knows without a model: the store's findings,
//! verdicts, runs and analysis entries, the project's entry points as
//! `sol_entry_points` lists them, and which tests, CI workflows and
//! documents the checkout has. Every list is capped; the counts are not.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::LazyLock;

use isonomic_audit_agent::tools::AGENT_IGNORE;
use isonomic_audit_core::types::{FileRecord, RunMeta, RunType, Severity, Verdict};
use isonomic_audit_scanner::walk::{IgnoreSet, walk_files};
use isonomic_audit_sol::entry_points::{MAX_SOURCE_BYTES, Source, excluded, request};
use regex::Regex;

/// The most entry-point lines, slugs, paths or names kept in one list.
pub const MAX_LISTED: usize = 40;

/// The most test files read for fuzz and invariant functions.
const MAX_TEST_FILES_READ: usize = 300;

/// The largest file read.
const MAX_READ_BYTES: u64 = 2 * 1024 * 1024;

/// The verdict states, in the order shown.
pub const STATUSES: [&str; 7] = [
    "confirmed",
    "false-positive",
    "fixed",
    "duplicate",
    "uncertain",
    "accepted-risk",
    "not-revalidated",
];

/// Findings of one slug.
#[derive(Clone, Debug, PartialEq)]
pub struct SlugCount {
    pub slug: String,
    pub total: usize,
    /// Not revalidated as false positive, fixed or duplicate.
    pub standing: usize,
    pub category: Option<&'static str>,
}

/// Entry points, as `sol_entry_points` lists them, outside tests and
/// vendored code.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct EntryPoints {
    pub total: usize,
    pub files_with: usize,
    pub sol_files: usize,
    pub skipped: usize,
    pub lines: Vec<String>,
    pub error: Option<String>,
}

/// Tests, CI workflows and documents in the checkout.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Checkout {
    pub found: bool,
    pub test_files: usize,
    pub test_sample: Vec<String>,
    pub fuzz_functions: usize,
    pub invariant_functions: usize,
    pub ci_workflows: Vec<String>,
    pub docs: usize,
    pub docs_sample: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Facts {
    pub project_id: String,
    pub tags: Vec<String>,
    pub records: usize,
    pub investigated: usize,
    pub findings: usize,
    pub by_severity: Vec<(Severity, usize)>,
    pub by_status: Vec<(&'static str, usize)>,
    pub slugs: Vec<SlugCount>,
    /// Scan, process and revalidation runs.
    pub runs: [usize; 3],
    pub last_scan: Option<String>,
    /// Matchers and analyzers the last scan ran.
    pub checks: Vec<String>,
    pub lenses: Vec<(String, usize)>,
    pub entry_points: EntryPoints,
    pub checkout: Checkout,
}

/// Name fragments that tie a slug or lens to a category: a hint for the
/// reader, not a rating. The first category whose fragment a name holds.
const HINTS: [(&str, &[&str]); 7] = [
    ("transaction-ordering", &["ordering", "front", "mev", "slippage", "oracle", "timestamp"]),
    ("low-level", &["delegatecall", "low-level", "assembly", "storage-location", "return"]),
    ("arithmetic", &["overflow", "underflow", "precision", "rounding", "off-by-one", "math"]),
    ("arithmetic", &["decimals", "units", "division", "numerical"]),
    ("access-controls", &["access", "auth", "owner", "privilege", "role", "signature"]),
    ("decentralization", &["centraliz", "upgrade", "proxy", "admin"]),
    ("auditing", &["event", "monitor"]),
];

/// The category a slug or lens name hints at.
pub fn category_hint(name: &str) -> Option<&'static str> {
    let n = name.to_lowercase();
    HINTS.iter().find(|(_, words)| words.iter().any(|w| n.contains(w))).map(|(c, _)| *c)
}

fn status(v: Option<Verdict>) -> &'static str {
    match v {
        Some(Verdict::TruePositive) => "confirmed",
        Some(Verdict::FalsePositive) => "false-positive",
        Some(Verdict::Fixed) => "fixed",
        Some(Verdict::Duplicate) => "duplicate",
        Some(Verdict::Uncertain) => "uncertain",
        Some(Verdict::AcceptedRisk) => "accepted-risk",
        None => "not-revalidated",
    }
}

/// The store's part: findings, verdicts, runs, lenses.
pub fn from_store(
    project_id: &str,
    tags: &[String],
    records: &[FileRecord],
    runs: &[RunMeta],
) -> Facts {
    let mut f =
        Facts { project_id: project_id.to_owned(), tags: tags.to_vec(), ..Facts::default() };
    f.records = records.len();
    f.investigated = records.iter().filter(|r| !r.analysis_history.is_empty()).count();
    let mut sev: std::collections::HashMap<Severity, usize> = Default::default();
    let mut st: BTreeMap<&str, usize> = BTreeMap::new();
    let mut slugs: BTreeMap<String, (usize, usize)> = BTreeMap::new();
    for finding in records.iter().flat_map(|r| &r.findings) {
        f.findings += 1;
        *sev.entry(finding.severity).or_default() += 1;
        let s = status(finding.revalidation.as_ref().map(|v| v.verdict));
        *st.entry(s).or_default() += 1;
        let e = slugs.entry(finding.vuln_slug.trim().to_lowercase()).or_default();
        e.0 += 1;
        if !matches!(s, "false-positive" | "fixed" | "duplicate") {
            e.1 += 1;
        }
    }
    f.by_severity = Severity::ALL.iter().filter_map(|s| sev.get(s).map(|n| (*s, *n))).collect();
    f.by_status = STATUSES.iter().filter_map(|s| st.get(s).map(|n| (*s, *n))).collect();
    f.slugs = slugs
        .into_iter()
        .map(|(slug, (total, standing))| SlugCount {
            category: category_hint(&slug),
            slug,
            total,
            standing,
        })
        .collect();
    f.slugs.sort_by(|a, b| b.total.cmp(&a.total).then_with(|| a.slug.cmp(&b.slug)));
    for r in runs {
        let i = match r.kind {
            RunType::Scan => 0,
            RunType::Process => 1,
            RunType::Revalidate => 2,
        };
        f.runs[i] += 1;
    }
    let last = runs
        .iter()
        .filter(|r| r.kind == RunType::Scan)
        .max_by(|a, b| a.created_at.cmp(&b.created_at).then_with(|| a.run_id.cmp(&b.run_id)));
    if let Some(scan) = last {
        f.last_scan = Some(scan.created_at.clone());
        let mut checks =
            scan.scanner_config.as_ref().map(|c| c.matcher_slugs.clone()).unwrap_or_default();
        checks.sort();
        checks.dedup();
        f.checks = checks;
    }
    let mut lenses: BTreeMap<String, usize> = BTreeMap::new();
    for r in records {
        let mut seen: Vec<&str> = Vec::new();
        for h in &r.analysis_history {
            if let Some(l) = h.model_config.get("lens").and_then(|v| v.as_str())
                && !seen.contains(&l)
            {
                seen.push(l);
                *lenses.entry(l.to_owned()).or_default() += 1;
            }
        }
    }
    f.lenses = lenses.into_iter().collect();
    f
}

/// A test file: `*.t.sol`, a `.test.` or `.spec.` script, or a source
/// file under a `test` or `tests` directory.
fn is_test(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path);
    let code = [".sol", ".js", ".ts", ".py", ".rs"].iter().any(|e| name.ends_with(e));
    code && (name.ends_with(".t.sol")
        || name.contains(".test.")
        || name.contains(".spec.")
        || path.split('/').rev().skip(1).any(|d| d == "test" || d == "tests"))
}

/// Vendored dependencies: paths under a top-level `lib/`.
fn vendored(path: &str) -> bool {
    path.starts_with("lib/")
}

fn is_doc(path: &str) -> bool {
    let lower = path.to_lowercase();
    let name = lower.rsplit('/').next().unwrap_or(&lower);
    let text = [".md", ".txt", ".pdf", ".rst", ".adoc"].iter().any(|e| name.ends_with(e));
    (!lower.contains('/') && name.starts_with("readme"))
        || (text && ["docs/", "doc/", "spec/", "specs/"].iter().any(|d| lower.starts_with(d)))
}

static FUZZ: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"function\s+(?:test|fuzz)\w*\s*\(\s*[A-Za-z_]").expect("static regex")
});
static INVARIANT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"function\s+(?:invariant|statefulFuzz)\w*\s*\(").expect("static regex")
});

fn read(root: &Path, rel: &str) -> Option<String> {
    let abs = root.join(rel);
    if std::fs::metadata(&abs).ok()?.len() > MAX_READ_BYTES {
        return None;
    }
    String::from_utf8(std::fs::read(abs).ok()?).ok()
}

/// The checkout's part: entry points, tests, CI workflows and documents.
/// `sol_worker` parses in a process of its own, as the tool does.
pub fn from_checkout(f: &mut Facts, root: &Path, sol_worker: Option<&Path>) {
    if !root.is_dir() {
        f.entry_points.error = Some("the project root is not there".to_owned());
        return;
    }
    let ignore = IgnoreSet::new(AGENT_IGNORE).expect("static ignore list compiles");
    let files: Vec<String> =
        walk_files(root, &ignore).into_iter().filter(|p| !vendored(p)).collect();
    let c = &mut f.checkout;
    c.found = true;
    let tests: Vec<&String> = files.iter().filter(|p| is_test(p)).collect();
    c.test_files = tests.len();
    c.test_sample = tests.iter().take(MAX_LISTED / 4).map(|p| p.to_string()).collect();
    for t in tests.iter().filter(|p| p.ends_with(".sol")).take(MAX_TEST_FILES_READ) {
        if let Some(text) = read(root, t) {
            c.fuzz_functions += FUZZ.find_iter(&text).count();
            c.invariant_functions += INVARIANT.find_iter(&text).count();
        }
    }
    c.ci_workflows = files
        .iter()
        .filter(|p| {
            p.starts_with(".github/workflows/") && (p.ends_with(".yml") || p.ends_with(".yaml"))
        })
        .take(MAX_LISTED / 4)
        .cloned()
        .collect();
    let docs: Vec<&String> = files.iter().filter(|p| is_doc(p)).collect();
    c.docs = docs.len();
    c.docs_sample = docs.iter().take(MAX_LISTED / 4).map(|p| p.to_string()).collect();

    let sol: Vec<&String> =
        files.iter().filter(|p| p.ends_with(".sol") && !is_test(p) && !excluded(p)).collect();
    let e = &mut f.entry_points;
    e.sol_files = sol.len();
    let (mut sources, mut bytes) = (Vec::new(), 0usize);
    for p in sol {
        match read(root, p) {
            Some(text) if bytes + text.len() <= MAX_SOURCE_BYTES => {
                bytes += text.len();
                sources.push(Source { path: p.clone(), text });
            }
            _ => e.skipped += 1,
        }
    }
    match request(sol_worker, &sources) {
        Ok(listed) => {
            for file in listed {
                if file.error.is_some() {
                    e.skipped += 1;
                    continue;
                }
                if !file.entries.is_empty() {
                    e.files_with += 1;
                }
                e.total += file.entries.len();
                for entry in file.entries {
                    if e.lines.len() < MAX_LISTED {
                        e.lines.push(format!("{}:{}: {}", file.path, entry.line, entry.text));
                    }
                }
            }
        }
        Err(err) => e.error = Some(err),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tests_docs_and_hints() {
        assert!(is_test("test/Vault.t.sol"));
        assert!(is_test("contracts/test/Helper.sol"));
        assert!(is_test("scripts/vault.spec.ts"));
        assert!(!is_test("src/Vault.sol"));
        assert!(!is_test("test/README.md"));
        assert!(is_doc("README.md") && is_doc("docs/spec.md") && !is_doc("src/README.md"));
        assert_eq!(category_hint("sol-overflow-underflow"), Some("arithmetic"));
        assert_eq!(category_hint("sol-delegatecall-untrusted-callee"), Some("low-level"));
        assert_eq!(
            category_hint("sol-transaction-ordering-dependence"),
            Some("transaction-ordering")
        );
        assert_eq!(category_hint("sol-insufficient-access-control"), Some("access-controls"));
        assert_eq!(category_hint("sol-access-control"), Some("access-controls"));
        assert_eq!(category_hint("sol-reentrancy"), None);
    }
}
