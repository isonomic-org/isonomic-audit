// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Declarative matchers: port of R1's `declarative-matcher.ts`.
//!
//! Isonomic change: project-local matchers are data only. Each
//! `.isonomic-audit/matchers/*.toml` holds one spec with R1's field names;
//! it is validated as R1 validates its setup-agent JSON (unknown fields
//! rejected, bounded and constrained globs, only `i`/`m` flags, no regex
//! shapes whose cost depends on backtracking, every example must fire) and
//! compiled without evaluating anything from the file.
//!
//! A compiled matcher's strings are leaked to give the `'static` gate the
//! registry expects. Specs are bounded (64 per set) and loaded once per run.

use std::collections::HashSet;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock};

use isonomic_audit_core::CandidateMatch;
use isonomic_audit_core::registry::{Matcher, MatcherGate, NoiseTier};
use regex::Regex;
use serde::{Deserialize, Serialize};

use crate::glob::Glob;
use crate::jsre;
use crate::util::regex_matcher;

const MAX_REGEX_LENGTH: usize = 500;
const MAX_GLOB_LENGTH: usize = 240;
const MAX_EXAMPLE_LENGTH: usize = 10_000;
const MAX_SPECS: usize = 64;

/// One spec as written, before validation. Unknown fields are refused.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DeclarativeSpec {
    pub version: i64,
    pub slug: String,
    pub description: String,
    pub noise_tier: String,
    pub file_patterns: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requires: Option<SpecGate>,
    pub patterns: Vec<SpecPattern>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exclude_file_patterns: Option<Vec<String>>,
    pub examples: Vec<String>,
    pub closes_surface_ids: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SpecGate {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tech: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sentinel_files: Option<Vec<String>>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpecPattern {
    pub source: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flags: Option<String>,
    pub label: String,
}

/// One validation failure, at a path such as `patterns.0.source`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Issue {
    pub path: String,
    pub message: String,
}

/// Why a spec or a set of specs was refused.
#[derive(Debug, thiserror::Error)]
pub enum DeclarativeError {
    #[error("{}", fmt_issues(.0))]
    Invalid(Vec<Issue>),
    #[error("Duplicate matcher slug: {0}")]
    Duplicate(String),
    #[error("{path}: {message}")]
    File { path: PathBuf, message: String },
}

fn fmt_issues(issues: &[Issue]) -> String {
    issues.iter().map(|i| format!("{}: {}", i.path, i.message)).collect::<Vec<_>>().join("; ")
}

impl DeclarativeError {
    pub fn issues(&self) -> &[Issue] {
        match self {
            DeclarativeError::Invalid(v) => v,
            _ => &[],
        }
    }
}

fn js_len(s: &str) -> usize {
    s.encode_utf16().count()
}

fn re(src: &str) -> Regex {
    Regex::new(src).expect("static checker pattern")
}

static BACKREF: LazyLock<Regex> = LazyLock::new(|| re(r"\\[1-9]|\\k[<{]"));
static LOOKBEHIND: LazyLock<Regex> = LazyLock::new(|| re(r"\(\?<[=!]"));
const ATOM: &str = r"(?:\\.|\[[^\]]*\]|[^()\[\]\\])";
const QUANT: &str = r"(?:[*+]|\{\d+(?:,\d*)?\})";
static NESTED: LazyLock<Regex> =
    LazyLock::new(|| re(&format!(r"\((?:{ATOM})*{QUANT}(?:{ATOM})*\)\s*{QUANT}")));
static QUANT_ALT: LazyLock<Regex> =
    LazyLock::new(|| re(&format!(r"\((?:{ATOM})*\|(?:{ATOM})*\)\s*{QUANT}")));
static TWO_WILDCARDS: LazyLock<Regex> =
    LazyLock::new(|| re(r"(?:\.\*|\.\+)[^|\n]{0,80}(?:\.\*|\.\+)"));
static REPEAT: LazyLock<Regex> = LazyLock::new(|| re(r"\{(\d+)(?:,(\d*))?\}"));
static KEBAB: LazyLock<Regex> = LazyLock::new(|| re(r"^[a-z0-9]+(?:-[a-z0-9]+)*$"));
static CONTROL: LazyLock<Regex> = LazyLock::new(|| re(r"[\x00-\x1f\x7f]"));
static DRIVE: LazyLock<Regex> = LazyLock::new(|| re(r"^[A-Za-z]:/"));
static CATCH_ALL: LazyLock<Regex> = LazyLock::new(|| re(r"^(?:\*|\*\*|\*\*/\*+/?|\*\*/\*\*/?)$"));
static ALNUM: LazyLock<Regex> = LazyLock::new(|| re(r"[A-Za-z0-9]"));

/// R1's `regexSafetyError`.
pub fn regex_safety_error(source: &str) -> Option<String> {
    if js_len(source) > MAX_REGEX_LENGTH {
        return Some(format!("must be at most {MAX_REGEX_LENGTH} characters"));
    }
    if source.contains('\0') {
        return Some("must not contain NUL bytes".into());
    }
    if BACKREF.is_match(source) {
        return Some("backreferences are not supported".into());
    }
    if LOOKBEHIND.is_match(source) {
        return Some("lookbehind assertions are not supported".into());
    }
    if NESTED.is_match(source) {
        return Some("nested quantifiers are not supported".into());
    }
    if QUANT_ALT.is_match(source) {
        return Some("quantified alternations are not supported".into());
    }
    if TWO_WILDCARDS.is_match(source) {
        return Some("multiple wildcard repetitions are not supported".into());
    }
    for c in REPEAT.captures_iter(source) {
        let lower = &c[1];
        let upper = match c.get(2) {
            None => lower,
            Some(m) if m.as_str().is_empty() => lower,
            Some(m) => m.as_str(),
        };
        if upper.parse::<u64>().map_or(true, |n| n > 1_000) {
            return Some("repeat counts greater than 1000 are not supported".into());
        }
    }
    match jsre::compile(source, "") {
        Ok(r) if r.is_match("") => Some("must not match an empty string".into()),
        Ok(_) => None,
        Err(e) => Some(format!("is not a valid regular expression: {e}")),
    }
}

/// R1's `globSafetyError`, on the trimmed pattern.
pub fn glob_safety_error(pattern: &str) -> Option<String> {
    if js_len(pattern) > MAX_GLOB_LENGTH {
        return Some(format!("must be at most {MAX_GLOB_LENGTH} characters"));
    }
    if CONTROL.is_match(pattern) {
        return Some("must not contain control characters".into());
    }
    if pattern.contains('\\') {
        return Some("must use forward slashes".into());
    }
    if pattern.starts_with('!') || pattern.starts_with('#') {
        return Some("negated and comment globs are not supported".into());
    }
    if pattern.starts_with('/') || DRIVE.is_match(pattern) {
        return Some("must be relative to the repository root".into());
    }
    if pattern.split('/').any(|p| p == ".." || p == ".") {
        return Some("must not contain traversal segments".into());
    }
    let count = |c: char| pattern.matches(c).count();
    if count('{') > 3 || count(',') > 16 || count('*') > 12 {
        return Some("is too complex to compile safely".into());
    }
    let broad = "is too broad; constrain it by directory, filename, or extension";
    if CATCH_ALL.is_match(pattern) {
        return Some(broad.into());
    }
    if !ALNUM.is_match(pattern) {
        return Some("is too broad; include a literal directory, filename, or extension".into());
    }
    match Glob::new(pattern, true) {
        Err(e) => Some(format!("is not a valid glob: {e}")),
        Ok(g) => {
            let probes = ["README.md", "src/index.ts", ".env", "deep/a/config.yaml"];
            probes.iter().all(|p| g.is_match(p)).then(|| broad.into())
        }
    }
}

struct Check<'a> {
    issues: &'a mut Vec<Issue>,
}

impl Check<'_> {
    fn add(&mut self, path: impl fmt::Display, message: impl Into<String>) {
        self.issues.push(Issue { path: path.to_string(), message: message.into() });
    }
    fn text(&mut self, path: &str, v: &str, max: usize) {
        let n = js_len(v);
        if n == 0 {
            self.add(path, "must not be empty");
        } else if n > max {
            self.add(path, format!("must be at most {max} characters"));
        }
    }
    fn count(&mut self, path: &str, n: usize, max: usize) {
        if n == 0 {
            self.add(path, "must have at least 1 item");
        } else if n > max {
            self.add(path, format!("must have at most {max} items"));
        }
    }
    fn globs(&mut self, path: &str, globs: &[String]) {
        self.count(path, globs.len(), 32);
        for (i, g) in globs.iter().enumerate() {
            if g.is_empty() {
                self.add(format!("{path}.{i}"), "must not be empty");
            } else if let Some(m) = glob_safety_error(g) {
                self.add(format!("{path}.{i}"), m);
            }
        }
    }
}

fn trim(s: &mut String) {
    let t = crate::util::js_trim(s);
    if t.len() != s.len() {
        *s = t.to_owned();
    }
}

/// Trims what R1 trims, then validates. Returns the normalised spec.
pub fn validate(mut spec: DeclarativeSpec) -> Result<DeclarativeSpec, DeclarativeError> {
    trim(&mut spec.slug);
    trim(&mut spec.description);
    spec.file_patterns.iter_mut().for_each(trim);
    if let Some(g) = &mut spec.requires {
        g.tech.iter_mut().flatten().for_each(trim);
        g.sentinel_files.iter_mut().flatten().for_each(trim);
    }
    spec.patterns.iter_mut().for_each(|p| trim(&mut p.label));
    spec.exclude_file_patterns.iter_mut().flatten().for_each(trim);
    spec.closes_surface_ids.iter_mut().for_each(trim);

    let mut issues = Vec::new();
    let mut c = Check { issues: &mut issues };
    if spec.version != 1 {
        c.add("version", "must be 1");
    }
    c.text("slug", &spec.slug, 80);
    if !spec.slug.is_empty() && !KEBAB.is_match(&spec.slug) {
        c.add("slug", "must be a lowercase kebab-case slug");
    }
    c.text("description", &spec.description, 500);
    if tier(&spec.noise_tier).is_none() {
        c.add("noiseTier", "must be precise, normal or noisy");
    }
    c.globs("filePatterns", &spec.file_patterns);
    if let Some(g) = &spec.requires {
        if let Some(t) = &g.tech {
            c.count("requires.tech", t.len(), 32);
            for (i, s) in t.iter().enumerate() {
                c.text(&format!("requires.tech.{i}"), s, 80);
            }
        }
        if let Some(s) = &g.sentinel_files {
            c.globs("requires.sentinelFiles", s);
        }
        if g.tech.is_none() && g.sentinel_files.is_none() {
            c.add("requires", "must include tech or sentinelFiles");
        }
    }
    c.count("patterns", spec.patterns.len(), 32);
    let mut compiled = Vec::new();
    for (i, p) in spec.patterns.iter().enumerate() {
        c.text(&format!("patterns.{i}.label"), &p.label, 240);
        if let Some(f) = &p.flags
            && !matches!(f.as_str(), "i" | "m" | "im")
        {
            c.add(format!("patterns.{i}.flags"), "must be one of i, m, im");
            continue;
        }
        if p.source.is_empty() {
            c.add(format!("patterns.{i}.source"), "must not be empty");
        } else if let Some(m) = regex_safety_error(&p.source) {
            c.add(format!("patterns.{i}.source"), m);
        } else {
            match jsre::compile(&p.source, p.flags.as_deref().unwrap_or("")) {
                Ok(r) => compiled.push(r),
                Err(e) => c.add(format!("patterns.{i}.source"), e.to_string()),
            }
        }
    }
    if let Some(x) = &spec.exclude_file_patterns {
        c.globs("excludeFilePatterns", x);
    }
    c.count("examples", spec.examples.len(), 64);
    for (i, e) in spec.examples.iter().enumerate() {
        c.text(&format!("examples.{i}"), e, MAX_EXAMPLE_LENGTH);
    }
    c.count("closesSurfaceIds", spec.closes_surface_ids.len(), 64);
    for (i, s) in spec.closes_surface_ids.iter().enumerate() {
        c.text(&format!("closesSurfaceIds.{i}"), s, 120);
        if !s.is_empty() && !KEBAB.is_match(s) {
            c.add(format!("closesSurfaceIds.{i}"), "must be a lowercase kebab-case identifier");
        }
    }
    let unique: HashSet<_> = spec.closes_surface_ids.iter().collect();
    if unique.len() != spec.closes_surface_ids.len() {
        c.add("closesSurfaceIds", "must not contain duplicates");
    }
    // R1 checks examples only once the rest of the spec parsed.
    if issues.is_empty() {
        for (i, e) in spec.examples.iter().enumerate() {
            if !compiled.iter().any(|r| r.is_match(e)) {
                issues.push(Issue {
                    path: format!("examples.{i}"),
                    message: "must be matched by at least one declared pattern".into(),
                });
            }
        }
    }
    if issues.is_empty() { Ok(spec) } else { Err(DeclarativeError::Invalid(issues)) }
}

fn tier(s: &str) -> Option<NoiseTier> {
    match s {
        "precise" => Some(NoiseTier::Precise),
        "normal" => Some(NoiseTier::Normal),
        "noisy" => Some(NoiseTier::Noisy),
        _ => None,
    }
}

fn leak(v: &[String]) -> &'static [&'static str] {
    let refs: Vec<&'static str> =
        v.iter().map(|s| &*Box::leak(s.clone().into_boxed_str())).collect();
    Box::leak(refs.into_boxed_slice())
}

/// A compiled declarative matcher.
pub struct DeclarativeMatcher {
    slug: String,
    description: String,
    tier: NoiseTier,
    file_patterns: &'static [&'static str],
    gate: Option<MatcherGate>,
    examples: &'static [&'static str],
    patterns: Vec<(Regex, String)>,
    excluded: Vec<Glob>,
    /// Coverage inventory IDs this matcher was accepted to close.
    pub closes_surface_ids: Vec<String>,
    /// The validated spec it was compiled from (a detached copy).
    pub spec: DeclarativeSpec,
}

impl fmt::Debug for DeclarativeMatcher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeclarativeMatcher").field("slug", &self.slug).finish_non_exhaustive()
    }
}

impl Matcher for DeclarativeMatcher {
    fn slug(&self) -> &str {
        &self.slug
    }
    fn description(&self) -> &str {
        &self.description
    }
    fn noise_tier(&self) -> NoiseTier {
        self.tier
    }
    fn file_patterns(&self) -> &[&str] {
        self.file_patterns
    }
    fn requires(&self) -> Option<&MatcherGate> {
        self.gate.as_ref()
    }
    fn examples(&self) -> &[&str] {
        self.examples
    }
    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        let path = file_path.replace('\\', "/");
        if self.excluded.iter().any(|g| g.is_match(&path)) {
            return Vec::new();
        }
        let pats: Vec<(&Regex, &str)> =
            self.patterns.iter().map(|(r, l)| (r, l.as_str())).collect();
        regex_matcher(&self.slug, &pats, content)
    }
}

/// R1's `compileDeclarativeMatcher`: validate, refuse a taken slug, compile.
pub fn compile_spec(
    spec: DeclarativeSpec,
    existing: &HashSet<String>,
) -> Result<DeclarativeMatcher, DeclarativeError> {
    let spec = validate(spec)?;
    if existing.contains(&spec.slug) {
        return Err(DeclarativeError::Duplicate(spec.slug));
    }
    let patterns = spec
        .patterns
        .iter()
        .map(|p| {
            (
                jsre::compile(&p.source, p.flags.as_deref().unwrap_or("")).expect("validated"),
                p.label.clone(),
            )
        })
        .collect();
    let excluded = spec
        .exclude_file_patterns
        .iter()
        .flatten()
        .map(|g| Glob::new(g, true).expect("validated"))
        .collect();
    let gate = spec.requires.as_ref().map(|g| MatcherGate {
        tech: g.tech.as_deref().map_or(&[], leak),
        sentinel_files: g.sentinel_files.as_deref().map_or(&[], leak),
        sentinel_contains: None,
    });
    Ok(DeclarativeMatcher {
        slug: spec.slug.clone(),
        description: spec.description.clone(),
        tier: tier(&spec.noise_tier).expect("validated"),
        file_patterns: leak(&spec.file_patterns),
        gate,
        examples: leak(&spec.examples),
        patterns,
        excluded,
        closes_surface_ids: spec.closes_surface_ids.clone(),
        spec,
    })
}

/// R1's `compileDeclarativeMatchers`: a whole set, refusing duplicates
/// within it and against `existing`.
pub fn compile_specs(
    specs: Vec<DeclarativeSpec>,
    existing: &HashSet<String>,
) -> Result<Vec<DeclarativeMatcher>, DeclarativeError> {
    if specs.len() > MAX_SPECS {
        return Err(DeclarativeError::Invalid(vec![Issue {
            path: String::new(),
            message: format!("must have at most {MAX_SPECS} items"),
        }]));
    }
    let mut seen = HashSet::new();
    for (i, s) in specs.iter().enumerate() {
        let slug = crate::util::js_trim(&s.slug).to_owned();
        if !seen.insert(slug.clone()) {
            return Err(DeclarativeError::Invalid(vec![Issue {
                path: format!("{i}.slug"),
                message: format!("duplicate matcher slug: {slug}"),
            }]));
        }
    }
    let mut slugs = existing.clone();
    let mut out = Vec::new();
    for s in specs {
        let m = compile_spec(s, &slugs)?;
        slugs.insert(m.slug.clone());
        out.push(m);
    }
    Ok(out)
}

/// Parses one TOML spec.
pub fn parse_toml(text: &str) -> Result<DeclarativeSpec, DeclarativeError> {
    toml::from_str(text).map_err(|e| {
        DeclarativeError::Invalid(vec![Issue {
            path: String::new(),
            message: e.message().to_owned(),
        }])
    })
}

/// The project's matchers directory.
pub fn matchers_dir(root: &Path) -> PathBuf {
    root.join(".isonomic-audit").join("matchers")
}

/// Loads and compiles every `*.toml` under the project's matchers
/// directory, in file-name order. No directory means no matchers.
pub fn load_project_matchers(
    root: &Path,
    existing: &HashSet<String>,
) -> Result<Vec<Arc<dyn Matcher>>, DeclarativeError> {
    let dir = matchers_dir(root);
    let Ok(entries) = std::fs::read_dir(&dir) else { return Ok(Vec::new()) };
    let mut files: Vec<PathBuf> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "toml") && p.is_file() && !p.is_symlink())
        .collect();
    files.sort();
    if files.len() > MAX_SPECS {
        return Err(DeclarativeError::File {
            path: dir,
            message: format!("at most {MAX_SPECS} matcher files"),
        });
    }
    let mut slugs = existing.clone();
    let mut out: Vec<Arc<dyn Matcher>> = Vec::new();
    for f in &files {
        let err = |message: String| DeclarativeError::File { path: f.clone(), message };
        let text = std::fs::read_to_string(f).map_err(|e| err(e.to_string()))?;
        let m = parse_toml(&text)
            .and_then(|s| compile_spec(s, &slugs))
            .map_err(|e| err(e.to_string()))?;
        slugs.insert(m.slug.clone());
        out.push(Arc::new(m));
    }
    Ok(out)
}
