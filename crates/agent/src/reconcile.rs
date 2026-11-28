// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1's `reconcile.ts`: which stored finding each returned verdict
//! means. Models reproduce identifiers loosely (reworded titles,
//! backticks, a leading `./`), so matching is permissive but
//! deterministic, and never guesses when more than one finding fits.

use std::collections::HashMap;
use std::collections::HashSet;

use isonomic_audit_core::finding_id::ensure_finding_ids;
use isonomic_audit_core::registry::RevalidateVerdict;
use isonomic_audit_core::types::{FileRecord, Finding};
use unicode_normalization::UnicodeNormalization;

use crate::js::{collapse_space, is_js_space, js_trim};

/// One finding a revalidation prompt asks about.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExpectedFinding {
    pub finding_id: String,
    pub file_path: String,
    pub title: String,
    /// The short per-invocation alias (`F1`, `F2`, ...) the prompt shows.
    pub alias: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MatchedBy {
    FindingId,
    ExactTitle,
    NormalizedTitle,
    UniqueRemainder,
}

impl MatchedBy {
    pub fn as_str(self) -> &'static str {
        match self {
            MatchedBy::FindingId => "finding-id",
            MatchedBy::ExactTitle => "exact-title",
            MatchedBy::NormalizedTitle => "normalized-title",
            MatchedBy::UniqueRemainder => "unique-remainder",
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct ReconcileMatch {
    pub expected: ExpectedFinding,
    pub verdict: RevalidateVerdict,
    pub matched_by: MatchedBy,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Reconciled {
    pub matches: Vec<ReconcileMatch>,
    /// Expected findings that got no verdict.
    pub missing: Vec<ExpectedFinding>,
    /// Verdicts that matched nothing.
    pub unknown: Vec<RevalidateVerdict>,
    /// Verdicts that matched more than one finding; never applied.
    pub ambiguous: Vec<RevalidateVerdict>,
}

/// `F3`, `f3`, `#3`, `F 3` and `3` all give `"3"`; anything else `None`.
pub fn normalize_alias_ref(s: &str) -> Option<String> {
    let t = js_trim(s);
    let t = t.strip_prefix('#').unwrap_or(t);
    let t = t.trim_start_matches(is_js_space);
    let t = t.strip_prefix(['F', 'f']).unwrap_or(t);
    let t = t.trim_start_matches(is_js_space);
    if t.is_empty() || t.len() > 4 || !t.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some(t.parse::<u32>().ok()?.to_string())
}

pub fn normalize_path(p: &str) -> String {
    let s = p.replace('\\', "/");
    let s = s.strip_prefix("./").unwrap_or(&s);
    js_trim(s).to_owned()
}

/// NFKC, Markdown quoting and backticks removed, whitespace collapsed,
/// lower case, trailing sentence punctuation dropped.
pub fn normalize_title(t: &str) -> String {
    let nfkc: String = t.nfkc().collect();
    let stripped: String = nfkc
        .chars()
        .filter(|c| !matches!(c, '`' | '*' | '_' | '"' | '\'' | '‘' | '’' | '“' | '”'))
        .collect();
    let collapsed = collapse_space(&stripped);
    js_trim(&collapsed).to_lowercase().trim_end_matches(['.', ',', ':', ';', '!', '?']).to_owned()
}

/// Whether a revalidation run asks about this finding.
pub fn should_revalidate(f: &Finding, force: bool, only: Option<&HashSet<String>>) -> bool {
    if let Some(only) = only {
        return f.finding_id.as_ref().is_some_and(|id| only.contains(id));
    }
    force || f.revalidation.is_none()
}

/// The findings a revalidation prompt asks about, with aliases in prompt
/// order. Assigns missing finding IDs first.
pub fn expected_findings(
    batch: &mut [FileRecord],
    force: bool,
    only: Option<&HashSet<String>>,
) -> Vec<ExpectedFinding> {
    let mut out = Vec::new();
    for file in batch.iter_mut() {
        ensure_finding_ids(file);
        for f in &file.findings {
            if !should_revalidate(f, force, only) {
                continue;
            }
            out.push(ExpectedFinding {
                finding_id: f.finding_id.clone().unwrap_or_default(),
                file_path: file.file_path.clone(),
                title: f.title.clone(),
                alias: format!("F{}", out.len() + 1),
            });
        }
    }
    out
}

/// Matches verdicts to expected findings, most deterministic rule first:
/// finding ID or alias; exact title in the same file; normalised title in
/// the same file; and the unique remainder (one verdict and one finding
/// left). First match in verdict order wins.
pub fn reconcile(expected: &[ExpectedFinding], verdicts: &[RevalidateVerdict]) -> Reconciled {
    let mut open: Vec<usize> = (0..expected.len()).collect();
    let mut out = Reconciled::default();
    let take = |open: &mut Vec<usize>,
                i: usize,
                v: &RevalidateVerdict,
                by: MatchedBy,
                out: &mut Reconciled| {
        open.retain(|x| *x != i);
        out.matches.push(ReconcileMatch {
            expected: expected[i].clone(),
            verdict: v.clone(),
            matched_by: by,
        });
    };

    let mut rest = Vec::new();
    for v in verdicts {
        let id = v.finding_id.as_deref().map(js_trim).filter(|s| !s.is_empty());
        let mut hit = None;
        if let Some(id) = id {
            hit = open.iter().copied().find(|i| expected[*i].finding_id == id);
            if hit.is_none()
                && let Some(key) = normalize_alias_ref(id)
            {
                hit = open
                    .iter()
                    .copied()
                    .find(|i| normalize_alias_ref(&expected[*i].alias).as_deref() == Some(&key));
            }
        }
        match hit {
            Some(i) => take(&mut open, i, v, MatchedBy::FindingId, &mut out),
            None => rest.push(v),
        }
    }

    for (by, norm) in [(MatchedBy::ExactTitle, false), (MatchedBy::NormalizedTitle, true)] {
        let mut next = Vec::new();
        for v in rest {
            let (Some(path), Some(title)) = (&v.file_path, &v.title) else {
                next.push(v);
                continue;
            };
            let vp = normalize_path(path);
            let vt = if norm { normalize_title(title) } else { title.clone() };
            let hits: Vec<usize> = open
                .iter()
                .copied()
                .filter(|i| {
                    let e = &expected[*i];
                    normalize_path(&e.file_path) == vp
                        && if norm { normalize_title(&e.title) == vt } else { e.title == vt }
                })
                .collect();
            match hits.len() {
                1 => take(&mut open, hits[0], v, by, &mut out),
                0 => next.push(v),
                _ => out.ambiguous.push(v.clone()),
            }
        }
        rest = next;
    }

    if rest.len() == 1 && out.ambiguous.is_empty() && open.len() == 1 {
        let i = open[0];
        take(&mut open, i, rest[0], MatchedBy::UniqueRemainder, &mut out);
        rest.clear();
    }
    out.unknown = rest.into_iter().cloned().collect();
    out.missing = open.iter().map(|i| expected[*i].clone()).collect();
    out
}

/// Normalised alias to finding ID, to translate `duplicateOf: "F2"`.
pub fn alias_map(expected: &[ExpectedFinding]) -> HashMap<String, String> {
    expected
        .iter()
        .filter_map(|e| normalize_alias_ref(&e.alias).map(|k| (k, e.finding_id.clone())))
        .collect()
}

/// Resolves a `duplicateOf` reference within the file (or the batch, with
/// `cross_file`): alias, finding ID, exact title, normalised title. Returns
/// `(file index, finding index)`, or `None` when nothing or more than one
/// finding fits.
pub fn resolve_duplicate_ref(
    reference: &str,
    file: usize,
    batch: &[FileRecord],
    cross_file: bool,
    aliases: &HashMap<String, String>,
) -> Option<(usize, usize)> {
    let scope: Vec<usize> = if cross_file { (0..batch.len()).collect() } else { vec![file] };
    let mut r = js_trim(reference).to_owned();
    if let Some(key) = normalize_alias_ref(&r)
        && let Some(id) = aliases.get(&key)
    {
        r = id.clone();
    }
    for &fi in &scope {
        if let Some(j) = batch[fi].findings.iter().position(|f| f.finding_id.as_deref() == Some(&r))
        {
            return Some((fi, j));
        }
    }
    let by_title = |m: &dyn Fn(&Finding) -> bool| {
        let hits: Vec<(usize, usize)> = scope
            .iter()
            .flat_map(|&fi| {
                batch[fi]
                    .findings
                    .iter()
                    .enumerate()
                    .filter(|(_, f)| m(f))
                    .map(move |(j, _)| (fi, j))
            })
            .collect();
        (hits.len() == 1).then(|| hits[0])
    };
    let nr = normalize_title(&r);
    by_title(&|f| f.title == r).or_else(|| by_title(&|f| normalize_title(&f.title) == nr))
}
