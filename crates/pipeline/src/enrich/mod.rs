// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! `enrich`: port of R1's `processor/src/enrich.ts`. Files with findings
//! get `gitInfo.recentCommitters` from one `git log --name-only` over the
//! checkout, and ownership through the Ownership slot. Git runs through
//! the agent's hardened runner, since the checkout is untrusted.

mod codeowners;

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use isonomic_audit_agent::tools::hardened_git;
use isonomic_audit_core::registry::Ownership;
use isonomic_audit_core::run::default_concurrency;
use isonomic_audit_core::types::{Committer, FileRecord, GitInfo, Severity};
use isonomic_audit_core::{Store, StoreError};

pub use codeowners::{CODEOWNERS_LOCATIONS, CodeOwners, CodeOwnersRule};

use crate::join::join_all;
use crate::process::{EnrichFn, ProcessError};

/// Committers kept per file, as in R1.
pub const COMMITTERS_PER_FILE: usize = 5;
/// The window R1's `enrich` gives the committer index.
pub const INDEX_SINCE: &str = "2 years ago";

const FILE_TIMEOUT: Duration = Duration::from_secs(10);
const REMOTE_TIMEOUT: Duration = Duration::from_secs(5);
const INDEX_TIMEOUT: Duration = Duration::from_secs(5 * 60);
const FILE_LIMIT: u64 = 1024 * 1024;
const INDEX_LIMIT: u64 = 512 * 1024 * 1024;

/// R1's enrich-local severity order: HIGH_BUG ranks above MEDIUM here,
/// unlike the declaration order other commands use.
fn rank(s: Severity) -> u8 {
    match s {
        Severity::Critical => 0,
        Severity::High => 1,
        Severity::HighBug => 2,
        Severity::Medium => 3,
        Severity::Bug => 4,
        Severity::Low => 5,
    }
}

fn git(root: &Path, args: &[&str], timeout: Duration, limit: u64) -> Option<String> {
    hardened_git(root, args, timeout, limit).ok()
}

fn literal(rel: &str) -> String {
    format!(":(literal){rel}")
}

/// `owner/repo` from the origin remote: SCP-style SSH, `ssh://` and
/// github.com HTTPS, in R1's order. `None` when there is no origin.
pub fn repo_from_git_remote(root: &Path) -> Option<String> {
    let url = git(root, &["remote", "get-url", "origin"], REMOTE_TIMEOUT, 64 * 1024)?;
    parse_remote(url.trim())
}

/// The URL half of [`repo_from_git_remote`].
pub fn parse_remote(url: &str) -> Option<String> {
    let strip = |s: &str| {
        let s = s.strip_suffix(".git").unwrap_or(s);
        (!s.is_empty()).then(|| s.to_owned())
    };
    // git@host:owner/repo(.git)
    if let Some(at) = url.find("git@")
        && let Some(colon) = url[at + 4..].find(':')
    {
        let rest = &url[at + 4 + colon + 1..];
        if !url[at + 4..at + 4 + colon].is_empty() {
            return strip(rest);
        }
    }
    // ssh://host/owner/repo(.git)
    if let Some(i) = url.find("ssh://") {
        let rest = &url[i + 6..];
        if let Some(slash) = rest.find('/')
            && slash > 0
        {
            return strip(&rest[slash + 1..]);
        }
    }
    // .../github.com/owner/repo(.git)
    if let Some(i) = url.find("github.com/") {
        return strip(&url[i + "github.com/".len()..]);
    }
    None
}

fn push_unique(list: &mut Vec<Committer>, c: Committer, count: usize) {
    if list.len() < count && !list.iter().any(|x| x.email == c.email) {
        list.push(c);
    }
}

fn committer(name: &str, email: &str, date: &str) -> Option<Committer> {
    (!name.is_empty() && !email.is_empty() && !date.is_empty()).then(|| Committer {
        name: name.to_owned(),
        email: email.to_owned(),
        date: date.to_owned(),
        extra: Default::default(),
    })
}

/// R1's `getRecentCommitters`: the last `count` authors of one file,
/// deduplicated by email, newest first. Empty when git fails.
pub fn recent_committers(root: &Path, file_path: &str, count: usize) -> Vec<Committer> {
    let n = count.to_string();
    let args = ["log", "--pretty=format:%an\t%ae\t%aI", "-n", &n, "--", &literal(file_path)];
    let Some(out) = git(root, &args, FILE_TIMEOUT, FILE_LIMIT) else { return Vec::new() };
    let mut list = Vec::new();
    for line in out.trim().lines() {
        let mut p = line.split('\t');
        let (a, b, c) = (p.next().unwrap_or(""), p.next().unwrap_or(""), p.next().unwrap_or(""));
        if let Some(c) = committer(a, b, c) {
            push_unique(&mut list, c, count);
        }
    }
    list
}

/// R1's `buildGitCommitterIndex`: one `git log --name-only` since `since`,
/// up to `count` distinct committers per path, newest first. Paths are as
/// git prints them (relative to the top of the repository). Empty when
/// the root is not a git checkout.
pub fn build_git_committer_index(
    root: &Path,
    since: &str,
    count: usize,
) -> HashMap<String, Vec<Committer>> {
    let since = format!("--since={since}");
    let args = ["log", &since, "--pretty=format:COMMIT\t%an\t%ae\t%aI", "--name-only", "--", "."];
    let mut index: HashMap<String, Vec<Committer>> = HashMap::new();
    let Some(out) = git(root, &args, INDEX_TIMEOUT, INDEX_LIMIT) else { return index };
    let mut cur: Option<Committer> = None;
    for line in out.split('\n') {
        if line.starts_with("COMMIT\t") {
            let p: Vec<&str> = line.split('\t').collect();
            cur = if p.len() < 4 {
                None
            } else {
                Some(Committer {
                    name: p[1].to_owned(),
                    email: p[2].to_owned(),
                    date: p[3].to_owned(),
                    extra: Default::default(),
                })
            };
            continue;
        }
        let Some(c) = &cur else { continue };
        let file = line.trim();
        if file.is_empty() {
            continue;
        }
        push_unique(index.entry(file.to_owned()).or_default(), c.clone(), count);
    }
    index
}

/// R1's `enrichFileRecord`, for `process` and `revalidate`: committers
/// from a per-file `git log`, keeping any ownership already recorded.
pub fn enrich_file_record(record: &mut FileRecord, root: &Path, now: String) {
    let committers = recent_committers(root, &record.file_path, COMMITTERS_PER_FILE);
    let ownership = record.git_info.take().and_then(|g| g.ownership);
    record.git_info = Some(GitInfo {
        recent_committers: committers,
        enriched_at: now,
        ownership,
        extra: Default::default(),
    });
}

/// [`enrich_file_record`] as the hook `process` and `revalidate` take.
pub fn enrich_fn(store: Arc<Store>) -> EnrichFn {
    Arc::new(move |record: &mut FileRecord, root: &Path| {
        enrich_file_record(record, root, store.now_iso());
        Ok(())
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EnrichProgressKind {
    File,
    Complete,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnrichProgress {
    pub kind: EnrichProgressKind,
    pub message: String,
    pub current: Option<usize>,
    pub total: Option<usize>,
}

pub type EnrichProgressFn = Arc<dyn Fn(EnrichProgress) + Send + Sync>;

pub struct EnrichOptions {
    pub store: Arc<Store>,
    pub project_id: String,
    /// Only files whose path starts with this.
    pub filter: Option<String>,
    pub force: bool,
    pub concurrency: Option<usize>,
    /// Only files with a finding at this severity or above (R1's enrich order).
    pub min_severity: Option<Severity>,
    /// The Ownership slot; `None` records git history only.
    pub ownership: Option<Arc<dyn Ownership>>,
    /// Overrides `rootPath` from project.json.
    pub root_override: Option<PathBuf>,
    pub on_progress: Option<EnrichProgressFn>,
}

impl EnrichOptions {
    pub fn new(store: Arc<Store>, project_id: &str) -> Self {
        EnrichOptions {
            store,
            project_id: project_id.to_owned(),
            filter: None,
            force: false,
            concurrency: None,
            min_severity: None,
            ownership: None,
            root_override: None,
            on_progress: None,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EnrichOutcome {
    pub enriched: usize,
}

fn emit(o: &EnrichOptions, kind: EnrichProgressKind, message: String, at: Option<(usize, usize)>) {
    if let Some(f) = &o.on_progress {
        f(EnrichProgress { kind, message, current: at.map(|a| a.0), total: at.map(|a| a.1) });
    }
}

fn selected(o: &EnrichOptions, r: &FileRecord) -> bool {
    if r.findings.is_empty() {
        return false;
    }
    if let Some(f) = &o.filter
        && !r.file_path.starts_with(f.as_str())
    {
        return false;
    }
    if !o.force && r.git_info.is_some() {
        return false;
    }
    match o.min_severity {
        Some(min) => r.findings.iter().any(|f| rank(f.severity) <= rank(min)),
        None => true,
    }
}

pub async fn enrich(o: EnrichOptions) -> Result<EnrichOutcome, ProcessError> {
    let store = Arc::clone(&o.store);
    let project = store.read_project_config(&o.project_id)?;
    let root = o.root_override.clone().unwrap_or_else(|| PathBuf::from(&project.root_path));
    let records = store.load_all_file_records(&o.project_id)?;
    let provider = o.ownership.clone();
    let repo = match &provider {
        Some(p) if p.needs_repo() => {
            let root = root.clone();
            blocking(move || repo_from_git_remote(&root)).await
        }
        Some(_) => Some(String::new()),
        None => None,
    };
    let to_enrich: Vec<FileRecord> = records.into_iter().filter(|r| selected(&o, r)).collect();
    let total = to_enrich.len();

    let started = Instant::now();
    let index = {
        let root = root.clone();
        blocking(move || build_git_committer_index(&root, INDEX_SINCE, COMMITTERS_PER_FILE)).await
    };
    emit(
        &o,
        EnrichProgressKind::File,
        format!(
            "Built git committer index: {} files in {:.1}s",
            index.len(),
            started.elapsed().as_secs_f64()
        ),
        Some((0, total)),
    );

    let queue = Mutex::new(to_enrich.into_iter());
    let enriched = Mutex::new(0usize);
    let failure: Mutex<Option<StoreError>> = Mutex::new(None);
    let worker = || async {
        loop {
            let Some(mut record) = lock(&queue).next() else { return };
            if lock(&failure).is_some() {
                return;
            }
            let committers = index.get(&record.file_path).cloned().unwrap_or_default();
            let n = committers.len();
            let previous = record.git_info.take().and_then(|g| g.ownership);
            let mut info = GitInfo {
                recent_committers: committers,
                enriched_at: store.now_iso(),
                ownership: previous,
                extra: Default::default(),
            };
            if let (Some(p), Some(repo)) = (&provider, &repo)
                && let Some(own) = p.fetch_ownership(&record.file_path, repo).await
            {
                info.ownership = Some(own);
            }
            let status = match &info.ownership {
                Some(own) => format!("{} owner(s)", own.contributors.len()),
                None => "git only".to_owned(),
            };
            record.git_info = Some(info);
            if let Err(e) = store.write_file_record(&record) {
                lock(&failure).get_or_insert(e);
                return;
            }
            let current = {
                let mut e = lock(&enriched);
                *e += 1;
                *e
            };
            emit(
                &o,
                EnrichProgressKind::File,
                format!("{} — {n} committer(s), {status}", record.file_path),
                Some((current, total)),
            );
        }
    };
    let concurrency = o.concurrency.unwrap_or_else(default_concurrency).max(1);
    join_all((0..concurrency.min(total)).map(|_| worker()).collect()).await;
    if let Some(e) = failure.into_inner().unwrap_or_else(|e| e.into_inner()) {
        return Err(e.into());
    }
    let enriched = enriched.into_inner().unwrap_or_else(|e| e.into_inner());
    let with = match (&provider, &repo) {
        (Some(p), Some(_)) => format!(" + {}", p.name()),
        _ => String::new(),
    };
    emit(
        &o,
        EnrichProgressKind::Complete,
        format!("Enriched {enriched} files with git history{with}"),
        None,
    );
    Ok(EnrichOutcome { enriched })
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

async fn blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    match tokio::task::spawn_blocking(f).await {
        Ok(v) => v,
        Err(e) => std::panic::resume_unwind(e.into_panic()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remotes() {
        for (url, want) in [
            ("git@github.com:isonomic-org/isonomic-audit.git", Some("isonomic-org/isonomic-audit")),
            ("git@gitlab.example:group/sub/repo", Some("group/sub/repo")),
            ("ssh://git@github.com/owner/repo.git", Some("owner/repo")),
            ("https://github.com/owner/repo.git", Some("owner/repo")),
            ("https://github.com/owner/repo", Some("owner/repo")),
            ("https://gitlab.com/owner/repo.git", None),
            ("/srv/git/repo.git", None),
        ] {
            assert_eq!(parse_remote(url).as_deref(), want, "{url}");
        }
    }

    #[test]
    fn enrich_order_puts_high_bug_above_medium() {
        assert!(rank(Severity::HighBug) < rank(Severity::Medium));
        assert!(rank(Severity::Bug) < rank(Severity::Low));
    }
}
