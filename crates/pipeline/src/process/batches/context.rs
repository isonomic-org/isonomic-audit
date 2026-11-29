// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The context-building pass (spec 5.10, from C6): before the lens passes
//! over a batch, each Solidity file that gets one has a context, what its
//! functions assume and guarantee, put ahead of every lens pass over it.
//!
//! A context is one tool-less model turn over the file's source, at most
//! [`MAX_CONTEXT_SOURCE_BYTES`] (a larger file gets none), its answer cut
//! to [`MAX_CONTEXT_BYTES`]. It is cached per file in
//! `data/<id>/context/<source path>.json`, laid out as the file records
//! are, keyed by the SHA-256 of the file's bytes and `PROMPT_VERSION`:
//! a rerun over an unchanged file reuses it, and an edit to the file or a
//! new prompt version makes it stale, so it is built again and replaced.
//! The model's name is recorded but is not part of the key.
//!
//! A quota stop or a cancelled run fails the batch, as a lens pass does;
//! any other failure is a run warning and the file's lens passes run
//! without context. Its cost counts toward the run's totals and budgets.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use isonomic_audit_agent::prompt::{
    Lens, MAX_CONTEXT_BYTES, MAX_CONTEXT_SOURCE_BYTES, PROMPT_VERSION, cap_context, context_prompt,
    language_for_file,
};
use isonomic_audit_core::atomic::atomic_write;
use isonomic_audit_core::paths::{assert_safe_file_path, jail};
use isonomic_audit_core::registry::{AgentProgress, ContextParams, InvestigateError, ProgressKind};
use isonomic_audit_core::types::{FileRecord, FileStatus};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::{BatchError, Shared, lock};

/// The most bytes read of one cache entry.
const MAX_ENTRY_BYTES: u64 = (MAX_CONTEXT_BYTES as u64) * 4 + 4096;

pub(super) fn sha256_hex(data: &[u8]) -> String {
    Sha256::digest(data).iter().map(|b| format!("{b:02x}")).collect()
}

/// Maps a source path to its cache entry's path; `None` for a bad path.
type EntryPath = dyn Fn(&str) -> Option<PathBuf> + Send + Sync;

/// The context cache of one project.
pub(super) struct ContextCache {
    /// `data/<id>/context`: no symbolic link is followed at or below it.
    dir: PathBuf,
    entry: Box<EntryPath>,
}

/// Whether every directory from `dir` down to `path`'s parent is a real
/// directory, not a symbolic link; with `create`, missing ones are made.
fn real_dirs(dir: &Path, path: &Path, create: bool) -> bool {
    let Some(parent) = path.parent() else { return false };
    let Ok(rest) = parent.strip_prefix(dir) else { return false };
    let mut at = dir.to_owned();
    let check = |at: &Path| match fs::symlink_metadata(at) {
        Ok(m) => m.is_dir(),
        Err(e) if create && e.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir(at).is_ok() && fs::symlink_metadata(at).is_ok_and(|m| m.is_dir())
        }
        Err(_) => false,
    };
    if !check(&at) {
        return false;
    }
    for c in rest.components() {
        at.push(c);
        if !check(&at) {
            return false;
        }
    }
    true
}

impl ContextCache {
    pub(super) fn new(
        dir: PathBuf,
        entry: impl Fn(&str) -> Option<PathBuf> + Send + Sync + 'static,
    ) -> Self {
        ContextCache { dir, entry: Box::new(entry) }
    }

    /// The cached context of `file`, if it was built from bytes with this
    /// hash under this prompt version.
    pub(super) fn get(&self, file: &str, hash: &str) -> Option<String> {
        let path = (self.entry)(file)?;
        if !real_dirs(&self.dir, &path, false) || !fs::symlink_metadata(&path).ok()?.is_file() {
            return None;
        }
        let mut buf = Vec::new();
        fs::File::open(path).ok()?.take(MAX_ENTRY_BYTES).read_to_end(&mut buf).ok()?;
        let v: Value = serde_json::from_slice(&buf).ok()?;
        let fresh =
            v["filePath"] == file && v["fileHash"] == hash && v["promptVersion"] == PROMPT_VERSION;
        if !fresh {
            return None;
        }
        cap_context(v["context"].as_str()?)
    }

    pub(super) fn put(
        &self,
        file: &str,
        hash: &str,
        model: &str,
        context: &str,
    ) -> std::io::Result<()> {
        let Some(path) = (self.entry)(file) else { return Ok(()) };
        let not_real = || std::io::Error::other("a directory of the cache is a symbolic link");
        if let Some(dir) = self.dir.parent() {
            fs::create_dir_all(dir)?;
        }
        if !real_dirs(&self.dir, &path, true)
            || fs::symlink_metadata(&path).is_ok_and(|m| !m.is_file())
        {
            return Err(not_real());
        }
        let v = json!({
            "filePath": file,
            "fileHash": hash,
            "promptVersion": PROMPT_VERSION,
            "model": model,
            "context": context,
        });
        let mut text = serde_json::to_string_pretty(&v).unwrap_or_default();
        text.push('\n');
        atomic_write(&path, text.as_bytes(), None)
    }
}

enum Source {
    Cached(String),
    Build { hash: String, text: String },
    Skip(String),
}

/// Reads `file` through the jail, with its hash, and looks it up.
fn look_up(cache: &ContextCache, root: &Path, file: &str) -> Source {
    let read = || -> Option<Vec<u8>> {
        assert_safe_file_path(file).ok()?;
        let path = jail(root, file).ok()?;
        if !fs::symlink_metadata(&path).ok()?.is_file() {
            return None;
        }
        let mut buf = Vec::new();
        let cap = MAX_CONTEXT_SOURCE_BYTES as u64 + 1;
        fs::File::open(path).ok()?.take(cap).read_to_end(&mut buf).ok()?;
        Some(buf)
    };
    let Some(bytes) = read() else { return Source::Skip(format!("{file} could not be read")) };
    if bytes.len() > MAX_CONTEXT_SOURCE_BYTES {
        return Source::Skip(format!(
            "{file} is larger than {} KiB; its lens passes run without context",
            MAX_CONTEXT_SOURCE_BYTES / 1024
        ));
    }
    let hash = sha256_hex(&bytes);
    match cache.get(file, &hash) {
        Some(c) => Source::Cached(c),
        None => Source::Build { hash, text: String::from_utf8_lossy(&bytes).into_owned() },
    }
}

impl Shared<'_> {
    fn note(&self, message: String) {
        lock(&self.notes).push(format!("[isonomic-audit] context: {message}"));
    }

    /// The context of each Solidity file of `batch` that some lens pass of
    /// `plan` runs on and that is still this run's, cached or built now.
    pub(super) async fn contexts(
        &self,
        batch: &[FileRecord],
        plan: &[(&Lens, HashSet<String>)],
        i: usize,
    ) -> Result<HashMap<String, String>, BatchError> {
        let in_plan: BTreeSet<&String> = plan.iter().flat_map(|(_, f)| f.iter()).collect();
        let files: Vec<String> = batch
            .iter()
            .filter(|r| in_plan.contains(&r.file_path) && r.status == FileStatus::Processing)
            .filter(|r| !self.is_lost(&r.file_path))
            .filter(|r| language_for_file(&r.file_path) == Some("solidity"))
            .map(|r| r.file_path.clone())
            .collect();
        let mut out = HashMap::new();
        if files.is_empty() {
            return Ok(out);
        }
        let (cache, root, cancel) =
            (Arc::clone(&self.context_cache), self.root.to_owned(), self.cancel.clone());
        let looked: Vec<(String, Source)> = tokio::task::spawn_blocking(move || {
            files
                .into_iter()
                .take_while(|_| !cancel.is_cancelled())
                .map(|f| {
                    let s = look_up(&cache, &root, &f);
                    (f, s)
                })
                .collect()
        })
        .await
        .unwrap_or_default();

        // Set when the investigator has no context pass: cached entries
        // are still used, nothing is built.
        let mut no_pass = false;
        for (file, source) in looked {
            let (hash, text) = match source {
                Source::Cached(c) => {
                    lock(&self.t).context_hits += 1;
                    out.insert(file, c);
                    continue;
                }
                Source::Skip(why) => {
                    self.note(why);
                    continue;
                }
                Source::Build { .. } if no_pass => continue,
                Source::Build { hash, text } => (hash, text),
            };
            self.check_limits();
            if self.cancel.is_cancelled() {
                return Err(BatchError::Agent(InvestigateError::Cancelled));
            }
            self.progress_agent(
                i,
                AgentProgress {
                    kind: ProgressKind::Started,
                    message: format!("Building the function context of {file}"),
                    candidate_file: Some(file.clone()),
                },
            );
            let reply = self
                .p
                .investigator
                .build_context(ContextParams {
                    file_path: &file,
                    prompt: context_prompt(&file, &text),
                    config: self.config.clone(),
                    cancel: self.cancel.clone(),
                    project_id: self.p.project_id.clone(),
                    tokens: self.tokens.clone(),
                })
                .await;
            let got = match reply {
                // This investigator has no context pass.
                Ok(None) => {
                    no_pass = true;
                    continue;
                }
                Ok(Some(got)) => got,
                Err(e @ (InvestigateError::QuotaExhausted(_) | InvestigateError::Cancelled)) => {
                    return Err(BatchError::Agent(e));
                }
                Err(InvestigateError::Failed(m)) => {
                    self.note(format!(
                        "the pass over {file} failed ({m}); its lens passes run without context"
                    ));
                    continue;
                }
            };
            {
                let mut t = lock(&self.t);
                t.context_passes += 1;
                t.cost_usd += got.meta.cost_usd.unwrap_or(0.0);
                if let Some(u) = &got.meta.usage {
                    t.input_tokens += u.input_tokens.get();
                    t.output_tokens += u.output_tokens.get();
                }
                t.duration_ms += got.meta.duration_ms;
            }
            let Some(context) = cap_context(&got.text) else {
                self.note(format!("the pass over {file} gave no answer"));
                continue;
            };
            if let Err(e) = self.context_cache.put(&file, &hash, &self.p.model, &context) {
                self.note(format!("could not cache the context of {file}: {e}"));
            }
            out.insert(file, context);
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entries_are_keyed_by_hash_and_prompt_version() {
        let d = tempfile::tempdir().unwrap();
        let dir = d.path().to_owned();
        let cache = ContextCache::new(dir.clone(), move |f| Some(dir.join(format!("{f}.json"))));
        assert_eq!(cache.get("a.sol", "h1"), None);
        cache.put("a.sol", "h1", "m", "ctx").unwrap();
        assert_eq!(cache.get("a.sol", "h1").as_deref(), Some("ctx"));
        assert_eq!(cache.get("a.sol", "h2"), None, "another hash is stale");
        let path = d.path().join("a.sol.json");
        let text = fs::read_to_string(&path).unwrap();
        fs::write(&path, text.replace(PROMPT_VERSION, "r1-old")).unwrap();
        assert_eq!(cache.get("a.sol", "h1"), None, "another prompt version is stale");
        fs::write(&path, "not json").unwrap();
        assert_eq!(cache.get("a.sol", "h1"), None);
        assert_eq!(sha256_hex(b"abc").len(), 64);
    }

    fn entry(file: &str, pad: usize) -> String {
        let v = json!({
            "filePath": file, "fileHash": "h1", "promptVersion": PROMPT_VERSION,
            "pad": "x".repeat(pad), "context": "ctx",
        });
        v.to_string()
    }

    #[test]
    fn an_entry_is_for_its_own_file_and_read_capped() {
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join("one.json");
        let p = path.clone();
        // Every source path maps to the same entry here.
        let cache = ContextCache::new(d.path().to_owned(), move |_| Some(p.clone()));
        cache.put("a.sol", "h1", "m", "ctx").unwrap();
        assert_eq!(cache.get("a.sol", "h1").as_deref(), Some("ctx"));
        assert_eq!(cache.get("b.sol", "h1"), None, "another file's entry");
        fs::write(&path, entry("a.sol", 10)).unwrap();
        assert_eq!(cache.get("a.sol", "h1").as_deref(), Some("ctx"));
        fs::write(&path, entry("a.sol", MAX_ENTRY_BYTES as usize)).unwrap();
        assert_eq!(cache.get("a.sol", "h1"), None, "an entry over the cap is not read whole");
    }

    #[cfg(unix)]
    #[test]
    fn symbolic_links_in_the_cache_are_not_followed() {
        use std::os::unix::fs::symlink;
        let d = tempfile::tempdir().unwrap();
        let (dir, outside) = (d.path().join("context"), d.path().join("outside"));
        fs::create_dir_all(&outside).unwrap();
        let cache = {
            let dir = dir.clone();
            ContextCache::new(dir.clone(), move |f| Some(dir.join(format!("{f}.json"))))
        };
        // The entry itself a link to a valid entry elsewhere.
        fs::create_dir_all(&dir).unwrap();
        fs::write(outside.join("a.sol.json"), entry("a.sol", 0)).unwrap();
        symlink(outside.join("a.sol.json"), dir.join("a.sol.json")).unwrap();
        assert_eq!(cache.get("a.sol", "h1"), None);
        assert!(cache.put("a.sol", "h1", "m", "new").is_err());
        assert!(fs::read_to_string(outside.join("a.sol.json")).unwrap().contains("\"ctx\""));
        // A directory on the way a link.
        fs::create_dir_all(outside.join("src")).unwrap();
        fs::write(outside.join("src/b.sol.json"), entry("src/b.sol", 0)).unwrap();
        symlink(outside.join("src"), dir.join("src")).unwrap();
        assert_eq!(cache.get("src/b.sol", "h1"), None);
        assert!(cache.put("src/c.sol", "h1", "m", "x").is_err());
        assert!(!outside.join("src/c.sol.json").exists());
        // The cache directory itself a link.
        let linked = d.path().join("linked");
        symlink(&dir, &linked).unwrap();
        let l = linked.clone();
        let via = ContextCache::new(linked, move |f| Some(l.join(format!("{f}.json"))));
        assert!(via.put("d.sol", "h1", "m", "x").is_err());
    }
}
