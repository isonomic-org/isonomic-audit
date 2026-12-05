// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The advisory snapshot a release ships: a directory written by
//! `xtask/advisories/snapshot.py` from the crate advisory database and the
//! open vulnerability data, at the commit and on the date its manifest
//! records. Every file is listed in `manifest.json` with its SHA-256, and a
//! release binary is built with the SHA-256 of that manifest, so it reads
//! that snapshot and no other. A snapshot that is missing, incomplete, has
//! a file its manifest does not list or one whose hash differs, or a
//! manifest other than the pinned one is rejected whole. Nothing is
//! fetched. See docs/supply-chain.md.

use std::fmt;
use std::io::Read;
use std::path::{Component, Path, PathBuf};

use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::advisory::Database;
use crate::database::{add_crate_advisory, add_open};

/// Names the snapshot directory. The operator's, never the scanned
/// repository's. Without it, the directory of this name beside the
/// executable is used when there is one.
pub const SNAPSHOT_ENV: &str = "ISONOMIC_AUDIT_ADVISORY_SNAPSHOT";
/// The snapshot's directory in a release archive, beside the executable.
pub const SNAPSHOT_DIR: &str = "advisory-snapshot";
/// The manifest's name, at the top of the snapshot.
pub const MANIFEST: &str = "manifest.json";
/// The crate advisory database's files, under the snapshot.
pub const CRATE_DIR: &str = "crate-db";
/// The open data's files, under the snapshot.
pub const OPEN_DIR: &str = "open-db";
/// The manifest format this version reads.
pub const FORMAT: u64 = 1;
/// The SHA-256 of the manifest a release binary was built with.
pub const PINNED: Option<&str> = option_env!("ISONOMIC_AUDIT_SNAPSHOT_SHA256");

/// The largest manifest read.
pub const MAX_MANIFEST_BYTES: u64 = 128 * 1024 * 1024;
/// The largest advisory file read; the script skips larger ones.
pub const MAX_FILE_BYTES: u64 = 1024 * 1024;
/// How deep the snapshot directory may go.
const MAX_DEPTH: usize = 8;

/// Why a snapshot was rejected.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SnapshotError {
    /// No manifest at the path, or nothing there at all.
    Missing(PathBuf),
    /// The manifest is not one this version reads.
    Manifest(String),
    /// The manifest is not the one the binary was built with.
    Pin { expected: String, found: String },
    /// A listed file is absent, unreadable or not as listed.
    File { path: String, why: String },
    /// Something in the directory the manifest does not list.
    Unlisted(String),
}

impl fmt::Display for SnapshotError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SnapshotError::Missing(dir) => {
                write!(f, "no advisory snapshot at {} (no {MANIFEST})", dir.display())
            }
            SnapshotError::Manifest(why) => write!(f, "the snapshot's {MANIFEST} {why}"),
            SnapshotError::Pin { expected, found } => write!(
                f,
                "the snapshot's {MANIFEST} has SHA-256 {found}, not {expected}, the one this \
                 build was released with"
            ),
            SnapshotError::File { path, why } => write!(f, "snapshot file {path}: {why}"),
            SnapshotError::Unlisted(path) => {
                write!(f, "{path} is in the snapshot directory but not in its {MANIFEST}")
            }
        }
    }
}

impl std::error::Error for SnapshotError {}

/// A snapshot that passed every check, with its advisories read from the
/// bytes that were checked.
#[derive(Clone, Debug)]
pub struct Snapshot {
    pub dir: PathBuf,
    /// The SHA-256 of the manifest: the snapshot's identity.
    pub sha256: String,
    /// When the snapshot was taken, as the manifest says.
    pub created: String,
    /// The crate database's commit and its date.
    pub crate_commit: String,
    pub crate_date: String,
    pub database: Database,
    /// The text of each crate database file, as checked, in the order the
    /// manifest lists them: for readers of that form, so that nothing is
    /// read from the directory again after the checks.
    pub crate_files: Vec<String>,
}

impl Snapshot {
    /// One line for the notes.
    pub fn describe(&self) -> String {
        let short = |s: &str| s.chars().take(12).collect::<String>();
        format!(
            "advisory snapshot {} taken {} (crate database at {} of {})",
            short(&self.sha256),
            self.created,
            short(&self.crate_commit),
            self.crate_date
        )
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The SHA-256 of `bytes`, in lowercase hex.
pub fn sha256(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}

/// A regular file, not a link, read up to `cap` bytes.
fn read_file(path: &Path, cap: u64) -> std::io::Result<Vec<u8>> {
    let meta = std::fs::symlink_metadata(path)?;
    if !meta.is_file() {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, "not a regular file"));
    }
    let mut bytes = Vec::new();
    std::fs::File::open(path)?.take(cap + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > cap {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "file too large"));
    }
    Ok(bytes)
}

/// Whether a listed name is one the script writes: a relative path of
/// plain parts, a `.md` file under `crate-db/crates/` or a `.json` file
/// under `open-db/`.
fn listed_name_ok(name: &str) -> bool {
    let path = Path::new(name);
    let plain = path.components().all(|c| matches!(c, Component::Normal(_)))
        && !name.contains('\\')
        && path.components().count() <= MAX_DEPTH;
    plain
        && ((name.starts_with("crate-db/crates/") && name.ends_with(".md"))
            || (name.starts_with("open-db/") && name.ends_with(".json")))
}

fn is_sha256(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Every file under `dir`, relative and with `/` between parts. A link,
/// a special file or a tree too deep is an error.
fn walk(dir: &Path, rel: &str, depth: usize, out: &mut Vec<String>) -> Result<(), SnapshotError> {
    let err =
        |path: &str, why: &str| SnapshotError::File { path: path.to_owned(), why: why.into() };
    if depth > MAX_DEPTH {
        return Err(err(rel, "the snapshot directory is nested too deep"));
    }
    let entries = std::fs::read_dir(dir).map_err(|e| err(rel, &e.to_string()))?;
    for entry in entries {
        let entry = entry.map_err(|e| err(rel, &e.to_string()))?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            return Err(SnapshotError::Unlisted(format!("{rel}{}", name.to_string_lossy())));
        };
        let path = format!("{rel}{name}");
        let meta =
            std::fs::symlink_metadata(entry.path()).map_err(|e| err(&path, &e.to_string()))?;
        if meta.is_dir() {
            walk(&entry.path(), &format!("{path}/"), depth + 1, out)?;
        } else if meta.is_file() {
            out.push(path);
        } else {
            return Err(err(&path, "is a link or a special file, not a regular file"));
        }
    }
    Ok(())
}

/// Checks the snapshot at `dir` and reads its advisories. With `pin`, the
/// manifest's SHA-256 must be that one.
pub fn load(dir: &Path, pin: Option<&str>) -> Result<Snapshot, SnapshotError> {
    let manifest_path = dir.join(MANIFEST);
    let bytes = match read_file(&manifest_path, MAX_MANIFEST_BYTES) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(SnapshotError::Missing(dir.to_owned()));
        }
        Err(e) => return Err(SnapshotError::Manifest(format!("could not be read: {e}"))),
    };
    let found = sha256(&bytes);
    if let Some(expected) = pin
        && !expected.trim().eq_ignore_ascii_case(&found)
    {
        return Err(SnapshotError::Pin { expected: expected.trim().to_owned(), found });
    }
    let bad = |why: &str| SnapshotError::Manifest(why.to_owned());
    let manifest: Value =
        serde_json::from_slice(&bytes).map_err(|e| bad(&format!("is not JSON: {e}")))?;
    if manifest.get("format").and_then(Value::as_u64) != Some(FORMAT) {
        return Err(bad(&format!("is not of format {FORMAT}")));
    }
    let text = |value: Option<&Value>| value.and_then(Value::as_str).unwrap_or_default().to_owned();
    let crate_source = manifest.get("sources").and_then(|s| s.get(CRATE_DIR));
    let crate_commit = text(crate_source.and_then(|s| s.get("commit")));
    if crate_commit.is_empty() {
        return Err(bad("names no commit for the crate database"));
    }
    let Some(files) = manifest.get("files").and_then(Value::as_object) else {
        return Err(bad("lists no files"));
    };

    let mut present = Vec::new();
    walk(dir, "", 0, &mut present)?;
    present.sort();
    if let Some(extra) = present.iter().find(|p| *p != MANIFEST && !files.contains_key(p.as_str()))
    {
        return Err(SnapshotError::Unlisted(extra.clone()));
    }

    let mut database = Database::default();
    let mut crate_files = Vec::new();
    for (name, hash) in files {
        let file_err = |why: &str| SnapshotError::File { path: name.clone(), why: why.to_owned() };
        let Some(hash) = hash.as_str().filter(|h| is_sha256(h)) else {
            return Err(file_err("has no SHA-256 in the manifest"));
        };
        if !listed_name_ok(name) {
            return Err(file_err("is not a name the snapshot holds"));
        }
        let bytes = read_file(&dir.join(name), MAX_FILE_BYTES).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                file_err("is listed in the manifest but missing")
            } else {
                file_err(&format!("could not be read: {e}"))
            }
        })?;
        if sha256(&bytes) != hash {
            return Err(file_err("does not match its SHA-256 in the manifest"));
        }
        // Checked bytes that are not advisories are left out, as in a
        // directory of either form.
        let Ok(text) = String::from_utf8(bytes) else { continue };
        if name.starts_with(CRATE_DIR) {
            add_crate_advisory(&mut database, &text);
            crate_files.push(text);
        } else if let Ok(value) = serde_json::from_str::<Value>(&text) {
            add_open(&mut database, &value);
        }
    }

    Ok(Snapshot {
        dir: dir.to_owned(),
        sha256: found,
        created: text(manifest.get("created")),
        crate_commit,
        crate_date: text(crate_source.and_then(|s| s.get("date"))),
        database,
        crate_files,
    })
}

/// Which snapshot a scan reads: the directory `named` (from
/// [`SNAPSHOT_ENV`]), else [`SNAPSHOT_DIR`] beside the executable when it
/// is there. With a `pin` (a release build) one is required; without one
/// and with none in place there is no snapshot, and the operator's
/// directories are read instead.
pub fn resolve(
    named: Option<PathBuf>,
    exe_dir: Option<&Path>,
    pin: Option<&str>,
) -> Result<Option<Snapshot>, SnapshotError> {
    let beside = exe_dir.map(|d| d.join(SNAPSHOT_DIR));
    let dir = match (named, beside) {
        (Some(dir), _) => dir,
        (None, Some(dir)) if dir.exists() || pin.is_some() => dir,
        (None, Some(_)) | (None, None) if pin.is_none() => return Ok(None),
        (None, _) => return Err(SnapshotError::Missing(PathBuf::from(SNAPSHOT_DIR))),
    };
    load(&dir, pin).map(Some)
}

/// [`resolve`] from the environment and this executable, with [`PINNED`].
pub fn from_env() -> Result<Option<Snapshot>, SnapshotError> {
    let exe = std::env::current_exe().ok();
    let exe_dir = exe.as_deref().and_then(Path::parent);
    resolve(std::env::var_os(SNAPSHOT_ENV).map(PathBuf::from), exe_dir, PINNED)
}
