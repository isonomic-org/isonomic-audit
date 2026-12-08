// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The budget file (Isonomic change): one budget across commands, as
//! `--budget-file <path>` on `process` and `revalidate`.
//!
//! The first command to name the path creates the file from its own
//! limits: tokens, cost, and a deadline from its duration limit. Each
//! later command reads what is left (the lower of that and its own
//! limits), and every command adds what it spent when it ends. A command
//! given a file with nothing left stops before it starts.
//!
//! The file is JSON with a fixed set of keys; anything else in it is an
//! error, as is a file larger than [`MAX_BYTES`]. It is created whole or
//! not at all and rewritten atomically, with the update serialised by an
//! advisory lock on a file beside it (`<path>.lock`). The operating
//! system drops that lock when its holder exits, killed or not, so a
//! command that died while updating never blocks the next one. The lock
//! file itself stays.

use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use serde_json::{Map, Value, json};

use super::Budgets;

/// The format's version.
pub const VERSION: u64 = 1;
/// The most a budget file may hold.
pub const MAX_BYTES: u64 = 64 * 1024;

const KEYS: [&str; 7] =
    ["version", "maxTokens", "maxCostUsd", "deadlineMs", "requireUsage", "tokensUsed", "costUsd"];
const LOCK_TRIES: u32 = 200;
const LOCK_WAIT: Duration = Duration::from_millis(25);

#[derive(Debug, thiserror::Error)]
pub enum BudgetFileError {
    #[error("budget file {0}: {1}")]
    Io(PathBuf, io::Error),
    #[error("budget file {0}: {1}")]
    Invalid(PathBuf, String),
    #[error("budget file {0}: another command is still updating it")]
    Locked(PathBuf),
}

/// What the file holds.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Ledger {
    pub max_tokens: Option<u64>,
    pub max_cost_usd: Option<f64>,
    /// Milliseconds since the epoch, on the clock of the command that
    /// created the file.
    pub deadline_ms: Option<i64>,
    pub require_usage: bool,
    pub tokens_used: u64,
    pub cost_usd: f64,
}

impl Ledger {
    fn new(own: &Budgets, now_ms: i64) -> Self {
        let ms = |d: Duration| i64::try_from(d.as_millis()).unwrap_or(i64::MAX);
        Ledger {
            max_tokens: own.max_tokens,
            max_cost_usd: own.max_cost_usd,
            deadline_ms: own.max_duration.map(|d| now_ms.saturating_add(ms(d))),
            require_usage: own.require_usage,
            tokens_used: 0,
            cost_usd: 0.0,
        }
    }

    /// What a command starting at `now_ms` may still spend: what is left
    /// here, or its own limit where that is lower.
    pub fn remaining(&self, own: &Budgets, now_ms: i64) -> Budgets {
        let tokens = self.max_tokens.map(|m| m.saturating_sub(self.tokens_used));
        let cost = self.max_cost_usd.map(|m| (m - self.cost_usd).max(0.0));
        let time = self
            .deadline_ms
            .map(|d| Duration::from_millis(u64::try_from(d.saturating_sub(now_ms)).unwrap_or(0)));
        Budgets {
            max_tokens: lower(tokens, own.max_tokens, u64::min),
            max_cost_usd: lower(cost, own.max_cost_usd, f64::min),
            max_duration: lower(time, own.max_duration, Duration::min),
            require_usage: self.require_usage || own.require_usage,
        }
    }

    fn to_json(self) -> String {
        let v = json!({
            "version": VERSION,
            "maxTokens": self.max_tokens,
            "maxCostUsd": self.max_cost_usd,
            "deadlineMs": self.deadline_ms,
            "requireUsage": self.require_usage,
            "tokensUsed": self.tokens_used,
            "costUsd": self.cost_usd,
        });
        serde_json::to_string_pretty(&v).unwrap_or_default() + "\n"
    }

    /// Reads a ledger from the file's text.
    pub fn parse(text: &str) -> Result<Ledger, String> {
        let v: Value = serde_json::from_str(text).map_err(|e| format!("not JSON: {e}"))?;
        let Value::Object(m) = v else { return Err("not a JSON object".to_owned()) };
        if let Some(k) = m.keys().find(|k| !KEYS.contains(&k.as_str())) {
            let shown: String = k.chars().take(64).collect();
            return Err(format!("unknown key {shown:?}"));
        }
        match m.get("version").and_then(Value::as_u64) {
            Some(VERSION) => {}
            _ => return Err(format!("\"version\" must be {VERSION}")),
        }
        let ledger = Ledger {
            max_tokens: opt(&m, "maxTokens", Value::as_u64)?,
            max_cost_usd: opt(&m, "maxCostUsd", amount)?,
            deadline_ms: opt(&m, "deadlineMs", Value::as_i64)?,
            require_usage: opt(&m, "requireUsage", Value::as_bool)?.unwrap_or(false),
            tokens_used: opt(&m, "tokensUsed", Value::as_u64)?.unwrap_or(0),
            cost_usd: opt(&m, "costUsd", amount)?.unwrap_or(0.0),
        };
        Ok(ledger)
    }
}

fn lower<T>(a: Option<T>, b: Option<T>, min: impl Fn(T, T) -> T) -> Option<T> {
    match (a, b) {
        (Some(a), Some(b)) => Some(min(a, b)),
        (a, b) => a.or(b),
    }
}

/// A finite amount that is not negative.
fn amount(v: &Value) -> Option<f64> {
    v.as_f64().filter(|f| f.is_finite() && *f >= 0.0)
}

/// A key that is absent or null is `None`; present, it must read as `T`.
fn opt<T>(
    m: &Map<String, Value>,
    key: &str,
    read: impl Fn(&Value) -> Option<T>,
) -> Result<Option<T>, String> {
    match m.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => read(v).map(Some).ok_or_else(|| format!("\"{key}\" has an invalid value")),
    }
}

/// A budget file a command has opened.
#[derive(Debug)]
pub struct BudgetFile {
    path: PathBuf,
}

impl BudgetFile {
    /// Creates the file from `own` when it does not exist, else reads it.
    /// Returns the budgets this command runs under.
    pub fn open(
        path: &Path,
        own: &Budgets,
        now_ms: i64,
    ) -> Result<(BudgetFile, Budgets), BudgetFileError> {
        let file = BudgetFile { path: path.to_owned() };
        let fresh = Ledger::new(own, now_ms);
        let ledger = if file.create(&fresh)? { fresh } else { file.read()? };
        Ok((file, ledger.remaining(own, now_ms)))
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The file's content now.
    pub fn read(&self) -> Result<Ledger, BudgetFileError> {
        let io = |e| BudgetFileError::Io(self.path.clone(), e);
        let size = fs::metadata(&self.path).map_err(io)?.len();
        if size > MAX_BYTES {
            return Err(self.invalid(format!("{size} bytes, over the {MAX_BYTES} byte limit")));
        }
        let text = fs::read_to_string(&self.path).map_err(io)?;
        Ledger::parse(&text).map_err(|why| self.invalid(why))
    }

    /// Adds what a command spent and rewrites the file. Returns the
    /// ledger as written.
    pub fn spend(&self, tokens: u64, cost_usd: f64) -> Result<Ledger, BudgetFileError> {
        let _lock = self.lock()?;
        let mut ledger = self.read()?;
        ledger.tokens_used = ledger.tokens_used.saturating_add(tokens);
        if cost_usd.is_finite() && cost_usd > 0.0 {
            ledger.cost_usd += cost_usd;
        }
        isonomic_audit_core::atomic::atomic_write(&self.path, ledger.to_json().as_bytes(), None)
            .map_err(|e| BudgetFileError::Io(self.path.clone(), e))?;
        Ok(ledger)
    }

    fn invalid(&self, why: String) -> BudgetFileError {
        BudgetFileError::Invalid(self.path.clone(), why)
    }

    fn beside(&self, suffix: &str) -> PathBuf {
        let mut name = self.path.as_os_str().to_owned();
        name.push(suffix);
        PathBuf::from(name)
    }

    /// Writes the file whole if it does not exist yet. `false`: it does.
    fn create(&self, ledger: &Ledger) -> Result<bool, BudgetFileError> {
        let io = |e| BudgetFileError::Io(self.path.clone(), e);
        if let Some(dir) = self.path.parent().filter(|d| !d.as_os_str().is_empty()) {
            fs::create_dir_all(dir).map_err(io)?;
        }
        // Written beside the path and linked into place, so a reader never
        // sees a file half written and only one creator wins.
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let n = NEXT.fetch_add(1, Ordering::SeqCst);
        let temp = self.beside(&format!(".new.{}.{n}", std::process::id()));
        let written = (|| {
            let mut f = fs::File::create(&temp)?;
            f.write_all(ledger.to_json().as_bytes())?;
            f.sync_all()
        })();
        let linked = written.and_then(|()| fs::hard_link(&temp, &self.path));
        let _ = fs::remove_file(&temp);
        match linked {
            Ok(()) => Ok(true),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Ok(false),
            Err(_) if self.path.exists() => Ok(false),
            Err(e) => Err(io(e)),
        }
    }

    /// Holds the update lock until the returned file is dropped. Only a
    /// live holder blocks: whatever a dead one left is not a lock.
    fn lock(&self) -> Result<fs::File, BudgetFileError> {
        let io = |e| BudgetFileError::Io(self.path.clone(), e);
        let path = self.beside(".lock");
        let f = fs::OpenOptions::new().write(true).create(true).truncate(false).open(&path);
        let f = f.map_err(io)?;
        for _ in 0..LOCK_TRIES {
            match f.try_lock() {
                Ok(()) => return Ok(f),
                Err(fs::TryLockError::WouldBlock) => std::thread::sleep(LOCK_WAIT),
                Err(fs::TryLockError::Error(e)) => return Err(io(e)),
            }
        }
        Err(BudgetFileError::Locked(self.path.clone()))
    }
}
