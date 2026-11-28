// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Git tools: `git_log`, `git_show`, `git_blame`.
//!
//! Git runs as a subprocess with a fixed argument list (spec 5.4): a
//! cleared environment, no system or global config, no pager, hooks
//! pointed at the null device, no external diff or textconv, no
//! fsmonitor, every transport protocol disallowed, no repository embedded
//! in the checkout, and blame read from the commit so no filter runs. Paths are jailed and
//! passed as literal pathspecs; revisions are checked against a narrow
//! pattern. Output is read up to the cap and the process is killed at the
//! timeout.

use std::ffi::OsString;
use std::io::Read as _;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::LazyLock;
use std::time::{Duration, Instant};

use regex::Regex;
use serde::Deserialize;

use super::ToolBox;
use super::cap::clip;

#[cfg(windows)]
const NULL_DEVICE: &str = "NUL";
#[cfg(not(windows))]
const NULL_DEVICE: &str = "/dev/null";

/// Longest line range `git_blame` accepts.
const MAX_BLAME_LINES: u64 = 500;

static REV: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z0-9][A-Za-z0-9._/@{}~^-]{0,99}$").expect("static regex"));

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Log {
    path: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Show {
    rev: String,
    path: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Blame {
    path: String,
    start: u64,
    end: u64,
}

pub(super) fn log(tb: &ToolBox, a: Log) -> Result<String, String> {
    let (rel, _) = tb.resolve(&a.path)?;
    let n = tb.caps.log_commits.to_string();
    let out = run(
        tb,
        &[
            "log",
            "--no-color",
            "--no-ext-diff",
            "--no-show-signature",
            "--date=short",
            "--format=%h %ad %an%x09%s",
            "-n",
            &n,
            "--",
            &literal(&rel),
        ],
    )?;
    Ok(if out.trim().is_empty() { "no commits touch this path".to_owned() } else { out })
}

pub(super) fn show(tb: &ToolBox, a: Show) -> Result<String, String> {
    let rev = check_rev(&a.rev)?;
    let (rel, _) = tb.resolve(&a.path)?;
    if rel.is_empty() {
        return Err("git_show needs a file path".to_owned());
    }
    let object = format!("{rev}:./{rel}");
    run(tb, &["show", "--no-color", "--no-ext-diff", "--no-textconv", &object])
}

pub(super) fn blame(tb: &ToolBox, a: Blame) -> Result<String, String> {
    let (rel, _) = tb.resolve(&a.path)?;
    if a.start == 0 || a.end < a.start {
        return Err(format!("invalid range: start {}, end {}", a.start, a.end));
    }
    if a.end - a.start >= MAX_BLAME_LINES {
        return Err(format!("range is longer than {MAX_BLAME_LINES} lines"));
    }
    let range = format!("{},{}", a.start, a.end);
    // Blame the commit, never the working tree: reading the working file
    // would run it through any clean filter the repository configures.
    run(tb, &["blame", "--no-textconv", "--date=short", "-L", &range, "HEAD", "--", &rel])
}

/// R1's per-file "Recent git history" for the revalidation prompt:
/// `git log --oneline --since="3 months ago" -n 10` on one path, through
/// the same hardened runner. `None` when the path is refused, git fails,
/// or there is no history.
pub(super) fn recent_history(tb: &ToolBox, path: &str) -> Option<String> {
    let (rel, _) = tb.resolve(path).ok()?;
    let out =
        run(tb, &["log", "--oneline", "--since=3 months ago", "-n", "10", "--", &literal(&rel)])
            .ok()?;
    let t = out.trim();
    (!t.is_empty()).then(|| t.to_owned())
}

fn check_rev(rev: &str) -> Result<&str, String> {
    if REV.is_match(rev) && !rev.contains("..") {
        Ok(rev)
    } else {
        Err(format!("invalid revision: {}", clip(rev, 100)))
    }
}

fn literal(rel: &str) -> String {
    format!(":(literal){}", if rel.is_empty() { "." } else { rel })
}

/// The fixed prefix every git call starts with.
fn base_args(root: &Path) -> Vec<OsString> {
    let mut v: Vec<OsString> = vec!["-C".into(), root.as_os_str().to_owned()];
    v.push("--no-pager".into());
    for kv in [
        format!("core.hooksPath={NULL_DEVICE}"),
        "core.fsmonitor=false".to_owned(),
        "core.pager=cat".to_owned(),
        "diff.external=".to_owned(),
        "log.showSignature=false".to_owned(),
        "protocol.allow=never".to_owned(),
        "core.untrackedCache=false".to_owned(),
        "color.ui=never".to_owned(),
        // A directory inside the checkout that merely looks like a
        // repository (HEAD, config, objects, refs) is never used: its
        // config would be the checkout's to write.
        "safe.bareRepository=explicit".to_owned(),
    ] {
        v.push("-c".into());
        v.push(kv.into());
    }
    v
}

fn run(tb: &ToolBox, args: &[&str]) -> Result<String, String> {
    let limit = (tb.caps.max_bytes as u64).saturating_mul(2);
    hardened(tb.root(), args, tb.caps.git_timeout, limit)
}

/// Runs git in `root` with the fixed hardened prefix and environment above,
/// reading at most `limit` bytes of output and killing it at `timeout`.
/// For callers outside the agent (enrich) that read an untrusted checkout.
pub fn hardened(
    root: &Path,
    args: &[&str],
    timeout: Duration,
    limit: u64,
) -> Result<String, String> {
    let mut cmd = Command::new("git");
    cmd.args(base_args(root))
        .args(args)
        .env_clear()
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", NULL_DEVICE)
        .env("GIT_ATTR_NOSYSTEM", "1")
        // A repository config can re-allow a transport and name a promisor
        // remote that is a command; a missing object would then run it.
        .env("GIT_NO_LAZY_FETCH", "1")
        .env("GIT_ALLOW_PROTOCOL", "")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(path) = std::env::var_os("PATH") {
        cmd.env("PATH", path);
    }
    let mut child = cmd.spawn().map_err(|_| "git is not available".to_owned())?;
    let mut stdout = child.stdout.take().expect("piped");
    let mut stderr = child.stderr.take().expect("piped");
    let out = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = (&mut stdout).take(limit).read_to_end(&mut buf);
        buf
    });
    let err = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = (&mut stderr).take(4096).read_to_end(&mut buf);
        buf
    });
    let started = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break Some(s),
            Ok(None) if started.elapsed() >= timeout => {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
            Ok(None) => std::thread::sleep(std::time::Duration::from_millis(5)),
            Err(_) => break None,
        }
    };
    let out = out.join().unwrap_or_default();
    let err = err.join().unwrap_or_default();
    match status {
        None => Err("git timed out".to_owned()),
        Some(s) if s.success() => Ok(String::from_utf8_lossy(&out).into_owned()),
        // Output was cut at the limit and git died writing the rest.
        Some(_) if out.len() as u64 >= limit => Ok(String::from_utf8_lossy(&out).into_owned()),
        Some(_) => {
            let msg = String::from_utf8_lossy(&err);
            let first = msg.lines().next().unwrap_or("git failed");
            Err(clip(first.trim_start_matches("fatal: "), 300))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rev_table() {
        for ok in ["HEAD", "HEAD~1", "main", "a1b2c3d", "origin/main", "v1.2.3", "HEAD^2"] {
            assert!(check_rev(ok).is_ok(), "{ok}");
        }
        for bad in ["", "-p", "--output=x", "a..b", "HEAD:x", "a b", "$(x)", "\\x", ".hidden"] {
            assert!(check_rev(bad).is_err(), "{bad}");
        }
        assert!(check_rev(&"a".repeat(101)).is_err());
    }
}
