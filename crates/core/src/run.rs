// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Run IDs, run metadata and process liveness (port of R1's `run.ts`).

use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::OnceLock;

use crate::clock::{Clock, iso_from_ms};
use crate::num::Num;
use crate::types::{ProcessorConfig, RunMeta, RunPhase, RunStats, RunType, ScannerConfig};

/// `<YYYYMMDDHHMMSS>-<16 hex>`, as `generate_run_id` makes them.
pub fn is_valid_run_id(id: &str) -> bool {
    let b = id.as_bytes();
    b.len() == 31
        && b[..14].iter().all(u8::is_ascii_digit)
        && b[14] == b'-'
        && b[15..].iter().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
}

/// A new run ID from the clock: UTC timestamp to the second, then 64
/// random bits in hex.
pub fn generate_run_id(clock: &dyn Clock) -> String {
    let iso = iso_from_ms(clock.now_ms());
    let ts: String = iso.chars().filter(char::is_ascii_digit).take(14).collect();
    format!("{ts}-{:016x}", clock.random_u64())
}

/// Default parallelism: every core but one, at least one.
pub fn default_concurrency() -> usize {
    std::thread::available_parallelism().map_or(1, |n| n.get()).saturating_sub(1).max(1)
}

/// This machine's name, read once.
pub fn hostname() -> String {
    static NAME: OnceLock<String> = OnceLock::new();
    NAME.get_or_init(|| {
        if let Ok(s) = std::fs::read_to_string("/proc/sys/kernel/hostname") {
            let s = s.trim();
            if !s.is_empty() {
                return s.to_owned();
            }
        }
        Command::new("hostname")
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
            .ok()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
            .unwrap_or_default()
    })
    .clone()
}

/// Whether a process with this id exists. Anything other than a clear
/// "no such process" counts as alive: a false reclaim clobbers findings, a
/// false "alive" only costs a retry later.
pub fn is_pid_alive(pid: u64) -> bool {
    if pid == 0 || pid > i32::MAX as u64 {
        return false;
    }
    if Path::new("/proc/self").exists() {
        return Path::new(&format!("/proc/{pid}")).exists();
    }
    // The shell's own `kill`, so that none found on the search path runs.
    match Command::new("/bin/sh")
        .args(["-c", "kill -0 \"$1\"", "sh", &pid.to_string()])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .output()
    {
        Ok(out) if out.status.success() => true,
        Ok(out) => {
            let err = String::from_utf8_lossy(&out.stderr).to_lowercase();
            !err.contains("no such process")
        }
        Err(_) => true,
    }
}

/// Parameters for [`create_run_meta`].
#[derive(Clone, Debug)]
pub struct NewRun<'a> {
    pub project_id: &'a str,
    pub root_path: &'a Path,
    pub kind: RunType,
    pub scanner_config: Option<ScannerConfig>,
    pub processor_config: Option<ProcessorConfig>,
    /// Use this ID instead of generating one. Must be a valid run ID.
    pub run_id: Option<String>,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[error("Invalid run ID: {0}")]
pub struct InvalidRunId(pub String);

/// A `running` run owned by this process on this host.
pub fn create_run_meta(clock: &dyn Clock, params: NewRun<'_>) -> Result<RunMeta, InvalidRunId> {
    if let Some(id) = &params.run_id
        && !is_valid_run_id(id)
    {
        return Err(InvalidRunId(id.clone()));
    }
    let run_id = params.run_id.unwrap_or_else(|| generate_run_id(clock));
    let root =
        std::path::absolute(params.root_path).unwrap_or_else(|_| params.root_path.to_owned());
    Ok(RunMeta {
        run_id,
        project_id: params.project_id.to_owned(),
        root_path: root.display().to_string(),
        created_at: iso_from_ms(clock.now_ms()),
        completed_at: None,
        kind: params.kind,
        phase: RunPhase::Running,
        pid: Some(Num::from(u64::from(std::process::id()))),
        hostname: Some(hostname()),
        scanner_config: params.scanner_config,
        processor_config: params.processor_config,
        stats: RunStats::default(),
        extra: Default::default(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::FixedClock;

    #[test]
    fn run_ids_have_the_r1_shape() {
        let clock = FixedClock::new(1_778_104_016_471);
        let id = generate_run_id(&clock);
        assert_eq!(id, "20260506214656-0000000000000001");
        assert!(is_valid_run_id(&id));
        assert!(!is_valid_run_id("20260502160808-9bbd"));
        assert!(!is_valid_run_id("../escape"));
    }

    #[test]
    fn real_run_ids_are_unique() {
        let clock = crate::clock::SystemClock;
        let ids: std::collections::HashSet<_> = (0..20).map(|_| generate_run_id(&clock)).collect();
        assert_eq!(ids.len(), 20);
    }

    #[test]
    fn supplied_ids_are_used_or_refused() {
        let clock = FixedClock::new(0);
        let base = |id: &str| NewRun {
            project_id: "p",
            root_path: Path::new("/tmp"),
            kind: RunType::Process,
            scanner_config: None,
            processor_config: None,
            run_id: Some(id.to_owned()),
        };
        let ok = create_run_meta(&clock, base("20261122000000-0123456789abcdef")).unwrap();
        assert_eq!(ok.run_id, "20261122000000-0123456789abcdef");
        assert!(create_run_meta(&clock, base("../escape")).is_err());
    }

    #[test]
    fn captures_pid_and_hostname() {
        let clock = FixedClock::new(0);
        let meta = create_run_meta(
            &clock,
            NewRun {
                project_id: "test-project",
                root_path: Path::new("/tmp/test"),
                kind: RunType::Scan,
                scanner_config: Some(ScannerConfig {
                    matcher_slugs: vec!["xss".into(), "rce".into()],
                    ..Default::default()
                }),
                processor_config: None,
                run_id: None,
            },
        )
        .unwrap();
        assert_eq!(meta.phase, RunPhase::Running);
        assert_eq!(meta.pid.and_then(Num::as_u64), Some(u64::from(std::process::id())));
        assert_eq!(meta.hostname.as_deref(), Some(hostname().as_str()));
        assert_eq!(meta.stats, RunStats::default());
    }

    #[test]
    fn pid_liveness() {
        assert!(is_pid_alive(u64::from(std::process::id())));
        assert!(!is_pid_alive(0x7fff_ffff));
    }
}
