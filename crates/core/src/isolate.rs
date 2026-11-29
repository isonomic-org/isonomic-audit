// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! What the analyzers need to read a repository they do not trust
//! (Isonomic addition, spec 5.10): reads that stay inside the scanned
//! directory and within a size, and a way to run one piece of analysis in
//! a process of its own, so that a file written to exhaust the stack or
//! the clock of whatever parses it costs that run and not the scan. The
//! run's memory is not limited here: what bounds it is the size of the
//! files the caller lets it read.

use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

/// A regular file's bytes, if there are at most `cap` of them.
pub fn read_capped(path: &Path, cap: u64) -> io::Result<Vec<u8>> {
    let meta = std::fs::metadata(path)?;
    if !meta.is_file() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "not a regular file"));
    }
    let mut bytes = Vec::new();
    // The length can change after a check of it; the cap holds regardless.
    std::fs::File::open(path)?.take(cap + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > cap {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "file too large"));
    }
    Ok(bytes)
}

/// `path` with its symbolic links followed, if that is under `root`, which
/// must be canonical.
pub fn inside(root: &Path, path: &Path) -> io::Result<PathBuf> {
    let canonical = path.canonicalize()?;
    if !canonical.starts_with(root) {
        return Err(io::Error::new(io::ErrorKind::NotFound, "outside the scanned directory"));
    }
    Ok(canonical)
}

/// [`read_capped`] of a file that is [`inside`] `root`.
pub fn read_inside(root: &Path, path: &Path, cap: u64) -> io::Result<Vec<u8>> {
    read_capped(&inside(root, path)?, cap)
}

/// How a run ended, and what it wrote before it did.
#[derive(Debug, PartialEq)]
pub struct Outcome {
    /// The exit status; `None` when the run died, was stopped at its
    /// time limit or for writing too much, or left its output held open.
    pub status: Option<i32>,
    /// Its standard output, up to the most allowed.
    pub output: Vec<u8>,
}

/// How long the output may stay open once a run has ended before what
/// holds it is stopped, and again before it is given up on.
const GRACE: Duration = Duration::from_millis(200);

/// Runs `executable argument` with `input` on its standard input, for at
/// most `time_limit`, and keeps what it writes to standard output, up to
/// `max_output` bytes; a run that writes more is stopped. `None` when it
/// could not be started. Its standard error is dropped: what a dying run
/// prints may quote the file it died on.
///
/// On Unix the run has a process group of its own, and a process it
/// started that still holds the output when it ends is stopped with that
/// group. One that left the group and holds the output past [`GRACE`] is
/// left to itself, and the run returns what was written by then, with no
/// status. A process the run starts calls [`watch`].
pub fn run(
    executable: &Path,
    argument: &str,
    input: Vec<u8>,
    time_limit: Duration,
    max_output: u64,
) -> Option<Outcome> {
    let mut command = Command::new(executable);
    command.arg(argument).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null());
    #[cfg(unix)]
    std::os::unix::process::CommandExt::process_group(&mut command, 0);
    let mut child = command.spawn().ok()?;
    let group = child.id();
    let (Some(mut stdin), Some(stdout)) = (child.stdin.take(), child.stdout.take()) else {
        stop_group(group);
        let _ = child.kill();
        let _ = child.wait();
        return None;
    };
    // Neither thread is waited for past the run: a process the run
    // started can hold either pipe open.
    std::thread::spawn(move || stdin.write_all(&input));
    let over = Arc::new(AtomicBool::new(false));
    let output = Arc::new(Mutex::new(Vec::new()));
    let (done, finished) = mpsc::channel::<()>();
    std::thread::spawn({
        let (over, output) = (over.clone(), output.clone());
        move || {
            // Returning drops the pipe, so a run that writes on finds it
            // closed.
            let mut stdout = stdout.take(max_output + 1);
            let mut buffer = vec![0; 64 * 1024];
            loop {
                match stdout.read(&mut buffer) {
                    Ok(0) => break,
                    Ok(n) => {
                        let mut output = output.lock().unwrap_or_else(|e| e.into_inner());
                        output.extend_from_slice(&buffer[..n]);
                        if output.len() as u64 > max_output {
                            over.store(true, Ordering::Relaxed);
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    Err(_) => break,
                }
            }
            let _ = done.send(());
        }
    });

    let deadline = Instant::now() + time_limit;
    let mut status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status.code(),
            Ok(None) if Instant::now() < deadline => {
                if over.load(Ordering::Relaxed) {
                    stop_group(group);
                    let _ = child.kill();
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            _ => {
                stop_group(group);
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
        }
    };
    // The output ends when the last process holding it does. Output
    // given up on may stop part way through, so the run did not end well.
    if finished.recv_timeout(GRACE).is_err() {
        stop_group(group);
        if finished.recv_timeout(GRACE).is_err() {
            status = None;
        }
    }
    let mut output = std::mem::take(&mut *output.lock().unwrap_or_else(|e| e.into_inner()));
    if output.len() as u64 > max_output {
        output.truncate(max_output as usize);
        status = None;
    }
    Some(Outcome { status, output })
}

/// Stops every process left in the run's group, which is named by the
/// run's own process id. The workspace makes no system call of its own,
/// so this asks the shell's `kill`, by the shell's absolute path, so that
/// no `kill` found on the search path runs in its place.
#[cfg(unix)]
fn stop_group(group: u32) {
    let _ = Command::new("/bin/sh")
        .args(["-c", "kill -s KILL -- \"-$1\"", "sh", &group.to_string()])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

/// Elsewhere a run is one process, stopped as one.
#[cfg(not(unix))]
fn stop_group(_: u32) {}

/// What a process [`run`] starts ends itself for, and the exit status it
/// ends with for each. In a group of its own it does not see an
/// interrupt meant for the scan, and nothing else would stop it once the
/// scan is gone.
#[derive(Clone, Copy, Debug)]
pub struct Watch {
    /// The process that started it is gone: on Unix, its parent changed.
    pub orphaned: i32,
    /// It has run this long.
    pub time_limit: Option<(Duration, i32)>,
    /// It holds more than the limit [`watch`] returns, on Linux.
    pub over_memory: i32,
}

/// Starts a thread that checks every 10 ms and ends this process as
/// `what` says. The memory limit is in resident bytes, 0 (where it
/// starts) for none; a process can pass it by what it allocates between
/// two checks. The parent is the one this process has when it calls
/// this, so it is called first thing.
pub fn watch(what: Watch) -> Arc<AtomicU64> {
    let limit = Arc::new(AtomicU64::new(0));
    let deadline = what.time_limit.map(|(time, status)| (Instant::now() + time, status));
    #[cfg(unix)]
    let parent = std::os::unix::process::parent_id();
    let watched = limit.clone();
    std::thread::spawn(move || {
        loop {
            #[cfg(unix)]
            if std::os::unix::process::parent_id() != parent {
                std::process::exit(what.orphaned);
            }
            if let Some((deadline, status)) = deadline
                && Instant::now() >= deadline
            {
                std::process::exit(status);
            }
            if over_memory(watched.load(Ordering::Relaxed)) {
                std::process::exit(what.over_memory);
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    });
    limit
}

/// Whether this process holds more than `limit` bytes resident; never
/// for 0, nor where that cannot be read.
pub fn over_memory(limit: u64) -> bool {
    limit > 0 && resident().is_some_and(|bytes| bytes > limit)
}

/// The bytes this process holds resident, on Linux.
pub fn resident() -> Option<u64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    let kib = status.lines().find_map(|line| line.strip_prefix("VmRSS:"))?;
    let kib: u64 = kib.trim().strip_suffix("kB")?.trim().parse().ok()?;
    Some(kib * 1024)
}

/// [`run`], for a caller that wants the output of a run that ended well
/// and nothing otherwise: its exit status and standard output. `None` when
/// it could not be started, died, ran past `time_limit` or wrote more than
/// `max_output` bytes.
pub fn call(
    executable: &Path,
    argument: &str,
    input: Vec<u8>,
    time_limit: Duration,
    max_output: u64,
) -> Option<(i32, Vec<u8>)> {
    let outcome = run(executable, argument, input, time_limit, max_output)?;
    Some((outcome.status?, outcome.output))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_are_capped_and_confined() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path().canonicalize().unwrap();
        std::fs::create_dir(root.join("in")).unwrap();
        std::fs::write(root.join("in/a"), b"12345").unwrap();
        std::fs::write(root.join("out"), b"x").unwrap();
        let scanned = root.join("in");
        assert_eq!(read_inside(&scanned, &scanned.join("a"), 5).unwrap(), b"12345");
        assert!(read_inside(&scanned, &scanned.join("a"), 4).is_err());
        assert!(read_inside(&scanned, &scanned.join("../out"), 5).is_err());
        assert!(read_inside(&scanned, &scanned, 5).is_err());
        assert!(read_inside(&scanned, &scanned.join("missing"), 5).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn a_call_returns_output_and_status_or_nothing() {
        let sh = Path::new("/bin/sh");
        let stdin = |script: &str, limit: u64, max: u64| {
            call(sh, "-s", script.as_bytes().to_vec(), Duration::from_millis(limit), max)
        };
        assert_eq!(stdin("printf hi; exit 3", 5000, 10), Some((3, b"hi".to_vec())));
        assert_eq!(stdin("printf 12345678901", 5000, 10), None);
        assert_eq!(stdin("sleep 5", 100, 10), None);
        assert_eq!(stdin("kill -9 $$", 5000, 10), None);
        assert_eq!(
            call(Path::new("/nonexistent"), "x", Vec::new(), Duration::from_secs(1), 1),
            None
        );
        // What a run wrote before it was stopped is kept.
        let partial = |script: &str, limit: u64, max: u64| {
            run(sh, "-s", script.as_bytes().to_vec(), Duration::from_millis(limit), max).unwrap()
        };
        assert_eq!(
            partial("printf one; sleep 5", 300, 10),
            Outcome { status: None, output: b"one".to_vec() }
        );
        let started = Instant::now();
        assert_eq!(
            partial("while :; do printf 1234567; done", 5000, 10),
            Outcome { status: None, output: b"1234567123".to_vec() }
        );
        assert!(started.elapsed() < Duration::from_secs(4), "stopped when it wrote too much");
    }

    #[cfg(unix)]
    #[test]
    fn a_process_the_run_started_does_not_keep_it_open() {
        let sh = Path::new("/bin/sh");
        let partial = |script: &str, limit: u64| {
            let started = Instant::now();
            let outcome =
                run(sh, "-s", script.as_bytes().to_vec(), Duration::from_millis(limit), 10)
                    .unwrap();
            assert!(
                started.elapsed() < Duration::from_secs(5),
                "{script}: {:?}",
                started.elapsed()
            );
            outcome
        };
        // It ends, and leaves one behind that holds the output.
        assert_eq!(
            partial("printf one; sleep 30 & exit 3", 20_000),
            Outcome { status: Some(3), output: b"one".to_vec() }
        );
        // It is stopped at its time limit while one it started waits.
        assert_eq!(
            partial("printf one; sleep 30 & wait", 300),
            Outcome { status: None, output: b"one".to_vec() }
        );
        // One that left the group is given up on, and the run did not end
        // well, so a caller does not take what it wrote for all of it.
        if Path::new("/usr/bin/setsid").exists() || Path::new("/bin/setsid").exists() {
            assert_eq!(
                partial("printf one; setsid sleep 3 & exit 0", 20_000),
                Outcome { status: None, output: b"one".to_vec() }
            );
            let script = b"printf one; setsid sleep 3 & exit 0".to_vec();
            assert_eq!(call(sh, "-s", script, Duration::from_secs(20), 10), None);
        }
    }
}
