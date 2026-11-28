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
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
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
    /// The exit status; `None` when the run died or was stopped at its
    /// time limit or for writing too much.
    pub status: Option<i32>,
    /// Its standard output, up to the most allowed.
    pub output: Vec<u8>,
}

/// Runs `executable argument` with `input` on its standard input, for at
/// most `time_limit`, and keeps what it writes to standard output, up to
/// `max_output` bytes; a run that writes more is stopped. `None` when it
/// could not be started. Its standard error is dropped: what a dying run
/// prints may quote the file it died on.
pub fn run(
    executable: &Path,
    argument: &str,
    input: Vec<u8>,
    time_limit: Duration,
    max_output: u64,
) -> Option<Outcome> {
    let mut child = Command::new(executable)
        .arg(argument)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let (Some(mut stdin), Some(stdout)) = (child.stdin.take(), child.stdout.take()) else {
        let _ = child.kill();
        let _ = child.wait();
        return None;
    };
    let writer = std::thread::spawn(move || stdin.write_all(&input));
    // Returning drops the pipe, so a run that writes on finds it closed.
    let over = Arc::new(AtomicBool::new(false));
    let reader = std::thread::spawn({
        let over = over.clone();
        move || {
            let mut output = Vec::new();
            let _ = stdout.take(max_output + 1).read_to_end(&mut output);
            over.store(output.len() as u64 > max_output, Ordering::Relaxed);
            output
        }
    });

    let deadline = Instant::now() + time_limit;
    let mut status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status.code(),
            Ok(None) if Instant::now() < deadline => {
                if over.load(Ordering::Relaxed) {
                    let _ = child.kill();
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
        }
    };
    let _ = writer.join();
    let mut output = reader.join().unwrap_or_default();
    if output.len() as u64 > max_output {
        output.truncate(max_output as usize);
        status = None;
    }
    Some(Outcome { status, output })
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
}
