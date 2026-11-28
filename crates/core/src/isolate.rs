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

/// Runs `executable argument` with `input` on its standard input and
/// returns its exit status and standard output. `None` when it could not
/// be started, died, ran past `time_limit` or wrote more than `max_output`
/// bytes. Its standard error is dropped: what a dying run prints may quote
/// the file it died on.
pub fn call(
    executable: &Path,
    argument: &str,
    input: Vec<u8>,
    time_limit: Duration,
    max_output: u64,
) -> Option<(i32, Vec<u8>)> {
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
    let reader = std::thread::spawn(move || {
        let mut output = Vec::new();
        let read = stdout.take(max_output + 1).read_to_end(&mut output);
        (read.is_ok() && output.len() as u64 <= max_output).then_some(output)
    });

    let deadline = Instant::now() + time_limit;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(5)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
        }
    };
    let _ = writer.join();
    let output = reader.join().ok().flatten();
    Some((status?.code()?, output?))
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
    }
}
