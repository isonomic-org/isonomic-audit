// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Snapshots under `tests/fixtures/maturity/`, split at line ends into
//! parts of at most [`PART_BYTES`] so every file stays under the size
//! limit: `<name>.txt`, then `<name>.2.txt` and on. Set
//! `ISONOMIC_UPDATE_SNAPSHOTS=1` to rewrite them.

use std::fs;
use std::path::PathBuf;

const PART_BYTES: usize = 16 * 1024;

fn dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/maturity")
}

fn path(name: &str, i: usize) -> PathBuf {
    dir().join(if i == 0 { format!("{name}.txt") } else { format!("{name}.{}.txt", i + 1) })
}

fn parts(text: &str) -> Vec<String> {
    let mut out = vec![String::new()];
    for line in text.split_inclusive('\n') {
        if out.last().unwrap().len() + line.len() > PART_BYTES {
            out.push(String::new());
        }
        out.last_mut().unwrap().push_str(line);
    }
    out
}

pub fn check(name: &str, got: &str) {
    let want = parts(got);
    if std::env::var_os("ISONOMIC_UPDATE_SNAPSHOTS").is_some() {
        fs::create_dir_all(dir()).unwrap();
        for (i, p) in want.iter().enumerate() {
            fs::write(path(name, i), p).unwrap();
        }
        let mut i = want.len();
        while fs::remove_file(path(name, i)).is_ok() {
            i += 1;
        }
        return;
    }
    let mut have = String::new();
    let mut i = 0;
    while let Ok(p) = fs::read_to_string(path(name, i)) {
        have.push_str(&p);
        i += 1;
    }
    assert!(i > 0, "{}: no snapshot (set ISONOMIC_UPDATE_SNAPSHOTS=1)", path(name, 0).display());
    assert_eq!(got, have, "{name} changed");
    assert_eq!(i, want.len(), "{name}: the parts are not split as they would be");
}
