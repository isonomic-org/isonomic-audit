// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Temp file plus rename (port of R1's `atomic-file.ts`). A reader sees the
//! old file or the new one, never half of either.

use std::fs;
use std::io::{self, Write};
use std::path::Path;

fn temporary_path(file: &Path) -> std::path::PathBuf {
    let suffix: u64 = rand::random();
    let mut name = file.as_os_str().to_owned();
    name.push(format!(".tmp-{}-{suffix:x}", std::process::id()));
    name.into()
}

/// Writes `contents` to `file` atomically, creating parent directories.
/// `mode` sets Unix permissions on the new file.
pub fn atomic_write(file: &Path, contents: &[u8], mode: Option<u32>) -> io::Result<()> {
    if let Some(parent) = file.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let temp = temporary_path(file);
    let result = (|| {
        let mut f = fs::File::create(&temp)?;
        #[cfg(unix)]
        if let Some(mode) = mode {
            use std::os::unix::fs::PermissionsExt;
            f.set_permissions(fs::Permissions::from_mode(mode))?;
        }
        #[cfg(not(unix))]
        let _ = mode;
        f.write_all(contents)?;
        f.sync_all()?;
        drop(f);
        fs::rename(&temp, file)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn writes_and_leaves_no_temp_files() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("a/b/c.json");
        atomic_write(&file, b"one", None).unwrap();
        atomic_write(&file, b"two", Some(0o600)).unwrap();
        assert_eq!(fs::read_to_string(&file).unwrap(), "two");
        let names: Vec<_> = fs::read_dir(file.parent().unwrap()).unwrap().flatten().collect();
        assert_eq!(names.len(), 1);
    }
}
