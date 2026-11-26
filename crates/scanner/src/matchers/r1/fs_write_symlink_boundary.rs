// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/fs-write-symlink-boundary.ts`.

use crate::prelude::*;

pub struct FsWriteSymlinkBoundary;

impl Matcher for FsWriteSymlinkBoundary {
    fn slug(&self) -> &str {
        "fs-write-symlink-boundary"
    }

    fn description(&self) -> &str {
        "Filesystem write to dynamic path — verify symlink boundary check (realpath/canonical resolve)"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Noisy
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.{ts,tsx,js,jsx,mjs,cjs}"]
    }

    fn examples(&self) -> &[&str] {
        &[
            "fs.writeFile(`/tmp/uploads/${name}`, data, () => {});",
            "fs.mkdirSync(`/var/data/${userId}`);",
            "fs.createWriteStream(`/cache/${id}.bin`);",
            "fs.copyFileSync(`/tmp/${dest}`, src);",
            "fs.symlinkSync(target, `/links/${name}`);\nfs.symlinkSync(`/links/${name}`, target);",
            "fs.appendFileSync(`/logs/${name}.log`, line);",
            "fsp.writeFile(`/data/${id}.json`, JSON.stringify(payload));",
            "await fsp.copyFile(`/tmp/${dest}`, src);",
            "fs.writeFileSync(rootDir + \"/\" + name, data);",
            "fs.mkdirSync(baseDir + relative);",
            "fs.writeFileSync(path.join(uploadDir, req.body.name), buf);",
            "fs.writeFile(path.resolve(uploadDir, req.params.id), data, () => {});",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        // PORT-PENDING: statement const hasBoundaryHelper = HAS_BOUNDARY_H
        let _ = (content, file_path);
        Vec::new()
    }
}
