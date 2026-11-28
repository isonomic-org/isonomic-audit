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
        if jre!(r"\.(test|spec)\.(ts|tsx|js|jsx|mjs|cjs)$").is_match(file_path)
            || jre!(r"\.d\.ts$").is_match(file_path)
        {
            return Vec::new();
        }
        let patterns = [
            (
                jre!(
                    r"\bfs\.(?:mkdir|writeFile|createWriteStream|copyFile|symlink|link|rename|appendFile|chmod|chown|truncate)(?:Sync)?\s*\(\s*`[^`]*\$\{"
                ),
                "fs write to template-literal path",
            ),
            (
                jre!(
                    r"\bfsp?\.(?:mkdir|writeFile|copyFile|symlink|link|rename|appendFile|chmod|chown|truncate)\s*\(\s*`[^`]*\$\{"
                ),
                "fsp/fs.promises write to template-literal path",
            ),
            (
                jre!(
                    r"\bfs\.(?:mkdir|writeFile|createWriteStream|copyFile|symlink|link|rename|appendFile)(?:Sync)?\s*\(\s*[A-Za-z_$][\w$]*\s*\+\s*"
                ),
                "fs write to concatenated path",
            ),
            (
                jre!(
                    r"\bfs\.(?:mkdir|writeFile|createWriteStream|copyFile|symlink|link|rename|appendFile)(?:Sync)?\s*\(\s*path\.join\([^)]*req\."
                ),
                "fs write to path.join with req.* component",
            ),
            (
                jre!(
                    r"\bfs\.(?:mkdir|writeFile|createWriteStream|copyFile|symlink|link|rename|appendFile)(?:Sync)?\s*\(\s*path\.resolve\([^)]*req\."
                ),
                "fs write to path.resolve with req.* component",
            ),
        ];
        let boundary = jre!(
            r"\b(?:realpath|fs\.realpath|path\.relative|startsWith\s*\(\s*(?:root|base)|resolveWritablePathWithinRoot|withinRoot|insideRoot)\b"
        );
        let has_helper = boundary.is_match(content);
        let lines = lines(content);
        let mut out = Vec::new();
        for (re, label) in patterns {
            let mut hit_lines = Vec::new();
            let mut first = None;
            for (i, line) in lines.iter().enumerate() {
                if !re.is_match(line) {
                    continue;
                }
                // A guard helper within the ~5-line window suppresses the site.
                if has_helper && boundary.is_match(&around(&lines, i, 5, 5)) {
                    continue;
                }
                hit_lines.push(line_no(i));
                first.get_or_insert_with(|| snippet(&lines, i));
            }
            if let Some(snippet) = first {
                out.push(CandidateMatch::new(
                    "fs-write-symlink-boundary",
                    &hit_lines,
                    snippet,
                    label,
                ));
            }
        }
        out
    }
}
