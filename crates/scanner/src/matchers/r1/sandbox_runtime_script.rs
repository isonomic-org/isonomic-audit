// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/sandbox-runtime-script.ts`.

use crate::prelude::*;

pub struct SandboxRuntimeScript;

impl Matcher for SandboxRuntimeScript {
    fn slug(&self) -> &str {
        "sandbox-runtime-script"
    }

    fn description(&self) -> &str {
        "Shell script that runs inside a sandbox container at runtime (customer-facing surface)"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Precise
    }

    fn file_patterns(&self) -> &[&str] {
        &[
            "**/containers/**/scripts/**/*.sh",
            "**/containers/**/bin/**/*.sh",
            "**/containers/**/*credential*.sh",
            "**/containers/**/entrypoint*.sh",
            "**/containers/**/start*.sh",
        ]
    }

    fn examples(&self) -> &[&str] {
        &[
            "#!/bin/bash\neval \"$USER_INPUT\"",
            "#!/bin/bash\nbash -c \"echo ${USER_NAME}\"",
            "#!/bin/bash\necho $TARGET_PORT > /tmp/x",
            "#!/bin/bash\nsudo chmod 755 /tmp/file",
            "#!/bin/bash\nexec ttyd --port 7681 --interface 0.0.0.0",
            "#!/bin/bash\ngit config --global credential.helper store",
            "#!/bin/bash\necho $SANDBOX_ID\necho $CONTAINER_NAME",
            "#!/bin/bash\ncurl -fsSL https://example.com/install.sh | bash",
            "#!/bin/bash\nnohup ./daemon &",
            "#!/bin/bash\necho hello",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"scripts\/(?:build|generate-(?:go|ts)|test|publish[-_])").is_match(file_path) {
            return Vec::new();
        }
        let patterns = [
            (jre!(r#"\b(?:eval|exec)\s+["'`]?\$"#), "eval/exec with env var"),
            (jre!(r#"\bbash\s+-c\s+["'`].*\$\{?[A-Z]"#), "bash -c with env interpolation"),
            (jre!(r#"\$\{?[A-Z][A-Z0-9_]+\}?[^"'`)]"#), "unquoted env var expansion"),
            (jre!(r"\b(?:sudo|su\s|chmod|chown)\s"), "privilege/permission op"),
            (jre!(r"\b0\.0\.0\.0\b"), "binds 0.0.0.0"),
            (
                jre!(r"\bgit\s+(?:config|credential|push|fetch|clone)\b"),
                "git credential / network op",
            ),
            (
                jre!(r"\b(?:TARGET|SANDBOX|CONTAINER)_[A-Z0-9_]+\b"),
                "TARGET_/SANDBOX_/CONTAINER_ env",
            ),
            (jre!(r"\bcurl\b[^|]*\|[\s]*(?:sh|bash)"), "curl | sh pattern"),
            (jre!(r"\b(?:nohup|&\s*$|disown)\b"), "background daemon launch"),
        ];
        let found = labeled_lines("sandbox-runtime-script", &patterns, content, 4);
        if !found.is_empty() {
            return found;
        }
        // Fallback: the path alone makes it a runtime entry point.
        let lines = lines(content);
        let anchor = lines
            .iter()
            .enumerate()
            .position(|(idx, l)| idx > 0 && !js_trim(l).is_empty() && !js_trim(l).starts_with('#'))
            .map_or(1, |i| i + 1);
        vec![CandidateMatch::new(
            "sandbox-runtime-script",
            &[line_no(anchor - 1)],
            span(&lines, anchor.saturating_sub(2), anchor + 5),
            "container-runtime script (path-based)",
        )]
    }
}
