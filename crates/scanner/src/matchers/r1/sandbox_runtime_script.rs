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
        // PORT-PENDING: statement const lines = content.split("\n");
        let _ = (content, file_path);
        Vec::new()
    }
}
