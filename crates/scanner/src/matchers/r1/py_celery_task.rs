// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/py-celery-task.ts`.
// generated

use crate::prelude::*;

pub struct PyCeleryTask;

impl Matcher for PyCeleryTask {
    fn slug(&self) -> &str {
        "py-celery-task"
    }

    fn description(&self) -> &str {
        "Celery task definitions — background-job auth-gap surface (gated on Celery)"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Noisy
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.py"]
    }

    fn requires(&self) -> Option<&MatcherGate> {
        static GATE: MatcherGate =
            MatcherGate { tech: &["celery"], sentinel_files: &[], sentinel_contains: None };
        Some(&GATE)
    }
    fn examples(&self) -> &[&str] {
        &[
            "@app.task",
            "@celery.task(bind=True, max_retries=3)",
            "@shared_task.task",
            "@shared_task",
            "   @shared_task(name=\"tasks.send_email\")",
            "send_email.delay(user_id, subject)",
            "process_job.apply_async(args=[1, 2], countdown=10)",
            "app = Celery(\"worker\", broker=\"redis://localhost\")",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"\b(?:tests?|migrations)\b", "i").is_match(file_path) {
            return Vec::new();
        }
        regex_matcher(
            "py-celery-task",
            &[
                (jre!(r"^\s*@(?:app|celery|shared_task)\.task\b", "m"), "@app.task / @celery.task"),
                (jre!(r"^\s*@shared_task\b", "m"), "@shared_task decorator"),
                (jre!(r"\.delay\s*\(|\.apply_async\s*\("), "task.delay/apply_async dispatch site"),
                (jre!(r#"\bCelery\s*\(\s*['"]"#), "Celery('app') init"),
            ],
            content,
        )
    }
}
