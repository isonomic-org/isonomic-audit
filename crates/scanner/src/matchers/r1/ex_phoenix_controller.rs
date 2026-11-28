// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/ex-phoenix-controller.ts`.
// generated

use crate::prelude::*;

pub struct ExPhoenixController;

impl Matcher for ExPhoenixController {
    fn slug(&self) -> &str {
        "ex-phoenix-controller"
    }

    fn description(&self) -> &str {
        "Phoenix controllers, routers, and LiveView modules (gated on Phoenix)"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Noisy
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.{ex,exs}"]
    }

    fn requires(&self) -> Option<&MatcherGate> {
        static GATE: MatcherGate =
            MatcherGate { tech: &["phoenix"], sentinel_files: &[], sentinel_contains: None };
        Some(&GATE)
    }
    fn examples(&self) -> &[&str] {
        &[
            "defmodule MyAppWeb.UserController do\n  use MyAppWeb, :controller\nend",
            "  use MyAppWeb, :controller",
            "  use MyAppWeb, :live_view",
            "defmodule MyAppWeb.HomeLive do\n  use MyAppWeb, :live_view\nend",
            "  get \"/users\", UserController, :index",
            "  post \"/users\", UserController, :create",
            "  live \"/dashboard\", DashboardLive, :index",
            "  pipeline :api do\n    plug :accepts, [\"json\"]\n  end",
            "    plug :authenticate_user",
            "Repo.query!(\"SELECT * FROM users WHERE id = $1\", [id])",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"\/(test|tests)\/").is_match(file_path) {
            return Vec::new();
        }
        regex_matcher(
            "ex-phoenix-controller",
            &[
                (
                    jre!(r"^\s*use\s+\w+,\s+:controller\b", "m"),
                    "use ..., :controller — Phoenix controller",
                ),
                (jre!(r"^\s*use\s+\w+,\s+:live_view\b", "m"), "use ..., :live_view"),
                (
                    jre!(r#"^\s*(?:get|post|put|patch|delete|live)\s+"[^"]+"\s*,"#, "m"),
                    "router pipeline verb",
                ),
                (jre!(r"^\s*pipeline\s+:\w+\s+do\b", "m"), "pipeline :name do — auth scope"),
                (jre!(r"\bplug\s+:\w+"), "plug :name (auth/middleware wiring)"),
                (jre!(r"\bRepo\.query!?\s*\("), "Repo.query — raw SQL surface"),
            ],
            content,
        )
    }
}
