// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/erl-cowboy-handler.ts`.
// generated

use crate::prelude::*;

pub struct ErlCowboyHandler;

impl Matcher for ErlCowboyHandler {
    fn slug(&self) -> &str {
        "erl-cowboy-handler"
    }

    fn description(&self) -> &str {
        "Erlang Cowboy HTTP handlers (gated on Erlang)"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Noisy
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.erl"]
    }

    fn requires(&self) -> Option<&MatcherGate> {
        static GATE: MatcherGate =
            MatcherGate { tech: &["erlang"], sentinel_files: &[], sentinel_contains: None };
        Some(&GATE)
    }
    fn examples(&self) -> &[&str] {
        &[
            "init(Req, State) ->\n    {ok, Req, State}.",
            "init(Req, State) -> {cowboy_rest, Req, State}.",
            "Dispatch = cowboy_router:compile([{'_', [{\"/\", hello_handler, []}]}]),",
            "cowboy_router:compile([{Host, Routes}])",
            "Id = cowboy_req:binding(id, Req),",
            "Qs = cowboy_req:qs(Req),",
            "{ok, Body, Req2} = cowboy_req:read_body(Req),",
            "Auth = cowboy_req:header(<<\"authorization\">>, Req),",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"\/(test|tests)\/").is_match(file_path) {
            return Vec::new();
        }
        regex_matcher(
            "erl-cowboy-handler",
            &[
                (
                    jre!(r"\binit\s*\(\s*Req\s*,\s*State\s*\)\s*->"),
                    "init(Req, State) — cowboy handler entry",
                ),
                (jre!(r"\bcowboy_router:compile\b"), "cowboy_router:compile([...])"),
                (jre!(r"\bcowboy_req:(?:binding|qs|read_body|header)\b"), "cowboy_req accessor"),
            ],
            content,
        )
    }
}
