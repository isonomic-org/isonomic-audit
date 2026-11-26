// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/clj-ring-handler.ts`.
// generated

use crate::prelude::*;

pub struct CljRingHandler;

impl Matcher for CljRingHandler {
    fn slug(&self) -> &str {
        "clj-ring-handler"
    }

    fn description(&self) -> &str {
        "Clojure Ring/Compojure routes and handlers (gated on Clojure)"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Noisy
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.{clj,cljs,cljc}"]
    }

    fn requires(&self) -> Option<&MatcherGate> {
        static GATE: MatcherGate =
            MatcherGate { tech: &["clojure"], sentinel_files: &[], sentinel_contains: None };
        Some(&GATE)
    }
    fn examples(&self) -> &[&str] {
        &[
            "(defroutes app-routes\n  (GET \"/\" [] \"Hello\"))",
            "(defroutes api\n  (POST \"/users\" req (create-user req)))",
            "  (GET \"/users/:id\" [id] (get-user id))",
            "  (PUT \"/users/:id\" [id :as req] (update-user id req))",
            "  (DELETE \"/users/:id\" [id] (delete-user id))",
            "  (PATCH \"/users/:id\" [id :as req] (patch id req))",
            "  (ANY \"/healthz\" [] \"ok\")",
            "(defn handler [request] (response \"hi\"))",
            "(defn login [req] (-> req :params :user))",
            "(-> handler\n    (wrap-authentication backend)\n    (wrap-authorization backend))",
            "(wrap-cors handler)",
            "(wrap-csrf handler)",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"\/(test|spec)\/").is_match(file_path) {
            return Vec::new();
        }
        regex_matcher(
            "clj-ring-handler",
            &[
                (jre!(r"\bdefroutes\b"), "defroutes Compojure declaration"),
                (
                    jre!(r#"\((?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|ANY)\s+"[^"]+""#),
                    "Compojure route verb",
                ),
                (
                    jre!(r"\bdefn\s+\w+\s+\[\s*(?:request|req)\b"),
                    "Ring handler fn (request-shape arg)",
                ),
                (jre!(r"\bwrap-(?:authentication|authorization|cors|csrf)\b"), "Ring middleware"),
            ],
            content,
        )
    }
}
