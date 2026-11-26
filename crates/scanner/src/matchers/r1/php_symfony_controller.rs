// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/php-symfony-controller.ts`.
// generated

use crate::prelude::*;

pub struct PhpSymfonyController;

impl Matcher for PhpSymfonyController {
    fn slug(&self) -> &str {
        "php-symfony-controller"
    }

    fn description(&self) -> &str {
        "Symfony controllers and route attributes (gated on Symfony)"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Noisy
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/src/**/*.php", "**/src/Controller/**/*.php", "**/Controller/**/*.php"]
    }

    fn requires(&self) -> Option<&MatcherGate> {
        static GATE: MatcherGate =
            MatcherGate { tech: &["symfony"], sentinel_files: &[], sentinel_contains: None };
        Some(&GATE)
    }
    fn examples(&self) -> &[&str] {
        &[
            "#[Route('/users', name: 'users_index', methods: ['GET'])]",
            "#[ Route(\"/api/items/{id}\", methods: [\"GET\", \"POST\"]) ]",
            "class UsersController extends AbstractController { }",
            "class PostController extends AbstractController\n{\n    public function index(): Response {}\n}",
            "#[IsGranted('ROLE_ADMIN')]",
            "#[ IsGranted ( 'ROLE_USER' )]",
            "#[AsEventListener(event: 'kernel.request')]",
            "#[AsMessageHandler()]",
            "$user = $this->getUser();",
            "if ($this->getUser() === null) { throw new AccessDeniedException(); }",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"\/(tests|vendor)\/").is_match(file_path) {
            return Vec::new();
        }
        regex_matcher(
            "php-symfony-controller",
            &[
                (jre!(r"#\[\s*Route\s*\("), "#[Route] attribute"),
                (
                    jre!(r"class\s+\w+Controller\s+extends\s+AbstractController\b"),
                    "Symfony controller class",
                ),
                (jre!(r"#\[\s*IsGranted\s*\("), "#[IsGranted] auth gate"),
                (jre!(r"#\[\s*AsEventListener\s*\("), "Event listener entry point"),
                (jre!(r"#\[\s*AsMessageHandler\s*\("), "Messenger handler entry point"),
                (jre!(r"\$this->getUser\s*\(\s*\)"), "auth identity accessor"),
            ],
            content,
        )
    }
}
