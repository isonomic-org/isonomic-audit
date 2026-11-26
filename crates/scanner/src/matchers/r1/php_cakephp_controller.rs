// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/php-cakephp-controller.ts`.
// generated

use crate::prelude::*;

pub struct PhpCakephpController;

impl Matcher for PhpCakephpController {
    fn slug(&self) -> &str {
        "php-cakephp-controller"
    }

    fn description(&self) -> &str {
        "CakePHP controllers and component callbacks (gated on CakePHP)"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Noisy
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/src/Controller/**/*.php", "**/Controller/**/*.php"]
    }

    fn requires(&self) -> Option<&MatcherGate> {
        static GATE: MatcherGate =
            MatcherGate { tech: &["cakephp"], sentinel_files: &[], sentinel_contains: None };
        Some(&GATE)
    }
    fn examples(&self) -> &[&str] {
        &[
            "class UsersController extends AppController { }",
            "class PostsController extends AppController\n{\n    public function index() {}\n}",
            "$this->Auth->allow(['login', 'register']);",
            "$this->Auth->allow();",
            "$this->loadComponent('Auth', ['authenticate' => ['Form']]);",
            "$this->loadComponent(\"Auth\");",
            "$data = $this->request->getData();",
            "$name = $this->request->getData('name');",
            "$this->Flash->success(__('Saved.'));",
            "$this->Flash->error('Failed');",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"\/(tests|vendor)\/").is_match(file_path) {
            return Vec::new();
        }
        regex_matcher(
            "php-cakephp-controller",
            &[
                (
                    jre!(r"class\s+\w+Controller\s+extends\s+AppController\b"),
                    "CakePHP controller class",
                ),
                (jre!(r"\$this->Auth->allow\s*\("), "Auth->allow() — opens public access"),
                (jre!(r#"\$this->loadComponent\s*\(\s*['"]Auth['"]"#), "Auth component wiring"),
                (jre!(r"\$this->request->getData\s*\("), "request data accessor"),
                (jre!(r"\$this->Flash->"), "flash response (post-redirect-get)"),
            ],
            content,
        )
    }
}
