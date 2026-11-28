// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/php-drupal-controller.ts`.
// generated

use crate::prelude::*;

pub struct PhpDrupalController;

impl Matcher for PhpDrupalController {
    fn slug(&self) -> &str {
        "php-drupal-controller"
    }

    fn description(&self) -> &str {
        "Drupal controllers, routes, and form callbacks (gated on Drupal)"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Noisy
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/src/Controller/**/*.php", "**/modules/**/*.php", "**/modules/**/*.routing.yml"]
    }

    fn requires(&self) -> Option<&MatcherGate> {
        static GATE: MatcherGate =
            MatcherGate { tech: &["drupal"], sentinel_files: &[], sentinel_contains: None };
        Some(&GATE)
    }
    fn examples(&self) -> &[&str] {
        &[
            "class UserController extends ControllerBase { public function view() {} }",
            "class NodeListController extends ControllerBase\n{\n    public function build() { return []; }\n}",
            "requirements:\n  _permission: 'access content'",
            "requirements: { _permission: \"access content\" }",
            "public function buildForm(array $form, FormStateInterface $form_state) { return $form; }",
            "public function buildForm( array $form, FormStateInterface $form_state ) {}",
            "$request = \\Drupal::request();",
            "$ip = \\Drupal::request()->getClientIp();",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"\/(tests|vendor|core\/tests)\/").is_match(file_path) {
            return Vec::new();
        }
        regex_matcher(
            "php-drupal-controller",
            &[
                (
                    jre!(r"class\s+\w+\s+extends\s+ControllerBase\b"),
                    "Drupal ControllerBase subclass",
                ),
                (
                    jre!(r#"_permission\s*:\s*['"]access\s+content['"]"#),
                    "permission: access content (public-ish route)",
                ),
                (jre!(r"buildForm\s*\(\s*array\s+\$form"), "FormBase::buildForm() entry"),
                (jre!(r"\\Drupal::request\s*\(\s*\)"), "request() service accessor"),
            ],
            content,
        )
    }
}
