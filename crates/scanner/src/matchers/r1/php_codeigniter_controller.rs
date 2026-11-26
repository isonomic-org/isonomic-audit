// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/php-codeigniter-controller.ts`.
// generated

use crate::prelude::*;

pub struct PhpCodeigniterController;

impl Matcher for PhpCodeigniterController {
    fn slug(&self) -> &str {
        "php-codeigniter-controller"
    }

    fn description(&self) -> &str {
        "CodeIgniter 4 controllers and route mappings (gated on CodeIgniter)"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Noisy
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/app/Controllers/**/*.php", "**/Controllers/**/*.php"]
    }

    fn requires(&self) -> Option<&MatcherGate> {
        static GATE: MatcherGate =
            MatcherGate { tech: &["codeigniter"], sentinel_files: &[], sentinel_contains: None };
        Some(&GATE)
    }
    fn examples(&self) -> &[&str] {
        &[
            "class Home extends BaseController { public function index() {} }",
            "class Users extends ResourceController\n{\n    protected $modelName = 'App\\Models\\UserModel';\n}",
            "class Auth extends Controller { }",
            "$name = $this->request->getVar('name');",
            "$body = $this->request->getPost();",
            "$id = $this->request->getPost(\"id\");",
            "$routes->get('/', 'Home::index');",
            "$routes->post(\"/login\", 'Auth::login');",
            "$routes->add('/x', 'X::y', ['GET', 'POST']);",
            "helper('form');",
            "helper(\"url\");",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"\/(tests|vendor)\/").is_match(file_path) {
            return Vec::new();
        }
        regex_matcher(
            "php-codeigniter-controller",
            &[
                (
                    jre!(
                        r"class\s+\w+\s+extends\s+(?:BaseController|ResourceController|Controller)\b"
                    ),
                    "CI Controller class",
                ),
                (
                    jre!(r"\$this->request->getVar\s*\(|\$this->request->getPost\s*\("),
                    "request var accessor",
                ),
                (
                    jre!(r"\$routes->(?:get|post|put|patch|delete|add)\s*\("),
                    "$routes-> registration",
                ),
                (
                    jre!(r#"helper\s*\(\s*['"][^'"]+['"]\s*\)"#),
                    "helper() — review for unsafe loaders",
                ),
            ],
            content,
        )
    }
}
