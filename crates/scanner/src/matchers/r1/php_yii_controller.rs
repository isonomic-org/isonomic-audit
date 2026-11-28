// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/php-yii-controller.ts`.
// generated

use crate::prelude::*;

pub struct PhpYiiController;

impl Matcher for PhpYiiController {
    fn slug(&self) -> &str {
        "php-yii-controller"
    }

    fn description(&self) -> &str {
        "Yii2 controller classes and actionXxx methods (gated on Yii)"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Noisy
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/controllers/**/*.php", "**/src/controllers/**/*.php"]
    }

    fn requires(&self) -> Option<&MatcherGate> {
        static GATE: MatcherGate =
            MatcherGate { tech: &["yii"], sentinel_files: &[], sentinel_contains: None };
        Some(&GATE)
    }
    fn examples(&self) -> &[&str] {
        &[
            "class SiteController extends Controller { }",
            "class UsersController extends ActiveController\n{\n    public $modelClass = 'app\\models\\User';\n}",
            "class ApiController extends RestController { }",
            "public function actionIndex() { return $this->render('index'); }",
            "public function actionCreate ($id) { /* ... */ }",
            "public function actionViewProfile() { }",
            "public function behaviors() {\n    return [\n        'access' => ['class' => AccessControl::class],\n    ];\n}",
            "'authenticator' => ['class' => HttpBearerAuth::class, 'except' => ContentNegotiator::class],",
            "return ['access' => ['class' => AccessControl::class, 'rules' => []]];",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"\/(tests|vendor)\/").is_match(file_path) {
            return Vec::new();
        }
        regex_matcher(
            "php-yii-controller",
            &[
                (
                    jre!(
                        r"class\s+\w+Controller\s+extends\s+(?:Controller|ActiveController|RestController)\b"
                    ),
                    "Yii Controller class",
                ),
                (
                    jre!(r"public\s+function\s+action[A-Z]\w*\s*\("),
                    "actionXxx() — Yii public action",
                ),
                (jre!(r"\bbehaviors\s*\(\s*\)\s*[:{]"), "behaviors() — verify auth filter"),
                (
                    jre!(r"AccessControl::class|ContentNegotiator::class"),
                    "auth/behavior class wired up",
                ),
            ],
            content,
        )
    }
}
