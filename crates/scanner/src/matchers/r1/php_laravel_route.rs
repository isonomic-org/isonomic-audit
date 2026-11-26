// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/php-laravel-route.ts`.

use crate::prelude::*;

pub struct PhpLaravelRoute;

impl Matcher for PhpLaravelRoute {
    fn slug(&self) -> &str {
        "php-laravel-route"
    }

    fn description(&self) -> &str {
        "Laravel route registrations and controller actions (gated on Laravel)"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Noisy
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/routes/**/*.php", "**/app/Http/Controllers/**/*.php"]
    }

    fn requires(&self) -> Option<&MatcherGate> {
        static GATE: MatcherGate = MatcherGate {
            tech: &["laravel"],
            sentinel_files: &["composer.json", "artisan"],
            sentinel_contains: Some(sentinel_contains),
        };
        Some(&GATE)
    }
    fn examples(&self) -> &[&str] {
        &[
            "Route::get('/users', [UsersController::class, 'index']);",
            "Route::post(\"/login\", [AuthController::class, \"login\"])->middleware('guest');",
            "Route::match(['get', 'post'], '/x', $handler);",
            "Route::resource('posts', PostsController::class);",
            "Route::group(['middleware' => 'auth'], function () { /* ... */ });",
            "class UsersController extends Controller { public function show($id) {} }",
            "Route::get('/me', fn () => auth()->user())->middleware('auth:sanctum');",
            "$data = $request->all();",
            "DB::raw(\"COUNT(*) as total\")",
            "User::whereRaw('LOWER(email) = ?', [$email])->orderByRaw('created_at DESC')->selectRaw('id, name');",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"\/(tests|vendor)\/").is_match(file_path) {
            return Vec::new();
        }
        regex_matcher(
            "php-laravel-route",
            &[
                (
                    jre!(r"Route::(get|post|put|patch|delete|any|match)\s*\("),
                    "Route::* registration",
                ),
                (jre!(r"Route::resource\s*\("), "Route::resource (CRUD)"),
                (jre!(r"Route::group\s*\("), "Route::group (middleware scope)"),
                (jre!(r"class\s+\w+Controller\s+extends\s+\w*Controller\b"), "Controller class"),
                (jre!(r#"->middleware\s*\(\s*['"]auth"#), "Auth middleware (verify scope)"),
                (jre!(r"\$request->all\s*\(\s*\)"), "$request->all() — mass-assignment surface"),
                (jre!(r"DB::raw\s*\("), "DB::raw (SQL injection if interpolated)"),
                (jre!(r"\b(?:whereRaw|selectRaw|orderByRaw)\s*\("), "*Raw query helper"),
            ],
            content,
        )
    }
}

/// R1's content check: `artisan` passes; `composer.json` passes when
/// `require` or `require-dev` names a `laravel/` package.
fn sentinel_contains(path: &str, content: &str) -> bool {
    if path == "artisan" {
        return true;
    }
    let Ok(serde_json::Value::Object(pkg)) = serde_json::from_str::<serde_json::Value>(content)
    else {
        return false;
    };
    ["require", "require-dev"].iter().any(|k| {
        pkg.get(*k)
            .and_then(serde_json::Value::as_object)
            .is_some_and(|deps| deps.keys().any(|d| d.starts_with("laravel/")))
    })
}
