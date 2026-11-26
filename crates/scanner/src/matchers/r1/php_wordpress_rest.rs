// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/php-wordpress-rest.ts`.
// generated

use crate::prelude::*;

pub struct PhpWordpressRest;

impl Matcher for PhpWordpressRest {
    fn slug(&self) -> &str {
        "php-wordpress-rest"
    }

    fn description(&self) -> &str {
        "WordPress REST routes, AJAX hooks, and shortcodes (gated on WordPress)"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Noisy
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.php"]
    }

    fn requires(&self) -> Option<&MatcherGate> {
        static GATE: MatcherGate =
            MatcherGate { tech: &["wordpress"], sentinel_files: &[], sentinel_contains: None };
        Some(&GATE)
    }
    fn examples(&self) -> &[&str] {
        &[
            "register_rest_route('myplugin/v1', '/items', ['methods' => 'GET', 'callback' => 'my_cb']);",
            "register_rest_route( 'myplugin/v1', '/users/(?P<id>\\d+)', array( 'methods' => 'POST', 'callback' => 'cb' ) );",
            "add_action('wp_ajax_save_settings', 'my_save_settings');",
            "add_action(\"wp_ajax_nopriv_get_data\", 'public_get_data');",
            "add_shortcode('my_widget', 'render_my_widget');",
            "add_shortcode(\"featured_posts\", \"render_featured\");",
            "register_rest_route('ns/v1', '/public', ['permission_callback' => '__return_true', 'callback' => 'cb']);",
            "$id = $_GET['id'];",
            "$body = $_POST;",
            "$ua = $_SERVER['HTTP_USER_AGENT'];",
            "$token = $_COOKIE['token'];",
            "$val = $_REQUEST['x'];",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"\/(tests|vendor|wp-includes|wp-admin)\/").is_match(file_path) {
            return Vec::new();
        }
        regex_matcher(
            "php-wordpress-rest",
            &[
                (jre!(r"register_rest_route\s*\("), "register_rest_route() — REST endpoint"),
                (
                    jre!(r#"add_action\s*\(\s*['"]wp_ajax_(?:nopriv_)?[^'"]+['"]"#),
                    "wp_ajax_*/wp_ajax_nopriv_* hook (nopriv = unauthenticated)",
                ),
                (jre!(r"add_shortcode\s*\("), "add_shortcode() — user-content surface"),
                (
                    jre!(r"'permission_callback'\s*=>\s*'__return_true'"),
                    "permission_callback => __return_true (public REST route)",
                ),
                (
                    jre!(r"\$_(?:GET|POST|REQUEST|COOKIE|SERVER)\b"),
                    "PHP superglobal (untrusted input)",
                ),
            ],
            content,
        )
    }
}
