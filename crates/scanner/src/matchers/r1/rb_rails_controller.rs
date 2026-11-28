// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/rb-rails-controller.ts`.
// generated

use crate::prelude::*;

pub struct RbRailsController;

impl Matcher for RbRailsController {
    fn slug(&self) -> &str {
        "rb-rails-controller"
    }

    fn description(&self) -> &str {
        "Rails controllers, routes, and action methods (gated on Rails)"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Noisy
    }

    fn file_patterns(&self) -> &[&str] {
        &[
            "**/app/controllers/**/*.rb",
            "**/config/routes.rb",
            "**/app/jobs/**/*.rb",
            "**/app/mailers/**/*.rb",
        ]
    }

    fn requires(&self) -> Option<&MatcherGate> {
        static GATE: MatcherGate =
            MatcherGate { tech: &["rails"], sentinel_files: &[], sentinel_contains: None };
        Some(&GATE)
    }
    fn examples(&self) -> &[&str] {
        &[
            "class UsersController < ApplicationController",
            "class PostsController < BaseController",
            "  before_action :authenticate_user!, only: [:show, :edit]",
            "  skip_before_action :verify_authenticity_token",
            "resources :articles",
            "get \"/health\", to: \"health#index\"",
            "post '/login', to: 'sessions#create'",
            "match \"/legacy\", to: \"legacy#show\", via: [:get, :post]",
            "params.require(:user).permit(:email, :name)",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"\b(?:test|spec)\b", "i").is_match(file_path) {
            return Vec::new();
        }
        regex_matcher(
            "rb-rails-controller",
            &[
                (
                    jre!(r"^\s*class\s+\w+Controller\s*<\s*\w*Controller\b", "m"),
                    "Rails controller class",
                ),
                (jre!(r"^\s*before_action\s+", "m"), "before_action callback"),
                (
                    jre!(r"^\s*skip_before_action\s+", "m"),
                    "skip_before_action (auth bypass — confirm intent)",
                ),
                (jre!(r"^\s*resources\s+:\w+", "m"), "routes.rb resources :foo (CRUD)"),
                (
                    jre!(r#"^\s*(?:get|post|put|patch|delete|match)\s+['"][^'"]+['"]\s*,"#, "m"),
                    "routes.rb verb registration",
                ),
                (jre!(r"params\.require\s*\("), "strong params boundary"),
            ],
            content,
        )
    }
}
