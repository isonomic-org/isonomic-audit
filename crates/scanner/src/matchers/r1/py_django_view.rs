// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/py-django-view.ts`.
// generated

use crate::prelude::*;

pub struct PyDjangoView;

impl Matcher for PyDjangoView {
    fn slug(&self) -> &str {
        "py-django-view"
    }

    fn description(&self) -> &str {
        "Django views, urlpatterns, and CBVs — entry points (gated on Django)"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Noisy
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.py"]
    }

    fn requires(&self) -> Option<&MatcherGate> {
        static GATE: MatcherGate = MatcherGate {
            tech: &["django", "djangorestframework"],
            sentinel_files: &[],
            sentinel_contains: None,
        };
        Some(&GATE)
    }
    fn examples(&self) -> &[&str] {
        &[
            "    path(\"users/\", views.user_list, name=\"users\"),",
            "    re_path(r\"^items/(?P<pk>\\d+)/$\", views.item_detail),",
            "class UserListView(ListView):",
            "class ItemDetail(DetailView):",
            "class ProfileView(APIView):",
            "class ArticleViewSet(ModelViewSet):",
            "def index(request):",
            "def detail_view(request, pk):",
            "@csrf_exempt",
            "@api_view([\"GET\", \"POST\"])",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"\b(?:tests?|migrations)\b", "i").is_match(file_path) {
            return Vec::new();
        }
        regex_matcher(
            "py-django-view",
            &[
                (jre!(r"^\s*path\s*\(", "m"), "urlpatterns path()"),
                (jre!(r"^\s*re_path\s*\(", "m"), "urlpatterns re_path()"),
                (
                    jre!(
                        r"^class\s+\w+\s*\([^)]*\b(?:View|TemplateView|ListView|DetailView|FormView|APIView|ViewSet|ModelViewSet|GenericAPIView|CreateView|UpdateView|DeleteView)\b",
                        "m"
                    ),
                    "class-based view",
                ),
                (
                    jre!(r"^def\s+\w+\s*\(\s*request\b", "m"),
                    "function-based view (def view(request))",
                ),
                (jre!(r"@csrf_exempt\b"), "@csrf_exempt — confirm alternate auth"),
                (jre!(r"@api_view\s*\("), "DRF @api_view decorator"),
            ],
            content,
        )
    }
}
