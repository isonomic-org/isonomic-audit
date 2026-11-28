// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/php-magento-controller.ts`.
// generated

use crate::prelude::*;

pub struct PhpMagentoController;

impl Matcher for PhpMagentoController {
    fn slug(&self) -> &str {
        "php-magento-controller"
    }

    fn description(&self) -> &str {
        "Magento 2 controllers and webapi routes (gated on Magento)"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Noisy
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/Controller/**/*.php", "**/etc/webapi.xml"]
    }

    fn requires(&self) -> Option<&MatcherGate> {
        static GATE: MatcherGate =
            MatcherGate { tech: &["magento"], sentinel_files: &[], sentinel_contains: None };
        Some(&GATE)
    }
    fn examples(&self) -> &[&str] {
        &[
            "class Index extends \\Magento\\Framework\\App\\Action\\Action { public function execute() {} }",
            "class View extends Magento\\Framework\\App\\Action\\Action\n{\n    public function execute() {}\n}",
            "class Get implements \\Magento\\Framework\\App\\Action\\HttpGetActionInterface { }",
            "class List implements Magento\\Framework\\App\\HttpGetActionInterface { }",
            "<route url=\"/V1/products\" method=\"GET\">",
            "<route url='/V1/orders/:orderId' method='POST'>",
            "<route url=\"/V1/customers/me\" method=\"PUT\">",
            "$id = $this->getRequest()->getParam('id');",
            "$sku = $this->getRequest( )->getParam(\"sku\");",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"\/(tests|vendor|dev\/tests)\/").is_match(file_path) {
            return Vec::new();
        }
        regex_matcher(
            "php-magento-controller",
            &[
                (
                    jre!(r"extends\s+\\?Magento\\Framework\\App\\Action\\Action\b"),
                    "Magento Action subclass",
                ),
                (
                    jre!(
                        r"implements\s+\\?Magento\\Framework\\App\\(?:Action\\)?HttpGetActionInterface"
                    ),
                    "HttpGetActionInterface implementation",
                ),
                (
                    jre!(r#"<route\s+url=["'][^"']+["']\s+method=["'][A-Z]+["']"#),
                    "webapi.xml <route> declaration",
                ),
                (jre!(r"\$this->getRequest\s*\(\s*\)->getParam\s*\("), "request param accessor"),
            ],
            content,
        )
    }
}
