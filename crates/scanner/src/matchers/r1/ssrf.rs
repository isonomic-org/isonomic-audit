// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/ssrf.ts`.

use crate::prelude::*;

pub struct Ssrf;

impl Matcher for Ssrf {
    fn slug(&self) -> &str {
        "ssrf"
    }

    fn description(&self) -> &str {
        "HTTP requests with dynamic/user-controlled URLs"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Normal
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.{ts,tsx,js,jsx}"]
    }

    fn examples(&self) -> &[&str] {
        &[
            "fetch(req.body.url);",
            "fetch(query.target);",
            "fetch(searchParams.get('u'));",
            "fetch(input.url);",
            "axios.get(req.body.endpoint);",
            "axios.post(params.url, data);",
            "axios(query.target);",
            "got(body.url);",
            "ky(payload.url);",
            "superagent(ctx.url);",
            "https.get(req.query.target);",
            "https.request(`https://api/${req.body.host}`);",
            "page.goto(req.body.url);",
            "browser.goto(params.target);",
            "page.setContent(req.body.html);",
            "fetch(headers().get('x-target'));",
            "fetch(cookies().get('redirect')?.value);",
            "axios.post(formData.get('url'));",
            "new URL(req.query.target);",
            "new URL(nextUrl.searchParams.get('href'));",
            "fetch(`${userBase}/items`);",
            "const target = `https://${req.body.host}`;",
            "const url = \"http://\" + req.query.host;",
            "const targetUrl = req.query.url;",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"\.(test|spec)\.", "i").is_match(file_path) {
            return Vec::new();
        }
        let mut out = regex_matcher(
            "ssrf",
            &[
                (jre!(concat!(r"fetch\s*\(\s*", user_input!())), "fetch with request-derived URL"),
                (
                    jre!(concat!(
                        r"axios\.(get|post|put|delete|patch|request)\s*\(\s*",
                        user_input!()
                    )),
                    "axios with request-derived URL",
                ),
                (
                    jre!(concat!(r"\b(axios|got|ky|superagent)\s*\(\s*", user_input!())),
                    "HTTP client call with request-derived URL",
                ),
                (
                    jre!(concat!(r"https?\.(get|request)\s*\(\s*", user_input!())),
                    "http(s).get/request with request-derived URL",
                ),
                (
                    jre!(concat!(r"\b(page|browser)\.(goto|setContent)\s*\(\s*", user_input!())),
                    "browser navigation with request-derived URL",
                ),
                (jre!(r"https?\.request\s*\(\s*`[^`]*\$\{"), "http.request with interpolated URL"),
                (jre!(concat!(r"new\s+URL\s*\(\s*", user_input!())), "new URL from request data"),
                (
                    jre!(
                        r"(?:const|let|var)\s+\w*[uU]rl\w*\s*=\s*[^;\n]*\b(?:req|request|params|query|body|searchParams|nextUrl|input)\b"
                    ),
                    "URL-named variable assigned from request data",
                ),
            ],
            content,
        );
        let lines = lines(content);
        let constant_base =
            jre!(r"VERCEL_API_URL|API_BASE|API_URL|INTERNAL_URL|process\.env\.\w+_URL");
        let rules = [
            (jre!(r"fetch\s*\(\s*`[^`]*\$\{"), "fetch with interpolated URL (non-constant base)"),
            (jre!(r"https?:\/\/[^`]*\$\{"), "string-built URL via template interpolation"),
            (jre!(r#"["']https?:\/\/["']\s*\+"#), "string-built URL via concatenation"),
        ];
        for (i, line) in lines.iter().enumerate() {
            if constant_base.is_match(line) {
                continue;
            }
            for (re, label) in rules {
                if re.is_match(line) {
                    out.push(hit("ssrf", &lines, i, label));
                }
            }
        }
        out
    }
}

/// R1's `USER_INPUT_TOKEN`: tokens that mark an argument as request input.
macro_rules! user_input {
    () => {
        r"(?:req\.|request\.|params\.|query\.|body\.|parsed\.|input\.|ctx\.|payload\.|searchParams|nextUrl|formData|headers\(\)|cookies\(\))"
    };
}
use user_input;
