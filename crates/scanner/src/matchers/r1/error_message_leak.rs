// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/error-message-leak.ts`.

use crate::prelude::*;

pub struct ErrorMessageLeak;

impl Matcher for ErrorMessageLeak {
    fn slug(&self) -> &str {
        "error-message-leak"
    }

    fn description(&self) -> &str {
        "Error messages returned to client — may leak internal details"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Normal
    }

    fn file_patterns(&self) -> &[&str] {
        &[
            "**/app/api/**/route.{ts,tsx}",
            "**/app/**/route.{ts,tsx}",
            "**/pages/api/**/*.{ts,tsx}",
            "**/routes/**/*.{ts,tsx}",
            "**/endpoints/**/*.{ts,tsx}",
        ]
    }

    fn examples(&self) -> &[&str] {
        &[
            "try { run(); } catch (err) {\n  return Response.json({ error: err.message });\n}",
            "try { run(); } catch (error) {\n  return NextResponse.json({ message: error.message }, { status: 500 });\n}",
            "try { run(); } catch (err) {\n  return Response.json({ stack: err.stack });\n}",
            "try { run(); } catch (error) {\n  return res.json({ trace: error.stack });\n}",
            "try { run(); } catch (err) {\n  return res.send(err.toString());\n}",
            "try { run(); } catch (err) {\n  return Response.json({ error: String(err) });\n}",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"\.(test|spec|mock|stub)\.", "i").is_match(file_path)
            || jre!(r"node_modules|\.next|dist\/").is_match(file_path)
        {
            return Vec::new();
        }
        let patterns = [
            (jre!(r"err(or)?\.message"), "error.message in response"),
            (jre!(r"err(or)?\.stack"), "error.stack in response"),
            (jre!(r"\.toString\(\)"), "error.toString() in response"),
            (jre!(r"String\(err"), "String(error) in response"),
        ];
        let resp = jre!(
            r"Response\.json|NextResponse\.json|res\.json|res\.send|res\.status|new Response|json\s*\("
        );
        let lines = lines(content);
        let mut out = Vec::new();
        for (i, line) in lines.iter().enumerate() {
            let ctx = around(&lines, i, 3, 3);
            if let Some((_, label)) =
                patterns.iter().find(|(re, _)| re.is_match(line) && resp.is_match(&ctx))
            {
                let label = format!("{label} — may leak internal details to client");
                out.push(hit("error-message-leak", &lines, i, &label));
            }
        }
        out
    }
}
