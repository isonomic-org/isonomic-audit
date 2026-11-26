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
        // PORT-PENDING: statement const matches: CandidateMatch[] = [];
        let _ = (content, file_path);
        Vec::new()
    }
}
