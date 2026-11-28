// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/js-nextjs-middleware.ts`.

use crate::prelude::*;

pub struct JsNextjsMiddleware;

impl Matcher for JsNextjsMiddleware {
    fn slug(&self) -> &str {
        "nextjs-middleware"
    }

    fn description(&self) -> &str {
        "Next.js middleware.ts files — auth, redirects, header rewriting, access control"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Precise
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/middleware.{ts,tsx,js,jsx}"]
    }

    fn requires(&self) -> Option<&MatcherGate> {
        static GATE: MatcherGate =
            MatcherGate { tech: &["nextjs"], sentinel_files: &[], sentinel_contains: None };
        Some(&GATE)
    }
    fn examples(&self) -> &[&str] {
        &[
            "export function middleware(request) { return NextResponse.next() }",
            "export async function middleware(request: NextRequest) { return NextResponse.redirect(new URL('/login', request.url)) }",
            "export const middleware = (req) => NextResponse.next()",
            "export let middleware = async (req) => NextResponse.rewrite(new URL('/foo', req.url))",
            "export default function middleware(request) { return NextResponse.next() }",
            "export default async function (req) { return NextResponse.next() }",
            "export function middleware(req) { return NextResponse.next() }\nexport const config = { matcher: ['/((?!api|_next/static|_next/image|favicon.ico).*)'] }",
            "export default function middleware(req) { return NextResponse.next() }\nexport const config = { matcher: '/dashboard/:path*' }",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"\.(test|spec)\.", "i").is_match(file_path)
            || jre!(r"node_modules").is_match(file_path)
        {
            return Vec::new();
        }
        let has_middleware = jre!(r"export\s+(default\s+|async\s+)?function\s+middleware", "i")
            .is_match(content)
            || jre!(r"export\s+(const|let)\s+middleware", "i").is_match(content)
            || jre!(r"export\s+default").is_match(content);
        if !has_middleware {
            return Vec::new();
        }
        let lines = lines(content);
        let mut out = Vec::new();
        for (i, line) in lines.iter().enumerate() {
            if jre!(r"export\s+(default\s+|async\s+)?function\s+middleware", "i").is_match(line)
                || jre!(r"export\s+(const|let)\s+middleware", "i").is_match(line)
                || jre!(r"export\s+default\s+(async\s+)?function").is_match(line)
            {
                out.push(hit_win(
                    "nextjs-middleware",
                    &lines,
                    i,
                    1,
                    6,
                    "Next.js middleware — security-critical request interceptor",
                ));
            }
        }
        for (i, line) in lines.iter().enumerate() {
            if jre!(r"export\s+const\s+config").is_match(line) {
                out.push(hit_win(
                    "nextjs-middleware",
                    &lines,
                    i,
                    0,
                    10,
                    "Middleware route matcher config — controls scope of protection",
                ));
            }
        }
        out
    }
}
