// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/connectrpc-handler-impl.ts`.

use crate::prelude::*;

pub struct ConnectrpcHandlerImpl;

impl Matcher for ConnectrpcHandlerImpl {
    fn slug(&self) -> &str {
        "connectrpc-handler-impl"
    }

    fn description(&self) -> &str {
        "Go file implementing one or more ConnectRPC handler methods (entry-point surface)"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Precise
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.go"]
    }

    fn requires(&self) -> Option<&MatcherGate> {
        static GATE: MatcherGate =
            MatcherGate { tech: &["connectrpc"], sentinel_files: &[], sentinel_contains: None };
        Some(&GATE)
    }
    fn examples(&self) -> &[&str] {
        &[
            "func (s *Service) ExecCommand(ctx context.Context, req *connect.Request[ExecRequest]) (*connect.Response[ExecResponse], error) {\n  return nil, nil\n}",
            "func (cs *ControllerService) Run(\n  ctx context.Context,\n  req *connect.Request[RunRequest],\n) (*connect.Response[RunResponse], error) {\n  return nil, nil\n}",
            "func (s *Server) Stream(ctx context.Context, stream *connect.ServerStream[Event]) error {\n  return nil\n}",
            "func (h *Handler) BidiChat(ctx context.Context, stream *connect.BidiStream[Msg, Msg]) error {\n  return nil\n}",
            "func (s *Service) Upload(ctx context.Context, stream *connect.ClientStream[Chunk]) (*connect.Response[Ack], error) {\n  return nil, nil\n}",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"_test\.go$").is_match(file_path) || jre!(r"(?:^|\/)gen\/").is_match(file_path) {
            return Vec::new();
        }
        let func_open = jre!(r"^\s*func\s*\([^)]+\)\s+[A-Z]\w*\s*\(");
        let connect_type = jre!(r"\bconnect\.(?:Request|ClientStream|BidiStream|ServerStream)\b");
        let lines = lines(content);
        let mut hit_lines = Vec::new();
        let mut first = None;
        for (i, line) in lines.iter().enumerate() {
            if !func_open.is_match(line) {
                continue;
            }
            let window = span(&lines, i, i + 8);
            if !jre!(r"\bcontext\.Context\b").is_match(&window) || !connect_type.is_match(&window) {
                continue;
            }
            hit_lines.push(line_no(i));
            first.get_or_insert_with(|| around(&lines, i, 1, 7));
        }
        match first {
            Some(snippet) => vec![CandidateMatch::new(
                "connectrpc-handler-impl",
                &hit_lines,
                snippet,
                "ConnectRPC handler method body",
            )],
            None => Vec::new(),
        }
    }

}
