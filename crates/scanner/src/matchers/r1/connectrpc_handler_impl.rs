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
        // PORT-PENDING: statement const lines = content.split("\n");
        let _ = (content, file_path);
        Vec::new()
    }
}
