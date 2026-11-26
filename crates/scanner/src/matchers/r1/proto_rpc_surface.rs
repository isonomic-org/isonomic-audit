// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/proto-rpc-surface.ts`.

use crate::prelude::*;

pub struct ProtoRpcSurface;

impl Matcher for ProtoRpcSurface {
    fn slug(&self) -> &str {
        "proto-rpc-surface"
    }

    fn description(&self) -> &str {
        "Protobuf service or message file (RPC entry point / wire-format definition)"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Precise
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.proto"]
    }

    fn requires(&self) -> Option<&MatcherGate> {
        static GATE: MatcherGate = MatcherGate {
            tech: &["grpc", "connectrpc"],
            sentinel_files: &[],
            sentinel_contains: None,
        };
        Some(&GATE)
    }
    fn examples(&self) -> &[&str] {
        &[
            "service ControllerService {\n  rpc ExecCommand(ExecRequest) returns (ExecResponse);\n}",
            "service Sandbox {\n  rpc Run(RunRequest) returns (RunResponse);\n  rpc Stream(StreamRequest) returns (stream Event);\n}",
            "message ExecRequest {\n  string command = 1;\n  repeated string args = 2;\n  string path = 3;\n}",
            "message FileOp {\n  string source = 1;\n  string destination = 2;\n  uint32 mode = 3;\n}",
            "message Image {\n  string url = 1;\n  string digest = 2;\n}",
            "enum Mode {\n  MODE_UNSPECIFIED = 0;\n  MODE_RW = 1;\n}",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        // PORT-PENDING: statement const lines = content.split("\n");
        let _ = (content, file_path);
        Vec::new()
    }
}
