// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Socket listeners and broker handlers: every accepted connection is a
//! trust boundary. Frames decoded from a stream, peer checks, and sizes
//! read off the wire are where the engine takes input.

use super::skip_rust_path;
use crate::prelude::*;

pub struct RsSocketHandler;

impl Matcher for RsSocketHandler {
    fn slug(&self) -> &str {
        "rs-socket-handler"
    }
    fn description(&self) -> &str {
        "Rust socket listeners, accept loops, frame decoding and broker request handlers"
    }
    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Normal
    }
    fn file_patterns(&self) -> &[&str] {
        &["**/*.rs"]
    }
    fn examples(&self) -> &[&str] {
        &[
            "let listener = UnixListener::bind(&sock_path)?;",
            "let l = TcpListener::bind(\"0.0.0.0:7070\").await?;",
            "let (stream, _) = listener.accept().await?;",
            "let len = u32::from_be_bytes(hdr) as usize;",
            "let req: Request = serde_json::from_slice(&buf)?;",
            "let cred = stream.peer_cred()?;",
            "async fn handle_request(&self, req: BrokerRequest) -> Response {",
        ]
    }
    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if skip_rust_path(file_path) {
            return Vec::new();
        }
        regex_matcher(
            "rs-socket-handler",
            &[
                (
                    jre!(
                        r"\b(?:UnixListener|TcpListener|UnixDatagram|UdpSocket|LocalSocketListener)::bind\w*\s*\("
                    ),
                    "socket bind",
                ),
                (jre!(r#"TcpListener::bind\s*\(\s*"0\.0\.0\.0"#), "binds on every interface"),
                (jre!(r"\.accept\s*\(\s*\)"), "accept loop"),
                (
                    jre!(r"\bu(?:16|32|64)::from_(?:be|le|ne)_bytes\s*\(.*\bas\s+usize"),
                    "length read off the wire",
                ),
                (
                    jre!(
                        r"\b(?:serde_json|bincode|rmp_serde|postcard|ciborium)::(?:from_slice|from_reader|deserialize|decode_from_slice)\s*\("
                    ),
                    "frame decoded from bytes",
                ),
                (jre!(r"\.peer_cred\s*\(|\bSO_PEERCRED\b|\bgetpeereid\b"), "peer credential check"),
                (
                    jre!(
                        r"\bfn\s+(?:handle|dispatch|on|process)_\w*(?:request|message|frame|command|call)\w*\s*\("
                    ),
                    "broker request handler",
                ),
            ],
            content,
        )
    }
}
