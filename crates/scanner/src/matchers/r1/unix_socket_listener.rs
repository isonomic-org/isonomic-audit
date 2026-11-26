// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/unix-socket-listener.ts`.

use crate::prelude::*;

pub struct UnixSocketListener;

impl Matcher for UnixSocketListener {
    fn slug(&self) -> &str {
        "unix-socket-listener"
    }

    fn description(&self) -> &str {
        "Unix-socket / vsock listener setup (incl. umask + auto-recreate patterns)"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Precise
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.go"]
    }

    fn requires(&self) -> Option<&MatcherGate> {
        static GATE: MatcherGate =
            MatcherGate { tech: &["go"], sentinel_files: &[], sentinel_contains: None };
        Some(&GATE)
    }
    fn examples(&self) -> &[&str] {
        &[
            "l, err := net.Listen(\"unix\", \"/var/run/app.sock\")",
            "l, err := net.Listen(\"unixpacket\", path)",
            "l, err := net.ListenUnix(\"unix\", addr)",
            "l, err := vsock.Listen(uint32(port), nil)",
            "conn, err := vsock.Dial(cid, port, nil)",
            "pc, err := net.ListenPacket(\"unix\", path)",
            "oldMask := syscall.Umask(0177)",
            "os.Remove(socketPath)",
            "watcher.Add(\"/var/run\")",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"_test\.go$").is_match(file_path) || jre!(r"(?:^|\/)gen\/").is_match(file_path) {
            return Vec::new();
        }
        let patterns = [
            (jre!(r#"\bnet\.Listen\s*\(\s*"unix(?:packet|gram)?""#), "net.Listen unix socket"),
            (jre!(r"\bnet\.ListenUnix\s*\("), "net.ListenUnix"),
            (jre!(r"\bvsock\.(?:Listen|Dial|ListenContextID)\s*\("), "vsock listener/dial"),
            (jre!(r#"\bnet\.ListenPacket\s*\(\s*"unix"#), "net.ListenPacket unix"),
            (jre!(r"\bsyscall\.Umask\s*\("), "syscall.Umask (socket perm)"),
            (jre!(r"\bos\.(?:Remove|RemoveAll)\s*\([^)]*[Ss]ocket"), "socket file removal"),
            (jre!(r"\bfsnotify\.\w+|inotify\.|watcher\.Add\s*\("), "filesystem watcher"),
        ];
        labeled_lines("unix-socket-listener", &patterns, content, 4)
    }

}
