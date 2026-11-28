// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/go-cobra-command.ts`.
// generated

use crate::prelude::*;

pub struct GoCobraCommand;

impl Matcher for GoCobraCommand {
    fn slug(&self) -> &str {
        "go-cobra-command"
    }

    fn description(&self) -> &str {
        "Cobra CLI commands — privileged-CLI surface (gated on cobra)"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Noisy
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.go"]
    }

    fn requires(&self) -> Option<&MatcherGate> {
        static GATE: MatcherGate =
            MatcherGate { tech: &["cobra"], sentinel_files: &[], sentinel_contains: None };
        Some(&GATE)
    }
    fn examples(&self) -> &[&str] {
        &[
            "var rootCmd = &cobra.Command{",
            "cmd := &cobra.Command{Use: \"deploy\"}",
            "\tRun: func(cmd *cobra.Command, args []string) {",
            "\tRunE: func(cmd *cobra.Command, args []string) error {",
            "\tPreRun: func(cmd *cobra.Command, args []string) {",
            "\tPostRun: func(cmd *cobra.Command, args []string) {",
            "rootCmd.PersistentFlags().StringVar(&cfgFile, \"config\", \"\", \"config file\")",
            "rootCmd.PersistentFlags().BoolVar(&verbose, \"verbose\", false, \"verbose output\")",
            "rootCmd.PersistentFlags().IntVar(&port, \"port\", 8080, \"port number\")",
            "rootCmd.AddCommand(deployCmd)",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"_test\.go$").is_match(file_path) {
            return Vec::new();
        }
        regex_matcher(
            "go-cobra-command",
            &[
                (jre!(r"&cobra\.Command\s*\{"), "cobra.Command{} declaration"),
                (
                    jre!(r"\b(?:Run|RunE|PreRun|PostRun)\s*:\s*func\b"),
                    "Run/RunE handler — privileged action body",
                ),
                (jre!(r"\.PersistentFlags\s*\(\s*\)\.(?:String|Bool|Int)Var"), "PersistentFlags()"),
                (jre!(r"\.AddCommand\s*\("), "AddCommand registration"),
            ],
            content,
        )
    }
}
