// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The on-disk data model, field for field as R1's `types.ts` and
//! `schemas.ts` at the pin (docs/reference.md).
//!
//! JSON names are camelCase. Every object keeps the fields it does not
//! know in `extra`, so a record written by a newer tool survives a round
//! trip here (Isonomic change: R1 drops them).

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::num::Num;

/// Fields this version does not know, kept as read.
pub type Extra = Map<String, Value>;

fn is_empty_extra(extra: &Extra) -> bool {
    extra.is_empty()
}

// --- Run tracking ---

/// What a run did.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RunType {
    Scan,
    Process,
    Revalidate,
}

/// Where a run is in its life.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RunPhase {
    Running,
    Done,
    Error,
}

/// Whole-repo scan or a scan bounded to a file list.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ScanMode {
    Full,
    Files,
}

/// Whether `process` took work from the scan queue or a given file list.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum InvocationMode {
    Scan,
    Direct,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScannerConfig {
    pub matcher_slugs: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<ScanMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_count: Option<Num>,
    #[serde(flatten, skip_serializing_if = "is_empty_extra")]
    pub extra: Extra,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProcessorConfig {
    pub agent_type: String,
    pub model: String,
    pub model_config: Map<String, Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub invocation_mode: Option<InvocationMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    #[serde(flatten, skip_serializing_if = "is_empty_extra")]
    pub extra: Extra,
}

/// Run counters. Every field is optional, as in R1.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RunStats {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub files_scanned: Option<Num>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub candidates_found: Option<Num>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub files_processed: Option<Num>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub findings_count: Option<Num>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_cost_usd: Option<Num>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_input_tokens: Option<Num>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_output_tokens: Option<Num>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_duration_ms: Option<Num>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub findings_revalidated: Option<Num>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub true_positives: Option<Num>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub false_positives: Option<Num>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fixed: Option<Num>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uncertain: Option<Num>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duplicates: Option<Num>,
    #[serde(flatten, skip_serializing_if = "is_empty_extra")]
    pub extra: Extra,
}

/// One run's metadata, stored at `runs/<runId>.json`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RunMeta {
    pub run_id: String,
    pub project_id: String,
    pub root_path: String,
    pub created_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub completed_at: Option<String>,
    #[serde(rename = "type")]
    pub kind: RunType,
    pub phase: RunPhase,
    /// Process id of the run owner, for crash detection on the same host.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<Num>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scanner_config: Option<ScannerConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub processor_config: Option<ProcessorConfig>,
    pub stats: RunStats,
    #[serde(flatten, skip_serializing_if = "is_empty_extra")]
    pub extra: Extra,
}

// --- Scanner match ---

/// One matcher hit on a file.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CandidateMatch {
    pub vuln_slug: String,
    /// 1-indexed source lines.
    pub line_numbers: Vec<Num>,
    pub snippet: String,
    pub matched_pattern: String,
    #[serde(flatten, skip_serializing_if = "is_empty_extra")]
    pub extra: Extra,
}

impl CandidateMatch {
    /// A hit with whole line numbers.
    pub fn new(slug: &str, lines: &[u32], snippet: String, pattern: &str) -> Self {
        CandidateMatch {
            vuln_slug: slug.to_owned(),
            line_numbers: lines.iter().map(|&n| Num::from(n)).collect(),
            snippet,
            matched_pattern: pattern.to_owned(),
            extra: Extra::new(),
        }
    }
}

// --- Analysis history ---

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SkippedFile {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_path: Option<String>,
    pub reason: String,
    #[serde(flatten, skip_serializing_if = "is_empty_extra")]
    pub extra: Extra,
}

/// What the model said when asked whether it refused or skipped work.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RefusalReport {
    pub refused: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub skipped: Option<Vec<SkippedFile>>,
    /// The model's reply to the follow-up, trimmed, for debugging.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw: Option<String>,
    #[serde(flatten, skip_serializing_if = "is_empty_extra")]
    pub extra: Extra,
}

/// Which run type wrote an analysis entry. Missing means `process`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AnalysisPhase {
    Process,
    Revalidate,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Usage {
    pub input_tokens: Num,
    pub output_tokens: Num,
    pub cache_read_input_tokens: Num,
    pub cache_creation_input_tokens: Num,
    #[serde(flatten, skip_serializing_if = "is_empty_extra")]
    pub extra: Extra,
}

/// One investigation or revalidation of a file. Append-only.
///
/// R1 also writes a backend-specific stderr tail here. It is not modelled:
/// it lands in `extra`, is kept in place on rewrite, and is never written
/// by this tool.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AnalysisEntry {
    pub run_id: String,
    pub investigated_at: String,
    pub duration_ms: Num,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_api_ms: Option<Num>,
    /// This tool writes `isonomic`.
    pub agent_type: String,
    pub model: String,
    pub model_config: Map<String, Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_session_id: Option<String>,
    pub finding_count: Num,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub num_turns: Option<Num>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub phase: Option<AnalysisPhase>,
    /// Per-file share of the batch cost.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cost_usd: Option<Num>,
    /// Per-file share of the batch usage.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usage: Option<Usage>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refusal: Option<RefusalReport>,
    /// The `--reinvestigate <N>` wave this entry belongs to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reinvestigate_marker: Option<Num>,
    #[serde(flatten, skip_serializing_if = "is_empty_extra")]
    pub extra: Extra,
}

impl AnalysisEntry {
    /// The phase, treating a missing one as `process`, as R1 does.
    pub fn effective_phase(&self) -> AnalysisPhase {
        self.phase.unwrap_or(AnalysisPhase::Process)
    }
}

// --- Findings ---

/// Severity, most severe first in declaration order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Severity {
    #[serde(rename = "CRITICAL")]
    Critical,
    #[serde(rename = "HIGH")]
    High,
    #[serde(rename = "MEDIUM")]
    Medium,
    #[serde(rename = "HIGH_BUG")]
    HighBug,
    #[serde(rename = "BUG")]
    Bug,
    #[serde(rename = "LOW")]
    Low,
}

impl Severity {
    pub const ALL: [Severity; 6] = [
        Severity::Critical,
        Severity::High,
        Severity::Medium,
        Severity::HighBug,
        Severity::Bug,
        Severity::Low,
    ];

    /// The JSON spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Critical => "CRITICAL",
            Severity::High => "HIGH",
            Severity::Medium => "MEDIUM",
            Severity::HighBug => "HIGH_BUG",
            Severity::Bug => "BUG",
            Severity::Low => "LOW",
        }
    }

    /// Parses the JSON spelling.
    pub fn parse(s: &str) -> Option<Severity> {
        Severity::ALL.into_iter().find(|v| v.as_str() == s)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Confidence {
    High,
    Medium,
    Low,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Verdict {
    TruePositive,
    FalsePositive,
    Fixed,
    Uncertain,
    /// Set by people, never by the model: a real issue the team accepts.
    AcceptedRisk,
    /// Same issue as another finding in the file, named in `duplicateOf`.
    Duplicate,
}

impl Verdict {
    /// The JSON spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            Verdict::TruePositive => "true-positive",
            Verdict::FalsePositive => "false-positive",
            Verdict::Fixed => "fixed",
            Verdict::Uncertain => "uncertain",
            Verdict::AcceptedRisk => "accepted-risk",
            Verdict::Duplicate => "duplicate",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Revalidation {
    pub verdict: Verdict,
    pub reasoning: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub adjusted_severity: Option<Severity>,
    /// The primary finding's ID (or title, on older records). Set only on
    /// a `duplicate` verdict.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duplicate_of: Option<String>,
    pub revalidated_at: String,
    pub run_id: String,
    pub model: String,
    #[serde(flatten, skip_serializing_if = "is_empty_extra")]
    pub extra: Extra,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Priority {
    P0,
    P1,
    P2,
    #[serde(rename = "skip")]
    Skip,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Exploitability {
    Trivial,
    Moderate,
    Difficult,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Impact {
    Critical,
    High,
    Medium,
    Low,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Triage {
    pub priority: Priority,
    pub exploitability: Exploitability,
    pub impact: Impact,
    pub reasoning: String,
    pub triaged_at: String,
    pub model: String,
    #[serde(flatten, skip_serializing_if = "is_empty_extra")]
    pub extra: Extra,
}

/// One issue the model found in a file.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Finding {
    /// `finding_` plus 16 hex characters; see [`crate::finding_id`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finding_id: Option<String>,
    pub severity: Severity,
    pub vuln_slug: String,
    pub title: String,
    pub description: String,
    pub line_numbers: Vec<Num>,
    pub recommendation: String,
    pub confidence: Confidence,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub triage: Option<Triage>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revalidation: Option<Revalidation>,
    /// The run that first appended this finding. Never changed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub produced_by_run_id: Option<String>,
    #[serde(flatten, skip_serializing_if = "is_empty_extra")]
    pub extra: Extra,
}

// --- Ownership ---

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct OwnershipContributor {
    pub email: String,
    pub name: String,
    pub github_username: String,
    pub score: Num,
    pub context: String,
    pub last_contrib: String,
    #[serde(flatten, skip_serializing_if = "is_empty_extra")]
    pub extra: Extra,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct EscalationManager {
    pub email: String,
    pub slack_user_id: String,
    #[serde(flatten, skip_serializing_if = "is_empty_extra")]
    pub extra: Extra,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct EscalationOncall {
    pub name: String,
    pub email: String,
    pub slack_user_id: String,
    pub github_username: String,
    #[serde(flatten, skip_serializing_if = "is_empty_extra")]
    pub extra: Extra,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct OwnershipEscalationTeam {
    pub name: String,
    pub slug: String,
    pub source: String,
    pub escalation_path_id: String,
    /// Required and nullable, as in R1.
    pub slack_channel_id: Option<String>,
    pub manager: EscalationManager,
    pub current_oncall: EscalationOncall,
    #[serde(flatten, skip_serializing_if = "is_empty_extra")]
    pub extra: Extra,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct OwnershipApprover {
    pub owner: String,
    pub owner_type: String,
    /// Required and nullable, as in R1.
    pub pattern: Option<String>,
    pub is_primary: bool,
    pub is_direct: bool,
    #[serde(flatten, skip_serializing_if = "is_empty_extra")]
    pub extra: Extra,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OwnershipData {
    pub contributors: Vec<OwnershipContributor>,
    pub escalation_teams: Vec<OwnershipEscalationTeam>,
    pub approvers: Vec<OwnershipApprover>,
    pub fetched_at: String,
    #[serde(flatten, skip_serializing_if = "is_empty_extra")]
    pub extra: Extra,
}

// --- File record ---

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FileStatus {
    Pending,
    Processing,
    Analyzed,
    Error,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Committer {
    pub name: String,
    pub email: String,
    pub date: String,
    #[serde(flatten, skip_serializing_if = "is_empty_extra")]
    pub extra: Extra,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GitInfo {
    pub recent_committers: Vec<Committer>,
    pub enriched_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ownership: Option<OwnershipData>,
    #[serde(flatten, skip_serializing_if = "is_empty_extra")]
    pub extra: Extra,
}

/// The per-file accumulator at `files/<source path>.json`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FileRecord {
    pub file_path: String,
    pub project_id: String,
    pub candidates: Vec<CandidateMatch>,
    pub last_scanned_at: String,
    pub last_scanned_run_id: String,
    pub file_hash: String,
    pub findings: Vec<Finding>,
    pub analysis_history: Vec<AnalysisEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git_info: Option<GitInfo>,
    pub status: FileStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub locked_by_run_id: Option<String>,
    /// When the lock was taken; see [`crate::lock`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub locked_at: Option<String>,
    #[serde(flatten, skip_serializing_if = "is_empty_extra")]
    pub extra: Extra,
}

impl FileRecord {
    /// A fresh pending record, as R1's scanner creates one.
    pub fn new(project_id: &str, file_path: &str) -> Self {
        FileRecord {
            file_path: file_path.to_owned(),
            project_id: project_id.to_owned(),
            candidates: Vec::new(),
            last_scanned_at: String::new(),
            last_scanned_run_id: String::new(),
            file_hash: String::new(),
            findings: Vec::new(),
            analysis_history: Vec::new(),
            git_info: None,
            status: FileStatus::Pending,
            locked_by_run_id: None,
            locked_at: None,
            extra: Extra::new(),
        }
    }
}

// --- Project ---

/// `project.json`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProjectConfig {
    pub project_id: String,
    pub root_path: String,
    pub created_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub github_url: Option<String>,
    #[serde(flatten, skip_serializing_if = "is_empty_extra")]
    pub extra: Extra,
}
