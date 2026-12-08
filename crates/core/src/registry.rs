// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Extension points (port of R1's `plugin.ts` and its registry).
//!
//! Isonomic change: extension points are Rust traits compiled in; there is
//! no plugin loading. Matchers, investigators and notifiers are additive;
//! ownership, people and executor are single slots where the last one set
//! wins.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use async_trait::async_trait;
use serde_json::{Map, Value};

use crate::types::{
    CandidateMatch, FileRecord, Finding, OwnershipData, RefusalReport, Severity, Usage, Verdict,
};

// --- Matchers ---

/// How false-positive-prone a matcher is; precise ones are processed first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NoiseTier {
    Precise,
    Normal,
    Noisy,
}

impl NoiseTier {
    pub fn as_str(self) -> &'static str {
        match self {
            NoiseTier::Precise => "precise",
            NoiseTier::Normal => "normal",
            NoiseTier::Noisy => "noisy",
        }
    }
}

/// A content check on a sentinel file: receives its relative path and text.
pub type SentinelCheck = fn(&str, &str) -> bool;

/// Whether a matcher runs at all on a repository, resolved once per scan.
#[derive(Clone, Debug, Default)]
pub struct MatcherGate {
    /// Any of these detected tech tags.
    pub tech: &'static [&'static str],
    /// Any of these paths (globs allowed) exists under the root.
    pub sentinel_files: &'static [&'static str],
    /// When a sentinel matches, its content must also pass this check.
    pub sentinel_contains: Option<SentinelCheck>,
}

/// A regex-driven candidate finder.
pub trait Matcher: Send + Sync {
    fn slug(&self) -> &str;
    fn description(&self) -> &str;
    fn noise_tier(&self) -> NoiseTier;
    fn file_patterns(&self) -> &[&str];
    fn requires(&self) -> Option<&MatcherGate> {
        None
    }
    /// Snippets this matcher must flag; checked by the examples test.
    fn examples(&self) -> &[&str] {
        &[]
    }
    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch>;
}

/// A candidate finder that sees the whole project where a matcher sees one
/// file (spec 5.10, Isonomic addition). Its results are ordinary candidates
/// in the same file records.
pub trait ProjectAnalyzer: Send + Sync {
    /// Also the prefix of every slug it produces (`sol` gives `sol-...`).
    fn id(&self) -> &'static str;
    /// The tech gate, as for matchers.
    fn requires(&self) -> &MatcherGate;
    /// `files` are root-relative, and so are the paths returned.
    fn analyze(&self, root: &Path, files: &[PathBuf]) -> Vec<(PathBuf, CandidateMatch)>;
    /// The tier of a slug this analyzer produces; `None` for any other.
    fn noise_tier(&self, _slug: &str) -> Option<NoiseTier> {
        None
    }
    /// Whether a candidate with this slug on a changed file fails the
    /// direct-mode scan (spec 8).
    fn fails_scan(&self, _slug: &str) -> bool {
        false
    }
    /// Lines for the scan summary about the last `analyze` call: what was
    /// skipped and why.
    fn notes(&self) -> Vec<String> {
        Vec::new()
    }
    /// Why the last `analyze` call could not do its work at all, such as
    /// a worker process that cannot be started. Unlike a note, this fails
    /// the scan.
    fn error(&self) -> Option<String> {
        None
    }
}

// --- Investigation ---

/// Cancels in-flight work, for example when the quota runs out.
#[derive(Clone, Debug, Default)]
pub struct CancelToken(Arc<(AtomicBool, tokio::sync::Notify)>);

impl CancelToken {
    pub fn new() -> Self {
        CancelToken::default()
    }
    pub fn cancel(&self) {
        self.0.0.store(true, Ordering::SeqCst);
        self.0.1.notify_waiters();
    }
    pub fn is_cancelled(&self) -> bool {
        self.0.0.load(Ordering::SeqCst)
    }
    /// Resolves once [`CancelToken::cancel`] has been called.
    pub async fn cancelled(&self) {
        loop {
            let notified = self.0.1.notified();
            if self.is_cancelled() {
                return;
            }
            notified.await;
        }
    }
}

/// Counts what a run spends as it is spent, across every batch, against
/// the run's limits: tokens, reported cost, and replies that came with no
/// usage. An investigator adds each model response as it arrives, so the
/// count includes batches that later fail and batches in flight, and
/// winds a batch down once the run is over a limit.
#[derive(Clone, Debug, Default)]
pub struct TokenMeter(Arc<MeterInner>);

#[derive(Debug, Default)]
struct MeterInner {
    tokens: AtomicU64,
    token_limit: Option<u64>,
    cost_usd: std::sync::Mutex<f64>,
    cost_limit: Option<f64>,
    replies: AtomicU64,
    unreported: AtomicU64,
    /// A reply without usage spends the token limit.
    require_usage: bool,
}

impl TokenMeter {
    pub fn new() -> Self {
        TokenMeter::default()
    }
    pub fn with_limit(limit: Option<u64>) -> Self {
        TokenMeter::with_limits(limit, None)
    }
    /// A meter with a token limit and a cost limit in US dollars.
    pub fn with_limits(tokens: Option<u64>, cost_usd: Option<f64>) -> Self {
        TokenMeter::with_budget(tokens, cost_usd, false)
    }
    /// As [`TokenMeter::with_limits`]. With `require_usage` and a token
    /// limit, a reply that reports no usage counts as the limit spent,
    /// since the limit could not be enforced.
    pub fn with_budget(tokens: Option<u64>, cost_usd: Option<f64>, require_usage: bool) -> Self {
        TokenMeter(Arc::new(MeterInner {
            token_limit: tokens,
            cost_limit: cost_usd,
            require_usage,
            ..MeterInner::default()
        }))
    }
    pub fn add(&self, tokens: u64) {
        self.0.tokens.fetch_add(tokens, Ordering::SeqCst);
    }
    /// One model reply: its tokens and price, as far as it reported them.
    /// A reply with neither token count is counted as unreported.
    pub fn add_reply(&self, input: Option<u64>, output: Option<u64>, cost_usd: Option<f64>) {
        self.add(input.unwrap_or(0).saturating_add(output.unwrap_or(0)));
        self.0.replies.fetch_add(1, Ordering::SeqCst);
        if input.is_none() && output.is_none() {
            self.0.unreported.fetch_add(1, Ordering::SeqCst);
        }
        if let Some(c) = cost_usd.filter(|c| c.is_finite() && *c > 0.0) {
            *self.0.cost_usd.lock().unwrap_or_else(|e| e.into_inner()) += c;
        }
    }
    pub fn total(&self) -> u64 {
        self.0.tokens.load(Ordering::SeqCst)
    }
    /// The cost the replies reported so far.
    pub fn cost_usd(&self) -> f64 {
        *self.0.cost_usd.lock().unwrap_or_else(|e| e.into_inner())
    }
    /// Replies counted by [`TokenMeter::add_reply`].
    pub fn replies(&self) -> u64 {
        self.0.replies.load(Ordering::SeqCst)
    }
    /// Replies that reported no token usage.
    pub fn unreported(&self) -> u64 {
        self.0.unreported.load(Ordering::SeqCst)
    }
    /// The run has spent its token limit, or cannot tell whether it has.
    pub fn exhausted(&self) -> bool {
        self.0.token_limit.is_some_and(|max| self.total() >= max) || self.usage_missing()
    }
    /// Usage is required for the token limit and a reply reported none.
    pub fn usage_missing(&self) -> bool {
        self.0.require_usage && self.0.token_limit.is_some() && self.unreported() > 0
    }
    pub fn has_cost_limit(&self) -> bool {
        self.0.cost_limit.is_some()
    }
    /// The run has spent its cost limit.
    pub fn cost_exhausted(&self) -> bool {
        self.0.cost_limit.is_some_and(|max| self.cost_usd() >= max)
    }
}

/// A progress event from an investigator.
#[derive(Clone, Debug, PartialEq)]
pub struct AgentProgress {
    pub kind: ProgressKind,
    pub message: String,
    pub candidate_file: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProgressKind {
    Started,
    ToolUse,
    Thinking,
    Complete,
    Error,
}

pub type ProgressSink<'a> = &'a (dyn Fn(AgentProgress) + Send + Sync);

pub struct InvestigateParams<'a> {
    pub batch: &'a [FileRecord],
    pub project_root: PathBuf,
    pub prompt_template: String,
    pub project_info: String,
    pub config: Map<String, Value>,
    pub cancel: CancelToken,
    pub project_id: String,
    pub on_progress: ProgressSink<'a>,
    /// The run's token count; see [`TokenMeter`].
    pub tokens: TokenMeter,
}

#[derive(Clone, Debug, PartialEq)]
pub struct InvestigateResult {
    pub file_path: String,
    pub findings: Vec<Finding>,
}

/// Batch-level cost and timing, split per file by the pipeline.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct BatchMeta {
    pub duration_ms: f64,
    pub duration_api_ms: Option<f64>,
    pub num_turns: Option<f64>,
    pub cost_usd: Option<f64>,
    pub agent_session_id: Option<String>,
    pub usage: Option<Usage>,
    pub refusal: Option<RefusalReport>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct InvestigateOutput {
    pub results: Vec<InvestigateResult>,
    pub meta: BatchMeta,
}

pub struct RevalidateParams<'a> {
    pub batch: &'a [FileRecord],
    pub project_root: PathBuf,
    pub project_info: String,
    pub config: Map<String, Value>,
    /// Re-check findings that already have a verdict.
    pub force: bool,
    /// Restrict the prompt to exactly these findings.
    pub only_finding_ids: Option<Vec<String>>,
    pub cancel: CancelToken,
    pub project_id: String,
    pub on_progress: ProgressSink<'a>,
    /// The run's token count; see [`TokenMeter`].
    pub tokens: TokenMeter,
}

#[derive(Clone, Debug, PartialEq)]
pub struct RevalidateVerdict {
    pub finding_id: Option<String>,
    pub file_path: Option<String>,
    pub title: Option<String>,
    pub verdict: Verdict,
    pub reasoning: String,
    pub adjusted_severity: Option<Severity>,
    pub duplicate_of: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RawResponseKind {
    Initial,
    JsonRepair,
    IdRepair,
}

#[derive(Clone, Debug, PartialEq)]
pub struct RevalidateRawResponse {
    pub kind: RawResponseKind,
    pub prompt: Option<String>,
    pub raw_text: String,
    pub parsed_count: Option<usize>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct RevalidateOutput {
    pub verdicts: Vec<RevalidateVerdict>,
    pub meta: BatchMeta,
    pub raw_responses: Vec<RevalidateRawResponse>,
    pub repair_attempts: usize,
}

/// One file's context-building pass (spec 5.10): a tool-less turn whose
/// answer records what each function assumes and guarantees.
pub struct ContextParams<'a> {
    pub file_path: &'a str,
    /// The whole prompt, the file's source included.
    pub prompt: String,
    pub config: Map<String, Value>,
    pub cancel: CancelToken,
    pub project_id: String,
    /// The run's token count; see [`TokenMeter`].
    pub tokens: TokenMeter,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct ContextOutput {
    pub text: String,
    pub meta: BatchMeta,
}

/// What a pass has spent so far, kept up to date as each reply arrives,
/// so a pass that is stopped or fails still reports what it used.
#[derive(Clone, Debug, Default)]
pub struct Spend(Arc<std::sync::Mutex<SpendTotals>>);

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct SpendTotals {
    pub turns: u64,
    pub input_tokens: u64,
    pub output_tokens: u64,
    /// `None` until a reply reports a price.
    pub cost_usd: Option<f64>,
}

impl Spend {
    pub fn new() -> Self {
        Spend::default()
    }
    /// One reply's use.
    pub fn add(&self, input_tokens: u64, output_tokens: u64, cost_usd: Option<f64>) {
        let mut t = self.0.lock().unwrap_or_else(|e| e.into_inner());
        t.turns += 1;
        t.input_tokens += input_tokens;
        t.output_tokens += output_tokens;
        if let Some(c) = cost_usd {
            *t.cost_usd.get_or_insert(0.0) += c;
        }
    }
    pub fn totals(&self) -> SpendTotals {
        *self.0.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// One whole-project assessment pass (`report --maturity`): the prompt,
/// the investigator's read-only tools over the project, and the answer's
/// text, under the token meter's limit and a cost limit.
pub struct AssessParams<'a> {
    pub project_root: PathBuf,
    pub prompt: String,
    pub config: Map<String, Value>,
    pub cancel: CancelToken,
    pub project_id: String,
    pub on_progress: ProgressSink<'a>,
    /// The pass's token count and limit; see [`TokenMeter`].
    pub tokens: TokenMeter,
    /// The pass asks for its answer once it has cost this much.
    pub max_cost_usd: Option<f64>,
    /// Every reply's use is added here as it arrives.
    pub spend: Spend,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct AssessOutput {
    pub text: String,
    pub meta: BatchMeta,
    /// The limit that cut the tool turns short, if one did: the answer
    /// came from the final-answer ask.
    pub limit: Option<String>,
}

/// Why an investigator stopped. Quota errors stop the whole run cleanly.
#[derive(Debug, thiserror::Error)]
pub enum InvestigateError {
    #[error("quota exhausted: {0}")]
    QuotaExhausted(String),
    #[error("cancelled")]
    Cancelled,
    #[error("{0}")]
    Failed(String),
}

/// Investigates batches and re-checks findings (R1's agent plugin).
#[async_trait]
pub trait Investigator: Send + Sync {
    /// The value written to `agentType`.
    fn agent_type(&self) -> &str;
    async fn investigate(
        &self,
        params: InvestigateParams<'_>,
    ) -> Result<InvestigateOutput, InvestigateError>;
    async fn revalidate(
        &self,
        params: RevalidateParams<'_>,
    ) -> Result<RevalidateOutput, InvestigateError>;
    /// The context-building pass. `None`: this investigator has none, and
    /// lens passes run without context.
    async fn build_context(
        &self,
        _params: ContextParams<'_>,
    ) -> Result<Option<ContextOutput>, InvestigateError> {
        Ok(None)
    }
    /// The whole-project assessment pass. `None`: this investigator has
    /// none.
    async fn assess(
        &self,
        _params: AssessParams<'_>,
    ) -> Result<Option<AssessOutput>, InvestigateError> {
        Ok(None)
    }
}

// --- Notifiers, ownership, people, executor ---

#[derive(Clone, Debug, PartialEq)]
pub struct FindingNotification {
    pub notifier_name: String,
    pub notified_at: String,
    pub external_id: Option<String>,
    pub external_url: Option<String>,
}

#[async_trait]
pub trait Notifier: Send + Sync {
    fn name(&self) -> &str;
    async fn notify(
        &self,
        finding: &Finding,
        record: &FileRecord,
        project_id: &str,
    ) -> Result<FindingNotification, String>;
}

#[async_trait]
pub trait Ownership: Send + Sync {
    fn name(&self) -> &str;
    /// `None` means "not configured or not available", a soft failure.
    async fn fetch_ownership(&self, file_path: &str, repo: &str) -> Option<OwnershipData>;
    /// Whether the provider needs the `owner/repo` from the origin remote.
    /// R1's providers all do; one that reads the checkout (CODEOWNERS)
    /// does not, and is then asked with an empty `repo`.
    fn needs_repo(&self) -> bool {
        true
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Person {
    pub name: String,
    pub email: String,
    pub title: Option<String>,
    pub department: Option<String>,
    pub profile_url: Option<String>,
    pub manager_key: Option<String>,
}

#[async_trait]
pub trait People: Send + Sync {
    fn name(&self) -> &str;
    async fn lookup(&self, query: &str) -> Option<Person>;
    async fn lookup_manager(&self, _person: &Person) -> Option<Person> {
        None
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct ExecutorLaunchRequest {
    pub project_id: String,
    pub command: String,
    pub files: Vec<String>,
    pub parallelism: Option<usize>,
    pub timeout_ms: Option<u64>,
}

/// Runs a subcommand somewhere. v1 ships the local executor only.
#[async_trait]
pub trait Executor: Send + Sync {
    fn name(&self) -> &str;
    async fn launch(&self, req: ExecutorLaunchRequest) -> Result<String, String>;
    async fn collect(&self, run_id: &str) -> Result<(), String>;
}

/// Everything compiled in, merged.
#[derive(Default, Clone)]
pub struct Registry {
    pub matchers: Vec<Arc<dyn Matcher>>,
    pub investigators: Vec<Arc<dyn Investigator>>,
    pub notifiers: Vec<Arc<dyn Notifier>>,
    pub ownership: Option<Arc<dyn Ownership>>,
    pub people: Option<Arc<dyn People>>,
    pub executor: Option<Arc<dyn Executor>>,
}

impl Registry {
    pub fn add_matcher(&mut self, m: Arc<dyn Matcher>) {
        self.matchers.push(m);
    }
    pub fn add_investigator(&mut self, i: Arc<dyn Investigator>) {
        self.investigators.push(i);
    }
    pub fn add_notifier(&mut self, n: Arc<dyn Notifier>) {
        self.notifiers.push(n);
    }
    /// Last one set wins.
    pub fn set_ownership(&mut self, o: Arc<dyn Ownership>) {
        self.ownership = Some(o);
    }
    /// Last one set wins.
    pub fn set_people(&mut self, p: Arc<dyn People>) {
        self.people = Some(p);
    }
    /// Last one set wins.
    pub fn set_executor(&mut self, e: Arc<dyn Executor>) {
        self.executor = Some(e);
    }
    pub fn investigator(&self, agent_type: &str) -> Option<Arc<dyn Investigator>> {
        self.investigators.iter().rev().find(|i| i.agent_type() == agent_type).cloned()
    }
}
