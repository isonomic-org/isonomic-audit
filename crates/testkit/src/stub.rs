// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1's `stub-agent.ts`: a deterministic investigator that records
//! its calls and returns canned results, so the pipeline runs end to end
//! with no model. By default it reports one HIGH finding per file with
//! candidates and a true-positive verdict per finding.

use std::future::Future;
use std::pin::Pin;
use std::sync::Mutex;

use async_trait::async_trait;
use isonomic_audit_core::Num;
use isonomic_audit_core::registry::{
    AssessOutput, AssessParams, BatchMeta, CancelToken, ContextOutput, ContextParams,
    InvestigateError, InvestigateOutput, InvestigateParams, InvestigateResult, Investigator,
    RevalidateOutput, RevalidateParams, RevalidateVerdict,
};
use isonomic_audit_core::types::{Confidence, FileRecord, Finding, Severity, Usage, Verdict};
use serde_json::{Map, Value};

/// What one call received.
#[derive(Clone, Debug, PartialEq)]
pub struct StubCall {
    pub batch: Vec<FileRecord>,
    pub prompt_template: String,
    pub project_info: String,
    pub config: Map<String, Value>,
    pub force: bool,
    pub only_finding_ids: Option<Vec<String>>,
}

type InvestigateFn = Box<
    dyn Fn(&InvestigateParams<'_>) -> Result<InvestigateOutput, InvestigateError> + Send + Sync,
>;
/// The future an async investigate hook returns.
pub type StubFuture =
    Pin<Box<dyn Future<Output = Result<InvestigateOutput, InvestigateError>> + Send>>;
type InvestigateAsyncFn = Box<dyn Fn(Vec<FileRecord>, CancelToken) -> StubFuture + Send + Sync>;
type RevalidateFn =
    Box<dyn Fn(&RevalidateParams<'_>) -> Result<RevalidateOutput, InvestigateError> + Send + Sync>;
type ContextFn = Box<
    dyn Fn(&ContextParams<'_>) -> Result<Option<ContextOutput>, InvestigateError> + Send + Sync,
>;

type AssessFn =
    Box<dyn Fn(&AssessParams<'_>) -> Result<Option<AssessOutput>, InvestigateError> + Send + Sync>;

/// What one context-building call received.
#[derive(Clone, Debug, PartialEq)]
pub struct StubContextCall {
    pub file_path: String,
    pub prompt: String,
}

pub struct StubInvestigator {
    agent_type: String,
    pub investigate_calls: Mutex<Vec<StubCall>>,
    pub revalidate_calls: Mutex<Vec<StubCall>>,
    pub context_calls: Mutex<Vec<StubContextCall>>,
    /// The prompt of each assessment call.
    pub assess_calls: Mutex<Vec<String>>,
    investigate_impl: Option<InvestigateFn>,
    investigate_async: Option<InvestigateAsyncFn>,
    revalidate_impl: Option<RevalidateFn>,
    context_impl: Option<ContextFn>,
    assess_impl: Option<AssessFn>,
}

impl Default for StubInvestigator {
    fn default() -> Self {
        StubInvestigator {
            agent_type: "stub".to_owned(),
            investigate_calls: Mutex::new(Vec::new()),
            revalidate_calls: Mutex::new(Vec::new()),
            context_calls: Mutex::new(Vec::new()),
            assess_calls: Mutex::new(Vec::new()),
            investigate_impl: None,
            investigate_async: None,
            revalidate_impl: None,
            context_impl: None,
            assess_impl: None,
        }
    }
}

fn stub_usage() -> Usage {
    Usage {
        input_tokens: Num::from(1u32),
        output_tokens: Num::from(1u32),
        cache_read_input_tokens: Num::from(0u32),
        cache_creation_input_tokens: Num::from(0u32),
        extra: Default::default(),
    }
}

/// The default result for one file.
pub fn stub_finding(rec: &FileRecord) -> Option<Finding> {
    let c = rec.candidates.first()?;
    Some(Finding {
        finding_id: None,
        severity: Severity::High,
        vuln_slug: c.vuln_slug.clone(),
        title: format!("stub finding for {}", rec.file_path),
        description: "stub investigation result".to_owned(),
        line_numbers: if c.line_numbers.is_empty() {
            vec![Num::from(1u32)]
        } else {
            c.line_numbers.clone()
        },
        recommendation: "stub: fix it".to_owned(),
        confidence: Confidence::Medium,
        triage: None,
        revalidation: None,
        produced_by_run_id: None,
        extra: Default::default(),
    })
}

impl StubInvestigator {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_type(mut self, t: &str) -> Self {
        self.agent_type = t.to_owned();
        self
    }

    pub fn with_investigate(
        mut self,
        f: impl Fn(&InvestigateParams<'_>) -> Result<InvestigateOutput, InvestigateError>
        + Send
        + Sync
        + 'static,
    ) -> Self {
        self.investigate_impl = Some(Box::new(f));
        self
    }

    /// An investigate hook that can wait, for example on the cancel token.
    pub fn with_investigate_async(
        mut self,
        f: impl Fn(Vec<FileRecord>, CancelToken) -> StubFuture + Send + Sync + 'static,
    ) -> Self {
        self.investigate_async = Some(Box::new(f));
        self
    }

    pub fn with_revalidate(
        mut self,
        f: impl Fn(&RevalidateParams<'_>) -> Result<RevalidateOutput, InvestigateError>
        + Send
        + Sync
        + 'static,
    ) -> Self {
        self.revalidate_impl = Some(Box::new(f));
        self
    }

    /// The context-building answer; by default `stub context for <path>`,
    /// with no token use.
    pub fn with_context(
        mut self,
        f: impl Fn(&ContextParams<'_>) -> Result<Option<ContextOutput>, InvestigateError>
        + Send
        + Sync
        + 'static,
    ) -> Self {
        self.context_impl = Some(Box::new(f));
        self
    }

    /// The assessment answer; by default there is no assessment pass.
    pub fn with_assess(
        mut self,
        f: impl Fn(&AssessParams<'_>) -> Result<Option<AssessOutput>, InvestigateError>
        + Send
        + Sync
        + 'static,
    ) -> Self {
        self.assess_impl = Some(Box::new(f));
        self
    }
}

#[async_trait]
impl Investigator for StubInvestigator {
    fn agent_type(&self) -> &str {
        &self.agent_type
    }

    async fn investigate(
        &self,
        p: InvestigateParams<'_>,
    ) -> Result<InvestigateOutput, InvestigateError> {
        self.investigate_calls.lock().expect("calls").push(StubCall {
            batch: p.batch.to_vec(),
            prompt_template: p.prompt_template.clone(),
            project_info: p.project_info.clone(),
            config: p.config.clone(),
            force: false,
            only_finding_ids: None,
        });
        if let Some(f) = &self.investigate_impl {
            return f(&p);
        }
        if let Some(f) = &self.investigate_async {
            return f(p.batch.to_vec(), p.cancel.clone()).await;
        }
        Ok(InvestigateOutput {
            results: p
                .batch
                .iter()
                .map(|rec| InvestigateResult {
                    file_path: rec.file_path.clone(),
                    findings: stub_finding(rec).into_iter().collect(),
                })
                .collect(),
            meta: BatchMeta {
                duration_ms: 1.0,
                duration_api_ms: Some(1.0),
                num_turns: Some(1.0),
                usage: Some(stub_usage()),
                ..Default::default()
            },
        })
    }

    async fn revalidate(
        &self,
        p: RevalidateParams<'_>,
    ) -> Result<RevalidateOutput, InvestigateError> {
        self.revalidate_calls.lock().expect("calls").push(StubCall {
            batch: p.batch.to_vec(),
            prompt_template: String::new(),
            project_info: p.project_info.clone(),
            config: p.config.clone(),
            force: p.force,
            only_finding_ids: p.only_finding_ids.clone(),
        });
        if let Some(f) = &self.revalidate_impl {
            return f(&p);
        }
        Ok(RevalidateOutput {
            verdicts: p
                .batch
                .iter()
                .flat_map(|rec| {
                    rec.findings.iter().map(|f| RevalidateVerdict {
                        finding_id: None,
                        file_path: Some(rec.file_path.clone()),
                        title: Some(f.title.clone()),
                        verdict: Verdict::TruePositive,
                        reasoning: "stub: confirmed".to_owned(),
                        adjusted_severity: None,
                        duplicate_of: None,
                    })
                })
                .collect(),
            meta: BatchMeta { duration_ms: 1.0, usage: Some(stub_usage()), ..Default::default() },
            ..Default::default()
        })
    }

    async fn build_context(
        &self,
        p: ContextParams<'_>,
    ) -> Result<Option<ContextOutput>, InvestigateError> {
        self.context_calls
            .lock()
            .expect("calls")
            .push(StubContextCall { file_path: p.file_path.to_owned(), prompt: p.prompt.clone() });
        if let Some(f) = &self.context_impl {
            return f(&p);
        }
        Ok(Some(ContextOutput {
            text: format!("stub context for {}", p.file_path),
            meta: BatchMeta { duration_ms: 1.0, ..Default::default() },
        }))
    }

    async fn assess(&self, p: AssessParams<'_>) -> Result<Option<AssessOutput>, InvestigateError> {
        self.assess_calls.lock().expect("calls").push(p.prompt.clone());
        match &self.assess_impl {
            Some(f) => f(&p),
            None => Ok(None),
        }
    }
}
