// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The attestation hook. In isonomic mode the client verifies the endpoint
//! before its first request and sends no source code if that fails. The
//! real verifier lands at Milestone 5; until then [`NotYetAvailable`] fails
//! closed, and only `ai.attestation = "off"` (giving [`Unverified`]) lets
//! requests through.

use async_trait::async_trait;

/// What a verifier established about an endpoint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttestationReport {
    pub endpoint: String,
    /// Whether the evidence was checked; `false` only for [`Unverified`].
    pub verified: bool,
    pub detail: String,
}

#[async_trait]
pub trait Attestor: Send + Sync {
    async fn verify(&self, endpoint: &str) -> Result<AttestationReport, String>;
}

/// Fails closed: no verifier exists before Milestone 5.
pub struct NotYetAvailable;

#[async_trait]
impl Attestor for NotYetAvailable {
    async fn verify(&self, endpoint: &str) -> Result<AttestationReport, String> {
        Err(format!(
            "no attestation verifier is available yet for {endpoint}; set ai.attestation = \"off\" to send without one"
        ))
    }
}

/// `ai.attestation = "off"`: passes, and says so in its report.
pub struct Unverified;

#[async_trait]
impl Attestor for Unverified {
    async fn verify(&self, endpoint: &str) -> Result<AttestationReport, String> {
        Ok(AttestationReport {
            endpoint: endpoint.to_owned(),
            verified: false,
            detail: "attestation is off in the config".into(),
        })
    }
}
