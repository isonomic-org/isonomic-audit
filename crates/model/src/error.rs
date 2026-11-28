// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Errors, and R1's split of failures into quota (stop the run), transient
//! (retry) and the rest (fail the batch).

use std::sync::LazyLock;

use isonomic_model_protocol::{ErrorKind, HubError};
use regex::Regex;

/// The quota or credit behind the API ran out. As in R1, the first one
/// cancels every in-flight batch and stops the run so a re-run resumes.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("Quota exhausted (Isonomic AI API): {message}")]
pub struct QuotaExhausted {
    /// The API's message, cut to 300 characters as R1 does.
    pub message: String,
}

#[derive(Debug, thiserror::Error)]
pub enum ModelError {
    #[error(transparent)]
    Quota(#[from] QuotaExhausted),
    /// The API refused the request; `status` is the HTTP status.
    #[error("model API error {status}: {}", .error.message)]
    Api { status: u16, error: HubError },
    #[error("model request timed out after {0} s")]
    Timeout(u64),
    #[error("model request failed: {0}")]
    Transport(String),
    #[error("model reply could not be read: {0}")]
    Protocol(String),
    #[error("attestation failed, no source code was sent: {0}")]
    Attestation(String),
    #[error("{0}")]
    Config(String),
    #[error("no recorded exchange matches this request (request digest {0})")]
    Unrecorded(String),
    #[error("cancelled")]
    Cancelled,
}

impl ModelError {
    /// Whether a retry may succeed (R1's `isTransientError`, by status).
    pub fn is_transient(&self) -> bool {
        match self {
            ModelError::Api { status, error } => {
                classify_quota(Some(*status), &error.message).is_none()
                    && (matches!(status, 408 | 429 | 500..=599)
                        || matches!(
                            error.kind,
                            ErrorKind::RateLimited | ErrorKind::Overloaded | ErrorKind::Timeout
                        ))
            }
            ModelError::Timeout(_) | ModelError::Transport(_) => true,
            _ => false,
        }
    }
}

// The provider-neutral part of R1's `classifyQuotaError`: the envelopes and
// prose an API uses for an empty balance. The Isonomic AI API's own codes
// are not known yet (spec assumption A2); add them here when they are.
static QUOTA: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:insufficient_quota|insufficient_funds|quota_exceeded|quota_for_entity_exceeded|billing_error|quota exceeded|quota limit exceeded|exceeded your current quota|credit balance is too low|out of credits|insufficient credits|payment required)\b",
    )
    .expect("static pattern")
});

/// `Some(message)` when an error is a quota stop. HTTP 402 always is.
pub fn classify_quota(status: Option<u16>, message: &str) -> Option<QuotaExhausted> {
    if status == Some(402) || QUOTA.is_match(message) {
        let message: String = message.chars().take(300).collect();
        Some(QuotaExhausted { message })
    } else {
        None
    }
}

static TRANSIENT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:5\d\d|429|temporarily unavailable|timeout|ETIMEDOUT|ECONNRESET|overloaded|rate[_ -]?limit)\b")
        .expect("static pattern")
});

/// R1's `isTransientError` on a message: never for a quota error.
pub fn is_transient(message: &str) -> bool {
    classify_quota(None, message).is_none() && TRANSIENT.is_match(message)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quota_table() {
        for (status, msg, want) in [
            (Some(402), "anything", true),
            (Some(429), "Rate limit reached, retry later", false),
            (Some(429), "{\"error\":{\"type\":\"insufficient_quota\"}}", true),
            (None, "You exceeded your current quota, please check your plan", true),
            (None, "Your credit balance is too low", true),
            (None, "Quota limit exceeded for \"team\". Current spend: $5, limit: $5.", true),
            (Some(500), "internal error", false),
        ] {
            assert_eq!(classify_quota(status, msg).is_some(), want, "{msg}");
        }
        assert_eq!(classify_quota(Some(402), &"x".repeat(400)).unwrap().message.len(), 300);
    }

    #[test]
    fn transient_table() {
        assert!(is_transient("HTTP 503 Service Unavailable"));
        assert!(is_transient("ECONNRESET"));
        assert!(is_transient("rate_limit exceeded"));
        assert!(!is_transient("insufficient_quota (429)"));
        assert!(!is_transient("invalid request"));
    }
}
