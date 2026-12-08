// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! A client from the `[ai]` table.

use std::path::PathBuf;
use std::sync::Arc;

use isonomic_audit_core::config::{AiConfig, AiMode, Attestation, DEFAULT_BASE_URL};

use crate::attest::{Attestor, NotYetAvailable, Unverified};
use crate::error::ModelError;
use crate::http::{ApiKey, HttpClient, RetryPolicy};
use crate::replay::ReplayClient;
use crate::{ModelClient, ModelDescription};

/// What building a client needs beyond `[ai]`.
#[derive(Clone, Debug, Default)]
pub struct ClientConfig {
    /// Overrides `ai.model` (the `--model` flag).
    pub model: Option<String>,
    /// The recorded exchanges for replay mode.
    pub replay_file: Option<PathBuf>,
    /// The context window, when config sets one (assumption A4).
    pub context_tokens: Option<u64>,
    /// A host besides the default one that may receive the key, set
    /// outside the config file (see [`TRUSTED_HOST_ENV`]).
    pub trusted_host: Option<String>,
}

/// The variable naming a host besides the default one that may receive
/// the key: `host` or `host:port`.
pub const TRUSTED_HOST_ENV: &str = "ISONOMIC_AUDIT_TRUSTED_HOST";

/// Whether `base_url` may receive the key: its host and port are the
/// default endpoint's, or those `trusted` names, and it uses https unless
/// the host is a loopback address. The config file alone can never send the
/// key elsewhere.
pub fn check_key_endpoint(base_url: &str, trusted: Option<&str>) -> Result<(), ModelError> {
    let origin = |u: &str| {
        reqwest::Url::parse(u).ok().and_then(|u| {
            let host = u.host_str()?.to_ascii_lowercase();
            Some((host, u.port_or_known_default()?))
        })
    };
    let target = origin(base_url)
        .ok_or_else(|| ModelError::Config(format!("ai.baseUrl is not a URL: {base_url}")))?;
    let host = target.0.trim_start_matches('[').trim_end_matches(']');
    let loopback =
        host == "localhost" || host.parse::<std::net::IpAddr>().is_ok_and(|ip| ip.is_loopback());
    let scheme = reqwest::Url::parse(base_url).map(|u| u.scheme().to_owned()).unwrap_or_default();
    if scheme != "https" && !(loopback && scheme == "http") {
        return Err(ModelError::Config(format!(
            "ai.baseUrl {base_url} must use https; the API key is not sent in clear text"
        )));
    }
    let allowed = std::iter::once(DEFAULT_BASE_URL.to_owned())
        .chain(trusted.map(str::trim).filter(|t| !t.is_empty()).map(|t| format!("https://{t}")));
    if allowed.filter_map(|u| origin(&u)).any(|o| o == target) {
        return Ok(());
    }
    Err(ModelError::Config(format!(
        "ai.baseUrl {base_url} is not the default endpoint; the API key is only sent to {} \
         unless {TRUSTED_HOST_ENV} names the host",
        DEFAULT_BASE_URL
    )))
}

/// Builds the client `ai.mode` selects. The key is read from the variable
/// `ai.apiKeyEnv` names, only in isonomic mode, and only held in memory.
pub fn build_client(
    ai: &AiConfig,
    extra: &ClientConfig,
) -> Result<Arc<dyn ModelClient>, ModelError> {
    let name = extra.model.clone().unwrap_or_else(|| ai.model.clone());
    let description =
        ModelDescription { name, context_tokens: extra.context_tokens, tool_calls: true };
    Ok(match ai.mode {
        AiMode::Isonomic => {
            check_key_endpoint(&ai.base_url, extra.trusted_host.as_deref())?;
            let key =
                std::env::var(&ai.api_key_env).ok().filter(|k| !k.is_empty()).ok_or_else(|| {
                    ModelError::Config(format!(
                        "the environment variable {} is not set",
                        ai.api_key_env
                    ))
                })?;
            let attestor: Arc<dyn Attestor> = match ai.attestation {
                Attestation::Required => Arc::new(NotYetAvailable),
                Attestation::Off => Arc::new(Unverified),
            };
            Arc::new(HttpClient::new(
                &ai.base_url,
                Some(ApiKey::new(key)),
                description,
                attestor,
                RetryPolicy::default(),
                false,
            )?)
        }
        AiMode::Local => Arc::new(HttpClient::new(
            &ai.base_url,
            None,
            description,
            Arc::new(Unverified),
            RetryPolicy::default(),
            true,
        )?),
        AiMode::Replay => {
            let path = extra.replay_file.as_ref().ok_or_else(|| {
                ModelError::Config("replay mode needs a file of recorded exchanges".into())
            })?;
            Arc::new(ReplayClient::from_file(path, description)?)
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_host_accepted() {
        assert!(check_key_endpoint(DEFAULT_BASE_URL, None).is_ok());
        assert!(check_key_endpoint("https://API.isonomic.com/", None).is_ok());
        assert!(check_key_endpoint("https://api.isonomic.com:443", None).is_ok());
    }

    #[test]
    fn other_host_refused() {
        for url in [
            "https://example.org",
            "https://api.isonomic.com.example.org",
            "https://api.isonomic.com@example.org",
            "https://api.isonomic.com:8443",
            "not a url",
        ] {
            assert!(check_key_endpoint(url, None).is_err(), "{url}");
            assert!(check_key_endpoint(url, Some("other.example.org")).is_err(), "{url}");
        }
    }

    #[test]
    fn https_required_off_loopback() {
        // Same host and port as the default, but in clear text.
        for url in ["http://api.isonomic.com:443", "http://api.isonomic.com"] {
            let err = check_key_endpoint(url, None).unwrap_err().to_string();
            assert!(err.contains("must use https"), "{url}: {err}");
        }
        let err = check_key_endpoint("http://staging.example.org:443", Some("staging.example.org"))
            .unwrap_err()
            .to_string();
        assert!(err.contains("must use https"), "{err}");
        assert!(check_key_endpoint("ftp://api.isonomic.com:443", None).is_err());
        // Loopback may use http, but its host still has to be trusted.
        for (url, trusted) in [
            ("http://localhost:8080", "localhost:8080"),
            ("http://127.0.0.1:8080", "127.0.0.1:8080"),
            ("http://[::1]:8080", "[::1]:8080"),
        ] {
            assert!(check_key_endpoint(url, Some(trusted)).is_ok(), "{url}");
            assert!(check_key_endpoint(url, None).is_err(), "{url}");
        }
    }

    #[test]
    fn trusted_host_accepted() {
        assert!(
            check_key_endpoint("https://staging.example.org/v", Some("staging.example.org"))
                .is_ok()
        );
        assert!(
            check_key_endpoint(
                "https://staging.example.org:8443",
                Some("staging.example.org:8443")
            )
            .is_ok()
        );
        assert!(
            check_key_endpoint("https://staging.example.org:8443", Some("staging.example.org"))
                .is_err()
        );
        assert!(check_key_endpoint("https://staging.example.org", Some(" ")).is_err());
    }

    #[test]
    fn build_refuses_other_host_before_reading_the_key() {
        let ai = AiConfig {
            base_url: "https://example.org".into(),
            api_key_env: "ISONOMIC_AUDIT_TEST_KEY_NEVER_SET".into(),
            ..AiConfig::default()
        };
        let err = build_client(&ai, &ClientConfig::default()).err().unwrap().to_string();
        assert!(err.contains("not the default endpoint"), "{err}");
        let extra = ClientConfig { trusted_host: Some("example.org".into()), ..Default::default() };
        let err = build_client(&ai, &extra).err().unwrap().to_string();
        assert!(err.contains("is not set"), "{err}");
    }
}
