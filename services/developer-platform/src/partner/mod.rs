//! CF Meet Partner Portal accounts (ADR 0075): partners sign in with their own accounts
//! (email code), never with a CF Meet consumer account.
//!
//! * [`auth`] — email codes, sign-up, sessions (`cfps_` / `cfpr_` / `cfpsu_`);
//! * [`account`] — the partner's own account, sessions, security log, invitations;
//! * [`emails`] — partner emails sealed to the Notification Service (outbox + relay);
//! * [`legacy`] — moving CF Meet members to partner accounts;
//! * [`starter`] — sign-up provisioning;
//! * [`tokens`] — tokens, keyed digests, client labels;
//! * [`mfa`], [`sso`], [`policy`] — two-step sign-in, single sign-on and the workspace
//!   security policy (ADR 0075 P5).
//!
//! Everything is behind `DEVELOPER_PLATFORM_PARTNER_ACCOUNTS_ENABLED` (default off: the
//! routes are 404 and `cfps_` tokens are never accepted). The pepper
//! (`DEVELOPER_PLATFORM_PARTNER_PEPPER_FILE`, or `DEVELOPER_PLATFORM_PARTNER_PEPPER` as
//! base64url, ≥ 32 bytes) keys every email and code digest; emails need
//! `CF_NOTIFICATIONS_BASE_URL` and `CF_NOTIFICATIONS_SEALING_KEY` (otherwise code requests
//! answer 503 `CAPABILITY_UNAVAILABLE`).

pub mod account;
pub mod auth;
pub mod emails;
pub mod golive;
pub mod http;
pub mod legacy;
pub mod mfa;
pub mod operator;
pub mod policy;
pub mod sso;
pub mod starter;
pub mod tokens;

use std::sync::Arc;

use axum::http::HeaderMap;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use cf_notification_client::SealingKey;

use crate::config::ConfigError;

pub const ENABLED_VAR: &str = "DEVELOPER_PLATFORM_PARTNER_ACCOUNTS_ENABLED";
pub const PEPPER_VAR: &str = "DEVELOPER_PLATFORM_PARTNER_PEPPER";
pub const PEPPER_FILE_VAR: &str = "DEVELOPER_PLATFORM_PARTNER_PEPPER_FILE";
const MIN_PEPPER: usize = 32;

/// Partner accounts are on: the pepper and (for emails) the Notification Service key.
#[derive(Clone)]
pub struct PartnerAccounts {
    pub pepper: Arc<Vec<u8>>,
    /// `None`: emails cannot be sealed, so code requests are 503.
    pub sealing_key: Option<SealingKey>,
}

impl std::fmt::Debug for PartnerAccounts {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PartnerAccounts")
            .field("sealing_key", &self.sealing_key.is_some())
            .finish_non_exhaustive()
    }
}

/// The requested partner account settings: `None` when the flag is off.
pub fn from_env(
    get: &impl Fn(&str) -> Option<String>,
) -> Result<Option<Arc<Vec<u8>>>, ConfigError> {
    if !crate::config::flag(get, ENABLED_VAR)? {
        return Ok(None);
    }
    let pepper = match (get(PEPPER_FILE_VAR), get(PEPPER_VAR)) {
        (Some(path), _) => std::fs::read(path.trim())
            .map(|mut b| {
                while b.last().is_some_and(|c| c.is_ascii_whitespace()) {
                    b.pop();
                }
                b
            })
            .map_err(|_| ConfigError::invalid(PEPPER_FILE_VAR, "is not readable"))?,
        (None, Some(v)) => URL_SAFE_NO_PAD
            .decode(v.trim().trim_end_matches('='))
            .map_err(|_| ConfigError::invalid(PEPPER_VAR, "must be base64url"))?,
        (None, None) => {
            return Err(ConfigError::invalid(
                PEPPER_VAR,
                "is required when partner accounts are enabled",
            ))
        }
    };
    if pepper.len() < MIN_PEPPER {
        return Err(ConfigError::invalid(
            PEPPER_VAR,
            "must be at least 32 bytes",
        ));
    }
    Ok(Some(Arc::new(pepper)))
}

/// What a sign-in records about the client: a derived label and a keyed network digest.
#[derive(Debug, Clone)]
pub struct ClientInfo {
    pub label: String,
    pub network: Option<String>,
}

impl ClientInfo {
    pub fn from_headers(p: &PartnerAccounts, headers: &HeaderMap) -> Self {
        let get = |name: &str| headers.get(name).and_then(|v| v.to_str().ok());
        Self {
            label: tokens::client_label(get("user-agent")),
            network: tokens::network_digest(&p.pepper, get("x-forwarded-for")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn partner_accounts_are_off_by_default_and_need_a_strong_pepper() {
        let none = |_: &str| None::<String>;
        assert!(from_env(&none).unwrap().is_none());
        let on_without = |k: &str| (k == ENABLED_VAR).then(|| "true".to_string());
        assert!(from_env(&on_without).is_err());
        let short = |k: &str| match k {
            ENABLED_VAR => Some("true".to_string()),
            PEPPER_VAR => Some(URL_SAFE_NO_PAD.encode([7u8; 16])),
            _ => None,
        };
        assert!(from_env(&short).is_err());
        let good = |k: &str| match k {
            ENABLED_VAR => Some("true".to_string()),
            PEPPER_VAR => Some(URL_SAFE_NO_PAD.encode([7u8; 32])),
            _ => None,
        };
        assert_eq!(from_env(&good).unwrap().unwrap().len(), 32);
    }
}
