//! Human sessions of the Developer Console (Part VI §50).
//!
//! The Developer Platform never verifies a CF Meet session itself and never holds the
//! session signing secret: the Meeting Service (the human-session authority) verifies it
//! over authenticated internal HTTP (`POST /internal/v1/user-sessions/verify`,
//! permission `user-session.verify`). Unreachable means refused (fail closed).

use std::sync::Arc;

use cf_service_auth::{
    client::InternalServiceClient, CorrelationId, OutboundServiceRequest, ServiceId,
};
use serde_json::{json, Value};
use uuid::Uuid;

/// Who vouches for a human console user (ADR 0075).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdentityKind {
    /// A CF Meet consumer account through the legacy Meeting Service session bridge.
    CfMeet,
    /// A CF Meet Partner Portal account (`cfps_` session, verified here).
    Partner,
}

impl IdentityKind {
    pub fn as_str(self) -> &'static str {
        match self {
            IdentityKind::CfMeet => "CFMEET",
            IdentityKind::Partner => "PARTNER",
        }
    }
}

/// How a partner session was signed in (ADR 0075 P5; `devplat_partner_sessions.auth_method`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AuthMethod {
    /// An email code (optionally followed by TOTP).
    #[default]
    Email,
    /// The workspace's OIDC single sign-on.
    Sso,
}

impl AuthMethod {
    pub fn as_str(self) -> &'static str {
        match self {
            AuthMethod::Email => "EMAIL",
            AuthMethod::Sso => "SSO",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "EMAIL" => Some(AuthMethod::Email),
            "SSO" => Some(AuthMethod::Sso),
            _ => None,
        }
    }
}

/// A verified human partner (or, during the move, a CF Meet account).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HumanUser {
    /// The partner account id, or the CF Meet account id for a legacy session.
    pub user_id: Uuid,
    /// Present only when the session authority reports the address verified (always
    /// for a partner account).
    pub verified_email: Option<String>,
    pub kind: IdentityKind,
    /// The partner session (`devplat_partner_sessions.id`) the request carries.
    pub partner_session: Option<Uuid>,
    /// How the partner session was signed in (`None` for a CF Meet legacy session).
    pub auth_method: Option<AuthMethod>,
    /// The client address the API Gateway forwarded (first `X-Forwarded-For` hop), when
    /// known; workspace address ranges (ADR 0075 P5) refuse partner requests without one.
    pub client_ip: Option<std::net::IpAddr>,
}

impl HumanUser {
    /// A CF Meet account verified by the legacy session bridge.
    pub fn cfmeet(user_id: Uuid, verified_email: Option<String>) -> Self {
        Self {
            user_id,
            verified_email,
            kind: IdentityKind::CfMeet,
            partner_session: None,
            auth_method: None,
            client_ip: None,
        }
    }

    /// A partner account with its current session.
    pub fn partner(account_id: Uuid, email: String, session: Uuid) -> Self {
        Self {
            user_id: account_id,
            verified_email: Some(email),
            kind: IdentityKind::Partner,
            partner_session: Some(session),
            auth_method: Some(AuthMethod::Email),
            client_ip: None,
        }
    }

    /// The same user with the session's sign-in method.
    pub fn with_auth_method(mut self, method: AuthMethod) -> Self {
        self.auth_method = Some(method);
        self
    }

    /// The same user with the client address the gateway forwarded.
    pub fn with_client_ip(mut self, ip: Option<std::net::IpAddr>) -> Self {
        self.client_ip = ip;
        self
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionOutcome {
    Verified(HumanUser),
    Rejected,
}

#[derive(Debug, thiserror::Error)]
#[error("the session authority is unavailable: {0}")]
pub struct SessionAuthorityUnavailable(pub String);

#[async_trait::async_trait]
pub trait HumanSessions: Send + Sync {
    async fn verify(
        &self,
        session_token: &str,
        correlation: &CorrelationId,
    ) -> Result<SessionOutcome, SessionAuthorityUnavailable>;
}

/// The Meeting Service session bridge over authenticated internal HTTP.
pub struct MeetingServiceSessions {
    client: Arc<InternalServiceClient>,
}

impl MeetingServiceSessions {
    pub fn new(client: Arc<InternalServiceClient>) -> Self {
        Self { client }
    }
}

#[async_trait::async_trait]
impl HumanSessions for MeetingServiceSessions {
    async fn verify(
        &self,
        session_token: &str,
        correlation: &CorrelationId,
    ) -> Result<SessionOutcome, SessionAuthorityUnavailable> {
        let request = OutboundServiceRequest::continuing(ServiceId::meeting_service(), correlation);
        let response = self
            .client
            .exchange_json(
                &request,
                axum::http::Method::POST,
                "/internal/v1/user-sessions/verify",
                Some(&json!({ "sessionToken": session_token })),
            )
            .await
            .map_err(|e| SessionAuthorityUnavailable(e.to_string()))?;
        if response.status() != 200 {
            return Err(SessionAuthorityUnavailable(format!(
                "HTTP {}",
                response.status()
            )));
        }
        let body: Value = response
            .json()
            .map_err(|_| SessionAuthorityUnavailable("malformed response".into()))?;
        match body.get("outcome").and_then(Value::as_str) {
            Some("VERIFIED") => {
                let user_id = body
                    .get("userId")
                    .and_then(Value::as_str)
                    .and_then(|s| Uuid::parse_str(s).ok())
                    .ok_or_else(|| SessionAuthorityUnavailable("malformed response".into()))?;
                Ok(SessionOutcome::Verified(HumanUser::cfmeet(
                    user_id,
                    body.get("verifiedEmail")
                        .and_then(Value::as_str)
                        .map(str::to_ascii_lowercase),
                )))
            }
            Some("REJECTED") => Ok(SessionOutcome::Rejected),
            _ => Err(SessionAuthorityUnavailable("unknown outcome".into())),
        }
    }
}

/// No session authority configured: every session is refused as unavailable.
pub struct UnconfiguredSessions;

#[async_trait::async_trait]
impl HumanSessions for UnconfiguredSessions {
    async fn verify(
        &self,
        _session_token: &str,
        _correlation: &CorrelationId,
    ) -> Result<SessionOutcome, SessionAuthorityUnavailable> {
        Err(SessionAuthorityUnavailable(
            "no session authority is configured".into(),
        ))
    }
}
