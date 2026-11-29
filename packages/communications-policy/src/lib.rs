//! Typed, fail-closed personal policy contract. No service source or databases here.
use cf_service_auth::{
    client::InternalServiceClient, DelegatedPlatformContext, OutboundServiceRequest, ServiceId,
};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use uuid::Uuid;

pub const CHECK_PATH: &str = "/internal/v1/communications/policy/check";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Scope {
    pub tenant_id: Uuid,
    pub application_id: Uuid,
    pub environment_id: Uuid,
}
impl Scope {
    pub fn of(d: &DelegatedPlatformContext) -> Self {
        Self {
            tenant_id: d.tenant_id(),
            application_id: d.application_id(),
            environment_id: d.application_environment_id(),
        }
    }
    /// Only the configured first-party personal scope is governed here. Enterprise and
    /// external applications retain their own separately authenticated domain policies.
    pub fn from_env() -> Result<Option<Self>, String> {
        let keys = [
            "CF_COMMUNICATIONS_PERSONAL_TENANT_ID",
            "CF_COMMUNICATIONS_PERSONAL_APPLICATION_ID",
            "CF_COMMUNICATIONS_PERSONAL_ENVIRONMENT_ID",
        ];
        let values: Vec<_> = keys.iter().map(|k| std::env::var(k).ok()).collect();
        if values.iter().all(Option::is_none) {
            if std::env::var_os("CF_COMMUNICATIONS_BASE_URL").is_some() {
                return Err("personal policy scope is required with Communications".into());
            }
            return Ok(None);
        }
        if std::env::var_os("CF_COMMUNICATIONS_BASE_URL").is_none() {
            return Err("Communications URL is required with personal scope".into());
        }
        let ids: Result<Vec<_>, _> = values
            .iter()
            .map(|v| Uuid::parse_str(v.as_deref().unwrap_or("")))
            .collect();
        let ids = ids.map_err(|_| "personal scope must contain three UUIDs")?;
        Ok(Some(Self {
            tenant_id: ids[0],
            application_id: ids[1],
            environment_id: ids[2],
        }))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Action {
    DirectCall,
    DirectConversation,
    MessageSend,
    MessageNotification,
    GroupNotification,
    ContactRequest,
    GroupInvitation,
    PersonalActivity,
    Presence,
    ProfileDiscovery,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PolicyCheck {
    pub action: Action,
    pub actor_principal_id: Uuid,
    pub target_principal_id: Uuid,
    /// From an authenticated endpoint/client token, never a public request body.
    pub credential_issued_at: Option<i64>,
    #[serde(default)]
    pub credential_principal_id: Option<Uuid>,
    /// Canonical Messaging conversation of a delayed notification, so the recipient's
    /// per-conversation mute applies. Omitted (older callers) means no conversation rule.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conversation_id: Option<Uuid>,
    /// Gap audit S10: `Some(true)` when the notified recipient is mentioned in the message
    /// (known for MANAGED messages only), so a "mentions only" conversation preference
    /// lets it through. Omitted otherwise (and by older callers).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mentioned: Option<bool>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Decision {
    pub schema_version: u32,
    pub allowed: bool,
    pub reason: DecisionReason,
    pub policy_version: i64,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum DecisionReason {
    Allowed,
    NotPermitted,
    AccountInactive,
    CredentialRevoked,
}

#[derive(Debug, thiserror::Error)]
pub enum PolicyError {
    #[error("personal communication is not permitted")]
    Denied,
    #[error("personal communication policy is unavailable")]
    Unavailable,
}
#[derive(Clone)]
pub struct PolicyClient {
    client: Arc<InternalServiceClient>,
    personal: Scope,
}
impl PolicyClient {
    /// Private, purpose-bound translation; public discovery never returns principal IDs.
    pub async fn resolve_principal(
        &self,
        scope: DelegatedPlatformContext,
        actor: Uuid,
        cf_meet_id: &str,
        purpose: Action,
    ) -> Result<Uuid, PolicyError> {
        if !self.governs(Scope::of(&scope)) {
            return Err(PolicyError::Denied);
        }
        let req = OutboundServiceRequest::new_operation(
            ServiceId::parse("cfmeet.communications").expect("service identity"),
        )
        .with_delegated_context(scope);
        let response = self.client.post_json(&req,
            "/internal/v1/communications/principals/resolve",
            &serde_json::json!({"actorPrincipalId":actor,"cfMeetId":cf_meet_id,"purpose":purpose}),
        ).await.map_err(|error| match error {
            cf_service_auth::client::InternalCallError::Status { status: 403 | 404, .. } => PolicyError::Denied,
            _ => PolicyError::Unavailable,
        })?;
        match response.status() {
            200 => {}
            403 | 404 => return Err(PolicyError::Denied),
            _ => return Err(PolicyError::Unavailable),
        }
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Resolved {
            schema_version: u32,
            principal_id: Uuid,
        }
        let resolved: Resolved = response.json().map_err(|_| PolicyError::Unavailable)?;
        if resolved.schema_version != 1 {
            return Err(PolicyError::Unavailable);
        }
        Ok(resolved.principal_id)
    }
    pub fn new(client: Arc<InternalServiceClient>, personal: Scope) -> Self {
        Self { client, personal }
    }
    pub fn governs(&self, scope: Scope) -> bool {
        self.personal == scope
    }
    pub async fn check(
        &self,
        scope: DelegatedPlatformContext,
        check: &PolicyCheck,
    ) -> Result<(), PolicyError> {
        if !self.governs(Scope::of(&scope)) {
            return Err(PolicyError::Denied);
        }
        let req = OutboundServiceRequest::new_operation(
            ServiceId::parse("cfmeet.communications").expect("service identity"),
        )
        .with_delegated_context(scope);
        let response = self
            .client
            .post_json(&req, CHECK_PATH, check)
            .await
            .map_err(|_| PolicyError::Unavailable)?;
        if response.status() != 200 {
            return Err(PolicyError::Unavailable);
        }
        let decision: Decision = response.json().map_err(|_| PolicyError::Unavailable)?;
        if decision.schema_version != 1 {
            return Err(PolicyError::Unavailable);
        }
        if decision.allowed && decision.reason == DecisionReason::Allowed {
            Ok(())
        } else {
            Err(PolicyError::Denied)
        }
    }
}

/// Path of the status-audience eligibility lookup (Messaging only).
pub const ELIGIBLE_CONTACTS_PATH: &str = "/internal/v1/communications/contacts/eligible";

/// One mutual, unblocked, active contact of the actor.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EligibleContact {
    pub principal_id: Uuid,
    /// RFC 3339: when the pair last became eligible (connection or last block change).
    pub eligible_since: String,
    /// The contact's profile photo reference as the actor's contact list shows it (an
    /// `https://` address), or `None` (none set, or an older Communications).
    #[serde(default)]
    pub avatar_reference: Option<String>,
}

impl PolicyClient {
    /// The actor's MUTUAL, unblocked, active contacts (all, at most 5000, or only those of
    /// `among`, at most 256) with the time each became eligible. Fail closed: any answer
    /// but a valid schema-1 document is [`PolicyError::Unavailable`]; a scope this client
    /// does not govern is [`PolicyError::Denied`].
    pub async fn eligible_contacts(
        &self,
        scope: DelegatedPlatformContext,
        actor: Uuid,
        among: Option<&[Uuid]>,
    ) -> Result<Vec<EligibleContact>, PolicyError> {
        if !self.governs(Scope::of(&scope)) {
            return Err(PolicyError::Denied);
        }
        let req = OutboundServiceRequest::new_operation(ServiceId::communications())
            .with_delegated_context(scope);
        let mut body = serde_json::json!({ "actorPrincipalId": actor });
        if let Some(among) = among {
            body["principalIds"] = serde_json::json!(among);
        }
        let response = self
            .client
            .post_json(&req, ELIGIBLE_CONTACTS_PATH, &body)
            .await
            .map_err(|_| PolicyError::Unavailable)?;
        if response.status() != 200 {
            return Err(PolicyError::Unavailable);
        }
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Answer {
            schema_version: u32,
            contacts: Vec<EligibleContact>,
        }
        let answer: Answer = response.json().map_err(|_| PolicyError::Unavailable)?;
        if answer.schema_version != 1 {
            return Err(PolicyError::Unavailable);
        }
        Ok(answer.contacts)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn eligible_contacts_carry_an_optional_avatar_reference() {
        let with: EligibleContact = serde_json::from_str(r#"{"principalId":"00000000-0000-0000-0000-000000000001","eligibleSince":"2026-11-29T10:00:00Z","avatarReference":"https://api.cfmeet.com/api/v2/avatars/a"}"#).unwrap();
        assert_eq!(
            with.avatar_reference.as_deref(),
            Some("https://api.cfmeet.com/api/v2/avatars/a")
        );
        // An older Communications (no field) and a contact without a photo (null).
        for doc in [
            r#"{"principalId":"00000000-0000-0000-0000-000000000001","eligibleSince":"2026-11-29T10:00:00Z"}"#,
            r#"{"principalId":"00000000-0000-0000-0000-000000000001","eligibleSince":"2026-11-29T10:00:00Z","avatarReference":null}"#,
        ] {
            let c: EligibleContact = serde_json::from_str(doc).unwrap();
            assert_eq!(c.avatar_reference, None);
        }
    }
    #[test]
    fn closed_policy_vocabulary_and_versioned_decisions() {
        assert!(serde_json::from_str::<Action>("\"ALLOW_ALL\"").is_err());
        assert!(serde_json::from_str::<PolicyCheck>(r#"{"action":"DIRECT_CALL","actorPrincipalId":"00000000-0000-0000-0000-000000000001","targetPrincipalId":"00000000-0000-0000-0000-000000000002","credentialIssuedAt":null,"allow":true}"#).is_err());
    }
    #[test]
    fn account_session_reference_is_optional_and_omitted_when_absent() {
        let legacy = r#"{"accountReference":"cfmeet-user:x","principalId":"00000000-0000-0000-0000-000000000001","displayName":"A","avatarReference":null,"authenticatedAt":1}"#;
        let account: VerifiedAccount = serde_json::from_str(legacy).unwrap();
        assert!(account.account_session_ref.is_none());
        // An Account image without a session reference keeps the exact previous wire.
        assert!(!serde_json::to_string(&account)
            .unwrap()
            .contains("accountSessionRef"));
        assert!(valid_account_session_ref(&"a1".repeat(32)));
        let bad = [
            String::new(),
            "a1".into(),
            "g".repeat(64),
            "A".repeat(64),
            "a".repeat(63),
        ];
        for value in bad {
            assert!(!valid_account_session_ref(&value), "{value}");
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct VerifiedAccount {
    pub account_reference: String,
    pub principal_id: Uuid,
    pub display_name: String,
    pub avatar_reference: Option<String>,
    /// Timestamp of credential authentication, not access-token refresh time.
    pub authenticated_at: Option<i64>,
    /// Blueprint v1.0 Section 14 (ACC-008, ADR 0057 amendment A1): the opaque,
    /// domain-separated reference of the Account session that made this request
    /// (`SHA-256("cfmeet-account-session:v1|environment|session")`, lowercase hex). Account
    /// sends it only where the Hub binds a resource to the sign-in (device links); the Hub
    /// can match it, never reverse it. Absent for older Account images.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_session_ref: Option<String>,
}

/// True for a well-formed Account session reference (64 lowercase hex characters).
pub fn valid_account_session_ref(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Dispatch {
    pub method: String,
    pub path: String,
    pub query: std::collections::BTreeMap<String, String>,
    pub body: Option<serde_json::Value>,
    pub idempotency_key: Option<Uuid>,
    pub account: VerifiedAccount,
}

#[derive(Debug, Clone)]
pub struct BlockRuleProjection {
    pub rule_id: Uuid,
    pub actor: Option<Uuid>,
    pub target: Uuid,
    pub version: i64,
    pub active: bool,
    pub generation: Uuid,
}
impl PolicyClient {
    /// Calling's canonical rule reaches Messaging before its public mutation succeeds.
    pub async fn project_block_rule(
        &self,
        scope: DelegatedPlatformContext,
        rule: &BlockRuleProjection,
    ) -> Result<(), PolicyError> {
        let req = OutboundServiceRequest::new_operation(ServiceId::communications())
            .with_delegated_context(scope);
        let response = self.client.post_json(&req, "/internal/v1/communications/block-events", &serde_json::json!({
            "eventId":Uuid::new_v4(),"actorPrincipalId":rule.actor.unwrap_or(rule.target),"targetPrincipalId":rule.target,
            "sourceVersion":rule.version,"blocked":rule.active,"ruleId":rule.rule_id,"applicationBlock":rule.actor.is_none(),"projectionGeneration":rule.generation
        })).await.map_err(|_| PolicyError::Unavailable)?;
        if response.status() != 200
            || response
                .json::<serde_json::Value>()
                .map_err(|_| PolicyError::Unavailable)?["sendPolicyProjection"]
                != 1
        {
            return Err(PolicyError::Unavailable);
        }
        Ok(())
    }
}
