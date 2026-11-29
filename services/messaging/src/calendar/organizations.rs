//! ORGANIZATION events (ADR 0071 decision 4): who belongs to an organization is the
//! Organizations Service's answer, never a read of its database.
//!
//! Messaging asks `POST /internal/v1/organizations/memberships/resolve` (contract
//! `cfmeet.organizations.internal-api`, permission `organization.read`, which the service-auth
//! registry already lets Organizations grant to `cfmeet.messaging`) with the person's CF Meet
//! account (`userId`) and, for one event, the organization id. The answer lists the
//! account's ACTIVE memberships with their role (`OWNER`, `ADMIN`, `MANAGER`, `MEMBER`,
//! `GUEST`) and the organization's lifecycle status.
//!
//! A signed-in principal's CF Meet account is its Platform Access reference
//! `cfmeet-user:<uuid>` (set by the account authority); a principal without one belongs to
//! no organization. **Fail closed**: Organizations (or Platform Access) refused,
//! unreachable or answering something unreadable is `503`, never access.

use std::sync::Arc;

use async_trait::async_trait;
use axum::http::Method;
use cf_service_auth::{client::InternalServiceClient, OutboundServiceRequest, ServiceId};
use serde::Deserialize;
use serde_json::{json, Value};
use uuid::Uuid;

/// The resolution route.
pub const RESOLVE_PATH: &str = "/internal/v1/organizations/memberships/resolve";
/// Organizations reads at most this many organization ids per resolution.
pub const MAX_FILTER: usize = 100;

/// One ACTIVE membership of the account.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OrgMembership {
    pub organization_id: Uuid,
    pub role: String,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub organization_status: Option<String>,
}

impl OrgMembership {
    /// An ACTIVE membership (the resolution returns only those; checked again here).
    pub fn active(&self) -> bool {
        self.status.as_deref().is_none_or(|s| s == "ACTIVE")
    }

    /// OWNER or ADMIN of an ACTIVE organization: may create its events.
    pub fn may_organize(&self) -> bool {
        self.active()
            && matches!(self.role.as_str(), "OWNER" | "ADMIN")
            && self.organization_status.as_deref() == Some("ACTIVE")
    }
}

/// Organizations (or the principal directory) could not answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OrganizationsUnavailable;

#[async_trait]
pub trait OrganizationDirectory: Send + Sync {
    /// The ACTIVE memberships of CF Meet account `account` (all of them, or only in
    /// `organizations`, at most [`MAX_FILTER`]).
    async fn memberships(
        &self,
        account: Uuid,
        organizations: Option<&[Uuid]>,
    ) -> Result<Vec<OrgMembership>, OrganizationsUnavailable>;
}

#[derive(Deserialize)]
struct Resolved {
    #[serde(default)]
    memberships: Vec<OrgMembership>,
}

/// The resolution body.
pub fn resolve_body(account: Uuid, organizations: Option<&[Uuid]>) -> Value {
    match organizations {
        Some(ids) => json!({ "userId": account, "organizationIds": ids }),
        None => json!({ "userId": account }),
    }
}

/// Reads a resolution answer (only ACTIVE memberships are kept).
pub fn parse_resolved(body: &[u8]) -> Result<Vec<OrgMembership>, OrganizationsUnavailable> {
    let r: Resolved = serde_json::from_slice(body).map_err(|_| OrganizationsUnavailable)?;
    Ok(r.memberships.into_iter().filter(|m| m.active()).collect())
}

/// The Organizations Service over a service token (`cfmeet.organizations`).
pub struct OrganizationsService {
    client: Arc<InternalServiceClient>,
}

impl OrganizationsService {
    pub fn new(client: Arc<InternalServiceClient>) -> Self {
        Self { client }
    }
}

#[async_trait]
impl OrganizationDirectory for OrganizationsService {
    async fn memberships(
        &self,
        account: Uuid,
        organizations: Option<&[Uuid]>,
    ) -> Result<Vec<OrgMembership>, OrganizationsUnavailable> {
        if organizations.is_some_and(|o| o.is_empty()) {
            return Ok(Vec::new());
        }
        if organizations.is_some_and(|o| o.len() > MAX_FILTER) {
            return Err(OrganizationsUnavailable);
        }
        let request = OutboundServiceRequest::new_operation(ServiceId::organizations());
        let body = resolve_body(account, organizations);
        match self
            .client
            .exchange_json::<Value>(&request, Method::POST, RESOLVE_PATH, Some(&body))
            .await
        {
            Ok(r) if r.status() == 200 => parse_resolved(r.body()),
            Ok(r) => {
                tracing::warn!(
                    status = r.status(),
                    "organization membership resolution refused"
                );
                Err(OrganizationsUnavailable)
            }
            Err(e) => {
                tracing::warn!(error = %e, "organization membership resolution unavailable");
                Err(OrganizationsUnavailable)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_resolution_body_names_the_account_and_the_organizations() {
        let a = Uuid::new_v4();
        let o = Uuid::new_v4();
        assert_eq!(resolve_body(a, None), json!({ "userId": a }));
        assert_eq!(
            resolve_body(a, Some(&[o])),
            json!({ "userId": a, "organizationIds": [o] })
        );
    }

    #[test]
    fn only_active_memberships_count_and_owners_and_admins_organize() {
        let o = Uuid::new_v4();
        let body = json!({
            "userId": Uuid::new_v4(),
            "memberships": [
                { "membershipId": Uuid::new_v4(), "organizationId": o, "role": "ADMIN", "status": "ACTIVE",
                  "organizationStatus": "ACTIVE", "capabilities": [], "teams": [] },
                { "organizationId": Uuid::new_v4(), "role": "MEMBER", "status": "SUSPENDED", "organizationStatus": "ACTIVE" },
                { "organizationId": Uuid::new_v4(), "role": "OWNER", "status": "ACTIVE", "organizationStatus": "SUSPENDED" },
                { "organizationId": Uuid::new_v4(), "role": "MEMBER", "status": "ACTIVE", "organizationStatus": "ACTIVE" }
            ]
        });
        let m = parse_resolved(body.to_string().as_bytes()).unwrap();
        assert_eq!(m.len(), 3, "the suspended membership is dropped");
        assert_eq!(m[0].organization_id, o);
        assert!(m[0].may_organize());
        assert!(
            !m[1].may_organize(),
            "a suspended organization takes no new events"
        );
        assert!(!m[2].may_organize(), "members don't organize");
        assert!(parse_resolved(b"not json").is_err());
    }
}
