//! Workspace security policy (ADR 0075 P5, contract §8): require SSO, require two-step
//! sign-in and allowed client address ranges for the console access of PARTNER members.
//!
//! Enforcement ([`violation`]) runs inside [`crate::control::authorize`] for partner humans
//! on every console request to the workspace:
//!
//! * `allowedIpRanges` (≤ 20 CIDRs; empty = any): the client address is the first
//!   `X-Forwarded-For` hop, which the API Gateway must forward ([`client_ip`]); a request
//!   without a known address is refused like one from outside (`403 IP_NOT_ALLOWED`).
//! * `requireSso` (or the SSO connection's `enforce`), effective only while the workspace's
//!   SSO connection is enabled: a member whose email domain is a VERIFIED domain of the
//!   workspace and whose session was not signed in with SSO gets `403 SSO_REQUIRED`.
//! * `requireMfa`: a member without a confirmed authenticator app gets
//!   `403 MFA_SETUP_REQUIRED` (setting one up, `/v1/partner-account/mfa*`, is not
//!   workspace-scoped and always reachable).
//!
//! The policy and SSO management routes are OWNER-only and exempt
//! ([`crate::control::authorize_policy_exempt`]) so an owner can never lock themselves out.

use std::net::IpAddr;

use axum::http::HeaderMap;
use chrono::{DateTime, Utc};
use sea_orm::{ConnectionTrait, TransactionTrait};
use serde::Deserialize;
use serde_json::{json, Value};
use uuid::Uuid;

use crate::{
    control::{authorize_policy_exempt, stmt, Access, Caller},
    domain::rbac::{Action, Role},
    http::error::{ApiError, ErrorCode},
    session::{AuthMethod, HumanUser},
    state::AppState,
};

pub const MAX_RANGES: usize = 20;

/// The client address of a request: the first `X-Forwarded-For` hop (set by the API
/// Gateway), `None` when absent or unparsable.
pub fn client_ip(headers: &HeaderMap) -> Option<IpAddr> {
    headers
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(',').next())
        .and_then(|v| v.trim().parse().ok())
}

/// A CIDR (`203.0.113.0/24`, `2001:db8::/32`, or a bare address) in canonical form.
pub fn parse_cidr(raw: &str) -> Option<(IpAddr, u8)> {
    let raw = raw.trim();
    let (addr, prefix) = match raw.split_once('/') {
        Some((a, p)) => (a, Some(p)),
        None => (raw, None),
    };
    let ip: IpAddr = addr.parse().ok()?;
    let max = if ip.is_ipv4() { 32 } else { 128 };
    let prefix = match prefix {
        None => max,
        Some(p) if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) && p.len() <= 3 => {
            p.parse::<u8>().ok().filter(|&n| n <= max)?
        }
        Some(_) => return None,
    };
    Some((mask(ip, prefix), prefix))
}

fn mask(ip: IpAddr, prefix: u8) -> IpAddr {
    match ip {
        IpAddr::V4(v) => {
            let m = if prefix == 0 {
                0
            } else {
                u32::MAX << (32 - prefix)
            };
            IpAddr::V4((u32::from(v) & m).into())
        }
        IpAddr::V6(v) => {
            let m = if prefix == 0 {
                0
            } else {
                u128::MAX << (128 - prefix)
            };
            IpAddr::V6((u128::from(v) & m).into())
        }
    }
}

fn canonical(net: (IpAddr, u8)) -> String {
    format!("{}/{}", net.0, net.1)
}

/// Whether `ip` is inside one of `ranges` (an IPv4-mapped IPv6 address counts as IPv4).
pub fn in_ranges(ip: IpAddr, ranges: &[String]) -> bool {
    let ip = match ip {
        IpAddr::V6(v) => v.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
        v4 => v4,
    };
    ranges
        .iter()
        .filter_map(|r| parse_cidr(r))
        .any(|(net, prefix)| net.is_ipv4() == ip.is_ipv4() && mask(ip, prefix) == net)
}

/// The policy violation of a PARTNER member's console request to `tenant_id`, if any.
pub async fn violation<C: ConnectionTrait>(
    db: &C,
    tenant_id: Uuid,
    h: &HumanUser,
) -> Result<Option<ErrorCode>, ApiError> {
    let domain = h
        .verified_email
        .as_deref()
        .and_then(|e| e.rsplit_once('@'))
        .map(|(_, d)| d.to_ascii_lowercase())
        .unwrap_or_default();
    let row = db
        .query_one(stmt(
            "SELECT COALESCE(p.require_mfa, FALSE) AS require_mfa, \
                    COALESCE(p.allowed_ip_ranges, '{}'::text[]) AS ranges, \
                    (COALESCE(c.enabled, FALSE) AND (COALESCE(p.require_sso, FALSE) OR COALESCE(c.enforce, FALSE))) AS require_sso, \
                    EXISTS (SELECT 1 FROM devplat_partner_mfa m WHERE m.account_id = $2 AND m.confirmed_at IS NOT NULL) AS has_mfa, \
                    EXISTS (SELECT 1 FROM devplat_partner_sso_domains d \
                            WHERE d.tenant_id = $1 AND d.domain = $3 AND d.verified_at IS NOT NULL) AS sso_domain \
             FROM (SELECT $1::uuid AS tenant_id) t \
             LEFT JOIN devplat_workspace_security_policies p ON p.tenant_id = t.tenant_id \
             LEFT JOIN devplat_partner_sso_connections c ON c.tenant_id = t.tenant_id",
            vec![tenant_id.into(), h.user_id.into(), domain.into()],
        ))
        .await?
        .ok_or(ApiError(ErrorCode::InternalError))?;
    let ranges: Vec<String> = row.try_get("", "ranges")?;
    if !ranges.is_empty() && !h.client_ip.is_some_and(|ip| in_ranges(ip, &ranges)) {
        return Ok(Some(ErrorCode::IpNotAllowed));
    }
    let require_sso: bool = row.try_get("", "require_sso")?;
    let sso_domain: bool = row.try_get("", "sso_domain")?;
    if require_sso && sso_domain && h.auth_method != Some(AuthMethod::Sso) {
        return Ok(Some(ErrorCode::SsoRequired));
    }
    let require_mfa: bool = row.try_get("", "require_mfa")?;
    let has_mfa: bool = row.try_get("", "has_mfa")?;
    if require_mfa && !has_mfa {
        return Ok(Some(ErrorCode::MfaSetupRequired));
    }
    Ok(None)
}

/// An OWNER of the workspace, outside the security policy (management routes only).
pub(crate) async fn owner(
    state: &AppState,
    caller: &Caller,
    tenant_id: Uuid,
    action: Action,
) -> Result<Access, ApiError> {
    let access = authorize_policy_exempt(state, caller, tenant_id, action).await?;
    match access.member {
        Some((_, Role::Owner)) => Ok(access),
        _ => Err(ApiError(ErrorCode::PermissionDenied)),
    }
}

fn view(row: Option<&sea_orm::QueryResult>) -> Result<Value, ApiError> {
    Ok(match row {
        None => json!({
            "requireSso": false, "requireMfa": false, "allowedIpRanges": [],
            "version": 0, "updatedAt": null,
        }),
        Some(r) => {
            let ranges: Vec<String> = r.try_get("", "allowed_ip_ranges")?;
            let updated: DateTime<Utc> = r.try_get("", "updated_at")?;
            json!({
                "requireSso": r.try_get::<bool>("", "require_sso")?,
                "requireMfa": r.try_get::<bool>("", "require_mfa")?,
                "allowedIpRanges": ranges,
                "version": r.try_get::<i64>("", "version")?,
                "updatedAt": updated,
            })
        }
    })
}

const SELECT: &str = "SELECT require_sso, require_mfa, allowed_ip_ranges, version, updated_at \
                      FROM devplat_workspace_security_policies WHERE tenant_id = $1";

/// `GET /v1/organizations/{id}/security-policy` (OWNER).
pub async fn get(state: &AppState, caller: &Caller, tenant_id: Uuid) -> Result<Value, ApiError> {
    owner(state, caller, tenant_id, Action::OrganizationRead).await?;
    let row = state
        .db
        .query_one(stmt(SELECT, vec![tenant_id.into()]))
        .await?;
    view(row.as_ref())
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpdatePolicy {
    pub require_sso: bool,
    pub require_mfa: bool,
    #[serde(default)]
    pub allowed_ip_ranges: Vec<String>,
    /// Optimistic concurrency: the version read (0 when none was set yet).
    #[serde(default)]
    pub version: Option<i64>,
}

/// `PUT /v1/organizations/{id}/security-policy` (OWNER).
pub async fn put(
    state: &AppState,
    caller: &Caller,
    tenant_id: Uuid,
    body: UpdatePolicy,
) -> Result<Value, ApiError> {
    owner(state, caller, tenant_id, Action::OrganizationUpdate).await?;
    if body.allowed_ip_ranges.len() > MAX_RANGES {
        return Err(ApiError(ErrorCode::ValidationError));
    }
    let mut ranges: Vec<String> = Vec::with_capacity(body.allowed_ip_ranges.len());
    for r in &body.allowed_ip_ranges {
        let c = canonical(parse_cidr(r).ok_or(ApiError(ErrorCode::ValidationError))?);
        if !ranges.contains(&c) {
            ranges.push(c);
        }
    }
    let now = Utc::now();
    let txn = state.db.begin().await?;
    let current = txn
        .query_one(stmt(
            "SELECT version FROM devplat_workspace_security_policies WHERE tenant_id = $1 FOR UPDATE",
            vec![tenant_id.into()],
        ))
        .await?
        .map(|r| r.try_get::<i64>("", "version"))
        .transpose()?
        .unwrap_or(0);
    if body.version.is_some_and(|v| v != current) {
        return Err(ApiError(ErrorCode::VersionConflict));
    }
    txn.execute(stmt(
        "INSERT INTO devplat_workspace_security_policies (tenant_id, require_sso, require_mfa, allowed_ip_ranges, updated_at) \
         VALUES ($1, $2, $3, $4, $5) \
         ON CONFLICT (tenant_id) DO UPDATE SET require_sso = EXCLUDED.require_sso, require_mfa = EXCLUDED.require_mfa, \
           allowed_ip_ranges = EXCLUDED.allowed_ip_ranges, updated_at = EXCLUDED.updated_at, \
           version = devplat_workspace_security_policies.version + 1",
        vec![
            tenant_id.into(),
            body.require_sso.into(),
            body.require_mfa.into(),
            ranges.into(),
            now.into(),
        ],
    ))
    .await?;
    let row = txn.query_one(stmt(SELECT, vec![tenant_id.into()])).await?;
    let v = view(row.as_ref())?;
    txn.commit().await?;
    Ok(v)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cidrs_are_parsed_canonically_and_matched() {
        assert_eq!(
            canonical(parse_cidr("203.0.113.7/24").unwrap()),
            "203.0.113.0/24"
        );
        assert_eq!(
            canonical(parse_cidr("198.51.100.9").unwrap()),
            "198.51.100.9/32"
        );
        assert_eq!(
            canonical(parse_cidr("2001:db8::1/32").unwrap()),
            "2001:db8::/32"
        );
        for bad in [
            "",
            "1.2.3.4/33",
            "1.2.3/24",
            "x/1",
            "1.2.3.4/",
            "1.2.3.4/-1",
            "::/129",
        ] {
            assert!(parse_cidr(bad).is_none(), "{bad}");
        }
        let ranges = vec!["203.0.113.0/24".to_string(), "2001:db8::/32".to_string()];
        assert!(in_ranges("203.0.113.200".parse().unwrap(), &ranges));
        assert!(in_ranges("::ffff:203.0.113.5".parse().unwrap(), &ranges));
        assert!(in_ranges("2001:db8:1::5".parse().unwrap(), &ranges));
        assert!(!in_ranges("198.51.100.1".parse().unwrap(), &ranges));
        assert!(in_ranges(
            "8.8.8.8".parse().unwrap(),
            &["0.0.0.0/0".to_string()]
        ));
    }

    #[test]
    fn the_client_address_is_the_first_forwarded_hop() {
        let mut h = HeaderMap::new();
        h.insert("x-forwarded-for", "203.0.113.7, 10.0.0.1".parse().unwrap());
        assert_eq!(client_ip(&h), Some("203.0.113.7".parse().unwrap()));
        h.insert("x-forwarded-for", "garbage".parse().unwrap());
        assert_eq!(client_ip(&h), None);
    }
}
