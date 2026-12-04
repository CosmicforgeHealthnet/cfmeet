//! Partner single sign-on (ADR 0075 P5, contract §8): OpenID Connect, authorization code
//! flow with PKCE (S256), one connection per workspace.
//!
//! * Console (OWNER, outside the security policy): the connection (`issuer`, `clientId`,
//!   write-only `clientSecret`, `enabled`, `enforce`), validated on save by reading
//!   `{issuer}/.well-known/openid-configuration`; email domains the workspace claims,
//!   verified by an HTTPS file `https://{domain}/.well-known/cfmeet-partner-verification.txt`
//!   containing the verification token (no DNS dependency).
//! * Anonymous: `sso/start { email }` → the IdP authorization URL when the email's domain is
//!   VERIFIED for a workspace with an enabled connection; `sso/complete { state, code }`
//!   exchanges the code at the token endpoint (`client_secret_post` + PKCE verifier) and
//!   validates the ID token's claims. The signature is not verified: OIDC Core §3.1.3.7
//!   permits relying on TLS for an ID token received directly from the token endpoint.
//!   Claims checked: `iss` == the discovered issuer, `aud` contains the client id (and
//!   `azp`, when present, is the client id), `exp` in the future, `nonce` matches,
//!   `email` present with `email_verified` true, and its domain is a VERIFIED domain of the
//!   connection's workspace. Then exactly like an email-code sign-in (session with
//!   `auth_method` SSO, `MFA_REQUIRED` with TOTP, `PROFILE_REQUIRED` for a new email).
//! * The redirect URI is `{DEVELOPER_PLATFORM_PARTNER_PORTAL_URL}/sso/callback`.
//! * Outbound requests: https only, 5 s timeout, no redirects, ≤ 64 KiB answers, and hosts
//!   that resolve to a private, loopback or link-local address are refused. Plain
//!   `http://127.0.0.1` targets are allowed only after
//!   [`allow_insecure_loopback_for_tests`] (integration tests' mock IdP; never in service
//!   code).
//! * The client secret is encrypted under the partner pepper ([`super::mfa::xor_seal`],
//!   label "sso", workspace and a fresh per-secret nonce) and never returned.

use std::{
    net::IpAddr,
    sync::{OnceLock, RwLock},
    time::Duration as StdDuration,
};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use chrono::{DateTime, Duration, Utc};
use sea_orm::{ConnectionTrait, TransactionTrait};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use super::{
    auth::{finish_sign_in, issue_sign_up_token},
    mfa::{pct, random_b64, xor_seal},
    policy::owner,
    tokens::{email_digest, normalize_email, sha256_hex},
    ClientInfo, PartnerAccounts,
};
use crate::{
    control::{stmt, Caller},
    domain::rbac::Action,
    http::error::{ApiError, ErrorCode},
    session::AuthMethod,
    state::AppState,
};

pub const STATE_TTL: Duration = Duration::minutes(10);
pub const MAX_DOMAINS: i64 = 20;
pub const MAX_ANSWER_BYTES: usize = 64 * 1024;
pub const FETCH_TIMEOUT: StdDuration = StdDuration::from_secs(5);
pub const VERIFICATION_PATH: &str = "/.well-known/cfmeet-partner-verification.txt";
const TOKEN_PREFIX: &str = "cfmeet-partner-verification=";

// ---------------------------------------------------------------- outbound HTTP

static LOOPBACK_BASE: RwLock<Option<String>> = RwLock::new(None);

/// Integration tests only: allow plain `http://127.0.0.1:*` issuers / endpoints and fetch
/// domain verification files from `{base}/{domain}/.well-known/…` instead of
/// `https://{domain}/.well-known/…`. Never called by the service.
pub fn allow_insecure_loopback_for_tests(verification_base: &str) {
    *LOOPBACK_BASE.write().unwrap_or_else(|e| e.into_inner()) =
        Some(verification_base.trim_end_matches('/').to_string());
}

fn loopback_base() -> Option<String> {
    LOOPBACK_BASE
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
}

/// The Partner Portal origin (`DEVELOPER_PLATFORM_PARTNER_PORTAL_URL`).
pub fn portal_url() -> &'static str {
    static URL: OnceLock<String> = OnceLock::new();
    URL.get_or_init(|| {
        crate::config::partner_portal_url(&|k| std::env::var(k).ok())
            .unwrap_or_else(|_| crate::config::DEFAULT_PARTNER_PORTAL_URL.to_string())
    })
}

pub fn redirect_uri() -> String {
    format!("{}/sso/callback", portal_url())
}

fn is_loopback_url(u: &str) -> bool {
    loopback_base().is_some() && u.starts_with("http://127.0.0.1:")
}

/// `(host, port)` of an allowed URL: https (or test loopback), no user info, no spaces.
fn target(u: &str) -> Option<(String, u16)> {
    if u.len() > 500 || u.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return None;
    }
    let (rest, default_port) = if let Some(r) = u.strip_prefix("https://") {
        (r, 443)
    } else if is_loopback_url(u) {
        (&u["http://".len()..], 80)
    } else {
        return None;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    let (host, port) = if authority.starts_with('[') {
        let end = authority.find(']')?;
        let port = authority[end + 1..].strip_prefix(':');
        (&authority[1..end], port)
    } else {
        match authority.rsplit_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (authority, None),
        }
    };
    let port = match port {
        None => default_port,
        Some(p) => p.parse().ok()?,
    };
    (!host.is_empty()).then(|| (host.to_ascii_lowercase(), port))
}

fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => {
            let o = v.octets();
            !(v.is_private()
                || v.is_loopback()
                || v.is_link_local()
                || v.is_broadcast()
                || v.is_unspecified()
                || v.is_multicast()
                || o[0] == 0
                || (o[0] == 100 && (o[1] & 0xc0) == 64))
        }
        IpAddr::V6(v) => {
            if let Some(v4) = v.to_ipv4_mapped() {
                return is_public(IpAddr::V4(v4));
            }
            let s = v.segments();
            !(v.is_loopback()
                || v.is_unspecified()
                || v.is_multicast()
                || (s[0] & 0xfe00) == 0xfc00
                || (s[0] & 0xffc0) == 0xfe80)
        }
    }
}

/// Refuses a URL that is not https (or test loopback) or whose host resolves to a
/// non-public address.
async fn check_target(u: &str) -> Result<(), ()> {
    let (host, port) = target(u).ok_or(())?;
    if is_loopback_url(u) {
        return Ok(());
    }
    if host == "localhost" || host.ends_with(".localhost") {
        return Err(());
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        return if is_public(ip) { Ok(()) } else { Err(()) };
    }
    let addrs: Vec<_> = tokio::time::timeout(FETCH_TIMEOUT, tokio::net::lookup_host((host, port)))
        .await
        .map_err(|_| ())?
        .map_err(|_| ())?
        .collect();
    if addrs.is_empty() || addrs.iter().any(|a| !is_public(a.ip())) {
        return Err(());
    }
    Ok(())
}

/// GET (or POST a form to) `url`: `(status, body ≤ 64 KiB)`.
async fn fetch(url: &str, form: Option<String>) -> Result<(u16, Vec<u8>), ()> {
    check_target(url).await?;
    let client = reqwest::Client::builder()
        .timeout(FETCH_TIMEOUT)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|_| ())?;
    let request = match form {
        Some(body) => client
            .post(url)
            .header("content-type", "application/x-www-form-urlencoded")
            .header("accept", "application/json")
            .body(body),
        None => client.get(url),
    };
    let mut response = request.send().await.map_err(|_| ())?;
    if response
        .content_length()
        .is_some_and(|l| l > MAX_ANSWER_BYTES as u64)
    {
        return Err(());
    }
    let status = response.status().as_u16();
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| ())? {
        body.extend_from_slice(&chunk);
        if body.len() > MAX_ANSWER_BYTES {
            return Err(());
        }
    }
    Ok((status, body))
}

fn form(pairs: &[(&str, &str)]) -> String {
    pairs
        .iter()
        .map(|(k, v)| format!("{}={}", pct(k), pct(v)))
        .collect::<Vec<_>>()
        .join("&")
}

// ---------------------------------------------------------------- connection

fn seal_secret(pepper: &[u8], tenant: Uuid, nonce: Uuid, data: &[u8]) -> Vec<u8> {
    xor_seal(pepper, "sso", &[tenant.as_bytes(), nonce.as_bytes()], data)
}

fn bounded(v: &str, max: usize) -> Result<String, ApiError> {
    let v = v.trim();
    if v.is_empty() || v.len() > max || v.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(ApiError(ErrorCode::ValidationError));
    }
    Ok(v.to_string())
}

struct Discovered {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
}

/// Reads and checks the issuer's OpenID configuration.
async fn discover(issuer: &str) -> Result<Discovered, ApiError> {
    let failed = || ApiError(ErrorCode::SsoDiscoveryFailed);
    let base = issuer.trim_end_matches('/');
    let (status, body) = fetch(&format!("{base}/.well-known/openid-configuration"), None)
        .await
        .map_err(|_| failed())?;
    if status != 200 {
        return Err(failed());
    }
    let doc: Value = serde_json::from_slice(&body).map_err(|_| failed())?;
    let field = |k: &str| doc.get(k).and_then(Value::as_str).map(str::to_string);
    let discovered = Discovered {
        issuer: field("issuer").ok_or_else(failed)?,
        authorization_endpoint: field("authorization_endpoint").ok_or_else(failed)?,
        token_endpoint: field("token_endpoint").ok_or_else(failed)?,
    };
    // OIDC Discovery §4.3: the issuer must be the one the configuration was read for.
    if discovered.issuer.trim_end_matches('/') != base
        || discovered.issuer.len() > 255
        || target(&discovered.authorization_endpoint).is_none()
        || target(&discovered.token_endpoint).is_none()
    {
        return Err(failed());
    }
    Ok(discovered)
}

const CONNECTION: &str =
    "SELECT issuer, client_id, authorization_endpoint, token_endpoint, enabled, enforce, \
    version, updated_at FROM devplat_partner_sso_connections WHERE tenant_id = $1";

fn connection_view(row: Option<&sea_orm::QueryResult>) -> Result<Value, ApiError> {
    let Some(r) = row else {
        return Ok(json!({ "configured": false, "redirectUri": redirect_uri() }));
    };
    let updated: DateTime<Utc> = r.try_get("", "updated_at")?;
    Ok(json!({
        "configured": true,
        "issuer": r.try_get::<String>("", "issuer")?,
        "clientId": r.try_get::<String>("", "client_id")?,
        "clientSecretSet": true,
        "enabled": r.try_get::<bool>("", "enabled")?,
        "enforce": r.try_get::<bool>("", "enforce")?,
        "authorizationEndpoint": r.try_get::<String>("", "authorization_endpoint")?,
        "tokenEndpoint": r.try_get::<String>("", "token_endpoint")?,
        "redirectUri": redirect_uri(),
        "version": r.try_get::<i64>("", "version")?,
        "updatedAt": updated,
    }))
}

/// `GET /v1/organizations/{id}/sso` (OWNER).
pub async fn get(state: &AppState, caller: &Caller, tenant_id: Uuid) -> Result<Value, ApiError> {
    owner(state, caller, tenant_id, Action::OrganizationRead).await?;
    let row = state
        .db
        .query_one(stmt(CONNECTION, vec![tenant_id.into()]))
        .await?;
    connection_view(row.as_ref())
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PutConnection {
    pub issuer: String,
    pub client_id: String,
    /// Write-only; required the first time, kept when omitted afterwards.
    #[serde(default)]
    pub client_secret: Option<String>,
    pub enabled: bool,
    #[serde(default)]
    pub enforce: bool,
    #[serde(default)]
    pub version: Option<i64>,
}

/// `PUT /v1/organizations/{id}/sso` (OWNER): validates the issuer's discovery document.
pub async fn put(
    state: &AppState,
    p: &PartnerAccounts,
    caller: &Caller,
    tenant_id: Uuid,
    body: PutConnection,
) -> Result<Value, ApiError> {
    owner(state, caller, tenant_id, Action::OrganizationUpdate).await?;
    let issuer = bounded(&body.issuer, 255)?;
    if target(&issuer).is_none() {
        return Err(ApiError(ErrorCode::ValidationError));
    }
    let client_id = bounded(&body.client_id, 255)?;
    let secret = body
        .client_secret
        .as_deref()
        .map(|s| bounded(s, 1024))
        .transpose()?;
    let discovered = discover(&issuer).await?;
    let now = Utc::now();
    let txn = state.db.begin().await?;
    let current = txn
        .query_one(stmt(
            "SELECT version FROM devplat_partner_sso_connections WHERE tenant_id = $1 FOR UPDATE",
            vec![tenant_id.into()],
        ))
        .await?
        .map(|r| r.try_get::<i64>("", "version"))
        .transpose()?;
    if body.version.is_some_and(|v| v != current.unwrap_or(0)) {
        return Err(ApiError(ErrorCode::VersionConflict));
    }
    match (current, secret) {
        (None, None) => return Err(ApiError(ErrorCode::ValidationError)),
        (None, Some(secret)) => {
            let nonce = Uuid::new_v4();
            txn.execute(stmt(
                "INSERT INTO devplat_partner_sso_connections (tenant_id, issuer, client_id, client_secret_ct, \
                   client_secret_nonce, authorization_endpoint, token_endpoint, enabled, enforce, created_at, updated_at) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $10)",
                vec![
                    tenant_id.into(),
                    discovered.issuer.into(),
                    client_id.into(),
                    seal_secret(&p.pepper, tenant_id, nonce, secret.as_bytes()).into(),
                    nonce.into(),
                    discovered.authorization_endpoint.into(),
                    discovered.token_endpoint.into(),
                    body.enabled.into(),
                    body.enforce.into(),
                    now.into(),
                ],
            ))
            .await?;
        }
        (Some(_), secret) => {
            let nonce = Uuid::new_v4();
            let ct = secret.map(|s| seal_secret(&p.pepper, tenant_id, nonce, s.as_bytes()));
            txn.execute(stmt(
                "UPDATE devplat_partner_sso_connections SET issuer = $2, client_id = $3, \
                   client_secret_ct = COALESCE($4, client_secret_ct), \
                   client_secret_nonce = CASE WHEN $4 IS NULL THEN client_secret_nonce ELSE $5 END, \
                   authorization_endpoint = $6, token_endpoint = $7, enabled = $8, enforce = $9, \
                   updated_at = $10, version = version + 1 \
                 WHERE tenant_id = $1",
                vec![
                    tenant_id.into(),
                    discovered.issuer.into(),
                    client_id.into(),
                    ct.into(),
                    nonce.into(),
                    discovered.authorization_endpoint.into(),
                    discovered.token_endpoint.into(),
                    body.enabled.into(),
                    body.enforce.into(),
                    now.into(),
                ],
            ))
            .await?;
        }
    }
    let row = txn
        .query_one(stmt(CONNECTION, vec![tenant_id.into()]))
        .await?;
    let v = connection_view(row.as_ref())?;
    txn.commit().await?;
    Ok(v)
}

// ---------------------------------------------------------------- domains

/// A domain as claimed: lower case, ≤ 253, at least two labels of `[a-z0-9-]`.
pub fn normalize_domain(raw: &str) -> Result<String, ApiError> {
    let d = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    let ok = !d.is_empty()
        && d.len() <= 253
        && d.contains('.')
        && d.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        });
    if ok {
        Ok(d)
    } else {
        Err(ApiError(ErrorCode::ValidationError))
    }
}

fn verification_url(domain: &str) -> String {
    match loopback_base() {
        Some(base) => format!("{base}/{domain}{VERIFICATION_PATH}"),
        None => format!("https://{domain}{VERIFICATION_PATH}"),
    }
}

fn domain_view(r: &sea_orm::QueryResult) -> Result<Value, ApiError> {
    let domain: String = r.try_get("", "domain")?;
    let token: String = r.try_get("", "verification_token")?;
    let verified: Option<DateTime<Utc>> = r.try_get("", "verified_at")?;
    let created: DateTime<Utc> = r.try_get("", "created_at")?;
    Ok(json!({
        "domain": domain,
        "status": if verified.is_some() { "VERIFIED" } else { "PENDING" },
        "verifiedAt": verified,
        "createdAt": created,
        "verification": {
            "method": "HTTPS_FILE",
            "url": format!("https://{domain}{VERIFICATION_PATH}"),
            "content": token,
        },
    }))
}

const DOMAIN: &str =
    "SELECT domain, verification_token, verified_at, created_at FROM devplat_partner_sso_domains";

/// `GET /v1/organizations/{id}/sso/domains` (OWNER).
pub async fn list_domains(
    state: &AppState,
    caller: &Caller,
    tenant_id: Uuid,
) -> Result<Value, ApiError> {
    owner(state, caller, tenant_id, Action::OrganizationRead).await?;
    let rows = state
        .db
        .query_all(stmt(
            &format!("{DOMAIN} WHERE tenant_id = $1 ORDER BY domain"),
            vec![tenant_id.into()],
        ))
        .await?;
    let items = rows
        .iter()
        .map(domain_view)
        .collect::<Result<Vec<_>, _>>()?;
    Ok(json!({ "items": items, "nextCursor": null }))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ClaimDomain {
    pub domain: String,
}

/// `POST /v1/organizations/{id}/sso/domains` (OWNER): `(created, view)`; claiming a domain
/// again answers the existing claim.
pub async fn claim_domain(
    state: &AppState,
    caller: &Caller,
    tenant_id: Uuid,
    body: ClaimDomain,
) -> Result<(bool, Value), ApiError> {
    owner(state, caller, tenant_id, Action::OrganizationUpdate).await?;
    let domain = normalize_domain(&body.domain)?;
    let now = Utc::now();
    let txn = state.db.begin().await?;
    txn.execute(stmt(
        "SELECT pg_advisory_xact_lock(hashtextextended($1::text, 7501))",
        vec![tenant_id.to_string().into()],
    ))
    .await?;
    if let Some(r) = txn
        .query_one(stmt(
            &format!("{DOMAIN} WHERE tenant_id = $1 AND domain = $2"),
            vec![tenant_id.into(), domain.clone().into()],
        ))
        .await?
    {
        return Ok((false, domain_view(&r)?));
    }
    let claimed = txn
        .query_one(stmt(
            "SELECT 1 AS one FROM devplat_partner_sso_domains WHERE domain = $1 AND verified_at IS NOT NULL",
            vec![domain.clone().into()],
        ))
        .await?;
    if claimed.is_some() {
        return Err(ApiError(ErrorCode::DomainClaimed));
    }
    let count: i64 = txn
        .query_one(stmt(
            "SELECT count(*) AS n FROM devplat_partner_sso_domains WHERE tenant_id = $1",
            vec![tenant_id.into()],
        ))
        .await?
        .ok_or(ApiError(ErrorCode::InternalError))?
        .try_get("", "n")?;
    if count >= MAX_DOMAINS {
        return Err(ApiError(ErrorCode::LimitExceeded));
    }
    let mut raw = [0u8; 16];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut raw);
    let token = format!("{TOKEN_PREFIX}{}", hex::encode(raw));
    txn.execute(stmt(
        "INSERT INTO devplat_partner_sso_domains (id, tenant_id, domain, verification_token, created_at) \
         VALUES ($1, $2, $3, $4, $5)",
        vec![
            Uuid::new_v4().into(),
            tenant_id.into(),
            domain.clone().into(),
            token.into(),
            now.into(),
        ],
    ))
    .await?;
    let r = txn
        .query_one(stmt(
            &format!("{DOMAIN} WHERE tenant_id = $1 AND domain = $2"),
            vec![tenant_id.into(), domain.into()],
        ))
        .await?
        .ok_or(ApiError(ErrorCode::InternalError))?;
    let v = domain_view(&r)?;
    txn.commit().await?;
    Ok((true, v))
}

/// `POST /v1/organizations/{id}/sso/domains/{domain}/verify` (OWNER): the HTTPS file must
/// contain the verification token (one line of it, surrounding spaces ignored).
pub async fn verify_domain(
    state: &AppState,
    caller: &Caller,
    tenant_id: Uuid,
    domain: &str,
) -> Result<Value, ApiError> {
    owner(state, caller, tenant_id, Action::OrganizationUpdate).await?;
    let domain = normalize_domain(domain).map_err(|_| ApiError(ErrorCode::NotFound))?;
    let row = state
        .db
        .query_one(stmt(
            &format!("{DOMAIN} WHERE tenant_id = $1 AND domain = $2"),
            vec![tenant_id.into(), domain.clone().into()],
        ))
        .await?
        .ok_or(ApiError(ErrorCode::NotFound))?;
    let verified: Option<DateTime<Utc>> = row.try_get("", "verified_at")?;
    if verified.is_some() {
        return domain_view(&row);
    }
    let token: String = row.try_get("", "verification_token")?;
    let found = match fetch(&verification_url(&domain), None).await {
        Ok((200, body)) => std::str::from_utf8(&body)
            .map(|t| t.lines().any(|l| l.trim() == token))
            .unwrap_or(false),
        _ => false,
    };
    if !found {
        return Err(ApiError(ErrorCode::DomainVerificationFailed));
    }
    let now = Utc::now();
    let txn = state.db.begin().await?;
    txn.execute(stmt(
        "SELECT pg_advisory_xact_lock(hashtextextended($1::text, 7502))",
        vec![domain.clone().into()],
    ))
    .await?;
    let claimed = txn
        .query_one(stmt(
            "SELECT 1 AS one FROM devplat_partner_sso_domains \
             WHERE domain = $1 AND verified_at IS NOT NULL AND tenant_id <> $2",
            vec![domain.clone().into(), tenant_id.into()],
        ))
        .await?;
    if claimed.is_some() {
        return Err(ApiError(ErrorCode::DomainClaimed));
    }
    txn.execute(stmt(
        "UPDATE devplat_partner_sso_domains SET verified_at = COALESCE(verified_at, $3) \
         WHERE tenant_id = $1 AND domain = $2",
        vec![tenant_id.into(), domain.clone().into(), now.into()],
    ))
    .await?;
    let r = txn
        .query_one(stmt(
            &format!("{DOMAIN} WHERE tenant_id = $1 AND domain = $2"),
            vec![tenant_id.into(), domain.into()],
        ))
        .await?
        .ok_or(ApiError(ErrorCode::NotFound))?;
    let v = domain_view(&r)?;
    txn.commit().await?;
    Ok(v)
}

/// `DELETE /v1/organizations/{id}/sso/domains/{domain}` (OWNER).
pub async fn delete_domain(
    state: &AppState,
    caller: &Caller,
    tenant_id: Uuid,
    domain: &str,
) -> Result<(), ApiError> {
    owner(state, caller, tenant_id, Action::OrganizationUpdate).await?;
    let domain = normalize_domain(domain).map_err(|_| ApiError(ErrorCode::NotFound))?;
    let n = state
        .db
        .execute(stmt(
            "DELETE FROM devplat_partner_sso_domains WHERE tenant_id = $1 AND domain = $2",
            vec![tenant_id.into(), domain.into()],
        ))
        .await?
        .rows_affected();
    if n == 0 {
        return Err(ApiError(ErrorCode::NotFound));
    }
    Ok(())
}

// ---------------------------------------------------------------- sign-in

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Start {
    pub email: String,
}

/// `POST /v1/partner-auth/sso/start`.
pub async fn start(state: &AppState, p: &PartnerAccounts, body: Start) -> Result<Value, ApiError> {
    let email = normalize_email(&body.email)?;
    let domain = email
        .rsplit_once('@')
        .map(|(_, d)| d.to_string())
        .ok_or(ApiError(ErrorCode::ValidationError))?;
    let row = state
        .db
        .query_one(stmt(
            "SELECT c.tenant_id, c.client_id, c.authorization_endpoint \
             FROM devplat_partner_sso_domains d \
             JOIN devplat_partner_sso_connections c ON c.tenant_id = d.tenant_id \
             WHERE d.domain = $1 AND d.verified_at IS NOT NULL AND c.enabled",
            vec![domain.into()],
        ))
        .await?
        .ok_or(ApiError(ErrorCode::SsoNotConfigured))?;
    let tenant_id: Uuid = row.try_get("", "tenant_id")?;
    let client_id: String = row.try_get("", "client_id")?;
    let endpoint: String = row.try_get("", "authorization_endpoint")?;
    let state_token = random_b64();
    let nonce = random_b64();
    let verifier = random_b64();
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    let id = Uuid::new_v4();
    let now = Utc::now();
    let expires = now + STATE_TTL;
    state
        .db
        .execute(stmt(
            "INSERT INTO devplat_partner_sso_states (id, state_digest, tenant_id, nonce, verifier_ct, email_hint, \
               created_at, expires_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
            vec![
                id.into(),
                sha256_hex(&state_token).into(),
                tenant_id.into(),
                nonce.clone().into(),
                xor_seal(&p.pepper, "pkce", &[id.as_bytes()], verifier.as_bytes()).into(),
                email.clone().into(),
                now.into(),
                expires.into(),
            ],
        ))
        .await?;
    let sep = if endpoint.contains('?') { '&' } else { '?' };
    let query = form(&[
        ("response_type", "code"),
        ("client_id", &client_id),
        ("redirect_uri", &redirect_uri()),
        ("scope", "openid email profile"),
        ("state", &state_token),
        ("nonce", &nonce),
        ("code_challenge", &challenge),
        ("code_challenge_method", "S256"),
        ("login_hint", &email),
    ]);
    Ok(json!({
        "authorizationUrl": format!("{endpoint}{sep}{query}"),
        "expiresAt": expires,
    }))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Complete {
    pub state: String,
    pub code: String,
}

/// The claims of an ID token (payload decoded; the signature is not checked, see the
/// module documentation).
pub fn id_token_claims(id_token: &str) -> Option<Value> {
    let mut parts = id_token.split('.');
    let (_header, payload, _sig) = (parts.next()?, parts.next()?, parts.next()?);
    if parts.next().is_some() {
        return None;
    }
    let bytes = URL_SAFE_NO_PAD.decode(payload.trim_end_matches('=')).ok()?;
    let v: Value = serde_json::from_slice(&bytes).ok()?;
    v.is_object().then_some(v)
}

/// Checks the claims; the verified email.
pub fn check_claims(
    claims: &Value,
    issuer: &str,
    client_id: &str,
    nonce: &str,
    now: DateTime<Utc>,
) -> Option<String> {
    if claims.get("iss").and_then(Value::as_str) != Some(issuer) {
        return None;
    }
    let aud_ok = match claims.get("aud") {
        Some(Value::String(a)) => a == client_id,
        Some(Value::Array(list)) => list.iter().any(|a| a.as_str() == Some(client_id)),
        _ => false,
    };
    if !aud_ok {
        return None;
    }
    if let Some(azp) = claims.get("azp") {
        if azp.as_str() != Some(client_id) {
            return None;
        }
    }
    let exp = claims.get("exp").and_then(Value::as_i64)?;
    if exp <= now.timestamp() {
        return None;
    }
    if claims.get("nonce").and_then(Value::as_str) != Some(nonce) {
        return None;
    }
    let verified = match claims.get("email_verified") {
        Some(Value::Bool(b)) => *b,
        Some(Value::String(s)) => s == "true",
        _ => false,
    };
    if !verified {
        return None;
    }
    normalize_email(claims.get("email").and_then(Value::as_str)?).ok()
}

/// `POST /v1/partner-auth/sso/complete`.
pub async fn complete(
    state: &AppState,
    p: &PartnerAccounts,
    body: Complete,
    client: &ClientInfo,
    correlation: Option<&str>,
) -> Result<Value, ApiError> {
    let failed = || ApiError(ErrorCode::SsoFailed);
    let state_token = body.state.trim();
    let code = body.code.trim();
    if state_token.is_empty() || state_token.len() > 128 || code.is_empty() || code.len() > 2048 {
        return Err(ApiError(ErrorCode::ValidationError));
    }
    let now = Utc::now();
    // The state is spent before anything else (single use, even when the exchange fails).
    let txn = state.db.begin().await?;
    let row = txn
        .query_one(stmt(
            "UPDATE devplat_partner_sso_states SET consumed_at = $2 \
             WHERE state_digest = $1 AND consumed_at IS NULL AND expires_at > $2 \
             RETURNING id, tenant_id, nonce, verifier_ct",
            vec![sha256_hex(state_token).into(), now.into()],
        ))
        .await?
        .ok_or_else(failed)?;
    txn.commit().await?;
    let state_id: Uuid = row.try_get("", "id")?;
    let tenant_id: Uuid = row.try_get("", "tenant_id")?;
    let nonce: String = row.try_get("", "nonce")?;
    let verifier_ct: Vec<u8> = row.try_get("", "verifier_ct")?;
    let verifier = String::from_utf8(xor_seal(
        &p.pepper,
        "pkce",
        &[state_id.as_bytes()],
        &verifier_ct,
    ))
    .map_err(|_| failed())?;
    let conn = state
        .db
        .query_one(stmt(
            "SELECT issuer, client_id, client_secret_ct, client_secret_nonce, token_endpoint \
             FROM devplat_partner_sso_connections WHERE tenant_id = $1 AND enabled",
            vec![tenant_id.into()],
        ))
        .await?
        .ok_or_else(failed)?;
    let issuer: String = conn.try_get("", "issuer")?;
    let client_id: String = conn.try_get("", "client_id")?;
    let secret_ct: Vec<u8> = conn.try_get("", "client_secret_ct")?;
    let secret_nonce: Uuid = conn.try_get("", "client_secret_nonce")?;
    let token_endpoint: String = conn.try_get("", "token_endpoint")?;
    let secret = String::from_utf8(seal_secret(&p.pepper, tenant_id, secret_nonce, &secret_ct))
        .map_err(|_| failed())?;
    let redirect = redirect_uri();
    let (status, answer) = fetch(
        &token_endpoint,
        Some(form(&[
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", &redirect),
            ("client_id", &client_id),
            ("client_secret", &secret),
            ("code_verifier", &verifier),
        ])),
    )
    .await
    .map_err(|_| failed())?;
    if status != 200 {
        tracing::info!(status, "partner sso: the token endpoint refused the code");
        return Err(failed());
    }
    let answer: Value = serde_json::from_slice(&answer).map_err(|_| failed())?;
    let claims = answer
        .get("id_token")
        .and_then(Value::as_str)
        .and_then(id_token_claims)
        .ok_or_else(failed)?;
    let email = check_claims(&claims, &issuer, &client_id, &nonce, now).ok_or_else(failed)?;
    let domain = email
        .rsplit_once('@')
        .map(|(_, d)| d.to_string())
        .unwrap_or_default();
    let txn = state.db.begin().await?;
    let owned = txn
        .query_one(stmt(
            "SELECT 1 AS one FROM devplat_partner_sso_domains \
             WHERE tenant_id = $1 AND domain = $2 AND verified_at IS NOT NULL",
            vec![tenant_id.into(), domain.into()],
        ))
        .await?;
    if owned.is_none() {
        return Err(failed());
    }
    let account = txn
        .query_one(stmt(
            "SELECT id, status FROM devplat_partner_accounts WHERE email_digest = $1 FOR UPDATE",
            vec![email_digest(&p.pepper, &email).into()],
        ))
        .await?;
    let v = match account {
        Some(a) => {
            let id: Uuid = a.try_get("", "id")?;
            let status: String = a.try_get("", "status")?;
            if status != "ACTIVE" {
                return Err(ApiError(ErrorCode::AccountSuspended));
            }
            finish_sign_in(
                &txn,
                p,
                id,
                &email,
                client,
                AuthMethod::Sso,
                correlation,
                now,
            )
            .await?
        }
        None => issue_sign_up_token(&txn, &email, AuthMethod::Sso, now).await?,
    };
    txn.commit().await?;
    Ok(v)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn token(claims: Value) -> String {
        format!(
            "{}.{}.sig",
            URL_SAFE_NO_PAD.encode(br#"{"alg":"RS256"}"#),
            URL_SAFE_NO_PAD.encode(claims.to_string())
        )
    }

    #[test]
    fn id_token_claims_are_checked() {
        let now = Utc::now();
        let good = json!({
            "iss": "https://idp.example.com", "aud": ["cid", "other"], "azp": "cid",
            "exp": now.timestamp() + 300, "nonce": "n1",
            "email": "Ada@Acme.Example.com", "email_verified": true,
        });
        let claims = id_token_claims(&token(good.clone())).unwrap();
        assert_eq!(
            check_claims(&claims, "https://idp.example.com", "cid", "n1", now).as_deref(),
            Some("ada@acme.example.com")
        );
        for (k, v) in [
            ("iss", json!("https://evil.example.com")),
            ("aud", json!("other")),
            ("azp", json!("other")),
            ("exp", json!(now.timestamp() - 1)),
            ("nonce", json!("n2")),
            ("email_verified", json!(false)),
            ("email", json!(null)),
        ] {
            let mut c = good.clone();
            c[k] = v;
            assert!(
                check_claims(&c, "https://idp.example.com", "cid", "n1", now).is_none(),
                "{k}"
            );
        }
        assert!(id_token_claims("a.b").is_none());
        assert!(id_token_claims("a.!!!.c").is_none());
    }

    #[test]
    fn domains_and_targets_are_bounded() {
        assert_eq!(
            normalize_domain(" Acme.Example.COM. ").unwrap(),
            "acme.example.com"
        );
        for bad in ["", "localhost", "-a.com", "a..com", "a b.com", "a_b.com"] {
            assert!(normalize_domain(bad).is_err(), "{bad}");
        }
        assert_eq!(
            target("https://idp.example.com/x"),
            Some(("idp.example.com".into(), 443))
        );
        assert_eq!(
            target("https://idp.example.com:8443"),
            Some(("idp.example.com".into(), 8443))
        );
        assert!(target("http://idp.example.com").is_none());
        assert!(target("https://user@idp.example.com").is_none());
        assert!(!is_public("10.1.2.3".parse().unwrap()));
        assert!(!is_public("169.254.169.254".parse().unwrap()));
        assert!(!is_public("::1".parse().unwrap()));
        assert!(!is_public("fd00::1".parse().unwrap()));
        assert!(is_public("93.184.216.34".parse().unwrap()));
    }
}
