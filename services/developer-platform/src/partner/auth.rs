//! Partner sign-in, sign-up and sessions (ADR 0075, contract §2).

use axum::http::StatusCode;
use chrono::{DateTime, Duration, SecondsFormat, Utc};
use sea_orm::{ConnectionTrait, DatabaseTransaction, TransactionTrait};
use serde::Deserialize;
use serde_json::{json, Value};
use uuid::Uuid;

use super::{
    emails::{self, Email},
    legacy,
    tokens::{
        code_digest, code_matches, email_digest, new_code, new_token, normalize_code,
        normalize_email, sha256_hex, well_formed, ACCESS_PREFIX, REFRESH_PREFIX, SIGN_UP_PREFIX,
    },
    ClientInfo, PartnerAccounts,
};
use crate::{
    control::stmt,
    http::error::{ApiError, ErrorCode},
    session::{AuthMethod, HumanUser},
    state::AppState,
};

pub const CODE_TTL: Duration = Duration::minutes(10);
pub const MAX_ATTEMPTS: i32 = 5;
pub const CODES_PER_HOUR: i64 = 5;
pub const RESEND_AFTER: Duration = Duration::seconds(30);
pub const SIGN_UP_TTL: Duration = Duration::minutes(30);
pub const ACCESS_TTL: Duration = Duration::minutes(15);
pub const REFRESH_TTL: Duration = Duration::days(30);
pub const MFA_TTL: Duration = Duration::minutes(5);

fn ts(t: DateTime<Utc>) -> String {
    t.to_rfc3339_opts(SecondsFormat::Secs, true)
}

pub const ACCOUNT_VIEW: &str = "jsonb_build_object( \
    'id', a.id, 'email', a.email, 'displayName', a.display_name, 'companyName', a.company_name, \
    'country', a.country, 'website', a.website, 'status', a.status, 'weeklyDigest', a.weekly_digest, \
    'createdAt', a.created_at, 'lastSignInAt', a.last_sign_in_at, 'version', a.version)";

pub async fn account_view<C: ConnectionTrait>(db: &C, id: Uuid) -> Result<Value, ApiError> {
    let row = db
        .query_one(stmt(
            &format!("SELECT {ACCOUNT_VIEW} AS v FROM devplat_partner_accounts a WHERE a.id = $1"),
            vec![id.into()],
        ))
        .await?
        .ok_or(ApiError(ErrorCode::NotFound))?;
    Ok(row.try_get("", "v")?)
}

pub(crate) async fn record_security_event<C: ConnectionTrait>(
    db: &C,
    account_id: Uuid,
    event_type: &str,
    session_id: Option<Uuid>,
    client_label: Option<&str>,
    now: DateTime<Utc>,
) -> Result<(), ApiError> {
    db.execute(stmt(
        "INSERT INTO devplat_partner_security_events (id, account_id, event_type, session_id, client_label, occurred_at) \
         VALUES ($1, $2, $3, $4, $5, $6)",
        vec![
            Uuid::new_v4().into(),
            account_id.into(),
            event_type.into(),
            session_id.into(),
            client_label.map(str::to_string).into(),
            now.into(),
        ],
    ))
    .await?;
    Ok(())
}

// ---------------------------------------------------------------- email codes

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RequestCode {
    pub email: String,
}

/// `POST /v1/partner-auth/email-codes`: always 202 (no enumeration). Over the per-email
/// limits the challenge is a decoy that can never verify and nothing is sent.
pub async fn request_code(
    state: &AppState,
    p: &PartnerAccounts,
    body: RequestCode,
    correlation: Option<&str>,
) -> Result<Value, ApiError> {
    let email = normalize_email(&body.email)?;
    let key = p
        .sealing_key
        .as_ref()
        .ok_or(ApiError(ErrorCode::CapabilityUnavailable))?;
    let digest = email_digest(&p.pepper, &email);
    let now = Utc::now();
    let txn = state.db.begin().await?;
    txn.execute(stmt(
        "SELECT pg_advisory_xact_lock(hashtextextended($1, 6900))",
        vec![digest.clone().into()],
    ))
    .await?;
    let row = txn
        .query_one(stmt(
            "SELECT count(*) FILTER (WHERE created_at > $2) AS recent, max(created_at) AS last \
             FROM devplat_partner_challenges WHERE email_digest = $1 AND code_digest IS NOT NULL",
            vec![digest.clone().into(), (now - Duration::hours(1)).into()],
        ))
        .await?
        .ok_or(ApiError(ErrorCode::InternalError))?;
    let recent: i64 = row.try_get("", "recent")?;
    let last: Option<DateTime<Utc>> = row.try_get("", "last")?;
    let throttled = recent >= CODES_PER_HOUR || last.is_some_and(|l| l + RESEND_AFTER > now);
    let id = Uuid::new_v4();
    let expires_at = now + CODE_TTL;
    let code = (!throttled).then(new_code);
    txn.execute(stmt(
        "INSERT INTO devplat_partner_challenges (id, email_digest, email, code_digest, created_at, expires_at) \
         VALUES ($1, $2, $3, $4, $5, $6)",
        vec![
            id.into(),
            digest.into(),
            email.clone().into(),
            code.as_deref().map(|c| code_digest(&p.pepper, id, c)).into(),
            now.into(),
            expires_at.into(),
        ],
    ))
    .await?;
    if let Some(code) = code.as_deref() {
        let challenge = id.to_string();
        emails::enqueue(
            &txn,
            key,
            Email {
                event_type: emails::SIGN_IN_CODE,
                key: &[&challenge],
                principal: id,
                address: &email,
                account_id: None,
                data: vec![
                    ("challengeId", json!(challenge)),
                    ("ttlMinutes", json!(CODE_TTL.num_minutes())),
                ],
                code: Some(code),
                token: None,
                request_client: None,
                ttl: CODE_TTL,
            },
            correlation,
            now,
        )
        .await?;
    }
    txn.commit().await?;
    let resend_after = match last {
        Some(l) if throttled && l + RESEND_AFTER > now => l + RESEND_AFTER,
        _ => now + RESEND_AFTER,
    };
    Ok(json!({
        "challengeId": id,
        "expiresAt": ts(expires_at),
        "resendAfter": ts(resend_after),
        "codeLength": 6,
    }))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct VerifyCode {
    pub challenge_id: Uuid,
    pub code: String,
}

/// `POST /v1/partner-auth/email-codes/verify`.
pub async fn verify_code(
    state: &AppState,
    p: &PartnerAccounts,
    body: VerifyCode,
    client: &ClientInfo,
    correlation: Option<&str>,
) -> Result<Value, ApiError> {
    let code = normalize_code(&body.code).ok_or(ApiError(ErrorCode::ValidationError))?;
    let now = Utc::now();
    let txn = state.db.begin().await?;
    let row = txn
        .query_one(stmt(
            "SELECT email, email_digest, code_digest, attempts, expires_at, consumed_at \
             FROM devplat_partner_challenges WHERE id = $1 FOR UPDATE",
            vec![body.challenge_id.into()],
        ))
        .await?
        .ok_or(ApiError(ErrorCode::CodeExpired))?;
    let attempts: i32 = row.try_get("", "attempts")?;
    let expires_at: DateTime<Utc> = row.try_get("", "expires_at")?;
    let consumed: Option<DateTime<Utc>> = row.try_get("", "consumed_at")?;
    if consumed.is_some() || expires_at <= now || attempts >= MAX_ATTEMPTS {
        return Err(ApiError(ErrorCode::CodeExpired));
    }
    let stored: Option<String> = row.try_get("", "code_digest")?;
    let ok = stored
        .as_deref()
        .is_some_and(|d| code_matches(&p.pepper, body.challenge_id, &code, d));
    if !ok {
        txn.execute(stmt(
            "UPDATE devplat_partner_challenges SET attempts = attempts + 1 WHERE id = $1",
            vec![body.challenge_id.into()],
        ))
        .await?;
        txn.commit().await?;
        return Err(ApiError(if attempts + 1 >= MAX_ATTEMPTS {
            ErrorCode::CodeExpired
        } else {
            ErrorCode::CodeInvalid
        }));
    }
    txn.execute(stmt(
        "UPDATE devplat_partner_challenges SET consumed_at = $2 WHERE id = $1",
        vec![body.challenge_id.into(), now.into()],
    ))
    .await?;
    let email: String = row.try_get("", "email")?;
    let digest: String = row.try_get("", "email_digest")?;
    let account = txn
        .query_one(stmt(
            "SELECT id, status FROM devplat_partner_accounts WHERE email_digest = $1 FOR UPDATE",
            vec![digest.clone().into()],
        ))
        .await?;
    match account {
        Some(a) => {
            let id: Uuid = a.try_get("", "id")?;
            let status: String = a.try_get("", "status")?;
            if status != "ACTIVE" {
                txn.commit().await?;
                return Err(ApiError(ErrorCode::AccountSuspended));
            }
            let v = finish_sign_in(
                &txn,
                p,
                id,
                &email,
                client,
                AuthMethod::Email,
                correlation,
                now,
            )
            .await?;
            txn.commit().await?;
            Ok(v)
        }
        None => {
            let v = issue_sign_up_token(&txn, &email, AuthMethod::Email, now).await?;
            txn.commit().await?;
            Ok(v)
        }
    }
}

/// After a verified first factor of an ACTIVE account: a session (`SIGNED_IN`), or, when
/// the account has a confirmed authenticator app, a `cfpmf_` second-step token
/// (`MFA_REQUIRED`, ADR 0075 P5). The caller commits `txn`.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn finish_sign_in(
    txn: &DatabaseTransaction,
    p: &PartnerAccounts,
    account_id: Uuid,
    email: &str,
    client: &ClientInfo,
    method: AuthMethod,
    correlation: Option<&str>,
    now: DateTime<Utc>,
) -> Result<Value, ApiError> {
    if super::mfa::enabled(txn, account_id).await? {
        let token = new_token(super::mfa::MFA_PREFIX);
        let expires = now + MFA_TTL;
        txn.execute(stmt(
            "INSERT INTO devplat_partner_mfa_challenges (id, token_digest, account_id, auth_method, client_label, \
               network_digest, created_at, expires_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
            vec![
                Uuid::new_v4().into(),
                sha256_hex(&token).into(),
                account_id.into(),
                method.as_str().into(),
                client.label.clone().into(),
                client.network.clone().into(),
                now.into(),
                expires.into(),
            ],
        ))
        .await?;
        return Ok(json!({
            "outcome": "MFA_REQUIRED",
            "mfaToken": token,
            "mfaTokenExpiresAt": ts(expires),
        }));
    }
    complete_sign_in(txn, p, account_id, email, client, method, correlation, now).await
}

/// The session of a fully verified sign-in: memberships of a CF Meet member with the same
/// email move, then the session (new-device notice included).
#[allow(clippy::too_many_arguments)]
async fn complete_sign_in(
    txn: &DatabaseTransaction,
    p: &PartnerAccounts,
    account_id: Uuid,
    email: &str,
    client: &ClientInfo,
    method: AuthMethod,
    correlation: Option<&str>,
    now: DateTime<Utc>,
) -> Result<Value, ApiError> {
    let digest = email_digest(&p.pepper, email);
    legacy::move_memberships(txn, account_id, &digest, now).await?;
    let session = create_session(
        txn,
        p,
        account_id,
        email,
        client,
        false,
        method,
        correlation,
        now,
    )
    .await?;
    let account = account_view(txn, account_id).await?;
    Ok(json!({ "outcome": "SIGNED_IN", "session": session, "account": account }))
}

/// `PROFILE_REQUIRED`: a `cfpsu_` sign-up token for a verified unknown email.
pub(crate) async fn issue_sign_up_token(
    txn: &DatabaseTransaction,
    email: &str,
    method: AuthMethod,
    now: DateTime<Utc>,
) -> Result<Value, ApiError> {
    let token = new_token(SIGN_UP_PREFIX);
    let token_expires = now + SIGN_UP_TTL;
    txn.execute(stmt(
        "INSERT INTO devplat_partner_signup_tokens (id, token_digest, email, created_at, expires_at, auth_method) \
         VALUES ($1, $2, $3, $4, $5, $6)",
        vec![
            Uuid::new_v4().into(),
            sha256_hex(&token).into(),
            email.to_string().into(),
            now.into(),
            token_expires.into(),
            method.as_str().into(),
        ],
    ))
    .await?;
    Ok(json!({
        "outcome": "PROFILE_REQUIRED",
        "signUpToken": token,
        "signUpTokenExpiresAt": ts(token_expires),
        "email": email,
    }))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct VerifyMfa {
    pub mfa_token: String,
    pub code: String,
}

/// `POST /v1/partner-auth/mfa/verify`: the second step (a TOTP code or a recovery code)
/// after `MFA_REQUIRED`; 5 attempts, 5 minutes, single use.
pub async fn verify_mfa(
    state: &AppState,
    p: &PartnerAccounts,
    body: VerifyMfa,
    correlation: Option<&str>,
) -> Result<Value, ApiError> {
    let token = body.mfa_token.trim();
    if body.code.trim().is_empty() || body.code.len() > 32 {
        return Err(ApiError(ErrorCode::ValidationError));
    }
    if !well_formed(token, super::mfa::MFA_PREFIX) {
        return Err(ApiError(ErrorCode::CodeExpired));
    }
    let now = Utc::now();
    let txn = state.db.begin().await?;
    let row = txn
        .query_one(stmt(
            "SELECT c.id, c.account_id, c.auth_method, c.client_label, c.network_digest, c.attempts, \
                    c.expires_at, c.consumed_at, a.email, a.status \
             FROM devplat_partner_mfa_challenges c JOIN devplat_partner_accounts a ON a.id = c.account_id \
             WHERE c.token_digest = $1 FOR UPDATE OF c",
            vec![sha256_hex(token).into()],
        ))
        .await?
        .ok_or(ApiError(ErrorCode::CodeExpired))?;
    let id: Uuid = row.try_get("", "id")?;
    let attempts: i32 = row.try_get("", "attempts")?;
    let expires_at: DateTime<Utc> = row.try_get("", "expires_at")?;
    let consumed: Option<DateTime<Utc>> = row.try_get("", "consumed_at")?;
    if consumed.is_some() || expires_at <= now || attempts >= MAX_ATTEMPTS {
        return Err(ApiError(ErrorCode::CodeExpired));
    }
    let status: String = row.try_get("", "status")?;
    if status != "ACTIVE" {
        return Err(ApiError(ErrorCode::AccountSuspended));
    }
    let account_id: Uuid = row.try_get("", "account_id")?;
    if !super::mfa::check_second_factor(&txn, p, account_id, &body.code, now).await? {
        txn.execute(stmt(
            "UPDATE devplat_partner_mfa_challenges SET attempts = attempts + 1 WHERE id = $1",
            vec![id.into()],
        ))
        .await?;
        txn.commit().await?;
        return Err(ApiError(if attempts + 1 >= MAX_ATTEMPTS {
            ErrorCode::CodeExpired
        } else {
            ErrorCode::CodeInvalid
        }));
    }
    txn.execute(stmt(
        "UPDATE devplat_partner_mfa_challenges SET consumed_at = $2 WHERE id = $1",
        vec![id.into(), now.into()],
    ))
    .await?;
    let method: String = row.try_get("", "auth_method")?;
    let method = AuthMethod::parse(&method).unwrap_or_default();
    let email: String = row.try_get("", "email")?;
    let client = ClientInfo {
        label: row.try_get("", "client_label")?,
        network: row.try_get("", "network_digest")?,
    };
    let v = complete_sign_in(
        &txn,
        p,
        account_id,
        &email,
        &client,
        method,
        correlation,
        now,
    )
    .await?;
    txn.commit().await?;
    Ok(v)
}

// ---------------------------------------------------------------- sign-up

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SignUp {
    pub sign_up_token: String,
    pub display_name: String,
    pub company_name: String,
    #[serde(default)]
    pub country: Option<String>,
    #[serde(default)]
    pub website: Option<String>,
    #[serde(default)]
    pub use_case: Option<String>,
    pub accept_terms: bool,
}

fn text(value: &str, max: usize) -> Result<String, ApiError> {
    let v = value.trim();
    if v.is_empty() || v.chars().count() > max || v.chars().any(char::is_control) {
        return Err(ApiError(ErrorCode::ValidationError));
    }
    Ok(v.to_string())
}

pub(super) fn optional_text(value: Option<&str>, max: usize) -> Result<Option<String>, ApiError> {
    match value.map(str::trim) {
        None | Some("") => Ok(None),
        Some(v) => text(v, max).map(Some),
    }
}

pub(super) fn country(value: Option<&str>) -> Result<Option<String>, ApiError> {
    match value.map(str::trim) {
        None | Some("") => Ok(None),
        Some(v) if v.len() == 2 && v.bytes().all(|b| b.is_ascii_alphabetic()) => {
            Ok(Some(v.to_ascii_uppercase()))
        }
        Some(_) => Err(ApiError(ErrorCode::ValidationError)),
    }
}

pub(super) fn website(value: Option<&str>) -> Result<Option<String>, ApiError> {
    match value.map(str::trim) {
        None | Some("") => Ok(None),
        Some(v)
            if v.len() <= 200
                && v.starts_with("https://")
                && v.len() > "https://".len()
                && !v.chars().any(|c| c.is_whitespace() || c.is_control()) =>
        {
            Ok(Some(v.to_string()))
        }
        Some(_) => Err(ApiError(ErrorCode::ValidationError)),
    }
}

pub(super) fn display_name(v: &str) -> Result<String, ApiError> {
    text(v, 80)
}

pub(super) fn company_name(v: &str) -> Result<String, ApiError> {
    text(v, 120)
}

/// `POST /v1/partner-auth/sign-up`: creates the account and its session, then provisions
/// the starter workspace (outside the transaction, best effort; see [`super::starter`]).
pub async fn sign_up(
    state: &AppState,
    p: &PartnerAccounts,
    body: SignUp,
    client: &ClientInfo,
    correlation: Option<&str>,
) -> Result<(StatusCode, Value), ApiError> {
    if !body.accept_terms {
        return Err(ApiError(ErrorCode::ValidationError));
    }
    let token = body.sign_up_token.trim();
    if !well_formed(token, SIGN_UP_PREFIX) {
        return Err(ApiError(ErrorCode::SignUpTokenExpired));
    }
    let name = display_name(&body.display_name)?;
    let company = company_name(&body.company_name)?;
    let country = country(body.country.as_deref())?;
    let website = website(body.website.as_deref())?;
    let use_case = optional_text(body.use_case.as_deref(), 500)?;
    let key = p
        .sealing_key
        .as_ref()
        .ok_or(ApiError(ErrorCode::CapabilityUnavailable))?;
    let now = Utc::now();
    let txn = state.db.begin().await?;
    let row = txn
        .query_one(stmt(
            "SELECT id, email, expires_at, consumed_at, auth_method FROM devplat_partner_signup_tokens \
             WHERE token_digest = $1 FOR UPDATE",
            vec![sha256_hex(token).into()],
        ))
        .await?
        .ok_or(ApiError(ErrorCode::SignUpTokenExpired))?;
    let consumed: Option<DateTime<Utc>> = row.try_get("", "consumed_at")?;
    let expires_at: DateTime<Utc> = row.try_get("", "expires_at")?;
    if consumed.is_some() || expires_at <= now {
        return Err(ApiError(ErrorCode::SignUpTokenExpired));
    }
    let token_id: Uuid = row.try_get("", "id")?;
    let email: String = row.try_get("", "email")?;
    let method: String = row.try_get("", "auth_method")?;
    let method = AuthMethod::parse(&method).unwrap_or_default();
    txn.execute(stmt(
        "UPDATE devplat_partner_signup_tokens SET consumed_at = $2 WHERE id = $1",
        vec![token_id.into(), now.into()],
    ))
    .await?;
    let digest = email_digest(&p.pepper, &email);
    let account_id = Uuid::new_v4();
    let inserted = txn
        .execute(stmt(
            "INSERT INTO devplat_partner_accounts (id, email, email_digest, display_name, company_name, country, \
               website, use_case, tokens_not_before, terms_accepted_at, created_at, updated_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $9, $9, $9) ON CONFLICT DO NOTHING",
            vec![
                account_id.into(),
                email.clone().into(),
                digest.clone().into(),
                name.into(),
                company.clone().into(),
                country.into(),
                website.into(),
                use_case.into(),
                now.into(),
            ],
        ))
        .await?
        .rows_affected();
    if inserted != 1 {
        txn.commit().await?;
        return Err(ApiError(ErrorCode::AccountExists));
    }
    record_security_event(
        &txn,
        account_id,
        "SIGNED_UP",
        None,
        Some(&client.label),
        now,
    )
    .await?;
    let moved = legacy::move_memberships(&txn, account_id, &digest, now).await?;
    if moved > 0 {
        record_security_event(&txn, account_id, "MEMBERSHIPS_MOVED", None, None, now).await?;
    }
    let session = create_session(
        &txn,
        p,
        account_id,
        &email,
        client,
        true,
        method,
        correlation,
        now,
    )
    .await?;
    let id = account_id.to_string();
    emails::enqueue(
        &txn,
        key,
        Email {
            event_type: emails::WELCOME,
            key: &[&id],
            principal: account_id,
            address: &email,
            account_id: Some(account_id),
            data: vec![("accountId", json!(id))],
            code: None,
            token: None,
            request_client: None,
            ttl: Duration::days(2),
        },
        correlation,
        now,
    )
    .await?;
    txn.commit().await?;
    let session_id = session["sessionId"]
        .as_str()
        .and_then(|s| Uuid::parse_str(s).ok())
        .ok_or(ApiError(ErrorCode::InternalError))?;
    let human = HumanUser::partner(account_id, email, session_id).with_auth_method(method);
    let starter = if moved > 0 {
        // The partner already has workspaces: no starter one.
        Value::Null
    } else {
        super::starter::provision(state, &human, &company).await
    };
    let account = account_view(&state.db, account_id).await?;
    Ok((
        StatusCode::CREATED,
        json!({ "session": session, "account": account, "starter": starter }),
    ))
}

// ---------------------------------------------------------------- sessions

/// Creates a session for an ACTIVE account in `txn`; notices a new device (a client label
/// and network never seen for this account, on an account that already had sessions).
#[allow(clippy::too_many_arguments)]
pub async fn create_session(
    txn: &DatabaseTransaction,
    p: &PartnerAccounts,
    account_id: Uuid,
    email: &str,
    client: &ClientInfo,
    first: bool,
    method: AuthMethod,
    correlation: Option<&str>,
    now: DateTime<Utc>,
) -> Result<Value, ApiError> {
    let known = txn
        .query_one(stmt(
            "SELECT count(*) AS total, \
                    count(*) FILTER (WHERE client_label = $2 AND (network_digest IS NOT DISTINCT FROM $3 OR $3 IS NULL)) AS same \
             FROM devplat_partner_sessions WHERE account_id = $1 AND created_at > $4",
            vec![
                account_id.into(),
                client.label.clone().into(),
                client.network.clone().into(),
                (now - Duration::days(90)).into(),
            ],
        ))
        .await?
        .ok_or(ApiError(ErrorCode::InternalError))?;
    let total: i64 = known.try_get("", "total")?;
    let same: i64 = known.try_get("", "same")?;
    let new_device = !first && total > 0 && same == 0;
    let id = Uuid::new_v4();
    let access = new_token(ACCESS_PREFIX);
    let refresh = new_token(REFRESH_PREFIX);
    let access_expires = now + ACCESS_TTL;
    let refresh_expires = now + REFRESH_TTL;
    txn.execute(stmt(
        "INSERT INTO devplat_partner_sessions (id, account_id, access_digest, access_expires_at, refresh_digest, \
           refresh_expires_at, client_label, network_digest, created_at, last_used_at, auth_method) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $9, $10)",
        vec![
            id.into(),
            account_id.into(),
            sha256_hex(&access).into(),
            access_expires.into(),
            sha256_hex(&refresh).into(),
            refresh_expires.into(),
            client.label.clone().into(),
            client.network.clone().into(),
            now.into(),
            method.as_str().into(),
        ],
    ))
    .await?;
    txn.execute(stmt(
        "UPDATE devplat_partner_accounts SET last_sign_in_at = $2 WHERE id = $1",
        vec![account_id.into(), now.into()],
    ))
    .await?;
    if !first {
        let event = match method {
            AuthMethod::Sso => "SSO_SIGNED_IN",
            AuthMethod::Email => "SIGNED_IN",
        };
        record_security_event(txn, account_id, event, Some(id), Some(&client.label), now).await?;
    }
    if new_device {
        record_security_event(
            txn,
            account_id,
            "NEW_DEVICE",
            Some(id),
            Some(&client.label),
            now,
        )
        .await?;
        if let Some(key) = p.sealing_key.as_ref() {
            let session = id.to_string();
            emails::enqueue(
                txn,
                key,
                Email {
                    event_type: emails::NEW_SIGN_IN,
                    key: &[&session],
                    principal: id,
                    address: email,
                    account_id: Some(account_id),
                    data: vec![
                        ("sessionId", json!(session)),
                        ("signedInAt", json!(ts(now))),
                    ],
                    code: None,
                    token: None,
                    request_client: Some(&client.label),
                    ttl: Duration::days(1),
                },
                correlation,
                now,
            )
            .await?;
        }
    }
    Ok(json!({
        "sessionId": id,
        "accessToken": access,
        "accessTokenExpiresAt": ts(access_expires),
        "refreshToken": refresh,
        "refreshTokenExpiresAt": ts(refresh_expires),
    }))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Refresh {
    pub refresh_token: String,
}

/// `POST /v1/partner-auth/refresh`: rotates both tokens. A superseded refresh token ends
/// its session (reuse means it leaked).
pub async fn refresh(state: &AppState, body: Refresh) -> Result<Value, ApiError> {
    let token = body.refresh_token.trim();
    if !well_formed(token, REFRESH_PREFIX) {
        return Err(ApiError(ErrorCode::SessionExpired));
    }
    let digest = sha256_hex(token);
    let now = Utc::now();
    let txn = state.db.begin().await?;
    let row = txn
        .query_one(stmt(
            "SELECT s.id, s.account_id, s.refresh_expires_at, s.revoked_at, s.created_at, \
                    a.status, a.tokens_not_before \
             FROM devplat_partner_sessions s JOIN devplat_partner_accounts a ON a.id = s.account_id \
             WHERE s.refresh_digest = $1 FOR UPDATE OF s",
            vec![digest.clone().into()],
        ))
        .await?;
    let Some(row) = row else {
        // Reuse of a superseded refresh token: end that session.
        let reused = txn
            .query_one(stmt(
                "UPDATE devplat_partner_sessions SET revoked_at = $2, revoke_reason = 'REFRESH_REUSE' \
                 WHERE prev_refresh_digest = $1 AND revoked_at IS NULL RETURNING id, account_id",
                vec![digest.into(), now.into()],
            ))
            .await?;
        if let Some(r) = reused {
            let id: Uuid = r.try_get("", "id")?;
            let account: Uuid = r.try_get("", "account_id")?;
            record_security_event(&txn, account, "SESSION_REVOKED", Some(id), None, now).await?;
        }
        txn.commit().await?;
        return Err(ApiError(ErrorCode::SessionExpired));
    };
    let id: Uuid = row.try_get("", "id")?;
    let revoked: Option<DateTime<Utc>> = row.try_get("", "revoked_at")?;
    let expires: DateTime<Utc> = row.try_get("", "refresh_expires_at")?;
    let status: String = row.try_get("", "status")?;
    let created: DateTime<Utc> = row.try_get("", "created_at")?;
    let not_before: DateTime<Utc> = row.try_get("", "tokens_not_before")?;
    if revoked.is_some() || expires <= now || status != "ACTIVE" || created < not_before {
        return Err(ApiError(ErrorCode::SessionExpired));
    }
    let access = new_token(ACCESS_PREFIX);
    let refresh = new_token(REFRESH_PREFIX);
    let access_expires = now + ACCESS_TTL;
    let refresh_expires = now + REFRESH_TTL;
    txn.execute(stmt(
        "UPDATE devplat_partner_sessions SET access_digest = $2, access_expires_at = $3, \
           prev_refresh_digest = refresh_digest, refresh_digest = $4, refresh_expires_at = $5, last_used_at = $6 \
         WHERE id = $1",
        vec![
            id.into(),
            sha256_hex(&access).into(),
            access_expires.into(),
            sha256_hex(&refresh).into(),
            refresh_expires.into(),
            now.into(),
        ],
    ))
    .await?;
    txn.commit().await?;
    Ok(json!({ "session": {
        "sessionId": id,
        "accessToken": access,
        "accessTokenExpiresAt": ts(access_expires),
        "refreshToken": refresh,
        "refreshTokenExpiresAt": ts(refresh_expires),
    }}))
}

/// `POST /v1/partner-auth/sign-out` with `Bearer cfps_…`: idempotent.
pub async fn sign_out(state: &AppState, access_token: Option<&str>) -> Result<(), ApiError> {
    let Some(token) = access_token.filter(|t| well_formed(t, ACCESS_PREFIX)) else {
        return Ok(());
    };
    let now = Utc::now();
    let txn = state.db.begin().await?;
    let row = txn
        .query_one(stmt(
            "UPDATE devplat_partner_sessions SET revoked_at = $2, revoke_reason = 'SIGNED_OUT' \
             WHERE access_digest = $1 AND revoked_at IS NULL RETURNING id, account_id, client_label",
            vec![sha256_hex(token).into(), now.into()],
        ))
        .await?;
    if let Some(r) = row {
        let id: Uuid = r.try_get("", "id")?;
        let account: Uuid = r.try_get("", "account_id")?;
        let label: String = r.try_get("", "client_label")?;
        record_security_event(&txn, account, "SIGNED_OUT", Some(id), Some(&label), now).await?;
    }
    txn.commit().await?;
    Ok(())
}

/// The console check of a `cfps_` access token: the session is live, the account ACTIVE
/// and the session newer than its sign-out-everywhere epoch.
pub async fn verify_access<C: ConnectionTrait>(
    db: &C,
    token: &str,
) -> Result<Option<HumanUser>, ApiError> {
    if !well_formed(token, ACCESS_PREFIX) {
        return Ok(None);
    }
    let now = Utc::now();
    let row = db
        .query_one(stmt(
            "SELECT s.id, s.account_id, s.last_used_at, s.auth_method, a.email FROM devplat_partner_sessions s \
             JOIN devplat_partner_accounts a ON a.id = s.account_id \
             WHERE s.access_digest = $1 AND s.revoked_at IS NULL AND s.access_expires_at > $2 \
               AND a.status = 'ACTIVE' AND s.created_at >= a.tokens_not_before",
            vec![sha256_hex(token).into(), now.into()],
        ))
        .await?;
    let Some(row) = row else {
        return Ok(None);
    };
    let id: Uuid = row.try_get("", "id")?;
    let last: DateTime<Utc> = row.try_get("", "last_used_at")?;
    if last + Duration::minutes(1) < now {
        db.execute(stmt(
            "UPDATE devplat_partner_sessions SET last_used_at = $2 WHERE id = $1",
            vec![id.into(), now.into()],
        ))
        .await?;
    }
    let method: String = row.try_get("", "auth_method")?;
    Ok(Some(
        HumanUser::partner(
            row.try_get("", "account_id")?,
            row.try_get("", "email")?,
            id,
        )
        .with_auth_method(AuthMethod::parse(&method).unwrap_or_default()),
    ))
}
