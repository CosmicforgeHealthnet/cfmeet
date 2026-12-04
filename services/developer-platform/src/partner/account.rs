//! The signed-in partner's own account (ADR 0075, contract §3).

use chrono::{DateTime, Utc};
use sea_orm::{ConnectionTrait, TransactionTrait};
use serde::Deserialize;
use serde_json::{json, Value};
use uuid::Uuid;

use super::auth::{
    account_view, company_name, country, display_name, record_security_event, website,
};
use crate::{
    control::{members, stmt, Caller},
    http::error::{ApiError, ErrorCode},
    session::{HumanUser, IdentityKind},
    state::AppState,
};

const MAX_PAGE: i64 = 50;

/// The partner behind a console request (a CF Meet legacy session is refused here).
pub fn partner(caller: &Caller) -> Result<(&HumanUser, Uuid), ApiError> {
    let h = caller.human()?;
    match (h.kind, h.partner_session) {
        (IdentityKind::Partner, Some(session)) => Ok((h, session)),
        _ => Err(ApiError(ErrorCode::PermissionDenied)),
    }
}

/// `GET /v1/partner-account`.
pub async fn get(state: &AppState, caller: &Caller) -> Result<Value, ApiError> {
    let (h, _) = partner(caller)?;
    account_view(&state.db, h.user_id).await
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpdateAccount {
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default)]
    pub company_name: Option<String>,
    #[serde(default, with = "crate::control::organizations::double_option")]
    pub country: Option<Option<String>>,
    #[serde(default, with = "crate::control::organizations::double_option")]
    pub website: Option<Option<String>>,
    #[serde(default)]
    pub weekly_digest: Option<bool>,
}

/// `PATCH /v1/partner-account`.
pub async fn update(
    state: &AppState,
    caller: &Caller,
    body: UpdateAccount,
) -> Result<Value, ApiError> {
    let (h, session) = partner(caller)?;
    let name = body.display_name.as_deref().map(display_name).transpose()?;
    let company = body.company_name.as_deref().map(company_name).transpose()?;
    let country = body.country.map(|c| country(c.as_deref())).transpose()?;
    let website = body.website.map(|w| website(w.as_deref())).transpose()?;
    let now = Utc::now();
    let txn = state.db.begin().await?;
    txn.execute(stmt(
        "UPDATE devplat_partner_accounts SET \
           display_name = COALESCE($2, display_name), company_name = COALESCE($3, company_name), \
           country = CASE WHEN $4 THEN $5 ELSE country END, \
           website = CASE WHEN $6 THEN $7 ELSE website END, \
           weekly_digest = COALESCE($8, weekly_digest), updated_at = $9, version = version + 1 \
         WHERE id = $1",
        vec![
            h.user_id.into(),
            name.into(),
            company.into(),
            country.is_some().into(),
            country.flatten().into(),
            website.is_some().into(),
            website.flatten().into(),
            body.weekly_digest.into(),
            now.into(),
        ],
    ))
    .await?;
    record_security_event(&txn, h.user_id, "PROFILE_UPDATED", Some(session), None, now).await?;
    let v = account_view(&txn, h.user_id).await?;
    txn.commit().await?;
    Ok(v)
}

/// `GET /v1/partner-account/sessions`: live sessions, newest first.
pub async fn sessions(state: &AppState, caller: &Caller) -> Result<Value, ApiError> {
    let (h, current) = partner(caller)?;
    let rows = state
        .db
        .query_all(stmt(
            "SELECT id, client_label, created_at, last_used_at, refresh_expires_at FROM devplat_partner_sessions \
             WHERE account_id = $1 AND revoked_at IS NULL AND refresh_expires_at > now() \
             ORDER BY last_used_at DESC LIMIT 100",
            vec![h.user_id.into()],
        ))
        .await?;
    let mut data = Vec::with_capacity(rows.len());
    for r in rows {
        let id: Uuid = r.try_get("", "id")?;
        data.push(json!({
            "id": id,
            "current": id == current,
            "clientLabel": r.try_get::<String>("", "client_label")?,
            "createdAt": r.try_get::<DateTime<Utc>>("", "created_at")?,
            "lastUsedAt": r.try_get::<DateTime<Utc>>("", "last_used_at")?,
            "expiresAt": r.try_get::<DateTime<Utc>>("", "refresh_expires_at")?,
        }));
    }
    Ok(json!({ "items": data }))
}

/// `DELETE /v1/partner-account/sessions/{id}`.
pub async fn revoke_session(
    state: &AppState,
    caller: &Caller,
    session_id: Uuid,
) -> Result<(), ApiError> {
    let (h, current) = partner(caller)?;
    let now = Utc::now();
    let txn = state.db.begin().await?;
    let done = txn
        .execute(stmt(
            "UPDATE devplat_partner_sessions SET revoked_at = $3, revoke_reason = $4 \
             WHERE id = $1 AND account_id = $2 AND revoked_at IS NULL",
            vec![
                session_id.into(),
                h.user_id.into(),
                now.into(),
                (if session_id == current {
                    "SIGNED_OUT"
                } else {
                    "REVOKED"
                })
                .into(),
            ],
        ))
        .await?
        .rows_affected();
    if done == 0 {
        return Err(ApiError(ErrorCode::NotFound));
    }
    record_security_event(
        &txn,
        h.user_id,
        "SESSION_REVOKED",
        Some(session_id),
        None,
        now,
    )
    .await?;
    txn.commit().await?;
    Ok(())
}

/// `POST /v1/partner-account/sessions/revoke-others`.
pub async fn revoke_others(state: &AppState, caller: &Caller) -> Result<(), ApiError> {
    let (h, current) = partner(caller)?;
    let now = Utc::now();
    let txn = state.db.begin().await?;
    txn.execute(stmt(
        "UPDATE devplat_partner_sessions SET revoked_at = $3, revoke_reason = 'REVOKED_OTHERS' \
         WHERE account_id = $1 AND id <> $2 AND revoked_at IS NULL",
        vec![h.user_id.into(), current.into(), now.into()],
    ))
    .await?;
    record_security_event(&txn, h.user_id, "SESSION_REVOKED", Some(current), None, now).await?;
    txn.commit().await?;
    Ok(())
}

/// `GET /v1/partner-account/security-events?cursor=` (cursor: `<micros>.<uuid>`).
pub async fn security_events(
    state: &AppState,
    caller: &Caller,
    cursor: Option<&str>,
) -> Result<Value, ApiError> {
    let (h, _) = partner(caller)?;
    let (before, before_id) = match cursor {
        None => (i64::MAX, Uuid::max()),
        Some(c) => {
            let (m, id) = c
                .split_once('.')
                .ok_or(ApiError(ErrorCode::ValidationError))?;
            (
                m.parse()
                    .map_err(|_| ApiError(ErrorCode::ValidationError))?,
                Uuid::parse_str(id).map_err(|_| ApiError(ErrorCode::ValidationError))?,
            )
        }
    };
    let rows = state
        .db
        .query_all(stmt(
            "SELECT id, event_type, occurred_at, client_label, \
                    (extract(epoch FROM occurred_at) * 1000000)::bigint AS micros \
             FROM devplat_partner_security_events WHERE account_id = $1 \
               AND ((extract(epoch FROM occurred_at) * 1000000)::bigint, id) < ($2, $3) \
             ORDER BY occurred_at DESC, id DESC LIMIT $4",
            vec![
                h.user_id.into(),
                before.into(),
                before_id.into(),
                (MAX_PAGE + 1).into(),
            ],
        ))
        .await?;
    let more = rows.len() as i64 > MAX_PAGE;
    let mut data = Vec::new();
    let mut next = None;
    for r in rows.iter().take(MAX_PAGE as usize) {
        let id: Uuid = r.try_get("", "id")?;
        let micros: i64 = r.try_get("", "micros")?;
        next = Some(format!("{micros}.{id}"));
        data.push(json!({
            "id": id,
            "type": r.try_get::<String>("", "event_type")?,
            "occurredAt": r.try_get::<DateTime<Utc>>("", "occurred_at")?,
            "clientLabel": r.try_get::<Option<String>>("", "client_label")?,
        }));
    }
    Ok(json!({ "items": data, "nextCursor": if more { next } else { None } }))
}

/// `GET /v1/partner-account/invitations`: PENDING, unexpired invitations to my email.
pub async fn invitations(state: &AppState, caller: &Caller) -> Result<Value, ApiError> {
    let (h, _) = partner(caller)?;
    let email = h.verified_email.clone().unwrap_or_default();
    let rows = state
        .db
        .query_all(stmt(
            "SELECT jsonb_build_object('id', i.id, 'organizationId', i.tenant_id, 'organizationName', o.display_name, \
                 'role', i.role, 'invitedAt', i.created_at, 'expiresAt', i.expires_at) AS v \
             FROM devplat_invitations i JOIN devplat_organizations o ON o.tenant_id = i.tenant_id \
             WHERE i.invitee_email = $1 AND i.status = 'PENDING' AND i.expires_at > now() \
               AND o.state NOT IN ('SUSPENDED', 'CLOSED') \
             ORDER BY i.created_at DESC LIMIT 100",
            vec![email.into()],
        ))
        .await?;
    let data: Result<Vec<Value>, _> = rows.iter().map(|r| r.try_get::<Value>("", "v")).collect();
    Ok(json!({ "items": data? }))
}

/// `POST /v1/partner-account/invitations/{id}/accept`: the verified email proves it.
pub async fn accept_invitation(
    state: &AppState,
    caller: &Caller,
    id: Uuid,
) -> Result<Value, ApiError> {
    partner(caller)?;
    members::accept_by_id(state, caller, id).await
}

/// `POST /v1/partner-account/invitations/{id}/decline`.
pub async fn decline_invitation(
    state: &AppState,
    caller: &Caller,
    id: Uuid,
) -> Result<(), ApiError> {
    let (h, _) = partner(caller)?;
    let email = h.verified_email.clone().unwrap_or_default();
    let done = state
        .db
        .execute(stmt(
            "UPDATE devplat_invitations SET status = 'DECLINED', decided_at = now() \
             WHERE id = $1 AND invitee_email = $2 AND status = 'PENDING'",
            vec![id.into(), email.into()],
        ))
        .await?
        .rows_affected();
    if done == 0 {
        return Err(ApiError(ErrorCode::InvitationInvalid));
    }
    Ok(())
}
