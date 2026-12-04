//! HQ controls over Partner Portal accounts (ADR 0075, contract §10), served to the
//! admin bridge (and the operator console) under `/internal/v1/operator/**`:
//!
//! * reads — search, read, security events, new sign-ups — never show an address: the
//!   email is masked (`a***@e***.com`, the bridge's pattern);
//! * `POST /operator/partner-accounts/{id}/state` — suspend / restore / close (R3,
//!   two-person through the bridge): suspending or closing ends every session at once;
//! * `POST /operator/partner-accounts/{id}/sign-out` — end every session (R2).
//!
//! Bridge commands carry HQ's Idempotency-Key and `expectedVersion`, are recorded in
//! `devplat_admin_operations` in the same transaction and answer the standard shape.

use axum::{
    extract::{Path, Query, State},
    http::HeaderMap,
    routing::{get, post},
    Json, Router,
};
use chrono::{DateTime, Utc};
use sea_orm::{ConnectionTrait, TransactionTrait};
use serde::Deserialize;
use serde_json::{json, Value};
use uuid::Uuid;

use super::auth::record_security_event;
use crate::{
    control::{
        bridge_command::{self, BridgeCommand, Subject},
        operator::valid_reason,
        owner_delivery::mask_email,
        stmt,
    },
    http::{
        error::{ApiError, ErrorCode},
        middleware::InternalCaller,
        operator::operator_of,
    },
    state::AppState,
};

const PAGE: i64 = 50;

pub fn routes(enabled: bool) -> Router<AppState> {
    if !enabled {
        return Router::new();
    }
    Router::new()
        .route("/operator/partner-accounts", get(search))
        .route("/operator/partner-accounts/:account_id", get(read))
        .route(
            "/operator/partner-accounts/:account_id/security-events",
            get(security_events),
        )
        .route(
            "/operator/partner-accounts/:account_id/state",
            post(change_state),
        )
        .route(
            "/operator/partner-accounts/:account_id/sign-out",
            post(sign_out),
        )
        .route("/operator/partner-sign-ups", get(sign_ups))
}

fn view(r: &sea_orm::QueryResult) -> Result<Value, ApiError> {
    let email: String = r.try_get("", "email")?;
    Ok(json!({
        "accountId": r.try_get::<Uuid>("", "id")?,
        "emailMasked": mask_email(&email),
        "companyName": r.try_get::<String>("", "company_name")?,
        "country": r.try_get::<Option<String>>("", "country")?,
        "state": r.try_get::<String>("", "status")?,
        "workspaces": r.try_get::<i64>("", "workspaces")?,
        "activeSessions": r.try_get::<i64>("", "sessions")?,
        "createdAt": r.try_get::<DateTime<Utc>>("", "created_at")?,
        "lastSignInAt": r.try_get::<Option<DateTime<Utc>>>("", "last_sign_in_at")?,
        "version": r.try_get::<i64>("", "version")?.to_string(),
    }))
}

const SELECT: &str = "SELECT a.id, a.email, a.company_name, a.country, a.status, a.created_at, \
    a.last_sign_in_at, a.version, \
    (SELECT count(*) FROM devplat_workspace_members m WHERE m.user_id = a.id AND m.status = 'ACTIVE' \
       AND m.identity_kind = 'PARTNER') AS workspaces, \
    (SELECT count(*) FROM devplat_partner_sessions s WHERE s.account_id = a.id AND s.revoked_at IS NULL \
       AND s.refresh_expires_at > now()) AS sessions \
    FROM devplat_partner_accounts a";

#[derive(Debug, Deserialize)]
struct SearchQuery {
    #[serde(default)]
    q: Option<String>,
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    cursor: Option<String>,
    #[serde(default)]
    limit: Option<i64>,
}

fn cursor_of(c: Option<&str>) -> Result<(DateTime<Utc>, Uuid), ApiError> {
    match c {
        None => Ok((DateTime::<Utc>::MAX_UTC, Uuid::max())),
        Some(c) => {
            let (t, id) = c
                .split_once('_')
                .ok_or(ApiError(ErrorCode::ValidationError))?;
            let micros: i64 = t
                .parse()
                .map_err(|_| ApiError(ErrorCode::ValidationError))?;
            Ok((
                DateTime::from_timestamp_micros(micros)
                    .ok_or(ApiError(ErrorCode::ValidationError))?,
                Uuid::parse_str(id).map_err(|_| ApiError(ErrorCode::ValidationError))?,
            ))
        }
    }
}

async fn page(
    state: &AppState,
    filter: &str,
    mut values: Vec<sea_orm::Value>,
    cursor: Option<&str>,
    limit: Option<i64>,
) -> Result<Value, ApiError> {
    let page_size = match limit {
        None => PAGE,
        Some(l) if (1..=100).contains(&l) => l,
        Some(_) => return Err(ApiError(ErrorCode::ValidationError)),
    };
    let (at, id) = cursor_of(cursor)?;
    let n = values.len();
    values.push(at.into());
    values.push(id.into());
    values.push((page_size + 1).into());
    let rows = state
        .db
        .query_all(stmt(
            &format!(
                "{SELECT} WHERE {filter} AND (a.created_at, a.id) < (${}, ${}) \
                 ORDER BY a.created_at DESC, a.id DESC LIMIT ${}",
                n + 1,
                n + 2,
                n + 3
            ),
            values,
        ))
        .await?;
    let more = rows.len() as i64 > page_size;
    let mut data = Vec::new();
    let mut next = None;
    for r in rows.iter().take(page_size as usize) {
        let created: DateTime<Utc> = r.try_get("", "created_at")?;
        let id: Uuid = r.try_get("", "id")?;
        next = Some(format!("{}_{id}", created.timestamp_micros()));
        data.push(view(r)?);
    }
    Ok(json!({ "items": data, "nextCursor": if more { next } else { None } }))
}

async fn search(
    State(s): State<AppState>,
    caller: InternalCaller,
    headers: HeaderMap,
    Query(q): Query<SearchQuery>,
) -> Result<Json<Value>, ApiError> {
    operator_of(&caller, &headers)?;
    let p = s.partner.as_ref().ok_or(ApiError(ErrorCode::NotFound))?;
    let mut filter = String::from("TRUE");
    let mut values: Vec<sea_orm::Value> = vec![];
    if let Some(st) = q.state.as_deref() {
        if !matches!(st, "ACTIVE" | "SUSPENDED" | "CLOSED") {
            return Err(ApiError(ErrorCode::ValidationError));
        }
        values.push(st.into());
        filter.push_str(&format!(" AND a.status = ${}", values.len()));
    }
    if let Some(term) = q.q.as_deref().map(str::trim).filter(|t| !t.is_empty()) {
        if term.chars().count() > 120 {
            return Err(ApiError(ErrorCode::ValidationError));
        }
        if term.contains('@') {
            // An exact address, matched by its keyed digest (never a partial address).
            let email = super::tokens::normalize_email(term)?;
            values.push(super::tokens::email_digest(&p.pepper, &email).into());
            filter.push_str(&format!(" AND a.email_digest = ${}", values.len()));
        } else {
            let like = format!(
                "%{}%",
                term.replace('\\', "\\\\")
                    .replace('%', "\\%")
                    .replace('_', "\\_")
            );
            values.push(like.into());
            filter.push_str(&format!(" AND a.company_name ILIKE ${}", values.len()));
        }
    }
    Ok(Json(
        page(&s, &filter, values, q.cursor.as_deref(), q.limit).await?,
    ))
}

#[derive(Debug, Deserialize)]
struct WindowQuery {
    #[serde(default)]
    from: Option<DateTime<Utc>>,
    #[serde(default)]
    to: Option<DateTime<Utc>>,
    #[serde(default)]
    cursor: Option<String>,
    #[serde(default)]
    limit: Option<i64>,
}

async fn sign_ups(
    State(s): State<AppState>,
    caller: InternalCaller,
    headers: HeaderMap,
    Query(q): Query<WindowQuery>,
) -> Result<Json<Value>, ApiError> {
    operator_of(&caller, &headers)?;
    s.partner.as_ref().ok_or(ApiError(ErrorCode::NotFound))?;
    let from = q
        .from
        .unwrap_or_else(|| Utc::now() - chrono::Duration::days(30));
    let to = q.to.unwrap_or_else(Utc::now);
    if to < from {
        return Err(ApiError(ErrorCode::ValidationError));
    }
    Ok(Json(
        page(
            &s,
            "a.created_at >= $1 AND a.created_at < $2",
            vec![from.into(), to.into()],
            q.cursor.as_deref(),
            q.limit,
        )
        .await?,
    ))
}

async fn read(
    State(s): State<AppState>,
    caller: InternalCaller,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Result<Json<Value>, ApiError> {
    operator_of(&caller, &headers)?;
    s.partner.as_ref().ok_or(ApiError(ErrorCode::NotFound))?;
    let row =
        s.db.query_one(stmt(&format!("{SELECT} WHERE a.id = $1"), vec![id.into()]))
            .await?
            .ok_or(ApiError(ErrorCode::NotFound))?;
    Ok(Json(view(&row)?))
}

async fn security_events(
    State(s): State<AppState>,
    caller: InternalCaller,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Result<Json<Value>, ApiError> {
    operator_of(&caller, &headers)?;
    s.partner.as_ref().ok_or(ApiError(ErrorCode::NotFound))?;
    let rows = s
        .db
        .query_all(stmt(
            "SELECT id, event_type, occurred_at, client_label FROM devplat_partner_security_events \
             WHERE account_id = $1 ORDER BY occurred_at DESC, id DESC LIMIT 100",
            vec![id.into()],
        ))
        .await?;
    let mut data = Vec::with_capacity(rows.len());
    for r in rows {
        data.push(json!({
            "id": r.try_get::<Uuid>("", "id")?,
            "type": r.try_get::<String>("", "event_type")?,
            "occurredAt": r.try_get::<DateTime<Utc>>("", "occurred_at")?,
            "clientLabel": r.try_get::<Option<String>>("", "client_label")?,
        }));
    }
    Ok(Json(json!({ "items": data })))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct StateBody {
    state: String,
    reason_code: String,
    #[serde(default, alias = "expected_version")]
    expected_version: Option<i64>,
    #[serde(default, alias = "operation_id")]
    #[allow(dead_code)]
    operation_id: Option<Uuid>,
}

async fn change_state(
    State(s): State<AppState>,
    caller: InternalCaller,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Json(body): Json<StateBody>,
) -> Result<Json<Value>, ApiError> {
    let (operator, _) = operator_of(&caller, &headers)?;
    s.partner.as_ref().ok_or(ApiError(ErrorCode::NotFound))?;
    let (to, event, reason) = match body.state.as_str() {
        "SUSPENDED" => ("SUSPENDED", "SUSPENDED", "ACCOUNT_SUSPENDED"),
        "ACTIVE" => ("ACTIVE", "RESTORED", ""),
        "CLOSED" => ("CLOSED", "CLOSED", "ACCOUNT_CLOSED"),
        _ => return Err(ApiError(ErrorCode::ValidationError)),
    };
    if !valid_reason(&body.reason_code) {
        return Err(ApiError(ErrorCode::ValidationError));
    }
    // HQ only: through the admin bridge, two people (the operator console reads only).
    let bridge = Some(BridgeCommand::required(
        &caller,
        &headers,
        body.expected_version,
        true,
        bridge_command::Expect::Version,
    )?);
    const COMMAND: &str = "partner-account.state";
    if let Some(b) = &bridge {
        if let Some((st, v)) =
            bridge_command::prior(&s.db, b, COMMAND, Subject::PartnerAccount, id).await?
        {
            return Ok(Json(bridge_command::answer(
                &st,
                v,
                json!({ "accountId": id }),
            )));
        }
    }
    let now = Utc::now();
    let txn = s.db.begin().await?;
    if let Some(b) = &bridge {
        bridge_command::lock_version(&txn, b, Subject::PartnerAccount, id).await?;
    }
    let row = txn
        .query_one(stmt(
            "SELECT status FROM devplat_partner_accounts WHERE id = $1 FOR UPDATE",
            vec![id.into()],
        ))
        .await?
        .ok_or(ApiError(ErrorCode::NotFound))?;
    let current: String = row.try_get("", "status")?;
    if current == "CLOSED" || current == to {
        return Err(ApiError(ErrorCode::InvalidState));
    }
    let row = txn
        .query_one(stmt(
            "UPDATE devplat_partner_accounts SET status = $2, updated_at = $3, version = version + 1, \
               tokens_not_before = CASE WHEN $2 = 'ACTIVE' THEN tokens_not_before ELSE $3 END \
             WHERE id = $1 RETURNING version",
            vec![id.into(), to.into(), now.into()],
        ))
        .await?
        .ok_or(ApiError(ErrorCode::NotFound))?;
    let version: i64 = row.try_get("", "version")?;
    if !reason.is_empty() {
        txn.execute(stmt(
            "UPDATE devplat_partner_sessions SET revoked_at = $2, revoke_reason = $3 \
             WHERE account_id = $1 AND revoked_at IS NULL",
            vec![id.into(), now.into(), reason.into()],
        ))
        .await?;
    }
    record_security_event(&txn, id, event, None, None, now).await?;
    crate::bridge_events::record(
        &txn,
        s.bridge_events,
        crate::bridge_events::Source::PartnerAccount(id),
    )
    .await?;
    if let Some(b) = &bridge {
        bridge_command::record(&txn, b, COMMAND, Subject::PartnerAccount, id, Uuid::nil()).await?;
    }
    txn.commit().await?;
    tracing::info!(operator = %operator, state = to, "partner account state changed");
    Ok(Json(bridge_command::answer(
        to,
        Some(version),
        json!({ "accountId": id, "state": to }),
    )))
}

async fn sign_out(
    State(s): State<AppState>,
    caller: InternalCaller,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Result<Json<Value>, ApiError> {
    operator_of(&caller, &headers)?;
    s.partner.as_ref().ok_or(ApiError(ErrorCode::NotFound))?;
    // Bridge: Idempotency-Key recorded (no expectedVersion: signing out is idempotent).
    // HQ only: through the admin bridge (the operator console reads only).
    let bridge = Some(BridgeCommand::required(
        &caller,
        &headers,
        None,
        false,
        bridge_command::Expect::Nothing,
    )?);
    const COMMAND: &str = "partner-account.sign-out";
    if let Some(b) = &bridge {
        if let Some((st, v)) =
            bridge_command::prior(&s.db, b, COMMAND, Subject::PartnerAccount, id).await?
        {
            return Ok(Json(bridge_command::answer(
                &st,
                v,
                json!({ "accountId": id, "sessionsEnded": 0 }),
            )));
        }
    }
    let now = Utc::now();
    let txn = s.db.begin().await?;
    let row = txn
        .query_one(stmt(
            "UPDATE devplat_partner_accounts SET tokens_not_before = $2 WHERE id = $1 RETURNING status, version",
            vec![id.into(), now.into()],
        ))
        .await?
        .ok_or(ApiError(ErrorCode::NotFound))?;
    let ended = txn
        .execute(stmt(
            "UPDATE devplat_partner_sessions SET revoked_at = $2, revoke_reason = 'SIGNED_OUT_BY_HQ' \
             WHERE account_id = $1 AND revoked_at IS NULL",
            vec![id.into(), now.into()],
        ))
        .await?
        .rows_affected();
    record_security_event(&txn, id, "SIGNED_OUT_BY_HQ", None, None, now).await?;
    if let Some(b) = &bridge {
        bridge_command::record(&txn, b, COMMAND, Subject::PartnerAccount, id, Uuid::nil()).await?;
    }
    txn.commit().await?;
    let status: String = row.try_get("", "status")?;
    let version: i64 = row.try_get("", "version")?;
    Ok(Json(bridge_command::answer(
        &status,
        Some(version),
        json!({ "accountId": id, "sessionsEnded": ended }),
    )))
}
