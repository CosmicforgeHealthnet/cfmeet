//! In-portal notifications of a partner account (contract §3):
//! `GET /v1/partner-account/notifications?cursor=` and
//! `POST /v1/partner-account/notifications/read` `{ ids }` | `{ all: true }`. Partner
//! session only. Alerts add them ([`add`], deduplicated per account and source).

use chrono::{DateTime, Utc};
use sea_orm::ConnectionTrait;
use serde::Deserialize;
use serde_json::{json, Value};
use uuid::Uuid;

use super::cursor;
use crate::{
    control::{stmt, Caller},
    http::error::{ApiError, ErrorCode},
    partner::account::partner,
    state::AppState,
};

const PAGE: i64 = 50;
/// Ids per read request.
pub const MAX_READ_IDS: usize = 100;

/// One notification to add.
pub struct Notice<'a> {
    /// `ALERT_FIRED`, …
    pub kind: &'a str,
    pub title: &'a str,
    pub body: &'a str,
    /// A portal path (`/alerts`).
    pub link: Option<&'a str>,
    /// Deduplication key per account (`alert:<id>`).
    pub source_key: &'a str,
}

/// Adds a notification for `account_id` in `db` (the caller's transaction); a repeated
/// source is ignored.
pub async fn add<C: ConnectionTrait>(
    db: &C,
    account_id: Uuid,
    n: Notice<'_>,
    now: DateTime<Utc>,
) -> Result<(), ApiError> {
    db.execute(stmt(
        "INSERT INTO devplat_portal_notifications (id, account_id, kind, title, body, link, source_key, created_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8) ON CONFLICT (account_id, source_key) DO NOTHING",
        vec![
            Uuid::new_v4().into(),
            account_id.into(),
            n.kind.into(),
            n.title.chars().take(200).collect::<String>().into(),
            n.body.chars().take(2000).collect::<String>().into(),
            n.link.map(str::to_string).into(),
            n.source_key.chars().take(120).collect::<String>().into(),
            now.into(),
        ],
    ))
    .await?;
    Ok(())
}

/// `GET /v1/partner-account/notifications?cursor=`: newest first (cursor `<micros>.<id>`).
pub async fn list(
    state: &AppState,
    caller: &Caller,
    cursor_value: Option<&str>,
) -> Result<Value, ApiError> {
    let (h, _) = partner(caller)?;
    let (before, before_id) = match cursor(cursor_value)? {
        None => (i64::MAX, Uuid::max()),
        Some((m, id)) => (
            m,
            Uuid::parse_str(&id).map_err(|_| ApiError(ErrorCode::ValidationError))?,
        ),
    };
    let rows = state
        .db
        .query_all(stmt(
            "SELECT id, kind, title, body, link, created_at, read_at, \
                    (extract(epoch FROM created_at) * 1000000)::bigint AS micros \
             FROM devplat_portal_notifications WHERE account_id = $1 \
               AND ((extract(epoch FROM created_at) * 1000000)::bigint, id) < ($2, $3) \
             ORDER BY created_at DESC, id DESC LIMIT $4",
            vec![
                h.user_id.into(),
                before.into(),
                before_id.into(),
                (PAGE + 1).into(),
            ],
        ))
        .await?;
    let more = rows.len() as i64 > PAGE;
    let mut data = Vec::new();
    let mut next = None;
    for r in rows.iter().take(PAGE as usize) {
        let id: Uuid = r.try_get("", "id")?;
        let micros: i64 = r.try_get("", "micros")?;
        next = Some(format!("{micros}.{id}"));
        data.push(json!({
            "id": id,
            "kind": r.try_get::<String>("", "kind")?,
            "title": r.try_get::<String>("", "title")?,
            "body": r.try_get::<String>("", "body")?,
            "link": r.try_get::<Option<String>>("", "link")?,
            "createdAt": r.try_get::<DateTime<Utc>>("", "created_at")?,
            "readAt": r.try_get::<Option<DateTime<Utc>>>("", "read_at")?,
        }));
    }
    Ok(json!({ "items": data, "nextCursor": if more { next } else { None } }))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MarkRead {
    #[serde(default)]
    pub ids: Option<Vec<Uuid>>,
    #[serde(default)]
    pub all: Option<bool>,
}

/// `POST /v1/partner-account/notifications/read`: exactly one of `ids` (1–100) or
/// `all: true`; only the caller's own notifications change, already read ones keep
/// their time.
pub async fn mark_read(state: &AppState, caller: &Caller, body: MarkRead) -> Result<(), ApiError> {
    let (h, _) = partner(caller)?;
    let now = Utc::now();
    match (body.ids, body.all) {
        (Some(ids), None) if !ids.is_empty() && ids.len() <= MAX_READ_IDS => {
            state
                .db
                .execute(stmt(
                    "UPDATE devplat_portal_notifications SET read_at = GREATEST($3, created_at) \
                     WHERE account_id = $1 AND id = ANY($2) AND read_at IS NULL",
                    vec![h.user_id.into(), ids.into(), now.into()],
                ))
                .await?;
        }
        (None, Some(true)) => {
            state
                .db
                .execute(stmt(
                    "UPDATE devplat_portal_notifications SET read_at = GREATEST($2, created_at) \
                     WHERE account_id = $1 AND read_at IS NULL",
                    vec![h.user_id.into(), now.into()],
                ))
                .await?;
        }
        _ => return Err(ApiError(ErrorCode::ValidationError)),
    }
    Ok(())
}
