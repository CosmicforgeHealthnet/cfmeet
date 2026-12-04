//! The public platform status and changelog (ADR 0075 P6, contract §9 / §10).
//!
//! * `GET /v1/platform-status` (anonymous): `OPERATIONAL` without an unresolved incident,
//!   else `OUTAGE` when one has that impact, else `DEGRADED`; the unresolved incidents and
//!   those resolved in the last [`RECENT_DAYS`] days.
//! * `GET /v1/changelog?cursor=` (anonymous): published entries, newest first.
//! * HQ staff record / update incidents (`partners.status-incident.record` /
//!   `partners.status-incident.update`) and publish entries (`partners.changelog.publish`)
//!   through the operator / admin bridge routes. From the bridge, a new incident or entry
//!   takes the command's `Idempotency-Key` as its id, so a repeated key never creates a
//!   second one.
//!
//! Platform incidents are separate from the per-workspace "last incident" reference of
//! the support profile (`partners.incident.record`); an incident may cite the same
//! operations reference (`reference`).

use chrono::{DateTime, Duration, Utc};
use sea_orm::{ConnectionTrait, QueryResult, TransactionTrait};
use serde::Deserialize;
use serde_json::{json, Value};
use uuid::Uuid;

use super::{line, reference, text, tickets::staff_ref};
use crate::{
    control::{
        bridge_command::{self, BridgeCommand, Subject},
        operator,
        pagination::{Page, PageQuery},
        stmt,
    },
    domain::RequestContext,
    http::error::{ApiError, ErrorCode},
    state::AppState,
};

pub const IMPACTS: &[&str] = &["DEGRADED", "OUTAGE"];
pub const INCIDENT_STATUSES: &[&str] = &["INVESTIGATING", "IDENTIFIED", "MONITORING", "RESOLVED"];
pub const KINDS: &[&str] = &["FEATURE", "CHANGE", "DEPRECATION", "FIX"];
/// Resolved incidents stay on the status page this long.
pub const RECENT_DAYS: i64 = 7;
const MAX_COMPONENTS: usize = 16;
const MAX_TITLE: usize = 200;
const MAX_ENTRY_BODY: usize = 20_000;
const CHANGELOG_PAGE: usize = 20;

/// Admin bridge command names.
pub const INCIDENT_RECORD_COMMAND: &str = "partners.status-incident.record";
pub const INCIDENT_UPDATE_COMMAND: &str = "partners.status-incident.update";
pub const CHANGELOG_COMMAND: &str = "partners.changelog.publish";

const INCIDENT_COLUMNS: &str =
    "id, title, impact, status, components, reference, started_at, resolved_at, updated_at, version";

fn incident_json(r: &QueryResult, internal: bool) -> Result<Value, ApiError> {
    let mut v = json!({
        "id": r.try_get::<Uuid>("", "id")?,
        "title": r.try_get::<String>("", "title")?,
        "impact": r.try_get::<String>("", "impact")?,
        "status": r.try_get::<String>("", "status")?,
        "components": r.try_get::<Value>("", "components")?,
        "startedAt": r.try_get::<DateTime<Utc>>("", "started_at")?,
        "resolvedAt": r.try_get::<Option<DateTime<Utc>>>("", "resolved_at")?,
    });
    if internal {
        v["reference"] = json!(r.try_get::<Option<String>>("", "reference")?);
        v["updatedAt"] = json!(r.try_get::<DateTime<Utc>>("", "updated_at")?);
        v["version"] = json!(r.try_get::<i64>("", "version")?);
    }
    Ok(v)
}

/// `GET /v1/platform-status`.
pub async fn platform_status<C: ConnectionTrait>(db: &C) -> Result<Value, ApiError> {
    let rows = db
        .query_all(stmt(
            &format!(
                "SELECT {INCIDENT_COLUMNS} FROM devplat_platform_incidents \
                 WHERE resolved_at IS NULL OR resolved_at > $1 \
                 ORDER BY (resolved_at IS NULL) DESC, started_at DESC, id DESC LIMIT 50"
            ),
            vec![(Utc::now() - Duration::days(RECENT_DAYS)).into()],
        ))
        .await?;
    let mut status = "OPERATIONAL";
    let mut incidents = Vec::with_capacity(rows.len());
    for r in &rows {
        let open = r
            .try_get::<Option<DateTime<Utc>>>("", "resolved_at")?
            .is_none();
        if open {
            if r.try_get::<String>("", "impact")? == "OUTAGE" {
                status = "OUTAGE";
            } else if status == "OPERATIONAL" {
                status = "DEGRADED";
            }
        }
        incidents.push(incident_json(r, false)?);
    }
    Ok(json!({ "status": status, "incidents": incidents }))
}

/// `GET /v1/changelog?cursor=`: published entries, newest first.
pub async fn changelog<C: ConnectionTrait>(
    db: &C,
    cursor: Option<String>,
) -> Result<Value, ApiError> {
    let page = Page::from_query(&PageQuery {
        limit: Some(CHANGELOG_PAGE),
        cursor,
    })?;
    let after = page.cursor_key();
    if page.has_cursor() && after.is_none() {
        return Err(ApiError(ErrorCode::ValidationError));
    }
    let (at, id) = after.unzip();
    let rows = db
        .query_all(stmt(
            "SELECT id, kind, title, body, published_at FROM devplat_changelog_entries \
             WHERE published_at <= $1 AND ($2::timestamptz IS NULL OR (published_at, id) < ($2, $3)) \
             ORDER BY published_at DESC, id DESC LIMIT $4",
            vec![
                Utc::now().into(),
                at.into(),
                id.into(),
                (page.limit as i64 + 1).into(),
            ],
        ))
        .await?;
    let more = rows.len() > page.limit;
    let mut data = Vec::with_capacity(page.limit);
    let mut next = None;
    for r in rows.iter().take(page.limit) {
        let published: DateTime<Utc> = r.try_get("", "published_at")?;
        let id: Uuid = r.try_get("", "id")?;
        next = Some(Page::key_cursor(published, id));
        data.push(json!({
            "id": id,
            "publishedAt": published,
            "title": r.try_get::<String>("", "title")?,
            "body": r.try_get::<String>("", "body")?,
            "kind": r.try_get::<String>("", "kind")?,
        }));
    }
    Ok(json!({ "items": data, "nextCursor": if more { next } else { None } }))
}

// ------------------------------------------------------------------------------ operator

fn components(v: &[String]) -> Result<Value, ApiError> {
    let ok = |c: &str| {
        let b = c.as_bytes();
        (2..=32).contains(&b.len())
            && b[0].is_ascii_lowercase()
            && b.iter()
                .all(|x| x.is_ascii_lowercase() || x.is_ascii_digit() || *x == b'-')
    };
    if v.len() > MAX_COMPONENTS || !v.iter().all(|c| ok(c)) {
        return Err(ApiError(ErrorCode::ValidationError));
    }
    let mut out: Vec<&str> = Vec::with_capacity(v.len());
    for c in v {
        if !out.contains(&c.as_str()) {
            out.push(c);
        }
    }
    Ok(json!(out))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NewIncident {
    pub title: String,
    pub impact: String,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub components: Vec<String>,
    #[serde(default)]
    pub reference: Option<String>,
    #[serde(default, alias = "started_at")]
    pub started_at: Option<DateTime<Utc>>,
    #[serde(default, alias = "operation_id")]
    pub operation_id: Option<Uuid>,
    /// Refused from the admin bridge (the incident does not exist yet).
    #[serde(default, alias = "expected_version")]
    pub expected_version: Option<i64>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct IncidentUpdate {
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub impact: Option<String>,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub components: Option<Vec<String>>,
    #[serde(default)]
    pub reference: Option<String>,
    #[serde(default, alias = "operation_id")]
    pub operation_id: Option<Uuid>,
    #[serde(default, alias = "expected_version")]
    pub expected_version: Option<i64>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NewEntry {
    pub kind: String,
    pub title: String,
    pub body: String,
    #[serde(default, alias = "published_at")]
    pub published_at: Option<DateTime<Utc>>,
    #[serde(default, alias = "operation_id")]
    pub operation_id: Option<Uuid>,
}

async fn incident_view<C: ConnectionTrait>(db: &C, id: Uuid) -> Result<Value, ApiError> {
    let r = db
        .query_one(stmt(
            &format!("SELECT {INCIDENT_COLUMNS} FROM devplat_platform_incidents WHERE id = $1"),
            vec![id.into()],
        ))
        .await?
        .ok_or(ApiError(ErrorCode::NotFound))?;
    incident_json(&r, true)
}

fn not_future(t: Option<DateTime<Utc>>) -> Result<(), ApiError> {
    if t.is_some_and(|t| t > Utc::now() + Duration::minutes(5)) {
        return Err(ApiError(ErrorCode::ValidationError));
    }
    Ok(())
}

/// The standard answer of an incident command.
async fn incident_answer<C: ConnectionTrait>(db: &C, id: Uuid) -> Result<Value, ApiError> {
    let v = incident_view(db, id).await?;
    Ok(bridge_command::answer(
        v["status"].as_str().unwrap_or_default(),
        v["version"].as_i64(),
        json!({
            "incidentId": id,
            "status": v["status"],
            "impact": v["impact"],
            "startedAt": v["startedAt"],
            "resolvedAt": v["resolvedAt"],
            "updatedAt": v["updatedAt"],
        }),
    ))
}

/// `POST /internal/v1/operator/platform-incidents`. `(created, answer)`.
pub async fn operator_record_incident(
    state: &AppState,
    operator_name: &str,
    request: &RequestContext,
    body: NewIncident,
    bridge: Option<&BridgeCommand>,
) -> Result<(bool, Value), ApiError> {
    let title = line(&body.title, MAX_TITLE).ok_or(ApiError(ErrorCode::ValidationError))?;
    let status = body
        .status
        .clone()
        .unwrap_or_else(|| "INVESTIGATING".into());
    if !IMPACTS.contains(&body.impact.as_str())
        || !INCIDENT_STATUSES.contains(&status.as_str())
        || body.reference.as_deref().is_some_and(|r| !reference(r, 64))
        || body.expected_version.is_some()
    {
        return Err(ApiError(ErrorCode::ValidationError));
    }
    super::tickets::check_operation(body.operation_id, bridge)?;
    not_future(body.started_at)?;
    let comps = components(&body.components)?;
    let id = bridge.map_or_else(Uuid::new_v4, |b| b.key);
    if let Some(b) = bridge {
        if bridge_command::prior(
            &state.db,
            b,
            INCIDENT_RECORD_COMMAND,
            Subject::PlatformIncident,
            id,
        )
        .await?
        .is_some()
        {
            return Ok((false, incident_answer(&state.db, id).await?));
        }
    }
    let now = Utc::now();
    let by = staff_ref(operator_name);
    let txn = state.db.begin().await?;
    let inserted = txn
        .execute(stmt(
            "INSERT INTO devplat_platform_incidents (id, title, impact, status, components, reference, started_at, \
               resolved_at, created_by, updated_by, created_at, updated_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, CASE WHEN $4 = 'RESOLVED' THEN $8 END, $9, $9, $8, $8) \
             ON CONFLICT (id) DO NOTHING",
            vec![
                id.into(),
                title.into(),
                body.impact.clone().into(),
                status.clone().into(),
                comps.into(),
                body.reference.clone().into(),
                body.started_at.unwrap_or(now).into(),
                now.into(),
                by.into(),
            ],
        ))
        .await?
        .rows_affected();
    if inserted != 1 {
        return Err(ApiError(ErrorCode::VersionConflict));
    }
    operator::audit_command(
        &txn,
        operator_name,
        request,
        "platform_incident.recorded",
        "PLATFORM_INCIDENT",
        &id.to_string(),
        json!({ "impact": body.impact, "status": status, "reference": body.reference }),
    )
    .await?;
    if let Some(b) = bridge {
        bridge_command::record(
            &txn,
            b,
            INCIDENT_RECORD_COMMAND,
            Subject::PlatformIncident,
            id,
            Uuid::nil(),
        )
        .await?;
        let a = incident_answer(&txn, id).await?;
        txn.commit().await?;
        return Ok((false, a));
    }
    let v = incident_view(&txn, id).await?;
    txn.commit().await?;
    Ok((true, v))
}

/// `POST /internal/v1/operator/platform-incidents/{id}`: update or resolve (`status:
/// RESOLVED`); a resolved incident is final (INVALID_STATE).
pub async fn operator_update_incident(
    state: &AppState,
    operator_name: &str,
    request: &RequestContext,
    id: Uuid,
    body: IncidentUpdate,
    bridge: Option<&BridgeCommand>,
) -> Result<Value, ApiError> {
    let title = body
        .title
        .as_deref()
        .map(|t| line(t, MAX_TITLE).ok_or(ApiError(ErrorCode::ValidationError)))
        .transpose()?;
    if body
        .impact
        .as_deref()
        .is_some_and(|i| !IMPACTS.contains(&i))
        || body
            .status
            .as_deref()
            .is_some_and(|s| !INCIDENT_STATUSES.contains(&s))
        || body.reference.as_deref().is_some_and(|r| !reference(r, 64))
    {
        return Err(ApiError(ErrorCode::ValidationError));
    }
    let comps = body.components.as_deref().map(components).transpose()?;
    if title.is_none()
        && body.impact.is_none()
        && body.status.is_none()
        && comps.is_none()
        && body.reference.is_none()
    {
        return Err(ApiError(ErrorCode::ValidationError));
    }
    super::tickets::check_operation(body.operation_id, bridge)?;
    if let Some(b) = bridge {
        if bridge_command::prior(
            &state.db,
            b,
            INCIDENT_UPDATE_COMMAND,
            Subject::PlatformIncident,
            id,
        )
        .await?
        .is_some()
        {
            return incident_answer(&state.db, id).await;
        }
    }
    let now = Utc::now();
    let txn = state.db.begin().await?;
    if let Some(b) = bridge {
        bridge_command::lock_version(&txn, b, Subject::PlatformIncident, id).await?;
    }
    let row = txn
        .query_one(stmt(
            "SELECT status, version FROM devplat_platform_incidents WHERE id = $1 FOR UPDATE",
            vec![id.into()],
        ))
        .await?
        .ok_or(ApiError(ErrorCode::NotFound))?;
    let (current, version): (String, i64) =
        (row.try_get("", "status")?, row.try_get("", "version")?);
    if bridge.is_none() && body.expected_version.is_some_and(|e| e != version) {
        return Err(ApiError(ErrorCode::VersionConflict));
    }
    if current == "RESOLVED" {
        return Err(ApiError(ErrorCode::InvalidState));
    }
    txn.execute(stmt(
        "UPDATE devplat_platform_incidents SET title = COALESCE($2, title), impact = COALESCE($3, impact), \
           status = COALESCE($4, status), components = COALESCE($5, components), \
           reference = COALESCE($6, reference), \
           resolved_at = CASE WHEN COALESCE($4, status) = 'RESOLVED' THEN $7 END, \
           updated_by = $8, updated_at = $7, version = version + 1 WHERE id = $1",
        vec![
            id.into(),
            title.into(),
            body.impact.clone().into(),
            body.status.clone().into(),
            comps.into(),
            body.reference.clone().into(),
            now.into(),
            staff_ref(operator_name).into(),
        ],
    ))
    .await?;
    operator::audit_command(
        &txn,
        operator_name,
        request,
        "platform_incident.updated",
        "PLATFORM_INCIDENT",
        &id.to_string(),
        json!({ "from": current, "status": body.status, "impact": body.impact }),
    )
    .await?;
    if let Some(b) = bridge {
        bridge_command::record(
            &txn,
            b,
            INCIDENT_UPDATE_COMMAND,
            Subject::PlatformIncident,
            id,
            Uuid::nil(),
        )
        .await?;
        let a = incident_answer(&txn, id).await?;
        txn.commit().await?;
        return Ok(a);
    }
    let v = incident_view(&txn, id).await?;
    txn.commit().await?;
    Ok(v)
}

async fn entry_view<C: ConnectionTrait>(db: &C, id: Uuid) -> Result<Value, ApiError> {
    let r = db
        .query_one(stmt(
            "SELECT id, kind, title, body, published_at FROM devplat_changelog_entries WHERE id = $1",
            vec![id.into()],
        ))
        .await?
        .ok_or(ApiError(ErrorCode::NotFound))?;
    Ok(json!({
        "id": id,
        "publishedAt": r.try_get::<DateTime<Utc>>("", "published_at")?,
        "title": r.try_get::<String>("", "title")?,
        "body": r.try_get::<String>("", "body")?,
        "kind": r.try_get::<String>("", "kind")?,
    }))
}

async fn entry_answer<C: ConnectionTrait>(db: &C, id: Uuid) -> Result<Value, ApiError> {
    let v = entry_view(db, id).await?;
    Ok(bridge_command::answer(
        "PUBLISHED",
        None,
        json!({ "entryId": id, "kind": v["kind"], "publishedAt": v["publishedAt"] }),
    ))
}

/// `POST /internal/v1/operator/changelog` (entries are immutable; `publishedAt` may be
/// scheduled in the future, it is listed from then on). `(created, answer)`.
pub async fn operator_publish_entry(
    state: &AppState,
    operator_name: &str,
    request: &RequestContext,
    body: NewEntry,
    bridge: Option<&BridgeCommand>,
) -> Result<(bool, Value), ApiError> {
    let title = line(&body.title, MAX_TITLE).ok_or(ApiError(ErrorCode::ValidationError))?;
    let text_body = text(&body.body, MAX_ENTRY_BODY).ok_or(ApiError(ErrorCode::ValidationError))?;
    if !KINDS.contains(&body.kind.as_str()) {
        return Err(ApiError(ErrorCode::ValidationError));
    }
    super::tickets::check_operation(body.operation_id, bridge)?;
    let id = bridge.map_or_else(Uuid::new_v4, |b| b.key);
    if let Some(b) = bridge {
        if bridge_command::prior(&state.db, b, CHANGELOG_COMMAND, Subject::ChangelogEntry, id)
            .await?
            .is_some()
        {
            return Ok((false, entry_answer(&state.db, id).await?));
        }
    }
    let now = Utc::now();
    let txn = state.db.begin().await?;
    let inserted = txn
        .execute(stmt(
            "INSERT INTO devplat_changelog_entries (id, kind, title, body, published_at, published_by, created_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7) ON CONFLICT (id) DO NOTHING",
            vec![
                id.into(),
                body.kind.clone().into(),
                title.into(),
                text_body.into(),
                body.published_at.unwrap_or(now).into(),
                staff_ref(operator_name).into(),
                now.into(),
            ],
        ))
        .await?
        .rows_affected();
    if inserted != 1 {
        return Err(ApiError(ErrorCode::VersionConflict));
    }
    operator::audit_command(
        &txn,
        operator_name,
        request,
        "changelog.published",
        "CHANGELOG_ENTRY",
        &id.to_string(),
        json!({ "kind": body.kind }),
    )
    .await?;
    if let Some(b) = bridge {
        bridge_command::record_result(
            &txn,
            b,
            CHANGELOG_COMMAND,
            Subject::ChangelogEntry,
            id,
            Uuid::nil(),
            "PUBLISHED",
            None,
        )
        .await?;
        let a = entry_answer(&txn, id).await?;
        txn.commit().await?;
        return Ok((false, a));
    }
    let v = entry_view(&txn, id).await?;
    txn.commit().await?;
    Ok((true, v))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn components_are_codes_and_deduplicated() {
        let v = components(&["api".into(), "meetings".into(), "api".into()]).unwrap();
        assert_eq!(v, json!(["api", "meetings"]));
        assert!(components(&["API".into()]).is_err());
        assert!(components(&["a".into()]).is_err());
        assert!(components(&vec!["api".to_string(); 17]).is_err());
    }
}
