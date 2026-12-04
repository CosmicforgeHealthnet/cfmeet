//! Partner support tickets (ADR 0075 P6, contract §9 / §10).
//!
//! * Every ACTIVE member of a workspace reads its tickets; OWNER, ADMIN, DEVELOPER and
//!   BILLING open them, write to them and close them (ANALYST is read-only). Machine
//!   credentials are refused: tickets are a human conversation. A suspended or closed
//!   workspace can still reach support.
//! * Staff messages are shown as "CF Meet Support"; staff-only internal notes are never
//!   shown to partners.
//! * States: `OPEN` (new) → `WAITING_ON_PARTNER` (a staff reply) / `WAITING_ON_CF_MEET` (a
//!   partner message, which also reopens a `RESOLVED` ticket) → `RESOLVED` (staff) →
//!   `CLOSED` (the partner, or staff). A `CLOSED` ticket takes no message; staff may reopen
//!   it (`OPEN`).
//! * HQ staff answer through the operator / admin bridge routes: every command carries
//!   HQ's `Idempotency-Key` and the ticket's `expectedVersion` and is recorded in the
//!   operation ledger in the same transaction (`partners.ticket.reply`,
//!   `partners.ticket.state.change`). A staff reply emails the opener
//!   (`developer-platform.partner.ticket.replied`, partner accounts only: a legacy CF Meet
//!   user gets no email from here).
//! * Every change records `partner.ticket.changed.v1` for HQ (ids, codes, version; no text).

use chrono::{DateTime, Duration, Utc};
use sea_orm::{ConnectionTrait, QueryResult, TransactionTrait};
use serde::Deserialize;
use serde_json::{json, Value};
use uuid::Uuid;

use super::text;
use crate::{
    bridge_events::{self, Source},
    control::{
        authorize,
        bridge_command::{self, BridgeCommand, Subject},
        operator,
        pagination::{Page, PageQuery},
        stmt, Caller,
    },
    domain::{
        rbac::{Action, Role},
        RequestContext,
    },
    http::error::{ApiError, ErrorCode},
    partner::emails::{self, Email},
    state::AppState,
};

pub const CATEGORIES: &[&str] = &["TECHNICAL", "BILLING", "ACCOUNT", "GO_LIVE", "OTHER"];
pub const PRIORITIES: &[&str] = &["LOW", "NORMAL", "HIGH", "URGENT"];
pub const STATES: &[&str] = &[
    "OPEN",
    "WAITING_ON_PARTNER",
    "WAITING_ON_CF_MEET",
    "RESOLVED",
    "CLOSED",
];
/// How staff appear to partners.
pub const STAFF_NAME: &str = "CF Meet Support";
pub const MAX_SUBJECT: usize = 200;
pub const MAX_BODY: usize = 10_000;
/// Tickets a workspace may have that are neither resolved nor closed.
pub const MAX_ACTIVE_PER_WORKSPACE: i64 = 50;
/// Messages returned with a ticket (oldest first).
const MAX_MESSAGES: i64 = 1_000;

/// Admin bridge command names.
pub const REPLY_COMMAND: &str = "partners.ticket.reply";
pub const STATE_COMMAND: &str = "partners.ticket.state.change";

const COLUMNS: &str = "id, tenant_id, number, subject, category, priority, state, project_id, environment_id, \
     request_id, opened_by, opened_by_kind, created_at, updated_at, last_message_at, resolved_at, closed_at, version";

/// The human-friendly ticket number (`CFM-000123`).
pub fn number(n: i64) -> String {
    format!("CFM-{n:06}")
}

fn ticket_json(r: &QueryResult) -> Result<Value, ApiError> {
    Ok(json!({
        "id": r.try_get::<Uuid>("", "id")?,
        "number": number(r.try_get::<i64>("", "number")?),
        "organizationId": r.try_get::<Uuid>("", "tenant_id")?,
        "subject": r.try_get::<String>("", "subject")?,
        "category": r.try_get::<String>("", "category")?,
        "priority": r.try_get::<String>("", "priority")?,
        "state": r.try_get::<String>("", "state")?,
        "projectId": r.try_get::<Option<Uuid>>("", "project_id")?,
        "environmentId": r.try_get::<Option<Uuid>>("", "environment_id")?,
        "requestId": r.try_get::<Option<String>>("", "request_id")?,
        "openedBy": {
            "kind": r.try_get::<String>("", "opened_by_kind")?,
            "id": r.try_get::<Uuid>("", "opened_by")?,
        },
        "createdAt": r.try_get::<DateTime<Utc>>("", "created_at")?,
        "updatedAt": r.try_get::<DateTime<Utc>>("", "updated_at")?,
        "lastMessageAt": r.try_get::<DateTime<Utc>>("", "last_message_at")?,
        "resolvedAt": r.try_get::<Option<DateTime<Utc>>>("", "resolved_at")?,
        "closedAt": r.try_get::<Option<DateTime<Utc>>>("", "closed_at")?,
        "version": r.try_get::<i64>("", "version")?,
    }))
}

async fn load<C: ConnectionTrait>(db: &C, id: Uuid) -> Result<Option<QueryResult>, ApiError> {
    Ok(db
        .query_one(stmt(
            &format!("SELECT {COLUMNS} FROM devplat_support_tickets WHERE id = $1"),
            vec![id.into()],
        ))
        .await?)
}

/// The ticket as partners see it: messages without internal notes, staff as
/// "CF Meet Support", partners by their display name.
pub async fn partner_view<C: ConnectionTrait>(db: &C, id: Uuid) -> Result<Value, ApiError> {
    let row = load(db, id).await?.ok_or(ApiError(ErrorCode::NotFound))?;
    let mut v = ticket_json(&row)?;
    let rows = db
        .query_all(stmt(
            "SELECT m.id, m.author_kind, m.body, m.created_at, a.display_name \
             FROM devplat_support_messages m \
             LEFT JOIN devplat_partner_accounts a ON m.author_ref = 'partner:' || a.id::text \
             WHERE m.ticket_id = $1 AND NOT m.internal_note \
             ORDER BY m.created_at, m.id LIMIT $2",
            vec![id.into(), MAX_MESSAGES.into()],
        ))
        .await?;
    let mut messages = Vec::with_capacity(rows.len());
    for r in rows {
        let kind: String = r.try_get("", "author_kind")?;
        let name = match kind.as_str() {
            "STAFF" => STAFF_NAME.to_string(),
            "SYSTEM" => "CF Meet".to_string(),
            _ => r
                .try_get::<Option<String>>("", "display_name")?
                .unwrap_or_else(|| "Workspace member".to_string()),
        };
        messages.push(json!({
            "id": r.try_get::<Uuid>("", "id")?,
            "authorKind": kind,
            "authorName": name,
            "body": r.try_get::<String>("", "body")?,
            "createdAt": r.try_get::<DateTime<Utc>>("", "created_at")?,
        }));
    }
    v["messages"] = Value::Array(messages);
    Ok(v)
}

/// The ticket as HQ staff see it: every message, internal notes and author references
/// included (no address).
pub async fn operator_view<C: ConnectionTrait>(db: &C, id: Uuid) -> Result<Value, ApiError> {
    let row = load(db, id).await?.ok_or(ApiError(ErrorCode::NotFound))?;
    let mut v = ticket_json(&row)?;
    let rows = db
        .query_all(stmt(
            "SELECT id, author_kind, author_ref, body, internal_note, created_at \
             FROM devplat_support_messages WHERE ticket_id = $1 ORDER BY created_at, id LIMIT $2",
            vec![id.into(), MAX_MESSAGES.into()],
        ))
        .await?;
    let mut messages = Vec::with_capacity(rows.len());
    for r in rows {
        messages.push(json!({
            "id": r.try_get::<Uuid>("", "id")?,
            "authorKind": r.try_get::<String>("", "author_kind")?,
            "authorRef": r.try_get::<String>("", "author_ref")?,
            "body": r.try_get::<String>("", "body")?,
            "internalNote": r.try_get::<bool>("", "internal_note")?,
            "createdAt": r.try_get::<DateTime<Utc>>("", "created_at")?,
        }));
    }
    v["messages"] = Value::Array(messages);
    Ok(v)
}

/// A human member of `tenant` (machines are refused); `write` also refuses ANALYST.
async fn member(
    state: &AppState,
    caller: &Caller,
    tenant: Uuid,
    write: bool,
) -> Result<Role, ApiError> {
    caller.human()?;
    let access = authorize(state, caller, tenant, Action::OrganizationRead).await?;
    let (_, role) = access.member.ok_or(ApiError(ErrorCode::PermissionDenied))?;
    if write && role == Role::Analyst {
        return Err(ApiError(ErrorCode::PermissionDenied));
    }
    Ok(role)
}

/// `(author ref, opener kind)` of the human caller.
fn author(caller: &Caller) -> Result<(String, Uuid, &'static str), ApiError> {
    let h = caller.human()?;
    let kind = h.kind.as_str();
    let prefix = if kind == "PARTNER" { "partner" } else { "user" };
    Ok((format!("{prefix}:{}", h.user_id), h.user_id, kind))
}

async fn tenant_of(state: &AppState, ticket: Uuid) -> Result<Uuid, ApiError> {
    let row = state
        .db
        .query_one(stmt(
            "SELECT tenant_id FROM devplat_support_tickets WHERE id = $1",
            vec![ticket.into()],
        ))
        .await?
        .ok_or(ApiError(ErrorCode::NotFound))?;
    Ok(row.try_get("", "tenant_id")?)
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NewTicket {
    pub subject: String,
    pub category: String,
    pub priority: String,
    pub body: String,
    #[serde(default)]
    pub project_id: Option<Uuid>,
    #[serde(default)]
    pub environment_id: Option<Uuid>,
    #[serde(default)]
    pub request_id: Option<String>,
}

/// Validates the optional project / environment references against the workspace.
async fn check_refs(state: &AppState, tenant: Uuid, body: &NewTicket) -> Result<(), ApiError> {
    let project_app = match body.project_id {
        None => None,
        Some(p) => {
            state
                .db
                .query_one(stmt(
                    "SELECT 1 FROM devplat_project_profiles WHERE application_id = $1 AND tenant_id = $2",
                    vec![p.into(), tenant.into()],
                ))
                .await?
                .ok_or(ApiError(ErrorCode::ValidationError))?;
            Some(p)
        }
    };
    if let Some(e) = body.environment_id {
        let row = state
            .db
            .query_one(stmt(
                "SELECT application_id FROM devplat_environment_profiles WHERE environment_id = $1 AND tenant_id = $2",
                vec![e.into(), tenant.into()],
            ))
            .await?
            .ok_or(ApiError(ErrorCode::ValidationError))?;
        let app: Uuid = row.try_get("", "application_id")?;
        if project_app.is_some_and(|p| p != app) {
            return Err(ApiError(ErrorCode::ValidationError));
        }
    }
    Ok(())
}

/// `POST /v1/organizations/{id}/support-tickets`.
pub async fn create(
    state: &AppState,
    caller: &Caller,
    tenant: Uuid,
    body: NewTicket,
) -> Result<Value, ApiError> {
    member(state, caller, tenant, true).await?;
    let subject =
        super::line(&body.subject, MAX_SUBJECT).ok_or(ApiError(ErrorCode::ValidationError))?;
    let message = text(&body.body, MAX_BODY).ok_or(ApiError(ErrorCode::ValidationError))?;
    if !CATEGORIES.contains(&body.category.as_str())
        || !PRIORITIES.contains(&body.priority.as_str())
        || body
            .request_id
            .as_deref()
            .is_some_and(|r| !super::reference(r, 128))
    {
        return Err(ApiError(ErrorCode::ValidationError));
    }
    check_refs(state, tenant, &body).await?;
    let (author_ref, opener, opener_kind) = author(caller)?;
    let now = Utc::now();
    let id = Uuid::new_v4();
    let txn = state.db.begin().await?;
    // Serializes the workspace's ticket creation so the cap holds under concurrency.
    txn.execute(stmt(
        "SELECT 1 FROM devplat_organizations WHERE tenant_id = $1 FOR UPDATE",
        vec![tenant.into()],
    ))
    .await?;
    let active: i64 = txn
        .query_one(stmt(
            "SELECT count(*) AS n FROM devplat_support_tickets \
             WHERE tenant_id = $1 AND state NOT IN ('RESOLVED', 'CLOSED')",
            vec![tenant.into()],
        ))
        .await?
        .ok_or(ApiError(ErrorCode::InternalError))?
        .try_get("", "n")?;
    if active >= MAX_ACTIVE_PER_WORKSPACE {
        return Err(ApiError(ErrorCode::LimitExceeded));
    }
    txn.execute(stmt(
        "INSERT INTO devplat_support_tickets (id, tenant_id, subject, category, priority, state, project_id, \
           environment_id, request_id, opened_by, opened_by_kind, created_at, updated_at, last_message_at) \
         VALUES ($1, $2, $3, $4, $5, 'OPEN', $6, $7, $8, $9, $10, $11, $11, $11)",
        vec![
            id.into(),
            tenant.into(),
            subject.into(),
            body.category.into(),
            body.priority.into(),
            body.project_id.into(),
            body.environment_id.into(),
            body.request_id.into(),
            opener.into(),
            opener_kind.into(),
            now.into(),
        ],
    ))
    .await?;
    insert_message(&txn, id, "PARTNER", &author_ref, &message, false, now).await?;
    bridge_events::record(&txn, state.bridge_events, Source::SupportTicket(id)).await?;
    let v = partner_view(&txn, id).await?;
    txn.commit().await?;
    Ok(v)
}

async fn insert_message<C: ConnectionTrait>(
    db: &C,
    ticket: Uuid,
    kind: &str,
    author_ref: &str,
    body: &str,
    internal_note: bool,
    now: DateTime<Utc>,
) -> Result<Uuid, ApiError> {
    let id = Uuid::new_v4();
    db.execute(stmt(
        "INSERT INTO devplat_support_messages (id, ticket_id, author_kind, author_ref, body, internal_note, created_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7)",
        vec![
            id.into(),
            ticket.into(),
            kind.into(),
            author_ref.into(),
            body.into(),
            internal_note.into(),
            now.into(),
        ],
    ))
    .await?;
    Ok(id)
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ListQuery {
    #[serde(default)]
    pub state: Option<String>,
    #[serde(default)]
    pub priority: Option<String>,
    #[serde(default)]
    pub cursor: Option<String>,
    #[serde(default)]
    pub limit: Option<usize>,
}

/// A page of tickets, newest first (keyset on `(created_at, id)`).
async fn page_of(state: &AppState, tenant: Option<Uuid>, q: &ListQuery) -> Result<Value, ApiError> {
    let page = Page::from_query(&PageQuery {
        limit: q.limit.or(Some(25)),
        cursor: q.cursor.clone(),
    })?;
    let after = page.cursor_key();
    if page.has_cursor() && after.is_none() {
        return Err(ApiError(ErrorCode::ValidationError));
    }
    if q.state.as_deref().is_some_and(|s| !STATES.contains(&s))
        || q.priority
            .as_deref()
            .is_some_and(|p| !PRIORITIES.contains(&p))
    {
        return Err(ApiError(ErrorCode::ValidationError));
    }
    let (at, id) = after.unzip();
    let rows = state
        .db
        .query_all(stmt(
            &format!(
                "SELECT {COLUMNS} FROM devplat_support_tickets \
                 WHERE ($1::uuid IS NULL OR tenant_id = $1) AND ($2::text IS NULL OR state = $2) \
                   AND ($3::text IS NULL OR priority = $3) \
                   AND ($4::timestamptz IS NULL OR (created_at, id) < ($4, $5)) \
                 ORDER BY created_at DESC, id DESC LIMIT $6"
            ),
            vec![
                tenant.into(),
                q.state.clone().into(),
                q.priority.clone().into(),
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
        next = Some(Page::key_cursor(
            r.try_get("", "created_at")?,
            r.try_get("", "id")?,
        ));
        data.push(ticket_json(r)?);
    }
    Ok(json!({ "items": data, "nextCursor": if more { next } else { None } }))
}

/// `GET /v1/organizations/{id}/support-tickets?state=&priority=&cursor=`.
pub async fn list(
    state: &AppState,
    caller: &Caller,
    tenant: Uuid,
    q: &ListQuery,
) -> Result<Value, ApiError> {
    member(state, caller, tenant, false).await?;
    page_of(state, Some(tenant), q).await
}

/// `GET /v1/support-tickets/{ticketId}`.
pub async fn get(state: &AppState, caller: &Caller, ticket: Uuid) -> Result<Value, ApiError> {
    let tenant = tenant_of(state, ticket).await?;
    member(state, caller, tenant, false).await?;
    partner_view(&state.db, ticket).await
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NewMessage {
    pub body: String,
}

/// Locks the ticket; `(state, version)`.
async fn lock<C: ConnectionTrait>(txn: &C, ticket: Uuid) -> Result<(String, i64), ApiError> {
    let row = txn
        .query_one(stmt(
            "SELECT state, version FROM devplat_support_tickets WHERE id = $1 FOR UPDATE",
            vec![ticket.into()],
        ))
        .await?
        .ok_or(ApiError(ErrorCode::NotFound))?;
    Ok((row.try_get("", "state")?, row.try_get("", "version")?))
}

/// `POST /v1/support-tickets/{ticketId}/messages`: the ticket waits on CF Meet again (a
/// `RESOLVED` ticket reopens); a `CLOSED` ticket is INVALID_STATE.
pub async fn post_message(
    state: &AppState,
    caller: &Caller,
    ticket: Uuid,
    body: NewMessage,
) -> Result<Value, ApiError> {
    let tenant = tenant_of(state, ticket).await?;
    member(state, caller, tenant, true).await?;
    let message = text(&body.body, MAX_BODY).ok_or(ApiError(ErrorCode::ValidationError))?;
    let (author_ref, _, _) = author(caller)?;
    let now = Utc::now();
    let txn = state.db.begin().await?;
    let (current, _) = lock(&txn, ticket).await?;
    if current == "CLOSED" {
        return Err(ApiError(ErrorCode::InvalidState));
    }
    insert_message(&txn, ticket, "PARTNER", &author_ref, &message, false, now).await?;
    txn.execute(stmt(
        "UPDATE devplat_support_tickets SET state = 'WAITING_ON_CF_MEET', resolved_at = NULL, \
           updated_at = $2, last_message_at = $2, version = version + 1 WHERE id = $1",
        vec![ticket.into(), now.into()],
    ))
    .await?;
    bridge_events::record(&txn, state.bridge_events, Source::SupportTicket(ticket)).await?;
    let v = partner_view(&txn, ticket).await?;
    txn.commit().await?;
    Ok(v)
}

/// `POST /v1/support-tickets/{ticketId}/close` (closing a closed ticket changes nothing).
pub async fn close(state: &AppState, caller: &Caller, ticket: Uuid) -> Result<Value, ApiError> {
    let tenant = tenant_of(state, ticket).await?;
    member(state, caller, tenant, true).await?;
    let now = Utc::now();
    let txn = state.db.begin().await?;
    let (current, _) = lock(&txn, ticket).await?;
    if current != "CLOSED" {
        txn.execute(stmt(
            "UPDATE devplat_support_tickets SET state = 'CLOSED', closed_at = $2, updated_at = $2, \
               version = version + 1 WHERE id = $1",
            vec![ticket.into(), now.into()],
        ))
        .await?;
        bridge_events::record(&txn, state.bridge_events, Source::SupportTicket(ticket)).await?;
    }
    let v = partner_view(&txn, ticket).await?;
    txn.commit().await?;
    Ok(v)
}

// ------------------------------------------------------------------------------ operator

/// `GET /internal/v1/operator/support-tickets?state=&priority=&cursor=`.
pub async fn operator_list(state: &AppState, q: &ListQuery) -> Result<Value, ApiError> {
    page_of(state, None, q).await
}

/// `GET /internal/v1/operator/support-tickets/{id}`.
pub async fn operator_get(state: &AppState, ticket: Uuid) -> Result<Value, ApiError> {
    operator_view(&state.db, ticket).await
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Reply {
    pub body: String,
    #[serde(default, alias = "internal_note")]
    pub internal_note: bool,
    /// Admin bridge: when present, the same UUID as the `Idempotency-Key`.
    #[serde(default, alias = "operation_id")]
    pub operation_id: Option<Uuid>,
    /// The ticket version the reply applies to (required from the admin bridge).
    #[serde(default, alias = "expected_version")]
    pub expected_version: Option<i64>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StateChange {
    pub state: String,
    #[serde(alias = "reason_code")]
    pub reason_code: String,
    #[serde(default, alias = "operation_id")]
    pub operation_id: Option<Uuid>,
    #[serde(default, alias = "expected_version")]
    pub expected_version: Option<i64>,
}

/// The staff author reference: `hq:<staff>` as attributed, else `operator:<name>`.
pub(crate) fn staff_ref(operator: &str) -> String {
    if operator.starts_with("hq:") {
        operator.to_string()
    } else {
        format!("operator:{operator}")
    }
}

/// A body `operation_id` must name the command's own key.
pub fn check_operation(
    operation_id: Option<Uuid>,
    bridge: Option<&BridgeCommand>,
) -> Result<(), ApiError> {
    match (operation_id, bridge) {
        (Some(op), Some(b)) if op != b.key => Err(ApiError(ErrorCode::ValidationError)),
        _ => Ok(()),
    }
}

/// The bridge's resource of a ticket (ids, codes, version; no text).
async fn bridge_resource<C: ConnectionTrait>(
    db: &C,
    ticket: Uuid,
    message: Option<Uuid>,
) -> Result<Value, ApiError> {
    let row = load(db, ticket)
        .await?
        .ok_or(ApiError(ErrorCode::NotFound))?;
    Ok(json!({
        "ticketId": ticket,
        "number": number(row.try_get::<i64>("", "number")?),
        "organizationId": row.try_get::<Uuid>("", "tenant_id")?,
        "state": row.try_get::<String>("", "state")?,
        "priority": row.try_get::<String>("", "priority")?,
        "category": row.try_get::<String>("", "category")?,
        "messageId": message,
        "updatedAt": row.try_get::<DateTime<Utc>>("", "updated_at")?,
    }))
}

/// Under the bridge: the replayed answer of a key already applied (`None`: new key).
async fn replay(
    state: &AppState,
    bridge: Option<&BridgeCommand>,
    command: &str,
    ticket: Uuid,
) -> Result<Option<Value>, ApiError> {
    let Some(b) = bridge else { return Ok(None) };
    match bridge_command::prior(&state.db, b, command, Subject::SupportTicket, ticket).await? {
        Some((st, v)) => Ok(Some(bridge_command::answer(
            &st,
            v,
            bridge_resource(&state.db, ticket, None).await?,
        ))),
        None => Ok(None),
    }
}

/// Locks the ticket at the expected version (the bridge's, or the console's when given).
async fn lock_at<C: ConnectionTrait>(
    txn: &C,
    ticket: Uuid,
    bridge: Option<&BridgeCommand>,
    expected: Option<i64>,
) -> Result<String, ApiError> {
    if let Some(b) = bridge {
        bridge_command::lock_version(txn, b, Subject::SupportTicket, ticket).await?;
    }
    let (current, version) = lock(txn, ticket).await?;
    if bridge.is_none() && expected.is_some_and(|e| e != version) {
        return Err(ApiError(ErrorCode::VersionConflict));
    }
    Ok(current)
}

/// Tells the ticket's opener that staff replied: a portal notification
/// (`devplat_portal_notifications`, ids and generated text only) and an email
/// (`developer-platform.partner.ticket.replied`, only when partner emails can be sealed).
/// Partner accounts only: a legacy CF Meet opener gets neither. Returns whether an email
/// was queued.
async fn notify_opener<C: ConnectionTrait>(
    txn: &C,
    state: &AppState,
    ticket: Uuid,
    message: Uuid,
    correlation: &str,
    now: DateTime<Utc>,
) -> Result<bool, ApiError> {
    let Some(row) = txn
        .query_one(stmt(
            "SELECT a.id, a.email, t.number FROM devplat_support_tickets t \
             JOIN devplat_partner_accounts a ON a.id = t.opened_by \
             WHERE t.id = $1 AND t.opened_by_kind = 'PARTNER' AND a.status = 'ACTIVE'",
            vec![ticket.into()],
        ))
        .await?
    else {
        return Ok(false);
    };
    let account: Uuid = row.try_get("", "id")?;
    let address: String = row.try_get("", "email")?;
    txn.execute(stmt(
        "INSERT INTO devplat_portal_notifications (id, account_id, kind, title, body, link, source_key, created_at) \
         VALUES ($1, $2, 'TICKET_REPLIED', $3, $4, $5, $6, $7) ON CONFLICT (account_id, source_key) DO NOTHING",
        vec![
            Uuid::new_v4().into(),
            account.into(),
            format!("New reply on {}", number(row.try_get::<i64>("", "number")?)).into(),
            format!("{STAFF_NAME} replied to your support ticket.").into(),
            format!("/support/{ticket}").into(),
            format!("ticket-reply:{message}").into(),
            now.into(),
        ],
    ))
    .await?;
    let Some(key) = state.partner.as_ref().and_then(|p| p.sealing_key.as_ref()) else {
        return Ok(false);
    };
    let message_key = message.to_string();
    emails::enqueue(
        txn,
        key,
        Email {
            event_type: emails::TICKET_REPLIED,
            key: &[&message_key],
            principal: message,
            address: &address,
            account_id: Some(account),
            data: vec![
                ("messageId", json!(message_key)),
                ("ticketId", json!(ticket.to_string())),
            ],
            code: None,
            token: None,
            request_client: None,
            ttl: Duration::days(3),
        },
        Some(correlation),
        now,
    )
    .await?;
    Ok(true)
}

/// `POST /internal/v1/operator/support-tickets/{id}/reply`: a staff reply (the ticket
/// waits on the partner; the opener is emailed) or an internal note (state unchanged,
/// never shown to partners, no email).
pub async fn operator_reply(
    state: &AppState,
    operator_name: &str,
    request: &RequestContext,
    ticket: Uuid,
    body: Reply,
    bridge: Option<&BridgeCommand>,
) -> Result<Value, ApiError> {
    let message = text(&body.body, MAX_BODY).ok_or(ApiError(ErrorCode::ValidationError))?;
    check_operation(body.operation_id, bridge)?;
    let tenant = tenant_of(state, ticket).await?;
    if let Some(v) = replay(state, bridge, REPLY_COMMAND, ticket).await? {
        return Ok(v);
    }
    let now = Utc::now();
    let txn = state.db.begin().await?;
    let current = lock_at(&txn, ticket, bridge, body.expected_version).await?;
    if current == "CLOSED" {
        return Err(ApiError(ErrorCode::InvalidState));
    }
    let message_id = insert_message(
        &txn,
        ticket,
        "STAFF",
        &staff_ref(operator_name),
        &message,
        body.internal_note,
        now,
    )
    .await?;
    if body.internal_note {
        txn.execute(stmt(
            "UPDATE devplat_support_tickets SET updated_at = $2, version = version + 1 WHERE id = $1",
            vec![ticket.into(), now.into()],
        ))
        .await?;
    } else {
        txn.execute(stmt(
            "UPDATE devplat_support_tickets SET state = 'WAITING_ON_PARTNER', resolved_at = NULL, \
               updated_at = $2, last_message_at = $2, version = version + 1 WHERE id = $1",
            vec![ticket.into(), now.into()],
        ))
        .await?;
    }
    let emailed = if body.internal_note {
        false
    } else {
        notify_opener(
            &txn,
            state,
            ticket,
            message_id,
            request.correlation_id.as_str(),
            now,
        )
        .await?
    };
    operator::audit_command(
        &txn,
        operator_name,
        request,
        if body.internal_note {
            "support_ticket.note_added"
        } else {
            "support_ticket.replied"
        },
        "SUPPORT_TICKET",
        &ticket.to_string(),
        json!({ "organizationId": tenant, "messageId": message_id, "emailed": emailed }),
    )
    .await?;
    bridge_events::record(&txn, state.bridge_events, Source::SupportTicket(ticket)).await?;
    if let Some(b) = bridge {
        bridge_command::record(
            &txn,
            b,
            REPLY_COMMAND,
            Subject::SupportTicket,
            ticket,
            tenant,
        )
        .await?;
        let resource = bridge_resource(&txn, ticket, Some(message_id)).await?;
        let version = txn
            .query_one(stmt(
                "SELECT version FROM devplat_support_tickets WHERE id = $1",
                vec![ticket.into()],
            ))
            .await?
            .ok_or(ApiError(ErrorCode::InternalError))?
            .try_get::<i64>("", "version")?;
        txn.commit().await?;
        let st = resource["state"].as_str().unwrap_or_default().to_string();
        return Ok(bridge_command::answer(&st, Some(version), resource));
    }
    let v = operator_view(&txn, ticket).await?;
    txn.commit().await?;
    Ok(v)
}

/// Whether staff may move a ticket from `from` to `to`: any change between the open
/// states, `RESOLVED` and `CLOSED`; a `CLOSED` ticket only reopens (`OPEN`).
pub fn staff_may_move(from: &str, to: &str) -> bool {
    STATES.contains(&to) && from != to && (from != "CLOSED" || to == "OPEN")
}

/// `POST /internal/v1/operator/support-tickets/{id}/state`.
pub async fn operator_state(
    state: &AppState,
    operator_name: &str,
    request: &RequestContext,
    ticket: Uuid,
    body: StateChange,
    bridge: Option<&BridgeCommand>,
) -> Result<Value, ApiError> {
    if !STATES.contains(&body.state.as_str()) || !super::reason_code(&body.reason_code) {
        return Err(ApiError(ErrorCode::ValidationError));
    }
    check_operation(body.operation_id, bridge)?;
    let tenant = tenant_of(state, ticket).await?;
    if let Some(v) = replay(state, bridge, STATE_COMMAND, ticket).await? {
        return Ok(v);
    }
    let now = Utc::now();
    let txn = state.db.begin().await?;
    let current = lock_at(&txn, ticket, bridge, body.expected_version).await?;
    if !staff_may_move(&current, &body.state) {
        return Err(ApiError(ErrorCode::InvalidState));
    }
    txn.execute(stmt(
        "UPDATE devplat_support_tickets SET state = $2, \
           resolved_at = CASE WHEN $2 = 'RESOLVED' THEN $3 WHEN $2 = 'CLOSED' THEN resolved_at ELSE NULL END, \
           closed_at = CASE WHEN $2 = 'CLOSED' THEN $3 ELSE NULL END, \
           updated_at = $3, version = version + 1 WHERE id = $1",
        vec![ticket.into(), body.state.clone().into(), now.into()],
    ))
    .await?;
    operator::audit_command(
        &txn,
        operator_name,
        request,
        "support_ticket.state_changed",
        "SUPPORT_TICKET",
        &ticket.to_string(),
        json!({ "organizationId": tenant, "from": current, "to": body.state, "reasonCode": body.reason_code }),
    )
    .await?;
    bridge_events::record(&txn, state.bridge_events, Source::SupportTicket(ticket)).await?;
    if let Some(b) = bridge {
        bridge_command::record(
            &txn,
            b,
            STATE_COMMAND,
            Subject::SupportTicket,
            ticket,
            tenant,
        )
        .await?;
        let resource = bridge_resource(&txn, ticket, None).await?;
        let version = load(&txn, ticket)
            .await?
            .ok_or(ApiError(ErrorCode::InternalError))?
            .try_get::<i64>("", "version")?;
        txn.commit().await?;
        return Ok(bridge_command::answer(&body.state, Some(version), resource));
    }
    let v = operator_view(&txn, ticket).await?;
    txn.commit().await?;
    Ok(v)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers_are_human_friendly() {
        assert_eq!(number(123), "CFM-000123");
        assert_eq!(number(1_234_567), "CFM-1234567");
    }

    #[test]
    fn staff_moves_follow_the_state_machine() {
        assert!(staff_may_move("OPEN", "RESOLVED"));
        assert!(staff_may_move("RESOLVED", "WAITING_ON_PARTNER"));
        assert!(staff_may_move("WAITING_ON_CF_MEET", "CLOSED"));
        assert!(staff_may_move("CLOSED", "OPEN"));
        assert!(!staff_may_move("CLOSED", "RESOLVED"));
        assert!(!staff_may_move("OPEN", "OPEN"));
        assert!(!staff_may_move("OPEN", "DONE"));
    }

    #[test]
    fn staff_refs_keep_hq_attribution() {
        assert_eq!(staff_ref("hq:staff-1"), "hq:staff-1");
        assert_eq!(staff_ref("ops.tester"), "operator:ops.tester");
    }
}
