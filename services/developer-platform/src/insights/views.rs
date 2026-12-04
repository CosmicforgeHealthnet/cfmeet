//! Dashboard reads (contract §5): onboarding, overview tiles, usage series and endpoints
//! (workspace-scoped), the request log, error groups and webhook health
//! (environment-scoped). Console only; any member of the workspace (`UsageRead`).
//!
//! Counts and latencies come from the hourly rollups (series, endpoints, overview) or
//! from the request log itself (request log, error groups, onboarding). An error is an
//! answer with status ≥ 400.

use chrono::{DateTime, Duration, DurationRound, Utc};
use sea_orm::{ConnectionTrait, QueryResult};
use serde::Deserialize;
use serde_json::{json, Value};
use uuid::Uuid;

use super::{
    console, cursor, instant, page_limit, percentile, BUCKETS, REQUEST_LOG_RETENTION_DAYS,
};
use crate::{
    control::{authorize, stmt, Caller},
    domain::rbac::Action,
    http::error::{ApiError, ErrorCode},
    state::AppState,
};

/// The onboarding steps, in checklist order.
pub const STEPS: [&str; 5] = [
    "API_KEY_CREATED",
    "FIRST_API_CALL",
    "WEBHOOK_ADDED",
    "USER_TOKEN_ISSUED",
    "GO_LIVE_REQUESTED",
];

/// `ARRAY[SUM(latency_buckets[1]), …]::bigint[] AS hist` over rollup rows.
pub(crate) fn hist_sql() -> String {
    let parts: Vec<String> = (1..=BUCKETS)
        .map(|i| format!("COALESCE(SUM(latency_buckets[{i}]), 0)::bigint"))
        .collect();
    format!("ARRAY[{}]::bigint[] AS hist", parts.join(", "))
}

fn ms(v: Option<u64>) -> Value {
    v.map_or(Value::Null, |n| json!(n))
}

/// Authorizes a workspace-scoped dashboard read.
async fn workspace(state: &AppState, caller: &Caller, tenant_id: Uuid) -> Result<(), ApiError> {
    console(caller)?;
    authorize(state, caller, tenant_id, Action::UsageRead).await?;
    Ok(())
}

/// Authorizes an environment-scoped dashboard read; answers the environment's tenant.
async fn environment(
    state: &AppState,
    caller: &Caller,
    environment_id: Uuid,
) -> Result<Uuid, ApiError> {
    console(caller)?;
    let (tenant, _, _) = crate::ledger::views::environment(&state.db, environment_id).await?;
    authorize(state, caller, tenant, Action::UsageRead).await?;
    Ok(tenant)
}

/// An environment filter must name an environment of the workspace (else 404).
async fn environment_of<C: ConnectionTrait>(
    db: &C,
    tenant_id: Uuid,
    environment_id: Option<Uuid>,
) -> Result<(), ApiError> {
    if let Some(env) = environment_id {
        let found = db
            .query_one(stmt(
                "SELECT 1 FROM devplat_environment_profiles WHERE environment_id = $1 AND tenant_id = $2",
                vec![env.into(), tenant_id.into()],
            ))
            .await?;
        if found.is_none() {
            return Err(ApiError(ErrorCode::NotFound));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------
// Onboarding
// ---------------------------------------------------------------------------------------

/// When each step was first seen, from the real events: a credential created, a 2xx
/// request, a webhook subscription, a user token issued (console development token or a
/// 2xx Users API token call), a production-access request. First sightings are kept in
/// `devplat_onboarding_marks`, so a step stays ticked after its source rows age out.
pub async fn onboarding(
    state: &AppState,
    caller: &Caller,
    tenant_id: Uuid,
) -> Result<Value, ApiError> {
    workspace(state, caller, tenant_id).await?;
    let seen = state
        .db
        .query_one(stmt(
            "SELECT \
               (SELECT min(occurred_at) FROM devplat_activity_events WHERE tenant_id = $1 \
                  AND action = 'credential.created' AND outcome = 'SUCCEEDED') AS api_key_created, \
               (SELECT min(occurred_at) FROM devplat_request_logs WHERE tenant_id = $1 \
                  AND status BETWEEN 200 AND 299) AS first_api_call, \
               (SELECT min(created_at) FROM devplat_webhook_subscriptions WHERE tenant_id = $1) AS webhook_added, \
               LEAST( \
                 (SELECT min(occurred_at) FROM devplat_activity_events WHERE tenant_id = $1 \
                    AND action LIKE 'user\\_token.%' AND outcome = 'SUCCEEDED'), \
                 (SELECT min(occurred_at) FROM devplat_request_logs WHERE tenant_id = $1 AND method = 'POST' \
                    AND path IN ('/v1/users/tokens', '/v1/users/{userId}/tokens') AND status BETWEEN 200 AND 299) \
               ) AS user_token_issued, \
               (SELECT min(created_at) FROM devplat_production_access_requests WHERE tenant_id = $1) AS go_live_requested, \
               (SELECT created_at FROM devplat_organizations WHERE tenant_id = $1) AS created_at",
            vec![tenant_id.into()],
        ))
        .await?
        .ok_or(ApiError(ErrorCode::NotFound))?;
    let columns = [
        "api_key_created",
        "first_api_call",
        "webhook_added",
        "user_token_issued",
        "go_live_requested",
    ];
    for (step, column) in STEPS.iter().zip(columns) {
        if let Some(at) = seen.try_get::<Option<DateTime<Utc>>>("", column)? {
            state
                .db
                .execute(stmt(
                    "INSERT INTO devplat_onboarding_marks (tenant_id, step, done_at) VALUES ($1, $2, $3) \
                     ON CONFLICT (tenant_id, step) DO UPDATE \
                       SET done_at = LEAST(devplat_onboarding_marks.done_at, EXCLUDED.done_at)",
                    vec![tenant_id.into(), (*step).into(), at.into()],
                ))
                .await?;
        }
    }
    let created: DateTime<Utc> = seen.try_get("", "created_at")?;
    let marks = state
        .db
        .query_all(stmt(
            "SELECT step, done_at FROM devplat_onboarding_marks WHERE tenant_id = $1",
            vec![tenant_id.into()],
        ))
        .await?;
    let done = |step: &str| -> Option<DateTime<Utc>> {
        marks.iter().find_map(|r| {
            (r.try_get::<String>("", "step").ok()? == step)
                .then(|| r.try_get::<DateTime<Utc>>("", "done_at").ok())
                .flatten()
        })
    };
    let steps: Vec<Value> = STEPS
        .iter()
        .map(|s| {
            let at = done(s);
            json!({ "key": s, "done": at.is_some(), "doneAt": at })
        })
        .collect();
    let first = done("FIRST_API_CALL");
    Ok(json!({
        "steps": steps,
        "firstSuccessfulCallAt": first,
        "timeToFirstCallSeconds": first.map(|f| (f - created).num_seconds().max(0)),
    }))
}

// ---------------------------------------------------------------------------------------
// Overview, series, endpoints
// ---------------------------------------------------------------------------------------

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OverviewQuery {
    #[serde(default)]
    pub environment_id: Option<Uuid>,
}

/// Webhook deliveries settled since `since`: `(succeeded, failed)`.
async fn deliveries<C: ConnectionTrait>(
    db: &C,
    tenant_id: Uuid,
    environment_id: Option<Uuid>,
    since: DateTime<Utc>,
) -> Result<(i64, i64), ApiError> {
    let r = db
        .query_one(stmt(
            "SELECT count(*) FILTER (WHERE status = 'SUCCEEDED') AS ok, \
                    count(*) FILTER (WHERE status = 'FAILED') AS failed \
             FROM devplat_webhook_deliveries WHERE tenant_id = $1 \
               AND ($2::uuid IS NULL OR environment_id = $2) AND completed_at >= $3",
            vec![tenant_id.into(), environment_id.into(), since.into()],
        ))
        .await?
        .ok_or(ApiError(ErrorCode::InternalError))?;
    Ok((r.try_get("", "ok")?, r.try_get("", "failed")?))
}

fn rate(part: i64, total: i64) -> Value {
    if total <= 0 {
        Value::Null
    } else {
        json!(((part as f64 / total as f64) * 10_000.0).round() / 10_000.0)
    }
}

/// `GET /v1/organizations/{id}/overview?environmentId=`: the last 24 hours (the current
/// hour and the 23 before it).
pub async fn overview(
    state: &AppState,
    caller: &Caller,
    tenant_id: Uuid,
    q: OverviewQuery,
) -> Result<Value, ApiError> {
    workspace(state, caller, tenant_id).await?;
    environment_of(&state.db, tenant_id, q.environment_id).await?;
    let now = Utc::now();
    let since = now
        .duration_trunc(Duration::hours(1))
        .map_err(|_| ApiError(ErrorCode::InternalError))?
        - Duration::hours(23);
    let r = state
        .db
        .query_one(stmt(
            &format!(
                "SELECT count(*) AS rows, COALESCE(SUM(requests), 0)::bigint AS requests, \
                        COALESCE(SUM(errors), 0)::bigint AS errors, {} \
                 FROM devplat_request_rollups_hourly WHERE tenant_id = $1 \
                   AND ($2::uuid IS NULL OR environment_id = $2) AND hour >= $3",
                hist_sql()
            ),
            vec![tenant_id.into(), q.environment_id.into(), since.into()],
        ))
        .await?
        .ok_or(ApiError(ErrorCode::InternalError))?;
    let rows: i64 = r.try_get("", "rows")?;
    let requests: i64 = r.try_get("", "requests")?;
    let errors: i64 = r.try_get("", "errors")?;
    let hist: Vec<i64> = r.try_get("", "hist")?;
    let (ok, failed) = deliveries(
        &state.db,
        tenant_id,
        q.environment_id,
        now - Duration::hours(24),
    )
    .await?;
    Ok(json!({
        "calls": if rows == 0 { Value::Null } else { json!(requests) },
        "errorRate": rate(errors, requests),
        "p95LatencyMs": ms(percentile(&hist, 0.95)),
        "webhookSuccessRate": rate(ok, ok + failed),
        "asOf": now,
    }))
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SeriesQuery {
    #[serde(default)]
    pub from: Option<String>,
    #[serde(default)]
    pub to: Option<String>,
    #[serde(default)]
    pub granularity: Option<String>,
    #[serde(default)]
    pub project_id: Option<Uuid>,
    #[serde(default)]
    pub environment_id: Option<Uuid>,
}

/// `[from, to)` of a usage read: `to` defaults to now, `from` to `to - default`; at most
/// `max` long.
fn window(
    from: Option<&str>,
    to: Option<&str>,
    default: Duration,
    max: Duration,
) -> Result<(DateTime<Utc>, DateTime<Utc>), ApiError> {
    let to = instant(to)?.unwrap_or_else(Utc::now);
    let from = instant(from)?.unwrap_or(to - default);
    if from >= to || to - from > max {
        return Err(ApiError(ErrorCode::ValidationError));
    }
    Ok((from, to))
}

/// The environments a series is restricted to: `None` = the whole workspace.
async fn scope<C: ConnectionTrait>(
    db: &C,
    tenant_id: Uuid,
    project_id: Option<Uuid>,
    environment_id: Option<Uuid>,
) -> Result<(), ApiError> {
    environment_of(db, tenant_id, environment_id).await?;
    if let Some(p) = project_id {
        let found = db
            .query_one(stmt(
                "SELECT 1 FROM devplat_project_profiles WHERE application_id = $1 AND tenant_id = $2",
                vec![p.into(), tenant_id.into()],
            ))
            .await?;
        if found.is_none() {
            return Err(ApiError(ErrorCode::NotFound));
        }
    }
    Ok(())
}

fn series_point(bucket: DateTime<Utc>, requests: i64, errors: i64, hist: &[i64]) -> Value {
    json!({
        "bucket": bucket,
        "requests": requests,
        "errors": errors,
        "p50Ms": ms(percentile(hist, 0.5)),
        "p95Ms": ms(percentile(hist, 0.95)),
    })
}

/// `GET /v1/organizations/{id}/usage/series`: one point per hour (default, ≤ 31 days,
/// default the last 24 hours) or day (≤ 400 days, default the last 30 days), empty
/// buckets included.
pub async fn series(
    state: &AppState,
    caller: &Caller,
    tenant_id: Uuid,
    q: SeriesQuery,
) -> Result<Value, ApiError> {
    workspace(state, caller, tenant_id).await?;
    let (step, unit, default, max) = match q.granularity.as_deref().unwrap_or("hour") {
        "hour" => (
            Duration::hours(1),
            "hour",
            Duration::hours(24),
            Duration::days(31),
        ),
        "day" => (
            Duration::days(1),
            "day",
            Duration::days(30),
            Duration::days(400),
        ),
        _ => return Err(ApiError(ErrorCode::ValidationError)),
    };
    let (from, to) = window(q.from.as_deref(), q.to.as_deref(), default, max)?;
    scope(&state.db, tenant_id, q.project_id, q.environment_id).await?;
    let start = from
        .duration_trunc(step)
        .map_err(|_| ApiError(ErrorCode::ValidationError))?;
    let rows = state
        .db
        .query_all(stmt(
            &format!(
                "SELECT date_trunc('{unit}', hour AT TIME ZONE 'UTC') AT TIME ZONE 'UTC' AS bucket, \
                        SUM(requests)::bigint AS requests, SUM(errors)::bigint AS errors, {} \
                 FROM devplat_request_rollups_hourly r WHERE tenant_id = $1 \
                   AND ($2::uuid IS NULL OR environment_id = $2) \
                   AND ($3::uuid IS NULL OR environment_id IN \
                        (SELECT environment_id FROM devplat_environment_profiles WHERE application_id = $3)) \
                   AND hour >= $4 AND hour < $5 \
                 GROUP BY 1 ORDER BY 1",
                hist_sql()
            ),
            vec![
                tenant_id.into(),
                q.environment_id.into(),
                q.project_id.into(),
                start.into(),
                to.into(),
            ],
        ))
        .await?;
    let mut found = std::collections::BTreeMap::new();
    for r in rows {
        let bucket: DateTime<Utc> = r.try_get("", "bucket")?;
        found.insert(
            bucket,
            (
                r.try_get::<i64>("", "requests")?,
                r.try_get::<i64>("", "errors")?,
                r.try_get::<Vec<i64>>("", "hist")?,
            ),
        );
    }
    let mut series = Vec::new();
    let mut at = start;
    while at < to && series.len() < 2_000 {
        series.push(match found.get(&at) {
            Some((req, err, hist)) => series_point(at, *req, *err, hist),
            None => series_point(at, 0, 0, &[]),
        });
        at += step;
    }
    Ok(json!({ "series": series }))
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EndpointsQuery {
    #[serde(default)]
    pub from: Option<String>,
    #[serde(default)]
    pub to: Option<String>,
    #[serde(default)]
    pub environment_id: Option<Uuid>,
}

/// `GET /v1/organizations/{id}/usage/endpoints`: per operation (default the last 24 hours,
/// ≤ 400 days), busiest first, at most 500.
pub async fn endpoints(
    state: &AppState,
    caller: &Caller,
    tenant_id: Uuid,
    q: EndpointsQuery,
) -> Result<Value, ApiError> {
    workspace(state, caller, tenant_id).await?;
    let (from, to) = window(
        q.from.as_deref(),
        q.to.as_deref(),
        Duration::hours(24),
        Duration::days(400),
    )?;
    environment_of(&state.db, tenant_id, q.environment_id).await?;
    let start = from
        .duration_trunc(Duration::hours(1))
        .map_err(|_| ApiError(ErrorCode::ValidationError))?;
    let rows = state
        .db
        .query_all(stmt(
            &format!(
                "SELECT operation, method, path, SUM(requests)::bigint AS requests, SUM(errors)::bigint AS errors, {} \
                 FROM devplat_request_rollups_hourly WHERE tenant_id = $1 \
                   AND ($2::uuid IS NULL OR environment_id = $2) AND hour >= $3 AND hour < $4 \
                 GROUP BY operation, method, path ORDER BY SUM(requests) DESC, operation, method, path LIMIT 500",
                hist_sql()
            ),
            vec![tenant_id.into(), q.environment_id.into(), start.into(), to.into()],
        ))
        .await?;
    let mut data = Vec::with_capacity(rows.len());
    for r in rows {
        let hist: Vec<i64> = r.try_get("", "hist")?;
        data.push(json!({
            "operation": r.try_get::<String>("", "operation")?,
            "method": r.try_get::<String>("", "method")?,
            "path": r.try_get::<String>("", "path")?,
            "requests": r.try_get::<i64>("", "requests")?,
            "errors": r.try_get::<i64>("", "errors")?,
            "p50Ms": ms(percentile(&hist, 0.5)),
            "p95Ms": ms(percentile(&hist, 0.95)),
        }));
    }
    Ok(json!({ "items": data }))
}

// ---------------------------------------------------------------------------------------
// Request log
// ---------------------------------------------------------------------------------------

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RequestLogQuery {
    #[serde(default)]
    pub status: Option<u16>,
    #[serde(default)]
    pub method: Option<String>,
    #[serde(default)]
    pub credential_id: Option<Uuid>,
    #[serde(default)]
    pub operation: Option<String>,
    #[serde(default)]
    pub from: Option<String>,
    #[serde(default)]
    pub to: Option<String>,
    #[serde(default)]
    pub limit: Option<u32>,
    #[serde(default)]
    pub cursor: Option<String>,
}

const ENTRY: &str =
    "request_id, occurred_at, method, path, operation, status, latency_ms, credential_id, sdk, \
                     error_code, (extract(epoch FROM occurred_at) * 1000000)::bigint AS micros";

fn entry(r: &QueryResult) -> Result<Value, ApiError> {
    Ok(json!({
        "requestId": r.try_get::<String>("", "request_id")?,
        "occurredAt": r.try_get::<DateTime<Utc>>("", "occurred_at")?,
        "method": r.try_get::<String>("", "method")?,
        "path": r.try_get::<String>("", "path")?,
        "operation": r.try_get::<String>("", "operation")?,
        "status": r.try_get::<i16>("", "status")?,
        "latencyMs": r.try_get::<i32>("", "latency_ms")?,
        "credentialId": r.try_get::<Option<Uuid>>("", "credential_id")?,
        "sdk": r.try_get::<Option<String>>("", "sdk")?,
        "errorCode": r.try_get::<Option<String>>("", "error_code")?,
    }))
}

/// `GET /v1/environments/{id}/request-logs`: newest first, keyset cursor
/// `<micros>.<requestId>`.
pub async fn request_logs(
    state: &AppState,
    caller: &Caller,
    environment_id: Uuid,
    q: RequestLogQuery,
) -> Result<Value, ApiError> {
    environment(state, caller, environment_id).await?;
    let limit = page_limit(q.limit)?;
    if q.status.is_some_and(|s| !(100..=599).contains(&s))
        || q.method
            .as_deref()
            .is_some_and(|m| !super::ingest::valid_method(m))
        || q.operation
            .as_deref()
            .is_some_and(|o| !super::ingest::valid_operation(o))
    {
        return Err(ApiError(ErrorCode::ValidationError));
    }
    let from = instant(q.from.as_deref())?;
    let to = instant(q.to.as_deref())?;
    let (before, before_id) = cursor(q.cursor.as_deref())?.unwrap_or((i64::MAX, String::new()));
    let unbounded = q.cursor.is_none();
    let rows = state
        .db
        .query_all(stmt(
            &format!(
                "SELECT {ENTRY} FROM devplat_request_logs WHERE environment_id = $1 \
                   AND ($2::smallint IS NULL OR status = $2) AND ($3::text IS NULL OR method = $3) \
                   AND ($4::uuid IS NULL OR credential_id = $4) AND ($5::text IS NULL OR operation = $5) \
                   AND ($6::timestamptz IS NULL OR occurred_at >= $6) AND ($7::timestamptz IS NULL OR occurred_at < $7) \
                   AND ($8 OR ((extract(epoch FROM occurred_at) * 1000000)::bigint, request_id) < ($9, $10)) \
                 ORDER BY occurred_at DESC, request_id DESC LIMIT $11"
            ),
            vec![
                environment_id.into(),
                q.status.map(|s| s as i16).into(),
                q.method.into(),
                q.credential_id.into(),
                q.operation.into(),
                from.into(),
                to.into(),
                unbounded.into(),
                before.into(),
                before_id.into(),
                (limit + 1).into(),
            ],
        ))
        .await?;
    let more = rows.len() as i64 > limit;
    let mut data = Vec::new();
    let mut next = None;
    for r in rows.iter().take(limit as usize) {
        let micros: i64 = r.try_get("", "micros")?;
        let id: String = r.try_get("", "request_id")?;
        next = Some(format!("{micros}.{id}"));
        data.push(entry(r)?);
    }
    Ok(json!({ "items": data, "nextCursor": if more { next } else { None } }))
}

/// `GET /v1/environments/{id}/request-logs/{requestId}`: the entry and the webhook
/// deliveries of the environment's events whose `correlationId` is this request id.
pub async fn request_log(
    state: &AppState,
    caller: &Caller,
    environment_id: Uuid,
    request_id: &str,
) -> Result<Value, ApiError> {
    environment(state, caller, environment_id).await?;
    if request_id.is_empty() || request_id.len() > 128 {
        return Err(ApiError(ErrorCode::NotFound));
    }
    let r = state
        .db
        .query_one(stmt(
            &format!("SELECT {ENTRY} FROM devplat_request_logs WHERE environment_id = $1 AND request_id = $2"),
            vec![environment_id.into(), request_id.into()],
        ))
        .await?
        .ok_or(ApiError(ErrorCode::NotFound))?;
    let deliveries = state
        .db
        .query_all(stmt(
            "SELECT d.id, d.subscription_id, e.event_type, d.status, d.created_at \
             FROM devplat_webhook_events e JOIN devplat_webhook_deliveries d ON d.event_id = e.event_id \
             WHERE e.environment_id = $1 AND d.environment_id = $1 AND e.payload ->> 'correlationId' = $2 \
             ORDER BY d.created_at, d.id LIMIT 50",
            vec![environment_id.into(), request_id.into()],
        ))
        .await?;
    let mut related = Vec::with_capacity(deliveries.len());
    for d in deliveries {
        related.push(json!({
            "deliveryId": d.try_get::<Uuid>("", "id")?,
            "webhookId": d.try_get::<Uuid>("", "subscription_id")?,
            "eventType": d.try_get::<String>("", "event_type")?,
            "status": d.try_get::<String>("", "status")?,
            "createdAt": d.try_get::<DateTime<Utc>>("", "created_at")?,
        }));
    }
    Ok(json!({ "entry": entry(&r)?, "webhookDeliveries": related }))
}

// ---------------------------------------------------------------------------------------
// Error groups
// ---------------------------------------------------------------------------------------

/// Where the Partner Portal documents error codes.
pub const ERRORS_DOCS: &str = "https://console.cfmeet.com/docs/errors";

/// A short fix hint for the platform's common error codes.
pub fn hint(code: &str) -> Option<&'static str> {
    Some(match code {
        "AUTHENTICATION_REQUIRED" => "The request carried no valid API key or token. Send `Authorization: Bearer <key>` with an active key of this environment; revoked, expired or rotated keys stop working.",
        "INSUFFICIENT_SCOPE" => "The key is valid but lacks the scope this operation needs. Grant the scope to the project, then use a key that includes it.",
        "PERMISSION_DENIED" => "The caller is not allowed to do this in the workspace (role, policy or environment kind).",
        "RATE_LIMITED" => "Too many requests for the per-minute or per-day limit. Back off with the Retry-After header, spread requests out, or raise the limit with a plan change.",
        "VALIDATION_ERROR" => "The body or parameters do not match the API contract. Check required fields, types and formats against the API reference.",
        "NOT_FOUND" => "The resource does not exist in this environment. Check the id, and that the key belongs to the environment the resource was created in.",
        "METHOD_NOT_ALLOWED" => "This path does not accept that HTTP method. Check the API reference for the operation.",
        "PAYLOAD_TOO_LARGE" => "The request body is larger than the operation accepts. Send less data per request.",
        "LIMIT_EXCEEDED" => "A workspace, project or environment limit is reached. Remove unused resources or move to a plan with higher limits.",
        "PRODUCTION_ACCESS_REQUIRED" => "The project's production environment is not live yet. Request go-live in the Partner Portal, or keep using the sandbox.",
        "INVALID_STATE" => "The resource is not in a state that allows this operation (for example suspended or already completed). Read it again and retry from its current state.",
        "IDEMPOTENCY_CONFLICT" => "The Idempotency-Key was already used with a different request. Use a new key for each distinct request.",
        "POLICY_VIOLATION" => "The request breaks a platform policy for this environment (for example a production-only capability in the sandbox).",
        "ORGANIZATION_RESTRICTED" => "The workspace is restricted: only reads and access withdrawal work until the restriction is lifted. Check the workspace status in the Partner Portal.",
        "ORGANIZATION_SUSPENDED" => "The workspace is suspended, so its keys are refused. Contact CF Meet support.",
        "CAPABILITY_UNAVAILABLE" => "The capability is not enabled for this deployment or plan.",
        "SERVICE_UNAVAILABLE" => "A CF Meet service was briefly unavailable. Retry with exponential backoff; the request was not applied.",
        "INTERNAL_ERROR" => "Something failed on the CF Meet side. Retry with backoff and contact support with the request id if it persists.",
        _ => return None,
    })
}

/// The documentation link of a known error code.
pub fn docs_url(code: &str) -> Option<String> {
    hint(code).map(|_| {
        format!(
            "{ERRORS_DOCS}#{}",
            code.to_ascii_lowercase().replace('_', "-")
        )
    })
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ErrorGroupsQuery {
    #[serde(default)]
    pub from: Option<String>,
    #[serde(default)]
    pub to: Option<String>,
}

/// `GET /v1/environments/{id}/error-groups`: answers ≥ 400 grouped by code (`HTTP_<status>`
/// when the answer had none), status and operation; default the last 24 hours, at most the
/// 30 days kept; most frequent first, at most 200.
pub async fn error_groups(
    state: &AppState,
    caller: &Caller,
    environment_id: Uuid,
    q: ErrorGroupsQuery,
) -> Result<Value, ApiError> {
    environment(state, caller, environment_id).await?;
    let (from, to) = window(
        q.from.as_deref(),
        q.to.as_deref(),
        Duration::hours(24),
        Duration::days(REQUEST_LOG_RETENTION_DAYS + 1),
    )?;
    let rows = state
        .db
        .query_all(stmt(
            "SELECT COALESCE(error_code, 'HTTP_' || status::text) AS code, status, operation, \
                    count(*) AS n, max(occurred_at) AS last_seen \
             FROM devplat_request_logs WHERE environment_id = $1 AND status >= 400 \
               AND occurred_at >= $2 AND occurred_at < $3 \
             GROUP BY 1, status, operation ORDER BY n DESC, last_seen DESC LIMIT 200",
            vec![environment_id.into(), from.into(), to.into()],
        ))
        .await?;
    let mut data = Vec::with_capacity(rows.len());
    for r in rows {
        let code: String = r.try_get("", "code")?;
        data.push(json!({
            "errorCode": code,
            "status": r.try_get::<i16>("", "status")?,
            "operation": r.try_get::<String>("", "operation")?,
            "count": r.try_get::<i64>("", "n")?,
            "lastSeenAt": r.try_get::<DateTime<Utc>>("", "last_seen")?,
            "hint": hint(&code),
            "docsUrl": docs_url(&code),
        }));
    }
    Ok(json!({ "items": data }))
}

// ---------------------------------------------------------------------------------------
// Webhook health
// ---------------------------------------------------------------------------------------

/// `GET /v1/environments/{id}/webhooks/health`: the 24-hour success rate of settled
/// deliveries and the subscriptions failing now (consecutive failures, or disabled).
pub async fn webhook_health(
    state: &AppState,
    caller: &Caller,
    environment_id: Uuid,
) -> Result<Value, ApiError> {
    let tenant = environment(state, caller, environment_id).await?;
    let (ok, failed) = deliveries(
        &state.db,
        tenant,
        Some(environment_id),
        Utc::now() - Duration::hours(24),
    )
    .await?;
    let rows = state
        .db
        .query_all(stmt(
            "SELECT s.id, s.url, s.status, s.consecutive_failures, \
                    (SELECT d.last_http_status FROM devplat_webhook_deliveries d \
                      WHERE d.subscription_id = s.id AND d.last_http_status IS NOT NULL \
                      ORDER BY d.updated_at DESC LIMIT 1) AS last_status \
             FROM devplat_webhook_subscriptions s \
             WHERE s.environment_id = $1 AND s.status <> 'DELETED' \
               AND (s.consecutive_failures > 0 OR s.status = 'DISABLED') \
             ORDER BY s.consecutive_failures DESC, s.id LIMIT 100",
            vec![environment_id.into()],
        ))
        .await?;
    let mut failing = Vec::with_capacity(rows.len());
    for r in rows {
        failing.push(json!({
            "webhookId": r.try_get::<Uuid>("", "id")?,
            "url": r.try_get::<String>("", "url")?,
            "lastStatus": r.try_get::<Option<i32>>("", "last_status")?,
            "consecutiveFailures": r.try_get::<i32>("", "consecutive_failures")?,
            "disabled": r.try_get::<String>("", "status")? == "DISABLED",
        }));
    }
    Ok(json!({ "successRate24h": rate(ok, ok + failed), "failingEndpoints": failing }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn common_codes_have_hints_and_docs() {
        for code in [
            "AUTHENTICATION_REQUIRED",
            "INSUFFICIENT_SCOPE",
            "RATE_LIMITED",
            "VALIDATION_ERROR",
            "NOT_FOUND",
            "LIMIT_EXCEEDED",
            "PRODUCTION_ACCESS_REQUIRED",
        ] {
            assert!(hint(code).is_some_and(|h| h.len() <= 500), "{code}");
        }
        assert_eq!(
            docs_url("RATE_LIMITED").as_deref(),
            Some("https://console.cfmeet.com/docs/errors#rate-limited")
        );
        assert!(hint("HTTP_502").is_none());
        assert!(docs_url("SOMETHING_ELSE").is_none());
    }

    #[test]
    fn the_histogram_sum_covers_every_bucket() {
        let sql = hist_sql();
        assert!(sql.contains("latency_buckets[1]"));
        assert!(sql.contains(&format!("latency_buckets[{BUCKETS}]")));
        assert!(!sql.contains(&format!("latency_buckets[{}]", BUCKETS + 1)));
    }
}
