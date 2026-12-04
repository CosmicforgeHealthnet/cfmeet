//! Insights routes (ADR 0075 P4). Registered only while `DEVELOPER_PLATFORM_INSIGHTS_ENABLED`
//! is on (off: 404 like any unknown route); the notification routes also need partner
//! accounts.

use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    routing::{get, post},
    Json, Router,
};
use cf_service_auth::InternalPermission;
use serde::Deserialize;
use serde_json::Value;
use uuid::Uuid;

use super::{alerts, ingest, notifications, views};
use crate::{
    control::Caller,
    http::{
        error::{ApiError, ErrorCode},
        middleware::InternalCaller,
    },
    state::AppState,
};

type ApiResult<T> = Result<T, ApiError>;

/// Body limit of the request-log batch (500 records of ≤ ~1 KiB).
pub const BATCH_MAX_BODY_BYTES: usize = 1024 * 1024;

/// The console routes (inside the gateway-caller layer).
pub fn console_routes(enabled: bool, partner: bool) -> Router<AppState> {
    if !enabled {
        return Router::new();
    }
    let r = Router::new()
        .route(
            "/organizations/:organization_id/onboarding",
            get(onboarding),
        )
        .route("/organizations/:organization_id/overview", get(overview))
        .route("/organizations/:organization_id/usage/series", get(series))
        .route(
            "/organizations/:organization_id/usage/endpoints",
            get(endpoints),
        )
        .route(
            "/organizations/:organization_id/alert-rules",
            get(get_rules).put(put_rules),
        )
        .route("/organizations/:organization_id/alerts", get(list_alerts))
        .route(
            "/environments/:environment_id/request-logs",
            get(request_logs),
        )
        .route(
            "/environments/:environment_id/request-logs/:request_id",
            get(request_log),
        )
        .route(
            "/environments/:environment_id/error-groups",
            get(error_groups),
        )
        .route(
            "/environments/:environment_id/webhooks/health",
            get(webhook_health),
        );
    if !partner {
        return r;
    }
    r.route("/partner-account/notifications", get(list_notifications))
        .route("/partner-account/notifications/read", post(mark_read))
}

/// The internal route (inside service authentication).
pub fn internal_routes(enabled: bool) -> Router<AppState> {
    if !enabled {
        return Router::new();
    }
    Router::new().route(
        "/gateway/request-logs",
        post(record_request_logs).layer(axum::extract::DefaultBodyLimit::max(BATCH_MAX_BODY_BYTES)),
    )
}

/// `POST /internal/v1/gateway/request-logs` (`developer-request-log.ingest`) → 202.
async fn record_request_logs(
    State(s): State<AppState>,
    caller: InternalCaller,
    body: Result<Json<ingest::Batch>, axum::extract::rejection::JsonRejection>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    caller.require_permission(InternalPermission::DeveloperRequestLogIngest)?;
    let Json(batch) = body.map_err(|e| {
        ApiError(if e.status() == StatusCode::PAYLOAD_TOO_LARGE {
            ErrorCode::PayloadTooLarge
        } else {
            ErrorCode::ValidationError
        })
    })?;
    Ok((StatusCode::ACCEPTED, Json(ingest::ingest(&s, batch).await?)))
}

async fn onboarding(
    State(s): State<AppState>,
    c: Caller,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<Value>> {
    Ok(Json(views::onboarding(&s, &c, id).await?))
}

async fn overview(
    State(s): State<AppState>,
    c: Caller,
    Path(id): Path<Uuid>,
    Query(q): Query<views::OverviewQuery>,
) -> ApiResult<Json<Value>> {
    Ok(Json(views::overview(&s, &c, id, q).await?))
}

async fn series(
    State(s): State<AppState>,
    c: Caller,
    Path(id): Path<Uuid>,
    Query(q): Query<views::SeriesQuery>,
) -> ApiResult<Json<Value>> {
    Ok(Json(views::series(&s, &c, id, q).await?))
}

async fn endpoints(
    State(s): State<AppState>,
    c: Caller,
    Path(id): Path<Uuid>,
    Query(q): Query<views::EndpointsQuery>,
) -> ApiResult<Json<Value>> {
    Ok(Json(views::endpoints(&s, &c, id, q).await?))
}

async fn get_rules(
    State(s): State<AppState>,
    c: Caller,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<Value>> {
    Ok(Json(alerts::get_rules(&s, &c, id).await?))
}

async fn put_rules(
    State(s): State<AppState>,
    c: Caller,
    Path(id): Path<Uuid>,
    body: Result<Json<alerts::PutRules>, axum::extract::rejection::JsonRejection>,
) -> ApiResult<Json<Value>> {
    let Json(body) = body.map_err(|_| ApiError(ErrorCode::ValidationError))?;
    Ok(Json(alerts::put_rules(&s, &c, id, body).await?))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CursorQuery {
    #[serde(default)]
    cursor: Option<String>,
}

async fn list_alerts(
    State(s): State<AppState>,
    c: Caller,
    Path(id): Path<Uuid>,
    Query(q): Query<CursorQuery>,
) -> ApiResult<Json<Value>> {
    Ok(Json(alerts::list(&s, &c, id, q.cursor.as_deref()).await?))
}

async fn request_logs(
    State(s): State<AppState>,
    c: Caller,
    Path(id): Path<Uuid>,
    Query(q): Query<views::RequestLogQuery>,
) -> ApiResult<Json<Value>> {
    Ok(Json(views::request_logs(&s, &c, id, q).await?))
}

async fn request_log(
    State(s): State<AppState>,
    c: Caller,
    Path((id, request_id)): Path<(Uuid, String)>,
) -> ApiResult<Json<Value>> {
    Ok(Json(views::request_log(&s, &c, id, &request_id).await?))
}

async fn error_groups(
    State(s): State<AppState>,
    c: Caller,
    Path(id): Path<Uuid>,
    Query(q): Query<views::ErrorGroupsQuery>,
) -> ApiResult<Json<Value>> {
    Ok(Json(views::error_groups(&s, &c, id, q).await?))
}

async fn webhook_health(
    State(s): State<AppState>,
    c: Caller,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<Value>> {
    Ok(Json(views::webhook_health(&s, &c, id).await?))
}

async fn list_notifications(
    State(s): State<AppState>,
    c: Caller,
    Query(q): Query<CursorQuery>,
) -> ApiResult<Json<Value>> {
    Ok(Json(
        notifications::list(&s, &c, q.cursor.as_deref()).await?,
    ))
}

async fn mark_read(
    State(s): State<AppState>,
    c: Caller,
    body: Result<Json<notifications::MarkRead>, axum::extract::rejection::JsonRejection>,
) -> ApiResult<StatusCode> {
    let Json(body) = body.map_err(|_| ApiError(ErrorCode::ValidationError))?;
    notifications::mark_read(&s, &c, body).await?;
    Ok(StatusCode::NO_CONTENT)
}
