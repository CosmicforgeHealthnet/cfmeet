//! Support desk routes (ADR 0075 P6). Each group is registered only while its flag is on;
//! otherwise its paths are 404 like any unknown route.
//!
//! * console (partner session, inside the gateway-caller layer):
//!   `GET` / `POST /v1/organizations/{id}/support-tickets`, `GET /v1/support-tickets/{id}`,
//!   `POST /v1/support-tickets/{id}/messages`, `POST /v1/support-tickets/{id}/close`;
//! * anonymous (outside service authentication, like `/v1/oauth/*`):
//!   `GET /v1/platform-status`, `GET /v1/changelog?cursor=` (`Cache-Control: public,
//!   max-age=60`);
//! * operator / admin bridge (`/internal/v1/operator/**`, `developer-platform.administer`
//!   and a named operator or verified `hq:<staff>`): ticket list / read / reply / state,
//!   platform incidents and changelog entries.

use axum::{
    extract::{DefaultBodyLimit, Path, Query, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    middleware::from_fn,
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use cf_service_auth::InternalPermission;
use serde::Deserialize;
use serde_json::Value;
use uuid::Uuid;

use super::{status, tickets, SupportDesk};
use crate::{
    control::{
        bridge_command::{BridgeCommand, Expect},
        idempotency, operator, Caller,
    },
    domain::{current_context, RequestContext},
    http::{
        error::{ApiError, ErrorCode},
        middleware::{request_context, InternalCaller},
        MAX_BODY_BYTES,
    },
    state::AppState,
};

type ApiResult<T> = Result<T, ApiError>;

/// The partner console routes (inside the gateway-caller layer).
pub fn console_routes(desk: SupportDesk) -> Router<AppState> {
    if !desk.tickets {
        return Router::new();
    }
    Router::new()
        .route(
            "/organizations/:organization_id/support-tickets",
            get(list_tickets).post(create_ticket),
        )
        .route("/support-tickets/:ticket_id", get(get_ticket))
        .route("/support-tickets/:ticket_id/messages", post(post_message))
        .route("/support-tickets/:ticket_id/close", post(close_ticket))
}

/// The anonymous status and changelog reads.
pub fn anonymous_routes(state: AppState) -> Router {
    if !state.support_desk.platform_status {
        return Router::new();
    }
    Router::new()
        .route("/v1/platform-status", get(platform_status))
        .route("/v1/changelog", get(changelog))
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
        .layer(from_fn(request_context))
        .with_state(state)
}

/// The operator / admin bridge routes.
pub fn operator_routes(desk: SupportDesk) -> Router<AppState> {
    let mut r = Router::new();
    if desk.tickets {
        r = r
            .route("/operator/support-tickets", get(operator_list_tickets))
            .route(
                "/operator/support-tickets/:ticket_id",
                get(operator_get_ticket),
            )
            .route(
                "/operator/support-tickets/:ticket_id/reply",
                post(operator_reply),
            )
            .route(
                "/operator/support-tickets/:ticket_id/state",
                post(operator_state),
            );
    }
    if desk.platform_status {
        r = r
            .route(
                "/operator/platform-incidents",
                post(operator_record_incident),
            )
            .route(
                "/operator/platform-incidents/:incident_id",
                post(operator_update_incident),
            )
            .route("/operator/changelog", post(operator_publish_entry));
    }
    r
}

fn public_cache(mut r: Response) -> Response {
    r.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=60"),
    );
    r
}

fn idem_key(headers: &HeaderMap) -> Option<String> {
    headers
        .get("idempotency-key")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string)
}

/// Runs a console mutation under the caller's `Idempotency-Key` (when given).
async fn idempotent<F, Fut>(
    s: &AppState,
    c: &Caller,
    headers: &HeaderMap,
    scope: String,
    request: &[u8],
    op: F,
) -> ApiResult<Response>
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = ApiResult<(StatusCode, Value)>>,
{
    let scope = format!("{}:{scope}", c.actor_ref());
    let digest = idempotency::digest(&[scope.as_bytes(), request]);
    let key = idem_key(headers);
    let (status, body, replayed) = idempotency::run(
        &s.db,
        &scope,
        key.as_deref(),
        &digest,
        idempotency::keep,
        op,
    )
    .await?;
    let mut r = (status, Json(body)).into_response();
    if replayed {
        r.headers_mut().insert(
            header::HeaderName::from_static("idempotent-replayed"),
            HeaderValue::from_static("true"),
        );
    }
    Ok(r)
}

// ------------------------------------------------------------------------------ console

async fn list_tickets(
    State(s): State<AppState>,
    c: Caller,
    Path(id): Path<Uuid>,
    Query(q): Query<tickets::ListQuery>,
) -> ApiResult<Json<Value>> {
    Ok(Json(tickets::list(&s, &c, id, &q).await?))
}

async fn create_ticket(
    State(s): State<AppState>,
    c: Caller,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    body: axum::body::Bytes,
) -> ApiResult<Response> {
    let parsed: tickets::NewTicket =
        serde_json::from_slice(&body).map_err(|_| ApiError(ErrorCode::ValidationError))?;
    let (sr, cr) = (&s, &c);
    idempotent(
        sr,
        cr,
        &headers,
        format!("{id}:support-ticket.create"),
        &body,
        move || async move {
            Ok((
                StatusCode::CREATED,
                tickets::create(sr, cr, id, parsed).await?,
            ))
        },
    )
    .await
}

async fn get_ticket(
    State(s): State<AppState>,
    c: Caller,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<Value>> {
    Ok(Json(tickets::get(&s, &c, id).await?))
}

async fn post_message(
    State(s): State<AppState>,
    c: Caller,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    body: axum::body::Bytes,
) -> ApiResult<Response> {
    let parsed: tickets::NewMessage =
        serde_json::from_slice(&body).map_err(|_| ApiError(ErrorCode::ValidationError))?;
    let (sr, cr) = (&s, &c);
    idempotent(
        sr,
        cr,
        &headers,
        format!("{id}:support-ticket.message"),
        &body,
        move || async move {
            Ok((
                StatusCode::CREATED,
                tickets::post_message(sr, cr, id, parsed).await?,
            ))
        },
    )
    .await
}

async fn close_ticket(
    State(s): State<AppState>,
    c: Caller,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<Value>> {
    Ok(Json(tickets::close(&s, &c, id).await?))
}

// ------------------------------------------------------------------------------ anonymous

async fn platform_status(State(s): State<AppState>) -> ApiResult<Response> {
    Ok(public_cache(
        Json(status::platform_status(&s.db).await?).into_response(),
    ))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CursorQuery {
    #[serde(default)]
    cursor: Option<String>,
}

async fn changelog(State(s): State<AppState>, Query(q): Query<CursorQuery>) -> ApiResult<Response> {
    Ok(public_cache(
        Json(status::changelog(&s.db, q.cursor).await?).into_response(),
    ))
}

// ------------------------------------------------------------------------------ operator

/// The named operator (console `x-cf-operator`, or the bridge's verified `hq:<staff>`)
/// and the request context, after the `developer-platform.administer` check.
fn operator_of(
    caller: &InternalCaller,
    headers: &HeaderMap,
) -> ApiResult<(String, RequestContext)> {
    caller.require_permission(InternalPermission::DeveloperPlatformAdminister)?;
    let name = match caller.bridge_operator() {
        Some(a) => a.operator.as_str().to_string(),
        None => headers
            .get("x-cf-operator")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|v| operator::valid_operator(v))
            .ok_or(ApiError(ErrorCode::OperatorRequired))?
            .to_string(),
    };
    let ctx = current_context().ok_or(ApiError(ErrorCode::InternalError))?;
    Ok((name, ctx))
}

async fn operator_list_tickets(
    State(s): State<AppState>,
    caller: InternalCaller,
    headers: HeaderMap,
    Query(q): Query<tickets::ListQuery>,
) -> ApiResult<Json<Value>> {
    operator_of(&caller, &headers)?;
    Ok(Json(tickets::operator_list(&s, &q).await?))
}

async fn operator_get_ticket(
    State(s): State<AppState>,
    caller: InternalCaller,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<Value>> {
    operator_of(&caller, &headers)?;
    Ok(Json(tickets::operator_get(&s, id).await?))
}

async fn operator_reply(
    State(s): State<AppState>,
    caller: InternalCaller,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Json(body): Json<tickets::Reply>,
) -> ApiResult<Json<Value>> {
    let (op, ctx) = operator_of(&caller, &headers)?;
    // R2: from the admin bridge, the key and the ticket version are required.
    let bridge = BridgeCommand::required(
        &caller,
        &headers,
        body.expected_version,
        false,
        Expect::Version,
    )?;
    Ok(Json(
        tickets::operator_reply(&s, &op, &ctx, id, body, Some(&bridge)).await?,
    ))
}

async fn operator_state(
    State(s): State<AppState>,
    caller: InternalCaller,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Json(body): Json<tickets::StateChange>,
) -> ApiResult<Json<Value>> {
    let (op, ctx) = operator_of(&caller, &headers)?;
    let bridge = BridgeCommand::required(
        &caller,
        &headers,
        body.expected_version,
        false,
        Expect::Version,
    )?;
    Ok(Json(
        tickets::operator_state(&s, &op, &ctx, id, body, Some(&bridge)).await?,
    ))
}

async fn operator_record_incident(
    State(s): State<AppState>,
    caller: InternalCaller,
    headers: HeaderMap,
    Json(body): Json<status::NewIncident>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let (op, ctx) = operator_of(&caller, &headers)?;
    // R2: the incident does not exist yet (no expectedVersion from the bridge).
    let bridge = BridgeCommand::required(
        &caller,
        &headers,
        body.expected_version,
        false,
        Expect::Nothing,
    )?;
    let (created, v) = status::operator_record_incident(&s, &op, &ctx, body, Some(&bridge)).await?;
    Ok((
        if created {
            StatusCode::CREATED
        } else {
            StatusCode::OK
        },
        Json(v),
    ))
}

async fn operator_update_incident(
    State(s): State<AppState>,
    caller: InternalCaller,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Json(body): Json<status::IncidentUpdate>,
) -> ApiResult<Json<Value>> {
    let (op, ctx) = operator_of(&caller, &headers)?;
    let bridge = BridgeCommand::required(
        &caller,
        &headers,
        body.expected_version,
        false,
        Expect::Version,
    )?;
    Ok(Json(
        status::operator_update_incident(&s, &op, &ctx, id, body, Some(&bridge)).await?,
    ))
}

async fn operator_publish_entry(
    State(s): State<AppState>,
    caller: InternalCaller,
    headers: HeaderMap,
    Json(body): Json<status::NewEntry>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let (op, ctx) = operator_of(&caller, &headers)?;
    // R2: entries are immutable (unversioned: no expectedVersion).
    let bridge = BridgeCommand::required(&caller, &headers, None, false, Expect::Nothing)?;
    let (created, v) = status::operator_publish_entry(&s, &op, &ctx, body, Some(&bridge)).await?;
    Ok((
        if created {
            StatusCode::CREATED
        } else {
            StatusCode::OK
        },
        Json(v),
    ))
}
