//! Partner Portal routes (ADR 0075): the anonymous `/v1/partner-auth/*` (sign-in, sign-up,
//! refresh, sign-out) and the partner-session `/v1/partner-account*`. Both are registered
//! only while partner accounts are enabled; otherwise they are 404 like any unknown route.
//! Every answer carries `Cache-Control: no-store` (tokens).

use axum::{
    extract::{DefaultBodyLimit, Path, Query, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    middleware::from_fn,
    response::{IntoResponse, Response},
    routing::{delete, get, post},
    Json, Router,
};
use serde::Deserialize;
use serde_json::Value;
use uuid::Uuid;

use super::{account, auth, mfa, policy, sso, ClientInfo, PartnerAccounts};
use crate::{
    control::Caller,
    domain::context::current_context,
    http::{
        error::{ApiError, ErrorCode},
        middleware::request_context,
        MAX_BODY_BYTES,
    },
    state::AppState,
};

type ApiResult<T> = Result<T, ApiError>;

fn no_store(mut r: Response) -> Response {
    r.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

fn settings(s: &AppState) -> ApiResult<&PartnerAccounts> {
    s.partner.as_ref().ok_or(ApiError(ErrorCode::NotFound))
}

fn correlation() -> Option<String> {
    current_context().map(|c| c.correlation_id.as_str().to_string())
}

/// The anonymous sign-in routes (outside service authentication, like `/v1/oauth/*`).
pub fn anonymous_routes(state: AppState) -> Router {
    if state.partner.is_none() {
        return Router::new();
    }
    Router::new()
        .route("/v1/partner-auth/email-codes", post(request_code))
        .route("/v1/partner-auth/email-codes/verify", post(verify_code))
        .route("/v1/partner-auth/sign-up", post(sign_up))
        .route("/v1/partner-auth/refresh", post(refresh))
        .route("/v1/partner-auth/sign-out", post(sign_out))
        .route("/v1/partner-auth/mfa/verify", post(verify_mfa))
        .route("/v1/partner-auth/sso/start", post(sso_start))
        .route("/v1/partner-auth/sso/complete", post(sso_complete))
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
        .layer(from_fn(request_context))
        .with_state(state)
}

/// The partner-session routes (inside the gateway-caller layer).
pub fn console_routes(enabled: bool) -> Router<AppState> {
    if !enabled {
        return Router::new();
    }
    Router::new()
        .route("/partner-account", get(get_account).patch(update_account))
        .route("/partner-account/sessions", get(list_sessions))
        .route(
            "/partner-account/sessions/revoke-others",
            post(revoke_others),
        )
        .route(
            "/partner-account/sessions/:session_id",
            delete(revoke_session),
        )
        .route("/partner-account/security-events", get(security_events))
        .route("/partner-account/invitations", get(invitations))
        .route(
            "/partner-account/invitations/:invitation_id/accept",
            post(accept_invitation),
        )
        .route(
            "/partner-account/invitations/:invitation_id/decline",
            post(decline_invitation),
        )
        // ADR 0075 P5: two-step sign-in, single sign-on, workspace security policy.
        .route("/partner-account/mfa", get(mfa_status))
        .route(
            "/partner-account/mfa/totp",
            post(mfa_enroll).delete(mfa_disable),
        )
        .route("/partner-account/mfa/totp/confirm", post(mfa_confirm))
        .route(
            "/organizations/:organization_id/sso",
            get(sso_get).put(sso_put),
        )
        .route(
            "/organizations/:organization_id/sso/domains",
            get(sso_domains).post(sso_claim_domain),
        )
        .route(
            "/organizations/:organization_id/sso/domains/:domain/verify",
            post(sso_verify_domain),
        )
        .route(
            "/organizations/:organization_id/sso/domains/:domain",
            delete(sso_delete_domain),
        )
        .route(
            "/organizations/:organization_id/security-policy",
            get(policy_get).put(policy_put),
        )
}

async fn request_code(
    State(s): State<AppState>,
    Json(body): Json<auth::RequestCode>,
) -> ApiResult<Response> {
    let p = settings(&s)?;
    let v = auth::request_code(&s, p, body, correlation().as_deref()).await?;
    Ok(no_store((StatusCode::ACCEPTED, Json(v)).into_response()))
}

async fn verify_code(
    State(s): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<auth::VerifyCode>,
) -> ApiResult<Response> {
    let p = settings(&s)?;
    let client = ClientInfo::from_headers(p, &headers);
    let v = auth::verify_code(&s, p, body, &client, correlation().as_deref()).await?;
    Ok(no_store(Json(v).into_response()))
}

async fn sign_up(
    State(s): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<auth::SignUp>,
) -> ApiResult<Response> {
    let p = settings(&s)?;
    let client = ClientInfo::from_headers(p, &headers);
    let (status, v) = auth::sign_up(&s, p, body, &client, correlation().as_deref()).await?;
    Ok(no_store((status, Json(v)).into_response()))
}

async fn refresh(
    State(s): State<AppState>,
    Json(body): Json<auth::Refresh>,
) -> ApiResult<Response> {
    settings(&s)?;
    let v = auth::refresh(&s, body).await?;
    Ok(no_store(Json(v).into_response()))
}

async fn sign_out(State(s): State<AppState>, headers: HeaderMap) -> ApiResult<Response> {
    settings(&s)?;
    let token = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(str::trim);
    auth::sign_out(&s, token).await?;
    Ok(no_store(StatusCode::NO_CONTENT.into_response()))
}

async fn get_account(State(s): State<AppState>, c: Caller) -> ApiResult<Response> {
    Ok(no_store(Json(account::get(&s, &c).await?).into_response()))
}

async fn update_account(
    State(s): State<AppState>,
    c: Caller,
    Json(body): Json<account::UpdateAccount>,
) -> ApiResult<Response> {
    Ok(no_store(
        Json(account::update(&s, &c, body).await?).into_response(),
    ))
}

async fn list_sessions(State(s): State<AppState>, c: Caller) -> ApiResult<Response> {
    Ok(no_store(
        Json(account::sessions(&s, &c).await?).into_response(),
    ))
}

async fn revoke_session(
    State(s): State<AppState>,
    c: Caller,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    account::revoke_session(&s, &c, id).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn revoke_others(State(s): State<AppState>, c: Caller) -> ApiResult<StatusCode> {
    account::revoke_others(&s, &c).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Debug, Deserialize)]
struct CursorQuery {
    #[serde(default)]
    cursor: Option<String>,
}

async fn security_events(
    State(s): State<AppState>,
    c: Caller,
    Query(q): Query<CursorQuery>,
) -> ApiResult<Json<Value>> {
    Ok(Json(
        account::security_events(&s, &c, q.cursor.as_deref()).await?,
    ))
}

async fn invitations(State(s): State<AppState>, c: Caller) -> ApiResult<Json<Value>> {
    Ok(Json(account::invitations(&s, &c).await?))
}

async fn accept_invitation(
    State(s): State<AppState>,
    c: Caller,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<Value>> {
    Ok(Json(account::accept_invitation(&s, &c, id).await?))
}

async fn decline_invitation(
    State(s): State<AppState>,
    c: Caller,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    account::decline_invitation(&s, &c, id).await?;
    Ok(StatusCode::NO_CONTENT)
}

// ---------------------------------------------------------------- ADR 0075 P5

async fn verify_mfa(
    State(s): State<AppState>,
    Json(body): Json<auth::VerifyMfa>,
) -> ApiResult<Response> {
    let p = settings(&s)?;
    let v = auth::verify_mfa(&s, p, body, correlation().as_deref()).await?;
    Ok(no_store(Json(v).into_response()))
}

async fn sso_start(State(s): State<AppState>, Json(body): Json<sso::Start>) -> ApiResult<Response> {
    let p = settings(&s)?;
    Ok(no_store(
        Json(sso::start(&s, p, body).await?).into_response(),
    ))
}

async fn sso_complete(
    State(s): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<sso::Complete>,
) -> ApiResult<Response> {
    let p = settings(&s)?;
    let client = ClientInfo::from_headers(p, &headers);
    let v = sso::complete(&s, p, body, &client, correlation().as_deref()).await?;
    Ok(no_store(Json(v).into_response()))
}

async fn mfa_status(State(s): State<AppState>, c: Caller) -> ApiResult<Response> {
    Ok(no_store(Json(mfa::status(&s, &c).await?).into_response()))
}

async fn mfa_enroll(State(s): State<AppState>, c: Caller) -> ApiResult<Response> {
    let p = settings(&s)?;
    Ok(no_store(
        Json(mfa::enroll(&s, p, &c).await?).into_response(),
    ))
}

async fn mfa_confirm(
    State(s): State<AppState>,
    c: Caller,
    Json(body): Json<mfa::Code>,
) -> ApiResult<Response> {
    let p = settings(&s)?;
    Ok(no_store(
        Json(mfa::confirm(&s, p, &c, body).await?).into_response(),
    ))
}

async fn mfa_disable(
    State(s): State<AppState>,
    c: Caller,
    Json(body): Json<mfa::Code>,
) -> ApiResult<StatusCode> {
    let p = settings(&s)?;
    mfa::disable(&s, p, &c, body).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn sso_get(
    State(s): State<AppState>,
    c: Caller,
    Path(id): Path<Uuid>,
) -> ApiResult<Response> {
    Ok(no_store(Json(sso::get(&s, &c, id).await?).into_response()))
}

async fn sso_put(
    State(s): State<AppState>,
    c: Caller,
    Path(id): Path<Uuid>,
    Json(body): Json<sso::PutConnection>,
) -> ApiResult<Response> {
    let p = settings(&s)?;
    Ok(no_store(
        Json(sso::put(&s, p, &c, id, body).await?).into_response(),
    ))
}

async fn sso_domains(
    State(s): State<AppState>,
    c: Caller,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<Value>> {
    Ok(Json(sso::list_domains(&s, &c, id).await?))
}

async fn sso_claim_domain(
    State(s): State<AppState>,
    c: Caller,
    Path(id): Path<Uuid>,
    Json(body): Json<sso::ClaimDomain>,
) -> ApiResult<Response> {
    let (created, v) = sso::claim_domain(&s, &c, id, body).await?;
    let status = if created {
        StatusCode::CREATED
    } else {
        StatusCode::OK
    };
    Ok((status, Json(v)).into_response())
}

async fn sso_verify_domain(
    State(s): State<AppState>,
    c: Caller,
    Path((id, domain)): Path<(Uuid, String)>,
) -> ApiResult<Json<Value>> {
    Ok(Json(sso::verify_domain(&s, &c, id, &domain).await?))
}

async fn sso_delete_domain(
    State(s): State<AppState>,
    c: Caller,
    Path((id, domain)): Path<(Uuid, String)>,
) -> ApiResult<StatusCode> {
    sso::delete_domain(&s, &c, id, &domain).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn policy_get(
    State(s): State<AppState>,
    c: Caller,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<Value>> {
    Ok(Json(policy::get(&s, &c, id).await?))
}

async fn policy_put(
    State(s): State<AppState>,
    c: Caller,
    Path(id): Path<Uuid>,
    Json(body): Json<policy::UpdatePolicy>,
) -> ApiResult<Json<Value>> {
    Ok(Json(policy::put(&s, &c, id, body).await?))
}
