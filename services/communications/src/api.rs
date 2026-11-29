use crate::{
    auth,
    error::{Error, Result},
    model::*,
    store::{self, execute},
    State,
};
use axum::{
    extract::{DefaultBodyLimit, State as HttpState},
    http::{HeaderValue, StatusCode},
    middleware::{from_fn_with_state, map_response},
    response::{IntoResponse, Response},
    routing::{get, post},
    Extension, Json, Router,
};
use cf_service_auth::InternalServiceContext;
use serde_json::{json, Value};
use std::sync::atomic::Ordering;
use uuid::Uuid;

pub fn app(state: State) -> Router {
    let internal = Router::new()
        .route("/internal/v1/communications/dispatch", post(dispatch))
        .route(
            "/internal/v1/communications/organization-invitations/resolve",
            post(resolve_organization_invitee),
        )
        .route(
            "/internal/v1/communications/contacts/names",
            post(contact_names),
        )
        .route(
            "/internal/v1/communications/contacts/eligible",
            post(eligible_contacts),
        )
        .route(
            "/internal/v1/communications/policy/check",
            post(policy_check),
        )
        .route(
            "/internal/v1/communications/principals/resolve",
            post(resolve_principal),
        )
        .route(
            "/internal/v1/communications/notification-preferences/resolve",
            post(crate::preferences::resolve),
        )
        // N10 copy + catch-up (contract `communications/notification-owner/v1`, Notification
        // Service only).
        .route(
            "/internal/v1/communications/notification-preferences/export",
            post(crate::preference_authority::export),
        )
        .route(
            "/internal/v1/communications/notification-preferences/changes",
            post(crate::preference_authority::changes),
        )
        // X4 (contract `communications/notification-owner/v1`, Notification Service only).
        .route(
            "/internal/v1/communications/restrictions/check",
            post(crate::restrictions::check),
        )
        .route(
            "/internal/v1/communications/account-events",
            post(crate::events::account_event),
        )
        // S2: account deletion and the account's data download (Meeting Service only).
        .route(
            "/internal/v1/communications/account-erasure",
            post(crate::privacy::erase),
        )
        .route(
            "/internal/v1/communications/account-export",
            post(crate::privacy::export),
        )
        .route(
            "/internal/v1/communications/block-events",
            post(crate::events::block_event),
        )
        .route(
            "/internal/v1/communications/backfill",
            post(crate::events::backfill),
        )
        .route(
            "/internal/v1/communications/replay",
            post(crate::events::replay),
        )
        .route("/internal/v1/communications/metrics", get(metrics))
        .route(
            "/internal/v1/communications/events/:family",
            post(crate::internal::owner_event),
        )
        .route(
            "/internal/v1/communications/readiness",
            get(crate::internal::readiness),
        )
        .route(
            "/internal/v1/communications/reconciliation/range",
            post(crate::internal::reconcile),
        )
        .route(
            "/internal/v1/communications/admin/metrics",
            get(crate::internal::admin_metrics),
        )
        .route(
            "/internal/v1/communications/admin/suspend",
            post(crate::internal::suspend),
        )
        .route(
            "/internal/v1/communications/admin/reports/list",
            post(crate::internal::list_reports),
        )
        .route(
            "/internal/v1/communications/admin/reports/review",
            post(crate::internal::review_report),
        )
        .route(
            "/internal/v1/communications/operator/profiles/:cf_meet_id",
            get(crate::operator::profile),
        )
        .route(
            "/internal/v1/communications/operator/reports",
            get(crate::operator::reports),
        )
        .route(
            "/internal/v1/communications/operator/holds",
            get(crate::operator::holds),
        )
        .route(
            "/internal/v1/communications/operator/audit",
            get(crate::operator::audit),
        )
        .route(
            "/internal/v1/communications/operator/metrics",
            get(crate::operator::metrics),
        )
        // ADR 0068 A4: the admin bridge's operator commands and their settlement record.
        .route(
            "/internal/v1/communications/operator/profiles/:cf_meet_id/suspend",
            post(crate::operator_commands::suspend_profile),
        )
        .route(
            "/internal/v1/communications/operator/profiles/:cf_meet_id/restore",
            post(crate::operator_commands::restore_profile),
        )
        .route(
            "/internal/v1/communications/operator/reports/:report_id/review",
            post(crate::operator_commands::review_report),
        )
        .route(
            "/internal/v1/communications/operator/backfill",
            post(crate::operator_commands::run_backfill),
        )
        .route(
            "/internal/v1/communications/operator/replay",
            post(crate::operator_commands::replay_event),
        )
        .route(
            "/internal/v1/operator/operations/:idempotency_key",
            get(crate::operator_commands::operation_record),
        )
        .route(
            "/internal/v1/communications/verification/callback",
            post(crate::internal::phone_deferred),
        )
        .route(
            "/internal/v1/communications/admin/phone-recovery",
            post(crate::internal::phone_deferred),
        )
        .fallback(|| async { Error::NotFound })
        .layer(from_fn_with_state(state.clone(), auth::middleware));
    Router::new()
        .route(
            "/health",
            get(|| async { Json(json!({"status":"ok","service":"communications"})) }),
        )
        .route("/ready", get(ready))
        .merge(internal)
        .layer(map_response(normalize_rejection))
        .layer(DefaultBodyLimit::max(16 * 1024))
        .with_state(state)
}
#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ResolvePrincipal {
    actor_principal_id: Uuid,
    cf_meet_id: String,
    #[serde(default)]
    purpose: Option<cf_communications_policy::Action>,
}
#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ResolveOrganizationInvitee {
    account: VerifiedAccount,
    cf_meet_id: String,
}
/// Organization invitation by CF Meet ID (Meeting Service only): translates a CF Meet ID
/// into the owning account for an invitation the Meeting Service creates on the
/// inviter's behalf. Exactly the consumer-discovery rules apply to the inviter
/// (discoverable public id, visible profile, no block in either direction, active
/// account, the discovery attempt budget); anything else is the same `404 NOT_FOUND` as
/// an unknown id, so the route never confirms more than discovery would. The account
/// reference is never relayed to clients: the Meeting Service uses it to address the
/// invitation and answers the inviter with a masked identity only.
async fn resolve_organization_invitee(
    HttpState(s): HttpState<State>,
    Extension(ctx): Extension<InternalServiceContext>,
    Json(input): Json<ResolveOrganizationInvitee>,
) -> Result<Json<Value>> {
    if ctx.authenticated_service() != &cf_service_auth::ServiceId::meeting_service() {
        return Err(Error::Forbidden);
    }
    s.metrics.requests.fetch_add(1, Ordering::Relaxed);
    let scope = auth::delegated(&ctx)?;
    let actor = s.ensure_profile(&scope, &input.account).await?;
    s.limit_attempt(&actor, "discovery.resolve", 120).await?;
    let target = s
        .store
        .by_public_id(&s.store.db, actor.scope(), input.cf_meet_id.trim())
        .await?;
    if let Err(e) = s.visible_profile(&scope, &actor, &target, false).await {
        s.metrics.denied.fetch_add(1, Ordering::Relaxed);
        return Err(match e {
            e @ (Error::Unavailable | Error::Database(_)) => e,
            _ => Error::NotFound,
        });
    }
    let mut r = json!({"schemaVersion":1,"accountReference":target.account_reference,
        "displayName":target.display_name});
    if actor.id == target.id {
        r["self"] = json!(true);
    }
    Ok(Json(r))
}
#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ContactNames {
    account: VerifiedAccount,
    principal_ids: Vec<Uuid>,
}
/// At most this many principals per lookup (the Meeting Service names lookup bound).
pub const MAX_CONTACT_NAMES: usize = 256;
/// Display names of the caller's CONNECTED contacts among `principalIds` (Meeting Service only).
///
/// The CF Meet client names the other party of a personal call or conversation from the
/// principal ids those owners return. Only contacts the caller is connected with are named,
/// with the name the Hub contact list shows (`displayName`, plus the caller's private `alias`
/// when set); a pending, revoked or blocked (either direction) relationship, the caller itself
/// and any unknown id are left out without an error, so the answer never reveals more than the
/// caller's own contact list. Principal ids are never added to Hub responses.
async fn contact_names(
    HttpState(s): HttpState<State>,
    Extension(ctx): Extension<InternalServiceContext>,
    Json(input): Json<ContactNames>,
) -> Result<Json<Value>> {
    if ctx.authenticated_service() != &cf_service_auth::ServiceId::meeting_service() {
        return Err(Error::Forbidden);
    }
    if input.principal_ids.len() > MAX_CONTACT_NAMES {
        return Err(Error::Validation);
    }
    s.metrics.requests.fetch_add(1, Ordering::Relaxed);
    let scope = auth::delegated(&ctx)?;
    let actor = s.ensure_profile(&scope, &input.account).await?;
    if input.principal_ids.is_empty() {
        return Ok(Json(json!({"schemaVersion":1,"principals":[]})));
    }
    let principals: Vec<Value> = store::rows(
        &s.store.db,
        "SELECT jsonb_build_object('principalId',o.principal_id,'displayName',o.display_name,'alias',a.alias) doc \
           FROM communication_contact_aliases a \
           JOIN communication_connections c ON c.id=a.connection_id AND c.state='CONNECTED' \
           JOIN communication_profiles o ON o.id=CASE WHEN c.left_profile_id=$1 THEN c.right_profile_id ELSE c.left_profile_id END \
          WHERE a.owner_profile_id=$1 AND (c.left_profile_id=$1 OR c.right_profile_id=$1) \
            AND o.tenant_id=$3 AND o.application_id=$4 AND o.environment_id=$5 AND o.principal_id IN (SELECT jsonb_array_elements_text($2::jsonb)::uuid) \
            AND NOT EXISTS (SELECT 1 FROM communication_block_bridge b WHERE b.active \
                AND ((b.blocker_profile_id=$1 AND b.blocked_profile_id=o.id) OR (b.blocker_profile_id=o.id AND b.blocked_profile_id=$1))) \
          ORDER BY o.principal_id",
        vec![
            actor.id.into(),
            json!(input.principal_ids).into(),
            actor.tenant_id.into(),
            actor.application_id.into(),
            actor.environment_id.into(),
        ],
    )
    .await?;
    let principals: Vec<Value> = principals
        .into_iter()
        .map(|mut v| {
            if v["alias"].is_null() {
                v.as_object_mut().map(|o| o.remove("alias"));
            }
            v
        })
        .collect();
    Ok(Json(json!({"schemaVersion":1,"principals":principals})))
}
#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct EligibleContacts {
    actor_principal_id: Uuid,
    #[serde(default)]
    principal_ids: Option<Vec<Uuid>>,
}
/// At most this many principals per filtered eligibility lookup.
pub const MAX_ELIGIBLE_FILTER: usize = 256;
/// At most this many contacts per unfiltered eligibility answer.
pub const MAX_ELIGIBLE_CONTACTS: i64 = 5000;
/// Mutual, unblocked contacts of the actor (Messaging only, status audiences).
///
/// A contact is eligible only while the pair's connection is CONNECTED, BOTH people hold
/// the contact in their own contact list, both profiles are ACTIVE and no block is active
/// in either direction (any source: Communications, Calling or Messaging). One-way
/// requests, shared groups, organizations, exchanged messages or a known CF Meet ID never
/// count. `eligibleSince` is the latest of the connection time and the last block change of
/// the pair: the owner (Messaging) never shows a status published before it, so removing
/// and re-adding a contact, or blocking and unblocking, never restores access to older
/// statuses. With `principalIds` only those principals are considered; the actor itself
/// and unknown ids are left out without an error. `avatarReference` (1.13.0) is the
/// contact's profile photo as the actor's own contact list shows it (the Account profile's
/// `https://` avatar address, or null), so status screens show photos, not only initials.
async fn eligible_contacts(
    HttpState(s): HttpState<State>,
    Extension(ctx): Extension<InternalServiceContext>,
    Json(input): Json<EligibleContacts>,
) -> Result<Json<Value>> {
    if ctx.authenticated_service() != &cf_service_auth::ServiceId::messaging() {
        return Err(Error::Forbidden);
    }
    if input
        .principal_ids
        .as_ref()
        .is_some_and(|p| p.len() > MAX_ELIGIBLE_FILTER)
    {
        return Err(Error::Validation);
    }
    s.metrics.requests.fetch_add(1, Ordering::Relaxed);
    let scope = auth::delegated(&ctx)?;
    auth::validate_scope(&s, &scope).await?;
    let sc = cf_communications_policy::Scope::of(&scope);
    let actor = match s
        .store
        .principal(&s.store.db, sc, input.actor_principal_id)
        .await
    {
        Ok(p) => p,
        Err(Error::NotFound) => return Ok(Json(json!({"schemaVersion":1,"contacts":[]}))),
        Err(e) => return Err(e),
    };
    if actor.activation_state != Activation::Active
        || input.principal_ids.as_ref().is_some_and(|p| p.is_empty())
    {
        return Ok(Json(json!({"schemaVersion":1,"contacts":[]})));
    }
    let contacts: Vec<Value> = store::rows(
        &s.store.db,
        "SELECT jsonb_build_object('principalId',o.principal_id,'avatarReference',o.avatar_reference,'eligibleSince',greatest(c.connected_at,             (SELECT max(b.updated_at) FROM communication_block_bridge b               WHERE (b.blocker_profile_id=$1 AND b.blocked_profile_id=o.id) OR (b.blocker_profile_id=o.id AND b.blocked_profile_id=$1)))) doc            FROM communication_connections c            JOIN communication_profiles o ON o.id=CASE WHEN c.left_profile_id=$1 THEN c.right_profile_id ELSE c.left_profile_id END           WHERE (c.left_profile_id=$1 OR c.right_profile_id=$1) AND c.state='CONNECTED' AND c.connected_at IS NOT NULL             AND o.tenant_id=$2 AND o.application_id=$3 AND o.environment_id=$4 AND o.activation_state='ACTIVE'             AND EXISTS (SELECT 1 FROM communication_contact_aliases a WHERE a.connection_id=c.id AND a.owner_profile_id=$1)             AND EXISTS (SELECT 1 FROM communication_contact_aliases a WHERE a.connection_id=c.id AND a.owner_profile_id=o.id)             AND NOT EXISTS (SELECT 1 FROM communication_block_bridge b WHERE b.active                 AND ((b.blocker_profile_id=$1 AND b.blocked_profile_id=o.id) OR (b.blocker_profile_id=o.id AND b.blocked_profile_id=$1)))             AND ($5::jsonb IS NULL OR o.principal_id IN (SELECT jsonb_array_elements_text($5::jsonb)::uuid))           ORDER BY o.principal_id LIMIT $6",
        vec![
            actor.id.into(),
            sc.tenant_id.into(),
            sc.application_id.into(),
            sc.environment_id.into(),
            input.principal_ids.map(|p| json!(p)).into(),
            MAX_ELIGIBLE_CONTACTS.into(),
        ],
    )
    .await?;
    Ok(Json(json!({"schemaVersion":1,"contacts":contacts})))
}
/// A private translation for authoritative owners; consumer discovery never exposes it.
async fn resolve_principal(
    HttpState(s): HttpState<State>,
    Extension(ctx): Extension<InternalServiceContext>,
    Json(input): Json<ResolvePrincipal>,
) -> Result<Json<Value>> {
    let scope = auth::delegated(&ctx)?;
    auth::validate_scope(&s, &scope).await?;
    let target = s
        .store
        .by_public_id(
            &s.store.db,
            cf_communications_policy::Scope::of(&scope),
            &input.cf_meet_id,
        )
        .await?;
    use cf_communications_policy::Action;
    let action = match (ctx.authenticated_service(), input.purpose) {
        (caller, None | Some(Action::DirectCall))
            if caller == &cf_service_auth::ServiceId::calling() =>
        {
            Action::DirectCall
        }
        (caller, None | Some(Action::DirectConversation))
            if caller == &cf_service_auth::ServiceId::messaging() =>
        {
            Action::DirectConversation
        }
        (caller, Some(Action::GroupInvitation))
            if caller == &cf_service_auth::ServiceId::messaging() =>
        {
            Action::GroupInvitation
        }
        _ => return Err(Error::Forbidden),
    };
    let decision = s
        .check_policy(
            &scope,
            &cf_communications_policy::PolicyCheck {
                action,
                actor_principal_id: input.actor_principal_id,
                target_principal_id: target.principal_id,
                credential_issued_at: None,
                credential_principal_id: None,
                conversation_id: None,
                mentioned: None,
            },
        )
        .await?;
    if !decision.allowed {
        return Err(Error::NotFound);
    }
    Ok(Json(
        json!({"schemaVersion":1,"principalId":target.principal_id,"kind":"NATIVE_CF_USER","policyVersion":decision.policy_version}),
    ))
}
async fn normalize_rejection(response: Response) -> Response {
    if !response.status().is_success()
        && !response
            .headers()
            .get("content-type")
            .is_some_and(|h| h.as_bytes().starts_with(b"application/json"))
    {
        return match response.status().as_u16() {
            401 => Error::Authentication,
            403 => Error::Forbidden,
            404 => Error::NotFound,
            500..=599 => Error::Unavailable,
            _ => Error::Validation,
        }
        .into_response();
    }
    response
}
async fn ready(HttpState(s): HttpState<State>) -> impl IntoResponse {
    let ready = communications_migration::ready(&s.store.db)
        .await
        .unwrap_or(false);
    (
        if ready {
            StatusCode::OK
        } else {
            StatusCode::SERVICE_UNAVAILABLE
        },
        Json(
            json!({"status":if ready {"ready"} else {"not_ready"},"service":"communications","databaseMigrationsCurrent":ready,"sendPolicyProtocol":1,"sendPolicySynchronous":s.config.synchronous_policy_events,"sendPolicyGeneration":s.config.send_policy_generation}),
        ),
    )
}
async fn metrics(HttpState(s): HttpState<State>) -> Json<Value> {
    Json(s.metrics.snapshot())
}
async fn policy_check(
    HttpState(s): HttpState<State>,
    Extension(ctx): Extension<InternalServiceContext>,
    Json(check): Json<cf_communications_policy::PolicyCheck>,
) -> Result<Json<cf_communications_policy::Decision>> {
    if matches!(
        check.action,
        cf_communications_policy::Action::MessageNotification
            | cf_communications_policy::Action::GroupNotification
    ) && ctx.authenticated_service() != &cf_service_auth::ServiceId::messaging()
    {
        return Err(Error::Forbidden);
    }
    s.metrics.requests.fetch_add(1, Ordering::Relaxed);
    let result = s.check_policy(&auth::delegated(&ctx)?, &check).await?;
    if !result.allowed {
        s.metrics.denied.fetch_add(1, Ordering::Relaxed);
    }
    Ok(Json(result))
}
async fn dispatch(
    HttpState(s): HttpState<State>,
    Extension(ctx): Extension<InternalServiceContext>,
    Json(request): Json<Dispatch>,
) -> Result<Response> {
    s.metrics.requests.fetch_add(1, Ordering::Relaxed);
    let scope = auth::delegated(&ctx)?;
    let profile = s.ensure_profile(&scope, &request.account).await?;
    let result = dispatch_inner(&s, &scope, &profile, request).await;
    match result {
        Ok(value) => {
            s.flush_scope_policy(&scope).await?;
            let mut r = Json(value).into_response();
            r.headers_mut()
                .insert("cache-control", HeaderValue::from_static("no-store"));
            Ok(r)
        }
        Err(e) => {
            s.metrics.denied.fetch_add(1, Ordering::Relaxed);
            Err(e)
        }
    }
}
pub(crate) fn body(request: &Dispatch) -> Value {
    request.body.clone().unwrap_or_else(|| json!({}))
}
pub(crate) fn key(request: &Dispatch) -> Result<Uuid> {
    request.idempotency_key.ok_or(Error::Validation)
}
/// The Account session reference Account attached (Section 14); malformed is refused.
pub(crate) fn session_ref(request: &Dispatch) -> Result<Option<String>> {
    match request.account.account_session_ref.as_deref() {
        None => Ok(None),
        Some(r) if cf_communications_policy::valid_account_session_ref(r) => Ok(Some(r.to_owned())),
        Some(_) => Err(Error::Validation),
    }
}
pub(crate) fn id(value: &str) -> Result<Uuid> {
    Uuid::parse_str(value).map_err(|_| Error::NotFound)
}
/// Media pages use the owner's opaque cursor, not a Hub UUID.
fn media_page(request: &Dispatch) -> Result<(i64, Option<String>)> {
    if request
        .query
        .keys()
        .any(|k| !matches!(k.as_str(), "limit" | "cursor"))
    {
        return Err(Error::Validation);
    }
    let limit = request
        .query
        .get("limit")
        .map(|v| v.parse::<i64>())
        .transpose()
        .map_err(|_| Error::Validation)?
        .unwrap_or(30);
    if !(1..=100).contains(&limit) {
        return Err(Error::Validation);
    }
    let cursor = request.query.get("cursor").cloned();
    if cursor
        .as_deref()
        .is_some_and(|c| c.is_empty() || c.len() > 256 || !c.bytes().all(|b| b.is_ascii_graphic()))
    {
        return Err(Error::Validation);
    }
    Ok((limit, cursor))
}
pub(crate) fn page(request: &Dispatch) -> Result<(i64, Uuid)> {
    if request
        .query
        .keys()
        .any(|k| !matches!(k.as_str(), "limit" | "cursor"))
    {
        return Err(Error::Validation);
    }
    let limit = request
        .query
        .get("limit")
        .map(|v| v.parse::<i64>())
        .transpose()
        .map_err(|_| Error::Validation)?
        .unwrap_or(30);
    if !(1..=100).contains(&limit) {
        return Err(Error::Validation);
    }
    let cursor = request
        .query
        .get("cursor")
        .map(|v| Uuid::parse_str(v))
        .transpose()
        .map_err(|_| Error::Validation)?
        .unwrap_or(Uuid::nil());
    Ok((limit, cursor))
}
async fn dispatch_inner(
    s: &State,
    scope: &cf_service_auth::DelegatedPlatformContext,
    p: &Profile,
    r: Dispatch,
) -> Result<Value> {
    if r.path.len() > 180
        || r.path.contains(['%', '?', '#', '\\'])
        || r.path.split('/').any(|s| s == ".." || s == ".")
    {
        return Err(Error::Validation);
    }
    let parts: Vec<&str> = r.path.trim_matches('/').split('/').collect();
    let method = r.method.as_str();
    match (method, parts.as_slice()) {
        ("GET", ["me"]) => s.me(p).await,
        ("PATCH", ["me"]) => s.patch_me(p, body(&r), key(&r)?).await,
        ("GET", ["activation"]) => Ok(
            json!({"schemaVersion":1,"state":p.activation_state,"version":p.version,"phoneVerificationRequired":false}),
        ),
        ("GET", ["me", "capabilities"]) => Ok(s.capabilities(scope, p).await),
        ("GET", ["me", "public-id"]) => Ok(
            json!({"schemaVersion":1,"cfMeetId":s.store.current_public_id(&s.store.db,p.id).await?,"version":p.version}),
        ),
        ("POST", ["me", "public-id", "rotate"]) => {
            s.rotate_public_id(p, &r.account, body(&r), key(&r)?).await
        }
        ("GET", ["me", "privacy"]) => s.get_privacy(p).await,
        ("PUT", ["me", "privacy"]) => s.set_privacy(p, body(&r), key(&r)?).await,
        ("GET", ["me", "qr"]) => {
            s.create_invite(
                p,
                json!({"purpose":"CONNECT","expiresInSeconds":600,"maxUses":1}),
                key(&r)?,
                true,
            )
            .await
        }
        ("POST", ["invites"]) => s.create_invite(p, body(&r), key(&r)?, false).await,
        ("GET", ["invites"]) => {
            let (n, c) = page(&r)?;
            s.list_invites(p, n, c).await
        }
        ("DELETE", ["invites", invite]) => s.revoke_invite(p, id(invite)?, key(&r)?).await,
        ("POST", ["discovery", "invites", "resolve"]) => {
            s.resolve_invite(scope, p, body(&r), key(&r)?).await
        }
        ("POST", ["discovery", "public-id", "resolve"]) => {
            #[derive(serde::Deserialize)]
            #[serde(rename_all = "camelCase", deny_unknown_fields)]
            struct Resolve {
                cf_meet_id: String,
            }
            let resolve: Resolve =
                serde_json::from_value(body(&r)).map_err(|_| Error::Validation)?;
            s.limit_attempt(p, "discovery.resolve", 120).await?;
            let target = s
                .store
                .by_public_id(&s.store.db, p.scope(), &resolve.cf_meet_id)
                .await?;
            s.visible_profile(scope, p, &target, false).await
        }
        ("POST", ["discovery", "email", "resolve"]) => s.resolve_email(scope, p, body(&r)).await,
        ("POST", ["discovery", "phone", "resolve"]) => s.resolve_phone(scope, p, body(&r)).await,
        ("GET", ["profiles", public_id]) => {
            s.limit_attempt(p, "discovery.resolve", 120).await?;
            let target = s
                .store
                .by_public_id(&s.store.db, p.scope(), public_id)
                .await?;
            s.visible_profile(scope, p, &target, false).await
        }
        ("POST", ["profiles", public_id, "reports"]) => {
            report(s, p, public_id, body(&r), key(&r)?).await
        }
        ("PUT", ["profiles", public_id, "block"])
        | ("DELETE", ["profiles", public_id, "block"]) => {
            let target = s
                .store
                .by_public_id(&s.store.db, p.scope(), public_id)
                .await?;
            s.set_block(p, &target, method == "PUT", key(&r)?).await
        }
        ("GET", ["blocks"]) => {
            let (limit, cursor) = page(&r)?;
            let values:Vec<Value>=store::rows(&s.store.db,"SELECT jsonb_build_object('cfMeetId',i.public_id,'profileId',b.blocked_profile_id) doc FROM communication_block_bridge b JOIN communication_public_ids i ON i.profile_id=b.blocked_profile_id AND i.current WHERE b.blocker_profile_id=$1 AND b.source='COMMUNICATIONS' AND b.active AND b.blocked_profile_id>$2 ORDER BY b.blocked_profile_id LIMIT $3",vec![p.id.into(),cursor.into(),(limit+1).into()]).await?;
            let more = values.len() > limit as usize;
            let mut data = Vec::new();
            let mut last = None;
            for v in values.into_iter().take(limit as usize) {
                last = v["profileId"].as_str().map(str::to_owned);
                data.push(json!({"cfMeetId":v["cfMeetId"],"blocked":true}));
            }
            Ok(json!({"schemaVersion":1,"data":data,"nextCursor":if more {last} else {None}}))
        }
        // ---- Sections 9-23 (unified Communications) ----
        ("GET", ["bootstrap"]) => s.bootstrap(scope, p).await,
        ("GET", ["inbox"]) => {
            let (n, c) = page(&r)?;
            s.inbox(scope, p, n, c).await
        }
        ("GET", ["activity"]) => s.activity(scope, p, &r.query).await,
        ("GET", ["sync"]) => s.changes(p, &r.query, false).await,
        ("GET", ["events"]) => s.changes(p, &r.query, true).await,
        ("GET", ["calls", "history"]) => s.call_history(scope, p, &r.query).await,
        ("GET", ["calls", call, "context"]) => s.call_context(scope, p, id(call)?).await,
        ("POST", ["calls", call, "participants"]) => {
            s.add_contacts_to_call(scope, p, id(call)?, body(&r)).await
        }
        ("POST", ["contacts", contact, "calls"]) => {
            s.call_contact(scope, p, id(contact)?, body(&r)).await
        }
        ("GET", ["contacts", "favorites"]) => s.list_favorites(p).await,
        ("PUT", ["contacts", contact, "favorite"]) => {
            s.set_favorite(p, id(contact)?, true, body(&r), key(&r)?)
                .await
        }
        ("DELETE", ["contacts", contact, "favorite"]) => {
            s.set_favorite(p, id(contact)?, false, body(&r), key(&r)?)
                .await
        }
        ("GET", ["contact-lists"]) => s.list_lists(p).await,
        ("POST", ["contact-lists"]) => s.create_list(p, body(&r), key(&r)?).await,
        ("GET", ["contact-lists", list]) => {
            let (n, c) = page(&r)?;
            s.get_list(p, id(list)?, n, c).await
        }
        ("PATCH", ["contact-lists", list]) => s.patch_list(p, id(list)?, body(&r), key(&r)?).await,
        ("DELETE", ["contact-lists", list]) => {
            s.delete_list(p, id(list)?, body(&r), key(&r)?).await
        }
        ("PUT", ["contact-lists", list, "members", contact]) => {
            s.set_list_member(p, id(list)?, id(contact)?, true, key(&r)?)
                .await
        }
        ("DELETE", ["contact-lists", list, "members", contact]) => {
            s.set_list_member(p, id(list)?, id(contact)?, false, key(&r)?)
                .await
        }
        ("GET", ["conversations", conversation, "timeline"]) => {
            s.timeline(scope, p, id(conversation)?, &r.query).await
        }
        ("GET", ["conversations", conversation, "context"]) => {
            s.conversation_context(scope, p, id(conversation)?).await
        }
        ("POST", ["conversations", conversation, "calls"]) => {
            s.call_conversation(scope, p, id(conversation)?, body(&r))
                .await
        }
        ("GET", ["conversations", conversation, "media"]) => {
            let (limit, cursor) = media_page(&r)?;
            s.conversation_media(scope, p, id(conversation)?, limit, cursor)
                .await
        }
        ("GET", ["conversations", conversation, "preferences"]) => {
            s.get_conversation_preferences(scope, p, id(conversation)?)
                .await
        }
        ("PUT", ["conversations", conversation, "preferences"]) => {
            s.put_conversation_preferences(scope, p, id(conversation)?, body(&r), key(&r)?)
                .await
        }
        ("POST", ["conversations", conversation, "clear-for-me"]) => {
            s.clear_for_me(scope, p, id(conversation)?, body(&r), key(&r)?)
                .await
        }
        ("GET", ["conversations", conversation, "shared-groups"]) => {
            s.conversation_shared_groups(scope, p, id(conversation)?)
                .await
        }
        ("POST", ["conversations", conversation, "meetings", "instant"]) => {
            s.instant_meeting(scope, p, id(conversation)?, body(&r))
                .await
        }
        ("POST", ["conversations", conversation, "meetings", "share"]) => {
            s.share_meeting(scope, p, id(conversation)?, body(&r)).await
        }
        ("GET", ["conversations", conversation, "meetings"]) => {
            let (n, c) = page(&r)?;
            s.conversation_meetings(scope, p, id(conversation)?, n, c)
                .await
        }
        ("GET", ["saved-messages"]) => {
            let (n, c) = page(&r)?;
            s.list_saved(scope, p, n, c).await
        }
        ("POST", ["saved-messages"]) => s.save_message(scope, p, body(&r), key(&r)?).await,
        ("DELETE", ["saved-messages", saved]) => s.delete_saved(p, id(saved)?, key(&r)?).await,
        ("GET", ["me", "notification-preferences"]) => s.get_notification_preferences(p).await,
        ("PUT", ["me", "notification-preferences"]) => {
            s.put_notification_preferences(p, body(&r), key(&r)?).await
        }
        ("GET", ["me", "storage-summary"]) => s.storage_summary(scope, p).await,
        ("GET", ["me", "notification-delivery-status"]) => s.delivery_status(scope, p).await,
        ("GET", ["me", "recovery-state"]) => s.recovery_state(scope, p).await,
        ("GET", ["devices"]) => {
            s.reconcile_devices(scope, p).await?;
            s.list_devices(p).await
        }
        ("POST", ["devices", "link"]) => {
            s.link_device(scope, p, body(&r), key(&r)?, session_ref(&r)?)
                .await
        }
        ("PUT", ["devices", device, "push"]) => {
            #[derive(serde::Deserialize)]
            #[serde(rename_all = "camelCase", deny_unknown_fields)]
            struct Push {
                registration: Value,
            }
            let push: Push = serde_json::from_value(body(&r)).map_err(|_| Error::Validation)?;
            s.device_push(scope, p, id(device)?, Some(push.registration), key(&r)?)
                .await
        }
        ("DELETE", ["devices", device, "push"]) => {
            s.device_push(scope, p, id(device)?, None, key(&r)?).await
        }
        ("POST", ["devices", device, "revoke"]) => {
            s.revoke_device(scope, p, id(device)?, body(&r), key(&r)?, session_ref(&r)?)
                .await
        }
        ("GET", ["devices", device, "sync-state"]) => {
            s.device_sync_state(p, id(device)?, None).await
        }
        ("PUT", ["devices", device, "sync-state"]) => {
            s.device_sync_state(p, id(device)?, Some((body(&r), key(&r)?)))
                .await
        }
        ("GET", ["contacts"]) => {
            let (n, c) = page(&r)?;
            s.list_contacts(p, n, c).await
        }
        ("GET", ["contacts", contact]) => s.contact_view(p, id(contact)?).await,
        ("PATCH", ["contacts", contact]) => {
            s.patch_contact(p, id(contact)?, body(&r), key(&r)?).await
        }
        ("DELETE", ["contacts", contact]) => s.remove_contact(p, id(contact)?, key(&r)?).await,
        ("GET", ["contacts", contact, "common-groups"]) => {
            s.common_groups(scope, p, id(contact)?).await
        }
        ("POST", ["contact-requests"]) => s.send_request(scope, p, body(&r), key(&r)?).await,
        ("GET", ["contact-requests", direction @ ("incoming" | "outgoing")]) => {
            let (n, c) = page(&r)?;
            s.list_requests(p, *direction == "incoming", n, c).await
        }
        ("POST", ["contact-requests", request, action @ ("accept" | "decline")]) => {
            s.decide_request(scope, p, id(request)?, action, body(&r), key(&r)?)
                .await
        }
        ("DELETE", ["contact-requests", request]) => {
            s.decide_request(scope, p, id(request)?, "cancel", body(&r), key(&r)?)
                .await
        }
        _ => Err(Error::NoRoute),
    }
}
async fn report(s: &State, p: &Profile, cf_id: &str, body: Value, key: Uuid) -> Result<Value> {
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Report {
        reason: String,
    }
    let request: Report = serde_json::from_value(body.clone()).map_err(|_| Error::Validation)?;
    if !matches!(
        request.reason.as_str(),
        "SPAM" | "HARASSMENT" | "IMPERSONATION" | "OTHER"
    ) {
        return Err(Error::Validation);
    }
    s.limit_attempt(p, "profile.report", 5).await?;
    let target = s.store.by_public_id(&s.store.db, p.scope(), cf_id).await?;
    if p.id == target.id {
        return Err(Error::Validation);
    }
    let txn = s.store.begin().await?;
    let bound = json!({"cfMeetId":cf_id,"body":body});
    if let Some(v) = s
        .store
        .idempotency(&txn, p, "profile.report", key, &bound)
        .await?
    {
        txn.commit().await?;
        return Ok(v);
    }
    let id = Uuid::new_v4();
    execute(&txn,"INSERT INTO communication_profile_reports(id,reporter_profile_id,target_profile_id,reason) VALUES($1,$2,$3,$4)",vec![id.into(),p.id.into(),target.id.into(),request.reason.clone().into()]).await?;
    // ADR 0068 A7: the new report, OPEN at version 1, to the admin bridge (when configured).
    crate::admin_events::enqueue_report(s, &txn, id, None, 1).await?;
    s.store
        .audit(
            &txn,
            p,
            "PROFILE_REPORTED",
            Some(id),
            json!({"category":request.reason}),
        )
        .await?;
    let result = json!({"schemaVersion":1,"reportId":id,"received":true});
    s.store
        .finish_idempotency(&txn, p, "profile.report", key, result.clone())
        .await?;
    txn.commit().await?;
    Ok(result)
}
