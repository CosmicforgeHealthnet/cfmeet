//! Go-live through HQ's verification flow (ADR 0075, P3, contract §7): the go-live
//! application attached to a production-access request, the automated prechecks (a
//! recommendation attached as evidence, never a decision) and the partner emails of
//! HQ's decisions. Decisions themselves are taken only by HQ (admin bridge, two people).

use chrono::{DateTime, Duration, Utc};
use sea_orm::ConnectionTrait;
use serde_json::{json, Value};
use uuid::Uuid;

use super::{
    auth::{country, optional_text, website},
    emails::{self, Email},
};
use crate::{
    control::{authorize, production::Submit, stmt, Caller},
    domain::rbac::Action,
    http::error::{ApiError, ErrorCode},
    state::AppState,
};

/// A validated go-live application.
#[derive(Debug, Clone)]
pub struct Application {
    pub legal_entity_name: String,
    pub registered_address: String,
    pub country: String,
    pub website: Option<String>,
    pub use_case: String,
    pub expected_monthly_active_users: Option<i32>,
    pub prechecks: Value,
}

fn required(v: Option<&str>, max: usize) -> Result<String, ApiError> {
    optional_text(v, max)?.ok_or(ApiError(ErrorCode::ValidationError))
}

/// The application of a submission: `None` when no application field is present; when
/// any is, every required field must be valid and the data processing agreement accepted.
pub async fn application_of(
    state: &AppState,
    project_id: Uuid,
    body: &Submit,
) -> Result<Option<Application>, ApiError> {
    let any = body.legal_entity_name.is_some()
        || body.registered_address.is_some()
        || body.country.is_some()
        || body.use_case.is_some()
        || body.data_processing_agreement_accepted.is_some();
    if !any {
        return Ok(None);
    }
    if body.data_processing_agreement_accepted != Some(true) {
        return Err(ApiError(ErrorCode::ValidationError));
    }
    let users = match body.expected_monthly_active_users {
        None => None,
        Some(n) if (0..=i32::MAX as i64).contains(&n) => Some(n as i32),
        Some(_) => return Err(ApiError(ErrorCode::ValidationError)),
    };
    Ok(Some(Application {
        legal_entity_name: required(body.legal_entity_name.as_deref(), 200)?,
        registered_address: required(body.registered_address.as_deref(), 500)?,
        country: country(body.country.as_deref())?.ok_or(ApiError(ErrorCode::ValidationError))?,
        website: website(body.website.as_deref())?,
        use_case: required(body.use_case.as_deref(), 2000)?,
        expected_monthly_active_users: users,
        prechecks: checks(&state.db, project_id).await?,
    }))
}

/// Records the application in the submission's transaction.
pub async fn insert_application<C: ConnectionTrait>(
    db: &C,
    request_id: Uuid,
    tenant_id: Uuid,
    app: &Application,
    caller: &Caller,
    now: DateTime<Utc>,
) -> Result<(), ApiError> {
    db.execute(stmt(
        "INSERT INTO devplat_go_live_submissions (request_id, tenant_id, legal_entity_name, \
           registered_address, country, website, use_case, expected_monthly_active_users, dpa_accepted_at, \
           dpa_accepted_by, precheck_report, created_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $9)",
        vec![
            request_id.into(),
            tenant_id.into(),
            app.legal_entity_name.clone().into(),
            app.registered_address.clone().into(),
            app.country.clone().into(),
            app.website.clone().into(),
            app.use_case.clone().into(),
            app.expected_monthly_active_users.into(),
            now.into(),
            caller.actor_ref().into(),
            app.prechecks.clone().into(),
        ],
    ))
    .await?;
    Ok(())
}

async fn exists<C: ConnectionTrait>(
    db: &C,
    sql: &str,
    values: Vec<sea_orm::Value>,
) -> Result<bool, ApiError> {
    Ok(db.query_one(stmt(sql, values)).await?.is_some())
}

/// The automated prechecks of a project (contract §7): PASS / WARN / FAIL each.
pub async fn checks<C: ConnectionTrait>(db: &C, project_id: Uuid) -> Result<Value, ApiError> {
    let since = Utc::now() - Duration::days(7);
    let mut out = Vec::new();
    let mut push = |key: &str, status: &str, detail: &str| {
        out.push(json!({ "key": key, "status": status, "detail": detail }));
    };
    let https_hook = exists(
        db,
        "SELECT 1 FROM devplat_webhook_subscriptions w JOIN devplat_environment_profiles e \
           ON e.environment_id = w.environment_id \
         WHERE e.application_id = $1 AND w.url LIKE 'https://%' AND w.status = 'ACTIVE' LIMIT 1",
        vec![project_id.into()],
    )
    .await?;
    push(
        "WEBHOOK_HTTPS_REACHABLE",
        if https_hook { "PASS" } else { "WARN" },
        if https_hook {
            "An active HTTPS webhook endpoint is registered."
        } else {
            "No active HTTPS webhook endpoint yet; add one to receive events in production."
        },
    );
    let origins = exists(
        db,
        "SELECT 1 FROM devplat_activity_events a JOIN devplat_environment_profiles e \
           ON e.tenant_id = a.tenant_id \
         WHERE e.application_id = $1 AND a.action LIKE 'allowed_origins.%' LIMIT 1",
        vec![project_id.into()],
    )
    .await?;
    push(
        "ALLOWED_WEBSITES_SET",
        if origins { "PASS" } else { "WARN" },
        if origins {
            "Allowed websites are configured."
        } else {
            "No allowed websites configured; set them if your app calls CF Meet from a browser."
        },
    );
    let support = exists(
        db,
        "SELECT 1 FROM devplat_support_profiles s JOIN devplat_project_profiles p ON p.tenant_id = s.tenant_id \
         WHERE p.application_id = $1 AND (s.technical_contact_member_id IS NOT NULL \
            OR s.incident_contact_member_id IS NOT NULL) LIMIT 1",
        vec![project_id.into()],
    )
    .await?;
    push(
        "SUPPORT_CONTACT_SET",
        if support { "PASS" } else { "FAIL" },
        if support {
            "A support contact is set for the workspace."
        } else {
            "Set a technical or incident contact in workspace settings."
        },
    );
    let traffic = exists(
        db,
        "SELECT 1 FROM devplat_api_usage_daily u JOIN devplat_environment_profiles e \
           ON e.environment_id = u.environment_id \
         WHERE e.application_id = $1 AND e.kind IN ('SANDBOX', 'TEST') AND u.request_count > 0 LIMIT 1",
        vec![project_id.into()],
    )
    .await?;
    push(
        "SANDBOX_TRAFFIC_SEEN",
        if traffic { "PASS" } else { "WARN" },
        if traffic {
            "Your sandbox has received API traffic."
        } else {
            "No sandbox API traffic yet; test your integration before going live."
        },
    );
    // Error rate over 7 days from the request log, when the dashboard data is deployed.
    let has_logs = db
        .query_one(stmt(
            "SELECT to_regclass('devplat_request_logs') IS NOT NULL AS present",
            vec![],
        ))
        .await?
        .map(|r| r.try_get::<bool>("", "present"))
        .transpose()?
        .unwrap_or(false);
    let rate: Option<f64> = if has_logs {
        db.query_one(stmt(
            "SELECT CASE WHEN count(*) = 0 THEN NULL \
                    ELSE (count(*) FILTER (WHERE l.status >= 500))::float8 / count(*) END AS rate \
               FROM devplat_request_logs l JOIN devplat_environment_profiles e ON e.environment_id = l.environment_id \
              WHERE e.application_id = $1 AND l.occurred_at > $2",
            vec![project_id.into(), since.into()],
        ))
        .await?
        .map(|r| r.try_get::<Option<f64>>("", "rate"))
        .transpose()?
        .flatten()
    } else {
        None
    };
    match rate {
        Some(r) if r < 0.05 => push(
            "ERROR_RATE_OK",
            "PASS",
            "Server errors are under 5% over the last 7 days.",
        ),
        Some(_) => push(
            "ERROR_RATE_OK",
            "FAIL",
            "Server errors are above 5% over the last 7 days.",
        ),
        None => push(
            "ERROR_RATE_OK",
            "WARN",
            "Not enough recent requests to measure the error rate.",
        ),
    }
    Ok(json!({ "checks": out, "checkedAt": Utc::now() }))
}

/// `GET /v1/projects/{id}/production-access/prechecks`.
pub async fn prechecks(
    state: &AppState,
    caller: &Caller,
    project_id: Uuid,
) -> Result<Value, ApiError> {
    let tenant = state
        .db
        .query_one(stmt(
            "SELECT tenant_id FROM devplat_project_profiles WHERE application_id = $1",
            vec![project_id.into()],
        ))
        .await?
        .ok_or(ApiError(ErrorCode::NotFound))?
        .try_get::<Uuid>("", "tenant_id")?;
    authorize(state, caller, tenant, Action::ProductionAccessRead).await?;
    checks(&state.db, project_id).await
}

/// Emails HQ's decision on a go-live request to the partner: the applicant when it is a
/// partner account, otherwise the workspace's partner OWNERs. Nothing without partner
/// accounts or the Notification Service.
pub async fn email_decision<C: ConnectionTrait>(
    state: &AppState,
    db: &C,
    request_id: Uuid,
    tenant_id: Uuid,
    project_id: Uuid,
    decision: &'static str,
    reason: Option<&str>,
) -> Result<(), ApiError> {
    let Some(key) = state.partner.as_ref().and_then(|p| p.sealing_key.as_ref()) else {
        return Ok(());
    };
    let rows = db
        .query_all(stmt(
            "SELECT a.id, a.email FROM devplat_partner_accounts a \
             WHERE a.status = 'ACTIVE' AND (a.id::text = (SELECT substring(r.requested_by FROM 6) \
                     FROM devplat_production_access_requests r WHERE r.id = $1 AND r.requested_by LIKE 'user:%') \
                OR (NOT EXISTS (SELECT 1 FROM devplat_production_access_requests r JOIN devplat_partner_accounts pa \
                                  ON r.requested_by = 'user:' || pa.id::text WHERE r.id = $1) \
                    AND a.id IN (SELECT m.user_id FROM devplat_workspace_members m WHERE m.tenant_id = $2 \
                                   AND m.status = 'ACTIVE' AND m.role = 'OWNER' AND m.identity_kind = 'PARTNER')))",
            vec![request_id.into(), tenant_id.into()],
        ))
        .await?;
    let now = Utc::now();
    let request = request_id.to_string();
    let project = project_id.to_string();
    for r in rows {
        let account: Uuid = r.try_get("", "id")?;
        let address: String = r.try_get("", "email")?;
        let account_text = account.to_string();
        let mut data = vec![
            ("requestId", json!(request)),
            ("projectId", json!(project)),
            ("decision", json!(decision)),
        ];
        if let Some(code) = reason {
            data.push(("reason", json!(code)));
        }
        emails::enqueue(
            db,
            key,
            Email {
                event_type: emails::GO_LIVE_DECIDED,
                key: &[
                    &request,
                    decision,
                    &account_text,
                    &now.timestamp().to_string(),
                ],
                principal: account,
                address: &address,
                account_id: Some(account),
                data,
                code: None,
                token: None,
                request_client: None,
                ttl: Duration::days(3),
            },
            None,
            now,
        )
        .await?;
    }
    Ok(())
}
