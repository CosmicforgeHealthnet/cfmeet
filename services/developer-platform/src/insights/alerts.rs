//! Alert rules and alerts (contract §6).
//!
//! * `GET` (any member) / `PUT` (OWNER, ADMIN) `/v1/organizations/{id}/alert-rules`
//!   `{ rules: [{ kind, enabled, threshold, environmentId? }] }` — PUT replaces the whole
//!   set (≤ 50, one rule per kind and environment; a rule without `environmentId` covers
//!   every environment of the workspace, an environment rule overrides it there).
//! * `GET /v1/organizations/{id}/alerts?cursor=` — fired alerts, newest first.
//! * [`evaluate`] — the worker's pass (every 5 minutes): for each effective rule and
//!   environment it computes the firing subjects; a new one inserts an alert, a portal
//!   notification and (with the sealing key) an email `developer-platform.partner.alert.fired`
//!   for each partner OWNER / ADMIN; an open alert whose condition cleared (or whose rule is
//!   gone or disabled) is resolved.
//!
//! | Kind | Threshold | Fires when |
//! |---|---|---|
//! | `ERROR_RATE` | percent | ≥ [`ERROR_RATE_MIN_REQUESTS`] requests in the last 15 minutes and errors (status ≥ 400) / requests ≥ threshold |
//! | `USAGE_PERCENT_OF_LIMIT` | percent | today's API requests / the environment's effective daily limit ≥ threshold |
//! | `WEBHOOK_FAILURES` | consecutive failures | a subscription's consecutive failures ≥ threshold (one alert per subscription) |
//! | `KEY_EXPIRING` | days | an active credential expires within threshold days (one alert per credential; needs Platform Access) |

use std::collections::{HashMap, HashSet};

use cf_notification_client::SealingKey;
use chrono::{DateTime, Duration, SecondsFormat, Utc};
use sea_orm::{ConnectionTrait, DatabaseConnection, TransactionTrait};
use serde::Deserialize;
use serde_json::{json, Value};
use uuid::Uuid;

use super::{console, cursor};
use crate::{
    control::{authorize, entitlements, stmt, Caller},
    domain::rbac::Action,
    http::error::{ApiError, ErrorCode},
    partner::emails,
    platform_access::{Delegated, DelegationCall, PlatformAccessPort},
    state::AppState,
};

pub const KINDS: [&str; 4] = [
    "ERROR_RATE",
    "USAGE_PERCENT_OF_LIMIT",
    "WEBHOOK_FAILURES",
    "KEY_EXPIRING",
];
/// Rules per workspace.
pub const MAX_RULES: usize = 50;
/// Requests needed in the 15-minute window before an error rate can fire.
pub const ERROR_RATE_MIN_REQUESTS: i64 = 10;
const ERROR_RATE_WINDOW_MINUTES: i64 = 15;
const PAGE: i64 = 50;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PutRules {
    pub rules: Vec<Rule>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Rule {
    pub kind: String,
    pub enabled: bool,
    pub threshold: f64,
    #[serde(default)]
    pub environment_id: Option<Uuid>,
}

/// Bounds of each kind's threshold (inclusive).
fn threshold_ok(kind: &str, t: f64) -> bool {
    if !t.is_finite() {
        return false;
    }
    match kind {
        "ERROR_RATE" => t > 0.0 && t <= 100.0,
        "USAGE_PERCENT_OF_LIMIT" => t > 0.0 && t <= 1_000.0,
        "WEBHOOK_FAILURES" => (1.0..=1_000.0).contains(&t) && t.fract() == 0.0,
        "KEY_EXPIRING" => (1.0..=365.0).contains(&t) && t.fract() == 0.0,
        _ => false,
    }
}

async fn rules_view<C: ConnectionTrait>(db: &C, tenant_id: Uuid) -> Result<Value, ApiError> {
    let rows = db
        .query_all(stmt(
            "SELECT kind, enabled, threshold::float8 AS threshold, environment_id FROM devplat_alert_rules \
             WHERE tenant_id = $1 ORDER BY kind, environment_id NULLS FIRST",
            vec![tenant_id.into()],
        ))
        .await?;
    let mut rules = Vec::with_capacity(rows.len());
    for r in rows {
        let mut v = json!({
            "kind": r.try_get::<String>("", "kind")?,
            "enabled": r.try_get::<bool>("", "enabled")?,
            "threshold": r.try_get::<f64>("", "threshold")?,
        });
        if let Some(env) = r.try_get::<Option<Uuid>>("", "environment_id")? {
            v["environmentId"] = json!(env);
        }
        rules.push(v);
    }
    Ok(json!({ "rules": rules }))
}

/// `GET /v1/organizations/{id}/alert-rules`.
pub async fn get_rules(
    state: &AppState,
    caller: &Caller,
    tenant_id: Uuid,
) -> Result<Value, ApiError> {
    console(caller)?;
    authorize(state, caller, tenant_id, Action::UsageRead).await?;
    rules_view(&state.db, tenant_id).await
}

/// `PUT /v1/organizations/{id}/alert-rules` (OWNER, ADMIN): replaces every rule.
pub async fn put_rules(
    state: &AppState,
    caller: &Caller,
    tenant_id: Uuid,
    body: PutRules,
) -> Result<Value, ApiError> {
    console(caller)?;
    authorize(state, caller, tenant_id, Action::OrganizationUpdate).await?;
    if body.rules.len() > MAX_RULES {
        return Err(ApiError(ErrorCode::ValidationError));
    }
    let mut seen = HashSet::new();
    for r in &body.rules {
        if !KINDS.contains(&r.kind.as_str())
            || !threshold_ok(&r.kind, r.threshold)
            || !seen.insert((r.kind.clone(), r.environment_id))
        {
            return Err(ApiError(ErrorCode::ValidationError));
        }
    }
    let now = Utc::now();
    let txn = state.db.begin().await?;
    for env in body.rules.iter().filter_map(|r| r.environment_id) {
        let found = txn
            .query_one(stmt(
                "SELECT 1 FROM devplat_environment_profiles WHERE environment_id = $1 AND tenant_id = $2",
                vec![env.into(), tenant_id.into()],
            ))
            .await?;
        if found.is_none() {
            return Err(ApiError(ErrorCode::NotFound));
        }
    }
    txn.execute(stmt(
        "DELETE FROM devplat_alert_rules WHERE tenant_id = $1",
        vec![tenant_id.into()],
    ))
    .await?;
    for r in &body.rules {
        txn.execute(stmt(
            "INSERT INTO devplat_alert_rules (id, tenant_id, kind, environment_id, enabled, threshold, created_at, updated_at) \
             VALUES ($1, $2, $3, $4, $5, $6::float8::numeric(12,3), $7, $7)",
            vec![
                Uuid::new_v4().into(),
                tenant_id.into(),
                r.kind.clone().into(),
                r.environment_id.into(),
                r.enabled.into(),
                r.threshold.into(),
                now.into(),
            ],
        ))
        .await?;
    }
    crate::control::activity::record(
        &txn,
        caller,
        crate::control::activity::Event {
            tenant_id,
            action: "alert_rules.updated",
            target_type: "ORGANIZATION",
            target_id: tenant_id.to_string(),
            summary: json!({ "rules": body.rules.len() }),
        },
    )
    .await?;
    let v = rules_view(&txn, tenant_id).await?;
    txn.commit().await?;
    Ok(v)
}

/// `GET /v1/organizations/{id}/alerts?cursor=` (cursor `<micros>.<id>`).
pub async fn list(
    state: &AppState,
    caller: &Caller,
    tenant_id: Uuid,
    cursor_value: Option<&str>,
) -> Result<Value, ApiError> {
    console(caller)?;
    authorize(state, caller, tenant_id, Action::UsageRead).await?;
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
            "SELECT id, kind, environment_id, fired_at, resolved_at, summary, \
                    (extract(epoch FROM fired_at) * 1000000)::bigint AS micros \
             FROM devplat_alerts WHERE tenant_id = $1 \
               AND ((extract(epoch FROM fired_at) * 1000000)::bigint, id) < ($2, $3) \
             ORDER BY fired_at DESC, id DESC LIMIT $4",
            vec![
                tenant_id.into(),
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
            "environmentId": r.try_get::<Option<Uuid>>("", "environment_id")?,
            "firedAt": r.try_get::<DateTime<Utc>>("", "fired_at")?,
            "resolvedAt": r.try_get::<Option<DateTime<Utc>>>("", "resolved_at")?,
            "summary": r.try_get::<String>("", "summary")?,
        }));
    }
    Ok(json!({ "items": data, "nextCursor": if more { next } else { None } }))
}

// ---------------------------------------------------------------------------------------
// Evaluation (worker)
// ---------------------------------------------------------------------------------------

/// What one evaluation pass did.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct EvaluationReport {
    pub fired: usize,
    pub resolved: usize,
    pub notified: usize,
    pub emails: usize,
    /// Environments whose credentials Platform Access could not list (their key alerts
    /// are neither fired nor resolved this pass).
    pub unavailable: usize,
}

/// `(kind, environment, enabled, threshold)` of a stored rule.
type RuleRow = (String, Option<Uuid>, bool, f64);

/// One firing condition.
#[derive(Debug, Clone)]
struct Firing {
    environment_id: Uuid,
    subject: String,
    threshold: f64,
    observed: f64,
    summary: String,
}

/// The effective rule of `kind` for each environment of a workspace: the environment's
/// own rule, else the workspace-wide one; disabled rules give none.
fn effective(rules: &[RuleRow], kind: &str, env: Uuid) -> Option<f64> {
    let own = rules.iter().find(|r| r.0 == kind && r.1 == Some(env));
    let wide = rules.iter().find(|r| r.0 == kind && r.1.is_none());
    match own.or(wide) {
        Some((_, _, true, t)) => Some(*t),
        _ => None,
    }
}

fn pct(v: f64) -> String {
    let r = (v * 10.0).round() / 10.0;
    if r.fract() == 0.0 {
        format!("{r:.0}")
    } else {
        format!("{r:.1}")
    }
}

async fn error_rate<C: ConnectionTrait>(
    db: &C,
    env: Uuid,
    threshold: f64,
    now: DateTime<Utc>,
) -> Result<Option<Firing>, ApiError> {
    let r = db
        .query_one(stmt(
            "SELECT count(*) AS n, count(*) FILTER (WHERE status >= 400) AS e FROM devplat_request_logs \
             WHERE environment_id = $1 AND occurred_at > $2 AND occurred_at <= $3",
            vec![
                env.into(),
                (now - Duration::minutes(ERROR_RATE_WINDOW_MINUTES)).into(),
                now.into(),
            ],
        ))
        .await?
        .ok_or(ApiError(ErrorCode::InternalError))?;
    let n: i64 = r.try_get("", "n")?;
    let e: i64 = r.try_get("", "e")?;
    if n < ERROR_RATE_MIN_REQUESTS {
        return Ok(None);
    }
    let observed = e as f64 * 100.0 / n as f64;
    Ok((observed >= threshold).then(|| Firing {
        environment_id: env,
        subject: String::new(),
        threshold,
        observed,
        summary: format!(
            "Error rate {}% over the last 15 minutes ({e} of {n} requests), above the {}% threshold.",
            pct(observed),
            pct(threshold)
        ),
    }))
}

async fn usage<C: ConnectionTrait>(
    db: &C,
    env: Uuid,
    threshold: f64,
    now: DateTime<Utc>,
) -> Result<Option<Firing>, ApiError> {
    let snap = entitlements::snapshot(db, env, None).await?;
    let ceiling = snap["apiRequestsPerDay"].as_i64().unwrap_or(0);
    if ceiling <= 0 {
        return Ok(None);
    }
    let used: i64 = db
        .query_one(stmt(
            "SELECT COALESCE((SELECT request_count FROM devplat_api_usage_daily \
               WHERE environment_id = $1 AND usage_day = $2), 0)::bigint AS n",
            vec![env.into(), now.date_naive().into()],
        ))
        .await?
        .map(|r| r.try_get("", "n"))
        .transpose()?
        .unwrap_or(0);
    let observed = used as f64 * 100.0 / ceiling as f64;
    Ok((observed >= threshold).then(|| Firing {
        environment_id: env,
        subject: String::new(),
        threshold,
        observed,
        summary: format!(
            "API requests today are at {}% of the daily limit ({used} of {ceiling}), above the {}% threshold.",
            pct(observed),
            pct(threshold)
        ),
    }))
}

async fn webhook_failures<C: ConnectionTrait>(
    db: &C,
    env: Uuid,
    threshold: f64,
) -> Result<Vec<Firing>, ApiError> {
    let rows = db
        .query_all(stmt(
            "SELECT id, consecutive_failures FROM devplat_webhook_subscriptions \
             WHERE environment_id = $1 AND status <> 'DELETED' AND consecutive_failures >= $2 \
             ORDER BY id LIMIT 100",
            vec![env.into(), (threshold.ceil() as i32).into()],
        ))
        .await?;
    let mut out = Vec::new();
    for r in rows {
        let id: Uuid = r.try_get("", "id")?;
        let n: i32 = r.try_get("", "consecutive_failures")?;
        out.push(Firing {
            environment_id: env,
            subject: id.to_string(),
            threshold,
            observed: f64::from(n),
            summary: format!(
                "Webhook {id} failed {n} times in a row (threshold {}).",
                threshold as i64
            ),
        });
    }
    Ok(out)
}

fn time(v: &Value, k: &str) -> Option<DateTime<Utc>> {
    v.get(k)
        .and_then(Value::as_str)
        .and_then(|t| DateTime::parse_from_rfc3339(t).ok())
        .map(|t| t.with_timezone(&Utc))
}

/// The credentials of an environment (every service account's), from Platform Access
/// (read-only); `None` when it could not answer completely.
async fn credentials(platform: &dyn PlatformAccessPort, env: Uuid) -> Option<Vec<Value>> {
    let correlation = cf_service_auth::CorrelationId::generate();
    let list = |v: Delegated, key: &str| match v {
        Delegated::Ok(v) => v.get(key).and_then(Value::as_array).cloned(),
        _ => None,
    };
    let accounts = list(
        platform
            .delegate(
                DelegationCall::ListServiceAccounts {
                    environment_id: env,
                },
                &correlation,
            )
            .await
            .ok()?,
        "serviceAccounts",
    )?;
    let mut out = Vec::new();
    for sa in accounts {
        let service_account_id = sa
            .get("id")
            .and_then(Value::as_str)
            .and_then(|s| Uuid::parse_str(s).ok())?;
        out.extend(list(
            platform
                .delegate(
                    DelegationCall::ListCredentials {
                        environment_id: env,
                        service_account_id,
                    },
                    &correlation,
                )
                .await
                .ok()?,
            "credentials",
        )?);
    }
    Some(out)
}

fn key_expiring(creds: &[Value], env: Uuid, threshold: f64, now: DateTime<Utc>) -> Vec<Firing> {
    let horizon = now + Duration::days(threshold as i64);
    creds
        .iter()
        .filter(|c| {
            let state = c
                .get("effectiveState")
                .or_else(|| c.get("status"))
                .and_then(Value::as_str)
                .unwrap_or("");
            matches!(state, "ACTIVE" | "EXPIRING")
        })
        .filter_map(|c| {
            let id = c
                .get("id")
                .and_then(Value::as_str)
                .and_then(|s| Uuid::parse_str(s).ok())?;
            let expires = time(c, "expiresAt")?;
            (expires > now && expires <= horizon).then(|| {
                let days = ((expires - now).num_hours() as f64 / 24.0).ceil();
                Firing {
                    environment_id: env,
                    subject: id.to_string(),
                    threshold,
                    observed: days,
                    summary: format!(
                        "API key {id} expires on {} (within {} days). Rotate it before then.",
                        expires.format("%Y-%m-%d"),
                        threshold as i64
                    ),
                }
            })
        })
        .collect()
}

/// The partner OWNER / ADMIN accounts of a workspace: `(account id, email)`.
async fn recipients<C: ConnectionTrait>(
    db: &C,
    tenant_id: Uuid,
) -> Result<Vec<(Uuid, String)>, ApiError> {
    let rows = db
        .query_all(stmt(
            "SELECT a.id, a.email FROM devplat_workspace_members m \
               JOIN devplat_partner_accounts a ON a.id = m.user_id \
             WHERE m.tenant_id = $1 AND m.status = 'ACTIVE' AND m.role IN ('OWNER', 'ADMIN') \
               AND m.identity_kind = 'PARTNER' AND a.status = 'ACTIVE' ORDER BY a.id",
            vec![tenant_id.into()],
        ))
        .await?;
    rows.iter()
        .map(|r| Ok((r.try_get("", "id")?, r.try_get("", "email")?)))
        .collect()
}

fn title(kind: &str) -> &'static str {
    match kind {
        "ERROR_RATE" => "High error rate",
        "USAGE_PERCENT_OF_LIMIT" => "Approaching the daily API limit",
        "WEBHOOK_FAILURES" => "Webhook endpoint failing",
        _ => "API key expiring soon",
    }
}

/// Inserts one alert (if no alert of the same kind, environment and subject is open) and
/// tells the workspace's partner owners and admins.
async fn fire(
    db: &DatabaseConnection,
    key: Option<&SealingKey>,
    tenant_id: Uuid,
    kind: &str,
    f: &Firing,
    now: DateTime<Utc>,
    report: &mut EvaluationReport,
) -> Result<(), ApiError> {
    let txn = db.begin().await?;
    let id = Uuid::new_v4();
    let inserted = txn
        .execute(stmt(
            "INSERT INTO devplat_alerts (id, tenant_id, kind, environment_id, subject_key, threshold, observed, summary, fired_at) \
             VALUES ($1, $2, $3, $4, $5, $6::float8::numeric(12,3), $7::float8::numeric(14,3), $8, $9) \
             ON CONFLICT DO NOTHING",
            vec![
                id.into(),
                tenant_id.into(),
                kind.into(),
                f.environment_id.into(),
                f.subject.clone().into(),
                f.threshold.into(),
                f.observed.min(99_999_999_999.0).into(),
                f.summary.chars().take(500).collect::<String>().into(),
                now.into(),
            ],
        ))
        .await?
        .rows_affected();
    if inserted == 0 {
        txn.rollback().await?;
        return Ok(());
    }
    report.fired += 1;
    let alert = id.to_string();
    let org = tenant_id.to_string();
    let env = f.environment_id.to_string();
    let fired_at = now.to_rfc3339_opts(SecondsFormat::Secs, true);
    for (account, address) in recipients(&txn, tenant_id).await? {
        super::notifications::add(
            &txn,
            account,
            super::notifications::Notice {
                kind: "ALERT_FIRED",
                title: title(kind),
                body: &f.summary,
                link: Some("/alerts"),
                source_key: &format!("alert:{alert}"),
            },
            now,
        )
        .await?;
        report.notified += 1;
        if let Some(key) = key {
            let account_text = account.to_string();
            emails::enqueue(
                &txn,
                key,
                emails::Email {
                    event_type: emails::ALERT_FIRED,
                    key: &[&alert, &account_text],
                    principal: account,
                    address: &address,
                    account_id: Some(account),
                    data: vec![
                        ("alertId", json!(alert)),
                        ("firedAt", json!(fired_at)),
                        ("kind", json!(kind)),
                        ("organizationId", json!(org)),
                        ("environmentId", json!(env)),
                        ("threshold", json!(f.threshold.round() as i64)),
                    ],
                    code: None,
                    token: None,
                    request_client: None,
                    ttl: Duration::days(1),
                },
                None,
                now,
            )
            .await?;
            report.emails += 1;
        }
    }
    txn.commit().await?;
    Ok(())
}

/// One evaluation pass over every workspace with rules (not CLOSED). `platform`: Platform
/// Access for `KEY_EXPIRING` (None: those alerts are neither fired nor resolved).
pub async fn evaluate(
    db: &DatabaseConnection,
    platform: Option<&dyn PlatformAccessPort>,
    key: Option<&SealingKey>,
    now: DateTime<Utc>,
) -> Result<EvaluationReport, ApiError> {
    let mut report = EvaluationReport::default();
    let rows = db
        .query_all(stmt(
            "SELECT r.tenant_id, r.kind, r.environment_id, r.enabled, r.threshold::float8 AS threshold \
             FROM devplat_alert_rules r JOIN devplat_organizations o ON o.tenant_id = r.tenant_id \
             WHERE o.state <> 'CLOSED' ORDER BY r.tenant_id",
            vec![],
        ))
        .await?;
    let mut by_tenant: HashMap<Uuid, Vec<RuleRow>> = HashMap::new();
    for r in rows {
        by_tenant
            .entry(r.try_get("", "tenant_id")?)
            .or_default()
            .push((
                r.try_get("", "kind")?,
                r.try_get("", "environment_id")?,
                r.try_get("", "enabled")?,
                r.try_get("", "threshold")?,
            ));
    }
    // Open alerts of workspaces without any rule left are resolved too.
    let orphaned = db
        .query_all(stmt(
            "SELECT DISTINCT tenant_id FROM devplat_alerts WHERE resolved_at IS NULL",
            vec![],
        ))
        .await?;
    for r in orphaned {
        by_tenant.entry(r.try_get("", "tenant_id")?).or_default();
    }
    for (tenant, rules) in by_tenant {
        let envs: Vec<Uuid> = db
            .query_all(stmt(
                "SELECT environment_id FROM devplat_environment_profiles WHERE tenant_id = $1 ORDER BY environment_id",
                vec![tenant.into()],
            ))
            .await?
            .iter()
            .map(|r| r.try_get("", "environment_id"))
            .collect::<Result<_, _>>()?;
        // (kind, environment, subject) firing now; `skip`: not evaluable this pass.
        let mut firing: Vec<(&'static str, Firing)> = Vec::new();
        let mut skip: HashSet<(&'static str, Uuid)> = HashSet::new();
        for env in &envs {
            if let Some(t) = effective(&rules, "ERROR_RATE", *env) {
                if let Some(f) = error_rate(db, *env, t, now).await? {
                    firing.push(("ERROR_RATE", f));
                }
            }
            if let Some(t) = effective(&rules, "USAGE_PERCENT_OF_LIMIT", *env) {
                if let Some(f) = usage(db, *env, t, now).await? {
                    firing.push(("USAGE_PERCENT_OF_LIMIT", f));
                }
            }
            if let Some(t) = effective(&rules, "WEBHOOK_FAILURES", *env) {
                for f in webhook_failures(db, *env, t).await? {
                    firing.push(("WEBHOOK_FAILURES", f));
                }
            }
            if let Some(t) = effective(&rules, "KEY_EXPIRING", *env) {
                match platform {
                    None => {
                        skip.insert(("KEY_EXPIRING", *env));
                    }
                    Some(p) => match credentials(p, *env).await {
                        Some(creds) => {
                            for f in key_expiring(&creds, *env, t, now) {
                                firing.push(("KEY_EXPIRING", f));
                            }
                        }
                        None => {
                            report.unavailable += 1;
                            skip.insert(("KEY_EXPIRING", *env));
                        }
                    },
                }
            }
        }
        let live: HashSet<(String, Uuid, String)> = firing
            .iter()
            .map(|(k, f)| (k.to_string(), f.environment_id, f.subject.clone()))
            .collect();
        for (kind, f) in &firing {
            fire(db, key, tenant, kind, f, now, &mut report).await?;
        }
        let open = db
            .query_all(stmt(
                "SELECT id, kind, environment_id, subject_key FROM devplat_alerts \
                 WHERE tenant_id = $1 AND resolved_at IS NULL",
                vec![tenant.into()],
            ))
            .await?;
        for r in open {
            let id: Uuid = r.try_get("", "id")?;
            let kind: String = r.try_get("", "kind")?;
            let env: Option<Uuid> = r.try_get("", "environment_id")?;
            let subject: String = r.try_get("", "subject_key")?;
            let env = env.unwrap_or_default();
            let skipped = KINDS
                .iter()
                .find(|k| **k == kind)
                .is_some_and(|k| skip.contains(&(*k, env)));
            if skipped || live.contains(&(kind, env, subject)) {
                continue;
            }
            report.resolved += db
                .execute(stmt(
                    "UPDATE devplat_alerts SET resolved_at = GREATEST($2, fired_at) WHERE id = $1 AND resolved_at IS NULL",
                    vec![id.into(), now.into()],
                ))
                .await?
                .rows_affected() as usize;
        }
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn thresholds_are_bounded_per_kind() {
        assert!(threshold_ok("ERROR_RATE", 5.0));
        assert!(!threshold_ok("ERROR_RATE", 0.0));
        assert!(!threshold_ok("ERROR_RATE", 101.0));
        assert!(threshold_ok("USAGE_PERCENT_OF_LIMIT", 80.0));
        assert!(threshold_ok("WEBHOOK_FAILURES", 3.0));
        assert!(!threshold_ok("WEBHOOK_FAILURES", 2.5));
        assert!(threshold_ok("KEY_EXPIRING", 14.0));
        assert!(!threshold_ok("KEY_EXPIRING", 400.0));
        assert!(!threshold_ok("OTHER", 1.0));
        assert!(!threshold_ok("ERROR_RATE", f64::NAN));
    }

    #[test]
    fn an_environment_rule_overrides_the_workspace_rule() {
        let env = Uuid::new_v4();
        let other = Uuid::new_v4();
        let rules = vec![
            ("ERROR_RATE".to_string(), None, true, 10.0),
            ("ERROR_RATE".to_string(), Some(env), true, 50.0),
            ("KEY_EXPIRING".to_string(), Some(env), false, 7.0),
            ("KEY_EXPIRING".to_string(), None, true, 14.0),
        ];
        assert_eq!(effective(&rules, "ERROR_RATE", env), Some(50.0));
        assert_eq!(effective(&rules, "ERROR_RATE", other), Some(10.0));
        assert_eq!(effective(&rules, "KEY_EXPIRING", env), None);
        assert_eq!(effective(&rules, "KEY_EXPIRING", other), Some(14.0));
        assert_eq!(effective(&rules, "WEBHOOK_FAILURES", env), None);
    }

    #[test]
    fn expiring_keys_fire_within_the_horizon_only() {
        let now: DateTime<Utc> = "2026-12-01T00:00:00Z".parse().unwrap();
        let env = Uuid::new_v4();
        let soon = Uuid::new_v4();
        let creds = vec![
            json!({ "id": soon, "status": "ACTIVE", "expiresAt": "2026-12-05T00:00:00Z" }),
            json!({ "id": Uuid::new_v4(), "status": "ACTIVE", "expiresAt": "2027-02-01T00:00:00Z" }),
            json!({ "id": Uuid::new_v4(), "status": "REVOKED", "expiresAt": "2026-12-03T00:00:00Z" }),
            json!({ "id": Uuid::new_v4(), "status": "ACTIVE", "expiresAt": "2026-11-30T00:00:00Z" }),
            json!({ "id": Uuid::new_v4(), "status": "ACTIVE" }),
        ];
        let f = key_expiring(&creds, env, 14.0, now);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].subject, soon.to_string());
        assert_eq!(f[0].observed, 4.0);
    }

    #[test]
    fn percentages_read_naturally() {
        assert_eq!(pct(10.0), "10");
        assert_eq!(pct(33.333), "33.3");
    }
}
