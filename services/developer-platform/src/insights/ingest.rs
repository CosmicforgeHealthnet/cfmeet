//! `POST /internal/v1/gateway/request-logs` (permission `developer-request-log.ingest`,
//! API Gateway only): one batch of 1–500 request records.
//!
//! Every field is validated strictly (a malformed record refuses the whole batch with 400
//! `VALIDATION_ERROR`). The tenant is the environment's: a record naming another tenant
//! than the environment's profile, or an environment the Developer Platform does not know
//! without a tenant, is skipped (never stored in someone else's log). Records older than
//! the 30-day retention are skipped too. Storage is idempotent on `requestId`: only newly
//! stored records count in `accepted` and in the hourly rollups, which are updated in the
//! same transaction.

use std::collections::HashMap;

use chrono::{DateTime, Duration, DurationRound, Utc};
use sea_orm::{ConnectionTrait, TransactionTrait};
use serde::Deserialize;
use serde_json::{json, Value};
use uuid::Uuid;

use super::{bucket_of, BUCKETS, REQUEST_LOG_RETENTION_DAYS};
use crate::{
    control::stmt,
    http::error::{ApiError, ErrorCode},
    state::AppState,
};

/// Records per batch.
pub const MAX_RECORDS: usize = 500;
/// How far in the future a record's time may be (clock skew).
const MAX_SKEW_SECONDS: i64 = 300;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Batch {
    pub records: Vec<Record>,
}

/// One record (contract `GatewayRequestLogRecord`; every key is required, nullable ones
/// may be `null`).
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Record {
    pub request_id: String,
    pub occurred_at: String,
    pub environment_id: Uuid,
    pub tenant_id: Option<Uuid>,
    pub credential_id: Option<Uuid>,
    pub method: String,
    pub path: String,
    pub operation: String,
    pub status: u16,
    pub latency_ms: u32,
    pub sdk: Option<String>,
    pub error_code: Option<String>,
}

/// A validated record.
#[derive(Debug, Clone)]
struct Valid {
    request_id: String,
    occurred_at: DateTime<Utc>,
    environment_id: Uuid,
    tenant_id: Option<Uuid>,
    credential_id: Option<Uuid>,
    method: String,
    path: String,
    operation: String,
    status: i16,
    latency_ms: u32,
    sdk: Option<String>,
    error_code: Option<String>,
}

fn printable(s: &str, max: usize) -> bool {
    !s.is_empty() && s.len() <= max && s.bytes().all(|b| (0x21..=0x7e).contains(&b))
}

pub(crate) fn valid_operation(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 120
        && b[0].is_ascii_alphabetic()
        && b.iter()
            .all(|c| c.is_ascii_alphanumeric() || *c == b'_' || *c == b'.')
}

pub(crate) fn valid_method(s: &str) -> bool {
    matches!(s, "GET" | "POST" | "PUT" | "PATCH" | "DELETE")
}

fn valid_code(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
}

fn valid_sdk(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'/' | b'@' | b'+' | b'-')
        })
}

fn validate(r: Record, now: DateTime<Utc>) -> Result<Valid, ApiError> {
    let bad = || ApiError(ErrorCode::ValidationError);
    let occurred_at = DateTime::parse_from_rfc3339(&r.occurred_at)
        .map_err(|_| bad())?
        .with_timezone(&Utc);
    let ok = printable(&r.request_id, 128)
        && occurred_at <= now + Duration::seconds(MAX_SKEW_SECONDS)
        && valid_method(&r.method)
        && r.path.starts_with('/')
        && printable(&r.path, 256)
        && !r.path.contains('?')
        && valid_operation(&r.operation)
        && (100..=599).contains(&r.status)
        && r.latency_ms <= 3_600_000
        && r.sdk.as_deref().is_none_or(valid_sdk)
        && r.error_code.as_deref().is_none_or(valid_code);
    if !ok {
        return Err(bad());
    }
    Ok(Valid {
        request_id: r.request_id,
        occurred_at,
        environment_id: r.environment_id,
        tenant_id: r.tenant_id,
        credential_id: r.credential_id,
        method: r.method,
        path: r.path,
        operation: r.operation,
        status: r.status as i16,
        latency_ms: r.latency_ms,
        sdk: r.sdk,
        error_code: r.error_code,
    })
}

/// The tenant of each environment the Developer Platform knows (profile, else the
/// gateway-confirmed reference).
async fn tenants<C: ConnectionTrait>(
    db: &C,
    environments: &[Uuid],
) -> Result<HashMap<Uuid, Uuid>, ApiError> {
    let mut out = HashMap::new();
    for env in environments {
        let row = db
            .query_one(stmt(
                "SELECT COALESCE( \
                   (SELECT tenant_id FROM devplat_environment_profiles WHERE environment_id = $1), \
                   (SELECT tenant_id FROM devplat_environment_refs WHERE environment_id = $1)) AS t",
                vec![(*env).into()],
            ))
            .await?;
        if let Some(t) = row.and_then(|r| r.try_get::<Option<Uuid>>("", "t").ok().flatten()) {
            out.insert(*env, t);
        }
    }
    Ok(out)
}

type RollupKey = (Uuid, Uuid, DateTime<Utc>, String, String, String);

/// Stores one batch; answers `{ accepted }` (records newly stored).
pub async fn ingest(state: &AppState, batch: Batch) -> Result<Value, ApiError> {
    if batch.records.is_empty() || batch.records.len() > MAX_RECORDS {
        return Err(ApiError(ErrorCode::ValidationError));
    }
    let now = Utc::now();
    let records = batch
        .records
        .into_iter()
        .map(|r| validate(r, now))
        .collect::<Result<Vec<_>, _>>()?;
    let mut environments: Vec<Uuid> = records.iter().map(|r| r.environment_id).collect();
    environments.sort();
    environments.dedup();
    let known = tenants(&state.db, &environments).await?;
    let oldest = now - Duration::days(REQUEST_LOG_RETENTION_DAYS);
    let mut skipped = 0usize;
    let mut accepted = 0usize;
    let mut rollups: HashMap<RollupKey, (i64, i64, Vec<i64>)> = HashMap::new();
    let txn = state.db.begin().await?;
    for r in records {
        let tenant = match (known.get(&r.environment_id), r.tenant_id) {
            (Some(k), Some(t)) if *k != t => None,
            (Some(k), _) => Some(*k),
            (None, t) => t,
        };
        let Some(tenant) = tenant.filter(|_| r.occurred_at >= oldest) else {
            skipped += 1;
            continue;
        };
        let inserted = txn
            .execute(stmt(
                "INSERT INTO devplat_request_logs (request_id, occurred_at, tenant_id, environment_id, \
                   credential_id, method, path, operation, status, latency_ms, sdk, error_code, received_at) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13) \
                 ON CONFLICT (request_id) DO NOTHING",
                vec![
                    r.request_id.clone().into(),
                    r.occurred_at.into(),
                    tenant.into(),
                    r.environment_id.into(),
                    r.credential_id.into(),
                    r.method.clone().into(),
                    r.path.clone().into(),
                    r.operation.clone().into(),
                    r.status.into(),
                    (r.latency_ms as i32).into(),
                    r.sdk.clone().into(),
                    r.error_code.clone().into(),
                    now.into(),
                ],
            ))
            .await?
            .rows_affected();
        if inserted == 0 {
            continue;
        }
        accepted += 1;
        let hour = r
            .occurred_at
            .duration_trunc(Duration::hours(1))
            .map_err(|_| ApiError(ErrorCode::ValidationError))?;
        let entry = rollups
            .entry((
                r.environment_id,
                tenant,
                hour,
                r.operation,
                r.method,
                r.path,
            ))
            .or_insert_with(|| (0, 0, vec![0; BUCKETS]));
        entry.0 += 1;
        if r.status >= 400 {
            entry.1 += 1;
        }
        entry.2[bucket_of(r.latency_ms)] += 1;
    }
    for ((env, tenant, hour, operation, method, path), (requests, errors, histogram)) in rollups {
        txn.execute(stmt(
            "INSERT INTO devplat_request_rollups_hourly (environment_id, tenant_id, hour, operation, method, path, \
               requests, errors, latency_buckets, updated_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9::bigint[], $10) \
             ON CONFLICT (environment_id, hour, operation, method, path) DO UPDATE SET \
               requests = devplat_request_rollups_hourly.requests + EXCLUDED.requests, \
               errors = devplat_request_rollups_hourly.errors + EXCLUDED.errors, \
               latency_buckets = (SELECT array_agg(a + b ORDER BY i) \
                   FROM unnest(devplat_request_rollups_hourly.latency_buckets, EXCLUDED.latency_buckets) \
                        WITH ORDINALITY AS u(a, b, i)), \
               updated_at = EXCLUDED.updated_at",
            vec![
                env.into(),
                tenant.into(),
                hour.into(),
                operation.into(),
                method.into(),
                path.into(),
                requests.into(),
                errors.into(),
                histogram.into(),
                now.into(),
            ],
        ))
        .await?;
    }
    txn.commit().await?;
    if skipped > 0 {
        tracing::info!(
            skipped,
            "request-log records skipped (unknown environment, tenant mismatch or past retention)"
        );
    }
    Ok(json!({ "accepted": accepted }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record() -> Record {
        Record {
            request_id: "req_0123456789abcdef".into(),
            occurred_at: "2026-12-01T10:00:00.123Z".into(),
            environment_id: Uuid::new_v4(),
            tenant_id: None,
            credential_id: None,
            method: "POST".into(),
            path: "/v1/users/{userId}/tokens".into(),
            operation: "issueUserToken".into(),
            status: 201,
            latency_ms: 42,
            sdk: Some("cfmeet-js/1.2.0".into()),
            error_code: None,
        }
    }

    #[test]
    fn records_are_validated_strictly() {
        let now: DateTime<Utc> = "2026-12-01T10:01:00Z".parse().unwrap();
        assert!(validate(record(), now).is_ok());
        let bad: Vec<fn(&mut Record)> = vec![
            |r| r.request_id = String::new(),
            |r| r.request_id = "has space".into(),
            |r| r.request_id = "x".repeat(129),
            |r| r.occurred_at = "yesterday".into(),
            |r| r.occurred_at = "2026-12-01T11:00:00Z".into(),
            |r| r.method = "TRACE".into(),
            |r| r.path = "v1/users".into(),
            |r| r.path = "/v1/users?x=1".into(),
            |r| r.operation = "1bad".into(),
            |r| r.operation = "has-dash".into(),
            |r| r.status = 99,
            |r| r.status = 600,
            |r| r.latency_ms = 3_600_001,
            |r| r.sdk = Some("bad sdk".into()),
            |r| r.error_code = Some("lower".into()),
        ];
        for (i, f) in bad.into_iter().enumerate() {
            let mut r = record();
            f(&mut r);
            assert!(validate(r, now).is_err(), "case {i}");
        }
    }
}
