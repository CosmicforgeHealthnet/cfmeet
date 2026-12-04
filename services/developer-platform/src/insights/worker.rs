//! The worker's insights jobs (ADR 0075 P4), each at most once per interval across worker
//! instances (`devplat_worker_schedules`):
//!
//! * `partner-insights-purge` (hourly): request logs past 30 days, rollups past 400 days,
//!   resolved alerts past 400 days and read notifications past 180 days, in bounded
//!   batches;
//! * `partner-alerts` (every 5 minutes): [`super::alerts::evaluate`];
//! * `partner-digest` (every 15 minutes): [`super::digest::run`] (only with the sealing
//!   key: without it no email can be sealed, so nothing is recorded either).

use std::time::Duration as StdDuration;

use cf_notification_client::SealingKey;
use chrono::{DateTime, Duration, Utc};
use sea_orm::{ConnectionTrait, DatabaseConnection, DbErr};

use super::REQUEST_LOG_RETENTION_DAYS;
use crate::{
    control::stmt,
    platform_access::PlatformAccessPort,
    worker::{claim_schedule, complete_schedule},
};

pub const PURGE_JOB: &str = "partner-insights-purge";
pub const ALERTS_JOB: &str = "partner-alerts";
pub const DIGEST_JOB: &str = "partner-digest";
/// Rows deleted per statement (the purge repeats up to [`PURGE_ROUNDS`] times per run).
pub const PURGE_BATCH: i64 = 5_000;
const PURGE_ROUNDS: usize = 20;

/// `DEVELOPER_PLATFORM_INSIGHTS_ENABLED` in the worker.
#[derive(Clone, Default)]
pub struct InsightsJobs {
    /// The Notification Service key alert and digest emails are sealed to (partner
    /// accounts on and `CF_NOTIFICATIONS_BASE_URL` + `CF_NOTIFICATIONS_SEALING_KEY` set);
    /// `None`: portal notifications only, no email, no digest.
    pub sealing_key: Option<SealingKey>,
}

impl std::fmt::Debug for InsightsJobs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InsightsJobs")
            .field("emails", &self.sealing_key.is_some())
            .finish()
    }
}

/// Deletes up to `PURGE_BATCH * PURGE_ROUNDS` rows of one class older than `before`.
async fn purge_class<C: ConnectionTrait>(
    db: &C,
    sql: &str,
    before: DateTime<Utc>,
) -> Result<u64, DbErr> {
    let mut total = 0;
    for _ in 0..PURGE_ROUNDS {
        let n = db
            .execute(stmt(sql, vec![before.into(), PURGE_BATCH.into()]))
            .await?
            .rows_affected();
        total += n;
        if n < PURGE_BATCH as u64 {
            break;
        }
    }
    Ok(total)
}

/// One purge run (bounded); answers the rows deleted.
pub async fn purge(db: &DatabaseConnection, now: DateTime<Utc>) -> Result<u64, DbErr> {
    let mut n = purge_class(
        db,
        "DELETE FROM devplat_request_logs WHERE request_id IN (SELECT request_id FROM devplat_request_logs \
          WHERE occurred_at < $1 ORDER BY occurred_at LIMIT $2)",
        now - Duration::days(REQUEST_LOG_RETENTION_DAYS),
    )
    .await?;
    n += purge_class(
        db,
        "DELETE FROM devplat_request_rollups_hourly WHERE (environment_id, hour, operation, method, path) IN \
          (SELECT environment_id, hour, operation, method, path FROM devplat_request_rollups_hourly \
            WHERE hour < $1 ORDER BY hour LIMIT $2)",
        now - Duration::days(400),
    )
    .await?;
    n += purge_class(
        db,
        "DELETE FROM devplat_alerts WHERE id IN (SELECT id FROM devplat_alerts \
          WHERE resolved_at < $1 ORDER BY resolved_at LIMIT $2)",
        now - Duration::days(400),
    )
    .await?;
    n += purge_class(
        db,
        "DELETE FROM devplat_portal_notifications WHERE id IN (SELECT id FROM devplat_portal_notifications \
          WHERE read_at < $1 ORDER BY read_at LIMIT $2)",
        now - Duration::days(180),
    )
    .await?;
    Ok(n)
}

/// One worker pass of the insights jobs that are due.
pub async fn pass(
    db: &DatabaseConnection,
    jobs: &InsightsJobs,
    platform: Option<&dyn PlatformAccessPort>,
    now: DateTime<Utc>,
) {
    if let Ok(true) = claim_schedule(db, PURGE_JOB, StdDuration::from_secs(3600), now).await {
        let outcome = match purge(db, now).await {
            Ok(n) => {
                if n > 0 {
                    tracing::info!(purged = n, "partner insights purge");
                }
                "SUCCEEDED"
            }
            Err(e) => {
                tracing::warn!(summary = %crate::db::summarize_db_error(&e), "partner insights purge failed");
                "FAILED"
            }
        };
        let _ = complete_schedule(db, PURGE_JOB, outcome, Utc::now()).await;
    }
    if let Ok(true) = claim_schedule(db, ALERTS_JOB, StdDuration::from_secs(300), now).await {
        let outcome =
            match super::alerts::evaluate(db, platform, jobs.sealing_key.as_ref(), now).await {
                Ok(r) => {
                    if r != Default::default() {
                        tracing::info!(
                            fired = r.fired,
                            resolved = r.resolved,
                            notified = r.notified,
                            emails = r.emails,
                            unavailable = r.unavailable,
                            "partner alert evaluation"
                        );
                    }
                    if r.unavailable > 0 {
                        "ATTENTION"
                    } else {
                        "SUCCEEDED"
                    }
                }
                Err(e) => {
                    tracing::warn!(code = e.0.as_str(), "partner alert evaluation failed");
                    "FAILED"
                }
            };
        let _ = complete_schedule(db, ALERTS_JOB, outcome, Utc::now()).await;
    }
    if let Some(key) = &jobs.sealing_key {
        if let Ok(true) = claim_schedule(db, DIGEST_JOB, StdDuration::from_secs(900), now).await {
            let outcome = match super::digest::run(db, key, now).await {
                Ok(r) => {
                    if r.sent > 0 {
                        tracing::info!(sent = r.sent, "partner weekly digests enqueued");
                    }
                    "SUCCEEDED"
                }
                Err(e) => {
                    tracing::warn!(code = e.0.as_str(), "partner weekly digest failed");
                    "FAILED"
                }
            };
            let _ = complete_schedule(db, DIGEST_JOB, outcome, Utc::now()).await;
        }
    }
}
