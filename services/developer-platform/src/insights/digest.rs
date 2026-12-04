//! The weekly digest (contract §6): from Monday 08:00 UTC, one email
//! `developer-platform.partner.weekly-digest` per ACTIVE partner account with
//! `weekly_digest = true` that is OWNER or ADMIN of at least one ACTIVE workspace, covering
//! the previous week (Monday 00:00 to Monday 00:00 UTC) of those workspaces: requests,
//! errors (status ≥ 400) and the API keys with an open `KEY_EXPIRING` alert.
//!
//! `devplat_partner_digests` (account, week) is written in the email's transaction, so an
//! account gets at most one digest per week whatever the number of worker instances or
//! passes.

use cf_notification_client::SealingKey;
use chrono::{DateTime, Datelike, Duration, NaiveDate, TimeZone, Utc};
use sea_orm::{ConnectionTrait, DatabaseConnection, TransactionTrait};
use serde_json::json;
use uuid::Uuid;

use crate::{control::stmt, http::error::ApiError, partner::emails};

/// Digests enqueued per pass (the rest go out on the next passes).
const BATCH: i64 = 200;
/// The send hour on Monday (UTC).
pub const SEND_HOUR: u32 = 8;

/// The Monday of `now`'s ISO week and whether the digest of that week is due (Monday
/// 08:00 UTC or later in the week).
pub fn week_of(now: DateTime<Utc>) -> (NaiveDate, bool) {
    let today = now.date_naive();
    let monday = today - Duration::days(i64::from(today.weekday().num_days_from_monday()));
    let due_at = Utc.from_utc_datetime(&monday.and_hms_opt(SEND_HOUR, 0, 0).expect("valid hour"));
    (monday, now >= due_at)
}

/// What one digest pass did.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct DigestReport {
    pub sent: usize,
}

/// Enqueues the digests of the current week still due (at most [`BATCH`] per pass).
pub async fn run(
    db: &DatabaseConnection,
    key: &SealingKey,
    now: DateTime<Utc>,
) -> Result<DigestReport, ApiError> {
    let mut report = DigestReport::default();
    let (week, due) = week_of(now);
    if !due {
        return Ok(report);
    }
    let start = Utc.from_utc_datetime(
        &(week - Duration::days(7))
            .and_hms_opt(0, 0, 0)
            .expect("midnight"),
    );
    let end = Utc.from_utc_datetime(&week.and_hms_opt(0, 0, 0).expect("midnight"));
    let accounts = db
        .query_all(stmt(
            "SELECT a.id, a.email FROM devplat_partner_accounts a \
             WHERE a.status = 'ACTIVE' AND a.weekly_digest \
               AND EXISTS (SELECT 1 FROM devplat_workspace_members m JOIN devplat_organizations o ON o.tenant_id = m.tenant_id \
                            WHERE m.user_id = a.id AND m.identity_kind = 'PARTNER' AND m.status = 'ACTIVE' \
                              AND m.role IN ('OWNER', 'ADMIN') AND o.state = 'ACTIVE') \
               AND NOT EXISTS (SELECT 1 FROM devplat_partner_digests d WHERE d.account_id = a.id AND d.week_start = $1) \
             ORDER BY a.id LIMIT $2",
            vec![week.into(), BATCH.into()],
        ))
        .await?;
    for r in accounts {
        let account: Uuid = r.try_get("", "id")?;
        let address: String = r.try_get("", "email")?;
        let txn = db.begin().await?;
        let claimed = txn
            .execute(stmt(
                "INSERT INTO devplat_partner_digests (account_id, week_start, sent_at, workspaces) \
                 SELECT $1, $2, $3, count(*) FROM devplat_workspace_members m \
                   JOIN devplat_organizations o ON o.tenant_id = m.tenant_id \
                  WHERE m.user_id = $1 AND m.identity_kind = 'PARTNER' AND m.status = 'ACTIVE' \
                    AND m.role IN ('OWNER', 'ADMIN') AND o.state = 'ACTIVE' \
                 HAVING count(*) > 0 \
                 ON CONFLICT (account_id, week_start) DO NOTHING",
                vec![account.into(), week.into(), now.into()],
            ))
            .await?
            .rows_affected();
        if claimed == 0 {
            txn.rollback().await?;
            continue;
        }
        let totals = txn
            .query_one(stmt(
                "WITH ws AS (SELECT m.tenant_id FROM devplat_workspace_members m \
                               JOIN devplat_organizations o ON o.tenant_id = m.tenant_id \
                              WHERE m.user_id = $1 AND m.identity_kind = 'PARTNER' AND m.status = 'ACTIVE' \
                                AND m.role IN ('OWNER', 'ADMIN') AND o.state = 'ACTIVE') \
                 SELECT (SELECT count(*) FROM ws) AS workspaces, \
                        (SELECT COALESCE(SUM(requests), 0)::bigint FROM devplat_request_rollups_hourly \
                          WHERE tenant_id IN (SELECT tenant_id FROM ws) AND hour >= $2 AND hour < $3) AS requests, \
                        (SELECT COALESCE(SUM(errors), 0)::bigint FROM devplat_request_rollups_hourly \
                          WHERE tenant_id IN (SELECT tenant_id FROM ws) AND hour >= $2 AND hour < $3) AS errors, \
                        (SELECT count(*) FROM devplat_alerts WHERE tenant_id IN (SELECT tenant_id FROM ws) \
                          AND kind = 'KEY_EXPIRING' AND resolved_at IS NULL) AS expiring",
                vec![account.into(), start.into(), end.into()],
            ))
            .await?
            .ok_or(ApiError(crate::http::error::ErrorCode::InternalError))?;
        let account_text = account.to_string();
        let week_text = week.format("%Y-%m-%d").to_string();
        emails::enqueue(
            &txn,
            key,
            emails::Email {
                event_type: emails::WEEKLY_DIGEST,
                key: &[&account_text, &week_text],
                principal: account,
                address: &address,
                account_id: Some(account),
                data: vec![
                    ("accountId", json!(account_text)),
                    (
                        "credentialsExpiringSoon",
                        json!(totals.try_get::<i64>("", "expiring")?),
                    ),
                    ("errors", json!(totals.try_get::<i64>("", "errors")?)),
                    ("requests", json!(totals.try_get::<i64>("", "requests")?)),
                    ("weekStart", json!(week_text)),
                    (
                        "workspaces",
                        json!(totals.try_get::<i64>("", "workspaces")?),
                    ),
                ],
                code: None,
                token: None,
                request_client: None,
                ttl: Duration::days(2),
            },
            None,
            now,
        )
        .await?;
        txn.commit().await?;
        report.sent += 1;
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_digest_is_due_from_monday_eight_utc() {
        let t = |s: &str| s.parse::<DateTime<Utc>>().unwrap();
        let monday = NaiveDate::from_ymd_opt(2026, 12, 7).unwrap();
        assert_eq!(week_of(t("2026-12-07T07:59:59Z")), (monday, false));
        assert_eq!(week_of(t("2026-12-07T08:00:00Z")), (monday, true));
        assert_eq!(week_of(t("2026-12-10T03:00:00Z")), (monday, true));
        assert_eq!(week_of(t("2026-12-13T23:59:59Z")), (monday, true));
        let next = NaiveDate::from_ymd_opt(2026, 12, 14).unwrap();
        assert_eq!(week_of(t("2026-12-14T00:00:00Z")), (next, false));
    }
}
