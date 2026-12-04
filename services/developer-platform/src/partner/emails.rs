//! Partner emails (ADR 0075): sign-in codes, invitations, new-device notices, welcome,
//! alerts, digests, ticket replies and go-live decisions, each one Notification Service
//! event whose secret parts (code, token) AND address are sealed (HPKE) to that service's
//! key when the email is enqueued. The row keeps the sealed envelope only while
//! `PENDING`; the worker relays due rows in batches, exactly like owner deliveries
//! (`control::owner_delivery`).

use cf_notification_client::{
    seal::SealedPlaintext, EnvelopeBuilder, Producer, RouteRef, SealingKey, ROUTING_PROTOCOL,
};
use chrono::{DateTime, Duration, SecondsFormat, Utc};
use sea_orm::{ConnectionTrait, DatabaseConnection, DbErr, TransactionTrait};
use serde_json::Value;
use uuid::Uuid;

use crate::{
    control::{owner_delivery::mask_email, stmt},
    http::error::{ApiError, ErrorCode},
    notification_publications::{
        backoff, decision_id, event_id, IngestResult, NotificationEventSink, PublishFailure,
        ROUTING_VERSION,
    },
};

pub const SIGN_IN_CODE: &str = "developer-platform.partner.sign-in-code.requested";
pub const INVITATION: &str = "developer-platform.partner.invitation.email-requested";
pub const NEW_SIGN_IN: &str = "developer-platform.partner.new-sign-in";
pub const WELCOME: &str = "developer-platform.partner.welcome";
pub const ALERT_FIRED: &str = "developer-platform.partner.alert.fired";
pub const WEEKLY_DIGEST: &str = "developer-platform.partner.weekly-digest";
pub const TICKET_REPLIED: &str = "developer-platform.partner.ticket.replied";
pub const GO_LIVE_DECIDED: &str = "developer-platform.partner.go-live.decided";

/// Settled rows are kept this long, then purged.
pub const RETENTION: Duration = Duration::days(30);
const BATCH: i64 = 100;

/// One partner email to enqueue.
pub struct Email<'a> {
    pub event_type: &'static str,
    /// Deterministic parts of the event id (a re-enqueue is a duplicate).
    pub key: &'a [&'a str],
    /// The email principal's id (`meeting-email-principal:<id>`).
    pub principal: Uuid,
    pub address: &'a str,
    pub account_id: Option<Uuid>,
    /// `ids / enums / numbers` only.
    pub data: Vec<(&'static str, Value)>,
    pub code: Option<&'a str>,
    pub token: Option<&'a str>,
    pub request_client: Option<&'a str>,
    /// How long the email may wait before it is pointless.
    pub ttl: Duration,
}

fn rfc3339(t: DateTime<Utc>) -> String {
    t.to_rfc3339_opts(SecondsFormat::Secs, true)
}

/// Builds, seals and records one email in `db` (the caller's transaction).
pub async fn enqueue<C: ConnectionTrait>(
    db: &C,
    key: &SealingKey,
    email: Email<'_>,
    correlation_id: Option<&str>,
    now: DateTime<Utc>,
) -> Result<(), ApiError> {
    let event = event_id(email.event_type, email.key);
    let expires_at = now + email.ttl;
    let route = RouteRef {
        decision_id: decision_id(&event),
        routing_version: ROUTING_VERSION,
        protocol: ROUTING_PROTOCOL,
    };
    let mut secret = SealedPlaintext::default().with_address(email.address);
    if let Some(c) = email.code {
        secret = secret.with_code(c);
    }
    if let Some(t) = email.token {
        secret = secret.with_token(t);
    }
    if let Some(rc) = email.request_client {
        secret = secret.with_request_client(rc);
    }
    let mut b = EnvelopeBuilder::new(
        Producer::DeveloperPlatform,
        email.event_type,
        &rfc3339(now),
        route,
    )
    .map_err(|_| ApiError(ErrorCode::InternalError))?
    .event_id(event.clone())
    .subject(email.principal, Some(1))
    .recipient(format!("meeting-email-principal:{}", email.principal))
    .dedupe_key(format!("{}:{}", email.event_type, email.key.join(":")))
    .expires_at(rfc3339(expires_at));
    if let Some(c) = correlation_id {
        b = b.correlation_id(c.to_string());
    }
    for (k, v) in email.data {
        b = b.data(k, v);
    }
    let envelope = b.secret(secret).build_sealed(key).map_err(|e| {
        tracing::error!(error = %e, event_type = email.event_type, "partner email refused by the envelope contract");
        ApiError(ErrorCode::InternalError)
    })?;
    let envelope =
        serde_json::to_value(envelope).map_err(|_| ApiError(ErrorCode::InternalError))?;
    db.execute(stmt(
        "INSERT INTO devplat_partner_emails (id, event_type, account_id, recipient_masked, event_id, \
           envelope, next_attempt_at, expires_at, created_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $7) ON CONFLICT (event_id) DO NOTHING",
        vec![
            Uuid::new_v4().into(),
            email.event_type.into(),
            email.account_id.into(),
            mask_email(email.address).into(),
            event.into(),
            envelope.into(),
            now.into(),
            expires_at.into(),
        ],
    ))
    .await?;
    Ok(())
}

/// What one relay pass did.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct RelayReport {
    pub sent: usize,
    pub failed: usize,
    pub retried: usize,
    pub expired: u64,
}

async fn expire_unsent<C: ConnectionTrait>(db: &C, now: DateTime<Utc>) -> Result<u64, DbErr> {
    Ok(db
        .execute(stmt(
            "UPDATE devplat_partner_emails SET delivery_state = 'EXPIRED', envelope = NULL, \
               last_error = 'EXPIRED', completed_at = $1 \
             WHERE delivery_state = 'PENDING' AND expires_at <= $1",
            vec![now.into()],
        ))
        .await?
        .rows_affected())
}

/// One relay pass: due PENDING rows (≤ 100, `FOR UPDATE SKIP LOCKED`) go to the
/// Notification Service as one batch and settle in the same transaction.
pub async fn relay_due(
    db: &DatabaseConnection,
    sink: &dyn NotificationEventSink,
    now: DateTime<Utc>,
) -> Result<RelayReport, DbErr> {
    let mut report = RelayReport {
        expired: expire_unsent(db, now).await?,
        ..Default::default()
    };
    let txn = db.begin().await?;
    let rows = txn
        .query_all(stmt(
            "SELECT id, event_id, envelope, attempts FROM devplat_partner_emails \
             WHERE delivery_state = 'PENDING' AND next_attempt_at <= $1 AND expires_at > $1 \
             ORDER BY next_attempt_at, created_at LIMIT $2 FOR UPDATE SKIP LOCKED",
            vec![now.into(), BATCH.into()],
        ))
        .await?;
    if rows.is_empty() {
        txn.rollback().await?;
        return Ok(report);
    }
    let mut due: Vec<(Uuid, String, i32)> = Vec::with_capacity(rows.len());
    let mut events = Vec::with_capacity(rows.len());
    for r in &rows {
        due.push((
            r.try_get("", "id")?,
            r.try_get("", "event_id")?,
            r.try_get("", "attempts")?,
        ));
        events.push(r.try_get::<Value>("", "envelope")?);
    }
    let settle = |id: Uuid, state: &str, error: Option<&str>| {
        stmt(
            "UPDATE devplat_partner_emails SET delivery_state = $2, envelope = NULL, last_error = $3, \
               attempts = attempts + 1, completed_at = $4, \
               sent_at = CASE WHEN $2 = 'SENT' THEN $4 ELSE NULL END WHERE id = $1",
            vec![
                id.into(),
                state.into(),
                error.map(str::to_string).into(),
                now.into(),
            ],
        )
    };
    let retry = |id: Uuid, attempts: i32, error: &str| {
        stmt(
            "UPDATE devplat_partner_emails SET attempts = $2, last_error = $3, next_attempt_at = $4 WHERE id = $1",
            vec![
                id.into(),
                (attempts + 1).into(),
                error.into(),
                (now + backoff(attempts + 1)).into(),
            ],
        )
    };
    match sink.ingest(&events).await {
        Ok(results) => {
            for (id, event, attempts) in &due {
                let r: Option<&IngestResult> = results.iter().find(|r| &r.event_id == event);
                match r.map(|r| r.outcome.as_str()) {
                    Some("ACCEPTED" | "DUPLICATE" | "HELD") => {
                        txn.execute(settle(*id, "SENT", None)).await?;
                        report.sent += 1;
                    }
                    Some("REJECTED") => {
                        txn.execute(settle(*id, "FAILED", Some("REJECTED"))).await?;
                        report.failed += 1;
                    }
                    _ => {
                        txn.execute(retry(*id, *attempts, "NO_RESULT")).await?;
                        report.retried += 1;
                    }
                }
            }
        }
        Err(PublishFailure::Rejected) => {
            for (id, _, _) in &due {
                txn.execute(settle(*id, "FAILED", Some("CONTRACT_REJECTED")))
                    .await?;
                report.failed += 1;
            }
        }
        Err(PublishFailure::Unavailable) | Err(PublishFailure::NotConfigured) => {
            for (id, _, attempts) in &due {
                txn.execute(retry(*id, *attempts, "UNAVAILABLE")).await?;
                report.retried += 1;
            }
        }
    }
    txn.commit().await?;
    Ok(report)
}

/// Maintenance: expires unsent emails and purges at most `batch` settled rows past
/// [`RETENTION`]; also purges spent sign-in challenges and sign-up tokens (their address
/// lives only as long as they can be used) and sessions expired for 30 days.
pub async fn maintain(
    db: &DatabaseConnection,
    now: DateTime<Utc>,
    batch: i64,
) -> Result<(u64, u64), DbErr> {
    let expired = expire_unsent(db, now).await?;
    let mut purged = db
        .execute(stmt(
            "DELETE FROM devplat_partner_emails WHERE id IN (SELECT id FROM devplat_partner_emails \
              WHERE delivery_state <> 'PENDING' AND completed_at < $1 ORDER BY completed_at LIMIT $2)",
            vec![(now - RETENTION).into(), batch.into()],
        ))
        .await?
        .rows_affected();
    purged += db
        .execute(stmt(
            "DELETE FROM devplat_partner_challenges WHERE id IN (SELECT id FROM devplat_partner_challenges \
              WHERE expires_at < $1 ORDER BY expires_at LIMIT $2)",
            vec![(now - Duration::hours(1)).into(), batch.into()],
        ))
        .await?
        .rows_affected();
    purged += db
        .execute(stmt(
            "DELETE FROM devplat_partner_signup_tokens WHERE id IN (SELECT id FROM devplat_partner_signup_tokens \
              WHERE expires_at < $1 ORDER BY expires_at LIMIT $2)",
            vec![(now - Duration::hours(1)).into(), batch.into()],
        ))
        .await?
        .rows_affected();
    purged += db
        .execute(stmt(
            "DELETE FROM devplat_partner_sessions WHERE id IN (SELECT id FROM devplat_partner_sessions \
              WHERE refresh_expires_at < $1 ORDER BY refresh_expires_at LIMIT $2)",
            vec![(now - Duration::days(30)).into(), batch.into()],
        ))
        .await?
        .rows_affected();
    Ok((expired, purged))
}
