//! Channel post notices for the Notification Service (ADR 0072, amended): "a channel you
//! follow posted" (`messaging.channel.post_published`, catalogue #51), one per follower.
//!
//! Written in the publishing transaction (a post, or a scheduled post when the sweep
//! publishes it) only while enabled (`MESSAGING_CHANNEL_NOTICES=on` with
//! `CF_NOTIFICATIONS_BASE_URL`; [`AppState::channel_notices`]) and relayed like the status
//! and community notices: ids only (the channel and the post), addressed to the follower's
//! CF Meet account.
//!
//! Who: every follower of the channel who has not muted it, except the post's author, the
//! channel's owner and its admins, and anyone with a Messaging block (either way) with the
//! author or the owner.
//!
//! Fan-out bound: the notices of one post are written by ONE `INSERT … SELECT` (batched in
//! the database, never a row per round trip) and capped at [`MAX_FANOUT`] followers per
//! post, the most recently active first (latest `last_read_at`). Followers beyond the cap
//! get no push for that post; the channel's unread count still shows it. The relay sends
//! [`MAX_BATCH`] envelopes per Notification Service call and resolves CF Meet accounts once
//! per batch and scope, up to [`PASSES`] batches per tick, so a capped post drains in
//! minutes without a request per follower.
//!
//! A notice whose subject no longer applies when it is relayed (the post deleted, the
//! follower unfollowed, muted, became an admin or blocked, the channel suspended or banned,
//! a document found infected) is `SKIPPED`. A post whose document is still waiting for its
//! malware scan is held (retried) until the scan is clean, so nobody is told about a file
//! they cannot open yet.

use std::{collections::HashMap, sync::Arc, time::Duration as StdDuration};

use cf_notification_client::{envelope::Scope, EnvelopeBuilder, Producer, RouteRef};
use chrono::{DateTime, Duration, SecondsFormat, Utc};
use sea_orm::{ConnectionTrait, DatabaseTransaction, FromQueryResult, TransactionTrait};
use serde_json::Value;
use uuid::Uuid;

use crate::{
    db,
    error::Result,
    identity::TrustedContext,
    notification_fence::ROUTING_PROTOCOL,
    notification_publications::{IngestResult, NotificationEventSink, PublishFailure},
    realtime::push::{EntitledRecipient, WakeupAuthorization},
    state::AppState,
};

pub const EVENT_TYPE: &str = "messaging.channel.post_published";
pub const LIFETIME: Duration = Duration::hours(24);
pub const RETENTION: Duration = Duration::days(7);
/// Envelopes per Notification Service call (its I1 batch limit).
pub const MAX_BATCH: usize = 100;
/// Batches per relay tick.
pub const PASSES: usize = 20;
/// Most followers one post notifies (the most recently active first).
pub const MAX_FANOUT: i64 = 10_000;
pub const METRIC: &str = "messaging_channel_notices_total";

/// The poster's authenticated scope, kept with a scheduled post so the sweep can write its
/// notices later (Platform Access is asked for CF Meet accounts in that scope).
#[derive(Debug, Clone)]
pub struct NoticeScope {
    pub service_account_id: Uuid,
    pub environment_kind: String,
    pub first_party: bool,
}

impl NoticeScope {
    pub fn of(ctx: &TrustedContext) -> Self {
        Self {
            service_account_id: ctx.scope.service_account_id,
            environment_kind: ctx.scope.environment_kind.as_str().to_string(),
            first_party: ctx.first_party,
        }
    }
}

/// Writes the notices of a just-published post (one statement, at most [`MAX_FANOUT`]
/// followers; idempotent per post and follower). Nothing unless `enabled`
/// ([`AppState::channel_notices`]). Returns how many were written.
pub async fn fan_out<C: ConnectionTrait>(
    txn: &C,
    enabled: bool,
    scope: &NoticeScope,
    channel_id: Uuid,
    post_id: Uuid,
    author: Uuid,
    now: DateTime<Utc>,
) -> Result<u64> {
    if !enabled {
        return Ok(0);
    }
    let written = db::exec(
        txn,
        &format!(
            "INSERT INTO messaging_channel_notices (id, event_id, post_id, channel_id, tenant_id, application_id, \
               environment_id, principal_id, service_account_id, environment_kind, first_party, next_attempt_at, \
               occurred_at, created_at, expires_at) \
             SELECT gen_random_uuid(), 'evt_' || replace(gen_random_uuid()::text, '-', ''), $1, c.id, c.tenant_id, \
                    c.application_id, c.environment_id, f.principal_id, $3, $4, $5, $6, $6, $6, $7 \
               FROM messaging_channels c \
               JOIN messaging_channel_followers f ON f.channel_id = c.id \
              WHERE c.id = $2 AND c.moderation_state IN ('ACTIVE', 'RESTRICTED') AND NOT f.muted \
                AND f.principal_id <> $8 AND f.principal_id <> c.owner_principal_id \
                AND NOT EXISTS (SELECT 1 FROM messaging_channel_admins a \
                                 WHERE a.channel_id = c.id AND a.principal_id = f.principal_id) \
                AND NOT EXISTS (SELECT 1 FROM messaging_blocks b WHERE b.environment_id = c.environment_id \
                      AND ((b.blocker_principal_id = f.principal_id AND b.blocked_principal_id IN ($8, c.owner_principal_id)) \
                        OR (b.blocked_principal_id = f.principal_id AND b.blocker_principal_id IN ($8, c.owner_principal_id)))) \
              ORDER BY f.last_read_at DESC \
              LIMIT {MAX_FANOUT} \
             ON CONFLICT DO NOTHING"
        ),
        vec![
            post_id.into(),
            channel_id.into(),
            scope.service_account_id.into(),
            scope.environment_kind.clone().into(),
            scope.first_party.into(),
            now.into(),
            (now + LIFETIME).into(),
            author.into(),
        ],
    )
    .await?;
    if written > 0 {
        crate::metrics::inc(METRIC, &[("outcome", "written")]);
    }
    Ok(written)
}

#[derive(Debug, Clone, FromQueryResult)]
struct Row {
    id: Uuid,
    event_id: String,
    post_id: Uuid,
    channel_id: Uuid,
    tenant_id: Uuid,
    application_id: Uuid,
    environment_id: Uuid,
    principal_id: Uuid,
    service_account_id: Uuid,
    environment_kind: String,
    first_party: bool,
    envelope: Option<Value>,
    attempts: i32,
    occurred_at: DateTime<Utc>,
    expires_at: DateTime<Utc>,
    /// The post, the follow (not muted, not an admin, no block) and the channel still apply.
    still_relevant: bool,
    /// The post's document is still waiting for its malware scan.
    scan_pending: bool,
}

fn rfc3339(t: DateTime<Utc>) -> String {
    t.to_rfc3339_opts(SecondsFormat::Micros, true)
}

/// Due notices with whether they still apply. `scan_pending` holds a notice of a post whose
/// document is not scanned yet; an INFECTED one makes it irrelevant.
const DUE: &str = "SELECT n.id, n.event_id, n.post_id, n.channel_id, n.tenant_id, n.application_id, n.environment_id, \
        n.principal_id, n.service_account_id, n.environment_kind, n.first_party, n.envelope, n.attempts, \
        n.occurred_at, n.expires_at, \
        (EXISTS (SELECT 1 FROM messaging_channel_posts p \
                   JOIN messaging_channels c ON c.id = p.channel_id \
                   JOIN messaging_channel_followers f ON f.channel_id = c.id AND f.principal_id = n.principal_id \
                  WHERE p.id = n.post_id AND c.moderation_state IN ('ACTIVE', 'RESTRICTED') AND NOT f.muted \
                    AND NOT EXISTS (SELECT 1 FROM messaging_channel_admins a \
                                     WHERE a.channel_id = c.id AND a.principal_id = n.principal_id) \
                    AND NOT EXISTS (SELECT 1 FROM messaging_social_media m \
                                     WHERE m.id = p.media_id AND m.scan_status = 'INFECTED') \
                    AND NOT EXISTS (SELECT 1 FROM messaging_blocks b WHERE b.environment_id = c.environment_id \
                          AND ((b.blocker_principal_id = n.principal_id \
                                AND b.blocked_principal_id IN (p.author_principal_id, c.owner_principal_id)) \
                            OR (b.blocked_principal_id = n.principal_id \
                                AND b.blocker_principal_id IN (p.author_principal_id, c.owner_principal_id)))))) \
          IS TRUE AS still_relevant, \
        EXISTS (SELECT 1 FROM messaging_channel_posts p JOIN messaging_social_media m ON m.id = p.media_id \
                 WHERE p.id = n.post_id AND m.scan_status = 'PENDING') AS scan_pending \
   FROM messaging_channel_notices n \
  WHERE n.state = 'PENDING' AND n.next_attempt_at <= $1 AND n.expires_at > $1 \
  ORDER BY n.next_attempt_at LIMIT $2 FOR UPDATE OF n SKIP LOCKED";

async fn settle(
    txn: &DatabaseTransaction,
    id: Uuid,
    state_: &str,
    outcome: Option<&str>,
    error: Option<&str>,
    now: DateTime<Utc>,
) -> Result<()> {
    db::exec(
        txn,
        "UPDATE messaging_channel_notices SET state = $2, outcome = $3, last_error = $4, attempts = attempts + 1, \
           completed_at = $5 WHERE id = $1",
        vec![
            id.into(),
            state_.into(),
            outcome.map(str::to_owned).into(),
            error.map(str::to_owned).into(),
            now.into(),
        ],
    )
    .await?;
    Ok(())
}

async fn retry(
    txn: &DatabaseTransaction,
    row: &Row,
    error: &str,
    now: DateTime<Utc>,
) -> Result<()> {
    let attempts = row.attempts + 1;
    let next = now + Duration::seconds((1i64 << attempts.clamp(0, 9)).min(300));
    db::exec(
        txn,
        "UPDATE messaging_channel_notices SET attempts = $2, last_error = $3, next_attempt_at = $4 WHERE id = $1",
        vec![row.id.into(), attempts.into(), error.into(), next.into()],
    )
    .await?;
    Ok(())
}

fn build(row: &Row, recipient: String) -> Option<Value> {
    let built = EnvelopeBuilder::new(
        Producer::Messaging,
        EVENT_TYPE,
        &rfc3339(row.occurred_at),
        RouteRef {
            decision_id: row.id,
            routing_version: 1,
            protocol: ROUTING_PROTOCOL,
        },
    )
    .ok()?
    .event_id(row.event_id.clone())
    .correlation_id(format!("corr_{}", row.id.simple()))
    .scope(Scope {
        tenant_id: row.tenant_id,
        application_id: row.application_id,
        environment_id: row.environment_id,
    })
    .subject(row.channel_id, None)
    .recipient(recipient)
    .dedupe_key(format!("{EVENT_TYPE}:{}:{}", row.post_id, row.principal_id))
    .idempotency_key(row.event_id.clone())
    .expires_at(rfc3339(row.expires_at))
    .data("channelId", row.channel_id.to_string())
    .data("postId", row.post_id.to_string())
    .build()
    .ok()?;
    serde_json::to_value(built).ok()
}

/// The authenticated scope a notice was written in (Platform Access is asked per scope).
type ScopeKey = (Uuid, Uuid, Uuid, Uuid, String, bool);

/// CF Meet account references per scope; `None`: Platform Access unavailable (retried).
type Accounts = HashMap<ScopeKey, Option<HashMap<Uuid, String>>>;

/// The CF Meet accounts of the followers in `rows` that need an envelope, asked once per
/// authenticated scope.
async fn accounts(state: &AppState, rows: &[&Row]) -> Accounts {
    let mut groups: HashMap<ScopeKey, Vec<Uuid>> = HashMap::new();
    for r in rows {
        groups.entry(key(r)).or_default().push(r.principal_id);
    }
    let mut out = HashMap::new();
    for (k, principals) in groups {
        let decision = WakeupAuthorization {
            tenant_id: k.0,
            application_id: k.1,
            environment_id: k.2,
            conversation_active: true,
            security_profile: "MANAGED".into(),
            context_class: "GROUP".into(),
            sender: None,
            initiating_service_account_id: Some(k.3),
            environment_kind: Some(k.4.clone()),
            first_party: k.5,
            candidates: principals.clone(),
            entitled: principals
                .iter()
                .map(|p| EntitledRecipient {
                    principal_id: *p,
                    mentions_recipient: false,
                })
                .collect(),
        };
        let found = crate::notifications::account_refs(state, &decision)
            .await
            .ok();
        out.insert(k, found);
    }
    out
}

fn key(r: &Row) -> ScopeKey {
    (
        r.tenant_id,
        r.application_id,
        r.environment_id,
        r.service_account_id,
        r.environment_kind.clone(),
        r.first_party,
    )
}

/// One relay pass over at most `limit` (≤ [`MAX_BATCH`]) due notices. Returns how many
/// were taken up (sent, skipped, held or retried).
pub async fn relay_due(
    state: &AppState,
    sink: &dyn NotificationEventSink,
    limit: usize,
) -> Result<usize> {
    let txn = state.db.begin().await?;
    let now = state.now();
    let rows: Vec<Row> = db::all(
        &txn,
        DUE,
        vec![now.into(), (limit.min(MAX_BATCH) as i64).into()],
    )
    .await?;
    let taken = rows.len();
    let mut pending: Vec<Row> = Vec::new();
    for row in rows {
        if !row.still_relevant {
            settle(
                &txn,
                row.id,
                "SKIPPED",
                None,
                Some("NO_LONGER_RELEVANT"),
                now,
            )
            .await?;
            crate::metrics::inc(METRIC, &[("outcome", "skipped")]);
        } else if row.scan_pending {
            retry(&txn, &row, "SCAN_PENDING", now).await?;
        } else {
            pending.push(row);
        }
    }
    let unbuilt: Vec<&Row> = pending.iter().filter(|r| r.envelope.is_none()).collect();
    let accounts = accounts(state, &unbuilt).await;
    let mut ready: Vec<(&Row, Value)> = Vec::new();
    for row in &pending {
        let envelope = match &row.envelope {
            Some(e) => e.clone(),
            None => match accounts.get(&key(row)) {
                Some(Some(found)) => match found.get(&row.principal_id) {
                    Some(recipient) => match build(row, recipient.clone()) {
                        Some(e) => e,
                        None => {
                            settle(&txn, row.id, "DEAD", None, Some("ENVELOPE_INVALID"), now)
                                .await?;
                            crate::metrics::inc(METRIC, &[("outcome", "dead")]);
                            continue;
                        }
                    },
                    None => {
                        settle(
                            &txn,
                            row.id,
                            "SKIPPED",
                            None,
                            Some("NO_ACCOUNT_RECIPIENT"),
                            now,
                        )
                        .await?;
                        crate::metrics::inc(METRIC, &[("outcome", "skipped")]);
                        continue;
                    }
                },
                _ => {
                    retry(&txn, row, "PRINCIPALS_UNAVAILABLE", now).await?;
                    continue;
                }
            },
        };
        db::exec(
            &txn,
            "UPDATE messaging_channel_notices SET envelope = $2 WHERE id = $1",
            vec![row.id.into(), envelope.clone().into()],
        )
        .await?;
        ready.push((row, envelope));
    }
    if !ready.is_empty() {
        let events: Vec<Value> = ready.iter().map(|(_, e)| e.clone()).collect();
        match sink.ingest(&events, false).await {
            Ok(results) => {
                let by_id: HashMap<&str, &IngestResult> =
                    results.iter().map(|r| (r.event_id.as_str(), r)).collect();
                for (row, _) in &ready {
                    match by_id.get(row.event_id.as_str()) {
                        Some(r)
                            if matches!(r.outcome.as_str(), "ACCEPTED" | "DUPLICATE" | "HELD") =>
                        {
                            settle(&txn, row.id, "ACKED", Some(&r.outcome), None, now).await?;
                            crate::metrics::inc(METRIC, &[("outcome", "acked")]);
                        }
                        Some(r) if r.outcome == "REJECTED" => {
                            settle(
                                &txn,
                                row.id,
                                "DEAD",
                                Some("REJECTED"),
                                Some("REJECTED"),
                                now,
                            )
                            .await?;
                            crate::metrics::inc(METRIC, &[("outcome", "dead")]);
                        }
                        _ => retry(&txn, row, "NO_RESULT", now).await?,
                    }
                }
            }
            Err(PublishFailure::Rejected) => {
                for (row, _) in &ready {
                    settle(&txn, row.id, "DEAD", None, Some("CONTRACT_REJECTED"), now).await?;
                }
            }
            Err(PublishFailure::Unavailable) => {
                for (row, _) in &ready {
                    retry(&txn, row, "UNAVAILABLE", now).await?;
                }
            }
            Err(PublishFailure::NotConfigured) => {
                for (row, _) in &ready {
                    retry(&txn, row, "NOT_CONFIGURED", now).await?;
                }
            }
        }
    }
    txn.commit().await?;
    Ok(taken)
}

/// Expires overdue notices and deletes settled ones past retention.
pub async fn maintain(state: &AppState, batch: i64) -> Result<()> {
    let now = state.now();
    db::exec(
        &state.db,
        "UPDATE messaging_channel_notices SET state = 'EXPIRED', last_error = 'EXPIRED', completed_at = $1 \
          WHERE state = 'PENDING' AND expires_at <= $1",
        vec![now.into()],
    )
    .await?;
    db::exec(
        &state.db,
        "DELETE FROM messaging_channel_notices WHERE id IN (SELECT id FROM messaging_channel_notices \
          WHERE state <> 'PENDING' AND completed_at < $1 ORDER BY completed_at LIMIT $2)",
        vec![(now - RETENTION).into(), batch.into()],
    )
    .await?;
    Ok(())
}

/// The relay loop (spawned only when channel notices are enabled): up to [`PASSES`] full
/// batches per tick, then the interval.
pub async fn run(state: AppState, sink: Arc<dyn NotificationEventSink>, interval: StdDuration) {
    loop {
        for _ in 0..PASSES {
            match relay_due(&state, sink.as_ref(), MAX_BATCH).await {
                Ok(n) if n == MAX_BATCH => continue,
                Ok(_) => break,
                Err(e) => {
                    tracing::warn!(error = %e, "channel notice relay pass failed");
                    break;
                }
            }
        }
        if let Err(e) = maintain(&state, 500).await {
            tracing::warn!(error = %e, "channel notice maintenance failed");
        }
        tokio::time::sleep(interval).await;
    }
}
