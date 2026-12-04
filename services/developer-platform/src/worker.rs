//! Worker foundation: the Developer Platform's own background loop (no generic
//! mega-worker). Each pass records the instance's heartbeat; Section 50+ jobs plug into
//! [`run_once_with`] (Section 53: the central webhook delivery pass; Section 15: the
//! Platform Access reconciliation of organization creations and renames).

use std::{sync::Arc, time::Duration};

use chrono::{DateTime, Utc};
use sea_orm::{ConnectionTrait, DatabaseConnection, DbBackend, DbErr, Statement};

use crate::{
    control::{
        credential_lifecycle::{self, CredentialLifecycleSettings, SweepReport},
        owner_delivery,
    },
    notification_publications::{self, NotificationEventSink, PublicationReport},
    platform_access::PlatformAccessPort,
    reference_reconciliation::{self, ReferenceReport},
    webhooks::WebhookService,
};

/// The worker's periodic jobs: each runs at most once per interval across every worker
/// instance (`devplat_worker_schedules`). [`Default`]: none (the foundation loop only).
#[derive(Debug, Clone)]
pub struct PeriodicJobs {
    /// Section 15 (PLT-008): credential lifecycle webhooks.
    pub credential_lifecycle: CredentialLifecycleSettings,
    /// DATA-017: report-only reference reconciliation (None: off).
    pub reference_reconciliation_interval: Option<Duration>,
    /// DATA-017: ids of each kind verified at Platform Access per report.
    pub reference_reconciliation_remote_limit: u64,
    /// Notification Service N7 / N11 (None: `CF_NOTIFICATIONS_BASE_URL` unset — nothing is
    /// enqueued, relayed or maintained).
    pub notifications: Option<NotificationJobs>,
    /// P9: bounded retention purge (default here: off; the worker binary reads
    /// `DEVELOPER_PLATFORM_RETENTION_*`, on by default).
    pub retention: crate::retention::RetentionSettings,
    /// ADR 0064 (`DEVELOPER_PLATFORM_INSTALL_EVENTS_ENABLED`, None: off): the Platform
    /// Access `APP_GRANT` projection and the app lifecycle events.
    pub app_grants: Option<AppGrantJobs>,
    /// ADR 0068 A7 (`CF_ADMIN_BRIDGE_BASE_URL`, None: off): owner events to the admin
    /// bridge (the worker's own state changes are recorded too, and the outbox is posted).
    pub bridge_events: Option<BridgeEventJobs>,
    /// ADR 0075 P4 (`DEVELOPER_PLATFORM_INSIGHTS_ENABLED`, None: off): request-log purge,
    /// alert evaluation and the weekly digest.
    pub insights: Option<crate::insights::worker::InsightsJobs>,
}

/// The admin bridge's events listener.
#[derive(Clone)]
pub struct BridgeEventJobs {
    pub sink: Arc<dyn crate::bridge_events::BridgeEventSink>,
}

impl std::fmt::Debug for BridgeEventJobs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BridgeEventJobs").finish_non_exhaustive()
    }
}

impl PeriodicJobs {
    /// Whether this worker records owner events with its own state changes.
    pub fn bridge_events(&self) -> crate::bridge_events::BridgeEvents {
        if self.bridge_events.is_some() {
            crate::bridge_events::BridgeEvents::ON
        } else {
            crate::bridge_events::BridgeEvents::OFF
        }
    }
}

/// The install projection's Platform Access port.
#[derive(Clone)]
pub struct AppGrantJobs {
    pub port: Arc<dyn crate::apps::port::PlatformOAuthPort>,
}

impl std::fmt::Debug for AppGrantJobs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AppGrantJobs").finish_non_exhaustive()
    }
}

impl Default for PeriodicJobs {
    fn default() -> Self {
        Self {
            credential_lifecycle: CredentialLifecycleSettings::disabled(),
            reference_reconciliation_interval: None,
            reference_reconciliation_remote_limit: 0,
            notifications: None,
            retention: crate::retention::RetentionSettings::disabled(),
            app_grants: None,
            bridge_events: None,
            insights: None,
        }
    }
}

/// The worker's Notification Service jobs: the publication relay (every pass), its
/// hourly maintenance and, when routed, the credential notice sweep.
#[derive(Clone)]
pub struct NotificationJobs {
    /// I1 of the Notification Service.
    pub sink: Arc<dyn NotificationEventSink>,
    /// `DEVELOPER_PLATFORM_NOTIFICATIONS_CREDENTIAL_ROUTE=notification-service` (default).
    pub credential_notices: bool,
}

impl std::fmt::Debug for NotificationJobs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NotificationJobs")
            .field("credential_notices", &self.credential_notices)
            .finish_non_exhaustive()
    }
}

/// Publications relayed per pass.
pub const NOTIFICATION_BATCH: usize = 500;

/// Notification Service N7 / N11: one credential notice sweep when its interval has
/// elapsed (`DEVELOPER_PLATFORM_CREDENTIAL_LIFECYCLE_*` settings, its own schedule).
pub async fn credential_notification_pass(
    db: &DatabaseConnection,
    platform: &dyn PlatformAccessPort,
    settings: &CredentialLifecycleSettings,
    now: DateTime<Utc>,
) -> Option<SweepReport> {
    if !settings.enabled {
        return None;
    }
    let job = credential_lifecycle::NOTIFICATION_JOB;
    match claim_schedule(db, job, settings.interval, now).await {
        Ok(true) => {}
        Ok(false) => return None,
        Err(e) => {
            tracing::warn!(summary = %crate::db::summarize_db_error(&e), "credential notice sweep not claimed");
            return None;
        }
    }
    let result = credential_lifecycle::notification_sweep_once(db, platform, settings, now).await;
    let outcome = match &result {
        Ok(r) if r.unavailable > 0 || r.inconsistent > 0 => "ATTENTION",
        Ok(_) => "SUCCEEDED",
        Err(_) => "FAILED",
    };
    if let Err(e) = complete_schedule(db, job, outcome, Utc::now()).await {
        tracing::warn!(summary = %crate::db::summarize_db_error(&e), "credential notice sweep outcome not recorded");
    }
    match result {
        Ok(r) => {
            tracing::info!(
                environments = r.environments,
                unavailable = r.unavailable,
                examined = r.examined,
                enqueued = r.notified,
                deduplicated = r.deduplicated,
                inconsistent = r.inconsistent,
                "credential notice sweep (Notification Service)"
            );
            Some(r)
        }
        Err(e) => {
            tracing::warn!(code = e.0.as_str(), "credential notice sweep failed");
            None
        }
    }
}

/// Notification Service N7 / N11: one relay pass of the publication outbox, and its
/// maintenance (expiry, purge) at most hourly across worker instances.
pub async fn notification_publication_pass(
    db: &DatabaseConnection,
    sink: &dyn NotificationEventSink,
    now: DateTime<Utc>,
) -> Option<PublicationReport> {
    if let Ok(true) = claim_schedule(
        db,
        notification_publications::MAINTENANCE_JOB,
        Duration::from_secs(3600),
        now,
    )
    .await
    {
        let outcome = match notification_publications::maintain(db, now, 1_000).await {
            Ok((expired, purged)) => {
                if expired + purged > 0 {
                    tracing::info!(expired, purged, "notification publication maintenance");
                }
                "SUCCEEDED"
            }
            Err(e) => {
                tracing::warn!(summary = %crate::db::summarize_db_error(&e), "notification publication maintenance failed");
                "FAILED"
            }
        };
        let _ = complete_schedule(
            db,
            notification_publications::MAINTENANCE_JOB,
            outcome,
            Utc::now(),
        )
        .await;
    }
    match notification_publications::relay_due(db, sink, NOTIFICATION_BATCH, now).await {
        Ok(r) => {
            if r != PublicationReport::default() {
                tracing::info!(
                    acked = r.acked,
                    retried = r.retried,
                    dead = r.dead,
                    skipped = r.skipped,
                    expired = r.expired,
                    not_configured = r.not_configured,
                    "notification publication relay pass"
                );
            }
            Some(r)
        }
        Err(e) => {
            tracing::warn!(summary = %crate::db::summarize_db_error(&e), "notification publication relay pass failed");
            None
        }
    }
}

/// ADR 0068 A7: one publisher pass of the owner events outbox, and its purge at most
/// hourly across worker instances.
pub async fn bridge_event_pass(
    db: &DatabaseConnection,
    sink: &dyn crate::bridge_events::BridgeEventSink,
    now: DateTime<Utc>,
) -> Option<crate::bridge_events::PublishReport> {
    use crate::bridge_events as be;
    if let Ok(true) = claim_schedule(db, be::MAINTENANCE_JOB, Duration::from_secs(3600), now).await
    {
        let outcome = match be::purge(db, now, 5_000).await {
            Ok(purged) => {
                if purged > 0 {
                    tracing::info!(purged, "owner events purged");
                }
                "SUCCEEDED"
            }
            Err(e) => {
                tracing::warn!(summary = %crate::db::summarize_db_error(&e), "owner event purge failed");
                "FAILED"
            }
        };
        let _ = complete_schedule(db, be::MAINTENANCE_JOB, outcome, Utc::now()).await;
    }
    match be::publish_due(db, sink, be::BATCH, now).await {
        Ok(r) => {
            if r != be::PublishReport::default() {
                tracing::info!(
                    sent = r.sent,
                    retried = r.retried,
                    dead = r.dead,
                    expired = r.expired,
                    "owner events posted to the admin bridge"
                );
            }
            Some(r)
        }
        Err(e) => {
            tracing::warn!(summary = %crate::db::summarize_db_error(&e), "owner event pass failed");
            None
        }
    }
}

/// The worker schedule key of the owner delivery maintenance.
pub const OWNER_DELIVERY_MAINTENANCE_JOB: &str = "owner-deliveries";

/// ADR 0075: the partner email outbox relay and its maintenance (at most hourly).
pub const PARTNER_EMAIL_MAINTENANCE_JOB: &str = "partner-emails";

/// ADR 0075: one relay pass of partner emails (sign-in codes, invitations, notices).
pub async fn partner_email_pass(
    db: &DatabaseConnection,
    sink: &dyn NotificationEventSink,
    now: DateTime<Utc>,
) -> Option<crate::partner::emails::RelayReport> {
    use crate::partner::emails;
    if let Ok(true) = claim_schedule(
        db,
        PARTNER_EMAIL_MAINTENANCE_JOB,
        Duration::from_secs(3600),
        now,
    )
    .await
    {
        let outcome = match emails::maintain(db, now, 1_000).await {
            Ok((expired, purged)) => {
                if expired + purged > 0 {
                    tracing::info!(expired, purged, "partner email maintenance");
                }
                "SUCCEEDED"
            }
            Err(e) => {
                tracing::warn!(summary = %crate::db::summarize_db_error(&e), "partner email maintenance failed");
                "FAILED"
            }
        };
        let _ = complete_schedule(db, PARTNER_EMAIL_MAINTENANCE_JOB, outcome, Utc::now()).await;
    }
    match emails::relay_due(db, sink, now).await {
        Ok(r) => {
            if r != emails::RelayReport::default() {
                // Counts only: never an address, a code or a token.
                tracing::info!(
                    sent = r.sent,
                    failed = r.failed,
                    retried = r.retried,
                    expired = r.expired,
                    "partner email relay pass"
                );
            }
            Some(r)
        }
        Err(e) => {
            tracing::warn!(summary = %crate::db::summarize_db_error(&e), "partner email relay failed");
            None
        }
    }
}

/// ADR 0068 A4: one relay pass of the owner-delivered secrets (sealed claim links to the
/// recipient's own address) and their maintenance at most hourly.
pub async fn owner_delivery_pass(
    db: &DatabaseConnection,
    sink: &dyn NotificationEventSink,
    now: DateTime<Utc>,
) -> Option<owner_delivery::DeliveryReport> {
    if let Ok(true) = claim_schedule(
        db,
        OWNER_DELIVERY_MAINTENANCE_JOB,
        Duration::from_secs(3600),
        now,
    )
    .await
    {
        let outcome = match owner_delivery::maintain(db, now, 1_000).await {
            Ok((expired, purged)) => {
                if expired + purged > 0 {
                    tracing::info!(expired, purged, "owner delivery maintenance");
                }
                "SUCCEEDED"
            }
            Err(e) => {
                tracing::warn!(summary = %crate::db::summarize_db_error(&e), "owner delivery maintenance failed");
                "FAILED"
            }
        };
        let _ = complete_schedule(db, OWNER_DELIVERY_MAINTENANCE_JOB, outcome, Utc::now()).await;
    }
    match owner_delivery::relay_due(db, sink, now).await {
        Ok(r) => {
            if r != owner_delivery::DeliveryReport::default() {
                // Counts only: never an address, a token or a link.
                tracing::info!(
                    sent = r.sent,
                    failed = r.failed,
                    retried = r.retried,
                    expired = r.expired,
                    "owner delivery relay pass"
                );
            }
            Some(r)
        }
        Err(e) => {
            tracing::warn!(summary = %crate::db::summarize_db_error(&e), "owner delivery relay pass failed");
            None
        }
    }
}

/// Claims the run of `job` at `now` if its last start is at least `interval` ago (or it
/// never ran). Exactly one of several concurrent claimers wins.
pub async fn claim_schedule<C: ConnectionTrait>(
    db: &C,
    job: &str,
    interval: Duration,
    now: DateTime<Utc>,
) -> Result<bool, DbErr> {
    let claimed = db
        .execute(Statement::from_sql_and_values(
            DbBackend::Postgres,
            "INSERT INTO devplat_worker_schedules (job, last_started_at) VALUES ($1, $2) \
             ON CONFLICT (job) DO UPDATE \
                 SET last_started_at = EXCLUDED.last_started_at, last_completed_at = NULL, last_outcome = NULL \
               WHERE devplat_worker_schedules.last_started_at <= EXCLUDED.last_started_at - make_interval(secs => $3)",
            vec![job.into(), now.into(), interval.as_secs_f64().into()],
        ))
        .await?
        .rows_affected();
    Ok(claimed == 1)
}

/// Records the outcome (`SUCCEEDED` / `FAILED` / `ATTENTION`) of the claimed run of `job`.
pub async fn complete_schedule<C: ConnectionTrait>(
    db: &C,
    job: &str,
    outcome: &str,
    now: DateTime<Utc>,
) -> Result<(), DbErr> {
    db.execute(Statement::from_sql_and_values(
        DbBackend::Postgres,
        "UPDATE devplat_worker_schedules SET last_completed_at = $2, last_outcome = $3 WHERE job = $1",
        vec![job.into(), now.into(), outcome.into()],
    ))
    .await?;
    Ok(())
}

/// Section 15 (PLT-008): one credential lifecycle sweep when its interval has elapsed.
/// `None`: not due, disabled, or failed (logged; the next due pass retries).
pub async fn credential_lifecycle_pass(
    webhooks: &WebhookService,
    platform: &dyn PlatformAccessPort,
    settings: &CredentialLifecycleSettings,
) -> Option<SweepReport> {
    if !settings.enabled || !webhooks.settings().enabled {
        return None;
    }
    let now = webhooks.now();
    let db = webhooks.db();
    match claim_schedule(db, credential_lifecycle::JOB, settings.interval, now).await {
        Ok(true) => {}
        Ok(false) => return None,
        Err(e) => {
            tracing::warn!(summary = %crate::db::summarize_db_error(&e), "lifecycle sweep not claimed");
            return None;
        }
    }
    let result = credential_lifecycle::sweep_once(webhooks, platform, settings, now).await;
    let outcome = match &result {
        Ok(r) if r.unavailable > 0 || r.inconsistent > 0 => "ATTENTION",
        Ok(_) => "SUCCEEDED",
        Err(_) => "FAILED",
    };
    if let Err(e) = complete_schedule(db, credential_lifecycle::JOB, outcome, webhooks.now()).await
    {
        tracing::warn!(summary = %crate::db::summarize_db_error(&e), "lifecycle sweep outcome not recorded");
    }
    match result {
        Ok(r) => {
            tracing::info!(
                environments = r.environments,
                unavailable = r.unavailable,
                examined = r.examined,
                notified = r.notified,
                deliveries = r.deliveries,
                deduplicated = r.deduplicated,
                inconsistent = r.inconsistent,
                "credential lifecycle sweep"
            );
            Some(r)
        }
        Err(e) => {
            tracing::warn!(code = e.0.as_str(), "credential lifecycle sweep failed");
            None
        }
    }
}

/// DATA-017: the report-only reference reconciliation when its interval has elapsed
/// (logged; nothing is repaired). `None`: not due, off, or failed.
pub async fn reference_reconciliation_pass(
    db: &DatabaseConnection,
    platform: Option<&dyn PlatformAccessPort>,
    interval: Duration,
    remote_limit: u64,
) -> Option<ReferenceReport> {
    let now = Utc::now();
    match claim_schedule(db, reference_reconciliation::JOB, interval, now).await {
        Ok(true) => {}
        Ok(false) => return None,
        Err(e) => {
            tracing::warn!(summary = %crate::db::summarize_db_error(&e), "reference reconciliation not claimed");
            return None;
        }
    }
    let platform = platform.filter(|_| remote_limit > 0);
    let result = reference_reconciliation::full_report(db, platform, remote_limit).await;
    let outcome = match &result {
        Ok(r) if r.anomalies > 0 => "ATTENTION",
        Ok(_) => "SUCCEEDED",
        Err(_) => "FAILED",
    };
    if let Err(e) = complete_schedule(db, reference_reconciliation::JOB, outcome, Utc::now()).await
    {
        tracing::warn!(summary = %crate::db::summarize_db_error(&e), "reference reconciliation outcome not recorded");
    }
    match result {
        Ok(r) => {
            for c in r.checks.iter().filter(|c| c.anomalies > 0) {
                tracing::warn!(
                    check = c.name,
                    owner = c.owner,
                    rows = c.rows,
                    anomalies = c.anomalies,
                    "reference reconciliation anomaly (report only)"
                );
            }
            if let Some(remote) = &r.remote {
                for f in &remote.findings {
                    tracing::warn!(kind = f.kind, id = %f.id, problem = f.problem,
                        "reference missing or mismatched at Platform Access (report only)");
                }
            }
            tracing::info!(
                checks = r.checks.len(),
                anomalies = r.anomalies,
                remote = r.remote_verification,
                "reference reconciliation"
            );
            Some(r)
        }
        Err(e) => {
            tracing::warn!(summary = %crate::db::summarize_db_error(&e), "reference reconciliation failed");
            None
        }
    }
}

/// Records one heartbeat of `instance` (first beat inserts, later beats advance).
pub async fn heartbeat_once<C: ConnectionTrait>(
    db: &C,
    instance: &str,
    runtime_environment: &str,
    now: DateTime<Utc>,
) -> Result<(), DbErr> {
    db.execute(Statement::from_sql_and_values(
        DbBackend::Postgres,
        "INSERT INTO devplat_worker_heartbeats \
             (instance_id, runtime_environment, started_at, last_seen_at, beats) \
         VALUES ($1, $2, $3, $3, 1) \
         ON CONFLICT (instance_id) DO UPDATE \
             SET last_seen_at = GREATEST(devplat_worker_heartbeats.last_seen_at, EXCLUDED.last_seen_at), \
                 beats = devplat_worker_heartbeats.beats + 1",
        vec![instance.into(), runtime_environment.into(), now.into()],
    ))
    .await?;
    Ok(())
}

/// Deliveries handled per webhook pass.
pub const WEBHOOK_BATCH: u64 = 100;

/// One worker pass: heartbeat, then the Section 50 sweeps (expired invitations).
pub async fn run_once(
    db: &DatabaseConnection,
    instance: &str,
    runtime_environment: &str,
) -> Result<(), DbErr> {
    run_once_with(db, instance, runtime_environment, None).await
}

/// [`run_once`] plus, when central webhooks are enabled, one Section 53 delivery pass.
pub async fn run_once_with(
    db: &DatabaseConnection,
    instance: &str,
    runtime_environment: &str,
    webhooks: Option<&WebhookService>,
) -> Result<(), DbErr> {
    run_pass(db, instance, runtime_environment, webhooks, None).await
}

/// Section 15 (ORG-014 / ORG-013): settles organization creations and renames that did
/// not complete against Platform Access. A failure is logged and retried next pass.
pub async fn reconcile_platform(db: &DatabaseConnection, platform: &dyn PlatformAccessPort) {
    match crate::control::organizations::reconcile_once(db, platform).await {
        Ok(r) if r == Default::default() => {}
        Ok(r) => tracing::info!(
            compensated = r.compensated,
            abandoned = r.abandoned,
            completed = r.completed,
            retried = r.retried,
            names_synced = r.names_synced,
            "platform reconciliation pass"
        ),
        Err(e) => tracing::warn!(error = ?e, "platform reconciliation pass failed"),
    }
}

/// One full worker pass: heartbeat, sweeps, the Platform Access reconciliation when an
/// authority is configured, and the webhook delivery pass when enabled.
pub async fn run_pass(
    db: &DatabaseConnection,
    instance: &str,
    runtime_environment: &str,
    webhooks: Option<&WebhookService>,
    platform: Option<&dyn PlatformAccessPort>,
) -> Result<(), DbErr> {
    run_pass_with_jobs(
        db,
        instance,
        runtime_environment,
        webhooks,
        platform,
        &PeriodicJobs::default(),
    )
    .await
}

/// [`run_pass`] plus the due [`PeriodicJobs`]: the PLT-008 expiry notice sweep (before
/// the delivery pass, so its notices go out in the same pass) and the DATA-017 reference
/// reconciliation.
pub async fn run_pass_with_jobs(
    db: &DatabaseConnection,
    instance: &str,
    runtime_environment: &str,
    webhooks: Option<&WebhookService>,
    platform: Option<&dyn PlatformAccessPort>,
    jobs: &PeriodicJobs,
) -> Result<(), DbErr> {
    heartbeat_once(db, instance, runtime_environment, Utc::now()).await?;
    if let Some(p) = platform {
        reconcile_platform(db, p).await;
    }
    let expired = crate::control::members::expire_due(db).await?;
    if expired > 0 {
        tracing::info!(expired, "pending invitations expired");
    }
    if let Some(interval) = jobs.reference_reconciliation_interval {
        reference_reconciliation_pass(
            db,
            platform,
            interval,
            jobs.reference_reconciliation_remote_limit,
        )
        .await;
    }
    if let (Some(w), Some(p)) = (webhooks, platform) {
        credential_lifecycle_pass(w, p, &jobs.credential_lifecycle).await;
    }
    // Notification Service N7 / N11 (only with CF_NOTIFICATIONS_BASE_URL): credential
    // notices are enqueued, then every due publication is relayed in the same pass.
    if let Some(n) = &jobs.notifications {
        if let (true, Some(p)) = (n.credential_notices, platform) {
            credential_notification_pass(db, p, &jobs.credential_lifecycle, Utc::now()).await;
        }
        notification_publication_pass(db, n.sink.as_ref(), Utc::now()).await;
        owner_delivery_pass(db, n.sink.as_ref(), Utc::now()).await;
        partner_email_pass(db, n.sink.as_ref(), Utc::now()).await;
    }
    // ADR 0064: the APP_GRANT projection runs before the delivery pass so its lifecycle
    // events go out in the same pass.
    if let Some(a) = &jobs.app_grants {
        crate::apps::installations::sync_pass(db, &a.port, webhooks).await;
    }
    // ADR 0075 P4: request-log purge, alerts and the weekly digest (before the email relay
    // of the next pass).
    if let Some(i) = &jobs.insights {
        crate::insights::worker::pass(db, i, platform, Utc::now()).await;
    }
    // P9: bounded retention purge (at most once per hour across instances).
    crate::retention::retention_pass(db, &jobs.retention, Utc::now()).await;
    // Section 55: approvals not activated in time.
    match crate::control::production::expire_due(db, jobs.bridge_events()).await {
        Ok(0) => {}
        Ok(n) => tracing::info!(expired = n, "production-access approvals expired"),
        Err(e) => tracing::warn!(error = ?e, "production-access expiry sweep failed"),
    }
    // ADR 0068 A7: owner events to the admin bridge.
    if let Some(b) = &jobs.bridge_events {
        bridge_event_pass(db, b.sink.as_ref(), Utc::now()).await;
    }
    if let Some(w) = webhooks.filter(|w| w.settings().enabled) {
        let r = w.deliver_due_once(WEBHOOK_BATCH).await?;
        if r != Default::default() {
            tracing::info!(
                succeeded = r.succeeded,
                retried = r.retried,
                failed = r.failed,
                cancelled = r.cancelled,
                shadowed = r.shadowed,
                stale = r.stale,
                disabled = r.disabled,
                released = r.released,
                mode = w.settings().mode.as_str(),
                "webhook delivery pass"
            );
        }
    }
    Ok(())
}

/// Runs passes every `interval` until `shutdown` resolves. A failed pass is logged and
/// retried on the next tick (the loop never exits on a transient error).
pub async fn run(
    db: DatabaseConnection,
    instance: String,
    runtime_environment: String,
    interval: Duration,
    shutdown: impl std::future::Future<Output = ()>,
) {
    run_with(db, instance, runtime_environment, interval, None, shutdown).await
}

/// [`run`] with the central webhook delivery worker.
pub async fn run_with(
    db: DatabaseConnection,
    instance: String,
    runtime_environment: String,
    interval: Duration,
    webhooks: Option<WebhookService>,
    shutdown: impl std::future::Future<Output = ()>,
) {
    run_with_platform(
        db,
        instance,
        runtime_environment,
        interval,
        webhooks,
        None,
        shutdown,
    )
    .await
}

/// [`run_with`] plus the Section 15 Platform Access reconciliation.
pub async fn run_with_platform(
    db: DatabaseConnection,
    instance: String,
    runtime_environment: String,
    interval: Duration,
    webhooks: Option<WebhookService>,
    platform: Option<Arc<dyn PlatformAccessPort>>,
    shutdown: impl std::future::Future<Output = ()>,
) {
    run_with_jobs(
        db,
        instance,
        runtime_environment,
        interval,
        webhooks,
        platform,
        PeriodicJobs::default(),
        shutdown,
    )
    .await
}

/// [`run_with_platform`] plus the [`PeriodicJobs`] (the worker binary's loop).
#[allow(clippy::too_many_arguments)]
pub async fn run_with_jobs(
    db: DatabaseConnection,
    instance: String,
    runtime_environment: String,
    interval: Duration,
    webhooks: Option<WebhookService>,
    platform: Option<Arc<dyn PlatformAccessPort>>,
    jobs: PeriodicJobs,
    shutdown: impl std::future::Future<Output = ()>,
) {
    tokio::pin!(shutdown);
    loop {
        if let Err(e) = run_pass_with_jobs(
            &db,
            &instance,
            &runtime_environment,
            webhooks.as_ref(),
            platform.as_deref(),
            &jobs,
        )
        .await
        {
            tracing::warn!(summary = %crate::db::summarize_db_error(&e), "worker pass failed");
        }
        tokio::select! {
            _ = &mut shutdown => break,
            _ = tokio::time::sleep(interval) => {}
        }
    }
}
