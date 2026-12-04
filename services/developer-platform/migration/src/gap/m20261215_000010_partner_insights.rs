//! ADR 0075 P4 — Partner Portal dashboard data and automations. Additive only.
//!
//! * `devplat_request_logs` — one row per request the API Gateway proxied for an
//!   environment (route TEMPLATE, operation id, status, latency, credential id, SDK header,
//!   error code). Never a body, a raw path, a query string or an address. Idempotent on
//!   `request_id`; the worker purges rows older than 30 days in bounded batches.
//! * `devplat_request_rollups_hourly` — per (environment, hour, operation, method, path):
//!   requests, errors and a fixed latency histogram (`latency_buckets`, one counter per
//!   bucket of `insights::LATENCY_BOUNDS_MS` plus an overflow bucket) from which p50 / p95
//!   are estimated. Updated in the ingestion transaction.
//! * `devplat_alert_rules` / `devplat_alerts` — the workspace's alert rules and fired
//!   alerts (at most one OPEN alert per rule kind, environment and subject).
//! * `devplat_onboarding_marks` — first time each onboarding step was seen (kept after the
//!   source rows age out).
//! * `devplat_portal_notifications` — in-portal notifications of a partner account.
//! * `devplat_partner_digests` — one weekly digest per account and week (no double send).
//!
//! No personal data: ids, codes, counters and generated summaries only.
//!
//! Rollback: DOWN drops the tables (inert while `DEVELOPER_PLATFORM_INSIGHTS_ENABLED` is
//! off).

use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

const UP: &str = r#"
CREATE TABLE devplat_request_logs (
    request_id     VARCHAR(128) NOT NULL,
    occurred_at    TIMESTAMPTZ  NOT NULL,
    tenant_id      UUID         NOT NULL,
    environment_id UUID         NOT NULL,
    credential_id  UUID,
    method         VARCHAR(8)   NOT NULL,
    path           VARCHAR(256) NOT NULL,
    operation      VARCHAR(120) NOT NULL,
    status         SMALLINT     NOT NULL,
    latency_ms     INTEGER      NOT NULL,
    sdk            VARCHAR(64),
    error_code     VARCHAR(64),
    received_at    TIMESTAMPTZ  NOT NULL,
    CONSTRAINT pk_devplat_request_logs PRIMARY KEY (request_id),
    CONSTRAINT ck_devplat_request_logs_request CHECK (request_id ~ '^[!-~]{1,128}$'),
    CONSTRAINT ck_devplat_request_logs_method CHECK (method IN ('GET', 'POST', 'PUT', 'PATCH', 'DELETE')),
    CONSTRAINT ck_devplat_request_logs_path CHECK (path ~ '^/[!-~]{0,255}$' AND position('?' IN path) = 0),
    CONSTRAINT ck_devplat_request_logs_operation CHECK (operation ~ '^[A-Za-z][A-Za-z0-9_.]{0,119}$'),
    CONSTRAINT ck_devplat_request_logs_status CHECK (status BETWEEN 100 AND 599),
    CONSTRAINT ck_devplat_request_logs_latency CHECK (latency_ms BETWEEN 0 AND 3600000),
    CONSTRAINT ck_devplat_request_logs_sdk CHECK (sdk IS NULL OR sdk ~ '^[A-Za-z0-9._/@+-]{1,64}$'),
    CONSTRAINT ck_devplat_request_logs_error CHECK (error_code IS NULL OR error_code ~ '^[A-Z0-9_]{1,64}$')
);
CREATE INDEX ix_devplat_request_logs_environment ON devplat_request_logs (environment_id, occurred_at DESC, request_id DESC);
CREATE INDEX ix_devplat_request_logs_tenant ON devplat_request_logs (tenant_id, occurred_at DESC);
CREATE INDEX ix_devplat_request_logs_occurred ON devplat_request_logs (occurred_at);

CREATE TABLE devplat_request_rollups_hourly (
    environment_id  UUID         NOT NULL,
    tenant_id       UUID         NOT NULL,
    hour            TIMESTAMPTZ  NOT NULL,
    operation       VARCHAR(120) NOT NULL,
    method          VARCHAR(8)   NOT NULL,
    path            VARCHAR(256) NOT NULL,
    requests        BIGINT       NOT NULL,
    errors          BIGINT       NOT NULL,
    latency_buckets BIGINT[]     NOT NULL,
    updated_at      TIMESTAMPTZ  NOT NULL,
    CONSTRAINT pk_devplat_request_rollups_hourly PRIMARY KEY (environment_id, hour, operation, method, path),
    CONSTRAINT ck_devplat_request_rollups_hourly_hour CHECK (hour = date_trunc('hour', hour AT TIME ZONE 'UTC') AT TIME ZONE 'UTC'),
    CONSTRAINT ck_devplat_request_rollups_hourly_counts CHECK (requests >= 0 AND errors BETWEEN 0 AND requests),
    CONSTRAINT ck_devplat_request_rollups_hourly_buckets CHECK (
        array_ndims(latency_buckets) = 1 AND cardinality(latency_buckets) = 19
        AND array_position(latency_buckets, NULL) IS NULL AND 0 <= ALL (latency_buckets)),
    CONSTRAINT ck_devplat_request_rollups_hourly_method CHECK (method IN ('GET', 'POST', 'PUT', 'PATCH', 'DELETE'))
);
CREATE INDEX ix_devplat_request_rollups_hourly_tenant ON devplat_request_rollups_hourly (tenant_id, hour);

CREATE TABLE devplat_alert_rules (
    id             UUID          NOT NULL,
    tenant_id      UUID          NOT NULL,
    kind           VARCHAR(32)   NOT NULL,
    environment_id UUID,
    enabled        BOOLEAN       NOT NULL,
    threshold      NUMERIC(12,3) NOT NULL,
    created_at     TIMESTAMPTZ   NOT NULL,
    updated_at     TIMESTAMPTZ   NOT NULL,
    CONSTRAINT pk_devplat_alert_rules PRIMARY KEY (id),
    CONSTRAINT fk_devplat_alert_rules_org FOREIGN KEY (tenant_id) REFERENCES devplat_organizations (tenant_id),
    CONSTRAINT ck_devplat_alert_rules_kind CHECK (kind IN ('ERROR_RATE', 'USAGE_PERCENT_OF_LIMIT', 'WEBHOOK_FAILURES', 'KEY_EXPIRING')),
    CONSTRAINT ck_devplat_alert_rules_threshold CHECK (threshold >= 0 AND threshold <= 100000)
);
CREATE UNIQUE INDEX uq_devplat_alert_rules_scope
    ON devplat_alert_rules (tenant_id, kind, COALESCE(environment_id, '00000000-0000-0000-0000-000000000000'::uuid));

CREATE TABLE devplat_alerts (
    id             UUID          NOT NULL,
    tenant_id      UUID          NOT NULL,
    kind           VARCHAR(32)   NOT NULL,
    environment_id UUID,
    subject_key    VARCHAR(64)   NOT NULL DEFAULT '',
    threshold      NUMERIC(12,3) NOT NULL,
    observed       NUMERIC(14,3) NOT NULL,
    summary        VARCHAR(500)  NOT NULL,
    fired_at       TIMESTAMPTZ   NOT NULL,
    resolved_at    TIMESTAMPTZ,
    CONSTRAINT pk_devplat_alerts PRIMARY KEY (id),
    CONSTRAINT fk_devplat_alerts_org FOREIGN KEY (tenant_id) REFERENCES devplat_organizations (tenant_id),
    CONSTRAINT ck_devplat_alerts_kind CHECK (kind IN ('ERROR_RATE', 'USAGE_PERCENT_OF_LIMIT', 'WEBHOOK_FAILURES', 'KEY_EXPIRING')),
    CONSTRAINT ck_devplat_alerts_subject CHECK (subject_key ~ '^[0-9a-f-]{0,64}$'),
    CONSTRAINT ck_devplat_alerts_summary CHECK (length(btrim(summary)) > 0),
    CONSTRAINT ck_devplat_alerts_resolved CHECK (resolved_at IS NULL OR resolved_at >= fired_at)
);
CREATE UNIQUE INDEX uq_devplat_alerts_open
    ON devplat_alerts (tenant_id, kind, COALESCE(environment_id, '00000000-0000-0000-0000-000000000000'::uuid), subject_key)
    WHERE resolved_at IS NULL;
CREATE INDEX ix_devplat_alerts_tenant ON devplat_alerts (tenant_id, fired_at DESC, id DESC);

CREATE TABLE devplat_onboarding_marks (
    tenant_id  UUID        NOT NULL,
    step       VARCHAR(32) NOT NULL,
    done_at    TIMESTAMPTZ NOT NULL,
    CONSTRAINT pk_devplat_onboarding_marks PRIMARY KEY (tenant_id, step),
    CONSTRAINT fk_devplat_onboarding_marks_org FOREIGN KEY (tenant_id) REFERENCES devplat_organizations (tenant_id),
    CONSTRAINT ck_devplat_onboarding_marks_step CHECK (step IN
        ('API_KEY_CREATED', 'FIRST_API_CALL', 'WEBHOOK_ADDED', 'USER_TOKEN_ISSUED', 'GO_LIVE_REQUESTED'))
);

CREATE TABLE devplat_portal_notifications (
    id          UUID          NOT NULL,
    account_id  UUID          NOT NULL,
    kind        VARCHAR(64)   NOT NULL,
    title       VARCHAR(200)  NOT NULL,
    body        VARCHAR(2000) NOT NULL,
    link        VARCHAR(500),
    source_key  VARCHAR(120)  NOT NULL,
    created_at  TIMESTAMPTZ   NOT NULL,
    read_at     TIMESTAMPTZ,
    CONSTRAINT pk_devplat_portal_notifications PRIMARY KEY (id),
    CONSTRAINT fk_devplat_portal_notifications_account FOREIGN KEY (account_id) REFERENCES devplat_partner_accounts (id),
    CONSTRAINT uq_devplat_portal_notifications_source UNIQUE (account_id, source_key),
    CONSTRAINT ck_devplat_portal_notifications_kind CHECK (kind ~ '^[A-Z][A-Z0-9_]{1,63}$'),
    CONSTRAINT ck_devplat_portal_notifications_text CHECK (length(btrim(title)) > 0),
    CONSTRAINT ck_devplat_portal_notifications_link CHECK (link IS NULL OR link ~ '^/[A-Za-z0-9._~/?=&#-]*$'),
    CONSTRAINT ck_devplat_portal_notifications_read CHECK (read_at IS NULL OR read_at >= created_at)
);
CREATE INDEX ix_devplat_portal_notifications_account ON devplat_portal_notifications (account_id, created_at DESC, id DESC);

CREATE TABLE devplat_partner_digests (
    account_id  UUID        NOT NULL,
    week_start  DATE        NOT NULL,
    sent_at     TIMESTAMPTZ NOT NULL,
    workspaces  INTEGER     NOT NULL,
    CONSTRAINT pk_devplat_partner_digests PRIMARY KEY (account_id, week_start),
    CONSTRAINT fk_devplat_partner_digests_account FOREIGN KEY (account_id) REFERENCES devplat_partner_accounts (id),
    CONSTRAINT ck_devplat_partner_digests_week CHECK (extract(isodow FROM week_start) = 1),
    CONSTRAINT ck_devplat_partner_digests_workspaces CHECK (workspaces >= 1)
);
"#;

const DOWN: &str = r#"
DROP TABLE IF EXISTS devplat_partner_digests;
DROP TABLE IF EXISTS devplat_portal_notifications;
DROP TABLE IF EXISTS devplat_onboarding_marks;
DROP TABLE IF EXISTS devplat_alerts;
DROP TABLE IF EXISTS devplat_alert_rules;
DROP TABLE IF EXISTS devplat_request_rollups_hourly;
DROP TABLE IF EXISTS devplat_request_logs;
"#;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager.get_connection().execute_unprepared(UP).await?;
        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager.get_connection().execute_unprepared(DOWN).await?;
        Ok(())
    }
}
