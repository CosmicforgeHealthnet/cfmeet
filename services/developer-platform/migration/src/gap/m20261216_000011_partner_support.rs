//! ADR 0075 P6 — Partner Portal support tickets, platform status and changelog. Additive.
//!
//! * `devplat_support_tickets` — one support ticket of a partner workspace: a global
//!   human-friendly number (`CFM-000123`, from `devplat_support_ticket_numbers`), subject,
//!   category, priority, state (`OPEN`, `WAITING_ON_PARTNER`, `WAITING_ON_CF_MEET`,
//!   `RESOLVED`, `CLOSED`), optional project / environment / request references, the
//!   opener (a partner account or a legacy CF Meet user id, never an address) and a row
//!   version for the admin bridge's `expectedVersion`.
//! * `devplat_support_messages` — the ticket's conversation: partner, staff (`hq:<staff>`
//!   or `operator:<name>`) and system messages (≤ 10000 characters). Staff-only internal
//!   notes are never shown to partners.
//! * `devplat_platform_incidents` — public platform incidents behind `/v1/platform-status`
//!   (alongside the per-workspace last incident reference of `devplat_support_profiles`,
//!   which they may cite through `reference`).
//! * `devplat_changelog_entries` — the public changelog (`/v1/changelog`).
//!
//! The admin bridge ledger (`devplat_admin_operations`) learns the subjects
//! `SUPPORT_TICKET`, `PLATFORM_INCIDENT` and `CHANGELOG_ENTRY`; the owner event outbox
//! (`devplat_bridge_events`) learns `partner.ticket.changed.v1` (subject `support_ticket`)
//! and a nullable `fields` object (the event's declared fields: ids and codes only).
//!
//! Rollback: DOWN drops the tables, the sequence and the `fields` column and restores the
//! previous checks (`NOT VALID`).

use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

const UP: &str = r#"
ALTER TABLE devplat_admin_operations DROP CONSTRAINT ck_devplat_admin_operations_subject;
ALTER TABLE devplat_admin_operations ADD CONSTRAINT ck_devplat_admin_operations_subject CHECK (subject_kind IN
    ('PRODUCTION_ACCESS', 'APP', 'ORGANIZATION', 'SUPPORT_PROFILE', 'PUSH_KEY', 'WEBHOOK_DELIVERY', 'USAGE_ROLLUPS',
     'PRICE_BOOK', 'PRICE_VERSION', 'MARKET', 'PLAN_HOLDER', 'PLAN_OVERRIDE',
     'SUPPORT_TICKET', 'PLATFORM_INCIDENT', 'CHANGELOG_ENTRY'));

ALTER TABLE devplat_bridge_events DROP CONSTRAINT ck_devplat_bridge_events_type;
ALTER TABLE devplat_bridge_events ADD CONSTRAINT ck_devplat_bridge_events_type CHECK (event_type IN
    ('verification.case.changed.v1', 'partner.workspace.changed.v1', 'app.review.changed.v1',
     'pricing.version.changed.v1', 'incident.changed.v1', 'partner.ticket.changed.v1'));
ALTER TABLE devplat_bridge_events DROP CONSTRAINT ck_devplat_bridge_events_kind;
ALTER TABLE devplat_bridge_events ADD CONSTRAINT ck_devplat_bridge_events_kind CHECK (subject_kind IN
    ('verification_case', 'partner_workspace', 'app', 'price_version', 'incident', 'support_ticket'));
ALTER TABLE devplat_bridge_events ADD COLUMN fields JSONB;
ALTER TABLE devplat_bridge_events ADD CONSTRAINT ck_devplat_bridge_events_fields
    CHECK (fields IS NULL OR jsonb_typeof(fields) = 'object');

CREATE SEQUENCE devplat_support_ticket_numbers AS BIGINT START WITH 1 MINVALUE 1 NO CYCLE;

CREATE TABLE devplat_support_tickets (
    id               UUID          NOT NULL,
    tenant_id        UUID          NOT NULL,
    number           BIGINT        NOT NULL DEFAULT nextval('devplat_support_ticket_numbers'),
    subject          VARCHAR(200)  NOT NULL,
    category         VARCHAR(16)   NOT NULL,
    priority         VARCHAR(8)    NOT NULL,
    state            VARCHAR(24)   NOT NULL DEFAULT 'OPEN',
    project_id       UUID,
    environment_id   UUID,
    request_id       VARCHAR(128),
    opened_by        UUID          NOT NULL,
    opened_by_kind   VARCHAR(8)    NOT NULL,
    created_at       TIMESTAMPTZ   NOT NULL,
    updated_at       TIMESTAMPTZ   NOT NULL,
    last_message_at  TIMESTAMPTZ   NOT NULL,
    resolved_at      TIMESTAMPTZ,
    closed_at        TIMESTAMPTZ,
    version          BIGINT        NOT NULL DEFAULT 1,
    CONSTRAINT pk_devplat_support_tickets PRIMARY KEY (id),
    CONSTRAINT uq_devplat_support_tickets_number UNIQUE (number),
    CONSTRAINT fk_devplat_support_tickets_org FOREIGN KEY (tenant_id) REFERENCES devplat_organizations (tenant_id),
    CONSTRAINT ck_devplat_support_tickets_subject CHECK (length(btrim(subject)) > 0),
    CONSTRAINT ck_devplat_support_tickets_category CHECK (category IN ('TECHNICAL', 'BILLING', 'ACCOUNT', 'GO_LIVE', 'OTHER')),
    CONSTRAINT ck_devplat_support_tickets_priority CHECK (priority IN ('LOW', 'NORMAL', 'HIGH', 'URGENT')),
    CONSTRAINT ck_devplat_support_tickets_state CHECK (state IN
        ('OPEN', 'WAITING_ON_PARTNER', 'WAITING_ON_CF_MEET', 'RESOLVED', 'CLOSED')),
    CONSTRAINT ck_devplat_support_tickets_request CHECK (request_id IS NULL OR request_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'),
    CONSTRAINT ck_devplat_support_tickets_opener CHECK (opened_by_kind IN ('PARTNER', 'CFMEET')),
    CONSTRAINT ck_devplat_support_tickets_closed CHECK ((state = 'CLOSED') = (closed_at IS NOT NULL)),
    CONSTRAINT ck_devplat_support_tickets_version CHECK (version >= 1)
);
CREATE INDEX ix_devplat_support_tickets_tenant ON devplat_support_tickets (tenant_id, created_at DESC, id DESC);
CREATE INDEX ix_devplat_support_tickets_queue ON devplat_support_tickets (state, priority, created_at DESC, id DESC);

CREATE TABLE devplat_support_messages (
    id             UUID           NOT NULL,
    ticket_id      UUID           NOT NULL,
    author_kind    VARCHAR(8)     NOT NULL,
    author_ref     VARCHAR(160)   NOT NULL,
    body           TEXT           NOT NULL,
    internal_note  BOOLEAN        NOT NULL DEFAULT FALSE,
    created_at     TIMESTAMPTZ    NOT NULL,
    CONSTRAINT pk_devplat_support_messages PRIMARY KEY (id),
    CONSTRAINT fk_devplat_support_messages_ticket FOREIGN KEY (ticket_id) REFERENCES devplat_support_tickets (id) ON DELETE CASCADE,
    CONSTRAINT ck_devplat_support_messages_kind CHECK (author_kind IN ('PARTNER', 'STAFF', 'SYSTEM')),
    CONSTRAINT ck_devplat_support_messages_ref CHECK (author_ref ~ '^(partner|user|hq|operator|system):[A-Za-z0-9._:@-]{1,150}$'),
    CONSTRAINT ck_devplat_support_messages_body CHECK (char_length(body) BETWEEN 1 AND 10000 AND length(btrim(body)) > 0),
    CONSTRAINT ck_devplat_support_messages_note CHECK (NOT internal_note OR author_kind = 'STAFF')
);
CREATE INDEX ix_devplat_support_messages_ticket ON devplat_support_messages (ticket_id, created_at, id);

CREATE TABLE devplat_platform_incidents (
    id           UUID          NOT NULL,
    title        VARCHAR(200)  NOT NULL,
    impact       VARCHAR(8)    NOT NULL,
    status       VARCHAR(16)   NOT NULL,
    components   JSONB         NOT NULL DEFAULT '[]'::jsonb,
    reference    VARCHAR(64),
    started_at   TIMESTAMPTZ   NOT NULL,
    resolved_at  TIMESTAMPTZ,
    created_by   VARCHAR(160)  NOT NULL,
    updated_by   VARCHAR(160)  NOT NULL,
    created_at   TIMESTAMPTZ   NOT NULL,
    updated_at   TIMESTAMPTZ   NOT NULL,
    version      BIGINT        NOT NULL DEFAULT 1,
    CONSTRAINT pk_devplat_platform_incidents PRIMARY KEY (id),
    CONSTRAINT ck_devplat_platform_incidents_title CHECK (length(btrim(title)) > 0),
    CONSTRAINT ck_devplat_platform_incidents_impact CHECK (impact IN ('DEGRADED', 'OUTAGE')),
    CONSTRAINT ck_devplat_platform_incidents_status CHECK (status IN ('INVESTIGATING', 'IDENTIFIED', 'MONITORING', 'RESOLVED')),
    CONSTRAINT ck_devplat_platform_incidents_components CHECK (jsonb_typeof(components) = 'array' AND jsonb_array_length(components) <= 16),
    CONSTRAINT ck_devplat_platform_incidents_reference CHECK (reference IS NULL OR reference ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$'),
    CONSTRAINT ck_devplat_platform_incidents_resolved CHECK ((status = 'RESOLVED') = (resolved_at IS NOT NULL)),
    CONSTRAINT ck_devplat_platform_incidents_version CHECK (version >= 1)
);
CREATE INDEX ix_devplat_platform_incidents_open ON devplat_platform_incidents (started_at DESC) WHERE resolved_at IS NULL;
CREATE INDEX ix_devplat_platform_incidents_resolved ON devplat_platform_incidents (resolved_at DESC) WHERE resolved_at IS NOT NULL;

CREATE TABLE devplat_changelog_entries (
    id            UUID          NOT NULL,
    kind          VARCHAR(12)   NOT NULL,
    title         VARCHAR(200)  NOT NULL,
    body          TEXT          NOT NULL,
    published_at  TIMESTAMPTZ   NOT NULL,
    published_by  VARCHAR(160)  NOT NULL,
    created_at    TIMESTAMPTZ   NOT NULL,
    CONSTRAINT pk_devplat_changelog_entries PRIMARY KEY (id),
    CONSTRAINT ck_devplat_changelog_entries_kind CHECK (kind IN ('FEATURE', 'CHANGE', 'DEPRECATION', 'FIX')),
    CONSTRAINT ck_devplat_changelog_entries_title CHECK (length(btrim(title)) > 0),
    CONSTRAINT ck_devplat_changelog_entries_body CHECK (char_length(body) BETWEEN 1 AND 20000 AND length(btrim(body)) > 0)
);
CREATE INDEX ix_devplat_changelog_entries_published ON devplat_changelog_entries (published_at DESC, id DESC);
"#;

const DOWN: &str = r#"
DROP TABLE IF EXISTS devplat_changelog_entries;
DROP TABLE IF EXISTS devplat_platform_incidents;
DROP TABLE IF EXISTS devplat_support_messages;
DROP TABLE IF EXISTS devplat_support_tickets;
DROP SEQUENCE IF EXISTS devplat_support_ticket_numbers;
ALTER TABLE devplat_bridge_events DROP CONSTRAINT IF EXISTS ck_devplat_bridge_events_fields;
ALTER TABLE devplat_bridge_events DROP COLUMN IF EXISTS fields;
ALTER TABLE devplat_bridge_events DROP CONSTRAINT ck_devplat_bridge_events_kind;
ALTER TABLE devplat_bridge_events ADD CONSTRAINT ck_devplat_bridge_events_kind CHECK (subject_kind IN
    ('verification_case', 'partner_workspace', 'app', 'price_version', 'incident')) NOT VALID;
ALTER TABLE devplat_bridge_events DROP CONSTRAINT ck_devplat_bridge_events_type;
ALTER TABLE devplat_bridge_events ADD CONSTRAINT ck_devplat_bridge_events_type CHECK (event_type IN
    ('verification.case.changed.v1', 'partner.workspace.changed.v1', 'app.review.changed.v1',
     'pricing.version.changed.v1', 'incident.changed.v1')) NOT VALID;
ALTER TABLE devplat_admin_operations DROP CONSTRAINT ck_devplat_admin_operations_subject;
ALTER TABLE devplat_admin_operations ADD CONSTRAINT ck_devplat_admin_operations_subject CHECK (subject_kind IN
    ('PRODUCTION_ACCESS', 'APP', 'ORGANIZATION', 'SUPPORT_PROFILE', 'PUSH_KEY', 'WEBHOOK_DELIVERY', 'USAGE_ROLLUPS',
     'PRICE_BOOK', 'PRICE_VERSION', 'MARKET', 'PLAN_HOLDER', 'PLAN_OVERRIDE')) NOT VALID;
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
