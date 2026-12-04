//! ADR 0075 — go-live through HQ's verification flow (P3). Additive only.
//!
//! * Production-access requests gain the state `NEEDS_INFO` (HQ asked the partner for
//!   more information; the open-request rule covers it).
//! * `devplat_go_live_submissions` — the partner's go-live application (legal
//!   entity, address, country, website, use case, expected users, data processing
//!   agreement acceptance) and the automated precheck report attached at submission. HQ
//!   sees hashes only (evidence `{kind, ref, sha256}`); the text stays here.
//! * `devplat_production_access_messages` — information requests (staff) and replies
//!   (partner) on a request; staff identities are never shown to partners.
//!
//! * HQ partner account commands are recorded in `devplat_admin_operations`
//!   (subject `PARTNER_ACCOUNT`).
//!
//! Rollback: DOWN drops the tables and restores the previous state set (NEEDS_INFO rows
//! must be moved back to UNDER_REVIEW first).

use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

const UP: &str = r#"
ALTER TABLE devplat_production_access_requests DROP CONSTRAINT ck_devplat_production_access_requests_state;
ALTER TABLE devplat_production_access_requests ADD CONSTRAINT ck_devplat_production_access_requests_state
    CHECK (state IN ('PRODUCTION_REQUESTED', 'UNDER_REVIEW', 'NEEDS_INFO', 'APPROVED', 'REJECTED', 'CANCELLED', 'LIVE', 'SUSPENDED'));
DROP INDEX uq_devplat_production_access_requests_open;
CREATE UNIQUE INDEX uq_devplat_production_access_requests_open
    ON devplat_production_access_requests (application_id)
    WHERE state IN ('PRODUCTION_REQUESTED', 'UNDER_REVIEW', 'NEEDS_INFO', 'APPROVED', 'LIVE', 'SUSPENDED');

CREATE TABLE devplat_go_live_submissions (
    request_id              UUID          NOT NULL,
    tenant_id               UUID          NOT NULL,
    legal_entity_name       VARCHAR(200)  NOT NULL,
    registered_address      VARCHAR(500)  NOT NULL,
    country                 CHAR(2)       NOT NULL,
    website                 VARCHAR(200),
    use_case                VARCHAR(2000) NOT NULL,
    expected_monthly_active_users INTEGER,
    dpa_accepted_at         TIMESTAMPTZ   NOT NULL,
    dpa_accepted_by         VARCHAR(100)  NOT NULL,
    precheck_report         JSONB         NOT NULL DEFAULT '{}'::jsonb,
    created_at              TIMESTAMPTZ   NOT NULL,
    CONSTRAINT pk_devplat_go_live_submissions PRIMARY KEY (request_id),
    CONSTRAINT fk_devplat_go_live_submissions_request FOREIGN KEY (request_id)
        REFERENCES devplat_production_access_requests (id),
    CONSTRAINT ck_devplat_go_live_submissions_country CHECK (country ~ '^[A-Z]{2}$'),
    CONSTRAINT ck_devplat_go_live_submissions_website CHECK (website IS NULL OR website ~ '^https://'),
    CONSTRAINT ck_devplat_go_live_submissions_users CHECK (expected_monthly_active_users IS NULL OR expected_monthly_active_users >= 0),
    CONSTRAINT ck_devplat_go_live_submissions_report CHECK (jsonb_typeof(precheck_report) = 'object'
        AND octet_length(precheck_report::text) <= 8192)
);

CREATE TABLE devplat_production_access_messages (
    id           UUID          NOT NULL,
    request_id   UUID          NOT NULL,
    tenant_id    UUID          NOT NULL,
    author_kind  VARCHAR(8)    NOT NULL,
    author_ref   VARCHAR(100)  NOT NULL,
    reason_code  VARCHAR(64),
    body         VARCHAR(2000) NOT NULL,
    created_at   TIMESTAMPTZ   NOT NULL,
    CONSTRAINT pk_devplat_production_access_messages PRIMARY KEY (id),
    CONSTRAINT fk_devplat_production_access_messages_request FOREIGN KEY (request_id)
        REFERENCES devplat_production_access_requests (id),
    CONSTRAINT ck_devplat_production_access_messages_author CHECK (author_kind IN ('PARTNER', 'STAFF')),
    CONSTRAINT ck_devplat_production_access_messages_reason CHECK (reason_code IS NULL OR reason_code ~ '^[A-Z][A-Z0-9_]{1,63}$'),
    CONSTRAINT ck_devplat_production_access_messages_body CHECK (length(btrim(body)) > 0)
);
CREATE INDEX ix_devplat_production_access_messages_request ON devplat_production_access_messages (request_id, created_at);

-- HQ's partner account commands are recorded like every bridge command.
ALTER TABLE devplat_admin_operations DROP CONSTRAINT ck_devplat_admin_operations_subject;
ALTER TABLE devplat_admin_operations ADD CONSTRAINT ck_devplat_admin_operations_subject CHECK (subject_kind IN
    ('PRODUCTION_ACCESS', 'APP', 'ORGANIZATION', 'SUPPORT_PROFILE', 'PUSH_KEY', 'WEBHOOK_DELIVERY', 'USAGE_ROLLUPS',
     'PRICE_BOOK', 'PRICE_VERSION', 'MARKET', 'PLAN_HOLDER', 'PLAN_OVERRIDE',
     'SUPPORT_TICKET', 'PLATFORM_INCIDENT', 'CHANGELOG_ENTRY', 'PARTNER_ACCOUNT'));
-- HQ hears partner account state changes (admin bridge event partner.account.changed.v1).
ALTER TABLE devplat_bridge_events DROP CONSTRAINT ck_devplat_bridge_events_type;
ALTER TABLE devplat_bridge_events ADD CONSTRAINT ck_devplat_bridge_events_type CHECK (event_type IN
    ('verification.case.changed.v1', 'partner.workspace.changed.v1', 'app.review.changed.v1',
     'pricing.version.changed.v1', 'incident.changed.v1', 'partner.ticket.changed.v1',
     'partner.account.changed.v1'));
ALTER TABLE devplat_bridge_events DROP CONSTRAINT ck_devplat_bridge_events_kind;
ALTER TABLE devplat_bridge_events ADD CONSTRAINT ck_devplat_bridge_events_kind CHECK (subject_kind IN
    ('verification_case', 'partner_workspace', 'app', 'price_version', 'incident', 'support_ticket',
     'partner_account'));
"#;

const DOWN: &str = r#"
ALTER TABLE devplat_bridge_events DROP CONSTRAINT ck_devplat_bridge_events_type;
ALTER TABLE devplat_bridge_events ADD CONSTRAINT ck_devplat_bridge_events_type CHECK (event_type IN
    ('verification.case.changed.v1', 'partner.workspace.changed.v1', 'app.review.changed.v1',
     'pricing.version.changed.v1', 'incident.changed.v1', 'partner.ticket.changed.v1'));
ALTER TABLE devplat_bridge_events DROP CONSTRAINT ck_devplat_bridge_events_kind;
ALTER TABLE devplat_bridge_events ADD CONSTRAINT ck_devplat_bridge_events_kind CHECK (subject_kind IN
    ('verification_case', 'partner_workspace', 'app', 'price_version', 'incident', 'support_ticket'));
ALTER TABLE devplat_admin_operations DROP CONSTRAINT ck_devplat_admin_operations_subject;
ALTER TABLE devplat_admin_operations ADD CONSTRAINT ck_devplat_admin_operations_subject CHECK (subject_kind IN
    ('PRODUCTION_ACCESS', 'APP', 'ORGANIZATION', 'SUPPORT_PROFILE', 'PUSH_KEY', 'WEBHOOK_DELIVERY', 'USAGE_ROLLUPS',
     'PRICE_BOOK', 'PRICE_VERSION', 'MARKET', 'PLAN_HOLDER', 'PLAN_OVERRIDE',
     'SUPPORT_TICKET', 'PLATFORM_INCIDENT', 'CHANGELOG_ENTRY'));
DROP TABLE IF EXISTS devplat_production_access_messages;
DROP TABLE IF EXISTS devplat_go_live_submissions;
DROP INDEX IF EXISTS uq_devplat_production_access_requests_open;
CREATE UNIQUE INDEX uq_devplat_production_access_requests_open
    ON devplat_production_access_requests (application_id)
    WHERE state IN ('PRODUCTION_REQUESTED', 'UNDER_REVIEW', 'APPROVED', 'LIVE', 'SUSPENDED');
ALTER TABLE devplat_production_access_requests DROP CONSTRAINT IF EXISTS ck_devplat_production_access_requests_state;
ALTER TABLE devplat_production_access_requests ADD CONSTRAINT ck_devplat_production_access_requests_state
    CHECK (state IN ('PRODUCTION_REQUESTED', 'UNDER_REVIEW', 'APPROVED', 'REJECTED', 'CANCELLED', 'LIVE', 'SUSPENDED'));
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
