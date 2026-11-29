//! Channels: malware scans of channel documents and new-post notices to followers (ADR 0072,
//! amended; additive; the third migration of the separate `messaging_social_seaql_migrations`
//! history).
//!
//! * `messaging_social_media` gains `scan_status` (`NOT_REQUIRED` / `PENDING` / `CLEAN` /
//!   `INFECTED`), `scan_attempts`, `next_scan_at` and `scanned_at`. Documents are scanned by
//!   the shared scan gateway before anyone reads them; every DOCUMENT already stored becomes
//!   `PENDING` here, so documents posted before this migration are scanned too (and stay
//!   unreadable until CLEAN). Photos, videos and voice notes are `NOT_REQUIRED`.
//! * `messaging_channel_scheduled_posts` keeps the poster's authenticated scope
//!   (`service_account_id`, `environment_kind`, `first_party`; NULL on posts scheduled
//!   before, which publish without notices) so the sweep can write the followers' notices.
//! * `messaging_channel_notices` — the Notification Service outbox of new-post notices, one
//!   row per post and follower (written only when enabled; at most 10,000 per post).
//!
//! No column holds a follower's contact details, a file's content or its scanner finding.

use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

const UP: &str = r#"
ALTER TABLE messaging_social_media
    ADD COLUMN scan_status    VARCHAR(12)  NOT NULL DEFAULT 'NOT_REQUIRED',
    ADD COLUMN scan_attempts  INTEGER      NOT NULL DEFAULT 0,
    ADD COLUMN next_scan_at   TIMESTAMPTZ,
    ADD COLUMN scanned_at     TIMESTAMPTZ,
    ADD CONSTRAINT ck_messaging_social_media_scan
        CHECK (scan_status IN ('NOT_REQUIRED', 'PENDING', 'CLEAN', 'INFECTED'));
UPDATE messaging_social_media SET scan_status = 'PENDING', next_scan_at = now() WHERE kind = 'DOCUMENT';
CREATE INDEX ix_messaging_social_media_scan_due ON messaging_social_media (next_scan_at)
    WHERE scan_status = 'PENDING' AND state = 'COMPLETE';

ALTER TABLE messaging_channel_scheduled_posts
    ADD COLUMN service_account_id  UUID,
    ADD COLUMN environment_kind    VARCHAR(16),
    ADD COLUMN first_party         BOOLEAN;

CREATE TABLE messaging_channel_notices (
    id                  UUID          NOT NULL,
    event_id            VARCHAR(64)   NOT NULL,
    post_id             UUID          NOT NULL,
    channel_id          UUID          NOT NULL,
    tenant_id           UUID          NOT NULL,
    application_id      UUID          NOT NULL,
    environment_id      UUID          NOT NULL,
    principal_id        UUID          NOT NULL,
    service_account_id  UUID          NOT NULL,
    environment_kind    VARCHAR(16)   NOT NULL,
    first_party         BOOLEAN       NOT NULL,
    envelope            JSONB,
    state               VARCHAR(8)    NOT NULL DEFAULT 'PENDING',
    outcome             VARCHAR(9),
    last_error          VARCHAR(64),
    attempts            INTEGER       NOT NULL DEFAULT 0,
    next_attempt_at     TIMESTAMPTZ   NOT NULL,
    occurred_at         TIMESTAMPTZ   NOT NULL,
    created_at          TIMESTAMPTZ   NOT NULL,
    completed_at        TIMESTAMPTZ,
    expires_at          TIMESTAMPTZ   NOT NULL,
    CONSTRAINT pk_messaging_channel_notices PRIMARY KEY (id),
    CONSTRAINT uq_messaging_channel_notices_event UNIQUE (event_id),
    CONSTRAINT uq_messaging_channel_notices_subject UNIQUE (post_id, principal_id),
    CONSTRAINT ck_messaging_channel_notices_event CHECK (event_id ~ '^evt_[0-9a-f]{32}$'),
    CONSTRAINT ck_messaging_channel_notices_state CHECK (state IN ('PENDING', 'ACKED', 'DEAD', 'SKIPPED', 'EXPIRED')),
    CONSTRAINT ck_messaging_channel_notices_done CHECK ((state = 'PENDING') = (completed_at IS NULL))
);
CREATE INDEX ix_messaging_channel_notices_due ON messaging_channel_notices (next_attempt_at) WHERE state = 'PENDING';
CREATE INDEX ix_messaging_channel_notices_done ON messaging_channel_notices (completed_at) WHERE state <> 'PENDING';
"#;

const DOWN: &str = r#"
DROP TABLE IF EXISTS messaging_channel_notices;
ALTER TABLE messaging_channel_scheduled_posts
    DROP COLUMN IF EXISTS service_account_id,
    DROP COLUMN IF EXISTS environment_kind,
    DROP COLUMN IF EXISTS first_party;
DROP INDEX IF EXISTS ix_messaging_social_media_scan_due;
ALTER TABLE messaging_social_media
    DROP CONSTRAINT IF EXISTS ck_messaging_social_media_scan,
    DROP COLUMN IF EXISTS scan_status,
    DROP COLUMN IF EXISTS scan_attempts,
    DROP COLUMN IF EXISTS next_scan_at,
    DROP COLUMN IF EXISTS scanned_at;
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
