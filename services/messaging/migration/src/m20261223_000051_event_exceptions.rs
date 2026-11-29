//! Events, second step (ADR 0071 amendment; additive; the SECOND migration of the separate
//! `messaging_events_seaql_migrations` history).
//!
//! * `messaging_event_exceptions` — one occurrence of a repeating event that differs from
//!   its series, keyed by the occurrence's ORIGINAL start (the iCalendar `RECURRENCE-ID`):
//!   cancelled (with its reason), moved (`starts_at` / `ends_at`, both or neither) and / or
//!   retitled / relocated. Expansion applies them; ICS export emits them as `EXDATE` and
//!   `RECURRENCE-ID` overrides.
//! * `messaging_event_occurrence_responses` — a person's RSVP for one occurrence (by its
//!   original start), which overrides their series answer for that date.
//! * `messaging_events.organization_id` — the organization of an ORGANIZATION event (set
//!   exactly for that scope; membership is asked of the Organizations Service, never read
//!   from its database).
//!
//! No released image has ever written an ORGANIZATION event (the scope was refused), so the
//! new check holds for every existing row. No column holds message content, a key or E2EE
//! material.

use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

const UP: &str = r#"
ALTER TABLE messaging_events ADD COLUMN organization_id UUID;
ALTER TABLE messaging_events ADD CONSTRAINT ck_messaging_events_organization
    CHECK ((scope = 'ORGANIZATION') = (organization_id IS NOT NULL));
CREATE INDEX ix_messaging_events_organization ON messaging_events (environment_id, organization_id, starts_at)
    WHERE organization_id IS NOT NULL;

CREATE TABLE messaging_event_exceptions (
    event_id       UUID          NOT NULL,
    occurrence_at  TIMESTAMPTZ   NOT NULL,
    cancelled      BOOLEAN       NOT NULL DEFAULT false,
    starts_at      TIMESTAMPTZ,
    ends_at        TIMESTAMPTZ,
    title          TEXT,
    location       TEXT,
    cancel_reason  TEXT,
    sequence       INTEGER       NOT NULL DEFAULT 0,
    created_at     TIMESTAMPTZ   NOT NULL,
    updated_at     TIMESTAMPTZ   NOT NULL,
    CONSTRAINT pk_messaging_event_exceptions PRIMARY KEY (event_id, occurrence_at),
    CONSTRAINT fk_messaging_event_exceptions_event FOREIGN KEY (event_id) REFERENCES messaging_events (id) ON DELETE CASCADE,
    CONSTRAINT ck_messaging_event_exceptions_moved CHECK ((starts_at IS NULL) = (ends_at IS NULL)),
    CONSTRAINT ck_messaging_event_exceptions_time CHECK (starts_at IS NULL OR ends_at > starts_at),
    CONSTRAINT ck_messaging_event_exceptions_title CHECK (title IS NULL OR char_length(title) BETWEEN 1 AND 200),
    CONSTRAINT ck_messaging_event_exceptions_location CHECK (location IS NULL OR char_length(location) <= 500),
    CONSTRAINT ck_messaging_event_exceptions_reason CHECK (cancel_reason IS NULL OR char_length(cancel_reason) <= 500)
);
CREATE INDEX ix_messaging_event_exceptions_moved ON messaging_event_exceptions (event_id, starts_at)
    WHERE starts_at IS NOT NULL;

CREATE TABLE messaging_event_occurrence_responses (
    event_id       UUID          NOT NULL,
    occurrence_at  TIMESTAMPTZ   NOT NULL,
    principal_id   UUID          NOT NULL,
    response       VARCHAR(9)    NOT NULL,
    responded_at   TIMESTAMPTZ   NOT NULL,
    CONSTRAINT pk_messaging_event_occurrence_responses PRIMARY KEY (event_id, occurrence_at, principal_id),
    CONSTRAINT fk_messaging_event_occurrence_responses_event FOREIGN KEY (event_id) REFERENCES messaging_events (id) ON DELETE CASCADE,
    CONSTRAINT ck_messaging_event_occurrence_responses_response CHECK (response IN ('GOING', 'MAYBE', 'NOT_GOING'))
);
CREATE INDEX ix_messaging_event_occurrence_responses_principal ON messaging_event_occurrence_responses (principal_id, event_id);
"#;

const DOWN: &str = r#"
DROP TABLE IF EXISTS messaging_event_occurrence_responses;
DROP TABLE IF EXISTS messaging_event_exceptions;
DELETE FROM messaging_events WHERE scope = 'ORGANIZATION';
DROP INDEX IF EXISTS ix_messaging_events_organization;
ALTER TABLE messaging_events DROP CONSTRAINT IF EXISTS ck_messaging_events_organization;
ALTER TABLE messaging_events DROP COLUMN IF EXISTS organization_id;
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
