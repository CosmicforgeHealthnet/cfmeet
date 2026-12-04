//! ADR 0075 (Partner Portal): the HQ feed accepts two more owner event types from the
//! Developer Platform, `partner.account.changed.v1` and `partner.ticket.changed.v1`. Only
//! the feed's type check changes; the tables stay append-only.

use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

const UP: &str = r#"
ALTER TABLE admin_hq_outbox DROP CONSTRAINT ck_admin_hq_outbox_type;
ALTER TABLE admin_hq_outbox ADD CONSTRAINT ck_admin_hq_outbox_type CHECK (event_type IN (
    'verification.case.changed.v1', 'abuse.report.changed.v1', 'partner.workspace.changed.v1',
    'app.review.changed.v1', 'incident.changed.v1', 'pricing.version.changed.v1',
    'partner.account.changed.v1', 'partner.ticket.changed.v1'));
"#;

const DOWN: &str = r#"
ALTER TABLE admin_hq_outbox DROP CONSTRAINT ck_admin_hq_outbox_type;
ALTER TABLE admin_hq_outbox ADD CONSTRAINT ck_admin_hq_outbox_type CHECK (event_type IN (
    'verification.case.changed.v1', 'abuse.report.changed.v1', 'partner.workspace.changed.v1',
    'app.review.changed.v1', 'incident.changed.v1', 'pricing.version.changed.v1')) NOT VALID;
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
