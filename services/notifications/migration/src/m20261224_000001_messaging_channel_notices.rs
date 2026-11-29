//! ADR 0072 (event contract 1.11.0, common contract 1.10.0): Channels in Messaging. The
//! channel post notice (`messaging.channel.post_published`, catalogue event #51) is
//! delivered under the routing category `MESSAGING_CHANNELS`, in-app and push, so two
//! `notif_routing` rows, seeded `OFF` like every other (category, channel) at the start of
//! its cutover; `catalogue::routing_rows` and its seed test include this file. Its inbox
//! items open the channel, so the closed inbox action set gains `OPEN_CHANNEL`.
//!
//! It runs after ADR 0071's `OPEN_EVENT` (m20261218), ADR 0069's `OPEN_STATUS` (m20261220)
//! and ADR 0073's `OPEN_COMMUNITY` (m20261221), so the action constraint it writes keeps
//! all three.
//!
//! `down` refuses while a row is not `OFF` or an inbox item still opens a channel, then
//! removes the rows and drops `OPEN_CHANNEL` from the action set.

use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

const UP: &str = r#"
INSERT INTO notif_routing (category, channel, mode, changed_by_run) VALUES
    ('MESSAGING_CHANNELS', 'IN_APP', 'OFF', 'migration'),
    ('MESSAGING_CHANNELS', 'PUSH', 'OFF', 'migration')
ON CONFLICT (category, channel) DO NOTHING;
ALTER TABLE notif_inbox_items DROP CONSTRAINT ck_notif_inbox_items_action;
ALTER TABLE notif_inbox_items ADD CONSTRAINT ck_notif_inbox_items_action CHECK (action_kind IN ('OPEN_CONVERSATION', 'OPEN_CALL_HISTORY', 'OPEN_VOICEMAIL', 'OPEN_RECORDING', 'OPEN_MEETING', 'OPEN_ORGANIZATION', 'OPEN_ORGANIZATION_INVITATION', 'OPEN_CONTACT_REQUEST', 'OPEN_CONTACT', 'OPEN_SECURITY_SETTINGS', 'OPEN_DEVELOPER_APPLICATION', 'OPEN_EVENT', 'OPEN_STATUS', 'OPEN_COMMUNITY', 'OPEN_CHANNEL', 'NONE'));
"#;

const DOWN: &str = r#"
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM notif_routing
                WHERE category = 'MESSAGING_CHANNELS' AND mode <> 'OFF') THEN
        RAISE EXCEPTION 'refusing to remove MESSAGING_CHANNELS: its routing is not OFF';
    END IF;
    IF EXISTS (SELECT 1 FROM notif_inbox_items WHERE action_kind = 'OPEN_CHANNEL') THEN
        RAISE EXCEPTION 'refusing to remove OPEN_CHANNEL: inbox items still open a channel';
    END IF;
END
$$;
ALTER TABLE notif_inbox_items DROP CONSTRAINT ck_notif_inbox_items_action;
ALTER TABLE notif_inbox_items ADD CONSTRAINT ck_notif_inbox_items_action CHECK (action_kind IN ('OPEN_CONVERSATION', 'OPEN_CALL_HISTORY', 'OPEN_VOICEMAIL', 'OPEN_RECORDING', 'OPEN_MEETING', 'OPEN_ORGANIZATION', 'OPEN_ORGANIZATION_INVITATION', 'OPEN_CONTACT_REQUEST', 'OPEN_CONTACT', 'OPEN_SECURITY_SETTINGS', 'OPEN_DEVELOPER_APPLICATION', 'OPEN_EVENT', 'OPEN_STATUS', 'OPEN_COMMUNITY', 'NONE'));
DELETE FROM notif_routing WHERE category = 'MESSAGING_CHANNELS';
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
