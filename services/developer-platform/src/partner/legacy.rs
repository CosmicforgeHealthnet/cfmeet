//! Moving existing workspaces off CF Meet accounts (ADR 0075, P2, automation 3).
//!
//! While the legacy session bridge is still on, every console request from a CF Meet
//! account with a verified email records that account's keyed email digest
//! ([`record_seen`]). When a partner account with the same email is created or signs in,
//! [`move_memberships`] ends each ACTIVE membership of the matching CF Meet account
//! (REMOVED) and recreates it for the partner account with the same role
//! (`joined_via = MIGRATED`, `identity_kind = PARTNER`), in the caller's transaction. A
//! membership the partner account already holds is left alone (the CF Meet one is still
//! ended). Each move writes one activity event per workspace.

use chrono::{DateTime, Utc};
use sea_orm::ConnectionTrait;
use serde_json::json;
use uuid::Uuid;

use super::tokens::email_digest;
use crate::{
    control::{
        activity::{self, Event},
        stmt,
    },
    http::error::ApiError,
};

/// Records (or refreshes) the verified email digest of a legacy CF Meet console user.
pub async fn record_seen<C: ConnectionTrait>(
    db: &C,
    pepper: &[u8],
    user_id: Uuid,
    verified_email: &str,
    now: DateTime<Utc>,
) -> Result<(), ApiError> {
    db.execute(stmt(
        "INSERT INTO devplat_legacy_member_emails (user_id, email_digest, seen_at) VALUES ($1, $2, $3) \
         ON CONFLICT (user_id) DO UPDATE SET email_digest = EXCLUDED.email_digest, seen_at = EXCLUDED.seen_at \
         WHERE devplat_legacy_member_emails.moved_to IS NULL",
        vec![
            user_id.into(),
            email_digest(pepper, verified_email).into(),
            now.into(),
        ],
    ))
    .await?;
    Ok(())
}

/// Moves the memberships of every not-yet-moved CF Meet account with `email_digest` to
/// `account_id`. Returns the number of workspaces moved.
pub async fn move_memberships<C: ConnectionTrait>(
    db: &C,
    account_id: Uuid,
    email_digest: &str,
    now: DateTime<Utc>,
) -> Result<u64, ApiError> {
    let legacy = db
        .query_all(stmt(
            "SELECT user_id FROM devplat_legacy_member_emails \
             WHERE email_digest = $1 AND moved_to IS NULL FOR UPDATE",
            vec![email_digest.into()],
        ))
        .await?;
    let mut moved = 0;
    for row in legacy {
        let user_id: Uuid = row.try_get("", "user_id")?;
        let members = db
            .query_all(stmt(
                "SELECT id, tenant_id, role FROM devplat_workspace_members \
                 WHERE user_id = $1 AND status = 'ACTIVE' FOR UPDATE",
                vec![user_id.into()],
            ))
            .await?;
        for m in members {
            let member_id: Uuid = m.try_get("", "id")?;
            let tenant_id: Uuid = m.try_get("", "tenant_id")?;
            let role: String = m.try_get("", "role")?;
            db.execute(stmt(
                "UPDATE devplat_workspace_members SET status = 'REMOVED', removed_at = $2, updated_at = $2, \
                   version = version + 1 WHERE id = $1",
                vec![member_id.into(), now.into()],
            ))
            .await?;
            let new_id = Uuid::new_v4();
            let inserted = db
                .execute(stmt(
                    "INSERT INTO devplat_workspace_members \
                       (id, tenant_id, user_id, role, status, joined_via, identity_kind, created_at, updated_at) \
                     VALUES ($1, $2, $3, $4, 'ACTIVE', 'MIGRATED', 'PARTNER', $5, $5) ON CONFLICT DO NOTHING",
                    vec![
                        new_id.into(),
                        tenant_id.into(),
                        account_id.into(),
                        role.clone().into(),
                        now.into(),
                    ],
                ))
                .await?
                .rows_affected();
            let target = if inserted == 1 { new_id } else { member_id };
            let request = format!("req_migration_{}", Uuid::new_v4().simple());
            activity::record_system(
                db,
                "partner-migration",
                &request,
                &request,
                Event {
                    tenant_id,
                    action: "member.migrated",
                    target_type: "MEMBER",
                    target_id: target.to_string(),
                    summary: json!({ "previousMemberId": member_id, "role": role, "identityKind": "PARTNER" }),
                },
            )
            .await?;
            moved += 1;
        }
        db.execute(stmt(
            "UPDATE devplat_legacy_member_emails SET moved_to = $2, moved_at = $3 WHERE user_id = $1",
            vec![user_id.into(), account_id.into(), now.into()],
        ))
        .await?;
        db.execute(stmt(
            "UPDATE devplat_partner_accounts SET legacy_user_id = $2 \
             WHERE id = $1 AND legacy_user_id IS NULL",
            vec![account_id.into(), user_id.into()],
        ))
        .await?;
    }
    Ok(moved)
}
