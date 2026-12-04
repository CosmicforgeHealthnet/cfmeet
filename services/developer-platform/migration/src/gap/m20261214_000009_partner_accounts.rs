//! ADR 0075 — CF Meet Partner Portal: partner accounts, sign-in codes, sessions and
//! partner emails (P1), and the move of workspace members off CF Meet accounts (P2).
//! Additive only.
//!
//! * `devplat_partner_accounts` — a partner human: verified email (lower case, unique),
//!   name, company, status, the sign-out-everywhere epoch and, when the account took over
//!   a CF Meet member, that CF Meet user id (`legacy_user_id`). No CF Meet account link
//!   otherwise.
//! * `devplat_partner_challenges` — one email sign-in code: only the keyed (pepper) digest of
//!   the email and of the code (the address itself is kept only for the 10 minutes the
//!   challenge lives, then purged) (`code_digest` is NULL for a throttled decoy that can never
//!   verify), 5 attempts, 10 minutes, single use.
//! * `devplat_partner_signup_tokens` — `cfpsu_` digests after a verified code for an
//!   unknown email (30 minutes, single use).
//! * `devplat_partner_sessions` — `cfps_` access / `cfpr_` refresh digests; the previous
//!   refresh digest is kept to detect reuse (which revokes the session). The client label
//!   is derived ("Chrome on macOS"); the network is a keyed digest of a /24 or /48, never
//!   an address.
//! * `devplat_partner_security_events` — the account's security log.
//! * `devplat_partner_emails` — the outbox of partner emails sealed (HPKE) to the
//!   Notification Service; the envelope lives only while PENDING (as owner deliveries).
//! * `devplat_legacy_member_emails` — the verified email digest of each CF Meet user the
//!   console saw through the legacy session bridge, so the matching partner account can
//!   take over their memberships.
//! * Members gain `identity_kind` (CFMEET | PARTNER) and the join path `MIGRATED`;
//!   invitations gain `DECLINED` and a resend link.
//!
//! Rollback: DOWN drops the new tables and columns (inert while
//! `DEVELOPER_PLATFORM_PARTNER_ACCOUNTS_ENABLED` is off).

use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

const UP: &str = r#"
CREATE TABLE devplat_partner_accounts (
    id                 UUID         NOT NULL,
    email              VARCHAR(254) NOT NULL,
    email_digest       CHAR(64)     NOT NULL,
    display_name       VARCHAR(80)  NOT NULL,
    company_name       VARCHAR(120) NOT NULL,
    country            CHAR(2),
    website            VARCHAR(200),
    use_case           VARCHAR(500),
    status             VARCHAR(12)  NOT NULL DEFAULT 'ACTIVE',
    weekly_digest      BOOLEAN      NOT NULL DEFAULT TRUE,
    tokens_not_before  TIMESTAMPTZ  NOT NULL,
    terms_accepted_at  TIMESTAMPTZ  NOT NULL,
    legacy_user_id     UUID,
    created_at         TIMESTAMPTZ  NOT NULL,
    updated_at         TIMESTAMPTZ  NOT NULL,
    last_sign_in_at    TIMESTAMPTZ,
    version            BIGINT       NOT NULL DEFAULT 1,
    CONSTRAINT pk_devplat_partner_accounts PRIMARY KEY (id),
    CONSTRAINT uq_devplat_partner_accounts_email UNIQUE (email),
    CONSTRAINT uq_devplat_partner_accounts_digest UNIQUE (email_digest),
    CONSTRAINT uq_devplat_partner_accounts_legacy UNIQUE (legacy_user_id),
    CONSTRAINT ck_devplat_partner_accounts_email CHECK (email = lower(email) AND email ~ '^[^@\s]+@[^@\s]+$'),
    CONSTRAINT ck_devplat_partner_accounts_digest CHECK (email_digest ~ '^[0-9a-f]{64}$'),
    CONSTRAINT ck_devplat_partner_accounts_status CHECK (status IN ('ACTIVE', 'SUSPENDED', 'CLOSED')),
    CONSTRAINT ck_devplat_partner_accounts_country CHECK (country IS NULL OR country ~ '^[A-Z]{2}$'),
    CONSTRAINT ck_devplat_partner_accounts_website CHECK (website IS NULL OR website ~ '^https://'),
    CONSTRAINT ck_devplat_partner_accounts_names CHECK (length(btrim(display_name)) > 0 AND length(btrim(company_name)) > 0),
    CONSTRAINT ck_devplat_partner_accounts_version CHECK (version >= 1)
);
CREATE INDEX ix_devplat_partner_accounts_created ON devplat_partner_accounts (created_at DESC, id);

CREATE TABLE devplat_partner_challenges (
    id            UUID        NOT NULL,
    email_digest  CHAR(64)    NOT NULL,
    email         VARCHAR(254) NOT NULL,
    code_digest   CHAR(64),
    attempts      INTEGER     NOT NULL DEFAULT 0,
    created_at    TIMESTAMPTZ NOT NULL,
    expires_at    TIMESTAMPTZ NOT NULL,
    consumed_at   TIMESTAMPTZ,
    CONSTRAINT pk_devplat_partner_challenges PRIMARY KEY (id),
    CONSTRAINT ck_devplat_partner_challenges_digest CHECK (email_digest ~ '^[0-9a-f]{64}$'
        AND (code_digest IS NULL OR code_digest ~ '^[0-9a-f]{64}$')),
    CONSTRAINT ck_devplat_partner_challenges_email CHECK (email = lower(email)),
    CONSTRAINT ck_devplat_partner_challenges_attempts CHECK (attempts BETWEEN 0 AND 5),
    CONSTRAINT ck_devplat_partner_challenges_expiry CHECK (expires_at > created_at)
);
CREATE INDEX ix_devplat_partner_challenges_email ON devplat_partner_challenges (email_digest, created_at DESC);
CREATE INDEX ix_devplat_partner_challenges_expiry ON devplat_partner_challenges (expires_at);

CREATE TABLE devplat_partner_signup_tokens (
    id            UUID         NOT NULL,
    token_digest  CHAR(64)     NOT NULL,
    email         VARCHAR(254) NOT NULL,
    created_at    TIMESTAMPTZ  NOT NULL,
    expires_at    TIMESTAMPTZ  NOT NULL,
    consumed_at   TIMESTAMPTZ,
    CONSTRAINT pk_devplat_partner_signup_tokens PRIMARY KEY (id),
    CONSTRAINT uq_devplat_partner_signup_tokens_digest UNIQUE (token_digest),
    CONSTRAINT ck_devplat_partner_signup_tokens_digest CHECK (token_digest ~ '^[0-9a-f]{64}$'),
    CONSTRAINT ck_devplat_partner_signup_tokens_email CHECK (email = lower(email))
);
CREATE INDEX ix_devplat_partner_signup_tokens_expiry ON devplat_partner_signup_tokens (expires_at);

CREATE TABLE devplat_partner_sessions (
    id                   UUID        NOT NULL,
    account_id           UUID        NOT NULL,
    access_digest        CHAR(64)    NOT NULL,
    access_expires_at    TIMESTAMPTZ NOT NULL,
    refresh_digest       CHAR(64)    NOT NULL,
    prev_refresh_digest  CHAR(64),
    refresh_expires_at   TIMESTAMPTZ NOT NULL,
    client_label         VARCHAR(80) NOT NULL,
    network_digest       CHAR(64),
    created_at           TIMESTAMPTZ NOT NULL,
    last_used_at         TIMESTAMPTZ NOT NULL,
    revoked_at           TIMESTAMPTZ,
    revoke_reason        VARCHAR(24),
    CONSTRAINT pk_devplat_partner_sessions PRIMARY KEY (id),
    CONSTRAINT fk_devplat_partner_sessions_account FOREIGN KEY (account_id) REFERENCES devplat_partner_accounts (id),
    CONSTRAINT uq_devplat_partner_sessions_access UNIQUE (access_digest),
    CONSTRAINT uq_devplat_partner_sessions_refresh UNIQUE (refresh_digest),
    CONSTRAINT ck_devplat_partner_sessions_digests CHECK (access_digest ~ '^[0-9a-f]{64}$'
        AND refresh_digest ~ '^[0-9a-f]{64}$'
        AND (prev_refresh_digest IS NULL OR prev_refresh_digest ~ '^[0-9a-f]{64}$')
        AND (network_digest IS NULL OR network_digest ~ '^[0-9a-f]{64}$')),
    CONSTRAINT ck_devplat_partner_sessions_revoked CHECK ((revoked_at IS NULL) = (revoke_reason IS NULL)),
    CONSTRAINT ck_devplat_partner_sessions_reason CHECK (revoke_reason IS NULL OR revoke_reason IN
        ('SIGNED_OUT', 'REVOKED', 'REVOKED_OTHERS', 'REFRESH_REUSE', 'ACCOUNT_SUSPENDED', 'ACCOUNT_CLOSED', 'SIGNED_OUT_BY_HQ', 'EXPIRED'))
);
CREATE INDEX ix_devplat_partner_sessions_account ON devplat_partner_sessions (account_id, created_at DESC) WHERE revoked_at IS NULL;
CREATE INDEX ix_devplat_partner_sessions_prev ON devplat_partner_sessions (prev_refresh_digest) WHERE prev_refresh_digest IS NOT NULL;
CREATE INDEX ix_devplat_partner_sessions_expiry ON devplat_partner_sessions (refresh_expires_at);

CREATE TABLE devplat_partner_security_events (
    id            UUID        NOT NULL,
    account_id    UUID        NOT NULL,
    event_type    VARCHAR(24) NOT NULL,
    session_id    UUID,
    client_label  VARCHAR(80),
    occurred_at   TIMESTAMPTZ NOT NULL,
    CONSTRAINT pk_devplat_partner_security_events PRIMARY KEY (id),
    CONSTRAINT fk_devplat_partner_security_events_account FOREIGN KEY (account_id) REFERENCES devplat_partner_accounts (id),
    CONSTRAINT ck_devplat_partner_security_events_type CHECK (event_type IN
        ('SIGNED_UP', 'SIGNED_IN', 'SIGNED_OUT', 'SESSION_REVOKED', 'NEW_DEVICE', 'PROFILE_UPDATED',
         'SIGNED_OUT_BY_HQ', 'SUSPENDED', 'RESTORED', 'CLOSED', 'SSO_SIGNED_IN', 'MFA_ENABLED', 'MFA_DISABLED',
         'MEMBERSHIPS_MOVED'))
);
CREATE INDEX ix_devplat_partner_security_events_account ON devplat_partner_security_events (account_id, occurred_at DESC, id);

CREATE TABLE devplat_partner_emails (
    id               UUID         NOT NULL,
    event_type       VARCHAR(80)  NOT NULL,
    account_id       UUID,
    recipient_masked VARCHAR(120) NOT NULL,
    delivery_state   VARCHAR(8)   NOT NULL DEFAULT 'PENDING',
    event_id         VARCHAR(36)  NOT NULL,
    envelope         JSONB,
    attempts         INTEGER      NOT NULL DEFAULT 0,
    last_error       VARCHAR(64),
    next_attempt_at  TIMESTAMPTZ  NOT NULL,
    expires_at       TIMESTAMPTZ  NOT NULL,
    created_at       TIMESTAMPTZ  NOT NULL,
    sent_at          TIMESTAMPTZ,
    completed_at     TIMESTAMPTZ,
    CONSTRAINT pk_devplat_partner_emails PRIMARY KEY (id),
    CONSTRAINT uq_devplat_partner_emails_event UNIQUE (event_id),
    CONSTRAINT ck_devplat_partner_emails_type CHECK (event_type ~ '^developer-platform\.partner\.[a-z0-9.-]+$'),
    CONSTRAINT ck_devplat_partner_emails_masked CHECK (
        recipient_masked = '***' OR recipient_masked ~ '^[^@\s*]\*\*\*@[^@\s*.]\*\*\*(\.[^@\s*.]{1,63})?$'),
    CONSTRAINT ck_devplat_partner_emails_state CHECK (delivery_state IN ('PENDING', 'SENT', 'FAILED', 'EXPIRED')),
    CONSTRAINT ck_devplat_partner_emails_event CHECK (event_id ~ '^evt_[0-9a-f]{32}$'),
    CONSTRAINT ck_devplat_partner_emails_error CHECK (last_error IS NULL OR last_error ~ '^[A-Z][A-Z0-9_]{1,63}$'),
    CONSTRAINT ck_devplat_partner_emails_envelope CHECK (
        (delivery_state = 'PENDING') = (envelope IS NOT NULL)
        AND (envelope IS NULL OR (jsonb_typeof(envelope) = 'object' AND octet_length(envelope::text) <= 16384
             AND envelope ->> 'eventId' = event_id))),
    CONSTRAINT ck_devplat_partner_emails_done CHECK ((delivery_state = 'PENDING') = (completed_at IS NULL)),
    CONSTRAINT ck_devplat_partner_emails_sent CHECK ((delivery_state = 'SENT') = (sent_at IS NOT NULL))
);
CREATE INDEX ix_devplat_partner_emails_due ON devplat_partner_emails (next_attempt_at) WHERE delivery_state = 'PENDING';
CREATE INDEX ix_devplat_partner_emails_settled ON devplat_partner_emails (completed_at) WHERE delivery_state <> 'PENDING';

CREATE TABLE devplat_legacy_member_emails (
    user_id       UUID        NOT NULL,
    email_digest  CHAR(64)    NOT NULL,
    seen_at       TIMESTAMPTZ NOT NULL,
    moved_to      UUID,
    moved_at      TIMESTAMPTZ,
    CONSTRAINT pk_devplat_legacy_member_emails PRIMARY KEY (user_id),
    CONSTRAINT fk_devplat_legacy_member_emails_account FOREIGN KEY (moved_to) REFERENCES devplat_partner_accounts (id),
    CONSTRAINT ck_devplat_legacy_member_emails_digest CHECK (email_digest ~ '^[0-9a-f]{64}$'),
    CONSTRAINT ck_devplat_legacy_member_emails_moved CHECK ((moved_to IS NULL) = (moved_at IS NULL))
);
CREATE INDEX ix_devplat_legacy_member_emails_digest ON devplat_legacy_member_emails (email_digest) WHERE moved_to IS NULL;

ALTER TABLE devplat_workspace_members
    ADD COLUMN identity_kind VARCHAR(8) NOT NULL DEFAULT 'CFMEET';
ALTER TABLE devplat_workspace_members
    ADD CONSTRAINT ck_devplat_workspace_members_identity CHECK (identity_kind IN ('CFMEET', 'PARTNER'));
ALTER TABLE devplat_workspace_members DROP CONSTRAINT ck_devplat_workspace_members_via;
ALTER TABLE devplat_workspace_members
    ADD CONSTRAINT ck_devplat_workspace_members_via CHECK (joined_via IN ('CREATOR', 'INVITATION', 'OPERATOR', 'MIGRATED'));

ALTER TABLE devplat_invitations DROP CONSTRAINT ck_devplat_invitations_status;
ALTER TABLE devplat_invitations
    ADD CONSTRAINT ck_devplat_invitations_status CHECK (status IN ('PENDING', 'ACCEPTED', 'REVOKED', 'EXPIRED', 'DECLINED'));
ALTER TABLE devplat_invitations ADD COLUMN resent_from UUID;
ALTER TABLE devplat_invitations
    ADD CONSTRAINT fk_devplat_invitations_resent FOREIGN KEY (resent_from) REFERENCES devplat_invitations (id);
CREATE INDEX ix_devplat_invitations_email ON devplat_invitations (invitee_email) WHERE status = 'PENDING';
"#;

const DOWN: &str = r#"
DROP INDEX IF EXISTS ix_devplat_invitations_email;
ALTER TABLE devplat_invitations DROP CONSTRAINT IF EXISTS fk_devplat_invitations_resent;
ALTER TABLE devplat_invitations DROP COLUMN IF EXISTS resent_from;
ALTER TABLE devplat_invitations DROP CONSTRAINT IF EXISTS ck_devplat_invitations_status;
ALTER TABLE devplat_invitations
    ADD CONSTRAINT ck_devplat_invitations_status CHECK (status IN ('PENDING', 'ACCEPTED', 'REVOKED', 'EXPIRED'));
ALTER TABLE devplat_workspace_members DROP CONSTRAINT IF EXISTS ck_devplat_workspace_members_via;
ALTER TABLE devplat_workspace_members
    ADD CONSTRAINT ck_devplat_workspace_members_via CHECK (joined_via IN ('CREATOR', 'INVITATION', 'OPERATOR'));
ALTER TABLE devplat_workspace_members DROP CONSTRAINT IF EXISTS ck_devplat_workspace_members_identity;
ALTER TABLE devplat_workspace_members DROP COLUMN IF EXISTS identity_kind;
DROP TABLE IF EXISTS devplat_legacy_member_emails;
DROP TABLE IF EXISTS devplat_partner_emails;
DROP TABLE IF EXISTS devplat_partner_security_events;
DROP TABLE IF EXISTS devplat_partner_sessions;
DROP TABLE IF EXISTS devplat_partner_signup_tokens;
DROP TABLE IF EXISTS devplat_partner_challenges;
DROP TABLE IF EXISTS devplat_partner_accounts;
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
