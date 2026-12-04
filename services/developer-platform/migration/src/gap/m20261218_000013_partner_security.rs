//! ADR 0075 — CF Meet Partner Portal P5: enterprise sign-in and security. Additive only.
//!
//! * `devplat_partner_mfa` — one authenticator-app (TOTP) enrollment per partner account:
//!   the 20-byte secret encrypted under the partner pepper with a keystream bound to the
//!   account and a fresh enrollment id (never readable without the pepper), confirmed or
//!   pending, and the last accepted time step (a code is never accepted twice).
//! * `devplat_partner_recovery_codes` — keyed digests of the 10 one-time recovery codes.
//! * `devplat_partner_mfa_challenges` — `cfpmf_` digests of the second-step token handed out
//!   after a verified email code / SSO sign-in of an account with TOTP (5 minutes, 5 attempts,
//!   single use).
//! * `devplat_partner_sso_connections` — one OIDC connection per workspace (issuer, client
//!   id, the client secret encrypted under the pepper with a per-secret nonce, the endpoints
//!   discovered from the issuer); `enabled`, `enforce`.
//! * `devplat_partner_sso_domains` — email domains a workspace claims, verified by an HTTPS
//!   file; a VERIFIED domain belongs to one workspace only.
//! * `devplat_partner_sso_states` — the `state` digest, nonce and encrypted PKCE verifier of an
//!   SSO sign-in in flight (10 minutes, single use).
//! * `devplat_workspace_security_policies` — require SSO, require MFA and allowed client
//!   address ranges of a workspace's console access.
//! * Partner sessions and sign-up tokens gain `auth_method` (EMAIL | SSO).
//!
//! Rollback: DOWN drops the new tables and columns (inert while
//! `DEVELOPER_PLATFORM_PARTNER_ACCOUNTS_ENABLED` is off).

use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

const UP: &str = r#"
CREATE TABLE devplat_partner_mfa (
    account_id      UUID        NOT NULL,
    enrollment_id   UUID        NOT NULL,
    secret_ct       BYTEA       NOT NULL,
    confirmed_at    TIMESTAMPTZ,
    last_used_step  BIGINT,
    created_at      TIMESTAMPTZ NOT NULL,
    CONSTRAINT pk_devplat_partner_mfa PRIMARY KEY (account_id),
    CONSTRAINT fk_devplat_partner_mfa_account FOREIGN KEY (account_id) REFERENCES devplat_partner_accounts (id),
    CONSTRAINT uq_devplat_partner_mfa_enrollment UNIQUE (enrollment_id),
    CONSTRAINT ck_devplat_partner_mfa_secret CHECK (octet_length(secret_ct) = 20)
);

CREATE TABLE devplat_partner_recovery_codes (
    id           UUID        NOT NULL,
    account_id   UUID        NOT NULL,
    code_digest  CHAR(64)    NOT NULL,
    created_at   TIMESTAMPTZ NOT NULL,
    used_at      TIMESTAMPTZ,
    CONSTRAINT pk_devplat_partner_recovery_codes PRIMARY KEY (id),
    CONSTRAINT fk_devplat_partner_recovery_codes_account FOREIGN KEY (account_id) REFERENCES devplat_partner_accounts (id),
    CONSTRAINT uq_devplat_partner_recovery_codes_digest UNIQUE (account_id, code_digest),
    CONSTRAINT ck_devplat_partner_recovery_codes_digest CHECK (code_digest ~ '^[0-9a-f]{64}$')
);

CREATE TABLE devplat_partner_mfa_challenges (
    id              UUID        NOT NULL,
    token_digest    CHAR(64)    NOT NULL,
    account_id      UUID        NOT NULL,
    auth_method     VARCHAR(8)  NOT NULL,
    client_label    VARCHAR(80) NOT NULL,
    network_digest  CHAR(64),
    attempts        INTEGER     NOT NULL DEFAULT 0,
    created_at      TIMESTAMPTZ NOT NULL,
    expires_at      TIMESTAMPTZ NOT NULL,
    consumed_at     TIMESTAMPTZ,
    CONSTRAINT pk_devplat_partner_mfa_challenges PRIMARY KEY (id),
    CONSTRAINT fk_devplat_partner_mfa_challenges_account FOREIGN KEY (account_id) REFERENCES devplat_partner_accounts (id),
    CONSTRAINT uq_devplat_partner_mfa_challenges_digest UNIQUE (token_digest),
    CONSTRAINT ck_devplat_partner_mfa_challenges_digest CHECK (token_digest ~ '^[0-9a-f]{64}$'
        AND (network_digest IS NULL OR network_digest ~ '^[0-9a-f]{64}$')),
    CONSTRAINT ck_devplat_partner_mfa_challenges_method CHECK (auth_method IN ('EMAIL', 'SSO')),
    CONSTRAINT ck_devplat_partner_mfa_challenges_attempts CHECK (attempts BETWEEN 0 AND 5),
    CONSTRAINT ck_devplat_partner_mfa_challenges_expiry CHECK (expires_at > created_at)
);
CREATE INDEX ix_devplat_partner_mfa_challenges_expiry ON devplat_partner_mfa_challenges (expires_at);

CREATE TABLE devplat_partner_sso_connections (
    tenant_id               UUID         NOT NULL,
    issuer                  VARCHAR(255) NOT NULL,
    client_id               VARCHAR(255) NOT NULL,
    client_secret_ct        BYTEA        NOT NULL,
    client_secret_nonce     UUID         NOT NULL,
    authorization_endpoint  VARCHAR(500) NOT NULL,
    token_endpoint          VARCHAR(500) NOT NULL,
    enabled                 BOOLEAN      NOT NULL DEFAULT FALSE,
    enforce                 BOOLEAN      NOT NULL DEFAULT FALSE,
    version                 BIGINT       NOT NULL DEFAULT 1,
    created_at              TIMESTAMPTZ  NOT NULL,
    updated_at              TIMESTAMPTZ  NOT NULL,
    CONSTRAINT pk_devplat_partner_sso_connections PRIMARY KEY (tenant_id),
    CONSTRAINT fk_devplat_partner_sso_connections_org FOREIGN KEY (tenant_id) REFERENCES devplat_organizations (tenant_id),
    CONSTRAINT uq_devplat_partner_sso_connections_nonce UNIQUE (client_secret_nonce),
    CONSTRAINT ck_devplat_partner_sso_connections_issuer CHECK (issuer ~ '^https?://'),
    CONSTRAINT ck_devplat_partner_sso_connections_secret CHECK (octet_length(client_secret_ct) BETWEEN 1 AND 1024),
    CONSTRAINT ck_devplat_partner_sso_connections_version CHECK (version >= 1)
);

CREATE TABLE devplat_partner_sso_domains (
    id                  UUID         NOT NULL,
    tenant_id           UUID         NOT NULL,
    domain              VARCHAR(253) NOT NULL,
    verification_token  VARCHAR(64)  NOT NULL,
    created_at          TIMESTAMPTZ  NOT NULL,
    verified_at         TIMESTAMPTZ,
    CONSTRAINT pk_devplat_partner_sso_domains PRIMARY KEY (id),
    CONSTRAINT fk_devplat_partner_sso_domains_org FOREIGN KEY (tenant_id) REFERENCES devplat_organizations (tenant_id),
    CONSTRAINT uq_devplat_partner_sso_domains_tenant UNIQUE (tenant_id, domain),
    CONSTRAINT ck_devplat_partner_sso_domains_domain CHECK (domain = lower(domain) AND domain ~ '^[a-z0-9.-]+\.[a-z0-9-]+$')
);
CREATE UNIQUE INDEX uq_devplat_partner_sso_domains_verified ON devplat_partner_sso_domains (domain) WHERE verified_at IS NOT NULL;

CREATE TABLE devplat_partner_sso_states (
    id             UUID         NOT NULL,
    state_digest   CHAR(64)     NOT NULL,
    tenant_id      UUID         NOT NULL,
    nonce          VARCHAR(64)  NOT NULL,
    verifier_ct    BYTEA        NOT NULL,
    email_hint     VARCHAR(254) NOT NULL,
    created_at     TIMESTAMPTZ  NOT NULL,
    expires_at     TIMESTAMPTZ  NOT NULL,
    consumed_at    TIMESTAMPTZ,
    CONSTRAINT pk_devplat_partner_sso_states PRIMARY KEY (id),
    CONSTRAINT fk_devplat_partner_sso_states_org FOREIGN KEY (tenant_id) REFERENCES devplat_organizations (tenant_id),
    CONSTRAINT uq_devplat_partner_sso_states_digest UNIQUE (state_digest),
    CONSTRAINT ck_devplat_partner_sso_states_digest CHECK (state_digest ~ '^[0-9a-f]{64}$'),
    CONSTRAINT ck_devplat_partner_sso_states_expiry CHECK (expires_at > created_at)
);
CREATE INDEX ix_devplat_partner_sso_states_expiry ON devplat_partner_sso_states (expires_at);

CREATE TABLE devplat_workspace_security_policies (
    tenant_id          UUID        NOT NULL,
    require_sso        BOOLEAN     NOT NULL DEFAULT FALSE,
    require_mfa        BOOLEAN     NOT NULL DEFAULT FALSE,
    allowed_ip_ranges  TEXT[]      NOT NULL DEFAULT '{}',
    version            BIGINT      NOT NULL DEFAULT 1,
    updated_at         TIMESTAMPTZ NOT NULL,
    CONSTRAINT pk_devplat_workspace_security_policies PRIMARY KEY (tenant_id),
    CONSTRAINT fk_devplat_workspace_security_policies_org FOREIGN KEY (tenant_id) REFERENCES devplat_organizations (tenant_id),
    CONSTRAINT ck_devplat_workspace_security_policies_ranges CHECK (cardinality(allowed_ip_ranges) <= 20),
    CONSTRAINT ck_devplat_workspace_security_policies_version CHECK (version >= 1)
);

ALTER TABLE devplat_partner_sessions
    ADD COLUMN auth_method VARCHAR(8) NOT NULL DEFAULT 'EMAIL';
ALTER TABLE devplat_partner_sessions
    ADD CONSTRAINT ck_devplat_partner_sessions_auth_method CHECK (auth_method IN ('EMAIL', 'SSO'));
ALTER TABLE devplat_partner_signup_tokens
    ADD COLUMN auth_method VARCHAR(8) NOT NULL DEFAULT 'EMAIL';
ALTER TABLE devplat_partner_signup_tokens
    ADD CONSTRAINT ck_devplat_partner_signup_tokens_auth_method CHECK (auth_method IN ('EMAIL', 'SSO'));
"#;

const DOWN: &str = r#"
ALTER TABLE devplat_partner_signup_tokens DROP CONSTRAINT IF EXISTS ck_devplat_partner_signup_tokens_auth_method;
ALTER TABLE devplat_partner_signup_tokens DROP COLUMN IF EXISTS auth_method;
ALTER TABLE devplat_partner_sessions DROP CONSTRAINT IF EXISTS ck_devplat_partner_sessions_auth_method;
ALTER TABLE devplat_partner_sessions DROP COLUMN IF EXISTS auth_method;
DROP TABLE IF EXISTS devplat_workspace_security_policies;
DROP TABLE IF EXISTS devplat_partner_sso_states;
DROP TABLE IF EXISTS devplat_partner_sso_domains;
DROP TABLE IF EXISTS devplat_partner_sso_connections;
DROP TABLE IF EXISTS devplat_partner_mfa_challenges;
DROP TABLE IF EXISTS devplat_partner_recovery_codes;
DROP TABLE IF EXISTS devplat_partner_mfa;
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
