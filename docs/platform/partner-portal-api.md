# CF Meet Partner Portal — API contract (ADR 0075)

The working contract for the standalone **CF Meet Partner Portal** (console.cfmeet.com). Every
route is served by the Developer Platform through the public API Gateway (`api.cfmeet.com`),
unless noted. Formal schemas are in `packages/contracts/platform-developer/http/v1.openapi.json`
(1.11.0+) and `.../control/v1.schema.json`; this page is the readable source both are written from.

Naming: everything partners see says **Partner** ("Partner Portal", "partner workspace",
"partner API key"). Internal names stay (`developer-platform`, `devplat_*`,
`DEVELOPER_PLATFORM_*`). New code uses `partner`.

Conventions (unchanged from the console API): JSON, camelCase, `X-Request-Id` on every
response, errors `{ "error": { "code", "message", "requestId", "details"? } }`, cursor pages
`{ "items": [...], "nextCursor": string|null }` (the console's existing list shape; every list below uses `items` even where written `data`), mutations accept `Idempotency-Key`.

## 1. Tokens

| Prefix | What | Lifetime | Stored as |
|---|---|---|---|
| `cfps_` | Partner access token (opaque, 32 random bytes, base64url) | 15 min | SHA-256 digest |
| `cfpr_` | Partner refresh token, rotated on every use | 30 days (idle 30 days) | SHA-256 digest |
| `cfpsu_` | Sign-up token after a verified code for an unknown email | 30 min, single use | SHA-256 digest |

* `Authorization: Bearer cfps_…` authenticates every console route (gateway mode
  `DEVELOPER_SESSION`, forwarded as `X-CF-User-Session`). The Developer Platform verifies
  `cfps_` tokens itself; any other session token goes to the legacy CF Meet bridge while
  `DEVELOPER_SESSION_BRIDGE_ENABLED` is on.
* Reusing a superseded refresh token revokes the whole session (token family).
* Sessions end on sign-out, on "sign out other devices", when the account is suspended or
  closed, and when HQ signs the partner out.

## 2. Sign-in and sign-up (anonymous; flag `DEVELOPER_PLATFORM_PARTNER_ACCOUNTS_ENABLED`)

Gateway: auth mode `ANONYMOUS`, per-client-address rate limit; the Developer Platform also
throttles per email and per challenge.

### `POST /v1/partner-auth/email-codes`
Body `{ "email": "ada@acme.io" }` (trimmed, lower-cased, ≤ 254, must contain one `@`).
Always `202` — whether or not an account exists (no enumeration):
```json
{ "challengeId": "uuid", "expiresAt": "…", "resendAfter": "…", "codeLength": 6 }
```
* A 6-digit code, valid 10 minutes, 5 attempts; HMAC-SHA-256 digest only.
* At most 5 codes per email per hour and one per 30 s (`resendAfter`); over that: still
  `202` with a `challengeId` that can never verify, and no email (no oracle). Per client
  address: `429 RATE_LIMITED` with `Retry-After`.
* Emails go through the Notification Service (`developer-platform.partner.sign-in-code.requested`),
  code and address sealed.

### `POST /v1/partner-auth/email-codes/verify`
Body `{ "challengeId": "uuid", "code": "123456" }`.
* Existing ACTIVE account → `200`
  ```json
  { "outcome": "SIGNED_IN", "session": Session, "account": PartnerAccount }
  ```
* Unknown email → `200`
  ```json
  { "outcome": "PROFILE_REQUIRED", "signUpToken": "cfpsu_…", "signUpTokenExpiresAt": "…", "email": "ada@acme.io" }
  ```
* Errors: `400 VALIDATION_ERROR`; `401 CODE_INVALID` (`details.attemptsRemaining`);
  `410 CODE_EXPIRED` (expired, used, or out of attempts); `403 ACCOUNT_SUSPENDED`;
  `429 RATE_LIMITED`.

### `POST /v1/partner-auth/sign-up`
```json
{ "signUpToken": "cfpsu_…", "displayName": "Ada Lovelace", "companyName": "Acme",
  "country": "NG", "website": "https://acme.io", "useCase": "Telehealth video visits",
  "acceptTerms": true }
```
`displayName` 1–80, `companyName` 1–120, `country` ISO 3166-1 alpha-2 (optional),
`website` https URL ≤ 200 (optional), `useCase` ≤ 500 (optional), `acceptTerms` must be `true`.
`201`:
```json
{ "session": Session, "account": PartnerAccount,
  "starter": { "organizationId": "uuid", "projectId": "uuid", "environmentId": "uuid",
               "credential": { "id": "…", "secret": "cfmk_sbx_…", "prefix": "cfmk_sbx_…" } | null,
               "status": "READY" | "PARTIAL" } }
```
Sign-up provisioning (automation 1): a workspace named after the company, a project
"My first project", a SANDBOX environment, a service account and a SANDBOX key (secret shown
ONCE here). If Platform Access is unreachable the account is still created, `status` is
`PARTIAL` and the worker finishes provisioning (the key is then created by the partner).
Moving existing workspaces (automation 3): memberships recorded for a CF Meet user with the
same verified email move to the new account in the same transaction.
Errors: `400`, `410 SIGN_UP_TOKEN_EXPIRED`, `409 ACCOUNT_EXISTS` (then sign in).

### `POST /v1/partner-auth/refresh`
Body `{ "refreshToken": "cfpr_…" }` → `200 { "session": Session }`. `401 SESSION_EXPIRED`
(also on reuse, which revokes the family).

### `POST /v1/partner-auth/sign-out`
`Authorization: Bearer cfps_…` → `204`. Idempotent.

### Shapes
```text
Session        { sessionId, accessToken, accessTokenExpiresAt, refreshToken, refreshTokenExpiresAt }
PartnerAccount { id, email, displayName, companyName, country|null, website|null,
                 status: ACTIVE|SUSPENDED|CLOSED, weeklyDigest: bool,
                 createdAt, lastSignInAt|null, version }
```

## 3. Partner account (partner session only)

| Method and path | Purpose |
|---|---|
| `GET /v1/partner-account` | My account |
| `PATCH /v1/partner-account` | `{ displayName?, companyName?, country?, website?, weeklyDigest? }` |
| `GET /v1/partner-account/sessions` | `{ data: [{ id, current, clientLabel, createdAt, lastUsedAt, expiresAt }] }` |
| `DELETE /v1/partner-account/sessions/{sessionId}` | Sign out one device (`204`) |
| `POST /v1/partner-account/sessions/revoke-others` | Sign out everywhere else (`204`) |
| `GET /v1/partner-account/security-events?cursor=` | `{ data: [{ id, type, occurredAt, clientLabel }] }`; types `SIGNED_IN`, `SIGNED_OUT`, `SESSION_REVOKED`, `NEW_DEVICE`, `PROFILE_UPDATED`, `SIGNED_OUT_BY_HQ`, `SUSPENDED`, `RESTORED`, `SSO_SIGNED_IN`, `MFA_ENABLED`, `MFA_DISABLED` |
| `GET /v1/partner-account/invitations` | Pending invitations to my email: `{ data: [{ id, organizationId, organizationName, role, invitedAt, expiresAt }] }` |
| `POST /v1/partner-account/invitations/{invitationId}/accept` | Accept without the token (verified email proves it) → `Member` |
| `POST /v1/partner-account/invitations/{invitationId}/decline` | `204` |
| `GET /v1/partner-account/notifications?cursor=` | In-portal notifications (alerts, decisions, invitations): `{ data: [{ id, kind, title, body, link, createdAt, readAt }] }` |
| `POST /v1/partner-account/notifications/read` | `{ ids: [...] }` or `{ all: true }` |

`clientLabel` is derived from the user agent (`"Chrome on macOS"`), never the raw header;
no IP address is stored, only a /24 (IPv4) or /48 (IPv6) network digest used for new-device
detection.

## 4. Team changes (existing routes)

* `GET /v1/organizations/{id}/members` — each member adds `displayName` and `email`
  (both `null` for a legacy CF Meet member not yet moved).
* `POST /v1/organizations/{id}/invitations` — unchanged response (token still returned once
  for copy-link) plus `"emailDelivery": "QUEUED" | "UNAVAILABLE"`; the invitee is emailed a
  link to `https://console.cfmeet.com/invitations/accept#token=…`.
* `POST /v1/organizations/{id}/invitations/{invitationId}/resend` (OWNER) — new token,
  emailed, never returned; `200 Invitation`. At most 3 resends per invitation per day.

## 5. Onboarding and overview (P3/P4)

| Method and path | Purpose |
|---|---|
| `GET /v1/organizations/{id}/onboarding` | `{ steps: [{ key, done, doneAt }], firstSuccessfulCallAt, timeToFirstCallSeconds }`; keys `API_KEY_CREATED`, `FIRST_API_CALL`, `WEBHOOK_ADDED`, `USER_TOKEN_ISSUED`, `GO_LIVE_REQUESTED`; ticked from real events (automation 2) |
| `GET /v1/organizations/{id}/overview?environmentId=` | Health tiles for the last 24 h: `{ calls, errorRate, p95LatencyMs, webhookSuccessRate, asOf }` (each `null` when no data) |
| `GET /v1/organizations/{id}/usage/series?from&to&granularity=hour\|day&projectId&environmentId` | `{ series: [{ bucket, requests, errors, p50Ms, p95Ms }] }` |
| `GET /v1/organizations/{id}/usage/endpoints?from&to&environmentId` | `{ data: [{ operation, method, path, requests, errors, p50Ms, p95Ms }] }` |
| `GET /v1/environments/{id}/request-logs?status=&method=&credentialId=&operation=&from=&to=&cursor=` | Request log: `{ data: [{ requestId, occurredAt, method, path, operation, status, latencyMs, credentialId, sdk, errorCode }] }` — no bodies, no query strings, no addresses; kept 30 days |
| `GET /v1/environments/{id}/request-logs/{requestId}` | One entry plus related webhook deliveries |
| `GET /v1/environments/{id}/error-groups?from&to` | `{ data: [{ errorCode, status, operation, count, lastSeenAt, hint, docsUrl }] }` |
| `GET /v1/environments/{id}/webhooks/health` | `{ successRate24h, failingEndpoints: [{ webhookId, url, lastStatus, consecutiveFailures, disabled }] }` |
| `GET /v1/environments/{id}/credentials` (existing) | Each key adds `lastUsedAt` and `unused: bool` (no use for 30 days) |

Request logs come from the API Gateway: it already reports per-request usage batches; each
record now carries `requestId`, operation, status, latency, credential id and SDK header
(`X-CF-SDK`), stored in `devplat_request_logs` (partitioned by day, purged after 30 days).

## 6. Alerts and digest (P4)

| Method and path | Purpose |
|---|---|
| `GET` / `PUT /v1/organizations/{id}/alert-rules` | `{ rules: [{ kind, enabled, threshold, environmentId? }] }`; kinds `ERROR_RATE` (percent over 15 min), `USAGE_PERCENT_OF_LIMIT`, `WEBHOOK_FAILURES` (consecutive), `KEY_EXPIRING` (days) |
| `GET /v1/organizations/{id}/alerts?cursor=` | Fired alerts: `{ data: [{ id, kind, environmentId, firedAt, resolvedAt, summary }] }` |

The worker evaluates rules every 5 minutes; a firing alert emails owners and admins
(`developer-platform.partner.alert.fired`) and adds a portal notification. The weekly digest
(`developer-platform.partner.weekly-digest`) goes Monday 08:00 UTC to every account with
`weeklyDigest = true` that owns or administers an ACTIVE workspace.

## 7. Go-live (P3) — decided only through HQ verification

* `GET /v1/projects/{id}/production-access/prechecks` → `{ checks: [{ key, status: PASS|WARN|FAIL, detail }] }`;
  keys `WEBHOOK_HTTPS_REACHABLE`, `ALLOWED_WEBSITES_SET`, `SUPPORT_CONTACT_SET`,
  `ERROR_RATE_OK` (< 5 % over 7 days), `SANDBOX_TRAFFIC_SEEN`. A recommendation only.
* `POST /v1/projects/{id}/production-access-requests` (existing) — body adds the application:
  `{ legalEntityName, registeredAddress, country, website, useCase, expectedMonthlyActiveUsers,
  dataProcessingAgreementAccepted: true }`. Precheck results are attached to the case as
  evidence (`PRECHECK_REPORT`, hash only to HQ).
* New state `NEEDS_INFO` (HQ asked for more information; HQ case state stays `CLAIMED` with
  `details.needs_info = true`):
  `POST /v1/production-access-requests/{id}/respond` `{ message ≤ 2000 }` → back to `UNDER_REVIEW`.
* Partner-visible history: `GET /v1/production-access-requests/{id}/timeline`
  `{ data: [{ at, state, actorKind: PARTNER|STAFF|SYSTEM, reasonCode, message|null }] }`
  (staff identities never shown; messages only those meant for the partner).
* `DEVELOPER_PLATFORM_PRODUCTION_REVIEWERS` / `DEVELOPER_PLATFORM_APP_REVIEWERS` and the
  operator CLI decisions are retired: the only decision path is the admin bridge
  (`verification.partner-go-live.*`, `verification.app-review.*`, two-person HQ approval
  re-checked by the Developer Platform).

## 8. Enterprise sign-in and security (P5)

Decision record: ADR 0075. Everything here exists only while partner accounts are enabled.

### Two-step sign-in (authenticator app, partner session)

| Method and path | Purpose |
|---|---|
| `GET /v1/partner-account/mfa` | `{ totpEnabled, recoveryCodesRemaining }` |
| `POST /v1/partner-account/mfa/totp` | New pending enrollment (replaces an unconfirmed one) → `{ secret (base32), otpauthUrl }`, `otpauthUrl` = `otpauth://totp/CF%20Meet%20Partner%20Portal:<email>?secret=…&issuer=CF%20Meet%20Partner%20Portal&algorithm=SHA1&digits=6&period=30`. `409 INVALID_STATE` while an app is confirmed |
| `POST /v1/partner-account/mfa/totp/confirm { code }` | First code from the app → `{ recoveryCodes: [10 × "xxxx-xxxx"] }` (shown once; keyed digests stored). `401 CODE_INVALID`, `409 INVALID_STATE` (nothing pending) |
| `DELETE /v1/partner-account/mfa/totp { code }` | A TOTP or recovery code turns it off → `204` (secret and recovery codes deleted). `401 CODE_INVALID` |

TOTP is RFC 6238 (SHA-1, 30 s, 6 digits, ±1 step); a time step is never accepted twice.
The secret is encrypted under the partner pepper (keystream HMAC-SHA-256 bound to the account
and a fresh enrollment id). Security events `MFA_ENABLED` / `MFA_DISABLED`.

**At sign-in**: `email-codes/verify` and `sso/complete` answer, for an ACTIVE account with a
confirmed app, `200 { "outcome": "MFA_REQUIRED", "mfaToken": "cfpmf_…", "mfaTokenExpiresAt" }`
instead of a session (no session, no membership move yet). Then
`POST /v1/partner-auth/mfa/verify { mfaToken, code }` (anonymous; TOTP or recovery code) →
`SIGNED_IN` exactly like verify (memberships move, new-device notice). The token lives
5 minutes, 5 attempts, single use: `401 CODE_INVALID`, `410 CODE_EXPIRED`,
`403 ACCOUNT_SUSPENDED`.

### Single sign-on (OIDC, authorization code + PKCE S256)

| Method and path | Purpose |
|---|---|
| `GET /v1/organizations/{id}/sso` (OWNER) | `{ configured: false, redirectUri }` or `{ configured: true, issuer, clientId, clientSecretSet, enabled, enforce, authorizationEndpoint, tokenEndpoint, redirectUri, version, updatedAt }` |
| `PUT /v1/organizations/{id}/sso` (OWNER) | `{ issuer, clientId, clientSecret? (write-only; required the first time, kept when omitted), enabled, enforce?, version? }`. The issuer (https) is validated by reading `{issuer}/.well-known/openid-configuration` (5 s, ≤ 64 KiB, its `issuer` must match): `422 SSO_DISCOVERY_FAILED`; `400` for a non-https issuer; `409 VERSION_CONFLICT` |
| `GET` / `POST /v1/organizations/{id}/sso/domains` (OWNER) | List; claim `{ domain }` → `201` (`200` when already claimed) `{ domain, status: PENDING\|VERIFIED, verifiedAt, createdAt, verification: { method: "HTTPS_FILE", url, content } }`. ≤ 20 per workspace (`409 LIMIT_EXCEEDED`); `409 DOMAIN_CLAIMED` when another workspace verified it |
| `POST /v1/organizations/{id}/sso/domains/{domain}/verify` (OWNER) | Fetches `https://{domain}/.well-known/cfmeet-partner-verification.txt`; one line must equal `content` (`cfmeet-partner-verification=<hex>`). No DNS dependency. `422 DOMAIN_VERIFICATION_FAILED`, `409 DOMAIN_CLAIMED` |
| `DELETE /v1/organizations/{id}/sso/domains/{domain}` (OWNER) | `204` |
| `POST /v1/partner-auth/sso/start { email }` (anonymous) | `{ authorizationUrl, expiresAt }` when the email's domain is VERIFIED for a workspace with an enabled connection, else `404 SSO_NOT_CONFIGURED` |
| `POST /v1/partner-auth/sso/complete { state, code }` (anonymous) | `SIGNED_IN` (session `auth_method` SSO, event `SSO_SIGNED_IN`), `MFA_REQUIRED`, or `PROFILE_REQUIRED` (the sign-up that follows also gets an SSO session); `401 SSO_FAILED`, `403 ACCOUNT_SUSPENDED` |

* Redirect URI: `{DEVELOPER_PLATFORM_PARTNER_PORTAL_URL}/sso/callback` (default
  `https://console.cfmeet.com/sso/callback`); register it at the IdP. Scope
  `openid email profile`, `login_hint` = the email.
* The state is single use, 10 minutes. The code is exchanged at the discovered token endpoint
  with `client_secret_post` and the PKCE verifier. The ID token's signature is not verified
  (OIDC Core §3.1.3.7: received directly from the token endpoint over TLS); its claims are:
  `iss` == the discovered issuer, `aud` contains the client id (`azp`, if present, is the
  client id), `exp` in the future, `nonce` matches, `email` with `email_verified` true, and
  the email's domain is a VERIFIED domain of the connection's workspace.
* The client secret is encrypted under the partner pepper and never returned. Outbound
  requests are https only, 5 s, no redirects, ≤ 64 KiB, and refuse hosts resolving to
  private / loopback / link-local addresses.

### Workspace security policy

`GET` / `PUT /v1/organizations/{id}/security-policy` (OWNER):
`{ requireSso, requireMfa, allowedIpRanges: [CIDR ≤ 20], version?, updatedAt }` (`PUT`
takes `version` for optimistic concurrency; ranges are stored canonically, e.g.
`203.0.113.7/24` → `203.0.113.0/24`; `400` beyond 20 or for an invalid CIDR).

Enforced on every console request of a PARTNER member to the workspace (the workspace
authorization check), in this order:

1. `allowedIpRanges` (non-empty): the client address is the first `X-Forwarded-For` hop,
   which the API Gateway must forward on console requests; outside the ranges, or unknown →
   `403 IP_NOT_ALLOWED`.
2. `requireSso` or the connection's `enforce`, only while the connection is enabled: a member
   whose email domain is a VERIFIED domain of the workspace and whose session was not signed
   in with SSO → `403 SSO_REQUIRED`.
3. `requireMfa`: a member without a confirmed authenticator app → `403 MFA_SETUP_REQUIRED`
   (`/v1/partner-account/mfa*` is not workspace-scoped and stays reachable).

The policy and SSO routes are OWNER-only and exempt, so an owner can always read and lift the
policy. CF Meet legacy members and API credentials are not subject to the policy.

## 9. Support, status, changelog (P6)

| Method and path | Purpose |
|---|---|
| `GET` / `POST /v1/organizations/{id}/support-tickets` | `{ subject, category: TECHNICAL|BILLING|ACCOUNT|GO_LIVE|OTHER, priority: LOW|NORMAL|HIGH|URGENT, body, projectId?, environmentId?, requestId? }` |
| `GET /v1/support-tickets/{ticketId}` | Ticket with messages `[{ id, authorKind: PARTNER|STAFF, authorName, body, createdAt }]` (staff shown as "CF Meet Support") |
| `POST /v1/support-tickets/{ticketId}/messages` | `{ body }` |
| `POST /v1/support-tickets/{ticketId}/close` | Partner closes |
| `GET /v1/platform-status` | `{ status: OPERATIONAL|DEGRADED|OUTAGE, incidents: [{ id, title, status, startedAt, resolvedAt, components }] }` (anonymous) |
| `GET /v1/changelog?cursor=` | `{ data: [{ id, publishedAt, title, body, kind: FEATURE|CHANGE|DEPRECATION|FIX }] }` (anonymous) |

Ticket states `OPEN`, `WAITING_ON_PARTNER`, `WAITING_ON_CF_MEET`, `RESOLVED`, `CLOSED`.
Email on staff reply: `developer-platform.partner.ticket.replied`.

## 10. Operator / admin bridge (internal, `/internal/v1/operator/**`)

| Route | Bridge capability | Risk / approval |
|---|---|---|
| `GET /operator/partner-accounts?q=&state=&cursor=` (email masked) | `partners.accounts.search` | R1 |
| `GET /operator/partner-accounts/{id}` | `partners.accounts.read` | R1 |
| `GET /operator/partner-accounts/{id}/security-events` | `partners.account-security-events.list` | R1 |
| `GET /operator/partner-sign-ups?from=&to=&cursor=` | `partners.sign-ups.list` | R1 |
| `POST /operator/partner-accounts/{id}/state` `{ state: SUSPENDED|ACTIVE|CLOSED, reason_code, expected_version, operation_id }` | `partners.account.state.change` | R3, TWO_PERSON |
| `POST /operator/partner-accounts/{id}/sign-out` | `partners.account.sign-out` | R2 |
| `GET /operator/verification/cases?state=&kind=` (server-side filters added) | `verification.cases.list` | R1 |
| `POST /operator/production-access-requests/{id}/request-info` `{ reason_code, note, expected_version, operation_id }` | `verification.case.request-info` | R2 |
| `GET /operator/support-tickets?state=&priority=&cursor=`, `GET /operator/support-tickets/{id}` | `partners.tickets.list`, `partners.tickets.read` | R1 |
| `POST /operator/support-tickets/{id}/reply`, `POST …/state` | `partners.ticket.reply`, `partners.ticket.state.change` | R2 |
| `POST /operator/platform-incidents`, `POST /operator/changelog` | `partners.status-incident.record`, `partners.changelog.publish` | R2 |

Every command: UUID `Idempotency-Key`, `expected_version`, operation row readable through
`bridge.operations.read`; HQ actor refs `hq:<staff id>`. Events gain declared fields:
`partner.workspace.changed.v1`, `verification.case.changed.v1`, `app.review.changed.v1`, plus
new `partner.account.changed.v1` and `partner.ticket.changed.v1`.

## 11. Notification events (Notification Service, contract `cfmeet.notifications.event`)

| # | Event type | Sealed | Recipient | Template link |
|---|---|---|---|---|
| 52 | `developer-platform.partner.sign-in-code.requested` | Code, Address | email principal keyed by challenge | none (code in the email) |
| 53 | `developer-platform.partner.invitation.email-requested` | Token, Address | email principal keyed by invitation | `{portal}/invitations/accept#token=…` |
| 54 | `developer-platform.partner.new-sign-in` | Address (+ RequestClient) | email principal keyed by session | `{portal}/account/security` |
| 55 | `developer-platform.partner.welcome` | Address | email principal keyed by account | `{portal}/` |
| 56 | `developer-platform.partner.alert.fired` | Address | email principal keyed by alert+recipient | `{portal}/alerts` |
| 57 | `developer-platform.partner.weekly-digest` | Address | email principal keyed by account+week | `{portal}/` |
| 58 | `developer-platform.partner.ticket.replied` | Address | email principal keyed by message | `{portal}/support/{ticketId}` |
| 59 | `developer-platform.partner.go-live.decided` | Address | email principal keyed by request+decision | `{portal}/go-live` |

`{portal}` = `NOTIFICATIONS_PARTNER_PORTAL_URL` (default `https://console.cfmeet.com`).
Existing developer templates are reworded to "partner".
