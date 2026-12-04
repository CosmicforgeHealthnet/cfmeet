# CF Meet Admin Bridge signing profile (HQ interface v1, contract 2.2.0)

Generated from `services/admin-bridge/src` by `admin-bridge-contract generate`; do not edit.
Design: `docs/admin/cfmeet-admin-bridge.md` §3. Test vectors: `fixtures/`.

## Transport

- Private network only, dedicated port, TLS passed straight through. Never reachable through `api.cfmeet.com`.
- TLS 1.3 only, mutual TLS. The client certificate must carry exactly one URI SAN equal to the enrolled HQ workload identity, and its SHA-256 fingerprint must match a live enrolled row for `cosmicforge-hq-cfmeet-admin`. Checked on every request.
- Path at most 4096 bytes; no percent-encoded bytes and no `.` / `..` segments in the path. Body at most 32 KiB, JSON only.

## HMAC v2

Headers: `X-HQ-Key-ID`, `X-Service-Name: cosmicforge-hq-cfmeet-admin`, `X-Service-Timestamp` (unix seconds), `X-Service-Nonce` (32 lowercase hex), `X-Service-Signature-Version: 2`, `X-Service-Signature` (64 lowercase hex).

```
signature = hex(HMAC-SHA256(key, "2" LF "cosmicforge-hq-cfmeet-admin" LF METHOD LF request-URI LF timestamp LF nonce LF hex(sha256(body))))
```

`request-URI` is the path and query exactly as sent. Clock skew at most ±30 s. Each HMAC key has its own expiry. The nonce is single-use (see Replay).

## Staff assertion

`Authorization: Bearer <compact JWS>`. Protected header exactly `{"alg":"EdDSA","typ":"JWT","kid":<enrolled kid>}` (no other member). Ed25519.

| Claim | Rule |
|---|---|
| `iss`, `aud` | equal the enrolled issuer and audience |
| `product` | `"cfmeet"` |
| `sub` | HQ staff id, 1–128 of `[A-Za-z0-9._:@-]` |
| `roles[]` | bridge roles (below); none is preferred by position |
| `permissions[]` | must contain the capability's permission |
| `market_scopes[]`, `organization_scopes[]`, `zone_scopes[]`, `tenant_scopes[]` | all four always present; the request's values must be members |
| `session_id`, `auth_time`, `acr` | revocation is checked per `sub` and per `session_id`; R2+ needs `now − auth_time ≤ 300`; R3/R4 need an enrolled strong `acr` |
| `jti` | UUID, single-use |
| `iat`, `nbf`, `exp` | `exp − iat ≤ 60`; `nbf ≤ now < exp` (±30 s skew) |
| `request_digest` | `hex(sha256(METHOD LF request-URI LF "cfmeet" LF hex(sha256(body))))` |
| `approval` | required on every TWO_PERSON capability (below) |

### Approval claim

`approval = {approval_id (uuid), capability, requester_ref, approver_ref, intent_digest (64 lowercase hex), decided_at, expires_at (RFC 3339 UTC)}`.
Refused when: missing on a TWO_PERSON capability; `capability` is not the route called; `requester_ref ≠ sub`; `approver_ref = sub`; `expires_at ≤ now`; `expires_at − decided_at > 43200 s`; `approval_id` used before (stored). The bridge forwards `X-CF-Operator: hq:<sub>`, `X-CF-Approver: hq:<approver_ref>`, `X-CF-Approval-Ref` and `X-CF-Intent-Digest`; the owning service repeats the approver ≠ operator check.

## Replay

The HMAC nonce and the assertion `jti` are stored together in one transaction and kept 11 minutes. A repeat of either is `409 REPLAY`.

## Order of checks

1 request shape → 2 client certificate → 3 HMAC v2 → 4 staff assertion → 5 request digest → 6 revocation → 7 replay → 8 capability lookup (method + path; unknown is 404) → 9 authorization (pinned signed access policy; permission, role and purpose; all four scopes; MFA / acr by risk; approval) → 10 rate limit → 11 audit row written (failure: 503, no data, nothing done) → owner call.

## Query shapes

Exact ordered lists; a missing required, extra, repeated or out-of-order parameter is `400 QUERY_INVALID`.

| Shape | Parameters (in order) | Required |
|---|---|---|
| `SCOPED` | market, organization, zone, tenant, purpose | market, organization, zone, tenant, purpose |
| `SCOPED_PAGE` | market, organization, zone, tenant, purpose, limit, cursor | market, organization, zone, tenant, purpose |
| `SCOPED_WINDOW` | market, organization, zone, tenant, purpose, limit, cursor, start, end | market, organization, zone, tenant, purpose, start, end |
| `SCOPED_SEARCH` | market, organization, zone, tenant, purpose, limit, cursor, q | market, organization, zone, tenant, purpose, q |

- `organization` is always `cfmeet`; `zone` is `production` or `sandbox`; `market` and `tenant` match `^[A-Za-z0-9][A-Za-z0-9._:@-]{0,127}$`.
- `limit` 1–100; `cursor` matches `^[A-Za-z0-9._~:@+=-]{1,512}$`; `start` / `end` are RFC 3339 UTC, `end > start`, window at most 31 days, `end` not in the future by more than 60 s.
- `q` matches `^[\p{L}\p{N} ._@:-]{1,128}$`.
- Path parameters: `format: uuid`, or a pattern with no `/`.

## Purposes

- `support-review`
- `verification-review`
- `abuse-review`
- `billing-review`
- `pricing-change`
- `ops-incident`
- `release-request`
- `privacy-request`
- `admin-ui-capabilities`
- `metrics-read`
- `event-sync`

## Roles

Identical to HQ's product-grant roles (identity role map), plus the HQ worker's feed identity:

- `cfmeet.viewer`
- `cfmeet.support`
- `cfmeet.trust_safety`
- `cfmeet.verification.reviewer`
- `cfmeet.partner_ops`
- `cfmeet.finance`
- `cfmeet.pricing.editor`
- `cfmeet.pricing.approver`
- `cfmeet.platform_ops`
- `cfmeet.security_admin`
- `cfmeet.release_manager`
- `cfmeet.source_sync`

The most each role can be granted is `access-policy.v1.json`.

## Commands

Every command needs `Idempotency-Key` (UUID). HQ never retries; the bridge sends a command to its owner at most once. A timeout or broken owner answer is `502 UNKNOWN_OUTCOME`, settled only by reading back. The one read that uses `POST` is `pricing.charges.simulate`.

## Envelope

`{contract_version:"1.0", product:"cfmeet", correlation_id (uuid), as_of, freshness, result, error}`. On error `result` is absent. Missing data is `null` or `UNAVAILABLE`, never zero.

## Error codes

| Code | HTTP | Meaning |
|---|---|---|
| `BRIDGE_DISABLED` | 503 | ADMIN_BRIDGE_ENABLED is off |
| `BRIDGE_UNAVAILABLE` | 503 | the bridge's own database is unavailable; nothing was done |
| `REQUEST_SHAPE_INVALID` | 400 | path too long, encoded or dot segments, or a malformed request line |
| `BODY_TOO_LARGE` | 413 | body over 32 KiB |
| `CLIENT_CERTIFICATE_REFUSED` | 401 | no client certificate, wrong URI name, or fingerprint not enrolled and live |
| `HQ_KEY_UNKNOWN` | 401 | X-HQ-Key-ID is not an enrolled, live HMAC key |
| `SIGNATURE_INVALID` | 401 | HMAC v2 headers missing or signature mismatch |
| `TIMESTAMP_SKEW` | 401 | X-Service-Timestamp more than 30 s from bridge time |
| `STAFF_ASSERTION_INVALID` | 401 | staff assertion malformed, wrong header, unknown kid, bad signature, wrong iss / aud / product, or lifetime over 60 s |
| `STAFF_ASSERTION_EXPIRED` | 401 | staff assertion outside nbf / exp |
| `REQUEST_DIGEST_MISMATCH` | 401 | request_digest does not match this request |
| `REVOKED` | 401 | staff member or session revoked |
| `REPLAY` | 409 | nonce or jti already used |
| `CAPABILITY_NOT_FOUND` | 404 | no capability for this method and path |
| `QUERY_INVALID` | 400 | query parameters not exactly the capability's shape, in order, with valid values |
| `POLICY_UNAVAILABLE` | 503 | no verified access policy at the pinned revision |
| `PURPOSE_NOT_ALLOWED` | 403 | purpose not allowed for this capability or role |
| `PERMISSION_DENIED` | 403 | permission missing from the assertion or not granted to any asserted role by the access policy |
| `SCOPE_DENIED` | 403 | market, organization, zone or tenant outside the assertion scopes or the enrolled scope |
| `RECENT_MFA_REQUIRED` | 403 | R2+ needs auth_time within 300 s |
| `STRONG_AUTH_REQUIRED` | 403 | R3 / R4 need a strong acr |
| `APPROVAL_REQUIRED` | 403 | TWO_PERSON capability without an approval claim |
| `APPROVAL_INVALID` | 403 | approval for another capability, requester is not sub, approver is sub, or lifetime over 43200 s |
| `APPROVAL_EXPIRED` | 403 | approval expires_at has passed |
| `APPROVAL_REUSED` | 409 | approval_id already used |
| `CAPABILITY_DISABLED` | 503 | capability not served in this build, its module switch is off, or writes are off |
| `IDEMPOTENCY_KEY_REQUIRED` | 400 | command without a valid Idempotency-Key |
| `IDEMPOTENCY_CONFLICT` | 409 | Idempotency-Key reused with a different request |
| `VERSION_CONFLICT` | 409 | another operation already holds this target's expected version (in flight or succeeded); nothing was done: read back and use the current version |
| `COMMAND_BODY_INVALID` | 400 | command body is not exactly the capability's request schema |
| `RATE_LIMITED` | 429 | per staff member, permission and scope limit reached |
| `AUDIT_UNAVAILABLE` | 503 | the audit row could not be written; nothing was done and no data is returned |
| `DATASET_NOT_FOUND` | 404 | unknown dataset id |
| `RESOURCE_NOT_FOUND` | 404 | the owning service has no such resource |
| `OWNER_UNAVAILABLE` | 503 | the owning service did not answer a read |
| `OWNER_REFUSED` | 422 | the owning service refused the command (FAILED) |
| `UNKNOWN_OUTCOME` | 502 | a command was sent and no clear answer came back; settle by reading back, never resend |
| `INTERNAL` | 500 | unexpected bridge failure |

## Command outcomes

For a command, these codes guarantee the owning service was never called (nothing was done): every 4xx code, and these 5xx codes, which the bridge raises before any owner call:

- `BRIDGE_DISABLED`
- `BRIDGE_UNAVAILABLE`
- `POLICY_UNAVAILABLE`
- `CAPABILITY_DISABLED`
- `AUDIT_UNAVAILABLE`

Any other 5xx after a command was sent (`UNKNOWN_OUTCOME`, `INTERNAL`, `OWNER_UNAVAILABLE`) is an unknown outcome: settle it by reading back, never resend.

## Served in this contract version

- `bridge.capabilities.read`
- `bridge.health.read`
- `bridge.datasets.read`
- `bridge.operations.read`
- `hq.events.feed`
- `hq.events.ack`
- `hq.projections.status`
- `accounts.users.search`
- `accounts.users.read`
- `accounts.user.status.change`
- `accounts.user.role.change`
- `accounts.user.email.change`
- `accounts.sessions.list`
- `accounts.sessions.revoke-all`
- `accounts.devices.list`
- `accounts.device.revoke`
- `accounts.mfa.read`
- `accounts.mfa.reset`
- `accounts.security-history.list`
- `accounts.duplicates.list`
- `accounts.duplicates.enforce-all`
- `accounts.user.export`
- `accounts.user.delete`
- `accounts.test-accounts.list`
- `meetings.spaces.search`
- `meetings.meetings.search`
- `meetings.meetings.read`
- `meetings.live.list`
- `meetings.live-health.read`
- `meetings.participants.list`
- `meetings.meeting.end`
- `meetings.space.archive`
- `meetings.space.transfer`
- `meetings.recording.delete`
- `meetings.meeting-recordings.list`
- `meetings.transcript.delete`
- `meetings.meeting-transcripts.list`
- `meetings.webinars.list`
- `meetings.webinar-registrations.list`
- `meetings.audit.list`
- `meetings.chat-migration.read`
- `meetings.chat-migration.change`
- `meetings.email-deliveries.read`
- `meetings.critical-lane.read`
- `meetings.critical-lane.change`
- `messaging.reports.list`
- `messaging.reports.read`
- `messaging.conversations.read`
- `messaging.members.read`
- `messaging.message.remove`
- `messaging.member.mute`
- `messaging.member.remove`
- `messaging.conversation.restrict`
- `messaging.report.dismiss`
- `messaging.environment-policy.read`
- `messaging.policy.change`
- `messaging.holds.list`
- `messaging.hold.place`
- `messaging.hold.release`
- `messaging.exports.list`
- `messaging.export.request`
- `messaging.deletion-requests.list`
- `messaging.deletion-request.create`
- `messaging.audit.list`
- `messaging.switches.list`
- `messaging.switch.change`
- `messaging.incidents.list`
- `messaging.incident.record`
- `messaging.failed-messages.list`
- `messaging.failed-message.retry`
- `messaging.key-transparency.read`
- `messaging.key-transparency.checkpoint`
- `messaging.channel-verifications.list`
- `messaging.channel-reports.list`
- `messaging.channels.read`
- `messaging.channel-actions.list`
- `messaging.channel-verification.decide`
- `messaging.channel-verification.revoke`
- `messaging.channel.moderate`
- `messaging.channel-post.takedown`
- `messaging.channel-report.resolve`
- `calling.calls.list`
- `calling.calls.read`
- `calling.live.list`
- `calling.abuse-reports.list`
- `calling.abuse-report.resolve`
- `calling.blocks.list`
- `calling.block.release`
- `calling.limits.read`
- `calling.limits.change`
- `calling.routing.read`
- `calling.routing.change`
- `calling.enterprise-features.read`
- `calling.enterprise-features.change`
- `calling.spend-limits.read`
- `calling.spend-limits.change`
- `calling.recordings.list`
- `calling.voicemail.list`
- `calling.recording.delete`
- `calling.retention-holds.list`
- `calling.retention-hold.place`
- `calling.retention-hold.release`
- `calling.incidents.list`
- `calling.incident.record`
- `calling.webhook-keys.list`
- `calling.webhook-keys.reseal`
- `calling.audit.list`
- `communications.profiles.read`
- `communications.profile.suspend`
- `communications.profile.restore`
- `communications.reports.list`
- `communications.report.review`
- `communications.holds.list`
- `communications.audit.list`
- `communications.metrics.read`
- `communications.backfill.run`
- `communications.events.replay`
- `organizations.organizations.search`
- `organizations.organizations.read`
- `organizations.organization.create`
- `organizations.organization.suspend`
- `organizations.organization.archive`
- `organizations.organization.reactivate`
- `organizations.ownership.recover`
- `organizations.bindings.list`
- `organizations.binding.change`
- `organizations.organization.export`
- `organizations.audit.list`
- `organizations.global-audit.list`
- `organizations.provisioning.retry`
- `organizations.events.replay`
- `organizations.members.list`
- `organizations.teams.list`
- `organizations.policies.read`
- `organizations.member.change`
- `organizations.team.change`
- `organizations.policies.change`
- `partners.workspaces.search`
- `partners.workspaces.read`
- `partners.workspace-activity.list`
- `partners.workspace.state.change`
- `partners.workspace.register-first-party`
- `partners.projects.list`
- `partners.environments.list`
- `partners.members.list`
- `partners.invitations.list`
- `partners.keys.list`
- `partners.key.revoke`
- `partners.service-accounts.list`
- `partners.service-account.suspend`
- `partners.websites.list`
- `partners.website.remove`
- `partners.push-keys.list`
- `partners.push-key.disable`
- `partners.users.list`
- `partners.user.sign-out`
- `partners.webhooks.list`
- `partners.webhook-deliveries.list`
- `partners.webhook-delivery.retry`
- `partners.usage.read`
- `partners.usage.reprocess`
- `partners.support-tier.change`
- `partners.incidents.list`
- `partners.incident.record`
- `partners.accounts.search`
- `partners.accounts.read`
- `partners.account-security-events.list`
- `partners.sign-ups.list`
- `partners.account.state.change`
- `partners.account.sign-out`
- `partners.tickets.list`
- `partners.tickets.read`
- `partners.ticket.reply`
- `partners.ticket.state.change`
- `partners.status-incident.record`
- `partners.status-incident.update`
- `partners.changelog.publish`
- `identity.tenants.list`
- `identity.applications.list`
- `identity.environments.list`
- `identity.service-accounts.list`
- `identity.status.change`
- `identity.scope-grants.list`
- `identity.scope-grant.change`
- `identity.privileged-scope-grant.change`
- `identity.keys.list`
- `identity.key.issue`
- `identity.key.rotate`
- `identity.key.revoke`
- `identity.key.suspend`
- `identity.key.resume`
- `identity.records.list`
- `identity.record.register`
- `identity.record.status.change`
- `identity.record.remove`
- `identity.oauth-apps.list`
- `identity.app-grants.list`
- `identity.app-grant.revoke`
- `identity.partner-users.list`
- `identity.audit.list`
- `apps.apps.search`
- `apps.apps.read`
- `apps.versions.list`
- `apps.installs.list`
- `apps.app.suspend`
- `apps.app.lift-suspension`
- `verification.cases.list`
- `verification.cases.read`
- `verification.case-history.list`
- `verification.case.claim`
- `verification.case.request-info`
- `verification.partner-go-live.approve`
- `verification.partner-go-live.reject`
- `verification.partner-go-live.suspend`
- `verification.app-review.approve`
- `verification.app-review.reject`
- `verification.app-review.publish`
- `pricing.price-books.list`
- `pricing.versions.list`
- `pricing.versions.read`
- `pricing.version.draft`
- `pricing.version.edit`
- `pricing.version.submit`
- `pricing.version.approve`
- `pricing.version.reject`
- `pricing.activations.list`
- `pricing.version.schedule`
- `pricing.version.activate`
- `pricing.price-book.rollback`
- `pricing.freezes.list`
- `pricing.market.freeze`
- `pricing.market.unfreeze`
- `pricing.plans.list`
- `pricing.plan-assignments.list`
- `pricing.plan.assign`
- `pricing.overrides.list`
- `pricing.override.change`
- `pricing.charges.simulate`
- `finance.usage.report`
- `finance.estimated-charges.report`
- `finance.plan-spread.report`
- `notifications.deliveries.list`
- `notifications.failed-deliveries.list`
- `notifications.delivery.retry`
- `notifications.suppressions.list`
- `notifications.suppression.remove`
- `notifications.routing.read`
- `notifications.routing.change`
- `notifications.reroute.cancel`
- `notifications.providers.read`
- `privacy.requests.list`
- `privacy.requests.read`
- `privacy.request.register`
- `privacy.request.complete-service`
- `operations.health.read`
- `operations.incidents.list`
- `operations.incident.resolve`
- `operations.switches.list`
- `operations.switch.change`
- `operations.activations.list`
- `operations.activation.request`
- `operations.releases.list`
- `audit.entries.list`
