# ADR 0075 — CF Meet Partner Portal: partners have their own accounts, app and flow

**Status:** Accepted (owner decisions 2026-12-04)
**Date:** 2026-12-04
**Contract:** [docs/platform/partner-portal-api.md](../platform/partner-portal-api.md)
**Supersedes:** [ADR 0061](0061-cf-meet-platform-partner-embedding.md) decision "partners sign in to the Developer Console with a normal CF Meet account"; the operator-console decision paths of [ADR 0065](0065-app-review-directory-in-meeting-apps.md) and Section 55 production access (named reviewer lists)
**Extends:** [ADR 0055](0055-developer-platform-and-api-gateway-foundation.md), [ADR 0068](0068-hq-managed-admin-bridge.md)

## Context

The Developer Console (Developer Platform service, `/developers` pages in the consumer web
app) authenticated partners with their CF Meet consumer account through the Meeting Service
session bridge. The owner asked for a fully standalone third-party portal: its own logins,
its own flow and dashboard, nothing in the CF Meet web app, go-live decided through HQ's
normal verification flow, and everything live at the end.

## Decisions

1. **Name.** Everything partners see is the **CF Meet Partner Portal** ("partner workspace",
   "partner API key"); "Developer" leaves product wording. Internal names stay
   (`services/developer-platform`, `devplat_*`, `DEVELOPER_PLATFORM_*`, contracts); new code
   uses "partner".
2. **Partner identity lives in the Developer Platform**, as an isolated module
   (`src/partner/`), not a new service: it already owns workspaces and members, has a worker,
   a Notification Service outbox, gateway routes and a deployment. Platform Access stays the
   only authority for machine credentials.
3. **Sign-in is passwordless email code** (first release): one flow for sign-up and sign-in,
   a code is always "sent" (no enumeration), 6 digits, 10 minutes, 5 attempts, 5 codes per
   email per hour; only keyed HMAC digests are stored (`DEVELOPER_PLATFORM_PARTNER_PEPPER`).
   Sessions are opaque `cfps_` access (15 min) and rotating `cfpr_` refresh (30 days) tokens,
   stored as digests; refresh reuse ends the session. SSO (OIDC), authenticator-app two-step
   sign-in and workspace security policies are phase P5.
4. **Open sandbox.** Any company signs up and gets a starter workspace, Sandbox project,
   Sandbox environment and first key at once. Production needs go-live.
5. **Go-live and app review are decided only through HQ's verification flow** (admin bridge
   `verification.*`, two-person approval re-checked by the Developer Platform).
   `DEVELOPER_PLATFORM_DECISIONS_VIA_HQ_ONLY` retires the named reviewer lists and the
   operator-console decision paths; HQ can ask the partner for more information
   (`NEEDS_INFO`, `verification.case.request-info`). Automated prechecks are a recommendation
   attached as evidence, never a decision.
6. **Existing workspaces move automatically**: while both logins are accepted, a partner
   account takes over the memberships of the CF Meet account with the same verified email
   (`joined_via = MIGRATED`); then the session bridge is switched off.
7. **The portal is its own app** (`apps/partner-portal`, console.cfmeet.com); every developer
   page and link is removed from the CF Meet web app, old URLs redirect.
8. **HQ controls partner accounts** through new bridge capabilities (search, read, security
   events, sign-ups, suspend / restore / close — R3 two-person, sign-out), support tickets and
   status / changelog; HQ never sees an address in clear (masked) or a secret.
9. **Emails** (sign-in code, invitation, new device, welcome, alerts, weekly digest, ticket
   reply, go-live decision) are Notification Service events #52–#59, sealed to that service.
10. **Everything ships behind default-off flags and is switched on in order at the end**
    (design doc "Switching it all on").

## Consequences

* Console routes are unchanged; they accept `cfps_` sessions (verified locally) and, during
  the move, legacy CF Meet sessions.
* Members carry `identity_kind`; the members list shows partner names and emails to
  fellow members.
* The CF Meet web app no longer hosts or links to partner pages.
