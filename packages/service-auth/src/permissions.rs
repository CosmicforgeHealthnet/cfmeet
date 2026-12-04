//! Internal permission registry.
//!
//! Permissions are least-privilege, `<resource>.<action>` and TARGET-SERVICE
//! AUTHORITATIVE: only the receiving service's trust bundle grants them, never the
//! caller's token. Each permission names the single service that receives (enforces) it
//! and the issuers it may ever be granted to; a trust bundle that grants it elsewhere is
//! refused at startup.
//!
//! Privacy invariant: `protected-contact.resolve-for-execution` (resolving a protected
//! contact reference for execution of an authorized call leg) is received only by Privacy
//! Relay and grantable only to Telephony. Calling can never be granted plaintext-contact
//! resolution.
//!
//! Communication authority: Calling (the authenticated platform ingress) may be granted
//! the communication-context / relay-session proxy permissions and `communication.authorize`
//! by Privacy Relay; Privacy Relay may be granted `communication-authority.enforce` by
//! Calling, which can only ever terminate protected calls, never grant authority.
//!
//! There are no wildcard, `admin`, `all` or `root` permissions.

use std::{collections::BTreeSet, fmt};

use serde::{Deserialize, Serialize};

use crate::identity::services;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum InternalPermission {
    #[serde(rename = "communications-user.forward")]
    CommunicationsUserForward,
    #[serde(rename = "communications-policy.check")]
    CommunicationsPolicyCheck,
    #[serde(rename = "communications-account.apply")]
    CommunicationsAccountApply,
    #[serde(rename = "communications-block.apply")]
    CommunicationsBlockApply,
    #[serde(rename = "communications-backfill.run")]
    CommunicationsBackfill,
    #[serde(rename = "communications-account.read")]
    CommunicationsAccountRead,
    #[serde(rename = "calling-communications.read")]
    CallingCommunicationsRead,
    #[serde(rename = "messaging-communications.read")]
    MessagingCommunicationsRead,
    #[serde(rename = "calling-communications.apply")]
    CallingCommunicationsApply,
    #[serde(rename = "messaging-communications.apply")]
    MessagingCommunicationsApply,
    /// Calling: start one app call for the delegated initiating principal after the Hub
    /// resolved an accepted contact or conversation. Calling still re-checks policy.
    #[serde(rename = "calling-communications.launch")]
    CallingCommunicationsLaunch,
    /// Communications: receive owner lifecycle references (ids and states only).
    #[serde(rename = "communications-events.publish")]
    CommunicationsEventsPublish,
    /// Communications: read-only operational metrics and readiness detail.
    #[serde(rename = "communications-observability.read")]
    CommunicationsObservabilityRead,
    /// Communications: suspend or restore a personal profile (operator only, audited).
    #[serde(rename = "communications-profile.suspend")]
    CommunicationsProfileSuspend,
    /// Meeting Service: resolve whether the delegated user may share one meeting.
    #[serde(rename = "meeting-communications.read")]
    MeetingCommunicationsRead,
    /// Meeting Service: create one instant meeting owned by the delegated user.
    #[serde(rename = "meeting-communications.create")]
    MeetingCommunicationsCreate,
    /// Communications: read which accounts turned a notification category off (Blueprint
    /// Section 11; account references in, opted-out references out, nothing else).
    #[serde(rename = "communications-preferences.read")]
    CommunicationsPreferencesRead,

    /// Privacy Relay: authorize a communication.
    #[serde(rename = "communication.authorize")]
    CommunicationAuthorize,
    /// Privacy Relay: read the permitted communication context.
    #[serde(rename = "communication-context.read")]
    CommunicationContextRead,
    /// Privacy Relay: resolve a protected contact reference for execution of a specific,
    /// authorized call leg. Telephony only.
    #[serde(rename = "protected-contact.resolve-for-execution")]
    ProtectedContactResolveForExecution,
    /// Telephony: originate one authorized, paid public-network call leg (Part E).
    #[serde(rename = "telephony-leg.originate")]
    TelephonyLegOriginate,
    /// Telephony: terminate a public-network call leg.
    #[serde(rename = "telephony-leg.terminate")]
    TelephonyLegTerminate,
    /// Telephony: hold a public-network call leg.
    #[serde(rename = "telephony-leg.hold")]
    TelephonyLegHold,
    /// Telephony: resume a held public-network call leg.
    #[serde(rename = "telephony-leg.resume")]
    TelephonyLegResume,
    /// Telephony: create and end bridges between legs / application media.
    #[serde(rename = "telephony-bridge.manage")]
    TelephonyBridgeManage,
    /// Telephony: read normalized leg status and route availability.
    #[serde(rename = "telephony-status.read")]
    TelephonyStatusRead,
    /// Calling: receive tightly scoped operational callbacks.
    #[serde(rename = "operational-callback.deliver")]
    OperationalCallbackDeliver,
    /// Privacy Relay: create, update and change the lifecycle of communication contexts
    /// on behalf of the delegated application (authenticated platform ingress).
    #[serde(rename = "communication-context.write")]
    CommunicationContextWrite,
    /// Privacy Relay: read privacy relay sessions of the delegated application.
    #[serde(rename = "relay-session.read")]
    RelaySessionRead,
    /// Privacy Relay: create privacy relay sessions and change their lifecycle on behalf
    /// of the delegated application.
    #[serde(rename = "relay-session.write")]
    RelaySessionWrite,
    /// Calling: enforce a restrictive communication-authority change (revocation,
    /// participant removal, suspension, expiry) on protected calls. Restrictive only.
    #[serde(rename = "communication-authority.enforce")]
    CommunicationAuthorityEnforce,
    /// Privacy Relay: issue a short-lived Contact Resolution Grant for one specific,
    /// authorized protected call leg (Part D §33). Reveals no contact value.
    #[serde(rename = "protected-contact.grant-for-execution")]
    ProtectedContactGrantForExecution,
    /// Calling: request, read and release the temporary relay-number assignment of a
    /// Privacy Relay Session (Part D §34). Reveals no number and no provider binding.
    #[serde(rename = "relay-number.assign")]
    RelayNumberAssign,
    /// Telephony: resolve the called relay number of an inbound public-network call to
    /// its current safe relay mapping (Part D §35). Telephony only.
    #[serde(rename = "relay-number.resolve-inbound")]
    RelayNumberResolveInbound,
    /// Telephony: protect an inbound caller's presented number in the scope of a
    /// resolved relay mapping and get its ContactReference (Part D §35). Telephony only.
    #[serde(rename = "protected-contact.protect-inbound")]
    ProtectedContactProtectInbound,
    /// Calling: apply a normalized Telephony execution event to the canonical Call (Part E).
    #[serde(rename = "telephony-event.apply")]
    CallsTelephonyEventApply,
    /// Calling: apply a normalized Telephony reconciliation result (Part E §50).
    #[serde(rename = "telephony-reconciliation.apply")]
    CallsTelephonyReconciliationApply,
    /// Calling: offer an authenticated inbound public-network call with its resolved
    /// relay mapping and protected caller reference (Part E §45).
    #[serde(rename = "telephony-inbound.offer")]
    CallsTelephonyInboundOffer,
    /// Telephony: answer an internal enterprise SIP leg, play BUILT-IN prompts on it and
    /// capture its media (Part F §57, §60, §61). Never a public-network leg.
    #[serde(rename = "telephony-leg.media")]
    TelephonyLegMedia,
    /// Calling: offer an internal enterprise SIP dialog (opaque device reference and the
    /// dialled extension) and deliver its keypad input for an IVR (Part F §54, §57).
    #[serde(rename = "telephony-enterprise.offer")]
    CallsTelephonyEnterpriseOffer,
    /// Telephony -> Calling: deliver (or report the failure of) an edge media capture —
    /// the captured audio of a voicemail / recording, with its integrity metadata
    /// (Part F §105–§110).
    #[serde(rename = "telephony-capture.deliver")]
    CallsTelephonyCaptureDeliver,
    /// Privacy Relay -> Calling: publish a committed Privacy Relay domain event (the
    /// platform envelope from its transactional outbox) for normalized customer webhooks
    /// (Part G §67 / §68). Calling projects it; nothing is forwarded verbatim.
    #[serde(rename = "platform-event.publish")]
    PlatformEventPublish,
    /// Platform Access: verify a presented customer API credential and return its trusted
    /// authority chain and effective scopes (Part IV §B3). Never returns a verifier.
    #[serde(rename = "platform-credential.authenticate")]
    PlatformCredentialAuthenticate,
    /// Platform Access: resolve communication principals inside the signed delegated
    /// scope (never a request-supplied tenant).
    #[serde(rename = "platform-principal.resolve")]
    PlatformPrincipalResolve,
    /// Platform Access: register the TELEPHONE_ENDPOINT principal of a protected public
    /// party and tombstone principals on an operator retention decision.
    #[serde(rename = "platform-principal.register")]
    PlatformPrincipalRegister,
    /// Platform Access: read the identity change feed, trusted context, effective scopes,
    /// credential status and identity-import receipts (no verifier material).
    #[serde(rename = "platform-identity.read")]
    PlatformIdentityRead,
    /// Platform Access: administer the identity hierarchy (operator tooling only).
    #[serde(rename = "platform-identity.administer")]
    PlatformIdentityAdminister,
    /// Numbering: read canonical Number Resources and DCN assignments (CF Meet ids,
    /// provider-independent; no provider binding identifiers).
    #[serde(rename = "number-resource.read")]
    NumberResourceRead,
    /// Numbering: acknowledge that a configured number route is ready in the consumer that
    /// carries its traffic (Telephony for voice, the SMS Gateway for SMS) — an activation
    /// prerequisite, never fabricated by Numbering.
    #[serde(rename = "number-route.acknowledge")]
    NumberRouteAcknowledge,
    /// Numbering: resolve a received call / message on a public number to the owner scope
    /// and routing target of its ACTIVE assignment, with an inbound routing grant (the
    /// carrier of the family's traffic only: Telephony voice, SMS Gateway SMS).
    #[serde(rename = "number-route.resolve")]
    NumberRouteResolve,
    /// Numbering: obtain a single-use CALLER_IDENTITY grant for a number the delegated
    /// customer scope actively owns (never an arbitrary caller id).
    #[serde(rename = "number-caller-identity.authorize")]
    NumberCallerIdentityAuthorize,
    /// Numbering: obtain a single-use SMS_SENDER grant for a number the delegated customer
    /// scope actively owns.
    #[serde(rename = "number-sms-sender.authorize")]
    NumberSmsSenderAuthorize,
    /// Numbering: verify (and consume) a routing grant addressed to the caller against
    /// CURRENT state (assignment, routing revision, capability, single use).
    #[serde(rename = "number-grant.verify")]
    NumberGrantVerify,
    /// Numbering (Part IV M): resolve the DESTINATION number of a received SMS to its owner
    /// scope and SMS routing target with an INBOUND_SMS grant — the SMS Gateway only. The
    /// voice resolver (`number-route.resolve`) is never used for SMS.
    #[serde(rename = "number-sms-route.resolve")]
    NumberSmsRouteResolve,
    /// Numbering (Part IV S): report the per-number usage a carrier metered (voice seconds:
    /// Telephony; SMS segments: the SMS Gateway) — internal cost evidence, idempotent.
    #[serde(rename = "number-usage.report")]
    NumberUsageReport,
    /// Numbering (Part IV T): report an abuse / fraud signal about a number (SMS pumping,
    /// spam calls, premium destinations, cost spikes) for number-level risk decisions.
    #[serde(rename = "number-risk.report")]
    NumberRiskReport,
    /// Numbering (Part IV P §§119–120): import the relay-number inventory, lease a relay
    /// number for a relay session and resolve its lease — Privacy Relay only.
    #[serde(rename = "number-relay.lease")]
    NumberRelayLease,
    /// Platform Access (Part V H §104): resolve or idempotently create the NATIVE_CF_USER /
    /// TEMPORARY_EXTERNAL_PARTICIPANT principal of an account the calling first-party
    /// backend authenticated, inside the signed delegated scope (FIRST_PARTY tenants only).
    #[serde(rename = "platform-principal.ensure")]
    PlatformPrincipalEnsure,
    /// Messaging (Part V H / I §116): act as the delegated first-party application backend
    /// on Messaging's standard customer operations (devices, client tokens, conversations,
    /// members, messages) inside the signed delegated scope. Never moderation or export.
    #[serde(rename = "messaging-application.delegate")]
    MessagingApplicationDelegate,
    /// Messaging (Part V H §§97–101): resolve meeting conversations, apply version-fenced
    /// meeting membership / lifecycle changes and import legacy meeting chat.
    #[serde(rename = "messaging-meeting.sync")]
    MessagingMeetingSync,
    /// Messaging (gap audit G6 / G7): organization governance in an organization's own
    /// FIRST_PARTY Messaging scope — moderation by organization moderators (reports and
    /// moderation actions, attributed to the moderator's principal) and team channels
    /// synchronized from an Organizations team snapshot.
    #[serde(rename = "messaging-organization.govern")]
    MessagingOrganizationGovern,
    /// Messaging (Part V H §103): apply a versioned Privacy Relay communication-authority
    /// update (context status / revocation) to the conversations bound to that context.
    #[serde(rename = "messaging-context-authority.apply")]
    MessagingContextAuthorityApply,
    /// Messaging (Part V H §§109–110): deliver an authenticated inbound SMS for an
    /// authorized bridge and the transport state of outbound bridge requests.
    #[serde(rename = "messaging-sms-bridge.deliver")]
    MessagingSmsBridgeDeliver,
    /// SMS Gateway (Part V H §108): submit one authorized outbound SMS Bridge transport
    /// request for a MANAGED bridge copy (Messaging only; never E2EE ciphertext).
    #[serde(rename = "sms-bridge.submit")]
    SmsBridgeSubmit,
    /// Developer Platform (Part VI §§1–5): receive a customer request the API Gateway
    /// authenticated through Platform Access, with the signed delegated context the
    /// gateway derived from the authority chain. API Gateway only.
    #[serde(rename = "developer-request.forward")]
    DeveloperRequestForward,
    /// Platform Access (Part VI §50): create and change the lifecycle of the canonical
    /// tenant / application / non-production environment behind a developer workspace,
    /// on behalf of an authorized human member. EXTERNAL tenants and STANDARD scopes only;
    /// never credentials, verifiers, privileged scopes or PRODUCTION environments.
    #[serde(rename = "platform-identity.delegate")]
    PlatformIdentityDelegate,
    /// Calling (Part VI §51): receive a customer request (Calling and the Privacy Relay
    /// customer proxy) the API Gateway authenticated through Platform Access.
    #[serde(rename = "calling-request.forward")]
    CallingRequestForward,
    /// Messaging (Part VI §51): receive a customer request the API Gateway authenticated
    /// through Platform Access.
    #[serde(rename = "messaging-request.forward")]
    MessagingRequestForward,
    /// Numbering (Part VI §51): receive a customer `/v1/numbers` request the API Gateway
    /// authenticated through Platform Access (never `/v1/admin`).
    #[serde(rename = "numbering-request.forward")]
    NumberingRequestForward,
    /// SMS Gateway (Part VI §51): receive a customer `/v1/sms` request the API Gateway
    /// authenticated through Platform Access.
    #[serde(rename = "sms-request.forward")]
    SmsRequestForward,
    /// Meeting Service (Part VI §51): receive a customer `/api/v2` meetings request the
    /// API Gateway authenticated through Platform Access (credential re-verified live).
    #[serde(rename = "meeting-request.forward")]
    MeetingRequestForward,
    /// Meeting Service (Part VI §50): verify a presented CF Meet human session (the
    /// session-to-organization authorization bridge of the Developer Console).
    #[serde(rename = "user-session.verify")]
    UserSessionVerify,
    /// Developer Platform (Part VI §51): read the effective platform entitlements (API
    /// request quotas) of an application environment.
    #[serde(rename = "developer-entitlement.read")]
    DeveloperEntitlementRead,
    /// Developer Platform (Part VI §51): record durable daily API request accounting.
    #[serde(rename = "developer-usage.record")]
    DeveloperUsageRecord,
    /// Developer Platform (Part VI §53): publish a committed domain event (platform
    /// envelope, the publisher's own events only) for central customer webhooks.
    #[serde(rename = "developer-event.publish")]
    DeveloperEventPublish,
    /// Calling (Part VI §53): export Calling-owned webhook records for the controlled
    /// migration to the Developer Platform (signing secrets only re-sealed under the
    /// migration transfer key; never plaintext).
    #[serde(rename = "webhook-migration.export")]
    WebhookMigrationExport,
    /// Calling (Part VI §53): apply the Developer Platform's rollback export of webhook
    /// subscriptions (signing secrets only re-sealed under the migration transfer key) and
    /// settle Calling deliveries the Developer Platform already delivered — only for a
    /// controlled rollback of the webhook cutover.
    #[serde(rename = "webhook-migration.import")]
    WebhookMigrationImport,
    /// Developer Platform (Part VI §50): operator administration of the control plane
    /// (organization restriction / suspension, plan versions and assignments, explicit
    /// first-party registration). Operator tooling only.
    #[serde(rename = "developer-platform.administer")]
    DeveloperPlatformAdminister,
    /// Security scan gateway: submit one file's bytes for malware inspection and receive
    /// a signed verdict bound to the request and the content digest. Messaging only
    /// (MANAGED attachments; never PRIVATE_E2EE ciphertext).
    #[serde(rename = "security-scan.submit")]
    SecurityScanSubmit,
    /// Organizations (Blueprint Sections 3–5): read organizations, memberships and
    /// capability decisions (service authorization, projections, colleague discovery).
    #[serde(rename = "organization.read")]
    OrganizationRead,
    /// Organizations: mutate organizations, memberships and invitations on behalf of the
    /// acting user the Meeting Service authenticated.
    #[serde(rename = "organization.write")]
    OrganizationWrite,
    /// Organizations: assert the acting user (`X-CF-Acting-User`, verified email) of a
    /// request. Only the account authority's relay (Meeting Service) holds it.
    #[serde(rename = "organization.act-for-user")]
    OrganizationActForUser,
    /// Organizations: operator administration (listing, operator create, lifecycle
    /// enforcement). Operator tooling and the Meeting Service platform-admin facade only.
    #[serde(rename = "organization.administer")]
    OrganizationAdminister,
    /// Organizations: import the Meeting Service organization export and read the
    /// migration reconciliation (Section 4 / 5 migration only).
    #[serde(rename = "organization.migrate")]
    OrganizationMigrate,
    /// Platform Access (Blueprint Section 7, ADR 0058): create or return, read back and
    /// suspend / resume the dedicated FIRST_PARTY tenant + first-party application +
    /// PRODUCTION-kind environment of one first-party business organization (keyed by the
    /// opaque organization id). Organizations only; never credentials, verifiers, scope
    /// grants, principals or any EXTERNAL tenant.
    #[serde(rename = "platform-identity.provision-first-party")]
    PlatformIdentityProvisionFirstParty,
    /// Platform Access (ADR 0058 Amendment A2, automatic organization service bindings):
    /// create or return, read back, rotate and revoke the Calling / Messaging service
    /// account and credential of one first-party organization INSIDE that organization's
    /// own provisioned FIRST_PARTY triple, with a closed, fixed scope set per service.
    /// The credential secret is never returned. Organizations only; never any other
    /// tenant, no operator administration, no EXTERNAL tenant.
    #[serde(rename = "platform-identity.bind-organization-services")]
    PlatformIdentityBindOrganizationServices,
    /// Calling (Blueprint Section 12 follow-up, CAL-007): receive a first-party
    /// organization request the Meeting Service authenticated for a human member. The
    /// signed delegated context names the organization's Calling credential (id only,
    /// re-verified live with Platform Access) and the acting member's principal.
    /// Meeting Service only; FIRST_PARTY organization tenants only.
    #[serde(rename = "calling-request.act-for-organization")]
    CallingRequestActForOrganization,
    /// Calling (gap audit G3): act for one first-party organization MEMBER on their own
    /// calling presence — register, list and revoke the member's own endpoints and mint
    /// their signaling credentials — in the organization's FIRST_PARTY scope. The signed
    /// delegated context names the organization's Calling credential (id only, re-verified
    /// live with Platform Access) and the member's NATIVE_CF_USER principal; never another
    /// principal, never administration. Meeting Service only.
    #[serde(rename = "calling-organization-member.act")]
    CallingOrganizationMemberAct,
    /// Calling (gap audit G3): apply an organization membership change to the enterprise
    /// extensions routed to the member's principal in the organization's FIRST_PARTY
    /// scope — disable them when the member is removed or suspended, restore exactly the
    /// ones disabled that way when the member is reactivated. Meeting Service only.
    #[serde(rename = "calling-organization-member.offboard")]
    CallingOrganizationMemberOffboard,
    /// Calling (S2, account deletion and data download): erase one account's call history
    /// (hide every finished Call from its history, minimize its display names) and export
    /// it, for the principal of the CF Meet FIRST_PARTY scope named in the signed delegated
    /// context. Meeting Service only (the account authority).
    #[serde(rename = "calling-account.privacy")]
    CallingAccountPrivacy,
    /// Meeting Service (final closure, organization event delivery): receive the
    /// Organizations Service's transactional-outbox events (organization lifecycle,
    /// memberships, ownership, policy, scope mappings; ids, roles and statuses only) at
    /// `POST /internal/v1/organization-events`. Organizations only.
    #[serde(rename = "meeting-organization-events.apply")]
    MeetingOrganizationEventsApply,
    // ---- Unified Notification Service (blueprint Document 4 §3.3 / §3.4, roadmap N1) ----
    /// Notifications I1: publish `cfmeet.notifications.event` envelopes from a producer's
    /// outbox (`producer` must equal the issuer; per-producer closed type allowlist).
    #[serde(rename = "notifications-event.publish")]
    NotificationsEventPublish,
    /// Notifications I2: forward an account-authenticated U1–U9 request (Meeting relay,
    /// server-resolved account). The Communications Hub holds it for its preference
    /// facade (roadmap N10): the service accepts only U6 / U7 from the Hub.
    #[serde(rename = "notifications-user.forward")]
    NotificationsUserForward,
    /// Notifications I3: the synchronous call-push fast lane (≤ 1 s, post-commit,
    /// best-effort). Calling only; ringing stays in Calling.
    #[serde(rename = "notifications-call-push.dispatch")]
    NotificationsCallPushDispatch,
    /// Notifications I13 (roadmap N9, D-1b copy path): mirror Messaging's push
    /// registrations of CF Meet first-party accounts into the service's push endpoints
    /// (the one-off copy and the registration facade). Carries push handles in transit
    /// (sealed at rest by the receiver, never echoed). Messaging only.
    #[serde(rename = "notifications-push-registration.sync")]
    NotificationsPushRegistrationSync,
    /// Notifications I4, I5, I7, I8: PII-free delivery search, dead letters, shadow report
    /// and routing / route audit. Operator tooling only.
    #[serde(rename = "notifications-observability.read")]
    NotificationsObservabilityRead,
    /// Notifications I6, I9, I10: replay dead letters (never expired codes) and manage the
    /// email suppression list (keyed digests only). Operator tooling only.
    #[serde(rename = "notifications-operations.replay")]
    NotificationsOperationsReplay,
    /// Notifications I11: first phase of the two-phase reroute (cancel never-dispatched
    /// items for a producer reroute). Operator tooling only.
    #[serde(rename = "notifications-operations.reroute")]
    NotificationsOperationsReroute,
    /// Account (Meeting Service) X1: resolve notification contacts (status, address,
    /// display name, locale, time zone, device states) for the Notification Service only.
    #[serde(rename = "account-contacts.read")]
    AccountContactsRead,
    /// Meeting Service X2: resolve a conference's notification recipients and the
    /// "still true" state (port of `RECIPIENTS_SQL`). Notification Service only.
    #[serde(rename = "meeting-notification-recipients.read")]
    MeetingNotificationRecipientsRead,
    /// Messaging X3: authorize message wake-ups (entitled principals, never content).
    /// Notification Service only.
    #[serde(rename = "messaging-wakeups.authorize")]
    MessagingWakeupsAuthorize,
    /// Communications Hub X4: batch block / privacy / operator-hold check for
    /// notifications. Notification Service only.
    #[serde(rename = "communications-restrictions.read")]
    CommunicationsRestrictionsRead,
    /// Organizations X5: resolve an invitation's invitee account (never the email;
    /// owner decision D-5). Notification Service only.
    #[serde(rename = "organization-invitations.read")]
    OrganizationInvitationsRead,
    /// Account (Meeting Service) X6 / X7: claim CRITICAL send leases and report completed
    /// sends on the producer's route decisions (a fencing token, not a read).
    /// Notification Service only.
    #[serde(rename = "account-route-lease.claim")]
    AccountRouteLeaseClaim,
    /// Calling: operator review of abuse reports (list the open queue, resolve a report
    /// as REVIEWED / DISMISSED or reopen it; audited). Operator tooling only.
    #[serde(rename = "calling-abuse-reports.review")]
    CallingAbuseReportsReview,
    /// Communications Hub (roadmap N10, Phase 4.2): export the Hub's notification
    /// preferences (account switches, conversation and contact notification levels, with
    /// their row versions) and the matching change-feed entries for the one-off copy and
    /// catch-up into the Notification Service. Notification Service only.
    #[serde(rename = "communications-preferences.export")]
    CommunicationsPreferencesExport,
    // ---- CF Meet Platform "Build" (ADR 0062 / 0063) ----
    /// Platform Access: the Developer Console's partner Users API and user-token minting
    /// (create / read / update / delete EXTERNAL_APPLICATION_PRINCIPAL users of the
    /// forwarded credential's own environment, revoke their sessions, mint user tokens).
    /// The forwarded credential is re-verified live; never another environment, never a
    /// FIRST_PARTY tenant. Developer Console only.
    #[serde(rename = "platform-end-users.delegate")]
    PlatformEndUsersDelegate,
    /// Platform Access: verify a CF Meet user token (`cfut_`) and read the public keys that
    /// sign them; returns the user's scope, profile and effective grants.
    #[serde(rename = "platform-user-token.verify")]
    PlatformUserTokenVerify,
    /// Platform Access: read the allowed websites (exact origins) of environments.
    #[serde(rename = "platform-environment-origins.read")]
    PlatformEnvironmentOriginsRead,
    /// Platform Access: ensure the fixed meeting system principal of an EXTERNAL
    /// environment (and temporary meeting participants) for partner meeting chat.
    /// Meeting Service only.
    #[serde(rename = "platform-principal.ensure-meeting-platform")]
    PlatformPrincipalEnsureMeetingPlatform,
    /// Messaging: receive a partner meeting's chat synchronisation from the Meeting
    /// Service in the partner environment's own scope. Meeting Service only.
    #[serde(rename = "messaging-meeting.sync-platform")]
    MessagingMeetingSyncPlatform,
    /// Notification Service: store, verify, read status of and delete a partner
    /// environment's own push provider credentials (APNs / APNs VoIP / FCM), sealed;
    /// scope-locked to that environment. Developer Console only.
    #[serde(rename = "notifications-push-provider.manage")]
    NotificationsPushProviderManage,
    // ---- CF Meet Apps "Integrate" (ADR 0064 / 0065) ----
    /// Platform Access: an app's OAuth client profile, client-secret issue / rotation,
    /// status and grant listing. Developer Console only.
    #[serde(rename = "platform-oauth.manage")]
    PlatformOauthManage,
    /// Platform Access: the OAuth token endpoint backend (authorization-code and refresh
    /// exchange, revoke, introspect). Developer Console only.
    #[serde(rename = "platform-oauth.token")]
    PlatformOauthToken,
    /// Platform Access: validate an authorization request, create the code and grant for
    /// the signed-in account, list and revoke an account's or organization's grants.
    /// Meeting Service (the account authority) only.
    #[serde(rename = "platform-oauth.authorize")]
    PlatformOauthAuthorize,
    /// Organizations: evaluate an organization's app install policy for an account.
    /// Meeting Service only.
    #[serde(rename = "organization-apps.evaluate")]
    OrganizationAppsEvaluate,
    /// Meeting Service: read an account's profile for the OAuth userinfo endpoint (display
    /// name, avatar, optionally email). Developer Console only.
    #[serde(rename = "meeting-oauth-userinfo.read")]
    MeetingOauthUserinfoRead,
    // ---- HQ admin bridge (ADR 0068) ----
    // Operator permissions received by the owning services and grantable ONLY to
    // `cfmeet.admin-bridge`. Every request carries the acting HQ staff member in
    // `X-CF-Operator`; R3 / R4 actions also carry a DIFFERENT approver in `X-CF-Approver`
    // (see `crate::operator`). The owner audits the person, not the service.
    /// Meeting Service: staff account administration (user search and detail, status,
    /// role, support email change, sessions, devices, MFA, duplicates, staff export and
    /// deletion under legal holds). Admin bridge only.
    #[serde(rename = "account.administer")]
    AccountAdminister,
    /// Meeting Service: staff meeting administration (spaces and meetings across
    /// everyone, live meetings, participants, ending meetings, archive / transfer,
    /// recordings, webinars, meeting audit and meeting abuse reports). Admin bridge only.
    #[serde(rename = "meeting.administer")]
    MeetingAdminister,
    /// Messaging: staff tools for CF Meet's own (first-party) chats (reports, moderation,
    /// chat policy, legal holds, MANAGED-only exports, deletion requests, audit,
    /// off-switches, incidents, failed-message retries, key-transparency status). Never
    /// PRIVATE_E2EE content. Admin bridge only.
    #[serde(rename = "messaging-firstparty.administer")]
    MessagingFirstpartyAdminister,
    /// Calling: staff call administration (call search and history, blocks, limits,
    /// spend limits, routing and enterprise features, recordings and voicemail access,
    /// retention holds, incidents, webhook keys, staff audit). Admin bridge only.
    #[serde(rename = "calling.administer")]
    CallingAdminister,
    /// Communications: staff profile lookup by CF Meet ID, holds list and profile audit.
    /// Admin bridge only.
    #[serde(rename = "communications.administer")]
    CommunicationsAdminister,
    /// Organizations: cross-organization operator reads (audit across organizations,
    /// members, teams and policies). Admin bridge only.
    #[serde(rename = "organization.operator-read")]
    OrganizationOperatorRead,
    /// Developer Platform: price books, price versions, activations, market freezes,
    /// CF Meet user plans (Free / Pro / Business), plan assignments and overrides.
    /// Admin bridge only.
    #[serde(rename = "pricing.administer")]
    PricingAdminister,
    /// Notification Service: staff routing changes per category and channel through an
    /// API (instead of SQL) and push / email provider status. Admin bridge only.
    #[serde(rename = "notifications.administer")]
    NotificationsAdminister,
    /// Admin bridge: owner events posted to the bridge's private event listener
    /// (verification cases, abuse reports, partner workspaces, app reviews, incidents,
    /// price versions): ids, states and versions only, never personal content.
    #[serde(rename = "hq-bridge-events.publish")]
    HqBridgeEventsPublish,
    /// Developer Platform (ADR 0075, Partner Portal): record the API Gateway's request-log
    /// batches (route template, operation, status, latency, credential id, SDK header,
    /// error code; never a body, a raw path, a query string or an address). API Gateway
    /// only.
    #[serde(rename = "developer-request-log.ingest")]
    DeveloperRequestLogIngest,
}

/// Registry entry: which service receives the permission and who may be granted it.
#[derive(Debug, Clone, Copy)]
pub struct PermissionDefinition {
    pub permission: InternalPermission,
    pub name: &'static str,
    pub receiver: &'static str,
    pub grantable_to: &'static [&'static str],
    /// Grants access to protected (privacy-sensitive) data.
    pub sensitive: bool,
    pub description: &'static str,
}

pub const REGISTRY: &[PermissionDefinition] = &[
    PermissionDefinition { permission: InternalPermission::CommunicationsUserForward, name: "communications-user.forward", receiver: services::COMMUNICATIONS, grantable_to: &[services::MEETING_SERVICE], sensitive: false, description: "Forward an account-authenticated personal Communications request with server-resolved principal" },
    PermissionDefinition { permission: InternalPermission::CommunicationsPolicyCheck, name: "communications-policy.check", receiver: services::COMMUNICATIONS, grantable_to: &[services::CALLING, services::MESSAGING], sensitive: false, description: "Check current personal relationships and privacy; no enterprise override supplied by clients" },
    PermissionDefinition { permission: InternalPermission::CommunicationsAccountApply, name: "communications-account.apply", receiver: services::COMMUNICATIONS, grantable_to: &[services::MEETING_SERVICE], sensitive: false, description: "Apply a durable account lifecycle or session-revocation event idempotently, erase a deleted account's Hub data and read it back for the account's data download" },
    PermissionDefinition { permission: InternalPermission::CommunicationsBlockApply, name: "communications-block.apply", receiver: services::COMMUNICATIONS, grantable_to: &[services::CALLING, services::MESSAGING], sensitive: false, description: "Apply restrictive domain block references without message or call contents" },
    PermissionDefinition { permission: InternalPermission::CommunicationsBackfill, name: "communications-backfill.run", receiver: services::COMMUNICATIONS, grantable_to: &[services::OPERATOR_CONSOLE], sensitive: false, description: "Run bounded authenticated profile backfill and event replay" },
    PermissionDefinition { permission: InternalPermission::CommunicationsAccountRead, name: "communications-account.read", receiver: services::MEETING_SERVICE, grantable_to: &[services::COMMUNICATIONS], sensitive: false, description: "Read current account eligibility and bounded backfill references; no credentials" },
    PermissionDefinition { permission: InternalPermission::CallingCommunicationsRead, name: "calling-communications.read", receiver: services::CALLING, grantable_to: &[services::COMMUNICATIONS], sensitive: false, description: "Read current Calling block decisions and backend capability flags" },
    PermissionDefinition { permission: InternalPermission::MessagingCommunicationsRead, name: "messaging-communications.read", receiver: services::MESSAGING, grantable_to: &[services::COMMUNICATIONS], sensitive: false, description: "Read current Messaging blocks, security readiness and mutually visible groups" },
    PermissionDefinition { permission: InternalPermission::CallingCommunicationsApply, name: "calling-communications.apply", receiver: services::CALLING, grantable_to: &[services::COMMUNICATIONS], sensitive: false, description: "Receive deduplicated personal policy and session-revocation events" },
    PermissionDefinition { permission: InternalPermission::MessagingCommunicationsApply, name: "messaging-communications.apply", receiver: services::MESSAGING, grantable_to: &[services::COMMUNICATIONS], sensitive: false, description: "Receive deduplicated personal policy and session-revocation events" },
    PermissionDefinition { permission: InternalPermission::CallingCommunicationsLaunch, name: "calling-communications.launch", receiver: services::CALLING, grantable_to: &[services::COMMUNICATIONS], sensitive: false, description: "Start an app call for the delegated initiating principal; Calling re-checks personal policy" },
    PermissionDefinition { permission: InternalPermission::CommunicationsEventsPublish, name: "communications-events.publish", receiver: services::COMMUNICATIONS, grantable_to: &[services::CALLING, services::MESSAGING, services::MEETING_SERVICE], sensitive: false, description: "Publish deduplicated owner lifecycle references (ids and states, never content)" },
    PermissionDefinition { permission: InternalPermission::CommunicationsObservabilityRead, name: "communications-observability.read", receiver: services::COMMUNICATIONS, grantable_to: &[services::OPERATOR_CONSOLE], sensitive: false, description: "Read Communications operational metrics and readiness; no personal data" },
    PermissionDefinition { permission: InternalPermission::CommunicationsProfileSuspend, name: "communications-profile.suspend", receiver: services::COMMUNICATIONS, grantable_to: &[services::OPERATOR_CONSOLE, services::ADMIN_BRIDGE], sensitive: true, description: "Suspend or restore one personal Communications profile with an audited reason" },
    PermissionDefinition { permission: InternalPermission::MeetingCommunicationsRead, name: "meeting-communications.read", receiver: services::MEETING_SERVICE, grantable_to: &[services::COMMUNICATIONS], sensitive: false, description: "Resolve a meeting the delegated user may share; returns public meeting references only" },
    PermissionDefinition { permission: InternalPermission::MeetingCommunicationsCreate, name: "meeting-communications.create", receiver: services::MEETING_SERVICE, grantable_to: &[services::COMMUNICATIONS], sensitive: false, description: "Create one instant meeting owned by the delegated user under existing Meetings rules" },
    PermissionDefinition { permission: InternalPermission::CommunicationsPreferencesRead, name: "communications-preferences.read", receiver: services::COMMUNICATIONS, grantable_to: &[services::MEETING_SERVICE], sensitive: false, description: "Read which of the given accounts turned a notification category off before the Account sends them a notification; no preference values beyond the opt-out, no profile data" },

    PermissionDefinition {
        permission: InternalPermission::CommunicationAuthorize,
        name: "communication.authorize",
        receiver: services::PRIVACY_RELAY,
        grantable_to: &[services::CALLING],
        sensitive: false,
        description: "Authorize a communication within a communication context",
    },
    PermissionDefinition {
        permission: InternalPermission::CommunicationContextRead,
        name: "communication-context.read",
        receiver: services::PRIVACY_RELAY,
        grantable_to: &[services::CALLING, services::TELEPHONY, services::MESSAGING],
        sensitive: false,
        description: "Read the permitted communication context (opaque references only)",
    },
    PermissionDefinition {
        permission: InternalPermission::ProtectedContactResolveForExecution,
        name: "protected-contact.resolve-for-execution",
        receiver: services::PRIVACY_RELAY,
        grantable_to: &[services::TELEPHONY],
        sensitive: true,
        description:
            "Resolve a protected contact reference for execution of a specific authorized call leg",
    },
    PermissionDefinition {
        permission: InternalPermission::TelephonyLegOriginate,
        name: "telephony-leg.originate",
        receiver: services::TELEPHONY,
        grantable_to: &[services::CALLING],
        sensitive: false,
        description: "Originate one authorized, paid public-network call leg (with authorization, grant and spend proof)",
    },
    PermissionDefinition {
        permission: InternalPermission::TelephonyLegTerminate,
        name: "telephony-leg.terminate",
        receiver: services::TELEPHONY,
        grantable_to: &[services::CALLING],
        sensitive: false,
        description: "Terminate a public-network call leg",
    },
    PermissionDefinition {
        permission: InternalPermission::TelephonyLegHold,
        name: "telephony-leg.hold",
        receiver: services::TELEPHONY,
        grantable_to: &[services::CALLING],
        sensitive: false,
        description: "Hold a public-network call leg",
    },
    PermissionDefinition {
        permission: InternalPermission::TelephonyLegResume,
        name: "telephony-leg.resume",
        receiver: services::TELEPHONY,
        grantable_to: &[services::CALLING],
        sensitive: false,
        description: "Resume a held public-network call leg",
    },
    PermissionDefinition {
        permission: InternalPermission::TelephonyBridgeManage,
        name: "telephony-bridge.manage",
        receiver: services::TELEPHONY,
        grantable_to: &[services::CALLING],
        sensitive: false,
        description: "Create and end bridges between public legs and application media",
    },
    PermissionDefinition {
        permission: InternalPermission::TelephonyStatusRead,
        name: "telephony-status.read",
        receiver: services::TELEPHONY,
        grantable_to: &[services::CALLING],
        sensitive: false,
        description: "Read normalized leg status and route availability (no provider data)",
    },
    PermissionDefinition {
        permission: InternalPermission::OperationalCallbackDeliver,
        name: "operational-callback.deliver",
        receiver: services::CALLING,
        grantable_to: &[services::PRIVACY_RELAY, services::TELEPHONY],
        sensitive: false,
        description: "Deliver tightly scoped operational callbacks to Calling",
    },
    PermissionDefinition {
        permission: InternalPermission::CommunicationContextWrite,
        name: "communication-context.write",
        receiver: services::PRIVACY_RELAY,
        grantable_to: &[services::CALLING],
        sensitive: false,
        description: "Create, update and change the lifecycle of communication contexts for the delegated application",
    },
    PermissionDefinition {
        permission: InternalPermission::RelaySessionRead,
        name: "relay-session.read",
        receiver: services::PRIVACY_RELAY,
        grantable_to: &[services::CALLING],
        sensitive: false,
        description: "Read privacy relay sessions of the delegated application (opaque references only)",
    },
    PermissionDefinition {
        permission: InternalPermission::RelaySessionWrite,
        name: "relay-session.write",
        receiver: services::PRIVACY_RELAY,
        grantable_to: &[services::CALLING],
        sensitive: false,
        description: "Create privacy relay sessions and change their lifecycle for the delegated application",
    },
    PermissionDefinition {
        permission: InternalPermission::CommunicationAuthorityEnforce,
        name: "communication-authority.enforce",
        receiver: services::CALLING,
        grantable_to: &[services::PRIVACY_RELAY],
        sensitive: false,
        description: "Enforce a restrictive communication-authority change on protected calls (terminate only)",
    },
    PermissionDefinition {
        permission: InternalPermission::ProtectedContactGrantForExecution,
        name: "protected-contact.grant-for-execution",
        receiver: services::PRIVACY_RELAY,
        grantable_to: &[services::CALLING],
        sensitive: false,
        description: "Issue a short-lived Contact Resolution Grant for one authorized protected call leg (no contact value)",
    },
    PermissionDefinition {
        permission: InternalPermission::RelayNumberAssign,
        name: "relay-number.assign",
        receiver: services::PRIVACY_RELAY,
        grantable_to: &[services::CALLING],
        sensitive: false,
        description: "Request, read and release the temporary relay-number assignment of a Privacy Relay Session (no number, no provider binding)",
    },
    PermissionDefinition {
        permission: InternalPermission::RelayNumberResolveInbound,
        name: "relay-number.resolve-inbound",
        receiver: services::PRIVACY_RELAY,
        grantable_to: &[services::TELEPHONY],
        sensitive: true,
        description: "Resolve the called relay number of an inbound call to its current safe relay mapping (context / session / assignment references only)",
    },
    PermissionDefinition {
        permission: InternalPermission::ProtectedContactProtectInbound,
        name: "protected-contact.protect-inbound",
        receiver: services::PRIVACY_RELAY,
        grantable_to: &[services::TELEPHONY],
        sensitive: true,
        description: "Protect an inbound caller's presented number in the scope of a resolved relay mapping (returns a ContactReference only)",
    },
    PermissionDefinition {
        permission: InternalPermission::CallsTelephonyEventApply,
        name: "telephony-event.apply",
        receiver: services::CALLING,
        grantable_to: &[services::TELEPHONY],
        sensitive: false,
        description: "Apply a normalized Telephony execution event to the canonical Call (Calling validates it)",
    },
    PermissionDefinition {
        permission: InternalPermission::CallsTelephonyReconciliationApply,
        name: "telephony-reconciliation.apply",
        receiver: services::CALLING,
        grantable_to: &[services::TELEPHONY],
        sensitive: false,
        description: "Apply a normalized Telephony reconciliation result (Calling validates it)",
    },
    PermissionDefinition {
        permission: InternalPermission::CallsTelephonyInboundOffer,
        name: "telephony-inbound.offer",
        receiver: services::CALLING,
        grantable_to: &[services::TELEPHONY],
        sensitive: false,
        description: "Offer an authenticated inbound public-network call (resolved relay mapping and protected caller reference only)",
    },
    PermissionDefinition {
        permission: InternalPermission::TelephonyLegMedia,
        name: "telephony-leg.media",
        receiver: services::TELEPHONY,
        grantable_to: &[services::CALLING],
        sensitive: false,
        description: "Answer an internal enterprise SIP leg, play built-in prompts on it and capture its media",
    },
    PermissionDefinition {
        permission: InternalPermission::CallsTelephonyEnterpriseOffer,
        name: "telephony-enterprise.offer",
        receiver: services::CALLING,
        grantable_to: &[services::TELEPHONY],
        sensitive: false,
        description: "Offer an internal enterprise SIP dialog (opaque device reference, dialled extension) and deliver its keypad input",
    },
    PermissionDefinition {
        permission: InternalPermission::CallsTelephonyCaptureDeliver,
        name: "telephony-capture.deliver",
        receiver: services::CALLING,
        grantable_to: &[services::TELEPHONY],
        sensitive: true,
        description: "Deliver an edge media capture (voicemail / recording audio with integrity metadata) or report its failure",
    },
    PermissionDefinition {
        permission: InternalPermission::PlatformEventPublish,
        name: "platform-event.publish",
        receiver: services::CALLING,
        grantable_to: &[services::PRIVACY_RELAY, services::SMS_GATEWAY, services::MESSAGING],
        sensitive: false,
        description: "Publish a committed Privacy Relay, SMS Gateway or Messaging domain event (platform envelope, the publisher's own events only) for normalized customer webhooks",
    },
    PermissionDefinition {
        permission: InternalPermission::PlatformCredentialAuthenticate,
        name: "platform-credential.authenticate",
        receiver: services::PLATFORM_ACCESS,
        grantable_to: &[services::CALLING, services::NUMBERING, services::SMS_GATEWAY, services::MESSAGING, services::API_GATEWAY, services::MEETING_SERVICE],
        sensitive: false,
        description: "Verify a presented customer API credential; returns the trusted authority chain and effective scopes (never verifier material)",
    },
    PermissionDefinition {
        permission: InternalPermission::PlatformPrincipalResolve,
        name: "platform-principal.resolve",
        receiver: services::PLATFORM_ACCESS,
        grantable_to: &[services::COMMUNICATIONS, services::CALLING, services::NUMBERING, services::SMS_GATEWAY, services::MESSAGING],
        sensitive: false,
        description: "Resolve communication principals inside the signed delegated scope",
    },
    PermissionDefinition {
        permission: InternalPermission::PlatformPrincipalRegister,
        name: "platform-principal.register",
        receiver: services::PLATFORM_ACCESS,
        grantable_to: &[services::CALLING],
        sensitive: false,
        description: "Register the TELEPHONE_ENDPOINT principal of a protected public party (opaque ContactReference only) and tombstone principals on an operator retention decision",
    },
    PermissionDefinition {
        permission: InternalPermission::PlatformIdentityRead,
        name: "platform-identity.read",
        receiver: services::PLATFORM_ACCESS,
        grantable_to: &[services::COMMUNICATIONS, services::CALLING, services::NUMBERING, services::MESSAGING, services::DEVELOPER_PLATFORM],
        sensitive: false,
        description: "Read the identity change feed, trusted tenant / application / environment context, effective scopes, credential status and import receipts (no verifier material)",
    },
    PermissionDefinition {
        permission: InternalPermission::PlatformIdentityAdminister,
        name: "platform-identity.administer",
        receiver: services::PLATFORM_ACCESS,
        grantable_to: &[services::OPERATOR_CONSOLE, services::ADMIN_BRIDGE],
        sensitive: true,
        description: "Administer the platform identity hierarchy (tenants, applications, environments, service accounts, credentials, scopes, principals); operator tooling only",
    },
    PermissionDefinition {
        permission: InternalPermission::NumberResourceRead,
        name: "number-resource.read",
        receiver: services::NUMBERING,
        grantable_to: &[services::CALLING, services::TELEPHONY, services::SMS_GATEWAY],
        sensitive: false,
        description: "Read canonical Number Resources and DCN assignments (CF Meet ids only, no provider binding identifiers)",
    },
    PermissionDefinition {
        permission: InternalPermission::NumberRouteAcknowledge,
        name: "number-route.acknowledge",
        receiver: services::NUMBERING,
        grantable_to: &[services::TELEPHONY, services::SMS_GATEWAY],
        sensitive: false,
        description: "Acknowledge that a configured number route (voice: Telephony, SMS: SMS Gateway) is ready to carry traffic; an activation prerequisite",
    },
    PermissionDefinition {
        permission: InternalPermission::NumberRouteResolve,
        name: "number-route.resolve",
        receiver: services::NUMBERING,
        grantable_to: &[services::TELEPHONY],
        sensitive: true,
        description: "Resolve a received call on a public number to its owner scope and voice routing target, with a short-lived INBOUND_VOICE grant (Telephony only; SMS uses number-sms-route.resolve)",
    },
    PermissionDefinition {
        permission: InternalPermission::NumberCallerIdentityAuthorize,
        name: "number-caller-identity.authorize",
        receiver: services::NUMBERING,
        grantable_to: &[services::CALLING],
        sensitive: false,
        description: "Obtain a single-use caller-identity grant (audience Telephony) for a number the delegated customer scope actively owns",
    },
    PermissionDefinition {
        permission: InternalPermission::NumberSmsSenderAuthorize,
        name: "number-sms-sender.authorize",
        receiver: services::NUMBERING,
        grantable_to: &[services::SMS_GATEWAY],
        sensitive: false,
        description: "Obtain a single-use SMS sender grant for a number the delegated customer scope actively owns",
    },
    PermissionDefinition {
        permission: InternalPermission::NumberGrantVerify,
        name: "number-grant.verify",
        receiver: services::NUMBERING,
        grantable_to: &[services::CALLING, services::TELEPHONY, services::SMS_GATEWAY],
        sensitive: false,
        description: "Verify (and consume) a number routing grant addressed to the caller against current state",
    },
    PermissionDefinition {
        permission: InternalPermission::NumberSmsRouteResolve,
        name: "number-sms-route.resolve",
        receiver: services::NUMBERING,
        grantable_to: &[services::SMS_GATEWAY],
        sensitive: true,
        description: "Resolve the destination number of a received SMS to its owner scope and SMS routing target, with a short-lived INBOUND_SMS grant (the SMS Gateway only)",
    },
    PermissionDefinition {
        permission: InternalPermission::NumberUsageReport,
        name: "number-usage.report",
        receiver: services::NUMBERING,
        grantable_to: &[services::TELEPHONY, services::SMS_GATEWAY],
        sensitive: false,
        description: "Report the usage a carrier metered for a number (voice seconds / SMS segments) as idempotent internal cost evidence",
    },
    PermissionDefinition {
        permission: InternalPermission::NumberRiskReport,
        name: "number-risk.report",
        receiver: services::NUMBERING,
        grantable_to: &[services::CALLING, services::TELEPHONY, services::SMS_GATEWAY],
        sensitive: false,
        description: "Report an abuse, fraud or cost signal about a number for number-level risk decisions (restrictive only)",
    },
    PermissionDefinition {
        permission: InternalPermission::NumberRelayLease,
        name: "number-relay.lease",
        receiver: services::NUMBERING,
        grantable_to: &[services::PRIVACY_RELAY],
        sensitive: true,
        description: "Import Privacy Relay's relay-number inventory into Numbering, lease a relay number for a relay session and resolve its lease (Privacy Relay only)",
    },
    PermissionDefinition {
        permission: InternalPermission::PlatformPrincipalEnsure,
        name: "platform-principal.ensure",
        receiver: services::PLATFORM_ACCESS,
        grantable_to: &[services::MEETING_SERVICE],
        sensitive: false,
        description: "Resolve or create the native-account / meeting-participant principal of a first-party backend's authenticated user in its delegated scope",
    },
    PermissionDefinition {
        permission: InternalPermission::MessagingApplicationDelegate,
        name: "messaging-application.delegate",
        receiver: services::MESSAGING,
        grantable_to: &[services::MEETING_SERVICE],
        sensitive: false,
        description: "Act as the delegated first-party application backend on standard Messaging operations (no moderation, no export)",
    },
    PermissionDefinition {
        permission: InternalPermission::MessagingMeetingSync,
        name: "messaging-meeting.sync",
        receiver: services::MESSAGING,
        grantable_to: &[services::MEETING_SERVICE],
        sensitive: false,
        description: "Resolve meeting conversations, apply version-fenced meeting membership / lifecycle and import legacy meeting chat",
    },
    PermissionDefinition {
        permission: InternalPermission::MessagingOrganizationGovern,
        name: "messaging-organization.govern",
        receiver: services::MESSAGING,
        grantable_to: &[services::MEETING_SERVICE],
        sensitive: false,
        description: "Organization moderation (reports, moderation actions by an organization moderator) and team channels synchronized from a team snapshot, in an organization's own scope",
    },
    PermissionDefinition {
        permission: InternalPermission::MessagingContextAuthorityApply,
        name: "messaging-context-authority.apply",
        receiver: services::MESSAGING,
        grantable_to: &[services::PRIVACY_RELAY],
        sensitive: false,
        description: "Apply a versioned communication-authority update to the conversations bound to a communication context",
    },
    PermissionDefinition {
        permission: InternalPermission::MessagingSmsBridgeDeliver,
        name: "messaging-sms-bridge.deliver",
        receiver: services::MESSAGING,
        grantable_to: &[services::SMS_GATEWAY],
        sensitive: false,
        description: "Deliver an authenticated inbound SMS for an authorized bridge and bridge transport state",
    },
    PermissionDefinition {
        permission: InternalPermission::SmsBridgeSubmit,
        name: "sms-bridge.submit",
        receiver: services::SMS_GATEWAY,
        grantable_to: &[services::MESSAGING],
        sensitive: false,
        description: "Submit one authorized outbound SMS Bridge transport request (MANAGED copies only)",
    },
    PermissionDefinition {
        permission: InternalPermission::DeveloperRequestForward,
        name: "developer-request.forward",
        receiver: services::DEVELOPER_PLATFORM,
        grantable_to: &[services::API_GATEWAY],
        sensitive: false,
        description: "Forward a customer request the API Gateway authenticated through Platform Access (signed delegated context derived from the authority chain only)",
    },
    PermissionDefinition {
        permission: InternalPermission::PlatformIdentityDelegate,
        name: "platform-identity.delegate",
        receiver: services::PLATFORM_ACCESS,
        grantable_to: &[services::DEVELOPER_PLATFORM],
        sensitive: false,
        description: "Create and change the lifecycle of the canonical tenant / application / non-production environment of a developer workspace for an authorized human member (EXTERNAL tenants, STANDARD scopes; no credentials, verifiers or production)",
    },
    PermissionDefinition {
        permission: InternalPermission::CallingRequestForward,
        name: "calling-request.forward",
        receiver: services::CALLING,
        grantable_to: &[services::API_GATEWAY],
        sensitive: false,
        description: "Receive a customer request the API Gateway authenticated through Platform Access (credential re-verified with Platform Access)",
    },
    PermissionDefinition {
        permission: InternalPermission::MessagingRequestForward,
        name: "messaging-request.forward",
        receiver: services::MESSAGING,
        grantable_to: &[services::API_GATEWAY],
        sensitive: false,
        description: "Receive a customer request the API Gateway authenticated through Platform Access (credential re-verified with Platform Access)",
    },
    PermissionDefinition {
        permission: InternalPermission::NumberingRequestForward,
        name: "numbering-request.forward",
        receiver: services::NUMBERING,
        grantable_to: &[services::API_GATEWAY],
        sensitive: false,
        description: "Receive a customer /v1/numbers request the API Gateway authenticated through Platform Access (never /v1/admin)",
    },
    PermissionDefinition {
        permission: InternalPermission::SmsRequestForward,
        name: "sms-request.forward",
        receiver: services::SMS_GATEWAY,
        grantable_to: &[services::API_GATEWAY],
        sensitive: false,
        description: "Receive a customer /v1/sms request the API Gateway authenticated through Platform Access (credential re-verified with Platform Access)",
    },
    PermissionDefinition {
        permission: InternalPermission::MeetingRequestForward,
        name: "meeting-request.forward",
        receiver: services::MEETING_SERVICE,
        grantable_to: &[services::API_GATEWAY],
        sensitive: false,
        description: "Receive a customer meetings request the API Gateway authenticated through Platform Access (credential re-verified with Platform Access; environment-scoped meetings only)",
    },
    PermissionDefinition {
        permission: InternalPermission::UserSessionVerify,
        name: "user-session.verify",
        receiver: services::MEETING_SERVICE,
        grantable_to: &[services::DEVELOPER_PLATFORM],
        sensitive: false,
        description: "Verify a presented CF Meet human session (revocation and account status checked) and return the user id and verified email",
    },
    PermissionDefinition {
        permission: InternalPermission::DeveloperEntitlementRead,
        name: "developer-entitlement.read",
        receiver: services::DEVELOPER_PLATFORM,
        // ADR 0068 A6: the Meeting Service and Messaging read a CF Meet user plan holder's
        // effective plan limits where the usage happens (ids and limits only).
        grantable_to: &[
            services::API_GATEWAY,
            services::MEETING_SERVICE,
            services::MESSAGING,
        ],
        sensitive: false,
        description: "Read the effective platform entitlements (API request quotas) of an application environment, and the effective CF Meet plan limits of a user or organization (plan assignment and overrides)",
    },
    PermissionDefinition {
        permission: InternalPermission::DeveloperUsageRecord,
        name: "developer-usage.record",
        receiver: services::DEVELOPER_PLATFORM,
        // P6: Calling counts the requests of its DIRECT routes (the gateway's are counted
        // by the gateway; never both).
        grantable_to: &[services::API_GATEWAY, services::CALLING],
        sensitive: false,
        description: "Record durable daily API request accounting of application environments (the API Gateway for forwarded requests, Calling for its direct routes)",
    },
    PermissionDefinition {
        permission: InternalPermission::DeveloperEventPublish,
        name: "developer-event.publish",
        receiver: services::DEVELOPER_PLATFORM,
        grantable_to: &[
            services::MEETING_SERVICE,
            services::CALLING,
            services::PRIVACY_RELAY,
            services::MESSAGING,
            services::NUMBERING,
            services::SMS_GATEWAY,
        ],
        sensitive: false,
        description: "Publish a committed domain event (platform envelope, the publisher's own events only) for central customer webhooks",
    },
    PermissionDefinition {
        permission: InternalPermission::WebhookMigrationExport,
        name: "webhook-migration.export",
        receiver: services::CALLING,
        grantable_to: &[services::DEVELOPER_PLATFORM],
        sensitive: false,
        description: "Export Calling-owned webhook subscriptions, events, deliveries and attempts for the controlled migration (secrets re-sealed under the migration transfer key only)",
    },
    PermissionDefinition {
        permission: InternalPermission::WebhookMigrationImport,
        name: "webhook-migration.import",
        receiver: services::CALLING,
        grantable_to: &[services::DEVELOPER_PLATFORM],
        sensitive: false,
        description: "Apply the Developer Platform's rollback export of webhook subscriptions (secrets re-sealed under the migration transfer key only) and settle deliveries it already delivered; controlled webhook cutover rollback only",
    },
    PermissionDefinition {
        permission: InternalPermission::DeveloperPlatformAdminister,
        name: "developer-platform.administer",
        receiver: services::DEVELOPER_PLATFORM,
        grantable_to: &[services::OPERATOR_CONSOLE, services::ADMIN_BRIDGE],
        sensitive: true,
        description: "Administer the developer control plane (organization restriction / suspension, plan versions and assignments, first-party registration); operator tooling only",
    },
    PermissionDefinition {
        permission: InternalPermission::SecurityScanSubmit,
        name: "security-scan.submit",
        receiver: services::SECURITY_SCAN,
        grantable_to: &[services::MESSAGING],
        sensitive: false,
        description: "Submit one file's bytes for malware inspection; receive a signed verdict bound to the request and digest",
    },
    PermissionDefinition {
        permission: InternalPermission::OrganizationRead,
        name: "organization.read",
        receiver: services::ORGANIZATIONS,
        grantable_to: &[
            services::MEETING_SERVICE,
            services::CALLING,
            services::MESSAGING,
            services::COMMUNICATIONS,
        ],
        sensitive: false,
        description: "Read organizations, memberships, membership resolution and capability decisions (ids, roles and statuses; no email or token)",
    },
    PermissionDefinition {
        permission: InternalPermission::OrganizationWrite,
        name: "organization.write",
        receiver: services::ORGANIZATIONS,
        grantable_to: &[services::MEETING_SERVICE],
        sensitive: false,
        description: "Create and change organizations, memberships and invitations for the signed acting user; Organizations enforces every role rule",
    },
    PermissionDefinition {
        permission: InternalPermission::OrganizationActForUser,
        name: "organization.act-for-user",
        receiver: services::ORGANIZATIONS,
        grantable_to: &[services::MEETING_SERVICE],
        sensitive: true,
        description: "Assert the account-authenticated acting user (and verified email) of an Organizations request; account authority relay only",
    },
    PermissionDefinition {
        permission: InternalPermission::OrganizationAdminister,
        name: "organization.administer",
        receiver: services::ORGANIZATIONS,
        grantable_to: &[
            services::OPERATOR_CONSOLE,
            services::MEETING_SERVICE,
            services::ADMIN_BRIDGE,
        ],
        sensitive: true,
        description: "Operator administration of organizations (listing, operator create, lifecycle enforcement); operator tooling and the Meeting Service platform-admin facade only",
    },
    PermissionDefinition {
        permission: InternalPermission::OrganizationMigrate,
        name: "organization.migrate",
        receiver: services::ORGANIZATIONS,
        grantable_to: &[services::OPERATOR_CONSOLE, services::MEETING_SERVICE],
        sensitive: true,
        description: "Import the Meeting Service organization export idempotently and read the migration reconciliation; Section 4 migration only",
    },
    PermissionDefinition {
        permission: InternalPermission::PlatformIdentityProvisionFirstParty,
        name: "platform-identity.provision-first-party",
        receiver: services::PLATFORM_ACCESS,
        grantable_to: &[services::ORGANIZATIONS],
        sensitive: true,
        description: "Create or return, verify and suspend / resume the dedicated FIRST_PARTY tenant, first-party application and PRODUCTION-kind environment of one first-party organization (opaque organization id); Organizations only, never credentials, verifiers, scope grants or EXTERNAL tenants",
    },
    PermissionDefinition {
        permission: InternalPermission::PlatformIdentityBindOrganizationServices,
        name: "platform-identity.bind-organization-services",
        receiver: services::PLATFORM_ACCESS,
        grantable_to: &[services::ORGANIZATIONS],
        sensitive: true,
        description: "Create or return, verify, rotate and revoke the Calling / Messaging service account and credential of one first-party organization inside that organization's own provisioned FIRST_PARTY triple, with a closed scope set per service; the credential secret is never returned; Organizations only, never another tenant or operator administration",
    },
    PermissionDefinition {
        permission: InternalPermission::CallingRequestActForOrganization,
        name: "calling-request.act-for-organization",
        receiver: services::CALLING,
        grantable_to: &[services::MEETING_SERVICE],
        sensitive: true,
        description: "Receive a first-party organization request Meeting Service authenticated for a human member: the organization's Calling credential (id only) re-verified live with Platform Access, the acting principal signed in; FIRST_PARTY organization tenants only",
    },
    PermissionDefinition {
        permission: InternalPermission::CallingOrganizationMemberAct,
        name: "calling-organization-member.act",
        receiver: services::CALLING,
        grantable_to: &[services::MEETING_SERVICE],
        sensitive: true,
        description: "Register, list and revoke an organization member's own Calling endpoints and mint their signaling credentials in the organization's FIRST_PARTY scope: the organization's Calling credential (id only) re-verified live with Platform Access, the acting NATIVE_CF_USER principal only; never another principal or administration",
    },
    PermissionDefinition {
        permission: InternalPermission::CallingOrganizationMemberOffboard,
        name: "calling-organization-member.offboard",
        receiver: services::CALLING,
        grantable_to: &[services::MEETING_SERVICE],
        sensitive: false,
        description: "Disable the enterprise extensions routed to a removed or suspended organization member's principal, and restore exactly those on reactivation, in the organization's FIRST_PARTY scope (system-audited)",
    },
    PermissionDefinition {
        permission: InternalPermission::CallingAccountPrivacy,
        name: "calling-account.privacy",
        receiver: services::CALLING,
        grantable_to: &[services::MEETING_SERVICE],
        sensitive: false,
        description: "Erase (hide from history, minimize display names) or export the call history of one deleted or exporting account's principal in the CF Meet FIRST_PARTY scope",
    },
    PermissionDefinition {
        permission: InternalPermission::MeetingOrganizationEventsApply,
        name: "meeting-organization-events.apply",
        receiver: services::MEETING_SERVICE,
        grantable_to: &[services::ORGANIZATIONS],
        sensitive: false,
        description: "Deliver Organizations outbox events (organization lifecycle, memberships, ownership, policy and scope mappings; ids, roles and statuses, never email or tokens) to the Meeting Service, which applies them idempotently and in aggregate-version order; Organizations only",
    },
    // ---- Unified Notification Service (blueprint Document 4 §3.3 / §3.4, roadmap N1) ----
    PermissionDefinition {
        permission: InternalPermission::NotificationsEventPublish,
        name: "notifications-event.publish",
        receiver: services::NOTIFICATIONS,
        grantable_to: &[
            services::MEETING_SERVICE,
            services::ORGANIZATIONS,
            services::COMMUNICATIONS,
            services::CALLING,
            services::MESSAGING,
            services::DEVELOPER_PLATFORM,
        ],
        sensitive: false,
        description: "Publish notification events from the caller's own transactional outbox (producer equals issuer; closed per-producer type allowlist; codes and tokens HPKE-sealed)",
    },
    PermissionDefinition {
        permission: InternalPermission::NotificationsUserForward,
        name: "notifications-user.forward",
        receiver: services::NOTIFICATIONS,
        grantable_to: &[services::MEETING_SERVICE, services::COMMUNICATIONS],
        sensitive: false,
        description: "Forward an account-authenticated inbox, preference or push-endpoint request with the server-resolved account (the Communications Hub forwards only its preference facade requests, U6 / U7)",
    },
    PermissionDefinition {
        permission: InternalPermission::NotificationsCallPushDispatch,
        name: "notifications-call-push.dispatch",
        receiver: services::NOTIFICATIONS,
        grantable_to: &[services::CALLING],
        sensitive: false,
        description: "Dispatch a post-commit, best-effort call-invitation push to registered push targets (no queue, no retry; ringing stays in Calling)",
    },
    PermissionDefinition {
        permission: InternalPermission::NotificationsPushRegistrationSync,
        name: "notifications-push-registration.sync",
        receiver: services::NOTIFICATIONS,
        grantable_to: &[services::MESSAGING],
        sensitive: false,
        description: "Mirror Messaging push registrations of CF Meet first-party accounts into the Notification Service push endpoints (copy and registration facade; handles sealed at rest, never echoed)",
    },
    PermissionDefinition {
        permission: InternalPermission::NotificationsObservabilityRead,
        name: "notifications-observability.read",
        receiver: services::NOTIFICATIONS,
        grantable_to: &[services::OPERATOR_CONSOLE, services::ADMIN_BRIDGE],
        sensitive: false,
        description: "Read PII-free delivery history, dead letters, the shadow report and the routing state with its route audit",
    },
    PermissionDefinition {
        permission: InternalPermission::NotificationsOperationsReplay,
        name: "notifications-operations.replay",
        receiver: services::NOTIFICATIONS,
        grantable_to: &[services::OPERATOR_CONSOLE, services::ADMIN_BRIDGE],
        sensitive: true,
        description: "Replay failed notification deliveries (never expired or superseded codes) and manage the email suppression list by keyed digest",
    },
    PermissionDefinition {
        permission: InternalPermission::NotificationsOperationsReroute,
        name: "notifications-operations.reroute",
        receiver: services::NOTIFICATIONS,
        grantable_to: &[services::OPERATOR_CONSOLE, services::ADMIN_BRIDGE],
        sensitive: true,
        description: "Cancel never-dispatched notifications so their producer can reroute them to the retained old path (first phase of the two-phase reroute)",
    },
    PermissionDefinition {
        permission: InternalPermission::AccountContactsRead,
        name: "account-contacts.read",
        receiver: services::MEETING_SERVICE,
        grantable_to: &[services::NOTIFICATIONS],
        sensitive: true,
        description: "Resolve accounts' notification contacts (status, email address, display name, locale, time zone, device states); addresses only for email ledger rows",
    },
    PermissionDefinition {
        permission: InternalPermission::MeetingNotificationRecipientsRead,
        name: "meeting-notification-recipients.read",
        receiver: services::MEETING_SERVICE,
        grantable_to: &[services::NOTIFICATIONS],
        sensitive: true,
        description: "Resolve a conference's notification recipients, presented title and still-true state at send time",
    },
    PermissionDefinition {
        permission: InternalPermission::MessagingWakeupsAuthorize,
        name: "messaging-wakeups.authorize",
        receiver: services::MESSAGING,
        grantable_to: &[services::NOTIFICATIONS],
        sensitive: false,
        description: "Authorize message wake-ups: the principals entitled to a metadata-only push for one committed conversation event; never content",
    },
    PermissionDefinition {
        permission: InternalPermission::CommunicationsRestrictionsRead,
        name: "communications-restrictions.read",
        receiver: services::COMMUNICATIONS,
        grantable_to: &[services::NOTIFICATIONS],
        sensitive: false,
        description: "Check blocks, privacy denials and operator holds between an actor and up to 100 notification recipients",
    },
    PermissionDefinition {
        permission: InternalPermission::OrganizationInvitationsRead,
        name: "organization-invitations.read",
        receiver: services::ORGANIZATIONS,
        grantable_to: &[services::NOTIFICATIONS],
        sensitive: false,
        description: "Resolve an organization invitation's status and invitee account reference; never the invitee email or token",
    },
    PermissionDefinition {
        permission: InternalPermission::AccountRouteLeaseClaim,
        name: "account-route-lease.claim",
        receiver: services::MEETING_SERVICE,
        grantable_to: &[services::NOTIFICATIONS],
        sensitive: false,
        description: "Claim CRITICAL send leases on, and report completed sends for, Account notification route decisions (fencing tokens; no code or address)",
    },
    PermissionDefinition {
        permission: InternalPermission::CallingAbuseReportsReview,
        name: "calling-abuse-reports.review",
        receiver: services::CALLING,
        grantable_to: &[services::OPERATOR_CONSOLE, services::ADMIN_BRIDGE],
        sensitive: true,
        description: "List Calling abuse reports across scopes and resolve them (REVIEWED / DISMISSED / reopen), operator-audited; bounded codes and opaque ids only, never free text or contact data; operator tooling only",
    },
    PermissionDefinition {
        permission: InternalPermission::CommunicationsPreferencesExport,
        name: "communications-preferences.export",
        receiver: services::COMMUNICATIONS,
        grantable_to: &[services::NOTIFICATIONS],
        sensitive: true,
        description: "Export the Hub's notification preferences (account switches, conversation and contact notification levels with their versions) and their change-feed entries for the copy and catch-up into the Notification Service; account references, conversation ids and levels only, never profile data",
    },
    PermissionDefinition {
        permission: InternalPermission::PlatformEndUsersDelegate,
        name: "platform-end-users.delegate",
        receiver: services::PLATFORM_ACCESS,
        grantable_to: &[services::DEVELOPER_PLATFORM],
        sensitive: false,
        description: "Partner Users API and user-token minting for the forwarded credential's own EXTERNAL environment (credential re-verified live): create, read, update, delete EXTERNAL_APPLICATION_PRINCIPAL users, revoke their sessions, mint CF Meet user tokens; never another environment, never FIRST_PARTY",
    },
    PermissionDefinition {
        permission: InternalPermission::PlatformUserTokenVerify,
        name: "platform-user-token.verify",
        receiver: services::PLATFORM_ACCESS,
        grantable_to: &[
            services::MESSAGING,
            services::CALLING,
            services::MEETING_SERVICE,
            services::API_GATEWAY,
        ],
        sensitive: false,
        description: "Verify a CF Meet user token and read its signing public keys: the user's scope triple, profile and effective grants (claimed grants intersected with the minting credential's current scopes); never a secret",
    },
    PermissionDefinition {
        permission: InternalPermission::PlatformEnvironmentOriginsRead,
        name: "platform-environment-origins.read",
        receiver: services::PLATFORM_ACCESS,
        grantable_to: &[
            services::API_GATEWAY,
            services::MESSAGING,
            services::CALLING,
            services::MEETING_SERVICE,
        ],
        sensitive: false,
        description: "Read the allowed websites (exact origins) of environments and their change feed; origins only",
    },
    PermissionDefinition {
        permission: InternalPermission::PlatformPrincipalEnsureMeetingPlatform,
        name: "platform-principal.ensure-meeting-platform",
        receiver: services::PLATFORM_ACCESS,
        grantable_to: &[services::MEETING_SERVICE],
        sensitive: true,
        description: "Ensure the fixed meeting system principal and temporary meeting participants of an ACTIVE EXTERNAL environment for partner meeting chat; no other kind or reference",
    },
    PermissionDefinition {
        permission: InternalPermission::MessagingMeetingSyncPlatform,
        name: "messaging-meeting.sync-platform",
        receiver: services::MESSAGING,
        grantable_to: &[services::MEETING_SERVICE],
        sensitive: false,
        description: "Synchronise a partner meeting's MANAGED chat conversation and membership in the partner environment's own scope, after Platform Access confirms the environment is ACTIVE and EXTERNAL",
    },
    PermissionDefinition {
        permission: InternalPermission::NotificationsPushProviderManage,
        name: "notifications-push-provider.manage",
        receiver: services::NOTIFICATIONS,
        grantable_to: &[services::DEVELOPER_PLATFORM],
        sensitive: false,
        description: "Store (sealed), verify, read the status of and delete a partner environment's own APNs / APNs VoIP / FCM push credentials; scope-locked to that environment; the secret is never returned",
    },
    PermissionDefinition {
        permission: InternalPermission::PlatformOauthManage,
        name: "platform-oauth.manage",
        receiver: services::PLATFORM_ACCESS,
        grantable_to: &[services::DEVELOPER_PLATFORM],
        sensitive: false,
        description: "Manage the OAuth client profile of the developer's own application (redirect URIs, requested scopes, distribution, status), issue / rotate its client secret (returned once) and list its grants; never another tenant's application",
    },
    PermissionDefinition {
        permission: InternalPermission::PlatformOauthToken,
        name: "platform-oauth.token",
        receiver: services::PLATFORM_ACCESS,
        grantable_to: &[services::DEVELOPER_PLATFORM],
        sensitive: false,
        description: "OAuth token endpoint backend: exchange authorization codes and refresh tokens after client authentication, revoke and introspect app tokens",
    },
    PermissionDefinition {
        permission: InternalPermission::PlatformOauthAuthorize,
        name: "platform-oauth.authorize",
        receiver: services::PLATFORM_ACCESS,
        grantable_to: &[services::MEETING_SERVICE],
        sensitive: true,
        description: "Validate an OAuth authorization request and create the single-use code and grant for the account the Meeting Service authenticated (user or organization install), list and revoke an account's or organization's app grants",
    },
    PermissionDefinition {
        permission: InternalPermission::OrganizationAppsEvaluate,
        name: "organization-apps.evaluate",
        receiver: services::ORGANIZATIONS,
        grantable_to: &[services::MEETING_SERVICE],
        sensitive: false,
        description: "Evaluate an organization's app install policy for an account (membership, role tier, allow list); a decision only, no organization data",
    },
    PermissionDefinition {
        permission: InternalPermission::MeetingOauthUserinfoRead,
        name: "meeting-oauth-userinfo.read",
        receiver: services::MEETING_SERVICE,
        grantable_to: &[services::DEVELOPER_PLATFORM],
        sensitive: false,
        description: "Read the display name, avatar and (only with the profile:email grant) email of an account for the OAuth userinfo endpoint",
    },
    PermissionDefinition {
        permission: InternalPermission::AccountAdminister,
        name: "account.administer",
        receiver: services::MEETING_SERVICE,
        grantable_to: &[services::ADMIN_BRIDGE],
        sensitive: true,
        description: "Staff account administration from HQ (user search and detail, status, role, support email change, sessions, devices, MFA, duplicates, staff export / deletion under legal holds); requires X-CF-Operator, and X-CF-Approver (a different person) for R3 / R4 actions; admin bridge only",
    },
    PermissionDefinition {
        permission: InternalPermission::MeetingAdminister,
        name: "meeting.administer",
        receiver: services::MEETING_SERVICE,
        grantable_to: &[services::ADMIN_BRIDGE],
        sensitive: true,
        description: "Staff meeting administration from HQ (spaces and meetings across everyone, live meetings, participants, end meeting, archive / transfer, recordings, webinars, meeting audit and abuse reports); requires X-CF-Operator, and X-CF-Approver (a different person) for R3 / R4 actions; admin bridge only",
    },
    PermissionDefinition {
        permission: InternalPermission::MessagingFirstpartyAdminister,
        name: "messaging-firstparty.administer",
        receiver: services::MESSAGING,
        grantable_to: &[services::ADMIN_BRIDGE],
        sensitive: true,
        description: "Staff tools for CF Meet's own chats (reports, moderation, policy, legal holds, MANAGED-only exports, deletion requests, audit, off-switches, incidents, failed-message retries, key-transparency status); never PRIVATE_E2EE content; requires X-CF-Operator, and X-CF-Approver (a different person) for R3 / R4 actions; admin bridge only",
    },
    PermissionDefinition {
        permission: InternalPermission::CallingAdminister,
        name: "calling.administer",
        receiver: services::CALLING,
        grantable_to: &[services::ADMIN_BRIDGE],
        sensitive: true,
        description: "Staff call administration (search and history, blocks, limits, spend limits, routing and enterprise features, recordings / voicemail access, retention holds, incidents, webhook keys, staff audit); requires X-CF-Operator, and X-CF-Approver (a different person) for R3 / R4 actions; admin bridge only",
    },
    PermissionDefinition {
        permission: InternalPermission::CommunicationsAdminister,
        name: "communications.administer",
        receiver: services::COMMUNICATIONS,
        grantable_to: &[services::ADMIN_BRIDGE],
        sensitive: true,
        description: "Staff profile lookup by CF Meet ID, holds list and profile audit; requires X-CF-Operator, and X-CF-Approver (a different person) for R3 / R4 actions; admin bridge only",
    },
    PermissionDefinition {
        permission: InternalPermission::OrganizationOperatorRead,
        name: "organization.operator-read",
        receiver: services::ORGANIZATIONS,
        grantable_to: &[services::ADMIN_BRIDGE],
        sensitive: true,
        description: "Cross-organization operator reads (audit across organizations, members, teams and policies); requires X-CF-Operator; admin bridge only",
    },
    PermissionDefinition {
        permission: InternalPermission::PricingAdminister,
        name: "pricing.administer",
        receiver: services::DEVELOPER_PLATFORM,
        grantable_to: &[services::ADMIN_BRIDGE],
        sensitive: true,
        description: "Price books, versions, activations and market freezes; CF Meet user plans, plan assignments and overrides; requires X-CF-Operator, and X-CF-Approver (a different person) for R3 / R4 actions; admin bridge only",
    },
    PermissionDefinition {
        permission: InternalPermission::NotificationsAdminister,
        name: "notifications.administer",
        receiver: services::NOTIFICATIONS,
        grantable_to: &[services::ADMIN_BRIDGE],
        sensitive: true,
        description: "Staff notification routing changes per category and channel and push / email provider status; requires X-CF-Operator, and X-CF-Approver (a different person) for R3 / R4 actions; admin bridge only",
    },
    PermissionDefinition {
        permission: InternalPermission::HqBridgeEventsPublish,
        name: "hq-bridge-events.publish",
        receiver: services::ADMIN_BRIDGE,
        grantable_to: &[
            services::MEETING_SERVICE,
            services::MESSAGING,
            services::CALLING,
            services::COMMUNICATIONS,
            services::ORGANIZATIONS,
            services::DEVELOPER_PLATFORM,
            services::PLATFORM_ACCESS,
            services::NOTIFICATIONS,
        ],
        sensitive: false,
        description: "Post owner events to the admin bridge's private event listener (verification cases, abuse reports, partner workspaces, app reviews, incidents, price versions); ids, states and versions only, never personal content",
    },
    PermissionDefinition {
        permission: InternalPermission::DeveloperRequestLogIngest,
        name: "developer-request-log.ingest",
        receiver: services::DEVELOPER_PLATFORM,
        grantable_to: &[services::API_GATEWAY],
        sensitive: false,
        description: "Record the API Gateway's per-request log batches for the Partner Portal request log (route template, operation, status, latency, credential id, SDK header, error code; never a body, a raw path, a query string or an address); API Gateway only",
    },
];

/// Values that must never be used as an ordinary permission.
const WILDCARD_LIKE: &[&str] = &["*", "admin", "all", "root", "any", "superuser"];

impl InternalPermission {
    pub const ALL: &'static [InternalPermission] = &[
        InternalPermission::CommunicationsUserForward,
        InternalPermission::CommunicationsPolicyCheck,
        InternalPermission::CommunicationsAccountApply,
        InternalPermission::CommunicationsBlockApply,
        InternalPermission::CommunicationsBackfill,
        InternalPermission::CommunicationsAccountRead,
        InternalPermission::CallingCommunicationsRead,
        InternalPermission::MessagingCommunicationsRead,
        InternalPermission::CallingCommunicationsApply,
        InternalPermission::MessagingCommunicationsApply,
        InternalPermission::CallingCommunicationsLaunch,
        InternalPermission::CommunicationsEventsPublish,
        InternalPermission::CommunicationsObservabilityRead,
        InternalPermission::CommunicationsProfileSuspend,
        InternalPermission::MeetingCommunicationsRead,
        InternalPermission::MeetingCommunicationsCreate,
        InternalPermission::CommunicationsPreferencesRead,
        InternalPermission::CommunicationAuthorize,
        InternalPermission::CommunicationContextRead,
        InternalPermission::ProtectedContactResolveForExecution,
        InternalPermission::TelephonyLegOriginate,
        InternalPermission::TelephonyLegTerminate,
        InternalPermission::TelephonyLegHold,
        InternalPermission::TelephonyLegResume,
        InternalPermission::TelephonyBridgeManage,
        InternalPermission::TelephonyStatusRead,
        InternalPermission::OperationalCallbackDeliver,
        InternalPermission::CommunicationContextWrite,
        InternalPermission::RelaySessionRead,
        InternalPermission::RelaySessionWrite,
        InternalPermission::CommunicationAuthorityEnforce,
        InternalPermission::ProtectedContactGrantForExecution,
        InternalPermission::RelayNumberAssign,
        InternalPermission::RelayNumberResolveInbound,
        InternalPermission::ProtectedContactProtectInbound,
        InternalPermission::CallsTelephonyEventApply,
        InternalPermission::CallsTelephonyReconciliationApply,
        InternalPermission::CallsTelephonyInboundOffer,
        InternalPermission::TelephonyLegMedia,
        InternalPermission::CallsTelephonyEnterpriseOffer,
        InternalPermission::CallsTelephonyCaptureDeliver,
        InternalPermission::PlatformEventPublish,
        InternalPermission::PlatformCredentialAuthenticate,
        InternalPermission::PlatformPrincipalResolve,
        InternalPermission::PlatformPrincipalRegister,
        InternalPermission::PlatformIdentityRead,
        InternalPermission::PlatformIdentityAdminister,
        InternalPermission::NumberResourceRead,
        InternalPermission::NumberRouteAcknowledge,
        InternalPermission::NumberRouteResolve,
        InternalPermission::NumberCallerIdentityAuthorize,
        InternalPermission::NumberSmsSenderAuthorize,
        InternalPermission::NumberGrantVerify,
        InternalPermission::NumberSmsRouteResolve,
        InternalPermission::NumberUsageReport,
        InternalPermission::NumberRiskReport,
        InternalPermission::NumberRelayLease,
        InternalPermission::PlatformPrincipalEnsure,
        InternalPermission::MessagingApplicationDelegate,
        InternalPermission::MessagingMeetingSync,
        InternalPermission::MessagingOrganizationGovern,
        InternalPermission::MessagingContextAuthorityApply,
        InternalPermission::MessagingSmsBridgeDeliver,
        InternalPermission::SmsBridgeSubmit,
        InternalPermission::DeveloperRequestForward,
        InternalPermission::PlatformIdentityDelegate,
        InternalPermission::CallingRequestForward,
        InternalPermission::MessagingRequestForward,
        InternalPermission::NumberingRequestForward,
        InternalPermission::SmsRequestForward,
        InternalPermission::MeetingRequestForward,
        InternalPermission::UserSessionVerify,
        InternalPermission::DeveloperEntitlementRead,
        InternalPermission::DeveloperUsageRecord,
        InternalPermission::DeveloperEventPublish,
        InternalPermission::WebhookMigrationExport,
        InternalPermission::WebhookMigrationImport,
        InternalPermission::DeveloperPlatformAdminister,
        InternalPermission::SecurityScanSubmit,
        InternalPermission::OrganizationRead,
        InternalPermission::OrganizationWrite,
        InternalPermission::OrganizationActForUser,
        InternalPermission::OrganizationAdminister,
        InternalPermission::OrganizationMigrate,
        InternalPermission::PlatformIdentityProvisionFirstParty,
        InternalPermission::PlatformIdentityBindOrganizationServices,
        InternalPermission::CallingRequestActForOrganization,
        InternalPermission::CallingOrganizationMemberAct,
        InternalPermission::CallingOrganizationMemberOffboard,
        InternalPermission::CallingAccountPrivacy,
        InternalPermission::MeetingOrganizationEventsApply,
        InternalPermission::NotificationsEventPublish,
        InternalPermission::NotificationsUserForward,
        InternalPermission::NotificationsCallPushDispatch,
        InternalPermission::NotificationsPushRegistrationSync,
        InternalPermission::NotificationsObservabilityRead,
        InternalPermission::NotificationsOperationsReplay,
        InternalPermission::NotificationsOperationsReroute,
        InternalPermission::AccountContactsRead,
        InternalPermission::MeetingNotificationRecipientsRead,
        InternalPermission::MessagingWakeupsAuthorize,
        InternalPermission::CommunicationsRestrictionsRead,
        InternalPermission::OrganizationInvitationsRead,
        InternalPermission::AccountRouteLeaseClaim,
        InternalPermission::CallingAbuseReportsReview,
        InternalPermission::CommunicationsPreferencesExport,
        InternalPermission::PlatformEndUsersDelegate,
        InternalPermission::PlatformUserTokenVerify,
        InternalPermission::PlatformEnvironmentOriginsRead,
        InternalPermission::PlatformPrincipalEnsureMeetingPlatform,
        InternalPermission::MessagingMeetingSyncPlatform,
        InternalPermission::NotificationsPushProviderManage,
        InternalPermission::PlatformOauthManage,
        InternalPermission::PlatformOauthToken,
        InternalPermission::PlatformOauthAuthorize,
        InternalPermission::OrganizationAppsEvaluate,
        InternalPermission::MeetingOauthUserinfoRead,
        InternalPermission::AccountAdminister,
        InternalPermission::MeetingAdminister,
        InternalPermission::MessagingFirstpartyAdminister,
        InternalPermission::CallingAdminister,
        InternalPermission::CommunicationsAdminister,
        InternalPermission::OrganizationOperatorRead,
        InternalPermission::PricingAdminister,
        InternalPermission::NotificationsAdminister,
        InternalPermission::HqBridgeEventsPublish,
        InternalPermission::DeveloperRequestLogIngest,
    ];

    pub fn definition(&self) -> &'static PermissionDefinition {
        REGISTRY
            .iter()
            .find(|d| d.permission == *self)
            .expect("every permission has a registry entry")
    }

    pub fn as_str(&self) -> &'static str {
        self.definition().name
    }

    pub fn parse(value: &str) -> Option<Self> {
        REGISTRY
            .iter()
            .find(|d| d.name == value)
            .map(|d| d.permission)
    }

    /// Whether `value` looks like a wildcard / super-permission.
    pub fn is_wildcard_like(value: &str) -> bool {
        let lower = value.trim().to_ascii_lowercase();
        value.contains('*')
            || WILDCARD_LIKE.contains(&lower.as_str())
            || lower
                .split(['.', ':', '-'])
                .any(|part| WILDCARD_LIKE.contains(&part))
    }
}

impl fmt::Display for InternalPermission {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Permissions granted to an authenticated caller by the receiver's policy.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PermissionSet(BTreeSet<InternalPermission>);

impl PermissionSet {
    pub(crate) fn new(permissions: BTreeSet<InternalPermission>) -> Self {
        Self(permissions)
    }

    pub fn contains(&self, permission: InternalPermission) -> bool {
        self.0.contains(&permission)
    }

    pub fn iter(&self) -> impl Iterator<Item = &InternalPermission> {
        self.0.iter()
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn names(&self) -> Vec<&'static str> {
        self.0.iter().map(InternalPermission::as_str).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_is_complete_and_consistent() {
        assert_eq!(REGISTRY.len(), InternalPermission::ALL.len());
        for p in InternalPermission::ALL {
            let d = p.definition();
            assert_eq!(InternalPermission::parse(d.name), Some(*p));
            assert_eq!(serde_json::to_value(p).unwrap(), d.name);
            assert!(
                !d.grantable_to.contains(&d.receiver),
                "{} grantable to its own receiver",
                d.name
            );
            assert!(!InternalPermission::is_wildcard_like(d.name));
            let (resource, action) = d.name.split_once('.').unwrap();
            for part in [resource, action] {
                assert!(part
                    .split('-')
                    .all(|w| !w.is_empty() && w.bytes().all(|b| b.is_ascii_lowercase())));
            }
        }
    }

    #[test]
    fn protected_contact_resolution_is_telephony_only() {
        let d = InternalPermission::ProtectedContactResolveForExecution.definition();
        assert_eq!(d.receiver, services::PRIVACY_RELAY);
        assert_eq!(d.grantable_to, &[services::TELEPHONY]);
        assert!(d.sensitive);
        // No sensitive permission is ever grantable to Calling.
        for d in REGISTRY.iter().filter(|d| d.sensitive) {
            assert!(!d.grantable_to.contains(&services::CALLING), "{}", d.name);
        }
    }

    #[test]
    fn communication_authority_flows_are_least_privilege() {
        use InternalPermission::*;
        // Calling -> Privacy Relay: the platform ingress proxy and call authorization.
        for p in [
            CommunicationAuthorize,
            CommunicationContextWrite,
            RelaySessionRead,
            RelaySessionWrite,
        ] {
            let d = p.definition();
            assert_eq!(d.receiver, services::PRIVACY_RELAY, "{}", d.name);
            assert_eq!(d.grantable_to, &[services::CALLING], "{}", d.name);
        }
        // Inbound relay resolution and inbound caller protection: Telephony only.
        for p in [RelayNumberResolveInbound, ProtectedContactProtectInbound] {
            let d = p.definition();
            assert_eq!(
                (d.receiver, d.grantable_to, d.sensitive),
                (services::PRIVACY_RELAY, &[services::TELEPHONY][..], true)
            );
        }
        // Calling may REQUEST a Contact Resolution Grant but never resolve plaintext.
        let d = ProtectedContactGrantForExecution.definition();
        assert_eq!(
            (d.receiver, d.grantable_to),
            (services::PRIVACY_RELAY, &[services::CALLING][..])
        );
        assert!(!d.sensitive);
        // Privacy Relay -> Calling: restrictive enforcement only.
        let d = CommunicationAuthorityEnforce.definition();
        assert_eq!(d.receiver, services::CALLING);
        assert_eq!(d.grantable_to, &[services::PRIVACY_RELAY]);
        assert!(!d.sensitive);
    }

    #[test]
    fn telephony_flows_are_least_privilege() {
        use InternalPermission::*;
        // Calling -> Telephony: commands and status, Calling only.
        for p in [
            TelephonyLegOriginate,
            TelephonyLegTerminate,
            TelephonyLegHold,
            TelephonyLegResume,
            TelephonyBridgeManage,
            TelephonyStatusRead,
        ] {
            let d = p.definition();
            assert_eq!(
                (d.receiver, d.grantable_to),
                (services::TELEPHONY, &[services::CALLING][..]),
                "{}",
                d.name
            );
        }
        // Telephony -> Calling: normalized facts only, Telephony only.
        for p in [
            CallsTelephonyEventApply,
            CallsTelephonyReconciliationApply,
            CallsTelephonyInboundOffer,
        ] {
            let d = p.definition();
            assert_eq!(
                (d.receiver, d.grantable_to),
                (services::CALLING, &[services::TELEPHONY][..]),
                "{}",
                d.name
            );
        }
    }

    #[test]
    fn platform_access_flows_are_least_privilege() {
        use InternalPermission::*;
        for p in [
            PlatformCredentialAuthenticate,
            PlatformPrincipalResolve,
            PlatformPrincipalRegister,
            PlatformIdentityRead,
            PlatformIdentityAdminister,
        ] {
            assert_eq!(p.definition().receiver, services::PLATFORM_ACCESS);
        }
        // Identity administration is operator tooling only (the operator console and,
        // ADR 0068, the HQ admin bridge acting for a named staff member), never a
        // product service.
        let d = PlatformIdentityAdminister.definition();
        assert_eq!(
            d.grantable_to,
            &[services::OPERATOR_CONSOLE, services::ADMIN_BRIDGE]
        );
        assert!(d.sensitive);
        // Principal registration (public parties, tombstones) is Calling's only.
        assert_eq!(
            PlatformPrincipalRegister.definition().grantable_to,
            &[services::CALLING]
        );
        // Numbering reads; it never administers identity.
        let d = NumberResourceRead.definition();
        assert_eq!(d.receiver, services::NUMBERING);
        assert!(!d.grantable_to.contains(&services::NUMBERING));
    }

    #[test]
    fn sms_gateway_flows_are_least_privilege() {
        use InternalPermission::*;
        // The SMS destination resolver is the SMS Gateway's alone; the voice resolver is
        // Telephony's alone (no family is resolved through the other's permission).
        let d = NumberSmsRouteResolve.definition();
        assert_eq!(
            (d.receiver, d.grantable_to, d.sensitive),
            (services::NUMBERING, &[services::SMS_GATEWAY][..], true)
        );
        assert_eq!(
            NumberRouteResolve.definition().grantable_to,
            &[services::TELEPHONY]
        );
        // Sender grants: the SMS Gateway only; caller identity never.
        assert_eq!(
            NumberSmsSenderAuthorize.definition().grantable_to,
            &[services::SMS_GATEWAY]
        );
        assert!(!NumberCallerIdentityAuthorize
            .definition()
            .grantable_to
            .contains(&services::SMS_GATEWAY));
        // Customer authentication, principal resolution, number reads (route readiness)
        // and webhook publication — nothing administrative.
        for p in [
            PlatformCredentialAuthenticate,
            PlatformPrincipalResolve,
            NumberResourceRead,
            PlatformEventPublish,
        ] {
            assert!(p.definition().grantable_to.contains(&services::SMS_GATEWAY));
        }
        let receiving: Vec<&str> = REGISTRY
            .iter()
            .filter(|d| d.receiver == services::SMS_GATEWAY)
            .map(|d| d.name)
            .collect();
        assert_eq!(
            receiving,
            ["sms-bridge.submit", "sms-request.forward"],
            "only Messaging's SMS Bridge submissions and the API Gateway's authenticated customer requests are received by the SMS Gateway"
        );
        assert_eq!(
            SmsRequestForward.definition().grantable_to,
            &[services::API_GATEWAY]
        );
        assert_eq!(
            SmsBridgeSubmit.definition().grantable_to,
            &[services::MESSAGING]
        );
    }

    #[test]
    fn messaging_flows_are_least_privilege() {
        // Part V H: exactly four narrow internal operations reach Messaging, each from
        // the one peer that owns the corresponding authority, and Messaging holds nothing
        // beyond what the registry lists for it explicitly (never a sensitive grant).
        let receiving: Vec<_> = REGISTRY
            .iter()
            .filter(|d| d.receiver == services::MESSAGING)
            .map(|d| (d.name, d.grantable_to))
            .collect();
        assert_eq!(
            receiving,
            [
                (
                    "messaging-communications.read",
                    &[services::COMMUNICATIONS][..]
                ),
                (
                    "messaging-communications.apply",
                    &[services::COMMUNICATIONS][..]
                ),
                (
                    "messaging-application.delegate",
                    &[services::MEETING_SERVICE][..]
                ),
                ("messaging-meeting.sync", &[services::MEETING_SERVICE][..]),
                (
                    "messaging-organization.govern",
                    &[services::MEETING_SERVICE][..]
                ),
                (
                    "messaging-context-authority.apply",
                    &[services::PRIVACY_RELAY][..]
                ),
                ("messaging-sms-bridge.deliver", &[services::SMS_GATEWAY][..]),
                ("messaging-request.forward", &[services::API_GATEWAY][..]),
                // Notification Service X3 (metadata-only wake-up authorization).
                (
                    "messaging-wakeups.authorize",
                    &[services::NOTIFICATIONS][..]
                ),
                // ADR 0062: partner meeting chat in the partner environment's scope.
                (
                    "messaging-meeting.sync-platform",
                    &[services::MEETING_SERVICE][..]
                ),
                // ADR 0068: HQ staff tools for first-party chats (admin bridge only).
                (
                    "messaging-firstparty.administer",
                    &[services::ADMIN_BRIDGE][..]
                ),
            ]
        );
        // Native account bootstrap remains owned by Account; Hub backfill reuses its bindings.
        assert_eq!(
            InternalPermission::PlatformPrincipalEnsure
                .definition()
                .grantable_to,
            &[services::MEETING_SERVICE]
        );
        let granted: Vec<_> = REGISTRY
            .iter()
            .filter(|d| d.grantable_to.contains(&services::MESSAGING))
            .map(|d| d.name)
            .collect();
        assert_eq!(
            granted, MESSAGING_GRANTS,
            "Messaging's grantable permissions"
        );
        for d in REGISTRY.iter().filter(|d| d.sensitive) {
            assert!(!d.grantable_to.contains(&services::MESSAGING), "{}", d.name);
        }
    }

    /// Every permission Messaging may ever be granted (registry order).
    /// Part V B: credential verification, principal resolution in the signed delegated
    /// scope, and identity reads (change feed for bounded authorization caching). Part V
    /// H: reading the communication context it is bound to (reconciliation), publishing
    /// committed events for customer webhooks and submitting MANAGED SMS Bridge copies.
    /// Never principal registration or identity administration.
    const MESSAGING_GRANTS: &[&str] = &[
        "communications-policy.check",
        "communications-block.apply",
        "communications-events.publish",
        "communication-context.read",
        "platform-event.publish",
        "platform-credential.authenticate",
        "platform-principal.resolve",
        "platform-identity.read",
        "sms-bridge.submit",
        // ADR 0068 A6: the effective CF Meet plan limits of a holder.
        "developer-entitlement.read",
        "developer-event.publish",
        "security-scan.submit",
        "organization.read",
        // Notification Service I1: message wake-up and member-invited publications.
        "notifications-event.publish",
        // Notification Service I13 (N9): the push-registration facade and D-1b copy.
        "notifications-push-registration.sync",
        // ADR 0062: partner user tokens and allowed websites.
        "platform-user-token.verify",
        "platform-environment-origins.read",
        // ADR 0068: owner events to the HQ admin bridge (ids and states only).
        "hq-bridge-events.publish",
    ];

    #[test]
    fn security_scan_gateway_receives_only_submissions_from_messaging() {
        let receiving: Vec<_> = REGISTRY
            .iter()
            .filter(|d| d.receiver == services::SECURITY_SCAN)
            .map(|d| (d.name, d.grantable_to, d.sensitive))
            .collect();
        assert_eq!(
            receiving,
            [("security-scan.submit", &[services::MESSAGING][..], false)],
            "the scan gateway receives exactly one non-sensitive operation"
        );
        assert!(
            REGISTRY
                .iter()
                .all(|d| !d.grantable_to.contains(&services::SECURITY_SCAN)),
            "the scan gateway calls no CF Meet service"
        );
    }

    #[test]
    fn part_vi_developer_platform_and_gateway_flows_are_least_privilege() {
        let granted = |service: &str| -> Vec<&str> {
            REGISTRY
                .iter()
                .filter(|d| d.grantable_to.contains(&service))
                .map(|d| d.name)
                .collect()
        };
        let received = |service: &str| -> Vec<&str> {
            REGISTRY
                .iter()
                .filter(|d| d.receiver == service)
                .map(|d| d.name)
                .collect()
        };
        // The gateway authenticates customers through Platform Access and forwards to the
        // owning customer services and the Developer Platform; it receives nothing
        // (customer ingress only, no internal API).
        assert_eq!(
            granted(services::API_GATEWAY),
            [
                "platform-credential.authenticate",
                "developer-request.forward",
                "calling-request.forward",
                "messaging-request.forward",
                "numbering-request.forward",
                "sms-request.forward",
                "meeting-request.forward",
                "developer-entitlement.read",
                "developer-usage.record",
                "platform-user-token.verify",
                "platform-environment-origins.read",
                // ADR 0075: request-log batches for the Partner Portal.
                "developer-request-log.ingest",
            ]
        );
        assert!(received(services::API_GATEWAY).is_empty());
        // The Developer Platform reads identity and delegates the canonical workspace
        // hierarchy; it never administers, registers principals or authenticates
        // credentials (Platform Access stays the only authority).
        assert_eq!(
            granted(services::DEVELOPER_PLATFORM),
            [
                "platform-identity.read",
                "platform-identity.delegate",
                "user-session.verify",
                "webhook-migration.export",
                "webhook-migration.import",
                // Notification Service I1: developer notices from its own outbox.
                "notifications-event.publish",
                // ADR 0062 / 0063: the partner Users API and partner push credentials.
                "platform-end-users.delegate",
                "notifications-push-provider.manage",
                // ADR 0064: CF Meet Apps (OAuth client profile, token endpoint, userinfo).
                "platform-oauth.manage",
                "platform-oauth.token",
                "meeting-oauth-userinfo.read",
                // ADR 0068: owner events to the HQ admin bridge.
                "hq-bridge-events.publish",
            ]
        );
        assert_eq!(
            received(services::DEVELOPER_PLATFORM),
            [
                "developer-request.forward",
                "developer-entitlement.read",
                "developer-usage.record",
                "developer-event.publish",
                "developer-platform.administer",
                // ADR 0068: HQ pricing and plans (admin bridge only).
                "pricing.administer",
                // ADR 0075: the API Gateway's request-log batches.
                "developer-request-log.ingest",
            ]
        );
        assert_eq!(
            InternalPermission::DeveloperPlatformAdminister
                .definition()
                .grantable_to,
            &[services::OPERATOR_CONSOLE, services::ADMIN_BRIDGE]
        );
        for d in REGISTRY.iter().filter(|d| d.sensitive) {
            for s in [services::API_GATEWAY, services::DEVELOPER_PLATFORM] {
                assert!(!d.grantable_to.contains(&s), "{} -> {s}", d.name);
            }
        }
        // Telephony, Platform Access administration and operator tooling are never
        // reachable from the customer ingress.
        for d in REGISTRY
            .iter()
            .filter(|d| d.grantable_to.contains(&services::API_GATEWAY))
        {
            assert_ne!(d.receiver, services::TELEPHONY, "{}", d.name);
            assert_ne!(d.permission, InternalPermission::PlatformIdentityAdminister);
        }
    }

    #[test]
    fn meeting_service_platform_flows_are_least_privilege() {
        use InternalPermission::*;
        // Part VI §51: only the API Gateway forwards authenticated customer meetings
        // requests; the Meeting Service re-verifies the credential with Platform Access
        // and publishes its own environment-scoped events to the Developer Platform.
        let d = MeetingRequestForward.definition();
        assert_eq!(
            (d.receiver, d.grantable_to, d.sensitive),
            (
                services::MEETING_SERVICE,
                &[services::API_GATEWAY][..],
                false
            )
        );
        for p in [PlatformCredentialAuthenticate, DeveloperEventPublish] {
            assert!(
                p.definition()
                    .grantable_to
                    .contains(&services::MEETING_SERVICE),
                "{}",
                p.as_str()
            );
        }
        let received: Vec<&str> = REGISTRY
            .iter()
            .filter(|d| d.receiver == services::MEETING_SERVICE)
            .map(|d| d.name)
            .collect();
        assert_eq!(
            received,
            [
                "communications-account.read",
                "meeting-communications.read",
                "meeting-communications.create",
                "meeting-request.forward",
                "user-session.verify",
                // Organization event delivery (Organizations only).
                "meeting-organization-events.apply",
                // Notification Service owner APIs X1, X2 and X6/X7 (granted to
                // cfmeet.notifications only).
                "account-contacts.read",
                "meeting-notification-recipients.read",
                "account-route-lease.claim",
                // ADR 0064: OAuth userinfo for the Developer Console.
                "meeting-oauth-userinfo.read",
                // ADR 0068: HQ staff account and meeting administration (admin bridge
                // only).
                "account.administer",
                "meeting.administer",
            ]
        );
        // The only sensitive grants the Meeting Service may hold are the Organizations
        // relay permissions (ADR 0056 §3: it is the account authority that authenticates
        // the acting human, relays platform-admin facades and exports the legacy rows).
        let sensitive: Vec<&str> = REGISTRY
            .iter()
            .filter(|d| d.sensitive && d.grantable_to.contains(&services::MEETING_SERVICE))
            .map(|d| d.name)
            .collect();
        assert_eq!(
            sensitive,
            [
                "organization.act-for-user",
                "organization.administer",
                "organization.migrate",
                "calling-request.act-for-organization",
                "calling-organization-member.act",
                "platform-principal.ensure-meeting-platform",
                "platform-oauth.authorize"
            ]
        );
        for d in REGISTRY
            .iter()
            .filter(|d| d.sensitive && d.grantable_to.contains(&services::MEETING_SERVICE))
        {
            let expected = if matches!(
                d.permission,
                CallingRequestActForOrganization | CallingOrganizationMemberAct
            ) {
                services::CALLING
            } else if d.permission == PlatformPrincipalEnsureMeetingPlatform
                || d.permission == PlatformOauthAuthorize
            {
                // ADR 0062: partner meeting chat's fixed system principal.
                services::PLATFORM_ACCESS
            } else {
                services::ORGANIZATIONS
            };
            assert_eq!(d.receiver, expected, "{}", d.name);
        }
        // Identity administration and delegation stay out of reach.
        for p in [PlatformIdentityAdminister, PlatformIdentityDelegate] {
            assert!(!p
                .definition()
                .grantable_to
                .contains(&services::MEETING_SERVICE));
        }
    }

    #[test]
    fn organizations_flows_are_least_privilege() {
        let receiving: Vec<_> = REGISTRY
            .iter()
            .filter(|d| d.receiver == services::ORGANIZATIONS)
            .map(|d| (d.name, d.grantable_to, d.sensitive))
            .collect();
        assert_eq!(
            receiving,
            [
                (
                    "organization.read",
                    &[
                        services::MEETING_SERVICE,
                        services::CALLING,
                        services::MESSAGING,
                        services::COMMUNICATIONS
                    ][..],
                    false
                ),
                (
                    "organization.write",
                    &[services::MEETING_SERVICE][..],
                    false
                ),
                (
                    "organization.act-for-user",
                    &[services::MEETING_SERVICE][..],
                    true
                ),
                (
                    "organization.administer",
                    &[
                        services::OPERATOR_CONSOLE,
                        services::MEETING_SERVICE,
                        services::ADMIN_BRIDGE
                    ][..],
                    true
                ),
                (
                    "organization.migrate",
                    &[services::OPERATOR_CONSOLE, services::MEETING_SERVICE][..],
                    true
                ),
                // Notification Service X5 (D-5): invitee account ref, never the email.
                (
                    "organization-invitations.read",
                    &[services::NOTIFICATIONS][..],
                    false
                ),
                // ADR 0064: app install policy decision for the Meeting Service.
                (
                    "organization-apps.evaluate",
                    &[services::MEETING_SERVICE][..],
                    false
                ),
                // ADR 0068: cross-organization operator reads (admin bridge only).
                (
                    "organization.operator-read",
                    &[services::ADMIN_BRIDGE][..],
                    true
                ),
            ]
        );
        // Section 7 (ADR 0058): Organizations calls Platform Access only to provision /
        // verify / suspend the FIRST_PARTY scope of its organizations; final closure: it
        // delivers its outbox events to the Meeting Service (non-sensitive, ids only).
        let granted: Vec<_> = REGISTRY
            .iter()
            .filter(|d| d.grantable_to.contains(&services::ORGANIZATIONS))
            .map(|d| (d.name, d.receiver, d.grantable_to, d.sensitive))
            .collect();
        assert_eq!(
            granted,
            [
                (
                    "platform-identity.provision-first-party",
                    services::PLATFORM_ACCESS,
                    &[services::ORGANIZATIONS][..],
                    true
                ),
                (
                    "platform-identity.bind-organization-services",
                    services::PLATFORM_ACCESS,
                    &[services::ORGANIZATIONS][..],
                    true
                ),
                (
                    "meeting-organization-events.apply",
                    services::MEETING_SERVICE,
                    &[services::ORGANIZATIONS][..],
                    false
                ),
                // Notification Service I1: invitation / membership notices (ids only).
                (
                    "notifications-event.publish",
                    services::NOTIFICATIONS,
                    &[
                        services::MEETING_SERVICE,
                        services::ORGANIZATIONS,
                        services::COMMUNICATIONS,
                        services::CALLING,
                        services::MESSAGING,
                        services::DEVELOPER_PLATFORM
                    ][..],
                    false
                ),
                // ADR 0068: owner events to the HQ admin bridge (ids and states only).
                (
                    "hq-bridge-events.publish",
                    services::ADMIN_BRIDGE,
                    &[
                        services::MEETING_SERVICE,
                        services::MESSAGING,
                        services::CALLING,
                        services::COMMUNICATIONS,
                        services::ORGANIZATIONS,
                        services::DEVELOPER_PLATFORM,
                        services::PLATFORM_ACCESS,
                        services::NOTIFICATIONS
                    ][..],
                    false
                )
            ]
        );
        // The EXTERNAL workspace delegation stays the Developer Platform's only.
        assert_eq!(
            InternalPermission::PlatformIdentityDelegate
                .definition()
                .grantable_to,
            &[services::DEVELOPER_PLATFORM]
        );
    }

    #[test]
    fn organization_events_are_delivered_by_organizations_only() {
        let d = InternalPermission::MeetingOrganizationEventsApply.definition();
        assert_eq!(
            (d.name, d.receiver, d.grantable_to, d.sensitive),
            (
                "meeting-organization-events.apply",
                services::MEETING_SERVICE,
                &[services::ORGANIZATIONS][..],
                false
            )
        );
    }

    #[test]
    fn organization_calling_forwarding_is_meeting_service_only() {
        // Blueprint Section 12 follow-up (CAL-007): only the Meeting Service, which
        // authenticated the human and checked the Organizations capability, may forward a
        // first-party organization request to Calling; never the API Gateway.
        let d = InternalPermission::CallingRequestActForOrganization.definition();
        assert_eq!(
            (d.name, d.receiver, d.grantable_to, d.sensitive),
            (
                "calling-request.act-for-organization",
                services::CALLING,
                &[services::MEETING_SERVICE][..],
                true
            )
        );
        assert_eq!(
            InternalPermission::CallingRequestForward
                .definition()
                .grantable_to,
            &[services::API_GATEWAY]
        );
        // Gap audit G3: the member's own calling presence and the offboarding of their
        // extensions, both Meeting Service only.
        for (p, name, sensitive) in [
            (
                InternalPermission::CallingOrganizationMemberAct,
                "calling-organization-member.act",
                true,
            ),
            (
                InternalPermission::CallingOrganizationMemberOffboard,
                "calling-organization-member.offboard",
                false,
            ),
            (
                InternalPermission::CallingAccountPrivacy,
                "calling-account.privacy",
                false,
            ),
        ] {
            let d = p.definition();
            assert_eq!(
                (d.name, d.receiver, d.grantable_to, d.sensitive),
                (
                    name,
                    services::CALLING,
                    &[services::MEETING_SERVICE][..],
                    sensitive
                )
            );
        }
    }

    #[test]
    fn notification_service_flows_are_least_privilege() {
        use InternalPermission::*;
        let granted = |service: &str| -> Vec<&str> {
            REGISTRY
                .iter()
                .filter(|d| d.grantable_to.contains(&service))
                .map(|d| d.name)
                .collect()
        };
        let received = |service: &str| -> Vec<&str> {
            REGISTRY
                .iter()
                .filter(|d| d.receiver == service)
                .map(|d| d.name)
                .collect()
        };
        // Received by the Notification Service (Document 4 §3.3).
        assert_eq!(
            received(services::NOTIFICATIONS),
            [
                "notifications-event.publish",
                "notifications-user.forward",
                "notifications-call-push.dispatch",
                "notifications-push-registration.sync",
                "notifications-observability.read",
                "notifications-operations.replay",
                "notifications-operations.reroute",
                // ADR 0063: partner push provider credentials (Developer Console only).
                "notifications-push-provider.manage",
                // ADR 0068: HQ staff routing and provider status (admin bridge only).
                "notifications.administer",
            ]
        );
        // Granted to the Notification Service: the owner read / fencing APIs X1–X7 only.
        assert_eq!(
            granted(services::NOTIFICATIONS),
            [
                "account-contacts.read",
                "meeting-notification-recipients.read",
                "messaging-wakeups.authorize",
                "communications-restrictions.read",
                "organization-invitations.read",
                "account-route-lease.claim",
                "communications-preferences.export",
                // ADR 0068: owner events to the HQ admin bridge.
                "hq-bridge-events.publish",
            ]
        );
        // Producers that publish events: exactly the six producer services, never the
        // customer ingress, operator tooling, Telephony or Privacy Relay.
        assert_eq!(
            NotificationsEventPublish.definition().grantable_to,
            &[
                services::MEETING_SERVICE,
                services::ORGANIZATIONS,
                services::COMMUNICATIONS,
                services::CALLING,
                services::MESSAGING,
                services::DEVELOPER_PLATFORM,
            ]
        );
        // The Meeting relay (U1–U9) and the Hub preference facade (U6 / U7 only, enforced
        // by the receiver; roadmap N10).
        assert_eq!(
            NotificationsUserForward.definition().grantable_to,
            &[services::MEETING_SERVICE, services::COMMUNICATIONS]
        );
        assert_eq!(
            NotificationsCallPushDispatch.definition().grantable_to,
            &[services::CALLING]
        );
        // The push-registration facade (N9, D-1b): Messaging only. Not "sensitive" (no
        // sensitive permission is grantable to Messaging); handles are sealed at rest.
        let sync = NotificationsPushRegistrationSync.definition();
        assert_eq!(sync.grantable_to, &[services::MESSAGING]);
        assert!(!sync.sensitive);
        // Operator operations: operator tooling only (the operator console and, ADR 0068,
        // the HQ admin bridge); replay and reroute are sensitive.
        for (p, sensitive) in [
            (NotificationsObservabilityRead, false),
            (NotificationsOperationsReplay, true),
            (NotificationsOperationsReroute, true),
        ] {
            let d = p.definition();
            assert_eq!(
                d.grantable_to,
                &[services::OPERATOR_CONSOLE, services::ADMIN_BRIDGE],
                "{}",
                d.name
            );
            assert_eq!(d.sensitive, sensitive, "{}", d.name);
        }
        // P6: API request accounting by the gateway and by Calling (direct routes) only.
        assert_eq!(
            DeveloperUsageRecord.definition().grantable_to,
            &[services::API_GATEWAY, services::CALLING]
        );
        // Calling abuse-report review: received by Calling, operator tooling only.
        let review = CallingAbuseReportsReview.definition();
        assert_eq!(review.receiver, services::CALLING);
        assert_eq!(
            review.grantable_to,
            &[services::OPERATOR_CONSOLE, services::ADMIN_BRIDGE]
        );
        assert!(review.sensitive);
        // Owner APIs: each received by its authority, grantable to the service ONLY.
        // Addresses (X1, X2) are sensitive; X5 never returns the email (not sensitive).
        for (p, receiver, sensitive) in [
            (AccountContactsRead, services::MEETING_SERVICE, true),
            (
                MeetingNotificationRecipientsRead,
                services::MEETING_SERVICE,
                true,
            ),
            (MessagingWakeupsAuthorize, services::MESSAGING, false),
            (
                CommunicationsRestrictionsRead,
                services::COMMUNICATIONS,
                false,
            ),
            (OrganizationInvitationsRead, services::ORGANIZATIONS, false),
            (AccountRouteLeaseClaim, services::MEETING_SERVICE, false),
            // N10 copy + catch-up: preference values and contact pairs are protected.
            (
                CommunicationsPreferencesExport,
                services::COMMUNICATIONS,
                true,
            ),
        ] {
            let d = p.definition();
            assert_eq!(
                (d.receiver, d.grantable_to, d.sensitive),
                (receiver, &[services::NOTIFICATIONS][..], sensitive),
                "{}",
                d.name
            );
        }
        // No other permission is grantable to the Notification Service, and none of its
        // permissions reaches the customer ingress.
        for d in REGISTRY {
            if d.receiver == services::NOTIFICATIONS {
                assert!(
                    !d.grantable_to.contains(&services::API_GATEWAY),
                    "{}",
                    d.name
                );
            }
        }
    }

    #[test]
    fn admin_bridge_flows_are_least_privilege() {
        use InternalPermission::*;
        // ADR 0068: the HQ admin bridge receives only owner events, ids and states only.
        let received: Vec<_> = REGISTRY
            .iter()
            .filter(|d| d.receiver == services::ADMIN_BRIDGE)
            .map(|d| (d.permission, d.sensitive))
            .collect();
        assert_eq!(received, [(HqBridgeEventsPublish, false)]);
        // The new operator permissions: one receiver each, the bridge ONLY, sensitive.
        let exclusive = [
            (AccountAdminister, services::MEETING_SERVICE),
            (MeetingAdminister, services::MEETING_SERVICE),
            (MessagingFirstpartyAdminister, services::MESSAGING),
            (CallingAdminister, services::CALLING),
            (CommunicationsAdminister, services::COMMUNICATIONS),
            (OrganizationOperatorRead, services::ORGANIZATIONS),
            (PricingAdminister, services::DEVELOPER_PLATFORM),
            (NotificationsAdminister, services::NOTIFICATIONS),
        ];
        for (p, receiver) in exclusive {
            let d = p.definition();
            assert_eq!(
                (d.receiver, d.grantable_to, d.sensitive),
                (receiver, &[services::ADMIN_BRIDGE][..], true),
                "{}",
                d.name
            );
            assert!(d.description.contains("X-CF-Operator"), "{}", d.name);
        }
        // Existing operator permissions the bridge may additionally hold (the operator
        // console keeps them for emergencies).
        let shared = [
            CallingAbuseReportsReview,
            CommunicationsProfileSuspend,
            OrganizationAdminister,
            DeveloperPlatformAdminister,
            PlatformIdentityAdminister,
            NotificationsObservabilityRead,
            NotificationsOperationsReplay,
            NotificationsOperationsReroute,
        ];
        for p in shared {
            let g = p.definition().grantable_to;
            assert!(g.contains(&services::ADMIN_BRIDGE), "{p}");
            assert!(g.contains(&services::OPERATOR_CONSOLE), "{p}");
        }
        // Nothing else is grantable to the bridge: no forwarding, no delegation, no
        // content, no credential or key material path.
        let granted: Vec<_> = REGISTRY
            .iter()
            .filter(|d| d.grantable_to.contains(&services::ADMIN_BRIDGE))
            .map(|d| d.permission)
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect();
        let mut expected: Vec<_> = exclusive
            .iter()
            .map(|(p, _)| *p)
            .chain(shared)
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect();
        expected.sort();
        assert_eq!(granted, expected);
        // No product service other than the bridge may hold an exclusive bridge permission,
        // and the customer ingress never reaches anything the bridge holds.
        for d in REGISTRY
            .iter()
            .filter(|d| d.grantable_to.contains(&services::ADMIN_BRIDGE))
        {
            assert!(
                !d.grantable_to.contains(&services::API_GATEWAY),
                "{}",
                d.name
            );
        }
        // Owner events come from owners only, never the ingress or operator tooling.
        let publishers = HqBridgeEventsPublish.definition().grantable_to;
        for s in [
            services::API_GATEWAY,
            services::OPERATOR_CONSOLE,
            services::ADMIN_BRIDGE,
        ] {
            assert!(!publishers.contains(&s), "{s}");
        }
    }

    #[test]
    fn wildcard_like_values_are_detected() {
        for bad in [
            "*",
            "admin",
            "ALL",
            "root",
            "calls.*",
            "admin.all",
            "*.read",
            "superuser",
        ] {
            assert!(InternalPermission::is_wildcard_like(bad), "{bad}");
            assert!(InternalPermission::parse(bad).is_none());
        }
    }
}
