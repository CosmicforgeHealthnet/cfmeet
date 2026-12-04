/**
 * Partner Portal types, hand-written from packages/contracts/platform-developer
 * (http/v1.openapi.json 1.11+, control/v1.schema.json, webhooks/v1.schema.json) and
 * docs/platform/partner-portal-api.md. Only fields the portal reads are typed.
 * A "partner workspace" is a Developer Platform organization.
 */
export type Role = "OWNER" | "ADMIN" | "DEVELOPER" | "ANALYST" | "BILLING";
export const ROLES: Role[] = ["OWNER", "ADMIN", "DEVELOPER", "ANALYST", "BILLING"];

export type OrganizationState = "INVITED" | "ACTIVE" | "RESTRICTED" | "SUSPENDED" | "CLOSED";

export type Page<T> = { items: T[]; nextCursor: string | null };

export type Workspace = {
  id: string;
  displayName: string;
  state: OrganizationState;
  stateReason: string | null;
  supportEmail: string | null;
  createdAt: string;
  updatedAt: string;
  closedAt: string | null;
  version: number;
  myRole: Role | null;
  classification?: "FIRST_PARTY" | "EXTERNAL";
};

export type Member = {
  id: string;
  organizationId: string;
  userId: string;
  role: Role;
  status: "ACTIVE" | "REMOVED";
  joinedVia: "CREATOR" | "INVITATION" | "OPERATOR";
  createdAt: string;
  updatedAt: string;
  version: number;
  displayName?: string | null;
  email?: string | null;
  identityKind?: string | null;
};

export type InvitationStatus = "PENDING" | "ACCEPTED" | "REVOKED" | "EXPIRED";
export type Invitation = {
  id: string;
  organizationId: string;
  email: string;
  role: Role;
  status: InvitationStatus;
  createdAt: string;
  expiresAt: string;
  decidedAt: string | null;
};
/** Returned once by createInvitation: `token` is the one-time acceptance token. */
export type InvitationWithToken = Invitation & { token?: string; emailDelivery?: "QUEUED" | "UNAVAILABLE" };

export type ProjectStatus = "ACTIVE" | "SUSPENDED" | "ARCHIVED";
export type Project = {
  id: string;
  organizationId: string;
  displayName: string;
  description: string | null;
  supportEmail: string | null;
  labels: Record<string, string>;
  status: ProjectStatus;
  statusReason: string | null;
  createdAt: string;
  updatedAt: string;
  archivedAt: string | null;
  version: number;
};

export type EnvironmentKind = "SANDBOX" | "TEST" | "PRODUCTION";
export type ProductionAccessState =
  | "NOT_APPLICABLE"
  | "SANDBOX_READY"
  | "PRODUCTION_REQUESTED"
  | "UNDER_REVIEW"
  | "APPROVED"
  | "REJECTED"
  | "SUSPENDED"
  | "LIVE";
export type Environment = {
  id: string;
  projectId: string;
  organizationId: string;
  kind: EnvironmentKind;
  displayName: string;
  status: "ACTIVE" | "SUSPENDED";
  productionAccessState: ProductionAccessState;
  createdAt: string;
  updatedAt: string;
  version: number;
  authorityStatus?: "ACTIVE" | "SUSPENDED";
  liveTelecomAllowed?: boolean;
};

export type ServiceAccount = {
  id: string;
  organizationId: string;
  projectId: string;
  environmentId: string;
  name: string;
  description: string | null;
  status: "ACTIVE" | "SUSPENDED" | "REVOKED";
  createdAt: string;
  updatedAt: string;
};

export type CredentialEffectiveState =
  | "ACTIVE"
  | "ROTATION_OVERLAP"
  | "NOT_YET_VALID"
  | "EXPIRED"
  | "SUPERSEDED"
  | "REVOKED"
  | "SUSPENDED";
export type QuotaValues = { apiRequestsPerMinute?: number | null; apiRequestsPerDay?: number | null } | null;
export type Credential = {
  id: string;
  organizationId: string;
  projectId: string;
  environmentId: string;
  environmentKind: EnvironmentKind | null;
  serviceAccountId: string | null;
  publicId: string | null;
  masked: string | null;
  label: string | null;
  scopes: string[] | null;
  status: "ACTIVE" | "REVOKED" | null;
  effectiveState: CredentialEffectiveState | null;
  notBefore: string | null;
  expiresAt: string | null;
  revokedAt: string | null;
  suspendedAt: string | null;
  rotatedFromCredentialId: string | null;
  supersededByCredentialId: string | null;
  supersessionValidUntil: string | null;
  lastAuthenticatedAt: string | null;
  /** §5: last use and "no use for 30 days". */
  lastUsedAt?: string | null;
  unused?: boolean;
  expiringSoon: boolean | null;
  createdAt: string | null;
  updatedAt: string | null;
  limits: QuotaValues;
};
/** createCredential / rotateCredential: `secret` exactly once, or `secretRedacted` on replay. */
export type IssuedCredential = {
  credential: Credential;
  secret?: string;
  secretRedacted?: true;
  rotatedFromCredentialId?: string;
};

/**
 * listCredentialDeliveries: an API key CF Meet staff issued or rotated for this environment,
 * held for ONE reveal in this console until `expiresAt` (never a secret here).
 */
export type CredentialDelivery = {
  deliveryRef: string;
  deliveryChannel: "CONSOLE_REVEAL_ONCE";
  state: "PENDING";
  environmentId: string;
  credentialId: string;
  publicId: string;
  serviceAccountId: string;
  createdAt: string;
  expiresAt: string;
};
export type CredentialDeliveryList = { items: CredentialDelivery[]; nextCursor: null };

export type CredentialPolicy = {
  organizationId: string;
  configured: boolean;
  maxLifetimeDays: number | null;
  maxRotationOverlapMinutes: number | null;
};

export type ScopeRegistryEntry = {
  name: string;
  description: string | null;
  trust: "STANDARD" | "FIRST_PARTY_ONLY" | "PRIVILEGED_OPERATOR";
  selfServiceGrantable: boolean;
  productionCapability: string | null;
  regulated: boolean;
};
export type ScopeRegistry = { items: ScopeRegistryEntry[]; nextCursor: null };
/** Platform Access application scope grants (free-form objects in the contract). */
export type ProjectScopes = { projectId: string; scopes: Record<string, unknown>[] };
export type ScopeGrant = {
  projectId: string;
  scope: string;
  environmentKinds: EnvironmentKind[] | null;
  grantBasis: "STANDARD" | "PRIVILEGED_OPERATOR" | null;
};

export type LimitingLevel =
  | "PLATFORM_DEFAULT"
  | "ORGANIZATION_PLAN"
  | "OPERATOR_OVERRIDE"
  | "PROJECT_PLAN"
  | "ENVIRONMENT"
  | "SERVICE_ACCOUNT"
  | "CREDENTIAL";
export type EntitlementValues = Partial<
  Record<
    | "apiRequestsPerMinute"
    | "apiRequestsPerDay"
    | "concurrentCalls"
    | "meetingParticipants"
    | "activeNumbers"
    | "smsPerDay"
    | "messagingAttachmentBytes",
    number
  >
>;
export type Entitlements = {
  environmentId: string;
  environmentKind: EnvironmentKind | null;
  organizationState: OrganizationState | null;
  apiRequestsPerMinute: number;
  apiRequestsPerDay: number;
  limitingLevel: { apiRequestsPerMinute: LimitingLevel; apiRequestsPerDay: LimitingLevel };
  domainEntitlements: EntitlementValues;
};
export type UsageWarning = {
  limit: string;
  level: "WARNING" | "EXHAUSTED";
  current: number;
  ceiling: number;
  ratio: number;
};
export type EnvironmentLimit = {
  limit: string;
  window: "MINUTE" | "DAY" | "CURRENT";
  ceiling: number;
  limitingLevel?: LimitingLevel;
  current: number | null;
  remaining: number | null;
  resetsAt?: string;
  enforcedBy: string;
};
export type EnvironmentLimits = {
  environmentId: string;
  generatedAt: string;
  limits: EnvironmentLimit[];
  warnings: UsageWarning[];
};
export type QuotaRestriction = {
  subjectKind: "SERVICE_ACCOUNT" | "CREDENTIAL";
  subjectId: string;
  environmentId: string;
  limits: QuotaValues;
};

export type UsageType =
  | "API_OPERATION"
  | "MEETING_PARTICIPANT_MINUTE"
  | "CALL_MINUTE_APP"
  | "CALL_MINUTE_PUBLIC_NETWORK"
  | "NUMBER_ACTIVE"
  | "SMS_SEGMENT"
  | "RECORDING_MINUTE"
  | "STORAGE_BYTE_TIME";
export const USAGE_TYPES: UsageType[] = [
  "API_OPERATION",
  "MEETING_PARTICIPANT_MINUTE",
  "CALL_MINUTE_APP",
  "CALL_MINUTE_PUBLIC_NETWORK",
  "NUMBER_ACTIVE",
  "SMS_SEGMENT",
  "RECORDING_MINUTE",
  "STORAGE_BYTE_TIME",
];
export type UsageSummary = {
  environmentId: string;
  environmentKind: EnvironmentKind;
  sandbox: boolean;
  from: string;
  to: string;
  usageTypes: UsageType[];
  days: { day: string; usageType: UsageType; unit: string; quantity: number; factCount: number }[];
  totals: { usageType: UsageType; unit: string; quantity: number; factCount?: number }[];
};
export type UsageWarnings = { environmentId: string; generatedAt: string; items: UsageWarning[] };

export type ProductionCapability =
  | "PLATFORM_CONTROL"
  | "MEETINGS"
  | "MESSAGING"
  | "APP_CALLING"
  | "PUBLIC_NETWORK_CALLING"
  | "PRIVACY_RELAY"
  | "NUMBERS"
  | "SMS"
  | "END_USERS"
  | "PUSH";
export const PRODUCTION_CAPABILITIES: ProductionCapability[] = [
  "PLATFORM_CONTROL",
  "MEETINGS",
  "MESSAGING",
  "APP_CALLING",
  "PUBLIC_NETWORK_CALLING",
  "PRIVACY_RELAY",
  "NUMBERS",
  "SMS",
  "END_USERS",
  "PUSH",
];
export type ProductionRequestState =
  | "PRODUCTION_REQUESTED"
  | "UNDER_REVIEW"
  | "NEEDS_INFO"
  | "APPROVED"
  | "REJECTED"
  | "CANCELLED"
  | "LIVE"
  | "SUSPENDED";
export type ProductionAccessRequest = {
  id: string;
  projectId: string;
  state: ProductionRequestState;
  decision?: { policy: string | null; reasonCode: string | null; decidedAt: string } | null;
  requestedCapabilities: ProductionCapability[];
  approvedCapabilities: ProductionCapability[];
  useCaseSummary: string | null;
  requestedBy: string;
  approvalExpiresAt: string | null;
  productionEnvironmentId: string | null;
  activatedAt: string | null;
  createdAt: string;
  updatedAt: string;
  version: number;
};
export type ProductionAccessStatus = {
  projectId: string;
  state: string;
  enabledCapabilities: ProductionCapability[];
  productionEnvironmentId: string | null;
  currentRequest: ProductionAccessRequest | null;
  capabilityCatalogue: { name: ProductionCapability; regulated: boolean; scopes: string[] }[];
};

export type ActivityEvent = {
  id: string;
  actorKind: "USER" | "OPERATOR" | "SERVICE";
  actorRef: string;
  action: string;
  targetType: string;
  targetId: string;
  outcome: "SUCCEEDED" | "DENIED" | "FAILED";
  requestId: string;
  correlationId: string;
  summary: Record<string, unknown>;
  occurredAt: string;
};

export type CommercialPlan = {
  id: string;
  code: string;
  version: number;
  displayName: string;
  status: "ACTIVE" | "RETIRED";
  entitlements: EntitlementValues;
  effectiveFrom: string;
  effectiveUntil: string | null;
};
export type PlanAssignment = {
  id: string;
  projectId: string | null;
  planId: string;
  planCode: string;
  planVersion: number;
  source: "INTERNAL" | "CONTRACT" | "SELF_SERVICE";
  effectiveFrom: string;
  effectiveUntil: string | null;
  plan?: CommercialPlan;
};
export type BillingAccount = {
  id: string;
  classification: "RETAIL" | "CONTRACT" | "INTERNAL_COST_CENTER";
  status: "ACTIVE" | "SUSPENDED" | "CLOSED";
  billingContactMemberId: string | null;
  currency: string | null;
  country: string | null;
  externalBillingRef: string | null;
  version: number;
};
export type OrganizationCommercial = {
  organizationId: string;
  planAssignment: PlanAssignment | null;
  projectPlanAssignments: PlanAssignment[];
  billingAccount: BillingAccount | null;
};

export type SupportProfile = {
  organizationId: string;
  supportTier: "COMMUNITY" | "STANDARD" | "PREMIUM" | "ENTERPRISE" | "INTERNAL";
  supportReference: string | null;
  primaryTechnicalContactMemberId: string | null;
  incidentContactMemberId: string | null;
  productionStatus: "SANDBOX_ONLY" | "PRODUCTION_PENDING" | "LIVE" | "SUSPENDED";
  lastIncident: Record<string, unknown> | null;
  updatedAt: string | null;
  version: number;
};

export type WebhookStatus = "ACTIVE" | "DISABLED" | "DELETED";
export type ConsoleWebhook = {
  webhookId: string;
  url: string;
  eventTypes: string[];
  description: string | null;
  status: WebhookStatus;
  secretVersion: number;
  version: number;
  createdAt: string;
  updatedAt: string;
  environmentId: string;
  environmentKind: EnvironmentKind;
  origin: "NATIVE" | "MIGRATED_FROM_CALLING";
  health: {
    consecutiveFailures: number;
    lastSuccessAt: string | null;
    lastFailureAt: string | null;
    disabledReason: "CONSECUTIVE_FAILURES" | null;
  };
};
/** createEnvironmentWebhook / rotateEnvironmentWebhookSecret: `signingSecret` once. */
export type ConsoleWebhookWithSecret = { webhook: ConsoleWebhook; signingSecret?: string; secretRedacted?: true };
export type DeliveryStatus =
  | "PENDING"
  | "DELIVERING"
  | "RETRY_SCHEDULED"
  | "SUCCEEDED"
  | "FAILED"
  | "CANCELLED"
  | "SHADOW";
export const DELIVERY_STATUSES: DeliveryStatus[] = [
  "PENDING",
  "DELIVERING",
  "RETRY_SCHEDULED",
  "SUCCEEDED",
  "FAILED",
  "CANCELLED",
  "SHADOW",
];
export type WebhookDelivery = {
  deliveryId: string;
  webhookId: string;
  eventId: string;
  eventType: string;
  replayOf: string | null;
  status: DeliveryStatus;
  attemptCount: number;
  nextAttemptAt: string | null;
  lastHttpStatus: number | null;
  failureCategory: string | null;
  createdAt: string;
  completedAt: string | null;
};
export type WebhookAttempt = {
  attemptNumber: number;
  startedAt: string;
  finishedAt: string;
  httpStatus: number | null;
  outcome: "SUCCEEDED" | "RETRY" | "FAILED";
  errorClass: string | null;
};

/** Public discovery document (`GET /discovery`, no auth): only the fields shown. */
export type Discovery = {
  documentation?: { aggregate?: string; reference?: string };
  families?: { domain: string; name: string; version?: string; enabled: boolean; operations: number; openapi: string }[];
  sdks?: {
    status?: string;
    packages?: { language?: string; package?: string; version?: string; install?: string; quickstart?: string; credentialHandling?: string }[];
  };
};

// ----------------------------------------------------------------------------- partner (ADR 0075)

/** Partner lists answer `{ items, nextCursor }` (the console shape); `data` is tolerated. */
export type DataPage<T> = { items: T[]; data?: T[]; nextCursor?: string | null };

export type PartnerSession = {
  sessionId: string;
  accessToken: string;
  accessTokenExpiresAt: string;
  refreshToken: string;
  refreshTokenExpiresAt: string;
};
export type PartnerAccount = {
  id: string;
  email: string;
  displayName: string;
  companyName: string;
  country: string | null;
  website: string | null;
  status: "ACTIVE" | "SUSPENDED" | "CLOSED";
  weeklyDigest: boolean;
  createdAt: string;
  lastSignInAt: string | null;
  version: number;
  mfaEnabled?: boolean;
};
export type EmailChallenge = { challengeId: string; expiresAt: string; resendAfter: string; codeLength: number };
export type SignInResult =
  | { outcome: "SIGNED_IN"; session: PartnerSession; account: PartnerAccount }
  | { outcome: "PROFILE_REQUIRED"; signUpToken: string; signUpTokenExpiresAt: string; email: string }
  | { outcome: "MFA_REQUIRED"; mfaToken: string };
export type SignUpResult = {
  session: PartnerSession;
  account: PartnerAccount;
  starter: {
    organizationId: string | null;
    projectId: string | null;
    environmentId: string | null;
    credential: { id: string; secret: string; prefix: string } | null;
    status: "READY" | "PARTIAL";
  };
};
export type PartnerSessionInfo = { id: string; current: boolean; clientLabel: string | null; createdAt: string; lastUsedAt: string | null; expiresAt: string };
export type SecurityEvent = { id: string; type: string; occurredAt: string; clientLabel: string | null };
export type PendingInvitation = {
  id: string;
  organizationId: string;
  organizationName: string;
  role: Role;
  invitedAt: string;
  expiresAt: string;
};
export type PartnerNotification = { id: string; kind: string; title: string; body: string; link: string | null; createdAt: string; readAt: string | null };
export type TotpEnrollment = { secret: string; otpauthUrl: string };

export type OnboardingStepKey = "API_KEY_CREATED" | "FIRST_API_CALL" | "WEBHOOK_ADDED" | "USER_TOKEN_ISSUED" | "GO_LIVE_REQUESTED";
export type Onboarding = {
  steps: { key: OnboardingStepKey; done: boolean; doneAt: string | null }[];
  firstSuccessfulCallAt: string | null;
  timeToFirstCallSeconds: number | null;
};
export type Overview = { calls: number | null; errorRate: number | null; p95LatencyMs: number | null; webhookSuccessRate: number | null; asOf: string };
export type SeriesPoint = { bucket: string; requests: number; errors: number; p50Ms: number | null; p95Ms: number | null };
export type UsageSeries = { series: SeriesPoint[] };
export type EndpointUsage = { operation: string; method: string; path: string; requests: number; errors: number; p50Ms: number | null; p95Ms: number | null };
export type RequestLogEntry = {
  requestId: string;
  occurredAt: string;
  method: string;
  path: string;
  operation: string;
  status: number;
  latencyMs: number;
  credentialId: string | null;
  sdk: string | null;
  errorCode: string | null;
};
export type RequestLogDetail = {
  entry: RequestLogEntry;
  webhookDeliveries: { deliveryId: string; webhookId: string; eventType: string; status: string; createdAt: string }[];
};
export type ErrorGroup = { errorCode: string; status: number; operation: string; count: number; lastSeenAt: string; hint: string | null; docsUrl: string | null };
export type WebhookHealth = {
  successRate24h: number | null;
  failingEndpoints: { webhookId: string; url: string; lastStatus: number | null; consecutiveFailures: number; disabled: boolean }[];
};

export type AlertRuleKind = "ERROR_RATE" | "USAGE_PERCENT_OF_LIMIT" | "WEBHOOK_FAILURES" | "KEY_EXPIRING";
export type AlertRule = { kind: AlertRuleKind; enabled: boolean; threshold: number; environmentId?: string };
export type FiredAlert = { id: string; kind: AlertRuleKind; environmentId: string | null; firedAt: string; resolvedAt: string | null; summary: string };

export type PrecheckKey = "WEBHOOK_HTTPS_REACHABLE" | "ALLOWED_WEBSITES_SET" | "SUPPORT_CONTACT_SET" | "ERROR_RATE_OK" | "SANDBOX_TRAFFIC_SEEN";
export type Prechecks = { checks: { key: PrecheckKey | string; status: "PASS" | "WARN" | "FAIL"; detail: string | null }[] };
export type TimelineEntry = { at: string; state: ProductionRequestState | string; actorKind: "PARTNER" | "STAFF" | "SYSTEM"; reasonCode: string | null; message: string | null };

export type OrganizationSso = { issuer: string | null; clientId: string | null; clientSecretConfigured: boolean; enabled: boolean; enforce: boolean };
export type SsoDomain = { domain: string; status: "PENDING" | "VERIFIED"; verificationRecord: string; verifiedAt: string | null; createdAt: string };
export type SecurityPolicy = { requireSso: boolean; requireMfa: boolean; allowedIpRanges: string[] };

export type TicketCategory = "TECHNICAL" | "BILLING" | "ACCOUNT" | "GO_LIVE" | "OTHER";
export type TicketPriority = "LOW" | "NORMAL" | "HIGH" | "URGENT";
export type TicketState = "OPEN" | "WAITING_ON_PARTNER" | "WAITING_ON_CF_MEET" | "RESOLVED" | "CLOSED";
export type SupportTicket = {
  id: string;
  organizationId: string;
  subject: string;
  category: TicketCategory;
  priority: TicketPriority;
  state: TicketState;
  projectId: string | null;
  environmentId: string | null;
  requestId: string | null;
  createdAt: string;
  updatedAt: string;
};
export type TicketMessage = { id: string; authorKind: "PARTNER" | "STAFF"; authorName: string; body: string; createdAt: string };
export type PlatformStatus = {
  status: "OPERATIONAL" | "DEGRADED" | "OUTAGE";
  incidents: { id: string; title: string; status: string; startedAt: string; resolvedAt: string | null; components: string[] }[];
};
export type ChangelogEntry = { id: string; publishedAt: string; title: string; body: string; kind: "FEATURE" | "CHANGE" | "DEPRECATION" | "FIX" };

export type EndUser = {
  id: string;
  externalId: string;
  displayName: string | null;
  imageUrl: string | null;
  status: "ACTIVE" | "SUSPENDED" | "DEACTIVATED";
  createdAt: string | null;
  updatedAt: string | null;
};
export type UserWithToken = { user: EndUser; token?: string; tokenRedacted?: true; tokenId: string; expiresAt: string };
export type AllowedOrigins = { environmentId: string; origins: string[] };
export type PushCredential = {
  credentialRef: string;
  environmentId: string;
  provider: "APNS" | "FCM";
  voip: boolean;
  teamId: string | null;
  keyId: string | null;
  bundleId: string | null;
  apnsHost: "SANDBOX" | "PRODUCTION" | null;
  projectId: string | null;
  fingerprint: string;
  status: "UNVERIFIED" | "VERIFIED" | "FAILED";
  lastVerifiedAt: string | null;
  lastError: string | null;
  createdAt: string;
  updatedAt: string;
};

export const APP_USER_SCOPES = ["profile:read", "profile:email", "meetings:read", "meetings:write", "chat:read", "chat:write", "events:meetings"] as const;
export const APP_BOT_SCOPES = ["chat:read:bot", "chat:write:bot"] as const;
export const APP_EVENT_TYPES = [
  "app.grant_revoked",
  "app.installed",
  "app.uninstalled",
  "artifact.deleted",
  "artifact.ready",
  "bot.mentioned",
  "bot.message_received",
  "conversation.created",
  "conversation.member_added",
  "conversation.member_removed",
  "conversation.updated",
  "meeting.created",
  "meeting.ended",
  "meeting.started",
  "message.created",
  "message.deleted",
  "message.expired",
  "message.moderated",
  "participant.joined",
  "participant.left",
] as const;
export type AppManifest = {
  name: string;
  description?: string | null;
  logoUrl: string | null;
  privacyUrl: string | null;
  termsUrl: string | null;
  redirectUris: string[];
  userScopes: string[];
  botScopes: string[];
  eventTypes: string[];
  meetingSurface: { url: string; origins?: string[] } | null;
  distribution: "PRIVATE" | "PUBLIC";
};
export type App = {
  appId: string;
  clientId: string;
  projectId: string;
  organizationId: string;
  status: "DRAFT" | "SUBMITTED" | "IN_REVIEW" | "APPROVED" | "REJECTED" | "PUBLISHED" | "SUSPENDED";
  currentVersion: number;
  submittedVersion: number | null;
  reviewedVersion: number | null;
  publishedVersion: number | null;
  liveVersion: number;
  pendingChanges: boolean;
  manifest: AppManifest;
  testAccountIds: string[];
  secretIssuedAt: string | null;
  review: { reasonCode: string | null; decidedAt: string } | null;
  listedInDirectory: boolean;
  publishedAt: string | null;
  createdAt: string;
  updatedAt: string;
};
export type AppClientSecret = { clientId: string; clientSecret?: string; clientSecretRedacted?: true; secretId: string | null; issuedAt: string };
export type AppGrant = { id: string; target: "USER" | "ORGANIZATION" | null; organizationId: string | null; scopes: string[]; status: string | null; createdAt: string | null; revokedAt: string | null };
