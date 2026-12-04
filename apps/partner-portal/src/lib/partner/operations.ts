/**
 * Every gateway operation the Partner Portal calls: operationId -> [method, path].
 *
 * Each entry must be an operation of
 * packages/contracts/platform-developer/http/v1.openapi.json with the same method, path
 * and operationId (asserted by tests/contract.test.mjs). Nothing else is called.
 * docs/platform/partner-portal-api.md is the readable contract the OpenAPI is written from.
 *
 * Pure module.
 */

export type Method = "GET" | "POST" | "PUT" | "PATCH" | "DELETE";

export const PARTNER_OPERATIONS = {
  // §2 sign-in and sign-up (anonymous)
  partnerRequestEmailCode: ["POST", "/v1/partner-auth/email-codes"],
  partnerVerifyEmailCode: ["POST", "/v1/partner-auth/email-codes/verify"],
  partnerSignUp: ["POST", "/v1/partner-auth/sign-up"],
  partnerRefreshSession: ["POST", "/v1/partner-auth/refresh"],
  partnerSignOut: ["POST", "/v1/partner-auth/sign-out"],
  partnerStartSso: ["POST", "/v1/partner-auth/sso/start"],
  partnerCompleteSso: ["POST", "/v1/partner-auth/sso/complete"],
  partnerVerifyMfa: ["POST", "/v1/partner-auth/mfa/verify"],

  // §3 partner account
  getPartnerAccount: ["GET", "/v1/partner-account"],
  updatePartnerAccount: ["PATCH", "/v1/partner-account"],
  listPartnerSessions: ["GET", "/v1/partner-account/sessions"],
  revokePartnerSession: ["DELETE", "/v1/partner-account/sessions/{sessionId}"],
  revokeOtherPartnerSessions: ["POST", "/v1/partner-account/sessions/revoke-others"],
  listPartnerSecurityEvents: ["GET", "/v1/partner-account/security-events"],
  listPartnerInvitations: ["GET", "/v1/partner-account/invitations"],
  acceptPartnerInvitation: ["POST", "/v1/partner-account/invitations/{invitationId}/accept"],
  declinePartnerInvitation: ["POST", "/v1/partner-account/invitations/{invitationId}/decline"],
  listPartnerNotifications: ["GET", "/v1/partner-account/notifications"],
  markPartnerNotificationsRead: ["POST", "/v1/partner-account/notifications/read"],
  startPartnerTotp: ["POST", "/v1/partner-account/mfa/totp"],
  confirmPartnerTotp: ["POST", "/v1/partner-account/mfa/totp/confirm"],
  disablePartnerTotp: ["DELETE", "/v1/partner-account/mfa/totp"],

  // Workspaces and team (§4)
  listOrganizations: ["GET", "/v1/organizations"],
  createOrganization: ["POST", "/v1/organizations"],
  getOrganization: ["GET", "/v1/organizations/{organizationId}"],
  updateOrganization: ["PATCH", "/v1/organizations/{organizationId}"],
  closeOrganization: ["POST", "/v1/organizations/{organizationId}/close"],
  listMembers: ["GET", "/v1/organizations/{organizationId}/members"],
  changeMemberRole: ["PATCH", "/v1/organizations/{organizationId}/members/{memberId}"],
  removeMember: ["DELETE", "/v1/organizations/{organizationId}/members/{memberId}"],
  transferOwnership: ["POST", "/v1/organizations/{organizationId}/ownership-transfer"],
  listInvitations: ["GET", "/v1/organizations/{organizationId}/invitations"],
  createInvitation: ["POST", "/v1/organizations/{organizationId}/invitations"],
  revokeInvitation: ["POST", "/v1/organizations/{organizationId}/invitations/{invitationId}/revoke"],
  resendInvitation: ["POST", "/v1/organizations/{organizationId}/invitations/{invitationId}/resend"],
  acceptInvitation: ["POST", "/v1/invitations/accept"],

  // Projects, environments, scopes, limits
  listProjects: ["GET", "/v1/organizations/{organizationId}/projects"],
  createProject: ["POST", "/v1/organizations/{organizationId}/projects"],
  getProject: ["GET", "/v1/projects/{projectId}"],
  updateProject: ["PATCH", "/v1/projects/{projectId}"],
  archiveProject: ["POST", "/v1/projects/{projectId}/archive"],
  suspendProject: ["POST", "/v1/projects/{projectId}/suspend"],
  resumeProject: ["POST", "/v1/projects/{projectId}/resume"],
  listProjectScopes: ["GET", "/v1/projects/{projectId}/scopes"],
  grantProjectScope: ["POST", "/v1/projects/{projectId}/scopes"],
  withdrawProjectScope: ["DELETE", "/v1/projects/{projectId}/scopes/{scope}"],
  listScopeRegistry: ["GET", "/v1/scopes"],
  listEnvironments: ["GET", "/v1/projects/{projectId}/environments"],
  createEnvironment: ["POST", "/v1/projects/{projectId}/environments"],
  getEnvironment: ["GET", "/v1/environments/{environmentId}"],
  suspendEnvironment: ["POST", "/v1/environments/{environmentId}/suspend"],
  resumeEnvironment: ["POST", "/v1/environments/{environmentId}/resume"],
  getEnvironmentEntitlements: ["GET", "/v1/environments/{environmentId}/entitlements"],
  getEnvironmentLimits: ["GET", "/v1/environments/{environmentId}/limits"],

  // API keys
  listServiceAccounts: ["GET", "/v1/environments/{environmentId}/service-accounts"],
  createServiceAccount: ["POST", "/v1/environments/{environmentId}/service-accounts"],
  suspendServiceAccount: ["POST", "/v1/environments/{environmentId}/service-accounts/{serviceAccountId}/suspend"],
  resumeServiceAccount: ["POST", "/v1/environments/{environmentId}/service-accounts/{serviceAccountId}/resume"],
  listCredentials: ["GET", "/v1/environments/{environmentId}/service-accounts/{serviceAccountId}/credentials"],
  createCredential: ["POST", "/v1/environments/{environmentId}/service-accounts/{serviceAccountId}/credentials"],
  getCredential: ["GET", "/v1/environments/{environmentId}/credentials/{credentialId}"],
  rotateCredential: ["POST", "/v1/environments/{environmentId}/credentials/{credentialId}/rotate"],
  revokeCredential: ["POST", "/v1/environments/{environmentId}/credentials/{credentialId}/revoke"],
  suspendCredential: ["POST", "/v1/environments/{environmentId}/credentials/{credentialId}/suspend"],
  resumeCredential: ["POST", "/v1/environments/{environmentId}/credentials/{credentialId}/resume"],
  putCredentialLimits: ["PUT", "/v1/environments/{environmentId}/credentials/{credentialId}/limits"],
  listCredentialDeliveries: ["GET", "/v1/environments/{environmentId}/credential-deliveries"],
  revealCredentialDelivery: ["POST", "/v1/environments/{environmentId}/credential-deliveries/{deliveryRef}/reveal"],
  getCredentialPolicy: ["GET", "/v1/organizations/{organizationId}/credential-policy"],
  putCredentialPolicy: ["PUT", "/v1/organizations/{organizationId}/credential-policy"],

  // Webhooks
  listEnvironmentWebhooks: ["GET", "/v1/environments/{environmentId}/webhooks"],
  createEnvironmentWebhook: ["POST", "/v1/environments/{environmentId}/webhooks"],
  getEnvironmentWebhook: ["GET", "/v1/environments/{environmentId}/webhooks/{webhookId}"],
  updateEnvironmentWebhook: ["PATCH", "/v1/environments/{environmentId}/webhooks/{webhookId}"],
  deleteEnvironmentWebhook: ["DELETE", "/v1/environments/{environmentId}/webhooks/{webhookId}"],
  rotateEnvironmentWebhookSecret: ["POST", "/v1/environments/{environmentId}/webhooks/{webhookId}/rotate-secret"],
  sendEnvironmentWebhookTest: ["POST", "/v1/environments/{environmentId}/webhooks/{webhookId}/test"],
  listEnvironmentWebhookDeliveries: ["GET", "/v1/environments/{environmentId}/webhooks/{webhookId}/deliveries"],
  listWebhookDeliveryAttempts: ["GET", "/v1/environments/{environmentId}/webhook-deliveries/{deliveryId}/attempts"],
  replayEnvironmentWebhookDelivery: ["POST", "/v1/environments/{environmentId}/webhook-deliveries/{deliveryId}/replay"],
  getWebhookHealth: ["GET", "/v1/environments/{environmentId}/webhooks/health"],

  // §5 overview, usage, logs
  getOnboarding: ["GET", "/v1/organizations/{organizationId}/onboarding"],
  getPartnerOverview: ["GET", "/v1/organizations/{organizationId}/overview"],
  getUsageSeries: ["GET", "/v1/organizations/{organizationId}/usage/series"],
  getEndpointUsage: ["GET", "/v1/organizations/{organizationId}/usage/endpoints"],
  listRequestLogs: ["GET", "/v1/environments/{environmentId}/request-logs"],
  getRequestLog: ["GET", "/v1/environments/{environmentId}/request-logs/{requestId}"],
  listErrorGroups: ["GET", "/v1/environments/{environmentId}/error-groups"],
  getEnvironmentUsage: ["GET", "/v1/environments/{environmentId}/usage"],
  exportEnvironmentUsage: ["GET", "/v1/environments/{environmentId}/usage/export"],
  listEnvironmentUsageWarnings: ["GET", "/v1/environments/{environmentId}/usage/warnings"],

  // §6 alerts
  getAlertRules: ["GET", "/v1/organizations/{organizationId}/alert-rules"],
  putAlertRules: ["PUT", "/v1/organizations/{organizationId}/alert-rules"],
  listAlerts: ["GET", "/v1/organizations/{organizationId}/alerts"],

  // §7 go-live
  getProductionAccess: ["GET", "/v1/projects/{projectId}/production-access"],
  getProductionPrechecks: ["GET", "/v1/projects/{projectId}/production-access/prechecks"],
  listProductionAccessRequests: ["GET", "/v1/projects/{projectId}/production-access-requests"],
  submitProductionAccessRequest: ["POST", "/v1/projects/{projectId}/production-access-requests"],
  getProductionAccessRequest: ["GET", "/v1/production-access-requests/{requestId}"],
  cancelProductionAccessRequest: ["POST", "/v1/production-access-requests/{requestId}/cancel"],
  activateProductionAccess: ["POST", "/v1/production-access-requests/{requestId}/activate"],
  respondProductionAccessRequest: ["POST", "/v1/production-access-requests/{requestId}/respond"],
  getProductionAccessTimeline: ["GET", "/v1/production-access-requests/{requestId}/timeline"],

  // §8 enterprise sign-in and security
  getOrganizationSso: ["GET", "/v1/organizations/{organizationId}/sso"],
  putOrganizationSso: ["PUT", "/v1/organizations/{organizationId}/sso"],
  listSsoDomains: ["GET", "/v1/organizations/{organizationId}/sso/domains"],
  createSsoDomain: ["POST", "/v1/organizations/{organizationId}/sso/domains"],
  verifySsoDomain: ["POST", "/v1/organizations/{organizationId}/sso/domains/{domain}/verify"],
  deleteSsoDomain: ["DELETE", "/v1/organizations/{organizationId}/sso/domains/{domain}"],
  getSecurityPolicy: ["GET", "/v1/organizations/{organizationId}/security-policy"],
  putSecurityPolicy: ["PUT", "/v1/organizations/{organizationId}/security-policy"],

  // §9 support, status, changelog
  getSupportProfile: ["GET", "/v1/organizations/{organizationId}/support-profile"],
  putSupportProfile: ["PUT", "/v1/organizations/{organizationId}/support-profile"],
  listSupportTickets: ["GET", "/v1/organizations/{organizationId}/support-tickets"],
  createSupportTicket: ["POST", "/v1/organizations/{organizationId}/support-tickets"],
  getSupportTicket: ["GET", "/v1/support-tickets/{ticketId}"],
  postSupportTicketMessage: ["POST", "/v1/support-tickets/{ticketId}/messages"],
  closeSupportTicket: ["POST", "/v1/support-tickets/{ticketId}/close"],
  getPlatformStatus: ["GET", "/v1/platform-status"],
  listChangelog: ["GET", "/v1/changelog"],

  // End users, websites, push keys, apps
  listEnvironmentUsers: ["GET", "/v1/environments/{environmentId}/users"],
  issueTestUserToken: ["POST", "/v1/environments/{environmentId}/test-user-tokens"],
  getAllowedOrigins: ["GET", "/v1/environments/{environmentId}/allowed-origins"],
  putAllowedOrigins: ["PUT", "/v1/environments/{environmentId}/allowed-origins"],
  listPushCredentials: ["GET", "/v1/environments/{environmentId}/push-credentials"],
  createPushCredential: ["POST", "/v1/environments/{environmentId}/push-credentials"],
  deletePushCredential: ["DELETE", "/v1/environments/{environmentId}/push-credentials/{credentialRef}"],
  verifyPushCredential: ["POST", "/v1/environments/{environmentId}/push-credentials/{credentialRef}/verify"],
  getProjectApp: ["GET", "/v1/projects/{projectId}/app"],
  putProjectApp: ["PUT", "/v1/projects/{projectId}/app"],
  rotateProjectAppSecret: ["POST", "/v1/projects/{projectId}/app/secret"],
  submitProjectApp: ["POST", "/v1/projects/{projectId}/app/submit"],
  listProjectAppGrants: ["GET", "/v1/projects/{projectId}/app/grants"],
  putProjectAppTestAccounts: ["PUT", "/v1/projects/{projectId}/app/test-accounts"],
} as const satisfies Record<string, readonly [Method, string]>;

export type OperationId = keyof typeof PARTNER_OPERATIONS;

/** Operations called without a partner session (no Authorization header is sent). */
export const ANONYMOUS_OPERATIONS: ReadonlySet<OperationId> = new Set<OperationId>([
  "partnerRequestEmailCode",
  "partnerVerifyEmailCode",
  "partnerSignUp",
  "partnerRefreshSession",
  "partnerStartSso",
  "partnerCompleteSso",
  "partnerVerifyMfa",
  "getPlatformStatus",
  "listChangelog",
]);

/**
 * Operations the portal calls that are in docs/platform/partner-portal-api.md but not
 * (yet) in the OpenAPI. The contract test reports them instead of failing. Keep empty
 * once the contract has caught up.
 */
export const PENDING_CONTRACT_OPERATIONS: readonly OperationId[] = [];

/** Public, unauthenticated gateway documents. */
export const PUBLIC_DOCUMENTS = { openapi: "/openapi.json", docs: "/docs", discovery: "/discovery" } as const;
