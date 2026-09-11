/**
 * Closed vocabulary for the audit trail.
 *
 * A free-text action column drifts within a release - "incident_resolved",
 * "incident.resolve", "resolvedIncident" - and then nobody can write a reliable
 * detection rule against it. Naming every action here keeps the log queryable.
 */
export const AuditAction = {
  UserRegistered: 'user.registered',
  UserLogin: 'user.login',
  UserLoginFailed: 'user.login_failed',
  UserLogout: 'user.logout',
  UserPasswordResetRequested: 'user.password_reset_requested',
  UserPasswordChanged: 'user.password_changed',
  UserEmailVerified: 'user.email_verified',
  SessionRevoked: 'session.revoked',
  RefreshTokenReuseDetected: 'session.refresh_reuse_detected',

  OrganizationCreated: 'organization.created',
  OrganizationUpdated: 'organization.updated',
  MemberInvited: 'member.invited',
  MemberInvitationAccepted: 'member.invitation_accepted',
  MemberInvitationDeclined: 'member.invitation_declined',
  MemberRoleChanged: 'member.role_changed',
  MemberRemoved: 'member.removed',

  ServiceCreated: 'service.created',
  ServiceUpdated: 'service.updated',
  ServiceArchived: 'service.archived',

  TeamCreated: 'team.created',
  TeamUpdated: 'team.updated',
  TeamMemberAdded: 'team.member_added',
  TeamMemberRemoved: 'team.member_removed',

  IncidentCreated: 'incident.created',
  IncidentUpdated: 'incident.updated',
  IncidentAcknowledged: 'incident.acknowledged',
  IncidentEscalated: 'incident.escalated',
  IncidentResolved: 'incident.resolved',
  IncidentClosed: 'incident.closed',

  AlertIngested: 'alert.ingested',

  EscalationPolicyCreated: 'escalation_policy.created',
  EscalationPolicyUpdated: 'escalation_policy.updated',
  EscalationPolicyDeleted: 'escalation_policy.deleted',

  RunbookCreated: 'runbook.created',
  RunbookUpdated: 'runbook.updated',
  RunbookPublished: 'runbook.published',

  PostmortemCreated: 'postmortem.created',
  PostmortemUpdated: 'postmortem.updated',
  PostmortemPublished: 'postmortem.published',

  WebhookCreated: 'webhook.created',
  WebhookUpdated: 'webhook.updated',
  WebhookDeleted: 'webhook.deleted',
  WebhookSecretRotated: 'webhook.secret_rotated',

  ApiKeyCreated: 'api_key.created',
  ApiKeyRevoked: 'api_key.revoked',

  FailedJobRetried: 'failed_job.retried',
  FailedJobDiscarded: 'failed_job.discarded',
} as const;

export type AuditActionValue = (typeof AuditAction)[keyof typeof AuditAction];
