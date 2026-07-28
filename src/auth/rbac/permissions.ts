import { Role } from '@prisma/client';

/**
 * Every protected action in the system, named once.
 *
 * Controllers declare the permission they need; the role-to-permission mapping lives
 * here and nowhere else. The alternative - `if (user.role !== 'ADMIN')` sprinkled
 * through services - is how authorization drifts: someone adds an endpoint, copies the
 * check from a neighbouring handler, and the neighbour turns out to have been wrong.
 */
export const Permission = {
  OrganizationRead: 'organization:read',
  OrganizationUpdate: 'organization:update',
  OrganizationManageSecurity: 'organization:manage_security',
  OrganizationManageBilling: 'organization:manage_billing',

  MemberRead: 'member:read',
  MemberInvite: 'member:invite',
  MemberUpdateRole: 'member:update_role',
  MemberRemove: 'member:remove',

  ServiceRead: 'service:read',
  ServiceWrite: 'service:write',

  TeamRead: 'team:read',
  TeamWrite: 'team:write',

  IncidentRead: 'incident:read',
  IncidentWrite: 'incident:write',
  IncidentAcknowledge: 'incident:acknowledge',
  IncidentResolve: 'incident:resolve',

  AlertRead: 'alert:read',
  AlertIngest: 'alert:ingest',

  EscalationRead: 'escalation:read',
  EscalationWrite: 'escalation:write',

  RunbookRead: 'runbook:read',
  RunbookWrite: 'runbook:write',
  RunbookPublish: 'runbook:publish',

  PostmortemRead: 'postmortem:read',
  PostmortemWrite: 'postmortem:write',
  PostmortemPublish: 'postmortem:publish',

  WebhookRead: 'webhook:read',
  WebhookWrite: 'webhook:write',

  ApiKeyRead: 'apikey:read',
  ApiKeyWrite: 'apikey:write',

  AuditRead: 'audit:read',

  JobRead: 'job:read',
  JobRetry: 'job:retry',
} as const;

export type PermissionValue = (typeof Permission)[keyof typeof Permission];

const VIEWER_PERMISSIONS: PermissionValue[] = [
  Permission.OrganizationRead,
  Permission.MemberRead,
  Permission.ServiceRead,
  Permission.TeamRead,
  Permission.IncidentRead,
  Permission.AlertRead,
  Permission.EscalationRead,
  Permission.RunbookRead,
  Permission.PostmortemRead,
];

const RESPONDER_PERMISSIONS: PermissionValue[] = [
  ...VIEWER_PERMISSIONS,
  Permission.IncidentWrite,
  Permission.IncidentAcknowledge,
  Permission.IncidentResolve,
  Permission.AlertIngest,
  Permission.PostmortemWrite,
];

const ADMIN_PERMISSIONS: PermissionValue[] = [
  ...RESPONDER_PERMISSIONS,
  Permission.ServiceWrite,
  Permission.TeamWrite,
  Permission.EscalationWrite,
  Permission.RunbookWrite,
  Permission.RunbookPublish,
  Permission.PostmortemPublish,
  Permission.WebhookRead,
  Permission.WebhookWrite,
  Permission.ApiKeyRead,
  Permission.ApiKeyWrite,
  Permission.AuditRead,
  Permission.JobRead,
  Permission.JobRetry,
];

const OWNER_PERMISSIONS: PermissionValue[] = [
  ...ADMIN_PERMISSIONS,
  Permission.OrganizationUpdate,
  Permission.OrganizationManageSecurity,
  Permission.OrganizationManageBilling,
  Permission.MemberInvite,
  Permission.MemberUpdateRole,
  Permission.MemberRemove,
];

export const ROLE_PERMISSIONS: Readonly<Record<Role, ReadonlySet<PermissionValue>>> = {
  [Role.VIEWER]: new Set(VIEWER_PERMISSIONS),
  [Role.RESPONDER]: new Set(RESPONDER_PERMISSIONS),
  [Role.ADMIN]: new Set(ADMIN_PERMISSIONS),
  [Role.OWNER]: new Set(OWNER_PERMISSIONS),
};

/**
 * Ordering used for "can this actor act on that actor" decisions - an ADMIN may not
 * change an OWNER's role, and nobody may grant a role above their own. Without this,
 * privilege escalation is a single PATCH away.
 */
export const ROLE_RANK: Readonly<Record<Role, number>> = {
  [Role.VIEWER]: 0,
  [Role.RESPONDER]: 1,
  [Role.ADMIN]: 2,
  [Role.OWNER]: 3,
};

export function permissionsForRole(role: Role): ReadonlySet<PermissionValue> {
  return ROLE_PERMISSIONS[role];
}

/**
 * Scopes an API key may hold. Machine credentials are intentionally far narrower than
 * any human role: an ingestion key that leaks must not be able to read the audit log.
 */
export const ApiKeyScope = {
  AlertsIngest: 'alerts:ingest',
  IncidentsRead: 'incidents:read',
  IncidentsWrite: 'incidents:write',
  ServicesRead: 'services:read',
} as const;

export type ApiKeyScopeValue = (typeof ApiKeyScope)[keyof typeof ApiKeyScope];

export const ALL_API_KEY_SCOPES: ApiKeyScopeValue[] = Object.values(ApiKeyScope);

const SCOPE_PERMISSIONS: Readonly<Record<ApiKeyScopeValue, PermissionValue[]>> = {
  [ApiKeyScope.AlertsIngest]: [Permission.AlertIngest, Permission.ServiceRead],
  [ApiKeyScope.IncidentsRead]: [Permission.IncidentRead],
  [ApiKeyScope.IncidentsWrite]: [
    Permission.IncidentRead,
    Permission.IncidentWrite,
    Permission.IncidentAcknowledge,
    Permission.IncidentResolve,
  ],
  [ApiKeyScope.ServicesRead]: [Permission.ServiceRead],
};

export function permissionsForScopes(scopes: readonly string[]): ReadonlySet<PermissionValue> {
  const granted = new Set<PermissionValue>();
  for (const scope of scopes) {
    for (const permission of SCOPE_PERMISSIONS[scope as ApiKeyScopeValue] ?? []) {
      granted.add(permission);
    }
  }
  return granted;
}

export function isApiKeyScope(value: string): value is ApiKeyScopeValue {
  return (ALL_API_KEY_SCOPES as string[]).includes(value);
}
