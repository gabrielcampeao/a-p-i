import { ActorType, type Role } from '@prisma/client';
import type { PermissionValue } from './rbac/permissions';

interface BasePrincipal {
  /** Always present. Every tenant-scoped query is filtered by this and only this. */
  organizationId: string;
  permissions: ReadonlySet<PermissionValue>;
}

export interface UserPrincipal extends BasePrincipal {
  kind: 'user';
  userId: string;
  email: string;
  name: string;
  role: Role;
  sessionId: string;
}

export interface ApiKeyPrincipal extends BasePrincipal {
  kind: 'apiKey';
  apiKeyId: string;
  name: string;
  scopes: readonly string[];
}

export type Principal = UserPrincipal | ApiKeyPrincipal;

export function isUserPrincipal(principal: Principal): principal is UserPrincipal {
  return principal.kind === 'user';
}

export function principalActorType(principal: Principal): ActorType {
  return principal.kind === 'user' ? ActorType.USER : ActorType.API_KEY;
}

/** Stable id for audit rows and timeline entries. */
export function principalActorId(principal: Principal): string | null {
  return principal.kind === 'user' ? principal.userId : null;
}

export function principalLabel(principal: Principal): string {
  return principal.kind === 'user' ? principal.email : `api-key:${principal.name}`;
}

export function hasPermission(principal: Principal, permission: PermissionValue): boolean {
  return principal.permissions.has(permission);
}
