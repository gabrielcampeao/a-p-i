import { Role } from '@prisma/client';
import {
  ALL_API_KEY_SCOPES,
  ApiKeyScope,
  Permission,
  ROLE_PERMISSIONS,
  ROLE_RANK,
  isApiKeyScope,
  permissionsForRole,
  permissionsForScopes,
  type PermissionValue,
} from '../../src/auth/rbac/permissions';

const ALL_PERMISSIONS = Object.values(Permission);

/**
 * The permission matrix is the authorization policy. These tests assert the properties
 * that make it safe - that roles nest, that nobody silently gains rights, and that a
 * machine credential is strictly weaker than a person - rather than restating the table,
 * which would only guarantee that someone can copy a mistake into two places.
 */
describe('RBAC permission matrix', () => {
  const has = (role: Role, permission: PermissionValue) => permissionsForRole(role).has(permission);

  describe('role hierarchy', () => {
    const ordered = [Role.VIEWER, Role.RESPONDER, Role.ADMIN, Role.OWNER];

    it('is strictly nested: every role keeps everything the role below it has', () => {
      // If this ever fails, someone has granted a permission to ADMIN and removed it from
      // OWNER, which is exactly the kind of drift a hand-maintained matrix produces.
      for (let i = 1; i < ordered.length; i += 1) {
        const lower = permissionsForRole(ordered[i - 1] as Role);
        const higher = permissionsForRole(ordered[i] as Role);

        for (const permission of lower) {
          expect(higher.has(permission)).toBe(true);
        }
      }
    });

    it('gives each role strictly more than the one below', () => {
      for (let i = 1; i < ordered.length; i += 1) {
        expect(permissionsForRole(ordered[i] as Role).size).toBeGreaterThan(
          permissionsForRole(ordered[i - 1] as Role).size,
        );
      }
    });

    it('ranks roles consistently with what they can do', () => {
      for (let i = 1; i < ordered.length; i += 1) {
        expect(ROLE_RANK[ordered[i] as Role]).toBeGreaterThan(ROLE_RANK[ordered[i - 1] as Role]);
      }
    });

    it('grants every declared permission to OWNER', () => {
      // A permission nobody can exercise is dead code protecting an unreachable endpoint.
      for (const permission of ALL_PERMISSIONS) {
        expect(has(Role.OWNER, permission)).toBe(true);
      }
    });
  });

  describe('VIEWER', () => {
    it('can read but never write', () => {
      const viewer = permissionsForRole(Role.VIEWER);
      for (const permission of viewer) {
        expect(permission).toMatch(/:read$/);
      }
    });

    it.each([
      Permission.IncidentWrite,
      Permission.IncidentAcknowledge,
      Permission.IncidentResolve,
      Permission.ServiceWrite,
      Permission.AlertIngest,
      Permission.AuditRead,
      Permission.ApiKeyWrite,
      Permission.MemberInvite,
    ])('cannot %s', (permission) => {
      expect(has(Role.VIEWER, permission)).toBe(false);
    });
  });

  describe('RESPONDER', () => {
    it('can work incidents', () => {
      expect(has(Role.RESPONDER, Permission.IncidentWrite)).toBe(true);
      expect(has(Role.RESPONDER, Permission.IncidentAcknowledge)).toBe(true);
      expect(has(Role.RESPONDER, Permission.IncidentResolve)).toBe(true);
      expect(has(Role.RESPONDER, Permission.AlertIngest)).toBe(true);
    });

    it('cannot change the configuration that decides who gets paged', () => {
      // A responder editing escalation policies could quietly route pages away from
      // themselves, which is a privilege-escalation-shaped problem even though nobody
      // gains a role.
      expect(has(Role.RESPONDER, Permission.EscalationWrite)).toBe(false);
      expect(has(Role.RESPONDER, Permission.ServiceWrite)).toBe(false);
      expect(has(Role.RESPONDER, Permission.TeamWrite)).toBe(false);
    });

    it('cannot read the audit trail or mint credentials', () => {
      expect(has(Role.RESPONDER, Permission.AuditRead)).toBe(false);
      expect(has(Role.RESPONDER, Permission.ApiKeyWrite)).toBe(false);
      expect(has(Role.RESPONDER, Permission.WebhookWrite)).toBe(false);
    });
  });

  describe('ADMIN', () => {
    it('can manage the operational configuration', () => {
      expect(has(Role.ADMIN, Permission.ServiceWrite)).toBe(true);
      expect(has(Role.ADMIN, Permission.TeamWrite)).toBe(true);
      expect(has(Role.ADMIN, Permission.EscalationWrite)).toBe(true);
      expect(has(Role.ADMIN, Permission.RunbookPublish)).toBe(true);
      expect(has(Role.ADMIN, Permission.AuditRead)).toBe(true);
    });

    it('cannot change who is in the organization or what they may do', () => {
      // The OWNER/ADMIN split exists for exactly this: an operator manages services, an
      // owner manages people.
      expect(has(Role.ADMIN, Permission.MemberInvite)).toBe(false);
      expect(has(Role.ADMIN, Permission.MemberUpdateRole)).toBe(false);
      expect(has(Role.ADMIN, Permission.MemberRemove)).toBe(false);
      expect(has(Role.ADMIN, Permission.OrganizationUpdate)).toBe(false);
      expect(has(Role.ADMIN, Permission.OrganizationManageSecurity)).toBe(false);
    });
  });

  describe('API key scopes', () => {
    it('grants an ingestion key only what ingestion needs', () => {
      const granted = permissionsForScopes([ApiKeyScope.AlertsIngest]);

      expect(granted.has(Permission.AlertIngest)).toBe(true);
      expect(granted.has(Permission.ServiceRead)).toBe(true);
      // The blast radius of a leaked ingestion key: it can create noise, and nothing else.
      expect(granted.has(Permission.IncidentRead)).toBe(false);
      expect(granted.has(Permission.AuditRead)).toBe(false);
      expect(granted.has(Permission.ApiKeyWrite)).toBe(false);
    });

    it('never grants a permission a RESPONDER does not have', () => {
      // Machine credentials must stay strictly weaker than the weakest role that can act,
      // otherwise a key becomes a way around the role model.
      const everyScope = permissionsForScopes(ALL_API_KEY_SCOPES);
      const responder = permissionsForRole(Role.RESPONDER);

      for (const permission of everyScope) {
        expect(responder.has(permission)).toBe(true);
      }
    });

    it('never grants any member-management or credential permission', () => {
      const everyScope = permissionsForScopes(ALL_API_KEY_SCOPES);
      for (const permission of [
        Permission.MemberInvite,
        Permission.MemberUpdateRole,
        Permission.ApiKeyWrite,
        Permission.WebhookWrite,
        Permission.AuditRead,
        Permission.OrganizationUpdate,
      ]) {
        expect(everyScope.has(permission)).toBe(false);
      }
    });

    it('unions the permissions of several scopes', () => {
      const granted = permissionsForScopes([ApiKeyScope.AlertsIngest, ApiKeyScope.IncidentsRead]);
      expect(granted.has(Permission.AlertIngest)).toBe(true);
      expect(granted.has(Permission.IncidentRead)).toBe(true);
    });

    it('ignores an unrecognised scope rather than failing open', () => {
      expect(permissionsForScopes(['incidents:delete-everything']).size).toBe(0);
      expect(permissionsForScopes([]).size).toBe(0);
    });

    it('recognises exactly the published scopes', () => {
      for (const scope of ALL_API_KEY_SCOPES) expect(isApiKeyScope(scope)).toBe(true);
      expect(isApiKeyScope('admin')).toBe(false);
      expect(isApiKeyScope('*')).toBe(false);
    });
  });

  it('defines a permission set for every role in the schema', () => {
    for (const role of Object.values(Role)) {
      expect(ROLE_PERMISSIONS[role]).toBeDefined();
      expect(ROLE_PERMISSIONS[role].size).toBeGreaterThan(0);
    }
  });
});
