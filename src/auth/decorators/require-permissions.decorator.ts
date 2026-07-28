import { SetMetadata } from '@nestjs/common';
import type { PermissionValue } from '../rbac/permissions';

export const PERMISSIONS_KEY = 'auth:permissions';

/**
 * Declares what the caller must be allowed to do. All listed permissions are required,
 * not any of them - an endpoint that touches two resources needs rights to both.
 */
export const RequirePermissions = (...permissions: PermissionValue[]) =>
  SetMetadata(PERMISSIONS_KEY, permissions);
