import { type CanActivate, type ExecutionContext, Injectable } from '@nestjs/common';
import { Reflector } from '@nestjs/core';
import type { Request } from 'express';
import { ErrorCode, ForbiddenError, UnauthorizedError } from '../../common/errors/app-error';
import { PERMISSIONS_KEY } from '../decorators/require-permissions.decorator';
import type { Principal } from '../principal';
import type { PermissionValue } from '../rbac/permissions';

/**
 * Enforces the permissions a route declares with @RequirePermissions.
 *
 * Runs after AuthenticationGuard, so a principal is always present. A route that
 * declares nothing is reachable by any authenticated member of the organization -
 * appropriate for reads that every role in the matrix already has.
 */
@Injectable()
export class PermissionsGuard implements CanActivate {
  constructor(private readonly reflector: Reflector) {}

  canActivate(context: ExecutionContext): boolean {
    if (context.getType() !== 'http') return true;

    const required = this.reflector.getAllAndOverride<PermissionValue[]>(PERMISSIONS_KEY, [
      context.getHandler(),
      context.getClass(),
    ]);
    if (!required || required.length === 0) return true;

    const request = context.switchToHttp().getRequest<Request & { principal?: Principal }>();
    const principal = request.principal;
    if (!principal) throw new UnauthorizedError();

    const missing = required.filter((permission) => !principal.permissions.has(permission));
    if (missing.length === 0) return true;

    // An API key failing a permission check is a scope problem, and saying so plainly
    // saves an integrator a long afternoon.
    if (principal.kind === 'apiKey') {
      throw new ForbiddenError(
        ErrorCode.INSUFFICIENT_SCOPE,
        'API key does not carry the scopes required for this operation',
        { details: { missing } },
      );
    }

    throw new ForbiddenError(
      ErrorCode.INSUFFICIENT_ROLE,
      `Role ${principal.role} is not permitted to perform this operation`,
      { details: { missing } },
    );
  }
}
