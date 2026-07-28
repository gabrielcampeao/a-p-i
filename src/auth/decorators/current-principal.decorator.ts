import { createParamDecorator, type ExecutionContext } from '@nestjs/common';
import type { Request } from 'express';
import { ErrorCode, UnauthorizedError } from '../../common/errors/app-error';
import { isUserPrincipal, type Principal, type UserPrincipal } from '../principal';

export const PRINCIPAL_PROPERTY = 'principal';

function read(context: ExecutionContext): Principal {
  const request = context.switchToHttp().getRequest<Request & { principal?: Principal }>();
  const principal = request.principal;
  // Unreachable through the guard chain; throwing beats a non-null assertion that would
  // silently hand a controller `undefined` if someone forgets to register the guard.
  if (!principal) throw new UnauthorizedError();
  return principal;
}

/** The authenticated caller: a user session or an API key. */
export const CurrentPrincipal = createParamDecorator(
  (_data: unknown, context: ExecutionContext): Principal => read(context),
);

/**
 * The tenant every query in the handler must be scoped to. Taking it from the verified
 * principal - never from a path parameter, query string or header - is what makes
 * cross-tenant access impossible rather than merely unlikely.
 */
export const CurrentOrg = createParamDecorator(
  (_data: unknown, context: ExecutionContext): string => read(context).organizationId,
);

/** For routes that are meaningless without a human actor, such as "assign to me". */
export const CurrentUser = createParamDecorator(
  (_data: unknown, context: ExecutionContext): UserPrincipal => {
    const principal = read(context);
    if (!isUserPrincipal(principal)) {
      throw new UnauthorizedError(
        ErrorCode.INSUFFICIENT_SCOPE,
        'This endpoint requires a user session, not an API key',
      );
    }
    return principal;
  },
);
