import { type CanActivate, type ExecutionContext, Injectable } from '@nestjs/common';
import { Reflector } from '@nestjs/core';
import type { Request } from 'express';
import { PrismaService } from '../../database/prisma.service';
import { MetricsService } from '../../metrics/metrics.service';
import { ErrorCode, UnauthorizedError } from '../../common/errors/app-error';
import { RequestContextStore } from '../../common/context/request-context';
import { ApiKeysService } from '../../api-keys/api-keys.service';
import { ALLOW_API_KEY_KEY } from '../decorators/allow-api-key.decorator';
import { IS_PUBLIC_KEY } from '../decorators/public.decorator';
import type { ApiKeyPrincipal, Principal, UserPrincipal } from '../principal';
import { permissionsForRole, permissionsForScopes } from '../rbac/permissions';
import { TokenService } from '../token.service';

/**
 * Authentication for every HTTP route, registered globally so the default is "denied".
 * A new controller is protected the moment it is written; opting out takes an explicit
 * @Public().
 */
@Injectable()
export class AuthenticationGuard implements CanActivate {
  constructor(
    private readonly reflector: Reflector,
    private readonly tokens: TokenService,
    private readonly prisma: PrismaService,
    private readonly apiKeys: ApiKeysService,
    private readonly metrics: MetricsService,
  ) {}

  async canActivate(context: ExecutionContext): Promise<boolean> {
    if (context.getType() !== 'http') return true;

    const isPublic = this.reflector.getAllAndOverride<boolean>(IS_PUBLIC_KEY, [
      context.getHandler(),
      context.getClass(),
    ]);
    if (isPublic) return true;

    const request = context.switchToHttp().getRequest<Request & { principal?: Principal }>();
    const principal = await this.resolvePrincipal(request, context);

    request.principal = principal;

    // Make the actor visible to logs, audit writes and metrics for the rest of the
    // request without every service having to pass it down.
    RequestContextStore.patch({
      organizationId: principal.organizationId,
      userId: principal.kind === 'user' ? principal.userId : undefined,
      apiKeyId: principal.kind === 'apiKey' ? principal.apiKeyId : undefined,
    });

    return true;
  }

  private async resolvePrincipal(request: Request, context: ExecutionContext): Promise<Principal> {
    const apiKeyHeader = this.readApiKey(request);
    if (apiKeyHeader) {
      const allowsApiKey = this.reflector.getAllAndOverride<boolean>(ALLOW_API_KEY_KEY, [
        context.getHandler(),
        context.getClass(),
      ]);
      if (!allowsApiKey) {
        this.metrics.authFailures.inc({ reason: 'api_key_not_allowed' });
        throw new UnauthorizedError(
          ErrorCode.INSUFFICIENT_SCOPE,
          'This endpoint cannot be called with an API key',
        );
      }
      return this.authenticateApiKey(apiKeyHeader);
    }

    const bearer = this.readBearer(request);
    if (!bearer) {
      this.metrics.authFailures.inc({ reason: 'missing_credentials' });
      throw new UnauthorizedError();
    }
    return this.authenticateAccessToken(bearer);
  }

  private async authenticateAccessToken(token: string): Promise<UserPrincipal> {
    const claims = this.tokens.verifyAccessToken(token);

    // The token asserts a role; the database decides. Re-reading the membership on every
    // request means a demotion or removal takes effect immediately instead of lingering
    // for the remainder of the token's lifetime.
    const membership = await this.prisma.membership.findUnique({
      where: { organizationId_userId: { organizationId: claims.org, userId: claims.sub } },
      select: {
        role: true,
        organizationId: true,
        user: { select: { id: true, email: true, name: true, tokensValidFrom: true } },
      },
    });

    if (!membership) {
      this.metrics.authFailures.inc({ reason: 'membership_missing' });
      throw new UnauthorizedError(
        ErrorCode.NOT_A_MEMBER,
        'You are no longer a member of this organization',
      );
    }

    // Password changes and "sign out everywhere" move this timestamp forward, which
    // invalidates tokens already issued without needing a per-token blocklist. The
    // second of slack absorbs the truncation of the iat claim to whole seconds.
    const issuedAtMs = claims.iat * 1000;
    if (issuedAtMs + 1000 < membership.user.tokensValidFrom.getTime()) {
      this.metrics.authFailures.inc({ reason: 'token_superseded' });
      throw new UnauthorizedError(ErrorCode.SESSION_REVOKED, 'Session has been revoked');
    }

    return {
      kind: 'user',
      userId: membership.user.id,
      email: membership.user.email,
      name: membership.user.name,
      organizationId: membership.organizationId,
      role: membership.role,
      sessionId: claims.sid,
      permissions: permissionsForRole(membership.role),
    };
  }

  private async authenticateApiKey(rawKey: string): Promise<ApiKeyPrincipal> {
    const record = await this.apiKeys.authenticate(rawKey);
    if (!record) {
      this.metrics.authFailures.inc({ reason: 'api_key_invalid' });
      throw new UnauthorizedError(
        ErrorCode.TOKEN_INVALID,
        'API key is invalid or has been revoked',
      );
    }

    this.apiKeys.touch(record.id);

    return {
      kind: 'apiKey',
      apiKeyId: record.id,
      name: record.name,
      organizationId: record.organizationId,
      scopes: record.scopes,
      permissions: permissionsForScopes(record.scopes),
    };
  }

  private readBearer(request: Request): string | null {
    const header = request.headers.authorization;
    if (!header) return null;
    const [scheme, value] = header.split(' ');
    return scheme?.toLowerCase() === 'bearer' && value ? value : null;
  }

  private readApiKey(request: Request): string | null {
    const header = request.headers['x-api-key'];
    if (typeof header === 'string' && header.length > 0) return header;

    // Also accepted as `Authorization: ApiKey <key>`, which is friendlier to clients
    // that only expose one auth header.
    const authorization = request.headers.authorization;
    if (authorization) {
      const [scheme, value] = authorization.split(' ');
      if (scheme?.toLowerCase() === 'apikey' && value) return value;
    }
    return null;
  }
}
