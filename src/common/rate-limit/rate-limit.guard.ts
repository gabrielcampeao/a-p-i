import { type CanActivate, type ExecutionContext, Injectable, SetMetadata } from '@nestjs/common';
import { Reflector } from '@nestjs/core';
import type { Request, Response } from 'express';
import { AppConfigService } from '../../config/app-config.service';
import { MetricsService } from '../../metrics/metrics.service';
import { TooManyRequestsError } from '../errors/app-error';
import { sha256 } from '../crypto/crypto.util';
import type { Principal } from '../../auth/principal';
import { RateLimiterService } from './rate-limiter.service';

export type RateLimitPolicy =
  'global' | 'login' | 'registration' | 'passwordReset' | 'alertIngest' | 'memberInvite';

export const RATE_LIMIT_KEY = 'rateLimit:policy';

/**
 * Applies a named policy to a route. Without it a route falls under the global policy,
 * so every endpoint has some limit.
 */
export const RateLimit = (policy: RateLimitPolicy) => SetMetadata(RATE_LIMIT_KEY, policy);

@Injectable()
export class RateLimitGuard implements CanActivate {
  constructor(
    private readonly reflector: Reflector,
    private readonly limiter: RateLimiterService,
    private readonly config: AppConfigService,
    private readonly metrics: MetricsService,
  ) {}

  async canActivate(context: ExecutionContext): Promise<boolean> {
    if (context.getType() !== 'http') return true;

    const http = context.switchToHttp();
    const request = http.getRequest<Request & { principal?: Principal }>();
    const response = http.getResponse<Response>();

    const policy =
      this.reflector.getAllAndOverride<RateLimitPolicy>(RATE_LIMIT_KEY, [
        context.getHandler(),
        context.getClass(),
      ]) ?? 'global';

    const rule = this.config.rateLimits[policy];
    const decision = await this.limiter.consume(
      `${policy}:${this.identity(request, policy)}`,
      rule.limit,
      rule.windowSeconds,
    );

    response.setHeader('RateLimit-Limit', decision.limit);
    response.setHeader('RateLimit-Remaining', decision.remaining);
    response.setHeader(
      'RateLimit-Reset',
      Math.ceil((decision.resetAt.getTime() - Date.now()) / 1000),
    );

    if (decision.allowed) return true;

    response.setHeader('Retry-After', decision.retryAfterSeconds);
    this.metrics.rateLimited.inc({ policy });
    throw new TooManyRequestsError(
      `Too many requests. Retry in ${decision.retryAfterSeconds} seconds.`,
    );
  }

  /**
   * What counts as "one caller".
   *
   * Authenticated traffic is bucketed by principal, so one noisy tenant cannot exhaust
   * another tenant's budget by sharing an egress IP. Unauthenticated traffic has only the
   * client IP to go on.
   *
   * Registration is bucketed by IP only; see below.
   *
   * Login is bucketed by IP *and* the submitted email: by email alone, an attacker could
   * lock a victim out by spending their budget; by IP alone, a distributed spray would
   * get a fresh budget per source address.
   */
  private identity(request: Request & { principal?: Principal }, policy: RateLimitPolicy): string {
    const ip = request.ip ?? 'unknown';

    // Registration is bucketed by IP alone. It answers "an account with this email already
    // exists", which is necessary for a usable sign-up without an email transport, and a
    // per-email bucket would give an enumeration script a fresh budget for every address.
    if (policy === 'registration') return `ip:${ip}`;

    if (policy === 'login' || policy === 'passwordReset') {
      const body = request.body as { email?: unknown } | undefined;
      const email = typeof body?.email === 'string' ? body.email.toLowerCase() : '';
      // Hashed so an email address never lands in a Redis key, which shows up in
      // SCAN output, slow logs and monitoring dashboards.
      return `${ip}:${email ? sha256(email).slice(0, 16) : 'anonymous'}`;
    }

    const principal = request.principal;
    if (principal?.kind === 'apiKey') return `key:${principal.apiKeyId}`;
    if (principal?.kind === 'user') return `user:${principal.organizationId}:${principal.userId}`;

    return `ip:${ip}`;
  }
}
