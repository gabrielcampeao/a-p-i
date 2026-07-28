import { Injectable, Logger } from '@nestjs/common';
import { randomUUID } from 'node:crypto';
import { PrismaService } from '../database/prisma.service';
import { AppConfigService } from '../config/app-config.service';
import { MetricsService } from '../metrics/metrics.service';
import { ErrorCode, UnauthorizedError } from '../common/errors/app-error';
import { addDuration } from '../common/time/duration';
import { TokenService } from './token.service';

export interface SessionContext {
  ipAddress?: string;
  userAgent?: string;
}

export interface IssuedSession {
  sessionId: string;
  family: string;
  refreshToken: string;
  expiresAt: Date;
}

/**
 * Refresh-token lifecycle.
 *
 * The model is a per-device chain: logging in starts a `family`, and every refresh marks
 * the current row rotated and appends a child. That gives us a property a bare
 * "long-lived refresh token" cannot have - if a token that was already rotated is ever
 * presented again, we know a copy exists somewhere it should not, and we burn the whole
 * chain rather than guess which holder is the legitimate one.
 *
 * This is OAuth 2.0 BCP refresh-token rotation with reuse detection; see docs/SECURITY.md.
 */
@Injectable()
export class SessionService {
  private readonly logger = new Logger(SessionService.name);

  constructor(
    private readonly prisma: PrismaService,
    private readonly tokens: TokenService,
    private readonly config: AppConfigService,
    private readonly metrics: MetricsService,
  ) {}

  /** Starts a new chain. Called on login only. */
  async issue(userId: string, context: SessionContext = {}): Promise<IssuedSession> {
    return this.append({ userId, family: randomUUID(), context });
  }

  /**
   * Verifies and consumes a refresh token, returning a fresh one.
   *
   * Every failure path here is a 401 with a distinct code, because the operator needs to
   * tell "your token aged out" apart from "someone is replaying your token".
   */
  async rotate(
    refreshToken: string,
    context: SessionContext = {},
  ): Promise<IssuedSession & { userId: string }> {
    const claims = this.tokens.verifyRefreshToken(refreshToken);
    const tokenHash = this.tokens.hashRefreshToken(refreshToken);

    const session = await this.prisma.session.findUnique({ where: { tokenHash } });

    // Signature checks out but the row is gone. The only way to hold a validly signed
    // token with no session is to have captured one we already erased, so it is treated
    // exactly like replay of a rotated token.
    if (!session) {
      await this.revokeFamily(claims.fam, 'unknown_token_presented');
      this.metrics.authFailures.inc({ reason: 'refresh_unknown' });
      throw new UnauthorizedError(
        ErrorCode.REFRESH_TOKEN_REUSED,
        'Refresh token is no longer valid; all sessions for this device were revoked',
      );
    }

    if (session.revokedAt) {
      this.metrics.authFailures.inc({ reason: 'refresh_revoked' });
      throw new UnauthorizedError(ErrorCode.SESSION_REVOKED, 'Session has been revoked');
    }

    if (session.expiresAt.getTime() <= Date.now()) {
      this.metrics.authFailures.inc({ reason: 'refresh_expired' });
      throw new UnauthorizedError(ErrorCode.TOKEN_EXPIRED, 'Refresh token has expired');
    }

    // The conditional update is the actual reuse detector, not the rotatedAt read above:
    // two concurrent refreshes with the same token both pass the read, and exactly one
    // wins this UPDATE. The loser is - correctly - treated as replay.
    const claimed = await this.prisma.session.updateMany({
      where: { id: session.id, rotatedAt: null, revokedAt: null },
      data: { rotatedAt: new Date(), lastUsedAt: new Date() },
    });

    if (claimed.count === 0) {
      await this.revokeFamily(session.family, 'refresh_token_reuse_detected');
      this.metrics.authFailures.inc({ reason: 'refresh_reuse' });
      this.logger.warn(
        `Refresh token reuse detected for user ${session.userId}; family ${session.family} revoked`,
      );
      throw new UnauthorizedError(
        ErrorCode.REFRESH_TOKEN_REUSED,
        'Refresh token has already been used; all sessions for this device were revoked',
      );
    }

    const issued = await this.append({
      userId: session.userId,
      family: session.family,
      parentSessionId: session.id,
      context,
    });

    return { ...issued, userId: session.userId };
  }

  private async append(input: {
    userId: string;
    family: string;
    parentSessionId?: string;
    context: SessionContext;
  }): Promise<IssuedSession> {
    const sessionId = randomUUID();
    const expiresAt = addDuration(new Date(), this.config.refreshTokenTtl);

    const refreshToken = this.tokens.signRefreshToken({
      userId: input.userId,
      sessionId,
      family: input.family,
    });

    await this.prisma.session.create({
      data: {
        id: sessionId,
        userId: input.userId,
        family: input.family,
        tokenHash: this.tokens.hashRefreshToken(refreshToken),
        parentSessionId: input.parentSessionId ?? null,
        ipAddress: input.context.ipAddress ?? null,
        userAgent: input.context.userAgent?.slice(0, 512) ?? null,
        expiresAt,
      },
    });

    return { sessionId, family: input.family, refreshToken, expiresAt };
  }

  /** Ends one device's chain. Used by logout. */
  async revokeFamily(family: string, reason: string): Promise<void> {
    await this.prisma.session.updateMany({
      where: { family, revokedAt: null },
      data: { revokedAt: new Date(), revokedReason: reason },
    });
  }

  /**
   * Ends every chain for a user and invalidates access tokens already in flight by
   * moving tokensValidFrom forward - otherwise a stolen access token stays usable for
   * the rest of its 15 minutes after a password reset.
   */
  async revokeAllForUser(userId: string, reason: string): Promise<void> {
    const now = new Date();
    await this.prisma.$transaction([
      this.prisma.session.updateMany({
        where: { userId, revokedAt: null },
        data: { revokedAt: now, revokedReason: reason },
      }),
      this.prisma.user.update({ where: { id: userId }, data: { tokensValidFrom: now } }),
    ]);
  }

  async listActiveSessions(userId: string) {
    return this.prisma.session.findMany({
      where: { userId, revokedAt: null, rotatedAt: null, expiresAt: { gt: new Date() } },
      select: {
        id: true,
        family: true,
        ipAddress: true,
        userAgent: true,
        createdAt: true,
        lastUsedAt: true,
        expiresAt: true,
      },
      orderBy: { createdAt: 'desc' },
      take: 50,
    });
  }

  /**
   * Housekeeping for expired and long-since-rotated rows. A session table that only
   * grows eventually makes the tokenHash lookup slower than the request it guards.
   */
  async purgeExpired(before = new Date()): Promise<number> {
    const result = await this.prisma.session.deleteMany({
      where: { expiresAt: { lt: before } },
    });
    return result.count;
  }
}
