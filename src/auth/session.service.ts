import { Injectable, Logger } from '@nestjs/common';
import type { Prisma } from '@prisma/client';
import { randomUUID } from 'node:crypto';
import { PrismaService } from '../database/prisma.service';
import { AppConfigService } from '../config/app-config.service';
import { MetricsService } from '../metrics/metrics.service';
import { ErrorCode, UnauthorizedError } from '../common/errors/app-error';
import { addDuration } from '../common/time/duration';
import { TokenService } from './token.service';

type RefreshTokenClaims = ReturnType<TokenService['verifyRefreshToken']>;
type Db = Prisma.TransactionClient;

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

export type OwnedRevocationOutcome = 'revoked' | 'already_revoked' | 'invalid' | 'not_owner';

type RotationOutcome =
  | { kind: 'rotated'; issued: IssuedSession; userId: string; organizationId: string | null }
  | { kind: 'unknown' }
  | { kind: 'revoked' }
  | { kind: 'expired' }
  | { kind: 'reused'; userId: string; family: string };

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
 *
 * Concurrency. Rotation appends a row; revocation updates rows. Under READ COMMITTED an
 * UPDATE does not see a row inserted by a transaction that commits after the UPDATE's
 * snapshot was taken, so a logout (or password reset) racing a refresh could revoke the
 * chain and still leave the freshly appended child live. Both sides therefore lock the
 * user's row first: rotation takes FOR SHARE (concurrent refreshes do not block each
 * other), revocation takes FOR UPDATE and only then runs its UPDATE as a new statement,
 * whose snapshot includes every child committed while it waited.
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

  /** Starts a new chain, signed into one organization. Called on login and registration. */
  async issue(
    userId: string,
    organizationId: string,
    context: SessionContext = {},
  ): Promise<IssuedSession> {
    return this.append(this.prisma, { userId, organizationId, family: randomUUID(), context });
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
  ): Promise<IssuedSession & { userId: string; organizationId: string | null }> {
    const claims = this.tokens.verifyRefreshToken(refreshToken);
    const tokenHash = this.tokens.hashRefreshToken(refreshToken);

    const outcome = await this.prisma.$transaction(async (tx): Promise<RotationOutcome> => {
      await this.lockUser(tx, claims.sub, 'FOR SHARE');

      const session = await tx.session.findUnique({ where: { tokenHash } });
      if (!session || session.userId !== claims.sub || session.family !== claims.fam) {
        return { kind: 'unknown' };
      }
      if (session.revokedAt) return { kind: 'revoked' };
      if (session.expiresAt.getTime() <= Date.now()) return { kind: 'expired' };

      // The conditional update is the actual reuse detector: concurrent refreshes with the
      // same token hold compatible share locks, both pass the reads above, and exactly one
      // wins this UPDATE. The loser is - correctly - treated as replay.
      const claimed = await tx.session.updateMany({
        where: { id: session.id, rotatedAt: null, revokedAt: null },
        data: { rotatedAt: new Date(), lastUsedAt: new Date() },
      });
      if (claimed.count === 0) {
        return { kind: 'reused', userId: session.userId, family: session.family };
      }

      const issued = await this.append(tx, {
        userId: session.userId,
        organizationId: session.organizationId,
        family: session.family,
        parentSessionId: session.id,
        context,
      });
      return {
        kind: 'rotated',
        issued,
        userId: session.userId,
        organizationId: session.organizationId,
      };
    });

    switch (outcome.kind) {
      case 'rotated':
        return {
          ...outcome.issued,
          userId: outcome.userId,
          organizationId: outcome.organizationId,
        };

      case 'unknown':
        // Signature checks out but the row is gone. The only way to hold a validly signed
        // token with no session is to have captured one we already erased, so it is
        // treated exactly like replay of a rotated token.
        await this.revokeFamily(claims.sub, claims.fam, 'unknown_token_presented');
        this.metrics.authFailures.inc({ reason: 'refresh_unknown' });
        throw new UnauthorizedError(
          ErrorCode.REFRESH_TOKEN_REUSED,
          'Refresh token is no longer valid; all sessions for this device were revoked',
        );

      case 'revoked':
        this.metrics.authFailures.inc({ reason: 'refresh_revoked' });
        throw new UnauthorizedError(ErrorCode.SESSION_REVOKED, 'Session has been revoked');

      case 'expired':
        this.metrics.authFailures.inc({ reason: 'refresh_expired' });
        throw new UnauthorizedError(ErrorCode.TOKEN_EXPIRED, 'Refresh token has expired');

      case 'reused':
        await this.revokeFamily(outcome.userId, outcome.family, 'refresh_token_reuse_detected');
        this.metrics.authFailures.inc({ reason: 'refresh_reuse' });
        this.logger.warn(
          `Refresh token reuse detected for user ${outcome.userId}; family ${outcome.family} revoked`,
        );
        throw new UnauthorizedError(
          ErrorCode.REFRESH_TOKEN_REUSED,
          'Refresh token has already been used; all sessions for this device were revoked',
        );
    }
  }

  private async append(
    db: Db,
    input: {
      userId: string;
      organizationId: string | null;
      family: string;
      parentSessionId?: string;
      context: SessionContext;
    },
  ): Promise<IssuedSession> {
    const sessionId = randomUUID();
    const expiresAt = addDuration(new Date(), this.config.refreshTokenTtl);

    const refreshToken = this.tokens.signRefreshToken({
      userId: input.userId,
      sessionId,
      family: input.family,
    });

    await db.session.create({
      data: {
        id: sessionId,
        userId: input.userId,
        organizationId: input.organizationId,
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

  /**
   * Ends the chain a refresh token belongs to, but only when that chain belongs to
   * `userId` - the principal proven by the access token on the request, never anything
   * read from the refresh token alone.
   *
   * Logout used to revoke whatever family the presented token named. The endpoint is
   * authenticated, but nothing tied the refresh token to the caller, so any signed-in user
   * holding someone else's refresh token (a leaked log line, a shared machine) could end
   * that person's session - across organizations, since sessions are per user. Ownership
   * is now checked twice: the signed `sub` claim, and the stored row the token hashes to.
   *
   * Returns the outcome so the caller can audit real revocations and nothing else. Never
   * throws for a bad token: logout stays idempotent, and its response must not become an
   * oracle for whether some other user's token is still live.
   */
  async revokeOwnedFamily(
    refreshToken: string,
    userId: string,
    reason: string,
  ): Promise<{ outcome: OwnedRevocationOutcome; family?: string }> {
    let claims: RefreshTokenClaims;
    try {
      claims = this.tokens.verifyRefreshToken(refreshToken);
    } catch {
      // Malformed, badly signed or expired. An expired chain can no longer be used, so
      // there is nothing left to revoke.
      return { outcome: 'invalid' };
    }

    if (claims.sub !== userId) return this.foreignLogout(userId);

    const session = await this.prisma.session.findUnique({
      where: { tokenHash: this.tokens.hashRefreshToken(refreshToken) },
      select: { userId: true, family: true },
    });

    if (session && session.userId !== userId) return this.foreignLogout(userId);

    // A signed token whose row is gone was already purged; a row whose family disagrees
    // with the signed claim should be impossible. Either way nothing is provably owned.
    if (!session || session.family !== claims.fam) return { outcome: 'invalid' };

    const count = await this.revokeFamily(userId, session.family, reason);
    return { outcome: count > 0 ? 'revoked' : 'already_revoked', family: session.family };
  }

  private foreignLogout(userId: string): { outcome: OwnedRevocationOutcome } {
    this.metrics.authFailures.inc({ reason: 'logout_foreign_token' });
    // Deliberately no token, family or target user in the log line.
    this.logger.warn(`User ${userId} attempted to log out a session that is not theirs`);
    return { outcome: 'not_owner' };
  }

  /**
   * Ends one device's chain for a known owner. Callers must already have established that
   * the family belongs to `userId`: reuse detection in rotate(), refresh for a user who
   * lost their membership, and revokeOwnedFamily. `userId` is in the WHERE clause as well,
   * so a wrong pairing revokes nothing rather than someone else's chain.
   *
   * Returns how many rows were revoked.
   */
  async revokeFamily(userId: string, family: string, reason: string): Promise<number> {
    return this.prisma.$transaction(async (tx) => {
      await this.lockUser(tx, userId, 'FOR UPDATE');
      const result = await tx.session.updateMany({
        where: { family, userId, revokedAt: null },
        data: { revokedAt: new Date(), revokedReason: reason },
      });
      return result.count;
    });
  }

  /**
   * Ends every chain for a user and invalidates access tokens already in flight by
   * moving tokensValidFrom forward - otherwise a stolen access token stays usable for
   * the rest of its 15 minutes after a password reset.
   */
  async revokeAllForUser(userId: string, reason: string): Promise<void> {
    await this.prisma.$transaction(async (tx) => {
      const now = new Date();
      // The user row is updated first, which takes its lock before the session UPDATE
      // runs; see the class comment for why the order matters.
      await tx.user.update({ where: { id: userId }, data: { tokensValidFrom: now } });
      await tx.session.updateMany({
        where: { userId, revokedAt: null },
        data: { revokedAt: now, revokedReason: reason },
      });
    });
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

  private async lockUser(tx: Db, userId: string, mode: 'FOR SHARE' | 'FOR UPDATE'): Promise<void> {
    // Two literal statements rather than an interpolated lock clause: the mode is not a
    // bind parameter, and nothing that reaches SQL text should be built from strings.
    if (mode === 'FOR SHARE') {
      await tx.$queryRaw`SELECT 1 FROM users WHERE id = ${userId}::uuid FOR SHARE`;
    } else {
      await tx.$queryRaw`SELECT 1 FROM users WHERE id = ${userId}::uuid FOR UPDATE`;
    }
  }
}
