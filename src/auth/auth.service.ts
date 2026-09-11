import { Injectable, Logger } from '@nestjs/common';
import { ActorType, Role } from '@prisma/client';
import { PrismaService } from '../database/prisma.service';
import { AppConfigService } from '../config/app-config.service';
import { MetricsService } from '../metrics/metrics.service';
import { AuditService } from '../audit/audit.service';
import { AuditAction } from '../audit/audit-actions';
import { PasswordService } from '../common/crypto/password.service';
import { generateToken, sha256 } from '../common/crypto/crypto.util';
import { addDuration, parseDuration } from '../common/time/duration';
import { isUniqueViolation } from '../database/prisma-errors';
import {
  BadRequestError,
  ConflictError,
  ErrorCode,
  UnauthorizedError,
} from '../common/errors/app-error';
import type {
  LoginDto,
  RegisterDto,
  RequestPasswordResetDto,
  ResetPasswordDto,
} from './dto/auth.dto';
import { SessionService, type SessionContext } from './session.service';
import { TokenService } from './token.service';

export interface AuthTokens {
  accessToken: string;
  refreshToken: string;
  tokenType: 'Bearer';
  expiresIn: number;
  organizationId: string;
  role: Role;
  userId: string;
}

/**
 * Registration, login and credential recovery.
 *
 * Two rules run through all of it. First, nothing here tells an anonymous caller whether
 * an email address is registered - not through the status code, not through the message,
 * and not through how long the request takes. Second, anything that changes a credential
 * ends every existing session, because a password reset that leaves the attacker's
 * session alive has not actually recovered the account.
 */
@Injectable()
export class AuthService {
  private readonly logger = new Logger(AuthService.name);

  constructor(
    private readonly prisma: PrismaService,
    private readonly passwords: PasswordService,
    private readonly tokens: TokenService,
    private readonly sessions: SessionService,
    private readonly audit: AuditService,
    private readonly config: AppConfigService,
    private readonly metrics: MetricsService,
  ) {}

  /**
   * Creates an organization and its first user, who becomes the OWNER.
   *
   * Both rows are written in one transaction: an organization with no owner is
   * unreachable and unrecoverable, and a user with no membership cannot log in anywhere.
   */
  async register(dto: RegisterDto, context: SessionContext): Promise<AuthTokens> {
    const slug = dto.organizationSlug ?? this.slugify(dto.organizationName);
    const passwordHash = await this.passwords.hash(dto.password);

    const { user, organization } = await this.prisma
      .$transaction(async (tx) => {
        const organization = await tx.organization.create({
          data: { name: dto.organizationName, slug },
        });

        const user = await tx.user.create({
          data: { email: dto.email, name: dto.name, passwordHash },
        });

        await tx.membership.create({
          data: { organizationId: organization.id, userId: user.id, role: Role.OWNER },
        });

        await this.audit.recordInTransaction(tx, {
          organizationId: organization.id,
          action: AuditAction.OrganizationCreated,
          resourceType: 'organization',
          resourceId: organization.id,
          metadata: { slug },
          actor: { type: ActorType.USER, id: user.id, label: user.email },
        });

        return { user, organization };
      })
      .catch((error: unknown) => {
        // Registration is the one place where naming the conflict is right: the caller
        // is choosing these values, and hiding the reason just produces a support ticket.
        if (isUniqueViolation(error, 'slug')) {
          throw new ConflictError(
            ErrorCode.ORGANIZATION_SLUG_TAKEN,
            `Organization slug "${slug}" is already taken`,
          );
        }
        if (isUniqueViolation(error, 'email')) {
          throw new ConflictError(
            ErrorCode.EMAIL_ALREADY_REGISTERED,
            'An account with this email already exists',
          );
        }
        throw error;
      });

    await this.issueEmailVerificationToken(user.id);
    await this.audit.record({
      organizationId: organization.id,
      action: AuditAction.UserRegistered,
      resourceType: 'user',
      resourceId: user.id,
      actor: { type: ActorType.USER, id: user.id, label: user.email },
    });

    return this.mintTokens(user.id, organization.id, Role.OWNER, context);
  }

  async login(dto: LoginDto, context: SessionContext): Promise<AuthTokens> {
    const user = await this.prisma.user.findUnique({
      where: { email: dto.email },
      include: {
        memberships: {
          select: { organizationId: true, role: true, organization: { select: { slug: true } } },
        },
      },
    });

    if (!user) {
      // Hash a throwaway value so a missing account costs the same as a wrong password.
      // Without this, response time alone enumerates registered addresses.
      await this.passwords.burnTime(dto.password);
      this.metrics.authFailures.inc({ reason: 'unknown_email' });
      throw new UnauthorizedError(ErrorCode.INVALID_CREDENTIALS, 'Invalid email or password');
    }

    const valid = await this.passwords.verify(user.passwordHash, dto.password);
    if (!valid) {
      this.metrics.authFailures.inc({ reason: 'bad_password' });
      await this.audit
        .record({
          // Recorded against the organization the account belongs to, so an operator can
          // see a brute-force attempt against their own tenant.
          organizationId: user.memberships[0]?.organizationId ?? '',
          action: AuditAction.UserLoginFailed,
          resourceType: 'user',
          resourceId: user.id,
          actor: { type: ActorType.USER, id: user.id, label: user.email },
        })
        .catch(() => undefined);
      throw new UnauthorizedError(ErrorCode.INVALID_CREDENTIALS, 'Invalid email or password');
    }

    const membership = this.selectMembership(user.memberships, dto.organizationSlug);

    const tokens = await this.mintTokens(
      user.id,
      membership.organizationId,
      membership.role,
      context,
    );

    await this.audit.record({
      organizationId: membership.organizationId,
      action: AuditAction.UserLogin,
      resourceType: 'user',
      resourceId: user.id,
      actor: { type: ActorType.USER, id: user.id, label: user.email },
    });

    return tokens;
  }

  async refresh(refreshToken: string, context: SessionContext): Promise<AuthTokens> {
    const rotated = await this.sessions.rotate(refreshToken, context);

    // The refresh token deliberately does not carry the role: it is re-read here so a
    // demotion between refreshes takes effect on the next token. The organization comes
    // from the session - refresh used to pick the user's oldest membership, which moved
    // anyone signed into a second organization back into their first one.
    const membership = await this.membershipForRefresh(rotated.userId, rotated.organizationId);

    if (!membership) {
      await this.sessions.revokeFamily(rotated.userId, rotated.family, 'no_membership');
      throw new UnauthorizedError(
        ErrorCode.NOT_A_MEMBER,
        'You are no longer a member of the organization this session was signed into',
      );
    }

    if (!rotated.organizationId) {
      // A chain from before sessions recorded their organization: pin it now, so it can
      // never be resolved differently on a later refresh.
      await this.prisma.session.update({
        where: { id: rotated.sessionId },
        data: { organizationId: membership.organizationId },
      });
    }

    return {
      accessToken: this.tokens.signAccessToken({
        userId: rotated.userId,
        organizationId: membership.organizationId,
        role: membership.role,
        sessionId: rotated.sessionId,
      }),
      refreshToken: rotated.refreshToken,
      tokenType: 'Bearer',
      expiresIn: Math.floor(parseDuration(this.config.accessTokenTtl) / 1000),
      organizationId: membership.organizationId,
      role: membership.role,
      userId: rotated.userId,
    };
  }

  /**
   * Ends the session chain the presented refresh token belongs to - provided it belongs to
   * the authenticated caller. Revoking the family rather than the single row is what stops
   * a token captured earlier in the chain from being usable after the user has signed out.
   *
   * Ownership comes from the verified access token (`userId`), not from the refresh token.
   * A token that is invalid, already revoked or someone else's gets the same 204 as a
   * real logout and changes nothing; only a real revocation is audited.
   */
  async logout(refreshToken: string, organizationId: string, userId: string): Promise<void> {
    const { outcome, family } = await this.sessions.revokeOwnedFamily(
      refreshToken,
      userId,
      'user_logout',
    );
    if (outcome !== 'revoked' || !family) return;

    await this.audit.record({
      organizationId,
      action: AuditAction.UserLogout,
      resourceType: 'session',
      resourceId: family,
      actor: { type: ActorType.USER, id: userId },
    });
  }

  /**
   * Always reports success.
   *
   * A reset endpoint that 404s on unknown addresses is a membership oracle, and it is
   * queried by exactly the people who should not have one.
   */
  async requestPasswordReset(dto: RequestPasswordResetDto): Promise<void> {
    const user = await this.prisma.user.findUnique({
      where: { email: dto.email },
      select: { id: true, memberships: { select: { organizationId: true }, take: 1 } },
    });
    if (!user) return;

    const token = generateToken(32);
    await this.prisma.passwordResetToken.create({
      data: {
        userId: user.id,
        tokenHash: sha256(token),
        expiresAt: addDuration(new Date(), this.config.passwordResetTtl),
      },
    });

    // No mail transport is wired up - that is an integration, not a backend concern for
    // this project. The token is logged in development so the flow is exercisable
    // end-to-end, and the log line is unreachable in production.
    if (!this.config.isProduction) {
      this.logger.debug(`Password reset token for ${dto.email}: ${token}`);
    }

    await this.audit.record({
      organizationId: user.memberships[0]?.organizationId ?? '',
      action: AuditAction.UserPasswordResetRequested,
      resourceType: 'user',
      resourceId: user.id,
      actor: { type: ActorType.SYSTEM },
    });
  }

  async resetPassword(dto: ResetPasswordDto): Promise<void> {
    const record = await this.prisma.passwordResetToken.findUnique({
      where: { tokenHash: sha256(dto.token) },
      include: { user: { select: { id: true, email: true } } },
    });

    if (!record || record.usedAt || record.expiresAt.getTime() <= Date.now()) {
      throw new BadRequestError(ErrorCode.TOKEN_INVALID, 'Reset token is invalid or has expired');
    }

    const passwordHash = await this.passwords.hash(dto.password);

    // Single-use is enforced by the conditional update, not by the read above: two
    // requests racing with the same token both pass the check, and only one updates.
    const consumed = await this.prisma.passwordResetToken.updateMany({
      where: { id: record.id, usedAt: null },
      data: { usedAt: new Date() },
    });
    if (consumed.count === 0) {
      throw new BadRequestError(ErrorCode.TOKEN_INVALID, 'Reset token has already been used');
    }

    await this.prisma.user.update({
      where: { id: record.user.id },
      data: { passwordHash },
    });

    // Whoever knew the old password - including an attacker - loses access now.
    await this.sessions.revokeAllForUser(record.user.id, 'password_reset');

    const membership = await this.prisma.membership.findFirst({
      where: { userId: record.user.id },
      select: { organizationId: true },
    });

    await this.audit.record({
      organizationId: membership?.organizationId ?? '',
      action: AuditAction.UserPasswordChanged,
      resourceType: 'user',
      resourceId: record.user.id,
      actor: { type: ActorType.USER, id: record.user.id, label: record.user.email },
    });
  }

  async verifyEmail(token: string): Promise<void> {
    const record = await this.prisma.emailVerificationToken.findUnique({
      where: { tokenHash: sha256(token) },
    });

    if (!record || record.usedAt || record.expiresAt.getTime() <= Date.now()) {
      throw new BadRequestError(
        ErrorCode.TOKEN_INVALID,
        'Verification token is invalid or has expired',
      );
    }

    await this.prisma.$transaction([
      this.prisma.emailVerificationToken.update({
        where: { id: record.id },
        data: { usedAt: new Date() },
      }),
      this.prisma.user.update({
        where: { id: record.userId },
        data: { emailVerifiedAt: new Date() },
      }),
    ]);
  }

  private async issueEmailVerificationToken(userId: string): Promise<string> {
    const token = generateToken(32);
    await this.prisma.emailVerificationToken.create({
      data: {
        userId,
        tokenHash: sha256(token),
        expiresAt: addDuration(new Date(), this.config.emailVerificationTtl),
      },
    });
    if (!this.config.isProduction) {
      this.logger.debug(`Email verification token for user ${userId}: ${token}`);
    }
    return token;
  }

  private selectMembership(
    memberships: Array<{ organizationId: string; role: Role; organization: { slug: string } }>,
    requestedSlug?: string,
  ): { organizationId: string; role: Role } {
    if (memberships.length === 0) {
      throw new UnauthorizedError(
        ErrorCode.NOT_A_MEMBER,
        'This account does not belong to any organization',
      );
    }

    if (requestedSlug) {
      const match = memberships.find((m) => m.organization.slug === requestedSlug);
      if (!match) {
        throw new UnauthorizedError(
          ErrorCode.NOT_A_MEMBER,
          'This account is not a member of that organization',
        );
      }
      return match;
    }

    if (memberships.length > 1) {
      // Picking one silently would sign the user into the wrong tenant, which is the
      // kind of mistake that is only noticed after they have changed something.
      throw new BadRequestError(
        ErrorCode.ORGANIZATION_CONTEXT_REQUIRED,
        'This account belongs to several organizations; specify organizationSlug',
        { details: { organizations: memberships.map((m) => m.organization.slug) } },
      );
    }

    return memberships[0] as { organizationId: string; role: Role };
  }

  /**
   * The membership a refresh should issue tokens for. A session that predates the
   * organization column is only resolved when the answer is unambiguous; a user with
   * several memberships has to sign in again and choose.
   */
  private async membershipForRefresh(userId: string, organizationId: string | null) {
    if (organizationId) {
      return this.prisma.membership.findUnique({
        where: { organizationId_userId: { organizationId, userId } },
        select: { organizationId: true, role: true },
      });
    }
    const memberships = await this.prisma.membership.findMany({
      where: { userId },
      select: { organizationId: true, role: true },
      take: 2,
    });
    return memberships.length === 1 ? memberships[0] : null;
  }

  private async mintTokens(
    userId: string,
    organizationId: string,
    role: Role,
    context: SessionContext,
  ): Promise<AuthTokens> {
    const session = await this.sessions.issue(userId, organizationId, context);

    return {
      accessToken: this.tokens.signAccessToken({
        userId,
        organizationId,
        role,
        sessionId: session.sessionId,
      }),
      refreshToken: session.refreshToken,
      tokenType: 'Bearer',
      expiresIn: Math.floor(parseDuration(this.config.accessTokenTtl) / 1000),
      organizationId,
      role,
      userId,
    };
  }

  private slugify(name: string): string {
    const slug = name
      .toLowerCase()
      .normalize('NFKD')
      .replace(/[̀-ͯ]/g, '')
      .replace(/[^a-z0-9]+/g, '-')
      .replace(/^-+|-+$/g, '')
      .slice(0, 63)
      .replace(/-+$/, '');

    if (!slug) {
      throw new BadRequestError(
        ErrorCode.VALIDATION_FAILED,
        'Could not derive a slug from the organization name; provide organizationSlug',
      );
    }
    return slug;
  }
}
