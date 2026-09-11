import { Injectable } from '@nestjs/common';
import { ActorType, type Organization, Role } from '@prisma/client';
import { PrismaService } from '../database/prisma.service';
import { PasswordService } from '../common/crypto/password.service';
import { generateToken } from '../common/crypto/crypto.util';
import { AuditService } from '../audit/audit.service';
import { AuditAction } from '../audit/audit-actions';
import { isUniqueViolation } from '../database/prisma-errors';
import {
  ConflictError,
  ErrorCode,
  ForbiddenError,
  NotFoundError,
  UnprocessableError,
} from '../common/errors/app-error';
import { ROLE_RANK } from '../auth/rbac/permissions';
import type { UserPrincipal } from '../auth/principal';

/** An invitation stays open for a week, after which the inviter has to ask again. */
const INVITATION_TTL_MS = 7 * 24 * 3_600_000;

export interface MemberView {
  userId: string;
  email: string;
  name: string;
  role: Role;
  emailVerified: boolean;
  joinedAt: Date;
}

/**
 * Organization profile and membership.
 *
 * This is where privilege escalation would live if it lived anywhere, so the role rules
 * are explicit and checked in one place:
 *
 *  - Nobody may grant a role above their own.
 *  - Nobody may modify or remove a member who outranks them.
 *  - The last OWNER cannot be demoted or removed, because an organization with no owner
 *    cannot be administered or recovered.
 */
@Injectable()
export class OrganizationsService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly passwords: PasswordService,
    private readonly audit: AuditService,
  ) {}

  async find(organizationId: string): Promise<Organization> {
    const organization = await this.prisma.organization.findUnique({
      where: { id: organizationId },
    });
    if (!organization) throw new NotFoundError('Organization');
    return organization;
  }

  async update(
    organizationId: string,
    actor: UserPrincipal,
    input: { name?: string; plan?: string },
  ): Promise<Organization> {
    const organization = await this.prisma.organization.update({
      where: { id: organizationId },
      data: {
        ...(input.name !== undefined ? { name: input.name } : {}),
        ...(input.plan !== undefined ? { plan: input.plan } : {}),
      },
    });

    await this.audit.record({
      organizationId,
      action: AuditAction.OrganizationUpdated,
      resourceType: 'organization',
      resourceId: organizationId,
      metadata: { fields: Object.keys(input) },
      actor,
    });

    return organization;
  }

  async listMembers(organizationId: string): Promise<MemberView[]> {
    const memberships = await this.prisma.membership.findMany({
      where: { organizationId },
      include: { user: { select: { id: true, email: true, name: true, emailVerifiedAt: true } } },
      orderBy: { createdAt: 'asc' },
    });

    return memberships.map((membership) => ({
      userId: membership.user.id,
      email: membership.user.email,
      name: membership.user.name,
      role: membership.role,
      emailVerified: membership.user.emailVerifiedAt !== null,
      joinedAt: membership.createdAt,
    }));
  }

  /**
   * Adds a member.
   *
   * There is no email transport in this project. An address with no account gets one,
   * with a generated one-time password the inviter passes on out of band.
   *
   * An address that already has an account gets a pending invitation instead, which the
   * account holder accepts while signed in as themselves. Adding them directly - what
   * this used to do - let any admin attach any account they could name by email to their
   * organization, then page that person through an escalation policy and learn their
   * user id, all without the person agreeing to anything.
   */
  async inviteMember(
    organizationId: string,
    actor: UserPrincipal,
    input: { email: string; name: string; role: Role },
  ): Promise<
    | { status: 'created'; userId: string; temporaryPassword: string }
    | { status: 'invited'; invitationId: string; expiresAt: Date }
  > {
    this.assertMayGrant(actor.role, input.role);

    const existing = await this.prisma.user.findUnique({
      where: { email: input.email },
      select: { id: true },
    });

    if (existing) {
      const alreadyMember = await this.prisma.membership.findUnique({
        where: { organizationId_userId: { organizationId, userId: existing.id } },
        select: { id: true },
      });
      if (alreadyMember) {
        throw new ConflictError(
          ErrorCode.RESOURCE_CONFLICT,
          'This user is already a member of the organization',
        );
      }

      const expiresAt = new Date(Date.now() + INVITATION_TTL_MS);
      // Re-inviting refreshes the offer rather than failing: the inviter's intent is
      // unchanged, and the role may have been corrected.
      const invitation = await this.prisma.$transaction(async (tx) => {
        const row = await tx.invitation.upsert({
          where: { organizationId_userId: { organizationId, userId: existing.id } },
          create: {
            organizationId,
            userId: existing.id,
            role: input.role,
            invitedById: actor.userId,
            expiresAt,
          },
          update: {
            role: input.role,
            invitedById: actor.userId,
            expiresAt,
            createdAt: new Date(),
          },
          select: { id: true, expiresAt: true },
        });
        await this.audit.recordInTransaction(tx, {
          organizationId,
          action: AuditAction.MemberInvited,
          resourceType: 'invitation',
          resourceId: row.id,
          metadata: { role: input.role, existingAccount: true },
          actor,
        });
        return row;
      });

      return { status: 'invited', invitationId: invitation.id, expiresAt: invitation.expiresAt };
    }

    const temporaryPassword = generateToken(18);
    const passwordHash = await this.passwords.hash(temporaryPassword);

    const user = await this.prisma
      .$transaction(async (tx) => {
        const created = await tx.user.create({
          data: { email: input.email, name: input.name, passwordHash },
        });
        await tx.membership.create({
          data: { organizationId, userId: created.id, role: input.role },
        });
        // Written in the same transaction: a membership that commits without its audit row
        // is precisely the gap an attacker would want.
        await this.audit.recordInTransaction(tx, {
          organizationId,
          action: AuditAction.MemberInvited,
          resourceType: 'membership',
          resourceId: created.id,
          metadata: { role: input.role, existingAccount: false },
          actor,
        });
        return created;
      })
      .catch((error: unknown) => {
        // Two admins inviting the same new address at once: one creates the account, the
        // other lands here. Retrying would take the existing-account path.
        if (isUniqueViolation(error)) {
          throw new ConflictError(
            ErrorCode.RESOURCE_CONFLICT,
            'An account for this address was created concurrently; retry the invitation',
          );
        }
        throw error;
      });

    return { status: 'created', userId: user.id, temporaryPassword };
  }

  /** Pending, unexpired invitations addressed to the signed-in account. */
  async listInvitationsFor(userId: string) {
    const rows = await this.prisma.invitation.findMany({
      where: { userId, expiresAt: { gt: new Date() } },
      select: {
        id: true,
        role: true,
        expiresAt: true,
        createdAt: true,
        organization: { select: { id: true, name: true, slug: true } },
      },
      orderBy: { createdAt: 'desc' },
      take: 100,
    });
    return rows;
  }

  /**
   * Turns an invitation into a membership. Only the invitee can do this: the lookup is
   * keyed on the authenticated user as well as the id, so someone else's invitation id
   * is indistinguishable from one that does not exist.
   */
  async acceptInvitation(
    userId: string,
    invitationId: string,
  ): Promise<{ organizationId: string }> {
    return this.prisma.$transaction(async (tx) => {
      const invitation = await tx.invitation.findFirst({
        where: { id: invitationId, userId, expiresAt: { gt: new Date() } },
      });
      if (!invitation) throw new NotFoundError('Invitation');

      // The delete is the claim. Two concurrent accepts both read the row; only one
      // deletes it, and the other sees a count of zero once the first commits.
      const claimed = await tx.invitation.deleteMany({ where: { id: invitation.id } });
      if (claimed.count === 0) throw new NotFoundError('Invitation');

      await tx.membership.create({
        data: { organizationId: invitation.organizationId, userId, role: invitation.role },
      });

      await this.audit.recordInTransaction(tx, {
        organizationId: invitation.organizationId,
        action: AuditAction.MemberInvitationAccepted,
        resourceType: 'membership',
        resourceId: userId,
        metadata: { role: invitation.role, invitationId: invitation.id },
        actor: { type: ActorType.USER, id: userId },
      });

      return { organizationId: invitation.organizationId };
    });
  }

  async declineInvitation(userId: string, invitationId: string): Promise<void> {
    const invitation = await this.prisma.invitation.findFirst({
      where: { id: invitationId, userId },
      select: { id: true, organizationId: true },
    });
    if (!invitation) throw new NotFoundError('Invitation');

    const deleted = await this.prisma.invitation.deleteMany({ where: { id: invitation.id } });
    if (deleted.count === 0) throw new NotFoundError('Invitation');

    await this.audit.record({
      organizationId: invitation.organizationId,
      action: AuditAction.MemberInvitationDeclined,
      resourceType: 'invitation',
      resourceId: invitation.id,
      actor: { type: ActorType.USER, id: userId },
    });
  }

  async changeRole(
    organizationId: string,
    actor: UserPrincipal,
    userId: string,
    role: Role,
  ): Promise<void> {
    const target = await this.prisma.membership.findUnique({
      where: { organizationId_userId: { organizationId, userId } },
      select: { role: true },
    });
    if (!target) throw new NotFoundError('Organization member');

    this.assertMayGrant(actor.role, role);
    this.assertOutranks(actor.role, target.role, 'change the role of');

    if (target.role === Role.OWNER && role !== Role.OWNER) {
      await this.assertNotLastOwner(organizationId, userId);
    }

    await this.prisma.$transaction(async (tx) => {
      await tx.membership.update({
        where: { organizationId_userId: { organizationId, userId } },
        data: { role },
      });
      await this.audit.recordInTransaction(tx, {
        organizationId,
        action: AuditAction.MemberRoleChanged,
        resourceType: 'membership',
        resourceId: userId,
        metadata: { from: target.role, to: role },
        actor,
      });
    });
  }

  async removeMember(organizationId: string, actor: UserPrincipal, userId: string): Promise<void> {
    const target = await this.prisma.membership.findUnique({
      where: { organizationId_userId: { organizationId, userId } },
      select: { role: true },
    });
    if (!target) throw new NotFoundError('Organization member');

    this.assertOutranks(actor.role, target.role, 'remove');
    if (target.role === Role.OWNER) await this.assertNotLastOwner(organizationId, userId);

    await this.prisma.$transaction(async (tx) => {
      await tx.membership.delete({
        where: { organizationId_userId: { organizationId, userId } },
      });
      await this.audit.recordInTransaction(tx, {
        organizationId,
        action: AuditAction.MemberRemoved,
        resourceType: 'membership',
        resourceId: userId,
        metadata: { role: target.role },
        actor,
      });
    });
  }

  /** Nobody hands out authority they do not have. */
  private assertMayGrant(actorRole: Role, targetRole: Role): void {
    if (ROLE_RANK[targetRole] > ROLE_RANK[actorRole]) {
      throw new ForbiddenError(
        ErrorCode.INSUFFICIENT_ROLE,
        `A ${actorRole} cannot grant the ${targetRole} role`,
      );
    }
  }

  /** An ADMIN must not be able to demote or remove an OWNER. */
  private assertOutranks(actorRole: Role, targetRole: Role, verb: string): void {
    if (ROLE_RANK[targetRole] > ROLE_RANK[actorRole]) {
      throw new ForbiddenError(
        ErrorCode.INSUFFICIENT_ROLE,
        `A ${actorRole} cannot ${verb} a ${targetRole}`,
      );
    }
  }

  private async assertNotLastOwner(organizationId: string, userId: string): Promise<void> {
    const otherOwners = await this.prisma.membership.count({
      where: { organizationId, role: Role.OWNER, userId: { not: userId } },
    });
    if (otherOwners === 0) {
      throw new UnprocessableError(
        ErrorCode.LAST_OWNER,
        'An organization must always have at least one owner',
      );
    }
  }

  /** Used by the guard-level tenant check and by tests. */
  async isMember(organizationId: string, userId: string): Promise<boolean> {
    const membership = await this.prisma.membership.findUnique({
      where: { organizationId_userId: { organizationId, userId } },
      select: { id: true },
    });
    return membership !== null;
  }
}
