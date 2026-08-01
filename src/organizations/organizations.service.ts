import { Injectable } from '@nestjs/common';
import { type Organization, Role } from '@prisma/client';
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
   * There is no email transport in this project, so an invitation is modelled as a direct
   * add with a generated one-time password that the inviter passes on out of band. The
   * authorization rules - which are the interesting part - are identical either way.
   */
  async inviteMember(
    organizationId: string,
    actor: UserPrincipal,
    input: { email: string; name: string; role: Role },
  ): Promise<{ userId: string; temporaryPassword?: string }> {
    this.assertMayGrant(actor.role, input.role);

    const existing = await this.prisma.user.findUnique({
      where: { email: input.email },
      select: { id: true },
    });

    if (existing) {
      try {
        await this.prisma.membership.create({
          data: { organizationId, userId: existing.id, role: input.role },
        });
      } catch (error) {
        if (isUniqueViolation(error)) {
          throw new ConflictError(
            ErrorCode.RESOURCE_CONFLICT,
            'This user is already a member of the organization',
          );
        }
        throw error;
      }

      await this.audit.record({
        organizationId,
        action: AuditAction.MemberInvited,
        resourceType: 'membership',
        resourceId: existing.id,
        metadata: { role: input.role, existingAccount: true },
        actor,
      });

      return { userId: existing.id };
    }

    const temporaryPassword = generateToken(18);
    const passwordHash = await this.passwords.hash(temporaryPassword);

    const user = await this.prisma.$transaction(async (tx) => {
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
    });

    return { userId: user.id, temporaryPassword };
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
