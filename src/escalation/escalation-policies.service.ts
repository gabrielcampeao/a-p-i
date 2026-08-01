import { Injectable } from '@nestjs/common';
import { EscalationTargetType, type Prisma } from '@prisma/client';
import { PrismaService } from '../database/prisma.service';
import { isUniqueViolation } from '../database/prisma-errors';
import {
  BadRequestError,
  ConflictError,
  ErrorCode,
  NotFoundError,
} from '../common/errors/app-error';
import { cursorFilter, decodeCursor, toPage, type Page } from '../common/pagination/cursor';

export interface EscalationTargetInput {
  type: EscalationTargetType;
  teamId?: string;
  userId?: string;
}

export interface EscalationLevelInput {
  delayMinutes: number;
  targets: EscalationTargetInput[];
}

export interface EscalationPolicyInput {
  name: string;
  description?: string;
  repeatCount?: number;
  levels: EscalationLevelInput[];
}

const POLICY_INCLUDE = {
  levels: {
    orderBy: { position: 'asc' },
    include: {
      targets: {
        include: {
          team: { select: { id: true, name: true, key: true } },
          user: { select: { id: true, name: true, email: true } },
        },
      },
    },
  },
} satisfies Prisma.EscalationPolicyInclude;

export type PolicyWithLevels = Prisma.EscalationPolicyGetPayload<{
  include: typeof POLICY_INCLUDE;
}>;

/**
 * Escalation policies: who gets paged, and how long we wait before giving up on them.
 *
 * Levels are replaced wholesale rather than patched individually. A policy is read as a
 * unit by the escalation worker, and partial edits across several requests would leave
 * windows where the ladder is missing a rung - which only shows up during an incident.
 */
@Injectable()
export class EscalationPoliciesService {
  constructor(private readonly prisma: PrismaService) {}

  async create(organizationId: string, input: EscalationPolicyInput): Promise<PolicyWithLevels> {
    await this.validateTargets(organizationId, input.levels);

    try {
      const policy = await this.prisma.escalationPolicy.create({
        data: {
          organizationId,
          name: input.name,
          description: input.description ?? null,
          repeatCount: input.repeatCount ?? 0,
          levels: {
            create: input.levels.map((level, index) => ({
              position: index + 1,
              delayMinutes: level.delayMinutes,
              targets: { create: level.targets.map((target) => this.toTargetRow(target)) },
            })),
          },
        },
        include: POLICY_INCLUDE,
      });
      return policy;
    } catch (error) {
      if (isUniqueViolation(error)) {
        throw new ConflictError(
          ErrorCode.RESOURCE_CONFLICT,
          `An escalation policy named "${input.name}" already exists`,
        );
      }
      throw error;
    }
  }

  async list(query: {
    organizationId: string;
    cursor?: string;
    limit: number;
    order: 'asc' | 'desc';
  }): Promise<Page<PolicyWithLevels>> {
    const where: Prisma.EscalationPolicyWhereInput = {
      organizationId: query.organizationId,
      ...(query.cursor ? cursorFilter(decodeCursor(query.cursor), query.order) : {}),
    };

    const rows = await this.prisma.escalationPolicy.findMany({
      where,
      include: POLICY_INCLUDE,
      orderBy: [{ createdAt: query.order }, { id: query.order }],
      take: query.limit + 1,
    });

    return toPage(rows, query.limit);
  }

  async findById(organizationId: string, id: string): Promise<PolicyWithLevels> {
    const policy = await this.prisma.escalationPolicy.findFirst({
      where: { id, organizationId },
      include: POLICY_INCLUDE,
    });
    if (!policy) throw new NotFoundError('Escalation policy');
    return policy;
  }

  /**
   * Replaces the policy and its whole ladder in one transaction, so an incident that
   * escalates mid-update sees either the old ladder or the new one, never half of each.
   */
  async update(
    organizationId: string,
    id: string,
    input: EscalationPolicyInput,
  ): Promise<PolicyWithLevels> {
    await this.findById(organizationId, id);
    await this.validateTargets(organizationId, input.levels);

    await this.prisma.$transaction(async (tx) => {
      // Levels cascade to their targets, so deleting the levels is enough.
      await tx.escalationLevel.deleteMany({ where: { policyId: id } });
      await tx.escalationPolicy.update({
        where: { id },
        data: {
          name: input.name,
          description: input.description ?? null,
          repeatCount: input.repeatCount ?? 0,
          levels: {
            create: input.levels.map((level, index) => ({
              position: index + 1,
              delayMinutes: level.delayMinutes,
              targets: { create: level.targets.map((target) => this.toTargetRow(target)) },
            })),
          },
        },
      });
    });

    return this.findById(organizationId, id);
  }

  async delete(organizationId: string, id: string): Promise<void> {
    const result = await this.prisma.escalationPolicy.deleteMany({ where: { id, organizationId } });
    if (result.count === 0) throw new NotFoundError('Escalation policy');
  }

  /**
   * Validates that every referenced team and user belongs to this organization.
   *
   * This is the tenant check that matters most in this module: without it, a policy could
   * name a user from another organization, and escalation would then page a stranger -
   * leaking both the incident and the fact that the account exists.
   */
  private async validateTargets(
    organizationId: string,
    levels: EscalationLevelInput[],
  ): Promise<void> {
    if (levels.length === 0) {
      throw new BadRequestError(
        ErrorCode.ESCALATION_POLICY_INVALID,
        'An escalation policy needs at least one level',
      );
    }

    const teamIds = new Set<string>();
    const userIds = new Set<string>();

    for (const [index, level] of levels.entries()) {
      if (level.targets.length === 0) {
        throw new BadRequestError(
          ErrorCode.ESCALATION_POLICY_INVALID,
          `Level ${index + 1} has no targets`,
        );
      }

      for (const target of level.targets) {
        if (target.type === EscalationTargetType.TEAM) {
          if (!target.teamId) {
            throw new BadRequestError(
              ErrorCode.ESCALATION_POLICY_INVALID,
              `Level ${index + 1} has a TEAM target without teamId`,
            );
          }
          teamIds.add(target.teamId);
        } else {
          if (!target.userId) {
            throw new BadRequestError(
              ErrorCode.ESCALATION_POLICY_INVALID,
              `Level ${index + 1} has a USER target without userId`,
            );
          }
          userIds.add(target.userId);
        }
      }
    }

    if (teamIds.size > 0) {
      const found = await this.prisma.team.count({
        where: { organizationId, id: { in: [...teamIds] } },
      });
      if (found !== teamIds.size) throw new NotFoundError('Team');
    }

    if (userIds.size > 0) {
      const found = await this.prisma.membership.count({
        where: { organizationId, userId: { in: [...userIds] } },
      });
      if (found !== userIds.size) throw new NotFoundError('Organization member');
    }
  }

  private toTargetRow(
    target: EscalationTargetInput,
  ): Prisma.EscalationTargetCreateWithoutLevelInput {
    return target.type === EscalationTargetType.TEAM
      ? { type: EscalationTargetType.TEAM, team: { connect: { id: target.teamId } } }
      : { type: EscalationTargetType.USER, user: { connect: { id: target.userId } } };
  }
}
