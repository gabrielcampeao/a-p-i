import { Injectable } from '@nestjs/common';
import type { Prisma, Team } from '@prisma/client';
import { PrismaService } from '../database/prisma.service';
import { isUniqueViolation } from '../database/prisma-errors';
import { ConflictError, ErrorCode, NotFoundError } from '../common/errors/app-error';
import { cursorFilter, decodeCursor, toPage, type Page } from '../common/pagination/cursor';

export type TeamWithMembers = Team & {
  members: Array<{ userId: string; user: { id: string; name: string; email: string } }>;
};

@Injectable()
export class TeamsService {
  constructor(private readonly prisma: PrismaService) {}

  async create(
    organizationId: string,
    input: { key: string; name: string; description?: string },
  ): Promise<Team> {
    try {
      return await this.prisma.team.create({
        data: {
          organizationId,
          key: input.key,
          name: input.name,
          description: input.description ?? null,
        },
      });
    } catch (error) {
      if (isUniqueViolation(error)) {
        throw new ConflictError(
          ErrorCode.RESOURCE_CONFLICT,
          `A team with key "${input.key}" already exists`,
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
  }): Promise<Page<Team>> {
    const where: Prisma.TeamWhereInput = {
      organizationId: query.organizationId,
      ...(query.cursor ? cursorFilter(decodeCursor(query.cursor), query.order) : {}),
    };

    const rows = await this.prisma.team.findMany({
      where,
      orderBy: [{ createdAt: query.order }, { id: query.order }],
      take: query.limit + 1,
    });

    return toPage(rows, query.limit);
  }

  async findById(organizationId: string, id: string): Promise<TeamWithMembers> {
    const team = await this.prisma.team.findFirst({
      where: { id, organizationId },
      include: {
        members: {
          select: { userId: true, user: { select: { id: true, name: true, email: true } } },
          orderBy: { createdAt: 'asc' },
        },
      },
    });
    if (!team) throw new NotFoundError('Team');
    return team;
  }

  async update(
    organizationId: string,
    id: string,
    input: { name?: string; description?: string | null },
  ): Promise<TeamWithMembers> {
    await this.findById(organizationId, id);
    await this.prisma.team.updateMany({
      where: { id, organizationId },
      data: {
        ...(input.name !== undefined ? { name: input.name } : {}),
        ...(input.description !== undefined ? { description: input.description } : {}),
      },
    });
    return this.findById(organizationId, id);
  }

  /**
   * Adds a member. The user must already be a member of the organization - teams group
   * people who are in the tenant, they are not a way to grant access to it.
   */
  async addMember(organizationId: string, teamId: string, userId: string): Promise<void> {
    await this.findById(organizationId, teamId);

    const membership = await this.prisma.membership.findUnique({
      where: { organizationId_userId: { organizationId, userId } },
      select: { id: true },
    });
    if (!membership) throw new NotFoundError('Organization member');

    // An idempotent add: re-adding someone is a no-op rather than a 409, because the
    // caller's intent ("this person should be on the team") is already satisfied.
    await this.prisma.teamMember.upsert({
      where: { teamId_userId: { teamId, userId } },
      create: { teamId, userId },
      update: {},
    });
  }

  async removeMember(organizationId: string, teamId: string, userId: string): Promise<void> {
    await this.findById(organizationId, teamId);
    const result = await this.prisma.teamMember.deleteMany({ where: { teamId, userId } });
    if (result.count === 0) throw new NotFoundError('Team member');
  }

  async delete(organizationId: string, id: string): Promise<void> {
    const result = await this.prisma.team.deleteMany({ where: { id, organizationId } });
    if (result.count === 0) throw new NotFoundError('Team');
  }

  /**
   * Expands a set of teams to the users who should be paged. Used by the escalation
   * worker, which cares about people rather than about team structure.
   */
  async resolveMembers(organizationId: string, teamIds: string[]): Promise<string[]> {
    if (teamIds.length === 0) return [];

    const members = await this.prisma.teamMember.findMany({
      where: { teamId: { in: teamIds }, team: { organizationId } },
      select: { userId: true },
      distinct: ['userId'],
    });

    return members.map((member) => member.userId);
  }
}
