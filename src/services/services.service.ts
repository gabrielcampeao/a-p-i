import { Injectable } from '@nestjs/common';
import { type Prisma, type Service, ServiceStatus, type ServiceTier } from '@prisma/client';
import { PrismaService } from '../database/prisma.service';
import { isUniqueViolation } from '../database/prisma-errors';
import { ConflictError, ErrorCode, NotFoundError } from '../common/errors/app-error';
import { cursorFilter, decodeCursor, toPage, type Page } from '../common/pagination/cursor';

export interface ListServicesQuery {
  organizationId: string;
  status?: ServiceStatus;
  tier?: ServiceTier;
  includeArchived?: boolean;
  cursor?: string;
  limit: number;
  order: 'asc' | 'desc';
}

/**
 * The service catalogue - the things that can break.
 *
 * Every method takes organizationId as its first argument and puts it in the WHERE
 * clause. That is the whole tenant isolation strategy for this module: there is no code
 * path that reaches a row by id alone, so a guessed or leaked id from another tenant
 * simply matches nothing and surfaces as a 404.
 */
@Injectable()
export class ServicesService {
  constructor(private readonly prisma: PrismaService) {}

  async create(
    organizationId: string,
    input: {
      key: string;
      name: string;
      description?: string;
      tier?: ServiceTier;
      ownerTeamId?: string;
      escalationPolicyId?: string;
    },
  ): Promise<Service> {
    // Referenced rows are checked against this tenant first. Without it, a caller could
    // attach their service to another organization's team by supplying its id - the
    // foreign key alone would happily allow it.
    await this.assertTenantOwns(organizationId, input.ownerTeamId, input.escalationPolicyId);

    try {
      return await this.prisma.service.create({
        data: {
          organizationId,
          key: input.key,
          name: input.name,
          description: input.description ?? null,
          tier: input.tier,
          ownerTeamId: input.ownerTeamId ?? null,
          escalationPolicyId: input.escalationPolicyId ?? null,
        },
      });
    } catch (error) {
      if (isUniqueViolation(error)) {
        throw new ConflictError(
          ErrorCode.RESOURCE_CONFLICT,
          `A service with key "${input.key}" already exists`,
        );
      }
      throw error;
    }
  }

  async list(query: ListServicesQuery): Promise<Page<Service>> {
    const where: Prisma.ServiceWhereInput = {
      organizationId: query.organizationId,
      ...(query.status ? { status: query.status } : {}),
      ...(query.tier ? { tier: query.tier } : {}),
      ...(query.includeArchived ? {} : { archivedAt: null }),
      ...(query.cursor ? cursorFilter(decodeCursor(query.cursor), query.order) : {}),
    };

    const rows = await this.prisma.service.findMany({
      where,
      orderBy: [{ createdAt: query.order }, { id: query.order }],
      take: query.limit + 1,
    });

    return toPage(rows, query.limit);
  }

  async findById(organizationId: string, id: string): Promise<Service> {
    const service = await this.prisma.service.findFirst({ where: { id, organizationId } });
    if (!service) throw new NotFoundError('Service');
    return service;
  }

  async update(
    organizationId: string,
    id: string,
    input: {
      name?: string;
      description?: string | null;
      tier?: ServiceTier;
      status?: ServiceStatus;
      ownerTeamId?: string | null;
      escalationPolicyId?: string | null;
    },
  ): Promise<Service> {
    await this.findById(organizationId, id);
    await this.assertTenantOwns(
      organizationId,
      input.ownerTeamId ?? undefined,
      input.escalationPolicyId ?? undefined,
    );

    // updateMany scopes the write to the tenant; the read back returns the fresh row.
    await this.prisma.service.updateMany({
      where: { id, organizationId },
      data: {
        ...(input.name !== undefined ? { name: input.name } : {}),
        ...(input.description !== undefined ? { description: input.description } : {}),
        ...(input.tier !== undefined ? { tier: input.tier } : {}),
        ...(input.status !== undefined ? { status: input.status } : {}),
        ...(input.ownerTeamId !== undefined ? { ownerTeamId: input.ownerTeamId } : {}),
        ...(input.escalationPolicyId !== undefined
          ? { escalationPolicyId: input.escalationPolicyId }
          : {}),
      },
    });

    return this.findById(organizationId, id);
  }

  /**
   * Archives rather than deletes.
   *
   * This is the one place soft deletion earns its keep: incidents and alerts reference
   * the service with a RESTRICT foreign key, and destroying a service would either orphan
   * historical incidents or refuse outright once any exist. Archiving keeps the history
   * readable and takes the service out of the pickers.
   */
  async archive(organizationId: string, id: string): Promise<Service> {
    await this.findById(organizationId, id);
    await this.prisma.service.updateMany({
      where: { id, organizationId, archivedAt: null },
      data: { archivedAt: new Date(), status: ServiceStatus.OPERATIONAL },
    });
    return this.findById(organizationId, id);
  }

  private async assertTenantOwns(
    organizationId: string,
    teamId?: string,
    escalationPolicyId?: string,
  ): Promise<void> {
    if (teamId) {
      const team = await this.prisma.team.findFirst({
        where: { id: teamId, organizationId },
        select: { id: true },
      });
      if (!team) throw new NotFoundError('Team');
    }

    if (escalationPolicyId) {
      const policy = await this.prisma.escalationPolicy.findFirst({
        where: { id: escalationPolicyId, organizationId },
        select: { id: true },
      });
      if (!policy) throw new NotFoundError('Escalation policy');
    }
  }
}
