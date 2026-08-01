import { Injectable } from '@nestjs/common';
import { type Prisma, RunbookStatus } from '@prisma/client';
import { PrismaService } from '../database/prisma.service';
import { isUniqueViolation } from '../database/prisma-errors';
import {
  ConflictError,
  ErrorCode,
  NotFoundError,
  UnprocessableError,
} from '../common/errors/app-error';
import { cursorFilter, decodeCursor, toPage, type Page } from '../common/pagination/cursor';

export interface RunbookStep {
  title: string;
  description?: string;
  command?: string;
}

const RUNBOOK_INCLUDE = {
  ownerTeam: { select: { id: true, name: true, key: true } },
  versions: {
    orderBy: { version: 'desc' },
    take: 20,
    select: {
      id: true,
      version: true,
      status: true,
      changelog: true,
      publishedAt: true,
      createdAt: true,
    },
  },
} satisfies Prisma.RunbookInclude;

export type RunbookDetail = Prisma.RunbookGetPayload<{ include: typeof RUNBOOK_INCLUDE }>;

/**
 * Runbooks and their version history.
 *
 * The rule that shapes this module: a published version is immutable. During an incident,
 * a responder follows the steps and later has to be able to say exactly what they did -
 * which is impossible if someone edited the runbook underneath them. Editing a published
 * version therefore creates a new draft rather than mutating the old one, and the history
 * is kept.
 */
@Injectable()
export class RunbooksService {
  constructor(private readonly prisma: PrismaService) {}

  async create(
    organizationId: string,
    input: {
      name: string;
      description?: string;
      ownerTeamId?: string;
      steps: RunbookStep[];
    },
  ): Promise<RunbookDetail> {
    if (input.ownerTeamId) await this.assertTeam(organizationId, input.ownerTeamId);

    try {
      const runbook = await this.prisma.runbook.create({
        data: {
          organizationId,
          name: input.name,
          description: input.description ?? null,
          ownerTeamId: input.ownerTeamId ?? null,
          status: RunbookStatus.DRAFT,
          versions: {
            create: {
              version: 1,
              steps: input.steps as unknown as Prisma.InputJsonValue,
              status: RunbookStatus.DRAFT,
            },
          },
        },
        include: RUNBOOK_INCLUDE,
      });
      return runbook;
    } catch (error) {
      if (isUniqueViolation(error)) {
        throw new ConflictError(
          ErrorCode.RESOURCE_CONFLICT,
          `A runbook named "${input.name}" already exists`,
        );
      }
      throw error;
    }
  }

  async list(query: {
    organizationId: string;
    status?: RunbookStatus;
    cursor?: string;
    limit: number;
    order: 'asc' | 'desc';
  }): Promise<Page<RunbookDetail>> {
    const where: Prisma.RunbookWhereInput = {
      organizationId: query.organizationId,
      ...(query.status ? { status: query.status } : {}),
      ...(query.cursor ? cursorFilter(decodeCursor(query.cursor), query.order) : {}),
    };

    const rows = await this.prisma.runbook.findMany({
      where,
      include: RUNBOOK_INCLUDE,
      orderBy: [{ createdAt: query.order }, { id: query.order }],
      take: query.limit + 1,
    });

    return toPage(rows, query.limit);
  }

  async findById(organizationId: string, id: string): Promise<RunbookDetail> {
    const runbook = await this.prisma.runbook.findFirst({
      where: { id, organizationId },
      include: RUNBOOK_INCLUDE,
    });
    if (!runbook) throw new NotFoundError('Runbook');
    return runbook;
  }

  async getVersion(organizationId: string, runbookId: string, version: number) {
    await this.findById(organizationId, runbookId);
    const record = await this.prisma.runbookVersion.findUnique({
      where: { runbookId_version: { runbookId, version } },
    });
    if (!record) throw new NotFoundError('Runbook version');
    return record;
  }

  /** The version a responder should be following right now. */
  async getCurrentVersion(organizationId: string, runbookId: string) {
    const runbook = await this.findById(organizationId, runbookId);

    const record = await this.prisma.runbookVersion.findFirst({
      where: {
        runbookId,
        ...(runbook.publishedVersion
          ? { version: runbook.publishedVersion }
          : { status: RunbookStatus.DRAFT }),
      },
      orderBy: { version: 'desc' },
    });

    if (!record) throw new NotFoundError('Runbook version');
    return record;
  }

  async updateMetadata(
    organizationId: string,
    id: string,
    input: { name?: string; description?: string | null; ownerTeamId?: string | null },
  ): Promise<RunbookDetail> {
    await this.findById(organizationId, id);
    if (input.ownerTeamId) await this.assertTeam(organizationId, input.ownerTeamId);

    await this.prisma.runbook.updateMany({
      where: { id, organizationId },
      data: {
        ...(input.name !== undefined ? { name: input.name } : {}),
        ...(input.description !== undefined ? { description: input.description } : {}),
        ...(input.ownerTeamId !== undefined ? { ownerTeamId: input.ownerTeamId } : {}),
      },
    });

    return this.findById(organizationId, id);
  }

  /**
   * Writes steps.
   *
   * If the newest version is still a draft it is edited in place - drafts are working
   * copies and nobody is following them. If it is published, a new draft version is
   * opened instead, which is the immutability rule in practice.
   */
  async saveSteps(
    organizationId: string,
    runbookId: string,
    input: { steps: RunbookStep[]; changelog?: string; authorId: string },
  ): Promise<{ version: number; status: RunbookStatus; created: boolean }> {
    await this.findById(organizationId, runbookId);

    const latest = await this.prisma.runbookVersion.findFirst({
      where: { runbookId },
      orderBy: { version: 'desc' },
    });

    if (latest && latest.status === RunbookStatus.DRAFT) {
      await this.prisma.runbookVersion.update({
        where: { id: latest.id },
        data: {
          steps: input.steps as unknown as Prisma.InputJsonValue,
          changelog: input.changelog ?? latest.changelog,
          createdById: input.authorId,
        },
      });
      return { version: latest.version, status: RunbookStatus.DRAFT, created: false };
    }

    const nextVersion = (latest?.version ?? 0) + 1;
    await this.prisma.runbookVersion.create({
      data: {
        runbookId,
        version: nextVersion,
        steps: input.steps as unknown as Prisma.InputJsonValue,
        changelog: input.changelog ?? null,
        status: RunbookStatus.DRAFT,
        createdById: input.authorId,
      },
    });

    return { version: nextVersion, status: RunbookStatus.DRAFT, created: true };
  }

  /**
   * Publishes a draft. From here the version is frozen - the only way to change these
   * steps is to open a new draft.
   */
  async publish(
    organizationId: string,
    runbookId: string,
    version: number,
  ): Promise<RunbookDetail> {
    await this.findById(organizationId, runbookId);

    const record = await this.prisma.runbookVersion.findUnique({
      where: { runbookId_version: { runbookId, version } },
    });
    if (!record) throw new NotFoundError('Runbook version');

    if (record.status === RunbookStatus.PUBLISHED) {
      throw new ConflictError(
        ErrorCode.RUNBOOK_VERSION_IMMUTABLE,
        `Version ${version} is already published`,
      );
    }
    if (record.status === RunbookStatus.ARCHIVED) {
      throw new UnprocessableError(
        ErrorCode.RUNBOOK_VERSION_IMMUTABLE,
        `Version ${version} is archived and cannot be published`,
      );
    }

    const now = new Date();
    await this.prisma.$transaction([
      this.prisma.runbookVersion.update({
        where: { id: record.id },
        data: { status: RunbookStatus.PUBLISHED, publishedAt: now },
      }),
      this.prisma.runbook.update({
        where: { id: runbookId },
        data: { status: RunbookStatus.PUBLISHED, publishedVersion: version },
      }),
    ]);

    return this.findById(organizationId, runbookId);
  }

  async archive(organizationId: string, id: string): Promise<RunbookDetail> {
    await this.findById(organizationId, id);
    await this.prisma.runbook.updateMany({
      where: { id, organizationId },
      data: { status: RunbookStatus.ARCHIVED },
    });
    return this.findById(organizationId, id);
  }

  private async assertTeam(organizationId: string, teamId: string): Promise<void> {
    const team = await this.prisma.team.findFirst({
      where: { id: teamId, organizationId },
      select: { id: true },
    });
    if (!team) throw new NotFoundError('Team');
  }
}
