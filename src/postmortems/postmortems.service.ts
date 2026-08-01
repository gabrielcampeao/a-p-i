import { Injectable } from '@nestjs/common';
import { IncidentStatus, type Postmortem, PostmortemStatus, type Prisma } from '@prisma/client';
import { PrismaService } from '../database/prisma.service';
import { OutboxService } from '../common/events/outbox.service';
import { DomainEvent } from '../common/events/domain-events';
import { isUniqueViolation } from '../database/prisma-errors';
import {
  ConflictError,
  ErrorCode,
  NotFoundError,
  UnprocessableError,
} from '../common/errors/app-error';
import { cursorFilter, decodeCursor, toPage, type Page } from '../common/pagination/cursor';

export interface ActionItem {
  description: string;
  owner?: string;
  dueAt?: string;
  status?: 'open' | 'in_progress' | 'done';
}

export interface PostmortemInput {
  title: string;
  summary: string;
  impact?: string;
  rootCause?: string;
  resolution?: string;
  actionItems?: ActionItem[];
}

/**
 * Postmortems.
 *
 * Two constraints come from how these documents are actually used: exactly one per
 * incident (enforced by a unique index, so a race cannot produce two), and published
 * ones are frozen. A postmortem circulated to the business and then quietly edited is
 * worse than no postmortem, so changes after publication require a deliberate revert to
 * draft and are visible in the audit trail.
 */
@Injectable()
export class PostmortemsService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly outbox: OutboxService,
  ) {}

  async create(
    organizationId: string,
    incidentId: string,
    authorId: string | null,
    input: PostmortemInput,
  ): Promise<Postmortem> {
    const incident = await this.prisma.incident.findFirst({
      where: { id: incidentId, organizationId },
      select: { id: true, status: true, number: true },
    });
    if (!incident) throw new NotFoundError('Incident');

    // Writing a postmortem while the incident is still burning produces a document that
    // describes a situation that no longer exists by the time anyone reads it.
    if (incident.status !== IncidentStatus.RESOLVED && incident.status !== IncidentStatus.CLOSED) {
      throw new UnprocessableError(
        ErrorCode.INCIDENT_NOT_RESOLVED,
        'A postmortem can only be written for a resolved incident',
        { details: { status: incident.status } },
      );
    }

    try {
      return await this.prisma.postmortem.create({
        data: {
          organizationId,
          incidentId,
          authorId,
          title: input.title,
          summary: input.summary,
          impact: input.impact ?? null,
          rootCause: input.rootCause ?? null,
          resolution: input.resolution ?? null,
          actionItems: (input.actionItems ?? []) as unknown as Prisma.InputJsonValue,
        },
      });
    } catch (error) {
      if (isUniqueViolation(error)) {
        throw new ConflictError(
          ErrorCode.POSTMORTEM_ALREADY_EXISTS,
          'This incident already has a postmortem',
        );
      }
      throw error;
    }
  }

  async list(query: {
    organizationId: string;
    status?: PostmortemStatus;
    cursor?: string;
    limit: number;
    order: 'asc' | 'desc';
  }): Promise<Page<Postmortem>> {
    const where: Prisma.PostmortemWhereInput = {
      organizationId: query.organizationId,
      ...(query.status ? { status: query.status } : {}),
      ...(query.cursor ? cursorFilter(decodeCursor(query.cursor), query.order) : {}),
    };

    const rows = await this.prisma.postmortem.findMany({
      where,
      orderBy: [{ createdAt: query.order }, { id: query.order }],
      take: query.limit + 1,
    });

    return toPage(rows, query.limit);
  }

  async findById(organizationId: string, id: string): Promise<Postmortem> {
    const postmortem = await this.prisma.postmortem.findFirst({ where: { id, organizationId } });
    if (!postmortem) throw new NotFoundError('Postmortem');
    return postmortem;
  }

  async findByIncident(organizationId: string, incidentId: string): Promise<Postmortem> {
    const postmortem = await this.prisma.postmortem.findFirst({
      where: { incidentId, organizationId },
    });
    if (!postmortem) throw new NotFoundError('Postmortem');
    return postmortem;
  }

  async update(
    organizationId: string,
    id: string,
    input: Partial<PostmortemInput>,
  ): Promise<Postmortem> {
    const current = await this.findById(organizationId, id);

    if (current.status === PostmortemStatus.PUBLISHED) {
      throw new ConflictError(
        ErrorCode.POSTMORTEM_IMMUTABLE,
        'A published postmortem cannot be edited; revert it to draft first',
      );
    }

    await this.prisma.postmortem.updateMany({
      where: { id, organizationId },
      data: {
        ...(input.title !== undefined ? { title: input.title } : {}),
        ...(input.summary !== undefined ? { summary: input.summary } : {}),
        ...(input.impact !== undefined ? { impact: input.impact } : {}),
        ...(input.rootCause !== undefined ? { rootCause: input.rootCause } : {}),
        ...(input.resolution !== undefined ? { resolution: input.resolution } : {}),
        ...(input.actionItems !== undefined
          ? { actionItems: input.actionItems as unknown as Prisma.InputJsonValue }
          : {}),
      },
    });

    return this.findById(organizationId, id);
  }

  async publish(organizationId: string, id: string): Promise<Postmortem> {
    const current = await this.findById(organizationId, id);
    if (current.status === PostmortemStatus.PUBLISHED) {
      throw new ConflictError(ErrorCode.POSTMORTEM_IMMUTABLE, 'Postmortem is already published');
    }
    if (!current.rootCause) {
      throw new UnprocessableError(
        ErrorCode.VALIDATION_FAILED,
        'A postmortem needs a root cause before it can be published',
      );
    }

    const now = new Date();
    return this.prisma.$transaction(async (tx) => {
      const claimed = await tx.postmortem.updateMany({
        where: { id, organizationId, status: PostmortemStatus.DRAFT },
        data: { status: PostmortemStatus.PUBLISHED, publishedAt: now },
      });
      if (claimed.count === 0) {
        throw new ConflictError(ErrorCode.POSTMORTEM_IMMUTABLE, 'Postmortem is already published');
      }

      const published = await tx.postmortem.findUniqueOrThrow({ where: { id } });

      await this.outbox.record(tx, {
        organizationId,
        eventType: DomainEvent.PostmortemPublished,
        aggregateType: 'postmortem',
        aggregateId: id,
        payload: {
          id: published.id,
          incidentId: published.incidentId,
          title: published.title,
          publishedAt: now.toISOString(),
        },
      });

      return published;
    });
  }

  /** Deliberately explicit: reverting is an action someone takes, not a side-effect. */
  async revertToDraft(organizationId: string, id: string): Promise<Postmortem> {
    await this.findById(organizationId, id);
    await this.prisma.postmortem.updateMany({
      where: { id, organizationId },
      data: { status: PostmortemStatus.DRAFT, publishedAt: null },
    });
    return this.findById(organizationId, id);
  }

  /**
   * Resolved incidents that are serious enough to warrant a postmortem and still do not
   * have one. Drives the reminder job.
   */
  async findIncidentsNeedingPostmortem(resolvedBefore: Date, limit = 100) {
    return this.prisma.incident.findMany({
      where: {
        status: { in: [IncidentStatus.RESOLVED, IncidentStatus.CLOSED] },
        resolvedAt: { lt: resolvedBefore },
        severity: { in: ['SEV1', 'SEV2'] },
        postmortem: { is: null },
      },
      select: {
        id: true,
        organizationId: true,
        number: true,
        title: true,
        severity: true,
        assigneeId: true,
        resolvedAt: true,
      },
      take: limit,
    });
  }
}
