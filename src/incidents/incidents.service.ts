import { Injectable, Logger } from '@nestjs/common';
import {
  ActorType,
  type Incident,
  IncidentSeverity,
  IncidentStatus,
  type Prisma,
  TimelineEventType,
} from '@prisma/client';
import { PrismaService } from '../database/prisma.service';
import { MetricsService } from '../metrics/metrics.service';
import { OutboxService } from '../common/events/outbox.service';
import { DomainEvent } from '../common/events/domain-events';
import {
  ConflictError,
  ErrorCode,
  NotFoundError,
  UnprocessableError,
} from '../common/errors/app-error';
import { cursorFilter, decodeCursor, toPage, type Page } from '../common/pagination/cursor';
import { isUniqueViolation } from '../database/prisma-errors';
import {
  principalActorId,
  principalActorType,
  principalLabel,
  type Principal,
} from '../auth/principal';
import { EscalationService } from '../escalation/escalation.service';
import {
  assertTransition,
  isActive,
  timestampsForTransition,
} from './domain/incident-state-machine';

export interface CreateIncidentInput {
  title: string;
  description?: string;
  severity: IncidentSeverity;
  serviceId: string;
  assigneeId?: string;
  escalationPolicyId?: string;
  /** Set by alert ingestion; absent for manually opened incidents. */
  dedupKey?: string;
}

export interface UpdateIncidentInput {
  title?: string;
  description?: string | null;
  severity?: IncidentSeverity;
  status?: IncidentStatus;
  assigneeId?: string | null;
  /** Optimistic concurrency token from a previous read. */
  expectedVersion?: number;
}

export interface ListIncidentsQuery {
  organizationId: string;
  status?: IncidentStatus[];
  severity?: IncidentSeverity[];
  serviceId?: string;
  assigneeId?: string;
  activeOnly?: boolean;
  cursor?: string;
  limit: number;
  order: 'asc' | 'desc';
}

const INCIDENT_INCLUDE = {
  service: { select: { id: true, key: true, name: true, tier: true } },
  assignee: { select: { id: true, name: true, email: true } },
  reporter: { select: { id: true, name: true, email: true } },
  responders: {
    select: {
      userId: true,
      role: true,
      addedAt: true,
      user: { select: { name: true, email: true } },
    },
  },
} satisfies Prisma.IncidentInclude;

export type IncidentDetail = Prisma.IncidentGetPayload<{ include: typeof INCIDENT_INCLUDE }>;

/**
 * Incident lifecycle.
 *
 * Three rules hold everywhere in this class:
 *
 *  - Tenancy is a WHERE clause, never a post-read check. No method reaches an incident
 *    by id alone.
 *  - A state change, its timeline entry and its outbox event are written in one
 *    transaction. Half-applied transitions are the thing responders notice first and
 *    trust least.
 *  - Concurrent writers are resolved by an optimistic version check rather than by last
 *    write wins, because two responders editing the same incident during an outage is
 *    the normal case, not the exception.
 */
@Injectable()
export class IncidentsService {
  private readonly logger = new Logger(IncidentsService.name);

  constructor(
    private readonly prisma: PrismaService,
    private readonly outbox: OutboxService,
    private readonly escalation: EscalationService,
    private readonly metrics: MetricsService,
  ) {}

  async create(
    organizationId: string,
    actor: Principal | { type: ActorType; id?: string | null; label?: string | null },
    input: CreateIncidentInput,
  ): Promise<IncidentDetail> {
    const service = await this.prisma.service.findFirst({
      where: { id: input.serviceId, organizationId },
      select: { id: true, escalationPolicyId: true },
    });
    if (!service) throw new NotFoundError('Service');

    if (input.assigneeId) await this.assertMember(organizationId, input.assigneeId);

    const escalationPolicyId = input.escalationPolicyId ?? service.escalationPolicyId ?? null;
    if (input.escalationPolicyId) {
      const policy = await this.prisma.escalationPolicy.findFirst({
        where: { id: input.escalationPolicyId, organizationId },
        select: { id: true },
      });
      if (!policy) throw new NotFoundError('Escalation policy');
    }

    const actorId = 'kind' in actor ? principalActorId(actor) : (actor.id ?? null);
    const actorType = 'kind' in actor ? principalActorType(actor) : actor.type;
    const actorLabel = 'kind' in actor ? principalLabel(actor) : (actor.label ?? null);

    const incident = await this.prisma.$transaction(async (tx) => {
      // Per-tenant numbering via a Postgres function that takes a transaction-scoped
      // advisory lock on this organization only. Two tenants numbering at once never
      // contend; two writers within one tenant are serialised without a table lock.
      const rows = await tx.$queryRaw<
        Array<{ next_incident_number: number }>
      >`SELECT next_incident_number(${organizationId}::uuid)`;
      const number = rows[0]?.next_incident_number;
      if (number === undefined) {
        throw new Error('next_incident_number returned no row; is the migration applied?');
      }

      const created = await tx.incident.create({
        data: {
          organizationId,
          number,
          title: input.title,
          description: input.description ?? null,
          severity: input.severity,
          status: IncidentStatus.TRIGGERED,
          serviceId: input.serviceId,
          reporterId: actorType === ActorType.USER ? actorId : null,
          assigneeId: input.assigneeId ?? null,
          escalationPolicyId,
          activeDedupKey: input.dedupKey ?? null,
          triggeredAt: new Date(),
        },
        include: INCIDENT_INCLUDE,
      });

      await tx.incidentTimelineEvent.create({
        data: {
          incidentId: created.id,
          type: TimelineEventType.CREATED,
          actorType,
          actorId,
          actorLabel,
          message: `Incident opened at ${input.severity}`,
          metadata: { severity: input.severity, serviceId: input.serviceId },
        },
      });

      await this.outbox.record(tx, {
        organizationId,
        eventType: DomainEvent.IncidentCreated,
        aggregateType: 'incident',
        aggregateId: created.id,
        payload: this.toEventPayload(created),
      });

      return created;
    });

    this.metrics.incidentsCreated.inc({
      severity: incident.severity,
      origin: actorType === ActorType.API_KEY ? 'api' : 'user',
    });

    // Scheduled after the transaction commits: an escalation job for an incident that
    // was rolled back would page someone about nothing.
    //
    // A failure here must not fail the request. The incident is committed; answering 500
    // told the client it was not, and a retry with the same Idempotency-Key (released on
    // error) then opened a duplicate. The maintenance sweep re-arms escalation for any
    // incident left without it.
    try {
      await this.escalation.scheduleFirstEscalation(incident);
    } catch (error) {
      this.metrics.escalationScheduleFailures.inc();
      this.logger.error(
        `Could not schedule escalation for incident ${incident.id}; the sweep will re-arm it: ${(error as Error).message}`,
      );
    }

    return incident;
  }

  async list(query: ListIncidentsQuery): Promise<Page<IncidentDetail>> {
    const where: Prisma.IncidentWhereInput = {
      organizationId: query.organizationId,
      ...(query.status?.length ? { status: { in: query.status } } : {}),
      ...(query.activeOnly
        ? { status: { notIn: [IncidentStatus.RESOLVED, IncidentStatus.CLOSED] } }
        : {}),
      ...(query.severity?.length ? { severity: { in: query.severity } } : {}),
      ...(query.serviceId ? { serviceId: query.serviceId } : {}),
      ...(query.assigneeId ? { assigneeId: query.assigneeId } : {}),
      ...(query.cursor ? cursorFilter(decodeCursor(query.cursor), query.order) : {}),
    };

    const rows = await this.prisma.incident.findMany({
      where,
      include: INCIDENT_INCLUDE,
      orderBy: [{ createdAt: query.order }, { id: query.order }],
      take: query.limit + 1,
    });

    return toPage(rows, query.limit);
  }

  async findById(organizationId: string, id: string): Promise<IncidentDetail> {
    const incident = await this.prisma.incident.findFirst({
      where: { id, organizationId },
      include: INCIDENT_INCLUDE,
    });
    if (!incident) throw new NotFoundError('Incident');
    return incident;
  }

  async timeline(
    organizationId: string,
    id: string,
    query: { cursor?: string; limit: number; order: 'asc' | 'desc' },
  ) {
    // Establishes tenancy before reading the child table, which has no organization_id
    // of its own.
    await this.findById(organizationId, id);

    const rows = await this.prisma.incidentTimelineEvent.findMany({
      where: {
        incidentId: id,
        ...(query.cursor ? cursorFilter(decodeCursor(query.cursor), query.order) : {}),
      },
      orderBy: [{ createdAt: query.order }, { id: query.order }],
      take: query.limit + 1,
    });

    return toPage(rows, query.limit);
  }

  /**
   * Applies a partial update, including status transitions.
   *
   * When the caller supplies expectedVersion, the write is conditional on it. Two
   * responders who both loaded the incident and both submit changes do not silently
   * overwrite each other: the second gets CONCURRENT_MODIFICATION and can reload.
   */
  async update(
    organizationId: string,
    id: string,
    actor: Principal,
    input: UpdateIncidentInput,
  ): Promise<IncidentDetail> {
    const current = await this.findById(organizationId, id);

    if (input.assigneeId) await this.assertMember(organizationId, input.assigneeId);

    if (input.status) assertTransition(current.status, input.status);

    if (input.severity && !isActive(current.status)) {
      throw new UnprocessableError(
        ErrorCode.INCIDENT_INVALID_TRANSITION,
        'Severity cannot be changed after an incident is resolved',
      );
    }

    const now = new Date();
    // Typed as the updateMany input on purpose: relation operations such as
    // { assignee: { connect } } are not supported by updateMany and would fail at
    // runtime, so the scalar foreign key is set directly.
    const data: Prisma.IncidentUpdateManyMutationInput & { assigneeId?: string | null } = {
      ...(input.title !== undefined ? { title: input.title } : {}),
      ...(input.description !== undefined ? { description: input.description } : {}),
      ...(input.severity !== undefined ? { severity: input.severity } : {}),
      ...(input.assigneeId !== undefined ? { assigneeId: input.assigneeId } : {}),
      ...(input.status !== undefined
        ? {
            status: input.status,
            ...timestampsForTransition(input.status, now),
            // Releasing the dedup key is what lets a later alert with the same
            // fingerprint open a fresh incident instead of colliding on the unique index.
            ...(input.status === IncidentStatus.RESOLVED ? { activeDedupKey: null } : {}),
          }
        : {}),
      version: { increment: 1 },
    };

    const updated = await this.prisma.$transaction(async (tx) => {
      const result = await tx.incident.updateMany({
        where: {
          id,
          organizationId,
          ...(input.expectedVersion !== undefined ? { version: input.expectedVersion } : {}),
          // Guards against a transition decided on stale data: the status must still be
          // what we validated against.
          ...(input.status !== undefined ? { status: current.status } : {}),
        },
        data,
      });

      if (result.count === 0) {
        throw new ConflictError(
          ErrorCode.CONCURRENT_MODIFICATION,
          'Incident was modified by someone else; reload and retry',
          { details: { expectedVersion: input.expectedVersion, currentVersion: current.version } },
        );
      }

      await this.writeTimelineForUpdate(tx, current, input, actor, now);

      const fresh = await tx.incident.findUniqueOrThrow({
        where: { id },
        include: INCIDENT_INCLUDE,
      });

      await this.outbox.record(tx, {
        organizationId,
        eventType: this.eventForStatus(input.status),
        aggregateType: 'incident',
        aggregateId: id,
        payload: this.toEventPayload(fresh),
      });

      return fresh;
    });

    if (input.status) {
      this.metrics.incidentTransitions.inc({ from: current.status, to: input.status });
      if (!isActive(input.status)) await this.escalation.cancelFor(id);
    }

    return updated;
  }

  /**
   * Acknowledges an incident: someone has picked it up.
   *
   * This is the signal escalation waits for, so it also stops the ladder. Acknowledging
   * twice is an error rather than a no-op, because the second responder needs to know
   * somebody is already on it.
   */
  async acknowledge(organizationId: string, id: string, actor: Principal): Promise<IncidentDetail> {
    const current = await this.findById(organizationId, id);

    if (!isActive(current.status)) {
      throw new UnprocessableError(
        ErrorCode.INCIDENT_INVALID_TRANSITION,
        `A ${current.status} incident cannot be acknowledged`,
      );
    }
    if (current.acknowledgedAt) {
      throw new ConflictError(
        ErrorCode.INCIDENT_ALREADY_ACKNOWLEDGED,
        'Incident has already been acknowledged',
        { details: { acknowledgedAt: current.acknowledgedAt } },
      );
    }

    const now = new Date();
    const actorUserId = principalActorId(actor);

    const updated = await this.prisma.$transaction(async (tx) => {
      // acknowledgedAt: null in the predicate makes this atomic - two responders hitting
      // the button together produce exactly one acknowledgement.
      const claimed = await tx.incident.updateMany({
        where: { id, organizationId, acknowledgedAt: null },
        data: {
          acknowledgedAt: now,
          version: { increment: 1 },
          ...(current.status === IncidentStatus.TRIGGERED
            ? { status: IncidentStatus.INVESTIGATING }
            : {}),
          ...(current.assigneeId === null && actorUserId ? { assigneeId: actorUserId } : {}),
        },
      });

      if (claimed.count === 0) {
        throw new ConflictError(
          ErrorCode.INCIDENT_ALREADY_ACKNOWLEDGED,
          'Incident has already been acknowledged',
        );
      }

      if (actorUserId) {
        await tx.incidentResponder.upsert({
          where: { incidentId_userId: { incidentId: id, userId: actorUserId } },
          create: { incidentId: id, userId: actorUserId, role: 'acknowledger' },
          update: {},
        });
      }

      await tx.incidentTimelineEvent.create({
        data: {
          incidentId: id,
          type: TimelineEventType.ACKNOWLEDGED,
          actorType: principalActorType(actor),
          actorId: actorUserId,
          actorLabel: principalLabel(actor),
          message: `Acknowledged by ${principalLabel(actor)}`,
          metadata: { secondsToAcknowledge: this.secondsBetween(current.triggeredAt, now) },
        },
      });

      const fresh = await tx.incident.findUniqueOrThrow({
        where: { id },
        include: INCIDENT_INCLUDE,
      });

      await this.outbox.record(tx, {
        organizationId,
        eventType: DomainEvent.IncidentAcknowledged,
        aggregateType: 'incident',
        aggregateId: id,
        payload: this.toEventPayload(fresh),
      });

      return fresh;
    });

    await this.escalation.cancelFor(id);
    return updated;
  }

  /** Convenience wrapper over update() for the dedicated resolve endpoint. */
  resolve(
    organizationId: string,
    id: string,
    actor: Principal,
    expectedVersion?: number,
  ): Promise<IncidentDetail> {
    return this.update(organizationId, id, actor, {
      status: IncidentStatus.RESOLVED,
      expectedVersion,
    });
  }

  close(
    organizationId: string,
    id: string,
    actor: Principal,
    expectedVersion?: number,
  ): Promise<IncidentDetail> {
    return this.update(organizationId, id, actor, {
      status: IncidentStatus.CLOSED,
      expectedVersion,
    });
  }

  async addNote(
    organizationId: string,
    id: string,
    actor: Principal,
    message: string,
  ): Promise<void> {
    await this.findById(organizationId, id);
    await this.prisma.incidentTimelineEvent.create({
      data: {
        incidentId: id,
        type: TimelineEventType.NOTE_ADDED,
        actorType: principalActorType(actor),
        actorId: principalActorId(actor),
        actorLabel: principalLabel(actor),
        message,
      },
    });
  }

  async addResponder(
    organizationId: string,
    id: string,
    actor: Principal,
    userId: string,
  ): Promise<void> {
    await this.findById(organizationId, id);
    await this.assertMember(organizationId, userId);

    try {
      await this.prisma.$transaction([
        this.prisma.incidentResponder.create({ data: { incidentId: id, userId } }),
        this.prisma.incidentTimelineEvent.create({
          data: {
            incidentId: id,
            type: TimelineEventType.RESPONDER_ADDED,
            actorType: principalActorType(actor),
            actorId: principalActorId(actor),
            actorLabel: principalLabel(actor),
            message: 'Responder added',
            metadata: { userId },
          },
        }),
      ]);
    } catch (error) {
      if (isUniqueViolation(error)) return; // Already a responder; nothing to do.
      throw error;
    }
  }

  /** Feeds the incidents_active gauge. One grouped query, not one query per severity. */
  async countActiveBySeverity(): Promise<Array<{ severity: IncidentSeverity; count: number }>> {
    const grouped = await this.prisma.incident.groupBy({
      by: ['severity'],
      where: { status: { notIn: [IncidentStatus.RESOLVED, IncidentStatus.CLOSED] } },
      _count: { _all: true },
    });
    return grouped.map((row) => ({ severity: row.severity, count: row._count._all }));
  }

  private async writeTimelineForUpdate(
    tx: Prisma.TransactionClient,
    current: IncidentDetail,
    input: UpdateIncidentInput,
    actor: Principal,
    at: Date,
  ): Promise<void> {
    const base = {
      incidentId: current.id,
      actorType: principalActorType(actor),
      actorId: principalActorId(actor),
      actorLabel: principalLabel(actor),
    };

    const events: Prisma.IncidentTimelineEventUncheckedCreateInput[] = [];

    if (input.status && input.status !== current.status) {
      const type =
        input.status === IncidentStatus.RESOLVED
          ? TimelineEventType.RESOLVED
          : input.status === IncidentStatus.CLOSED
            ? TimelineEventType.CLOSED
            : TimelineEventType.STATUS_CHANGED;

      events.push({
        ...base,
        type,
        message: `Status changed from ${current.status} to ${input.status}`,
        metadata: {
          from: current.status,
          to: input.status,
          ...(input.status === IncidentStatus.RESOLVED
            ? { secondsToResolve: this.secondsBetween(current.triggeredAt, at) }
            : {}),
        },
      });
    }

    if (input.severity && input.severity !== current.severity) {
      events.push({
        ...base,
        type: TimelineEventType.SEVERITY_CHANGED,
        message: `Severity changed from ${current.severity} to ${input.severity}`,
        metadata: { from: current.severity, to: input.severity },
      });
    }

    if (input.assigneeId !== undefined && input.assigneeId !== current.assigneeId) {
      events.push({
        ...base,
        type: TimelineEventType.ASSIGNED,
        message: input.assigneeId ? 'Incident reassigned' : 'Assignee cleared',
        metadata: { from: current.assigneeId, to: input.assigneeId },
      });
    }

    if (events.length > 0) {
      await tx.incidentTimelineEvent.createMany({ data: events });
    }
  }

  private eventForStatus(status?: IncidentStatus) {
    switch (status) {
      case IncidentStatus.RESOLVED:
        return DomainEvent.IncidentResolved;
      case IncidentStatus.CLOSED:
        return DomainEvent.IncidentClosed;
      default:
        return DomainEvent.IncidentUpdated;
    }
  }

  private async assertMember(organizationId: string, userId: string): Promise<void> {
    const membership = await this.prisma.membership.findUnique({
      where: { organizationId_userId: { organizationId, userId } },
      select: { id: true },
    });
    // Assigning an incident to a user outside the tenant would leak its existence to
    // them and is exactly the mass-assignment shape worth guarding.
    if (!membership) throw new NotFoundError('Organization member');
  }

  private secondsBetween(from: Date, to: Date): number {
    return Math.max(0, Math.round((to.getTime() - from.getTime()) / 1000));
  }

  /** The public shape sent to webhook subscribers. Deliberately narrow. */
  private toEventPayload(incident: Incident): Record<string, unknown> {
    return {
      id: incident.id,
      number: incident.number,
      title: incident.title,
      severity: incident.severity,
      status: incident.status,
      serviceId: incident.serviceId,
      assigneeId: incident.assigneeId,
      triggeredAt: incident.triggeredAt.toISOString(),
      acknowledgedAt: incident.acknowledgedAt?.toISOString() ?? null,
      resolvedAt: incident.resolvedAt?.toISOString() ?? null,
    };
  }
}
