import { Injectable } from '@nestjs/common';
import {
  ActorType,
  type Alert,
  AlertStatus,
  IncidentStatus,
  type Prisma,
  TimelineEventType,
} from '@prisma/client';
import { createHash } from 'node:crypto';
import { PrismaService } from '../database/prisma.service';
import { MetricsService } from '../metrics/metrics.service';
import { OutboxService } from '../common/events/outbox.service';
import { DomainEvent } from '../common/events/domain-events';
import { NotFoundError } from '../common/errors/app-error';
import { cursorFilter, decodeCursor, toPage, type Page } from '../common/pagination/cursor';
import { isUniqueViolation } from '../database/prisma-errors';
import { canonicalJson } from '../common/crypto/crypto.util';
import type { Principal } from '../auth/principal';
import { IncidentsService } from '../incidents/incidents.service';
import type { IngestAlertDto } from './dto/alert.dto';

export interface IngestResult {
  alert: Alert;
  incidentId: string;
  /** created - a new incident was opened; deduplicated - it joined an existing one. */
  outcome: 'created' | 'deduplicated' | 'duplicate';
}

/**
 * Alert ingestion.
 *
 * Monitoring systems are chatty and unreliable in a specific way: they re-send the same
 * alert while a condition persists, and they retry on any response they do not like. So
 * ingestion has to be idempotent at two different levels, and they are not the same
 * mechanism:
 *
 *  1. Transport-level replay - the identical delivery arriving twice. Caught by the
 *     unique index on (organization_id, source, external_id).
 *  2. Condition-level repetition - "disk still full", fired every 30 seconds for an hour.
 *     Caught by the fingerprint, which routes every repeat into the one open incident
 *     rather than opening sixty.
 *
 * Getting this wrong is what turns a monitoring blip into three hundred pages at 3am.
 */
@Injectable()
export class AlertsService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly incidents: IncidentsService,
    private readonly outbox: OutboxService,
    private readonly metrics: MetricsService,
  ) {}

  async ingest(
    organizationId: string,
    actor: Principal,
    dto: IngestAlertDto,
  ): Promise<IngestResult> {
    const service = await this.resolveService(organizationId, dto);
    const fingerprint = dto.fingerprint ?? this.computeFingerprint(dto, service.id);

    // Transport-level replay. A monitoring system that retried because our 200 was slow
    // must not get a second incident for it.
    if (dto.externalId) {
      const existing = await this.prisma.alert.findUnique({
        where: {
          organizationId_source_externalId: {
            organizationId,
            source: dto.source,
            externalId: dto.externalId,
          },
        },
      });

      if (existing) {
        this.metrics.alertsIngested.inc({ source: dto.source, outcome: 'duplicate' });
        return {
          alert: existing,
          incidentId: existing.incidentId ?? '',
          outcome: 'duplicate',
        };
      }
    }

    // Condition-level repetition. The unique index on (organization_id, active_dedup_key)
    // guarantees at most one open incident per fingerprint, so this read is a fast path
    // and the insert below is the actual arbiter when two alerts race.
    const openIncident = await this.prisma.incident.findFirst({
      where: { organizationId, activeDedupKey: fingerprint },
      select: { id: true, severity: true, status: true },
    });

    if (openIncident) {
      const alert = await this.attachToIncident(
        organizationId,
        service.id,
        fingerprint,
        dto,
        openIncident.id,
      );
      this.metrics.alertsIngested.inc({ source: dto.source, outcome: 'deduplicated' });
      return { alert, incidentId: openIncident.id, outcome: 'deduplicated' };
    }

    return this.openIncidentForAlert(organizationId, actor, service.id, fingerprint, dto);
  }

  private async openIncidentForAlert(
    organizationId: string,
    actor: Principal,
    serviceId: string,
    fingerprint: string,
    dto: IngestAlertDto,
  ): Promise<IngestResult> {
    try {
      const incident = await this.incidents.create(organizationId, actor, {
        title: dto.title,
        description: dto.description,
        severity: dto.severity,
        serviceId,
        dedupKey: fingerprint,
      });

      const alert = await this.attachToIncident(
        organizationId,
        serviceId,
        fingerprint,
        dto,
        incident.id,
      );

      this.metrics.alertsIngested.inc({ source: dto.source, outcome: 'created' });
      return { alert, incidentId: incident.id, outcome: 'created' };
    } catch (error) {
      // Another alert with the same fingerprint won the race and took the dedup key.
      // That is the correct outcome, not an error: fall back to joining their incident.
      if (!isUniqueViolation(error)) throw error;

      const winner = await this.prisma.incident.findFirst({
        where: { organizationId, activeDedupKey: fingerprint },
        select: { id: true },
      });
      if (!winner) throw error;

      const alert = await this.attachToIncident(
        organizationId,
        serviceId,
        fingerprint,
        dto,
        winner.id,
      );
      this.metrics.alertsIngested.inc({ source: dto.source, outcome: 'deduplicated' });
      return { alert, incidentId: winner.id, outcome: 'deduplicated' };
    }
  }

  private async attachToIncident(
    organizationId: string,
    serviceId: string,
    fingerprint: string,
    dto: IngestAlertDto,
    incidentId: string,
  ): Promise<Alert> {
    return this.prisma.$transaction(async (tx) => {
      const alert = await tx.alert.create({
        data: {
          organizationId,
          source: dto.source,
          externalId: dto.externalId ?? null,
          fingerprint,
          severity: dto.severity,
          title: dto.title,
          description: dto.description ?? null,
          labels: dto.labels ?? {},
          serviceId,
          incidentId,
          status: AlertStatus.OPEN,
        },
      });

      await tx.incidentTimelineEvent.create({
        data: {
          incidentId,
          type: TimelineEventType.ALERT_LINKED,
          actorType: ActorType.SYSTEM,
          actorLabel: dto.source,
          message: `Alert from ${dto.source}: ${dto.title}`,
          metadata: { alertId: alert.id, fingerprint, externalId: dto.externalId ?? null },
        },
      });

      await this.outbox.record(tx, {
        organizationId,
        eventType: DomainEvent.AlertCreated,
        aggregateType: 'alert',
        aggregateId: alert.id,
        payload: {
          id: alert.id,
          source: alert.source,
          severity: alert.severity,
          title: alert.title,
          fingerprint,
          incidentId,
          serviceId,
        },
      });

      return alert;
    });
  }

  async list(query: {
    organizationId: string;
    status?: AlertStatus;
    source?: string;
    incidentId?: string;
    cursor?: string;
    limit: number;
    order: 'asc' | 'desc';
  }): Promise<Page<Alert>> {
    const where: Prisma.AlertWhereInput = {
      organizationId: query.organizationId,
      ...(query.status ? { status: query.status } : {}),
      ...(query.source ? { source: query.source } : {}),
      ...(query.incidentId ? { incidentId: query.incidentId } : {}),
      ...(query.cursor ? cursorFilter(decodeCursor(query.cursor), query.order) : {}),
    };

    const rows = await this.prisma.alert.findMany({
      where,
      orderBy: [{ createdAt: query.order }, { id: query.order }],
      take: query.limit + 1,
    });

    return toPage(rows, query.limit);
  }

  async findById(organizationId: string, id: string): Promise<Alert> {
    const alert = await this.prisma.alert.findFirst({ where: { id, organizationId } });
    if (!alert) throw new NotFoundError('Alert');
    return alert;
  }

  /**
   * Marks an alert resolved at the source ("the disk is no longer full").
   *
   * This deliberately does not resolve the incident. A human decides when an incident is
   * over; monitoring only reports that its own condition cleared, and those are not the
   * same claim.
   */
  async resolveByFingerprint(organizationId: string, fingerprint: string): Promise<number> {
    const result = await this.prisma.alert.updateMany({
      where: { organizationId, fingerprint, status: AlertStatus.OPEN },
      data: { status: AlertStatus.RESOLVED, resolvedAt: new Date() },
    });
    return result.count;
  }

  /**
   * Housekeeping: detach alerts from incidents that have been closed for a long time so
   * the table can be partitioned or archived later without dangling references.
   */
  async markResolvedForClosedIncidents(olderThan: Date): Promise<number> {
    const result = await this.prisma.alert.updateMany({
      where: {
        status: AlertStatus.OPEN,
        incident: { status: IncidentStatus.CLOSED, closedAt: { lt: olderThan } },
      },
      data: { status: AlertStatus.RESOLVED, resolvedAt: new Date() },
    });
    return result.count;
  }

  private async resolveService(
    organizationId: string,
    dto: IngestAlertDto,
  ): Promise<{ id: string }> {
    // Integrations know services by key far more often than by uuid, so both are accepted.
    const service = await this.prisma.service.findFirst({
      where: {
        organizationId,
        archivedAt: null,
        ...(dto.serviceId ? { id: dto.serviceId } : { key: dto.serviceKey }),
      },
      select: { id: true },
    });

    if (!service) throw new NotFoundError('Service');
    return service;
  }

  /**
   * Derives a stable fingerprint when the source does not supply one.
   *
   * Built from the things that identify the *condition* - service, source and labels -
   * and deliberately not from the title or description, which monitoring tools like to
   * decorate with current values ("latency 812ms") that change on every evaluation and
   * would make every repeat look like a new problem.
   */
  private computeFingerprint(dto: IngestAlertDto, serviceId: string): string {
    return createHash('sha256')
      .update(canonicalJson({ serviceId, source: dto.source, labels: dto.labels ?? {} }))
      .digest('hex');
  }
}
