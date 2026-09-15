import { Injectable } from '@nestjs/common';
import { ActorType, IncidentStatus, TimelineEventType } from '@prisma/client';
import type { Job } from 'bullmq';
import { PrismaService } from '../../database/prisma.service';
import { RedisService } from '../../common/redis/redis.service';
import { MetricsService } from '../../metrics/metrics.service';
import { OutboxService } from '../../common/events/outbox.service';
import { DomainEvent } from '../../common/events/domain-events';
import { EscalationService, type EscalateJobData } from '../../escalation/escalation.service';
import { DeadLetterService } from '../dead-letter.service';
import { JobName, QueueName } from '../queue-names';
import { QueueService } from '../queue.service';
import { BaseWorker } from './worker-host';
import { jobId } from '../job-id';

/**
 * Walks the escalation ladder for unacknowledged incidents.
 *
 * Idempotency matters here more than anywhere else in the system, because BullMQ
 * guarantees at-least-once and this job wakes people up at 3am. Two mechanisms, both
 * needed:
 *
 *  - The conditional UPDATE on escalation_level. Only a job that actually advances the
 *    incident does any work; a duplicate finds the level already raised and stops.
 *  - The re-read of the incident. Anything acknowledged, resolved or closed in the
 *    meantime ends the ladder rather than paging anyway.
 */
@Injectable()
export class EscalationWorker extends BaseWorker {
  constructor(
    redis: RedisService,
    metrics: MetricsService,
    deadLetters: DeadLetterService,
    private readonly prisma: PrismaService,
    private readonly escalation: EscalationService,
    private readonly queues: QueueService,
    private readonly outbox: OutboxService,
  ) {
    super(QueueName.Escalation, redis, metrics, deadLetters, 10);
  }

  protected async process(job: Job): Promise<void> {
    const data = job.data as EscalateJobData;

    const incident = await this.prisma.incident.findFirst({
      where: { id: data.incidentId, organizationId: data.organizationId },
      select: {
        id: true,
        number: true,
        title: true,
        severity: true,
        status: true,
        acknowledgedAt: true,
        escalationLevel: true,
        escalationRound: true,
        escalationPolicyId: true,
        organizationId: true,
      },
    });

    if (!incident) {
      this.logger.debug(`Incident ${data.incidentId} no longer exists; escalation cancelled`);
      return;
    }

    if (incident.acknowledgedAt) {
      this.logger.debug(`Incident ${incident.number} acknowledged; escalation stops`);
      return;
    }

    if (incident.status === IncidentStatus.RESOLVED || incident.status === IncidentStatus.CLOSED) {
      return;
    }

    if (!incident.escalationPolicyId) return;

    // The idempotency guard. Progress is measured as the pair (round, level), which only
    // ever moves forward, so a replayed job matches nothing and exits without paging.
    // Comparing on level alone would break policies that repeat, because round 2 starts
    // again at level 1.
    //
    // The advance commits together with its timeline entry and outbox event. It used to
    // commit on its own first, so if anything after it failed, BullMQ's retry found the
    // level already raised, took itself for a duplicate, and nobody was paged.
    const advanced = await this.prisma.$transaction(async (tx) => {
      const result = await tx.incident.updateMany({
        where: {
          id: incident.id,
          acknowledgedAt: null,
          status: { notIn: [IncidentStatus.RESOLVED, IncidentStatus.CLOSED] },
          OR: [
            { escalationRound: { lt: data.round } },
            { escalationRound: data.round, escalationLevel: { lt: data.level } },
          ],
        },
        data: { escalationLevel: data.level, escalationRound: data.round },
      });
      if (result.count === 0) return false;

      await tx.incidentTimelineEvent.create({
        data: {
          incidentId: incident.id,
          type: TimelineEventType.ESCALATED,
          actorType: ActorType.SYSTEM,
          actorLabel: 'escalation-policy',
          message: `Escalated to level ${data.level}`,
          metadata: { level: data.level, round: data.round },
        },
      });

      await this.outbox.record(tx, {
        organizationId: incident.organizationId,
        eventType: DomainEvent.IncidentEscalated,
        aggregateType: 'incident',
        aggregateId: incident.id,
        payload: {
          id: incident.id,
          number: incident.number,
          title: incident.title,
          severity: incident.severity,
          level: data.level,
          round: data.round,
        },
      });
      return true;
    });

    if (!advanced) {
      // Either a genuine duplicate, or a retry of this very rung whose transaction
      // committed before a later step failed. Only the second may continue, and only with
      // the steps below, which are idempotent by job id.
      const atThisRung =
        incident.escalationRound === data.round && incident.escalationLevel === data.level;
      if (!atThisRung || job.attemptsMade === 0) {
        this.logger.debug(
          `Incident ${incident.number} is already past round ${data.round} level ${data.level}; skipping duplicate`,
        );
        return;
      }
      this.logger.warn(
        `Resuming escalation side effects for incident ${incident.number} (attempt ${job.attemptsMade + 1})`,
      );
    } else {
      this.metrics.escalations.inc({ level: String(data.level) });
    }

    const targets = await this.escalation.resolveTargets(incident.escalationPolicyId, data.level);

    // Notifications are a separate queue so a slow delivery provider cannot delay the
    // next rung of the ladder.
    for (const userId of targets) {
      await this.queues.enqueue(
        QueueName.Notifications,
        JobName.DeliverNotification,
        {
          organizationId: incident.organizationId,
          userId,
          incidentId: incident.id,
          reason: 'escalation',
          level: data.level,
        },
        { jobId: jobId('notify', incident.id, data.round, data.level, userId) },
      );
    }

    const next = await this.escalation.nextStep(
      incident.escalationPolicyId,
      data.level,
      data.round,
    );

    if (next) {
      await this.escalation.schedule(
        {
          incidentId: incident.id,
          organizationId: incident.organizationId,
          level: next.level,
          round: next.round,
        },
        next.delayMs,
      );
    } else {
      this.logger.warn(
        `Incident ${incident.number} exhausted its escalation policy without acknowledgement`,
      );
    }
  }
}
