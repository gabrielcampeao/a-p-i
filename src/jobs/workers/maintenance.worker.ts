import { Injectable } from '@nestjs/common';
import { ActorType, DeliveryStatus, IncidentStatus, TimelineEventType } from '@prisma/client';
import type { Job } from 'bullmq';
import { PrismaService } from '../../database/prisma.service';
import { RedisService } from '../../common/redis/redis.service';
import { AppConfigService } from '../../config/app-config.service';
import { MetricsService } from '../../metrics/metrics.service';
import { AlertsService } from '../../alerts/alerts.service';
import { IncidentsService } from '../../incidents/incidents.service';
import { PostmortemsService } from '../../postmortems/postmortems.service';
import { SessionService } from '../../auth/session.service';
import { EscalationService } from '../../escalation/escalation.service';
import { WebhooksService } from '../../webhooks/webhooks.service';
import { DeadLetterService } from '../dead-letter.service';
import { JobName, QueueName } from '../queue-names';
import { QueueService } from '../queue.service';
import { BaseWorker } from './worker-host';
import { notificationJob } from '../notification-job';
import { deliveryJob } from '../../webhooks/webhook-dispatcher.service';

/**
 * Periodic housekeeping.
 *
 * All three sweeps share one queue and one worker because none is latency-sensitive and
 * they are all cheap; separate queues here would be structure for its own sake.
 */
@Injectable()
export class MaintenanceWorker extends BaseWorker {
  constructor(
    redis: RedisService,
    metrics: MetricsService,
    deadLetters: DeadLetterService,
    private readonly prisma: PrismaService,
    private readonly postmortems: PostmortemsService,
    private readonly alerts: AlertsService,
    private readonly incidents: IncidentsService,
    private readonly sessions: SessionService,
    private readonly queues: QueueService,
    private readonly config: AppConfigService,
    private readonly escalation: EscalationService,
    private readonly webhooks: WebhooksService,
  ) {
    super(QueueName.Maintenance, redis, metrics, deadLetters, 2);
  }

  protected async process(job: Job): Promise<void> {
    switch (job.name) {
      case JobName.DetectStaleIncidents:
        await this.rearmLostEscalations();
        await this.detectStaleIncidents();
        await this.refreshGauges();
        return;
      case JobName.RemindPostmortem:
        await this.remindPostmortems();
        return;
      case JobName.PurgeExpiredRecords:
        await this.purgeExpiredRecords();
        return;
      default:
        this.logger.warn(`Unknown maintenance job "${job.name}"`);
    }
  }

  /**
   * Refreshes the gauges that describe current state rather than counting events.
   *
   * Gauges cannot be maintained incrementally from request handlers - a process restart
   * would leave them wrong forever - so they are recomputed on the sweep that already
   * runs every minute.
   */
  private async refreshGauges(): Promise<void> {
    const counts = await this.incidents.countActiveBySeverity();
    const seen = new Set<string>();

    for (const row of counts) {
      this.metrics.activeIncidents.set({ severity: row.severity }, row.count);
      seen.add(row.severity);
    }

    // A severity with no active incidents must be reported as zero rather than left at
    // its last value, or a resolved SEV1 would appear to still be burning.
    for (const severity of ['SEV1', 'SEV2', 'SEV3', 'SEV4']) {
      if (!seen.has(severity)) this.metrics.activeIncidents.set({ severity }, 0);
    }

    await this.queues.refreshDepthMetrics();
  }

  /**
   * Re-arms the first escalation for incidents that never got one.
   *
   * Scheduling happens after the incident commits, so a Redis outage at that moment
   * leaves an incident with a policy but no job. Harmless to repeat: the job id is
   * derived from (incident, round, level), so an incident whose job is still waiting in
   * Redis is not scheduled twice, and one that has started escalating is not selected.
   */
  private async rearmLostEscalations(): Promise<void> {
    const candidates = await this.prisma.incident.findMany({
      where: {
        acknowledgedAt: null,
        status: { notIn: [IncidentStatus.RESOLVED, IncidentStatus.CLOSED] },
        escalationPolicyId: { not: null },
        escalationLevel: 0,
        escalationRound: 0,
        // Give the normal path a moment before assuming it failed.
        triggeredAt: { lt: new Date(Date.now() - 60_000) },
      },
      select: {
        id: true,
        organizationId: true,
        severity: true,
        escalationPolicyId: true,
        triggeredAt: true,
      },
      orderBy: { triggeredAt: 'asc' },
      take: 200,
    });

    for (const incident of candidates) {
      await this.escalation.scheduleFirstEscalation(incident);
    }
  }

  /**
   * Flags incidents that nobody has picked up.
   *
   * This is the backstop for escalation, not a replacement for it: an incident whose
   * service has no escalation policy, or whose escalation jobs were lost in a Redis
   * outage, would otherwise sit unacknowledged and silent.
   */
  private async detectStaleIncidents(): Promise<void> {
    const threshold = new Date(Date.now() - this.config.staleIncidentMinutes * 60_000);

    const stale = await this.prisma.incident.findMany({
      where: {
        acknowledgedAt: null,
        status: { notIn: [IncidentStatus.RESOLVED, IncidentStatus.CLOSED] },
        triggeredAt: { lt: threshold },
        // One notice per incident: the presence of the marker event is the idempotency
        // key, so the sweep can run every minute without repeating itself.
        timeline: { none: { type: TimelineEventType.NOTE_ADDED, actorLabel: 'stale-detector' } },
      },
      select: { id: true, organizationId: true, number: true, assigneeId: true, triggeredAt: true },
      take: 200,
    });

    for (const incident of stale) {
      const minutes = Math.round((Date.now() - incident.triggeredAt.getTime()) / 60_000);

      // Enqueued before the marker is written: the marker is what stops the sweep from
      // flagging the incident again, so writing it first meant a failed enqueue left the
      // assignee never notified. A repeated enqueue is harmless - the notification's dedupe
      // key is claimed durably by the worker.
      if (incident.assigneeId) {
        await this.queues.enqueue(
          ...notificationJob(
            {
              organizationId: incident.organizationId,
              userId: incident.assigneeId,
              incidentId: incident.id,
              reason: 'stale_incident',
            },
            [],
          ),
        );
      }

      await this.prisma.incidentTimelineEvent.create({
        data: {
          incidentId: incident.id,
          type: TimelineEventType.NOTE_ADDED,
          actorType: ActorType.SYSTEM,
          actorLabel: 'stale-detector',
          message: `Still unacknowledged after ${minutes} minutes`,
          metadata: { minutesUnacknowledged: minutes },
        },
      });
    }

    if (stale.length > 0) this.logger.log(`Flagged ${stale.length} stale incidents`);
  }

  private async remindPostmortems(): Promise<void> {
    const threshold = new Date(Date.now() - this.config.postmortemReminderHours * 3_600_000);
    const pending = await this.postmortems.findIncidentsNeedingPostmortem(threshold);

    for (const incident of pending) {
      if (!incident.assigneeId) continue;

      await this.queues.enqueue(
        ...notificationJob(
          {
            organizationId: incident.organizationId,
            userId: incident.assigneeId,
            incidentId: incident.id,
            reason: 'postmortem_reminder',
          },
          // One reminder per incident per day, rather than one every fifteen minutes.
          [new Date().toISOString().slice(0, 10)],
        ),
      );
    }

    if (pending.length > 0) this.logger.log(`Sent ${pending.length} postmortem reminders`);
  }

  /**
   * Deletes records whose usefulness has expired and re-queues deliveries that were lost
   * between the outbox committing and the enqueue succeeding.
   */
  private async purgeExpiredRecords(): Promise<void> {
    const now = new Date();

    const idempotency = await this.prisma.idempotencyKey.deleteMany({
      where: { expiresAt: { lt: now } },
    });

    const sessions = await this.sessions.purgeExpired(now);

    const resets = await this.prisma.passwordResetToken.deleteMany({
      where: { expiresAt: { lt: new Date(now.getTime() - 24 * 3_600_000) } },
    });

    // Completes a WEBHOOK_SIGNING_SECRET rotation for endpoints that have not delivered
    // anything since; a no-op when no previous key is configured.
    const secrets = await this.webhooks.reencryptSecrets();

    const invitations = await this.prisma.invitation.deleteMany({
      where: { expiresAt: { lt: now } },
    });

    // Duplicate suppression is durable for 30 days. No notification in this system is
    // re-derived from an event that old, and without a bound the table only grows.
    const notifications = await this.prisma.notificationDelivery.deleteMany({
      where: { claimedAt: { lt: new Date(now.getTime() - 30 * 24 * 3_600_000) } },
    });

    const alerts = await this.alerts.markResolvedForClosedIncidents(
      new Date(now.getTime() - 7 * 24 * 3_600_000),
    );

    // Deliveries stuck in PENDING for over five minutes were orphaned - most likely the
    // relay committed and then the process died before enqueueing.
    const orphaned = await this.prisma.webhookDelivery.findMany({
      where: {
        status: { in: [DeliveryStatus.PENDING, DeliveryStatus.DELIVERING] },
        updatedAt: { lt: new Date(now.getTime() - 5 * 60_000) },
      },
      select: { id: true, organizationId: true },
      take: 200,
    });

    for (const delivery of orphaned) {
      // The same deterministic id the relay uses: if the original job is still waiting in
      // Redis this is a no-op, so a slow retry is not doubled up by the sweep.
      await this.queues.enqueue(...deliveryJob(delivery, this.config.webhookMaxAttempts));
    }

    this.logger.log(
      `Purge complete: ${idempotency.count} idempotency keys, ${sessions} sessions, ` +
        `${resets.count} reset tokens, ${invitations.count} invitations, ${secrets.migrated} webhook secrets re-encrypted (${secrets.unreadable} unreadable), ${notifications.count} notification records, ${alerts} alerts closed, ` +
        `${orphaned.length} deliveries requeued`,
    );
  }
}
