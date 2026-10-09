import { Injectable } from '@nestjs/common';
import { NotificationDeliveryStatus } from '@prisma/client';
import type { Job } from 'bullmq';
import { PrismaService } from '../../database/prisma.service';
import { isUniqueViolation } from '../../database/prisma-errors';
import { RedisService } from '../../common/redis/redis.service';
import { MetricsService } from '../../metrics/metrics.service';
import { DeadLetterService } from '../dead-letter.service';
import type { NotificationJobData } from '../notification-job';
import { NotificationTransport } from '../notification-transport';
import { QueueName } from '../queue-names';
import { BaseWorker } from './worker-host';

/** Longer than any send should take; an older SENDING claim belongs to a dead attempt. */
const SEND_LEASE_MS = 2 * 60_000;

type Claim =
  { outcome: 'claimed'; id: string } | { outcome: 'already_sent' } | { outcome: 'in_flight' };

/**
 * Notification fan-out, with durable duplicate suppression.
 *
 * BullMQ delivers at least once, and the same logical notification can also arrive as a
 * second job: an escalation rung resumed after a partial failure, a sweep that runs again,
 * an operator replaying a dead letter. Job-id deduplication only covers the case where
 * Redis still remembers the first job. So before sending, the worker claims the
 * notification's dedupe key in Postgres:
 *
 *  - no row: insert SENDING, send, mark SENT
 *  - SENT: already delivered, do nothing
 *  - SENDING, recent: another attempt is in flight; fail so BullMQ retries later
 *  - SENDING, older than the lease: that attempt died mid-send; take it over
 *
 * A send that throws releases the claim, so the retry can claim it again. The one window
 * left is a crash after the provider accepted the message and before SENT is written; that
 * notification is sent again once the lease expires. Closing it needs the provider's own
 * idempotency key.
 */
@Injectable()
export class NotificationWorker extends BaseWorker {
  constructor(
    redis: RedisService,
    metrics: MetricsService,
    deadLetters: DeadLetterService,
    private readonly prisma: PrismaService,
    private readonly transport: NotificationTransport,
  ) {
    super(QueueName.Notifications, redis, metrics, deadLetters, 15);
  }

  protected async process(job: Job): Promise<void> {
    const data = job.data as NotificationJobData;

    // Re-reading rather than trusting the payload: the membership may have been revoked
    // between the job being enqueued and it running, and paging an ex-employee about a
    // live incident is a disclosure.
    const membership = await this.prisma.membership.findUnique({
      where: {
        organizationId_userId: { organizationId: data.organizationId, userId: data.userId },
      },
      select: { user: { select: { email: true, name: true } } },
    });

    if (!membership) {
      this.logger.warn(
        `Skipping notification: user ${data.userId} is no longer in organization ${data.organizationId}`,
      );
      return;
    }

    const incident = await this.prisma.incident.findFirst({
      where: { id: data.incidentId, organizationId: data.organizationId },
      select: { number: true, title: true, severity: true, status: true },
    });
    if (!incident) return;

    const claim = await this.claim(data);
    if (claim.outcome === 'already_sent') {
      this.metrics.notifications.inc({ reason: data.reason, outcome: 'duplicate' });
      this.logger.debug(`Notification ${data.dedupeKey} was already sent; skipping duplicate`);
      return;
    }
    if (claim.outcome === 'in_flight') {
      // Thrown, not returned: if the other attempt fails, this job must still deliver.
      throw new Error(`Notification ${data.dedupeKey} is being sent by another attempt`);
    }

    try {
      await this.transport.send({
        to: membership.user.email,
        subject: `[${incident.severity}] INC-${incident.number}: ${incident.title}`,
        reason: data.reason,
        level: data.level,
      });
    } catch (error) {
      await this.prisma.notificationDelivery.deleteMany({
        where: { id: claim.id, status: NotificationDeliveryStatus.SENDING },
      });
      this.metrics.notifications.inc({ reason: data.reason, outcome: 'failed' });
      throw error;
    }

    await this.prisma.notificationDelivery.update({
      where: { id: claim.id },
      data: { status: NotificationDeliveryStatus.SENT, sentAt: new Date() },
    });
    this.metrics.notifications.inc({ reason: data.reason, outcome: 'sent' });
  }

  private async claim(data: NotificationJobData, depth = 0): Promise<Claim> {
    try {
      const row = await this.prisma.notificationDelivery.create({
        data: {
          organizationId: data.organizationId,
          dedupeKey: data.dedupeKey,
          userId: data.userId,
          incidentId: data.incidentId,
          reason: data.reason,
        },
        select: { id: true },
      });
      return { outcome: 'claimed', id: row.id };
    } catch (error) {
      if (!isUniqueViolation(error)) throw error;
    }

    // Take over an attempt that died mid-send. Conditional on the lease having expired,
    // so of several jobs arriving at once exactly one wins.
    const takeover = await this.prisma.notificationDelivery.updateMany({
      where: {
        dedupeKey: data.dedupeKey,
        status: NotificationDeliveryStatus.SENDING,
        claimedAt: { lt: new Date(Date.now() - SEND_LEASE_MS) },
      },
      data: { claimedAt: new Date(), attempts: { increment: 1 } },
    });

    const existing = await this.prisma.notificationDelivery.findUnique({
      where: { dedupeKey: data.dedupeKey },
      select: { id: true, status: true },
    });

    if (!existing) {
      // Released by a failed attempt between the insert and this read. Try once more
      // rather than loop: if it keeps flapping, let BullMQ's backoff space the attempts.
      if (depth === 0) return this.claim(data, 1);
      return { outcome: 'in_flight' };
    }
    if (existing.status === NotificationDeliveryStatus.SENT) return { outcome: 'already_sent' };
    return takeover.count === 1
      ? { outcome: 'claimed', id: existing.id }
      : { outcome: 'in_flight' };
  }
}
