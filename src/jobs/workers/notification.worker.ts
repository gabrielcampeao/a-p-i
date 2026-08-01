import { Injectable } from '@nestjs/common';
import type { Job } from 'bullmq';
import { PrismaService } from '../../database/prisma.service';
import { RedisService } from '../../common/redis/redis.service';
import { MetricsService } from '../../metrics/metrics.service';
import { DeadLetterService } from '../dead-letter.service';
import { QueueName } from '../queue-names';
import { BaseWorker } from './worker-host';

export interface NotificationJobData {
  organizationId: string;
  userId: string;
  incidentId: string;
  reason: 'escalation' | 'assignment' | 'postmortem_reminder' | 'stale_incident';
  level?: number;
}

/**
 * Notification fan-out.
 *
 * Delivery transports - email, SMS, Slack, push - are integrations rather than backend
 * concerns, and wiring a real provider here would add credentials and a vendor SDK
 * without demonstrating anything this project is not already showing. What is real is
 * the plumbing around them: the queue, the retry policy, the dead-letter path and the
 * structured log line, which is where the failure modes actually live.
 *
 * A provider is added by replacing the body of `send` - nothing else changes.
 */
@Injectable()
export class NotificationWorker extends BaseWorker {
  constructor(
    redis: RedisService,
    metrics: MetricsService,
    deadLetters: DeadLetterService,
    private readonly prisma: PrismaService,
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

    await this.send({
      to: membership.user.email,
      subject: `[${incident.severity}] INC-${incident.number}: ${incident.title}`,
      reason: data.reason,
      level: data.level,
    });
  }

  /**
   * Replace with a transport integration. Throwing from here is correct and wanted: it is
   * what puts the job through the retry and dead-letter path.
   */
  private async send(message: {
    to: string;
    subject: string;
    reason: string;
    level?: number;
  }): Promise<void> {
    this.logger.log(
      // The recipient is logged because an operator debugging a missed page needs to know
      // who we tried; nothing secret is in this line.
      `Notification [${message.reason}${message.level ? ` L${message.level}` : ''}] to ${message.to}: ${message.subject}`,
    );
    await Promise.resolve();
  }
}
