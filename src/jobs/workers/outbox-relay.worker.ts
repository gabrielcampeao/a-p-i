import { Injectable } from '@nestjs/common';
import type { Job } from 'bullmq';
import { PrismaService } from '../../database/prisma.service';
import { AppConfigService } from '../../config/app-config.service';
import { RedisService } from '../../common/redis/redis.service';
import { MetricsService } from '../../metrics/metrics.service';
import { OutboxService } from '../../common/events/outbox.service';
import type { DomainEventType } from '../../common/events/domain-events';
import { WebhookDispatcher } from '../../webhooks/webhook-dispatcher.service';
import { DeadLetterService } from '../dead-letter.service';
import { JobName, QueueName } from '../queue-names';
import { QueueService } from '../queue.service';
import { BaseWorker } from './worker-host';

const BATCH_SIZE = 100;

/**
 * Moves committed domain events from the outbox onto the delivery queue.
 *
 * This is the bridge between "the database says it happened" and "the outside world has
 * been told". Running on a short repeat rather than on a LISTEN/NOTIFY trigger is a
 * deliberate trade: polling every couple of seconds costs one cheap indexed query and
 * cannot silently stop working the way a dropped notification listener can.
 *
 * The claim uses FOR UPDATE SKIP LOCKED inside a transaction, so running several relay
 * instances is safe - they take disjoint batches rather than fighting over one.
 */
@Injectable()
export class OutboxRelayWorker extends BaseWorker {
  constructor(
    redis: RedisService,
    metrics: MetricsService,
    deadLetters: DeadLetterService,
    private readonly prisma: PrismaService,
    private readonly outbox: OutboxService,
    private readonly dispatcher: WebhookDispatcher,
    private readonly queues: QueueService,
    private readonly config: AppConfigService,
  ) {
    // Concurrency 1: the relay is a sequencer. Several copies of it inside one process
    // would only increase contention on the same rows.
    super(QueueName.OutboxRelay, redis, metrics, deadLetters, 1);
  }

  protected async process(_job: Job): Promise<void> {
    const deliveryIds = await this.prisma.$transaction(async (tx) => {
      const events = await this.outbox.claimUnpublished(tx, BATCH_SIZE);
      if (events.length === 0) return [];

      const queued: string[] = [];
      const published: string[] = [];

      for (const event of events) {
        try {
          const ids = await this.dispatcher.fanOut({
            id: event.id,
            organizationId: event.organizationId,
            eventType: event.eventType as DomainEventType,
            payload: (event.payload ?? {}) as Record<string, unknown>,
            occurredAt: event.occurredAt,
          });
          queued.push(...ids);
          published.push(event.id);
        } catch (error) {
          // One malformed event must not stall the whole outbox behind it. The attempt
          // counter eventually takes it out of the claim query.
          this.logger.error(
            `Failed to fan out outbox event ${event.id}: ${(error as Error).message}`,
          );
          await this.outbox.markFailed(event.id, (error as Error).message);
        }
      }

      // Marked published inside the same transaction that claimed them, so a crash here
      // rolls the claim back and the events are simply picked up again.
      await tx.outboxEvent.updateMany({
        where: { id: { in: published } },
        data: { publishedAt: new Date() },
      });

      return queued;
    });

    // Enqueued after the transaction commits. At-least-once by construction: a crash
    // between commit and enqueue leaves PENDING delivery rows, which the maintenance
    // sweep re-queues.
    for (const deliveryId of deliveryIds) {
      await this.queues.enqueue(
        QueueName.WebhookDelivery,
        JobName.DeliverWebhook,
        { deliveryId },
        // The attempt budget is configurable because how long to keep retrying a dead
        // endpoint is an operational judgement, not a constant.
        { jobId: `deliver:${deliveryId}`, attempts: this.config.webhookMaxAttempts },
      );
    }

    if (deliveryIds.length > 0) {
      this.logger.debug(`Relayed ${deliveryIds.length} webhook deliveries`);
    }
  }
}
