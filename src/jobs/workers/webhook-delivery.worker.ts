import { Injectable } from '@nestjs/common';
import type { Job } from 'bullmq';
import { RedisService } from '../../common/redis/redis.service';
import { MetricsService } from '../../metrics/metrics.service';
import {
  WebhookDispatcher,
  type DeliverWebhookJobData,
} from '../../webhooks/webhook-dispatcher.service';
import { DeadLetterService } from '../dead-letter.service';
import { QueueName } from '../queue-names';
import { BaseWorker } from './worker-host';

/**
 * Delivers queued webhook payloads.
 *
 * Concurrency is high because the work is almost entirely waiting on someone else's
 * server, and it is on its own queue so one customer's five-second timeouts cannot
 * starve everyone else's deliveries.
 *
 * Retries are BullMQ's exponential backoff; the dispatcher decides what is worth
 * retrying at all. After the last attempt the job is dead-lettered by BaseWorker, and an
 * operator can inspect or replay it through /v1/jobs/failed.
 */
@Injectable()
export class WebhookDeliveryWorker extends BaseWorker {
  constructor(
    redis: RedisService,
    metrics: MetricsService,
    deadLetters: DeadLetterService,
    private readonly dispatcher: WebhookDispatcher,
  ) {
    super(QueueName.WebhookDelivery, redis, metrics, deadLetters, 20);
  }

  protected async process(job: Job): Promise<void> {
    const { deliveryId } = job.data as DeliverWebhookJobData;
    const finalAttempt = job.attemptsMade + 1 >= (job.opts.attempts ?? 1);
    await this.dispatcher.deliver(deliveryId, { finalAttempt });
  }
}
