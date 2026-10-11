import { Injectable, Logger } from '@nestjs/common';
import { DeliveryStatus, type Prisma } from '@prisma/client';
import { randomUUID } from 'node:crypto';
import { PrismaService } from '../database/prisma.service';
import { AppConfigService } from '../config/app-config.service';
import { MetricsService } from '../metrics/metrics.service';
import { PinnedHttpClient } from '../common/http/pinned-http-client';
import { UnsafeUrlError } from '../common/http/url-safety';
import type { DomainEventType, WebhookEnvelope } from '../common/events/domain-events';
import { WebhooksService } from './webhooks.service';
import {
  EVENT_ID_HEADER,
  EVENT_TYPE_HEADER,
  SIGNATURE_HEADER,
  TIMESTAMP_HEADER,
  signPayload,
} from './webhook-signature';
import type { JobsOptions } from 'bullmq';
import { jobId } from '../jobs/job-id';
import { JobName, QueueName, type JobNameValue, type QueueNameValue } from '../jobs/queue-names';

export interface DeliverWebhookJobData {
  deliveryId: string;
  /**
   * Carried so a dead-lettered delivery is attributed to its tenant. Without it the DLQ
   * record had no organization, and /v1/jobs/failed - the replay path the docs point
   * operators to - could never show it.
   */
  organizationId: string;
}

/**
 * The one way a delivery job is built, whichever code path enqueues it.
 *
 * The id is deterministic per delivery, so the relay, the "send test" endpoint and the
 * maintenance re-queue cannot put two live jobs on the queue for the same delivery.
 */
export function deliveryJob(
  delivery: { id: string; organizationId: string },
  maxAttempts: number,
): [QueueNameValue, JobNameValue, DeliverWebhookJobData, JobsOptions] {
  return [
    QueueName.WebhookDelivery,
    JobName.DeliverWebhook,
    { deliveryId: delivery.id, organizationId: delivery.organizationId },
    { jobId: jobId('deliver', delivery.id), attempts: maxAttempts },
  ];
}

/**
 * Outbound delivery.
 *
 * Every attempt for a given (endpoint, event) writes to the same WebhookDelivery row,
 * whose unique constraint is what makes the job idempotent: BullMQ guarantees
 * at-least-once, so the same job genuinely does run twice sometimes, and without a
 * single row to converge on that would mean two POSTs to the customer.
 */
@Injectable()
export class WebhookDispatcher {
  private readonly logger = new Logger(WebhookDispatcher.name);

  constructor(
    private readonly prisma: PrismaService,
    private readonly webhooks: WebhooksService,
    private readonly http: PinnedHttpClient,
    private readonly config: AppConfigService,
    private readonly metrics: MetricsService,
  ) {}

  /**
   * Creates one delivery row per subscribed endpoint. Returns the ids to enqueue.
   *
   * skipDuplicates means a relayed event that was already fanned out - because the relay
   * crashed between enqueueing and marking the outbox row published - does not duplicate
   * the deliveries.
   */
  async fanOut(event: {
    id: string;
    organizationId: string;
    eventType: DomainEventType;
    payload: Record<string, unknown>;
    occurredAt: Date;
  }): Promise<string[]> {
    const subscribers = await this.webhooks.subscribersFor(event.organizationId, event.eventType);
    if (subscribers.length === 0) return [];

    const envelope: WebhookEnvelope = {
      id: event.id,
      type: event.eventType,
      createdAt: event.occurredAt.toISOString(),
      organizationId: event.organizationId,
      data: event.payload,
    };

    await this.prisma.webhookDelivery.createMany({
      data: subscribers.map((subscriber) => ({
        organizationId: event.organizationId,
        webhookId: subscriber.id,
        eventId: event.id,
        eventType: event.eventType,
        payload: envelope as unknown as Prisma.InputJsonValue,
      })),
      skipDuplicates: true,
    });

    const deliveries = await this.prisma.webhookDelivery.findMany({
      where: { eventId: event.id, status: { in: [DeliveryStatus.PENDING, DeliveryStatus.FAILED] } },
      select: { id: true },
    });

    return deliveries.map((delivery) => delivery.id);
  }

  /**
   * Performs one attempt.
   *
   * Throws on a retryable failure so BullMQ applies its backoff; returns normally when
   * the outcome is final, whether that is success or a 4xx the endpoint will never
   * accept.
   */
  async deliver(deliveryId: string, options: { finalAttempt?: boolean } = {}): Promise<void> {
    const delivery = await this.prisma.webhookDelivery.findUnique({
      where: { id: deliveryId },
      include: { webhook: { select: { id: true, url: true, status: true } } },
    });

    if (!delivery) return;
    if (delivery.status === DeliveryStatus.DELIVERED) return;
    if (delivery.webhook.status !== 'ACTIVE') {
      await this.finalise(deliveryId, DeliveryStatus.FAILED, {
        error: 'Endpoint is not active',
      });
      return;
    }

    // Claim the delivery before sending. The status read above is only a fast path: two
    // runs of the same delivery - a stalled job BullMQ re-ran, or a dead letter replayed
    // while the original was still going - both passed it and both sent. The conditional
    // update lets exactly one proceed. A DELIVERING row older than the lease belongs to a
    // worker that died mid-send and may be taken over.
    const attempt = delivery.attempt + 1;
    const leaseMs = Math.max(this.config.webhookTimeoutMs * 3, 60_000);
    const claimed = await this.prisma.webhookDelivery.updateMany({
      where: {
        id: deliveryId,
        OR: [
          { status: { in: [DeliveryStatus.PENDING, DeliveryStatus.FAILED] } },
          {
            status: DeliveryStatus.DELIVERING,
            updatedAt: { lt: new Date(Date.now() - leaseMs) },
          },
        ],
      },
      data: { status: DeliveryStatus.DELIVERING, attempt },
    });
    if (claimed.count === 0) {
      this.logger.debug(`Delivery ${deliveryId} is already being delivered or has been`);
      return;
    }

    const body = JSON.stringify(delivery.payload);
    const timestamp = Math.floor(Date.now() / 1000);

    try {
      // Inside the try: once the row is claimed, every failure - including a secret that
      // cannot be decrypted - has to go through the attempt bookkeeping below, or the row
      // stays DELIVERING and each retry finds it claimed and quietly gives up.
      const secret = await this.webhooks.revealSecret(delivery.webhook.id);
      const signature = signPayload({
        timestamp,
        eventId: delivery.eventId,
        body,
        secret,
      });

      const response = await this.http.send({
        url: delivery.webhook.url,
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'user-agent': 'SentinelOps-Webhooks/1.0',
          [SIGNATURE_HEADER]: signature,
          [TIMESTAMP_HEADER]: String(timestamp),
          [EVENT_ID_HEADER]: delivery.eventId,
          [EVENT_TYPE_HEADER]: delivery.eventType,
          // A delivery id in the body would change the signed payload per attempt; as a
          // header it lets a receiver correlate retries without affecting verification.
          'x-sentinelops-delivery-id': delivery.id,
          'x-sentinelops-attempt': String(attempt),
        },
        body,
        timeoutMs: this.config.webhookTimeoutMs,
      });

      this.metrics.webhookDuration.observe(response.durationMs / 1000);

      if (response.status >= 200 && response.status < 300) {
        await this.finalise(deliveryId, DeliveryStatus.DELIVERED, {
          responseStatus: response.status,
          durationMs: response.durationMs,
        });
        await this.webhooks.recordSuccess(delivery.webhook.id);
        this.metrics.webhookDeliveries.inc({ outcome: 'delivered' });
        return;
      }

      await this.webhooks.recordFailure(delivery.webhook.id);

      // 4xx means the endpoint understood us and refused. Retrying an unauthorised or
      // malformed-for-them payload just wastes attempts on both sides; 408 and 429 are
      // the exceptions, since both explicitly invite a retry.
      const retryable =
        response.status >= 500 || response.status === 408 || response.status === 429;

      if (!retryable) {
        await this.finalise(deliveryId, DeliveryStatus.FAILED, {
          responseStatus: response.status,
          durationMs: response.durationMs,
          error: `Endpoint returned ${response.status}`,
        });
        this.metrics.webhookDeliveries.inc({ outcome: 'rejected' });
        return;
      }

      this.metrics.webhookDeliveries.inc({ outcome: 'retry' });
      await this.recordAttemptError(
        deliveryId,
        `Endpoint returned ${response.status}`,
        options.finalAttempt === true,
        response.status,
      );
      throw new Error(`Webhook endpoint returned ${response.status}`);
    } catch (error) {
      if (error instanceof UnsafeUrlError) {
        // The endpoint's DNS now points somewhere it must not. Never retried: retrying
        // is exactly what an attacker rotating DNS records is hoping for.
        await this.finalise(deliveryId, DeliveryStatus.FAILED, {
          error: `Blocked target: ${error.reason}`,
        });
        this.metrics.webhookDeliveries.inc({ outcome: 'blocked' });
        return;
      }

      const message = error instanceof Error ? error.message : String(error);
      if (!message.startsWith('Webhook endpoint returned')) {
        // Transport failure - timeout, connection refused, TLS error.
        await this.webhooks.recordFailure(delivery.webhook.id);
        await this.recordAttemptError(deliveryId, message, options.finalAttempt === true);
        this.metrics.webhookDeliveries.inc({ outcome: 'error' });
      }
      throw error;
    }
  }

  private async finalise(
    deliveryId: string,
    status: DeliveryStatus,
    details: { responseStatus?: number; durationMs?: number; error?: string },
  ): Promise<void> {
    await this.prisma.webhookDelivery.update({
      where: { id: deliveryId },
      data: {
        status,
        responseStatus: details.responseStatus ?? null,
        durationMs: details.durationMs ?? null,
        error: details.error?.slice(0, 1000) ?? null,
        deliveredAt: status === DeliveryStatus.DELIVERED ? new Date() : null,
      },
    });
  }

  /**
   * Records a retryable failure. On the last attempt the delivery is final: it used to be
   * left PENDING, which the maintenance sweep reads as "lost between commit and enqueue"
   * and re-queued with a fresh attempt budget - so an exhausted delivery was retried
   * forever.
   */
  private async recordAttemptError(
    deliveryId: string,
    error: string,
    finalAttempt: boolean,
    responseStatus?: number,
  ): Promise<void> {
    await this.prisma.webhookDelivery.update({
      where: { id: deliveryId },
      data: {
        status: finalAttempt ? DeliveryStatus.FAILED : DeliveryStatus.PENDING,
        error: (finalAttempt ? `Retries exhausted: ${error}` : error).slice(0, 1000),
        responseStatus: responseStatus ?? null,
      },
    });
  }

  /** Lets an operator confirm an endpoint works before an incident depends on it. */
  async sendTestEvent(
    organizationId: string,
    webhookId: string,
  ): Promise<{ deliveryId: string; organizationId: string }> {
    const webhook = await this.webhooks.findById(organizationId, webhookId);
    const eventId = randomUUID();

    const envelope: WebhookEnvelope = {
      id: eventId,
      type: 'incident.created',
      createdAt: new Date().toISOString(),
      organizationId,
      data: { test: true, message: 'This is a SentinelOps test delivery', webhookId: webhook.id },
    };

    const delivery = await this.prisma.webhookDelivery.create({
      data: {
        organizationId,
        webhookId,
        eventId,
        eventType: 'incident.created',
        payload: envelope as unknown as Prisma.InputJsonValue,
      },
      select: { id: true },
    });

    return { deliveryId: delivery.id, organizationId };
  }
}
