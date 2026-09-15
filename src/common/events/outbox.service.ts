import { Injectable } from '@nestjs/common';
import type { Prisma } from '@prisma/client';
import { PrismaService } from '../../database/prisma.service';
import type { DomainEventType } from './domain-events';

export interface OutboxRecord {
  organizationId: string;
  eventType: DomainEventType;
  aggregateType: 'incident' | 'alert' | 'postmortem';
  aggregateId: string;
  payload: Record<string, unknown>;
}

/**
 * Transactional outbox.
 *
 * Enqueueing a webhook job directly from a service method looks simpler and is subtly
 * wrong in both directions: enqueue before commit and a rolled-back transaction still
 * notifies the customer about an incident that does not exist; enqueue after commit and
 * a crash in between loses the notification silently.
 *
 * Writing the event to Postgres inside the same transaction as the state change makes
 * the two atomic. A relay worker then moves committed rows onto the queue, which gives
 * at-least-once delivery - and is why every consumer downstream is written to be
 * idempotent.
 */
@Injectable()
export class OutboxService {
  constructor(private readonly prisma: PrismaService) {}

  /**
   * Must be called with the transaction client, never with the ambient PrismaService -
   * that is the entire point of the pattern.
   */
  record(tx: Prisma.TransactionClient, event: OutboxRecord): Promise<{ id: string }> {
    return tx.outboxEvent.create({
      data: {
        organizationId: event.organizationId,
        eventType: event.eventType,
        aggregateType: event.aggregateType,
        aggregateId: event.aggregateId,
        payload: event.payload as Prisma.InputJsonValue,
      },
      select: { id: true },
    });
  }

  /**
   * Claims a batch of unpublished events for the relay.
   *
   * FOR UPDATE SKIP LOCKED is what allows several relay instances to run at once: each
   * one takes rows nobody else holds instead of queueing behind a peer. Ordering by
   * occurred_at keeps per-aggregate event order intact in the common single-relay case.
   */
  async claimUnpublished(
    tx: Prisma.TransactionClient,
    batchSize: number,
  ): Promise<
    Array<{
      id: string;
      organizationId: string;
      eventType: string;
      aggregateType: string;
      aggregateId: string;
      payload: unknown;
      occurredAt: Date;
    }>
  > {
    // Must run inside a transaction: the row locks are released at COMMIT, and it is
    // that window which keeps two relays from claiming the same event.
    return tx.$queryRaw`
      SELECT id, organization_id AS "organizationId", event_type AS "eventType",
             aggregate_type AS "aggregateType", aggregate_id AS "aggregateId",
             payload, occurred_at AS "occurredAt"
        FROM outbox_events
       WHERE published_at IS NULL
         AND attempts < 10
       ORDER BY occurred_at ASC
       LIMIT ${batchSize}
         FOR UPDATE SKIP LOCKED
    `;
  }

  async markPublished(ids: string[]): Promise<void> {
    if (ids.length === 0) return;
    await this.prisma.outboxEvent.updateMany({
      where: { id: { in: ids } },
      data: { publishedAt: new Date() },
    });
  }

  /**
   * Must be given the transaction that claimed the row. The claim holds a FOR UPDATE lock
   * on it until commit, so an update through any other connection waits on that lock -
   * inside the very transaction it is waiting for. This used to use the shared client and
   * stalled the whole batch until the interactive-transaction timeout rolled it back.
   */
  async markFailed(tx: Prisma.TransactionClient, id: string, error: string): Promise<void> {
    await tx.outboxEvent.update({
      where: { id },
      data: { attempts: { increment: 1 }, lastError: error.slice(0, 1000) },
    });
  }
}
