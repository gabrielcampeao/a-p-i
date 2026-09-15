import { Injectable, Logger } from '@nestjs/common';
import { FailedJobStatus, type Prisma } from '@prisma/client';
import type { Job } from 'bullmq';
import { PrismaService } from '../database/prisma.service';
import { MetricsService } from '../metrics/metrics.service';
import { ConflictError, ErrorCode, NotFoundError } from '../common/errors/app-error';
import { cursorFilter, decodeCursor, toPage, type Page } from '../common/pagination/cursor';
import { QueueService } from './queue.service';
import type { JobNameValue, QueueNameValue } from './queue-names';
import { jobId } from './job-id';

/**
 * Keys whose values never belong in a dead-letter record. A DLQ is read by operators
 * during an incident, often pasted into a chat channel, so anything sensitive that rides
 * along on a job payload must not survive the trip.
 */
const SENSITIVE_KEYS = new Set([
  'password',
  'passwordhash',
  'token',
  'accesstoken',
  'refreshtoken',
  'secret',
  'secretcipher',
  'apikey',
  'keyhash',
  'signature',
  'authorization',
]);

/**
 * Recursively redacts a job payload. Depth-limited, because a deeply nested or cyclic
 * payload must not be able to stall the failure handler.
 */
export function redactJobPayload(value: unknown, depth = 0): unknown {
  if (depth > 5) return '[truncated]';
  if (value === null || typeof value !== 'object') return value;
  if (Array.isArray(value))
    return value.slice(0, 50).map((item) => redactJobPayload(item, depth + 1));

  const output: Record<string, unknown> = {};
  for (const [key, entry] of Object.entries(value as Record<string, unknown>)) {
    output[key] = SENSITIVE_KEYS.has(key.toLowerCase())
      ? '[redacted]'
      : redactJobPayload(entry, depth + 1);
  }
  return output;
}

/**
 * Dead-letter store.
 *
 * BullMQ keeps failed jobs in Redis, which is fine for a quick look and wrong as a system
 * of record: it is memory-bound, it is trimmed, and it is the first thing to be flushed
 * when someone is trying to fix an outage. Jobs that exhaust their retries are therefore
 * copied into Postgres, where they are queryable, durable, and attributable to a tenant.
 */
@Injectable()
export class DeadLetterService {
  private readonly logger = new Logger(DeadLetterService.name);

  constructor(
    private readonly prisma: PrismaService,
    private readonly queues: QueueService,
    private readonly metrics: MetricsService,
  ) {}

  async record(queue: QueueNameValue, job: Job, error: Error): Promise<void> {
    const data = job.data as { organizationId?: string };

    try {
      await this.prisma.failedJob.upsert({
        // (queue, jobId) is unique, so a second failure notification for the same job
        // updates the record rather than creating a duplicate.
        where: { queue_jobId: { queue, jobId: String(job.id) } },
        create: {
          queue,
          jobId: String(job.id),
          jobName: job.name,
          organizationId: data.organizationId ?? null,
          attemptsMade: job.attemptsMade,
          failedReason: error.message.slice(0, 2_000),
          stacktrace: error.stack?.slice(0, 8_000) ?? null,
          payload: redactJobPayload(job.data) as Prisma.InputJsonValue,
        },
        update: {
          attemptsMade: job.attemptsMade,
          failedReason: error.message.slice(0, 2_000),
          stacktrace: error.stack?.slice(0, 8_000) ?? null,
          status: FailedJobStatus.FAILED,
          failedAt: new Date(),
        },
      });

      this.metrics.deadLetterJobs.inc({ queue, job: job.name });
      this.logger.error(`Job ${job.name} (${String(job.id)}) dead-lettered: ${error.message}`);
    } catch (writeError) {
      // If even this fails there is nothing left to do but shout: swallowing it would
      // lose the only remaining record of the failure.
      this.logger.error(
        `Failed to dead-letter job ${String(job.id)} from ${queue}`,
        writeError instanceof Error ? writeError.stack : String(writeError),
      );
    }
  }

  async list(query: {
    organizationId: string;
    status?: FailedJobStatus;
    queue?: string;
    cursor?: string;
    limit: number;
    order: 'asc' | 'desc';
  }): Promise<Page<{ createdAt: Date; id: string }>> {
    const where: Prisma.FailedJobWhereInput = {
      // Jobs with no tenant (maintenance sweeps, the outbox relay) are platform-level and
      // are not exposed through a tenant-scoped API.
      organizationId: query.organizationId,
      ...(query.status ? { status: query.status } : {}),
      ...(query.queue ? { queue: query.queue } : {}),
      ...(query.cursor ? cursorFilter(decodeCursor(query.cursor), query.order) : {}),
    };

    const rows = await this.prisma.failedJob.findMany({
      where,
      orderBy: [{ failedAt: query.order }, { id: query.order }],
      take: query.limit + 1,
    });

    // failedAt is this table's ordering column; the cursor helper works on createdAt.
    return toPage(
      rows.map((row) => ({ ...row, createdAt: row.failedAt })),
      query.limit,
    );
  }

  async findById(organizationId: string, id: string) {
    const job = await this.prisma.failedJob.findFirst({ where: { id, organizationId } });
    if (!job) throw new NotFoundError('Failed job');
    return job;
  }

  /**
   * Re-enqueues a dead-lettered job.
   *
   * The stored payload is the redacted copy, which is intentional: a job whose payload
   * carried a secret cannot be replayed blindly, and that is the right default. Jobs in
   * this system carry identifiers rather than secrets, so replay works.
   */
  async retry(organizationId: string, id: string, retriedById: string): Promise<void> {
    const record = await this.findById(organizationId, id);

    // Claim first, enqueue second. Checking the status and then updating it let two
    // concurrent retries - or a retry of a job already retried or discarded - each put
    // another copy of the job on the queue.
    const claimed = await this.prisma.failedJob.updateMany({
      where: { id: record.id, organizationId, status: FailedJobStatus.FAILED },
      data: { status: FailedJobStatus.RETRIED, retriedAt: new Date(), retriedById },
    });
    if (claimed.count === 0) {
      throw new ConflictError(
        ErrorCode.RESOURCE_CONFLICT,
        'This failed job has already been retried or discarded',
      );
    }

    try {
      await this.queues.enqueue(
        record.queue as QueueNameValue,
        record.jobName as JobNameValue,
        record.payload as object,
        // A fresh id: reusing the original would be rejected as a duplicate by BullMQ.
        { jobId: jobId('retry', record.id, Date.now()) },
      );
    } catch (error) {
      // Nothing was queued, so the record must go back to being retryable.
      await this.prisma.failedJob.updateMany({
        where: { id: record.id, status: FailedJobStatus.RETRIED },
        data: { status: FailedJobStatus.FAILED, retriedAt: null, retriedById: null },
      });
      throw error;
    }
  }

  async discard(organizationId: string, id: string): Promise<void> {
    const record = await this.findById(organizationId, id);
    if (record.status === FailedJobStatus.DISCARDED) return;

    const claimed = await this.prisma.failedJob.updateMany({
      where: { id, organizationId, status: FailedJobStatus.FAILED },
      data: { status: FailedJobStatus.DISCARDED },
    });
    if (claimed.count === 0) {
      throw new ConflictError(
        ErrorCode.RESOURCE_CONFLICT,
        'This failed job has already been retried',
      );
    }
  }
}
