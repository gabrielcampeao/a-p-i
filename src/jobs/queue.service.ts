import { Injectable, Logger, type OnApplicationShutdown, type OnModuleInit } from '@nestjs/common';
import { Queue, type JobsOptions } from 'bullmq';
import { RedisService } from '../common/redis/redis.service';
import { MetricsService } from '../metrics/metrics.service';
import {
  ALL_QUEUES,
  DEFAULT_JOB_OPTIONS,
  JobName,
  QueueName,
  type JobNameValue,
  type QueueNameValue,
} from './queue-names';

/**
 * The producer side of the queue system: one Queue per name, plus the repeatable
 * schedules the platform relies on.
 *
 * Kept separate from the workers so the API process can enqueue without also consuming -
 * that is what makes APP_ROLE=api / APP_ROLE=worker a real deployment split rather than
 * a flag that changes nothing.
 */
const READY_TIMEOUT_MS = 5_000;
const ENQUEUE_TIMEOUT_MS = 3_000;

function withTimeout<T>(work: Promise<T>, ms: number, message: string): Promise<T> {
  let timer: NodeJS.Timeout | undefined;
  const timeout = new Promise<never>((_, reject) => {
    timer = setTimeout(() => reject(new Error(message)), ms);
  });
  return Promise.race([work, timeout]).finally(() => clearTimeout(timer));
}

@Injectable()
export class QueueService implements OnModuleInit, OnApplicationShutdown {
  private readonly logger = new Logger(QueueService.name);
  private readonly queues = new Map<QueueNameValue, Queue>();

  constructor(
    private readonly redis: RedisService,
    private readonly metrics: MetricsService,
  ) {}

  async onModuleInit(): Promise<void> {
    for (const name of ALL_QUEUES) {
      this.queues.set(
        name,
        new Queue(name, {
          connection: this.redis.createProducerConnection(`queue:${name}`),
          defaultJobOptions: DEFAULT_JOB_OPTIONS,
        }),
      );
    }

    // Producer connections do not queue commands while offline, so wait for them here,
    // before traffic arrives - bounded, because a Redis that is down must not stop the
    // API from serving what only needs Postgres.
    try {
      await withTimeout(
        Promise.all([...this.queues.values()].map((queue) => queue.waitUntilReady())),
        READY_TIMEOUT_MS,
        'queues not ready',
      );
    } catch (error) {
      this.logger.error(
        `Queues unavailable at startup (${(error as Error).message}); enqueueing will fail until Redis returns`,
      );
    }
  }

  queue(name: QueueNameValue): Queue {
    const queue = this.queues.get(name);
    if (!queue) throw new Error(`Queue "${name}" has not been initialised`);
    return queue;
  }

  /**
   * Enqueues a job.
   *
   * `jobId` is how idempotency is achieved on the producer side: BullMQ refuses a second
   * job with an id that already exists, so an escalation scheduled twice for the same
   * incident and level results in exactly one job.
   */
  async enqueue<T extends object>(
    queueName: QueueNameValue,
    jobName: JobNameValue,
    data: T,
    options: JobsOptions = {},
  ): Promise<void> {
    // Bounded as well as fail-fast: a Redis that accepts the connection but never answers
    // must not hold a request open either.
    await withTimeout(
      this.queue(queueName).add(jobName, data, options),
      ENQUEUE_TIMEOUT_MS,
      `enqueue to "${queueName}" timed out`,
    );
  }

  /**
   * Installs the recurring schedules. Idempotent - BullMQ keys a repeatable job by its
   * name and pattern, so restarting the process does not multiply the schedule.
   */
  async registerRepeatableJobs(): Promise<void> {
    await this.enqueue(
      QueueName.OutboxRelay,
      JobName.RelayOutbox,
      {},
      {
        // Two seconds keeps webhook latency respectable without hammering Postgres. A
        // LISTEN/NOTIFY trigger would be tighter; polling is chosen for operational
        // simplicity and is documented in docs/ARCHITECTURE.md.
        repeat: { every: 2_000 },
        jobId: 'outbox-relay-tick',
        removeOnComplete: { count: 5 },
      },
    );

    await this.enqueue(
      QueueName.Maintenance,
      JobName.DetectStaleIncidents,
      {},
      { repeat: { every: 60_000 }, jobId: 'stale-incident-sweep', removeOnComplete: { count: 5 } },
    );

    await this.enqueue(
      QueueName.Maintenance,
      JobName.RemindPostmortem,
      {},
      {
        repeat: { every: 15 * 60_000 },
        jobId: 'postmortem-reminder-sweep',
        removeOnComplete: { count: 5 },
      },
    );

    await this.enqueue(
      QueueName.Maintenance,
      JobName.PurgeExpiredRecords,
      {},
      {
        repeat: { every: 60 * 60_000 },
        jobId: 'expired-record-purge',
        removeOnComplete: { count: 5 },
      },
    );

    this.logger.log('Repeatable jobs registered');
  }

  /**
   * Refreshes the queue-depth gauges. Called by the metrics collector rather than on
   * every scrape of every metric, because getJobCounts is a handful of Redis round trips
   * per queue.
   */
  async refreshDepthMetrics(): Promise<void> {
    for (const [name, queue] of this.queues) {
      try {
        const counts = await queue.getJobCounts('waiting', 'active', 'delayed', 'failed');
        for (const [state, count] of Object.entries(counts)) {
          this.metrics.queueDepth.set({ queue: name, state }, count);
        }
      } catch (error) {
        this.logger.warn(`Could not read job counts for "${name}": ${(error as Error).message}`);
      }
    }
  }

  async onApplicationShutdown(): Promise<void> {
    await Promise.allSettled(
      [...this.queues.values()].map((queue) =>
        withTimeout(queue.close(), READY_TIMEOUT_MS, 'queue close timed out'),
      ),
    );
    this.logger.log('Queues closed');
  }
}
