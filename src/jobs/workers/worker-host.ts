import { Logger, type BeforeApplicationShutdown, type OnModuleInit } from '@nestjs/common';
import { Worker, type Job, type Processor } from 'bullmq';
import type { RedisService } from '../../common/redis/redis.service';
import type { MetricsService } from '../../metrics/metrics.service';
import { RequestContextStore } from '../../common/context/request-context';
import type { DeadLetterService } from '../dead-letter.service';
import type { QueueNameValue } from '../queue-names';

/**
 * Shared behaviour for every worker: metrics, structured logging, a request id so job
 * logs can be correlated the same way HTTP logs are, dead-lettering on final failure,
 * and a graceful close that lets in-flight jobs finish.
 *
 * Subclasses implement `process` and nothing else. The alternative - each worker wiring
 * its own event handlers - is how one queue quietly ends up without dead-lettering.
 */
export abstract class BaseWorker implements OnModuleInit, BeforeApplicationShutdown {
  protected readonly logger: Logger;
  private worker?: Worker;

  protected constructor(
    protected readonly queueName: QueueNameValue,
    private readonly redis: RedisService,
    protected readonly metrics: MetricsService,
    private readonly deadLetters: DeadLetterService,
    private readonly concurrency = 5,
  ) {
    this.logger = new Logger(`${queueName}-worker`);
  }

  protected abstract process(job: Job): Promise<void>;

  onModuleInit(): void {
    const processor: Processor = async (job) => {
      const startedAt = process.hrtime.bigint();

      // Jobs get a request id derived from the job id, so a webhook delivery can be
      // traced from the HTTP request that caused it through to the outbound call.
      await RequestContextStore.run(
        {
          requestId: `job-${String(job.id)}`,
          organizationId: (job.data as { organizationId?: string }).organizationId,
        },
        async () => {
          try {
            await this.process(job);
            this.metrics.jobsProcessed.inc({
              queue: this.queueName,
              job: job.name,
              outcome: 'success',
            });
          } catch (error) {
            this.metrics.jobsProcessed.inc({
              queue: this.queueName,
              job: job.name,
              outcome: 'failure',
            });
            throw error;
          } finally {
            this.metrics.jobDuration.observe(
              { queue: this.queueName, job: job.name },
              Number(process.hrtime.bigint() - startedAt) / 1e9,
            );
          }
        },
      );
    };

    this.worker = new Worker(this.queueName, processor, {
      connection: this.redis.createWorkerConnection(`worker:${this.queueName}`),
      concurrency: this.concurrency,
    });

    this.worker.on('failed', (job, error) => {
      if (!job) return;

      const attemptsAllowed = job.opts.attempts ?? 1;
      if (job.attemptsMade >= attemptsAllowed) {
        // Retries are exhausted. Record it durably rather than letting it age out of Redis.
        void this.deadLetters.record(this.queueName, job, error);
        return;
      }

      this.logger.warn(
        `Job ${job.name} (${String(job.id)}) failed on attempt ${job.attemptsMade}/${attemptsAllowed}: ${error.message}`,
      );
    });

    this.worker.on('error', (error) => {
      // Worker-level errors are connection problems, not job failures.
      this.logger.error(`Worker error on ${this.queueName}: ${error.message}`);
    });

    this.logger.log(`Worker started with concurrency ${this.concurrency}`);
  }

  async beforeApplicationShutdown(): Promise<void> {
    // close() waits for active jobs to finish before returning, which is what makes a
    // rolling deploy safe: no job is abandoned half-done. It runs in this phase, before
    // any onApplicationShutdown hook, because the jobs still need Postgres, Redis and the
    // queues - all of which close in onApplicationShutdown.
    await this.worker?.close();
    this.logger.log('Worker stopped');
  }
}
