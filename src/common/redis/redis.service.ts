import { Injectable, Logger, type OnModuleDestroy } from '@nestjs/common';
import { Redis, type RedisOptions } from 'ioredis';
import { AppConfigService } from '../../config/app-config.service';

/**
 * Owns every Redis connection in the process.
 *
 * BullMQ insists on its own connections with blocking commands enabled, and sharing a
 * client between a blocking consumer and ordinary command traffic deadlocks the
 * ordinary traffic. So there are three pools, created lazily and shut down together.
 */
@Injectable()
export class RedisService implements OnModuleDestroy {
  private readonly logger = new Logger(RedisService.name);
  private readonly connections: Redis[] = [];
  private commandClient?: Redis;

  constructor(private readonly config: AppConfigService) {}

  /** General-purpose client for rate limiting, locks and caching. */
  get client(): Redis {
    this.commandClient ??= this.createConnection('commands');
    return this.commandClient;
  }

  /**
   * A dedicated connection for BullMQ. maxRetriesPerRequest must be null or BullMQ
   * refuses to start: its blocking reads legitimately outlive the default retry budget.
   */
  createQueueConnection(label: string): Redis {
    return this.createConnection(label, { maxRetriesPerRequest: null, enableReadyCheck: false });
  }

  private createConnection(label: string, overrides: RedisOptions = {}): Redis {
    const connection = new Redis(this.config.redisUrl, {
      lazyConnect: false,
      // Fail fast rather than queueing commands against a Redis that may never return;
      // a request should surface "degraded" instead of hanging until the client gives up.
      enableOfflineQueue: false,
      maxRetriesPerRequest: 2,
      connectTimeout: 5_000,
      retryStrategy: (attempt) => Math.min(attempt * 200, 3_000),
      ...overrides,
    });

    connection.on('error', (error: unknown) => {
      const message = error instanceof Error ? error.message : String(error);
      // ioredis emits on every reconnect attempt; logging at warn keeps a flapping
      // Redis from burying real errors, while still leaving a trail.
      this.logger.warn(`Redis connection "${label}" error: ${message}`);
    });

    this.connections.push(connection);
    return connection;
  }

  async ping(): Promise<void> {
    const reply: string = await this.client.ping();
    if (reply !== 'PONG') throw new Error(`Unexpected Redis PING reply: ${reply}`);
  }

  async onModuleDestroy(): Promise<void> {
    await Promise.allSettled(this.connections.map((connection) => connection.quit()));
    this.logger.log('Redis connections closed');
  }
}
