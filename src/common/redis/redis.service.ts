import { Injectable, Logger, type OnApplicationShutdown, type OnModuleInit } from '@nestjs/common';
import { Redis, type RedisOptions } from 'ioredis';
import { AppConfigService } from '../../config/app-config.service';

/** How long startup waits for Redis before continuing in a degraded state. */
const READY_TIMEOUT_MS = 5_000;

/**
 * Owns every Redis connection in the process.
 *
 * BullMQ insists on its own connections with blocking commands enabled, and sharing a
 * client between a blocking consumer and ordinary command traffic deadlocks the
 * ordinary traffic. So there is one command client plus one connection per queue or
 * worker, all shut down together.
 */
@Injectable()
export class RedisService implements OnModuleInit, OnApplicationShutdown {
  private readonly logger = new Logger(RedisService.name);
  private readonly connections: Redis[] = [];
  private commandClient?: Redis;

  constructor(private readonly config: AppConfigService) {}

  /**
   * Opens the command client at startup and waits for it to be ready.
   *
   * The client runs with enableOfflineQueue=false so that a request fails fast instead
   * of hanging on a Redis that is not coming back. The cost of that setting is that a
   * command sent before the connection is established is rejected outright - and the
   * client used to be created lazily on first use, so the first rate-limit check after
   * every restart failed (and therefore failed open) and the first readiness probe
   * reported Redis as down. Connecting here, before the HTTP server accepts traffic,
   * removes that window.
   *
   * A Redis that is down at boot does not stop the process: readiness reports it, the
   * rate limiter fails open loudly, and ioredis keeps reconnecting.
   */
  async onModuleInit(): Promise<void> {
    const client = this.client;
    if (client.status === 'ready') return;

    try {
      await new Promise<void>((resolve, reject) => {
        const timer = setTimeout(
          () => reject(new Error(`not ready after ${READY_TIMEOUT_MS}ms`)),
          READY_TIMEOUT_MS,
        );
        client.once('ready', () => {
          clearTimeout(timer);
          resolve();
        });
      });
      this.logger.log('Connected to Redis');
    } catch (error) {
      this.logger.error(
        `Redis unavailable at startup (${(error as Error).message}); continuing degraded`,
      );
    }
  }

  /** General-purpose client for rate limiting, locks and caching. */
  get client(): Redis {
    this.commandClient ??= this.createConnection('commands');
    return this.commandClient;
  }

  /**
   * A dedicated connection for a BullMQ worker. maxRetriesPerRequest must be null or
   * BullMQ refuses to start: its blocking reads legitimately outlive any retry budget, and
   * the offline queue lets the worker ride out a reconnect.
   */
  createWorkerConnection(label: string): Redis {
    return this.createConnection(label, {
      maxRetriesPerRequest: null,
      enableReadyCheck: false,
      enableOfflineQueue: true,
    });
  }

  /**
   * A dedicated connection for a BullMQ producer (a Queue).
   *
   * Producers used the worker settings, so while Redis was unreachable every add() sat in
   * the offline queue with unlimited retries - and so did the HTTP request that called it,
   * indefinitely. A producer runs on the request path and has to fail fast instead; the
   * callers decide what a failed enqueue means.
   */
  createProducerConnection(label: string): Redis {
    return this.createConnection(label, {
      maxRetriesPerRequest: 1,
      enableOfflineQueue: false,
    });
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

  /**
   * Closed in the last shutdown phase, not in onModuleDestroy.
   *
   * Nest closes an application in the order onModuleDestroy -> beforeApplicationShutdown
   * -> HTTP server close -> onApplicationShutdown. Quitting connections in the first
   * phase meant in-flight requests and draining workers lost Redis while still running.
   * Workers drain in beforeApplicationShutdown; only after that, and after the HTTP
   * server has stopped, do the connections go.
   */
  async onApplicationShutdown(): Promise<void> {
    await Promise.allSettled(
      this.connections.map((connection) => {
        if (connection.status === 'end') return Promise.resolve();
        // QUIT is a command: on a connection that never became ready it waits for a reply
        // that will not come. Such a connection has nothing to flush, so drop it.
        if (connection.status !== 'ready') {
          connection.disconnect();
          return Promise.resolve();
        }
        return connection.quit();
      }),
    );
    this.logger.log('Redis connections closed');
  }
}
