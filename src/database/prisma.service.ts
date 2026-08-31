import { Injectable, Logger, type OnApplicationShutdown, type OnModuleInit } from '@nestjs/common';
import { PrismaPg } from '@prisma/adapter-pg';
import { PrismaClient } from '@prisma/client';
import { AppConfigService } from '../config/app-config.service';

/**
 * Prisma 7 talks to Postgres through an explicit driver adapter, which means the
 * connection pool is ours to size and inspect rather than a black box inside the query
 * engine.
 */
@Injectable()
export class PrismaService extends PrismaClient implements OnModuleInit, OnApplicationShutdown {
  private readonly logger = new Logger(PrismaService.name);

  constructor(config: AppConfigService) {
    const adapter = new PrismaPg({
      connectionString: config.databaseUrl,
      // Kept modest on purpose: the API is I/O bound and Postgres handles far fewer
      // concurrent connections well than people assume. Raise it with evidence.
      max: config.isTest ? 5 : 15,
      idleTimeoutMillis: 30_000,
      connectionTimeoutMillis: 5_000,
      // Nothing in this application legitimately runs for more than a few seconds inside
      // a request; a statement that does is a bug worth failing loudly.
      statement_timeout: 15_000,
    });

    super({ adapter, log: config.isProduction ? ['warn', 'error'] : ['warn', 'error'] });
  }

  async onModuleInit(): Promise<void> {
    await this.$connect();
    this.logger.log('Connected to PostgreSQL');
  }

  /**
   * Disconnects in the last shutdown phase. Nest runs onModuleDestroy first, then
   * beforeApplicationShutdown (where workers drain), then closes the HTTP server, then
   * onApplicationShutdown. Disconnecting in onModuleDestroy pulled the pool out from under
   * in-flight requests and jobs that were still being allowed to finish.
   */
  async onApplicationShutdown(): Promise<void> {
    await this.$disconnect();
    this.logger.log('Disconnected from PostgreSQL');
  }

  /** Readiness probe. Deliberately trivial so it measures reachability, not workload. */
  async ping(): Promise<void> {
    await this.$queryRaw`SELECT 1`;
  }
}
