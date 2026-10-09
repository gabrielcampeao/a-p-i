import type { NestExpressApplication } from '@nestjs/platform-express';
import { Redis } from 'ioredis';
import type { TestContext } from './test-app';

/**
 * Boots the complete application - API and background workers - against real Postgres
 * and a real Redis, with nothing replaced.
 *
 * The regular test app swaps the queue producer for a recorder. That kept the other suites
 * fast, and it is also why BullMQ rejecting every escalation and webhook job id went
 * unnoticed: nothing ever reached a real queue. Suites using this helper exercise the
 * whole path, retries and dead-lettering included.
 *
 * AppModule decides whether to load the workers from APP_ROLE at import time, so the
 * environment is set before the module is first required. Callers must therefore not
 * statically import anything that imports AppModule.
 */
export async function createWorkerApp(
  env: Record<string, string> = {},
  options: { flushRedis?: boolean } = {},
): Promise<TestContext & { redisUrl: string }> {
  // A Redis database of its own, so queues left behind by this suite cannot be picked up
  // by anything else and a flush here cannot disturb another suite.
  const redisUrl = withRedisDatabase(process.env.REDIS_URL ?? 'redis://127.0.0.1:6379/1', 2);
  Object.assign(process.env, { APP_ROLE: 'all', REDIS_URL: redisUrl, ...env });

  // Not flushed when simulating a restart: surviving in Redis is the point.
  if (options.flushRedis !== false) {
    const flush = new Redis(redisUrl, { lazyConnect: true, maxRetriesPerRequest: 1 });
    await flush.connect();
    await flush.flushdb();
    await flush.quit();
  }

  const { Test } = await import('@nestjs/testing');
  const { AppModule } = await import('../../src/app.module');
  const { AppConfigService } = await import('../../src/config/app-config.service');
  const { configureApp } = await import('../../src/bootstrap');
  const { PrismaService } = await import('../../src/database/prisma.service');
  const { RedisService } = await import('../../src/common/redis/redis.service');

  const module = await Test.createTestingModule({ imports: [AppModule] }).compile();
  const app = module.createNestApplication<NestExpressApplication>({ logger: false });
  configureApp(app, app.get(AppConfigService));
  await app.init();

  return {
    app,
    module,
    prisma: app.get(PrismaService),
    redis: app.get(RedisService),
    enqueued: [],
    redisUrl,
  };
}

function withRedisDatabase(url: string, database: number): string {
  const parsed = new URL(url);
  parsed.pathname = `/${database}`;
  return parsed.toString();
}

/** Polls until `check` returns a truthy value, or fails with `description`. */
export async function eventually<T>(
  check: () => Promise<T | null | undefined | false>,
  description: string,
  timeoutMs = 15_000,
): Promise<T> {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    const value = await check();
    if (value) return value;
    if (Date.now() > deadline)
      throw new Error(`Timed out after ${timeoutMs}ms waiting for ${description}`);
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
}
