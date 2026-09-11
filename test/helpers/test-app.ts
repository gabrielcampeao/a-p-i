import { Test, type TestingModule } from '@nestjs/testing';
import type { NestExpressApplication } from '@nestjs/platform-express';
import { AppModule } from '../../src/app.module';
import { AppConfigService } from '../../src/config/app-config.service';
import { configureApp } from '../../src/bootstrap';
import { PrismaService } from '../../src/database/prisma.service';
import { RedisService } from '../../src/common/redis/redis.service';
import { QueueService } from '../../src/jobs/queue.service';

export interface TestContext {
  app: NestExpressApplication;
  module: TestingModule;
  prisma: PrismaService;
  redis: RedisService;
  /** Every enqueue made during the test, so job scheduling can be asserted directly. */
  enqueued: EnqueuedJob[];
}

export interface EnqueuedJob {
  queue: string;
  name: string;
  data: unknown;
  options?: Record<string, unknown>;
}

/**
 * Boots the real application against a real Postgres and Redis.
 *
 * The queue *producer* is replaced with a recorder rather than a real BullMQ queue. This
 * is deliberate and is not the same as mocking the thing under test: what these suites
 * assert is that the right job is enqueued with the right idempotency key at the right
 * moment, which is a property of the domain code. Whether BullMQ then delivers it is
 * BullMQ's job, and asserting it would mean sleeping in tests and flaking in CI.
 *
 * Everything else - the database, Redis, the guards, the pipes, the exception filter and
 * the interceptors - is the real thing, configured exactly as main.ts configures it.
 */
export async function createTestApp(): Promise<TestContext> {
  const enqueued: EnqueuedJob[] = [];

  const module = await Test.createTestingModule({ imports: [AppModule] })
    .overrideProvider(QueueService)
    .useValue({
      enqueue: (queue: string, name: string, data: unknown, options?: Record<string, unknown>) => {
        enqueued.push({ queue, name, data, options });
        return Promise.resolve();
      },
      queue: () => ({
        getDelayed: () => Promise.resolve([]),
        getJobCounts: () => Promise.resolve({ waiting: 0, active: 0, delayed: 0, failed: 0 }),
      }),
      registerRepeatableJobs: () => Promise.resolve(),
      refreshDepthMetrics: () => Promise.resolve(),
    })
    .compile();

  const app = module.createNestApplication<NestExpressApplication>({ logger: false });
  configureApp(app, app.get(AppConfigService));
  await app.init();

  return {
    app,
    module,
    prisma: app.get(PrismaService),
    redis: app.get(RedisService),
    enqueued,
  };
}

export async function closeTestApp(context: TestContext | undefined): Promise<void> {
  await context?.app.close();
}

/**
 * Tables in dependency order. Truncating is faster than deleting and resets the state
 * completely; CASCADE handles anything reachable from these roots.
 *
 * Deliberately not wrapped in a transaction-per-test: several behaviours under test -
 * advisory locks, unique-constraint races, optimistic concurrency - only behave
 * realistically when each statement actually commits.
 */
export async function resetDatabase(prisma: PrismaService): Promise<void> {
  // audit_logs is append-only and its trigger rejects DELETE, but TRUNCATE is a DDL
  // operation and is not intercepted by a row-level trigger - which is exactly why the
  // trigger is not a substitute for restricting who can reach the database.
  await prisma.$executeRawUnsafe(`
    TRUNCATE TABLE
      organizations, users, sessions, password_reset_tokens, email_verification_tokens,
      invitations
    RESTART IDENTITY CASCADE
  `);
}

/** Clears rate-limit counters and any cached state between tests. */
export async function resetRedis(redis: RedisService): Promise<void> {
  const keys = await redis.client.keys('ratelimit:*');
  if (keys.length > 0) await redis.client.del(...keys);
}
