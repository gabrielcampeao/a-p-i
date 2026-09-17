import { createServer, type AddressInfo, type Server, type Socket } from 'node:net';
import type { TestContext } from '../helpers/test-app';
import { createService, createTenant, http, type TenantFixture } from '../helpers/fixtures';

/**
 * The API with Redis unreachable from the first moment.
 *
 * Postgres is the source of truth and Redis is not, so the contract is: readiness says
 * so, requests that only need Postgres keep working (the rate limiter fails open, loudly),
 * and work that needs a queue degrades without failing or hanging the request that
 * committed data.
 */
describe('API with Redis unavailable (integration)', () => {
  let context: TestContext;
  let tenant: TenantFixture;
  let blackhole: Server;
  const sockets = new Set<Socket>();

  beforeAll(async () => {
    // A port that accepts TCP and never answers is the nastier failure: a refused
    // connection fails fast, a silent one is what makes clients hang.
    blackhole = createServer((socket) => sockets.add(socket));
    await new Promise<void>((resolve) => blackhole.listen(0, '127.0.0.1', resolve));
    const port = (blackhole.address() as AddressInfo).port;

    Object.assign(process.env, { APP_ROLE: 'api', REDIS_URL: `redis://127.0.0.1:${port}/0` });
    // Not the regular test app: that one replaces the queue producer, and the producer's
    // behaviour against a dead Redis is what this suite is about.
    context = await createRealQueueApp();
    tenant = await createTenant(context, 'outage');
  }, 60_000);

  afterAll(async () => {
    const started = Date.now();
    await context?.app.close();
    // Shutdown must not hang on a Redis that never answered.
    expect(Date.now() - started).toBeLessThan(15_000);
    for (const socket of sockets) socket.destroy();
    await new Promise<void>((resolve) => blackhole.close(() => resolve()));
  }, 30_000);

  it('reports not ready, naming Redis', async () => {
    const response = await http(context).get('/health/ready').expect(503);
    expect(JSON.stringify(response.body)).toMatch(/redis/i);
    expect(JSON.stringify(response.body)).toMatch(/"database":\{"status":"up"/);
  });

  it('keeps serving authenticated reads, with the rate limiter failing open', async () => {
    await http(context)
      .get('/v1/auth/me')
      .set('authorization', `Bearer ${tenant.owner.accessToken}`)
      .expect(200);
  });

  it('commits an incident and answers promptly even though escalation cannot be queued', async () => {
    const policy = await http(context)
      .post('/v1/escalation-policies')
      .set('authorization', `Bearer ${tenant.owner.accessToken}`)
      .send({
        name: 'Outage policy',
        levels: [{ delayMinutes: 5, targets: [{ type: 'USER', userId: tenant.owner.userId }] }],
      })
      .expect(201);
    const service = await createService(context, tenant.owner, {
      escalationPolicyId: policy.body.id as string,
    });

    const started = Date.now();
    const response = await http(context)
      .post('/v1/incidents')
      .set('authorization', `Bearer ${tenant.owner.accessToken}`)
      .set('idempotency-key', 'outage-incident-key-0001')
      .send({ title: 'Created during a Redis outage', severity: 'SEV1', serviceId: service.id })
      .timeout(20_000);

    expect(response.status).toBe(201);
    expect(Date.now() - started).toBeLessThan(10_000);

    // Committed, and exactly once: a retry with the same key replays instead of
    // creating a second incident.
    const retry = await http(context)
      .post('/v1/incidents')
      .set('authorization', `Bearer ${tenant.owner.accessToken}`)
      .set('idempotency-key', 'outage-incident-key-0001')
      .send({ title: 'Created during a Redis outage', severity: 'SEV1', serviceId: service.id })
      .timeout(20_000);
    expect(retry.status).toBe(201);
    expect(
      await context.prisma.incident.count({ where: { organizationId: tenant.organizationId } }),
    ).toBe(1);
  }, 60_000);
});

async function createRealQueueApp(): Promise<TestContext> {
  const { Test } = await import('@nestjs/testing');
  const { AppModule } = await import('../../src/app.module');
  const { AppConfigService } = await import('../../src/config/app-config.service');
  const { configureApp } = await import('../../src/bootstrap');
  const { PrismaService } = await import('../../src/database/prisma.service');
  const { RedisService } = await import('../../src/common/redis/redis.service');
  const { resetDatabase } = await import('../helpers/test-app');

  const module = await Test.createTestingModule({ imports: [AppModule] }).compile();
  const app = module.createNestApplication({ logger: false });
  configureApp(app as never, app.get(AppConfigService));
  await app.init();

  const prisma = app.get(PrismaService);
  await resetDatabase(prisma);
  return { app: app as never, module, prisma, redis: app.get(RedisService), enqueued: [] };
}
