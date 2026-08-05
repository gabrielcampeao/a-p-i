import {
  closeTestApp,
  createTestApp,
  resetDatabase,
  resetRedis,
  type TestContext,
} from '../helpers/test-app';
import { RateLimiterService } from '../../src/common/rate-limit/rate-limiter.service';
import {
  createIncident,
  createService,
  createTenant,
  http,
  type TenantFixture,
} from '../helpers/fixtures';

describe('Rate limiting and audit trail (integration)', () => {
  let context: TestContext;
  let tenant: TenantFixture;

  beforeAll(async () => {
    context = await createTestApp();
  });

  afterAll(async () => {
    await closeTestApp(context);
  });

  beforeEach(async () => {
    await resetDatabase(context.prisma);
    await resetRedis(context.redis);
    tenant = await createTenant(context, 'ratelimit');
  });

  describe('the sliding-window limiter', () => {
    // Exercised directly rather than through HTTP: the test environment deliberately
    // raises the endpoint limits so functional suites are not throttled, and the
    // behaviour worth testing is the Lua script against a real Redis.
    const limiter = () => context.app.get(RateLimiterService);

    it('allows exactly the configured number of requests in a window', async () => {
      const key = `test-window-${Date.now()}`;

      for (let i = 0; i < 3; i += 1) {
        const decision = await limiter().consume(key, 3, 60);
        expect(decision.allowed).toBe(true);
        expect(decision.remaining).toBe(2 - i);
      }

      const denied = await limiter().consume(key, 3, 60);
      expect(denied.allowed).toBe(false);
      expect(denied.remaining).toBe(0);
      expect(denied.retryAfterSeconds).toBeGreaterThan(0);
    });

    it('is atomic under concurrency', async () => {
      // The whole reason the decision is a single Lua script: without it, ten concurrent
      // requests could each read "one slot left" and all proceed.
      const key = `test-atomic-${Date.now()}`;

      const decisions = await Promise.all(
        Array.from({ length: 10 }, () => limiter().consume(key, 4, 60)),
      );

      expect(decisions.filter((d) => d.allowed)).toHaveLength(4);
      expect(decisions.filter((d) => !d.allowed)).toHaveLength(6);
    });

    it('lets the window slide rather than resetting on a fixed boundary', async () => {
      const key = `test-slide-${Date.now()}`;

      await limiter().consume(key, 2, 1);
      await limiter().consume(key, 2, 1);
      expect((await limiter().consume(key, 2, 1)).allowed).toBe(false);

      await new Promise((resolve) => setTimeout(resolve, 1_100));

      // The earlier entries have aged out of the window, so capacity returns gradually
      // rather than all at once at a boundary an attacker could align with.
      expect((await limiter().consume(key, 2, 1)).allowed).toBe(true);
    });

    it('keys buckets independently', async () => {
      const first = `test-a-${Date.now()}`;
      const second = `test-b-${Date.now()}`;

      await limiter().consume(first, 1, 60);
      expect((await limiter().consume(first, 1, 60)).allowed).toBe(false);
      // One caller exhausting their budget must not affect anybody else.
      expect((await limiter().consume(second, 1, 60)).allowed).toBe(true);
    });

    it('can be reset, which is what an unlock-account action needs', async () => {
      const key = `test-reset-${Date.now()}`;
      await limiter().consume(key, 1, 60);
      expect((await limiter().consume(key, 1, 60)).allowed).toBe(false);

      await limiter().reset(key);
      expect((await limiter().consume(key, 1, 60)).allowed).toBe(true);
    });
  });

  it('returns rate-limit headers on ordinary responses', async () => {
    const response = await http(context)
      .get('/v1/incidents')
      .set('authorization', `Bearer ${tenant.owner.accessToken}`)
      .expect(200);

    expect(response.headers['ratelimit-limit']).toBeDefined();
    expect(response.headers['ratelimit-remaining']).toBeDefined();
    expect(response.headers['ratelimit-reset']).toBeDefined();
  });

  describe('audit trail', () => {
    it('records security-relevant actions with actor and request context', async () => {
      const service = await createService(context, tenant.owner);
      const incident = await createIncident(context, tenant.owner, service.id);

      await http(context)
        .post(`/v1/incidents/${incident.id}/resolve`)
        .set('authorization', `Bearer ${tenant.owner.accessToken}`)
        .set('x-request-id', 'audit-trace-000001')
        .send({})
        .expect(200);

      const entries = await http(context)
        .get('/v1/audit-logs')
        .set('authorization', `Bearer ${tenant.owner.accessToken}`)
        .expect(200);

      const actions = (entries.body.data as Array<{ action: string }>).map((e) => e.action);
      expect(actions).toContain('incident.created');
      expect(actions).toContain('incident.resolved');
      expect(actions).toContain('service.created');

      const resolved = (
        entries.body.data as Array<{ action: string; actorLabel: string; requestId: string }>
      ).find((e) => e.action === 'incident.resolved');

      expect(resolved?.actorLabel).toBe(tenant.owner.email);
      // The request id ties the audit row to the log lines for the same request.
      expect(resolved?.requestId).toBe('audit-trace-000001');
    });

    it('is append-only: the database rejects UPDATE and DELETE', async () => {
      await createService(context, tenant.owner);

      const entry = await context.prisma.auditLog.findFirstOrThrow({
        where: { organizationId: tenant.organizationId },
      });

      // This is the guarantee that makes the trail worth keeping: an attacker who reaches
      // the application cannot rewrite history, because the trigger rejects it at the
      // database. Enforcing it only in application code would be a convention, not a
      // control.
      await expect(
        context.prisma.$executeRawUnsafe(
          `UPDATE audit_logs SET action = 'tampered' WHERE id = '${entry.id}'`,
        ),
      ).rejects.toThrow(/append-only/);

      await expect(
        context.prisma.$executeRawUnsafe(`DELETE FROM audit_logs WHERE id = '${entry.id}'`),
      ).rejects.toThrow(/append-only/);

      const untouched = await context.prisma.auditLog.findUniqueOrThrow({
        where: { id: entry.id },
      });
      expect(untouched.action).toBe(entry.action);
    });

    it('exposes no endpoint that could modify an entry', async () => {
      const entry = await context.prisma.auditLog.findFirst({
        where: { organizationId: tenant.organizationId },
      });

      for (const method of ['patch', 'put', 'delete'] as const) {
        const response = await http(context)
          [method](`/v1/audit-logs/${entry?.id ?? 'any'}`)
          .set('authorization', `Bearer ${tenant.owner.accessToken}`);

        expect(response.status).toBe(404);
      }
    });

    it('filters by action and pages', async () => {
      const service = await createService(context, tenant.owner);
      for (let i = 0; i < 3; i += 1) {
        await createIncident(context, tenant.owner, service.id);
      }

      const filtered = await http(context)
        .get('/v1/audit-logs?action=incident.created&limit=2')
        .set('authorization', `Bearer ${tenant.owner.accessToken}`)
        .expect(200);

      expect(filtered.body.data).toHaveLength(2);
      expect(filtered.body.hasMore).toBe(true);
      for (const entry of filtered.body.data as Array<{ action: string }>) {
        expect(entry.action).toBe('incident.created');
      }
    });
  });
});
