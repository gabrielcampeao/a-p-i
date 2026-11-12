import { eventually } from '../helpers/worker-app';
import { randomUUID } from 'node:crypto';
import {
  closeTestApp,
  createTestApp,
  resetDatabase,
  resetRedis,
  type TestContext,
} from '../helpers/test-app';
import { createService, createTenant, http, type TenantFixture } from '../helpers/fixtures';

/**
 * Idempotency is the feature most likely to be subtly wrong, because every failure mode
 * involves concurrency or a constraint violation. These tests run against a real
 * Postgres for exactly that reason - an in-memory fake would happily "pass" a broken
 * implementation.
 */
describe('Idempotency (integration)', () => {
  let context: TestContext;
  let tenant: TenantFixture;
  let serviceId: string;

  beforeAll(async () => {
    context = await createTestApp();
  });

  afterAll(async () => {
    await closeTestApp(context);
  });

  beforeEach(async () => {
    await resetDatabase(context.prisma);
    await resetRedis(context.redis);
    tenant = await createTenant(context, 'idem');
    serviceId = (await createService(context, tenant.owner)).id;
  });

  const openIncident = (key?: string, body?: Record<string, unknown>) => {
    const req = http(context)
      .post('/v1/incidents')
      .set('authorization', `Bearer ${tenant.owner.accessToken}`);

    if (key) req.set('idempotency-key', key);

    return req.send({
      title: 'Checkout latency above SLO',
      severity: 'SEV2',
      serviceId,
      ...body,
    });
  };

  it('creates one incident and replays the original response for a repeated key', async () => {
    const key = randomUUID();

    const first = await openIncident(key).expect(201);
    const second = await openIncident(key).expect(201);

    expect(second.body.id).toBe(first.body.id);
    expect(second.body.number).toBe(first.body.number);
    // The replay is flagged so a client can tell a cached answer from a fresh one.
    expect(second.headers['idempotent-replay']).toBe('true');
    expect(first.headers['idempotent-replay']).toBeUndefined();

    const incidents = await context.prisma.incident.count({
      where: { organizationId: tenant.organizationId },
    });
    expect(incidents).toBe(1);
  });

  it('rejects the same key with a different body instead of silently serving the first', async () => {
    const key = randomUUID();
    await openIncident(key).expect(201);

    // Serving the first response here would be a lie about what the caller just asked
    // for, so this is always an error.
    const conflicting = await openIncident(key, { title: 'A completely different incident' });

    expect(conflicting.status).toBe(422);
    expect(conflicting.body.code).toBe('IDEMPOTENCY_KEY_REUSED');
    expect(await context.prisma.incident.count()).toBe(1);
  });

  it('treats a body that differs only in key order as the same request', async () => {
    // The request hash is computed over canonicalised JSON, so a client that serialises
    // its retry differently is not punished for it.
    const key = randomUUID();

    const first = await http(context)
      .post('/v1/incidents')
      .set('authorization', `Bearer ${tenant.owner.accessToken}`)
      .set('idempotency-key', key)
      .send({ title: 'Ordering test', severity: 'SEV3', serviceId })
      .expect(201);

    const second = await http(context)
      .post('/v1/incidents')
      .set('authorization', `Bearer ${tenant.owner.accessToken}`)
      .set('idempotency-key', key)
      .send({ serviceId, severity: 'SEV3', title: 'Ordering test' })
      .expect(201);

    expect(second.body.id).toBe(first.body.id);
  });

  it('creates exactly one incident when duplicate requests arrive concurrently', async () => {
    const key = randomUUID();

    // The real scenario: a client times out, retries, and both requests are in flight at
    // once. The unique index decides the winner; the loser must not create a second
    // incident, and must not return a success it did not produce.
    const responses = await Promise.all([openIncident(key), openIncident(key), openIncident(key)]);

    const created = responses.filter((r) => r.status === 201);
    const inProgress = responses.filter((r) => r.status === 409);

    expect(created.length + inProgress.length).toBe(3);
    expect(created.length).toBeGreaterThanOrEqual(1);
    for (const response of inProgress) {
      expect(response.body.code).toBe('IDEMPOTENCY_IN_PROGRESS');
    }

    // The property that actually matters, whichever way the race resolved.
    expect(await context.prisma.incident.count()).toBe(1);
  });

  it('allows the key to be reused once its record has expired', async () => {
    const key = randomUUID();
    await openIncident(key).expect(201);

    // Age the record past its TTL rather than waiting 24 hours for it. createdAt moves
    // too, because idempotency_keys_expires_after_creation ties the two together.
    await context.prisma.idempotencyKey.updateMany({
      where: { key },
      data: {
        createdAt: new Date(Date.now() - 48 * 3_600_000),
        expiresAt: new Date(Date.now() - 1000),
      },
    });

    const afterExpiry = await openIncident(key).expect(201);
    const incidents = await context.prisma.incident.count();

    expect(incidents).toBe(2);
    expect(afterExpiry.headers['idempotent-replay']).toBeUndefined();
  });

  it('does not poison the key when the first attempt fails', async () => {
    const key = randomUUID();

    // A request that fails validation must release the key, or the client would be stuck
    // unable to retry with a corrected body.
    await http(context)
      .post('/v1/incidents')
      .set('authorization', `Bearer ${tenant.owner.accessToken}`)
      .set('idempotency-key', key)
      .send({ title: 'x', severity: 'SEV2', serviceId })
      .expect(400);

    await openIncident(key).expect(201);
    expect(await context.prisma.incident.count()).toBe(1);
  });

  it('reports, rather than swallows, a failure to record completion', async () => {
    // Left IN_PROGRESS, the key eventually lets a retry execute the request again, so an
    // operator has to be able to see that it happened.
    const { Logger } = await import('@nestjs/common');
    const error = jest.spyOn(Logger.prototype, 'error').mockImplementation(() => undefined);
    const update = jest
      .spyOn(context.prisma.idempotencyKey, 'update')
      .mockRejectedValueOnce(new Error('database unavailable'));

    try {
      const key = randomUUID();
      await openIncident(key).expect(201);
      // Completion runs on the response's finish event, after the client has its answer.
      await eventually(
        () =>
          Promise.resolve(
            error.mock.calls.some((call) => String(call[0]).includes('may re-execute the request')),
          ),
        'the completion failure to be logged',
        5_000,
      );
      const row = await context.prisma.idempotencyKey.findFirstOrThrow({ where: { key } });
      expect(row.status).toBe('IN_PROGRESS');
    } finally {
      update.mockRestore();
      error.mockRestore();
    }
  });

  it('takes over an abandoned in-progress record', async () => {
    const key = randomUUID();
    await openIncident(key).expect(201);

    // Simulate a process that died mid-request: the row is still IN_PROGRESS and its
    // lock is stale. Without takeover, the key would be unusable until it expired.
    await context.prisma.idempotencyKey.updateMany({
      where: { key },
      data: {
        status: 'IN_PROGRESS',
        responseBody: undefined,
        lockedAt: new Date(Date.now() - 120_000),
      },
    });

    await openIncident(key).expect(201);
  });

  it('scopes keys to the tenant, so two organizations cannot collide', async () => {
    const key = randomUUID();
    await openIncident(key).expect(201);

    const other = await createTenant(context, 'idem-other');
    const otherService = await createService(context, other.owner);

    const response = await http(context)
      .post('/v1/incidents')
      .set('authorization', `Bearer ${other.owner.accessToken}`)
      .set('idempotency-key', key)
      .send({ title: 'Their incident', severity: 'SEV2', serviceId: otherService.id })
      .expect(201);

    expect(response.headers['idempotent-replay']).toBeUndefined();
    expect(await context.prisma.incident.count()).toBe(2);
  });

  it('scopes keys to the endpoint', async () => {
    const key = randomUUID();
    await openIncident(key).expect(201);

    // The same key on a different operation is a different record; otherwise a client
    // reusing a request id across calls would get one call's response for another.
    const alert = await http(context)
      .post('/v1/alerts')
      .set('authorization', `Bearer ${tenant.owner.accessToken}`)
      .set('idempotency-key', key)
      .send({ source: 'prometheus', serviceId, severity: 'SEV3', title: 'Alert title' });

    expect(alert.status).toBe(202);
  });

  it.each([['short'], ['has spaces in it and is long enough'], ['contains/slashes/and/more']])(
    'rejects the malformed key %p',
    async (key) => {
      const response = await openIncident(key);
      expect(response.status).toBe(400);
      expect(response.body.code).toBe('IDEMPOTENCY_KEY_INVALID');
    },
  );

  it('processes requests normally when no key is supplied', async () => {
    // The header is optional; a client that does not retry should not be forced to send
    // one. Two identical requests without a key are two genuine incidents.
    await openIncident().expect(201);
    await openIncident().expect(201);

    expect(await context.prisma.incident.count()).toBe(2);
  });
});
