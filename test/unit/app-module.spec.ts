import { Test } from '@nestjs/testing';
import type { NestExpressApplication } from '@nestjs/platform-express';
import request from 'supertest';
import { AppModule } from '../../src/app.module';
import { AppConfigService } from '../../src/config/app-config.service';
import { configureApp } from '../../src/bootstrap';
import { PrismaService } from '../../src/database/prisma.service';
import { RedisService } from '../../src/common/redis/redis.service';
import { QueueService } from '../../src/jobs/queue.service';

/**
 * Proves the application wires up and routes correctly without needing Postgres or Redis.
 *
 * Routing is asserted over real HTTP rather than by walking the Express router, because
 * Express 5 nests routers and any introspection of its internals would be testing the
 * framework instead of this application.
 *
 * The interesting assertion is the second one: every domain route answers 401 rather
 * than 404 for an anonymous caller. That is the deny-by-default guarantee - a controller
 * added without an auth decorator is protected automatically, and this test fails the
 * day that stops being true.
 */
describe('AppModule', () => {
  let app: NestExpressApplication;

  beforeAll(async () => {
    const moduleRef = await Test.createTestingModule({ imports: [AppModule] })
      .overrideProvider(PrismaService)
      .useValue({ $connect: jest.fn(), $disconnect: jest.fn(), $queryRaw: jest.fn() })
      .overrideProvider(RedisService)
      .useValue({
        client: {},
        createProducerConnection: () => ({ on: jest.fn() }),
        createWorkerConnection: () => ({ on: jest.fn() }),
        ping: jest.fn(),
      })
      .overrideProvider(QueueService)
      .useValue({
        queue: jest.fn(),
        enqueue: jest.fn(),
        registerRepeatableJobs: jest.fn(),
        refreshDepthMetrics: jest.fn(),
      })
      .compile();

    // The rate limiter deliberately fails open and logs loudly when Redis is
    // unreachable, which it is here; silencing the logger keeps that expected noise out
    // of the test output.
    app = moduleRef.createNestApplication<NestExpressApplication>({ logger: false });
    // The same configuration main.ts applies, so what is under test is what ships -
    // URL versioning, body limits and security headers included.
    configureApp(app, app.get(AppConfigService));
    await app.init();
  });

  afterAll(async () => {
    await app?.close();
  });

  const http = () => request(app.getHttpServer());

  it('serves liveness without authentication and without touching a dependency', async () => {
    const response = await http().get('/health/live').expect(200);
    expect(response.body).toMatchObject({ status: 'ok' });
    expect(response.body.uptimeSeconds).toBeGreaterThanOrEqual(0);
  });

  describe.each([
    ['get', '/v1/incidents'],
    ['post', '/v1/incidents'],
    ['get', '/v1/services'],
    ['post', '/v1/alerts'],
    ['get', '/v1/runbooks'],
    ['get', '/v1/postmortems'],
    ['get', '/v1/escalation-policies'],
    ['get', '/v1/teams'],
    ['get', '/v1/webhooks'],
    ['get', '/v1/api-keys'],
    ['get', '/v1/audit-logs'],
    ['get', '/v1/jobs/failed'],
    ['get', '/v1/organization'],
    ['get', '/v1/auth/me'],
  ] as const)('%s %s', (method, path) => {
    it('exists and rejects anonymous callers with 401', async () => {
      const response = await http()[method](path);

      // 404 here would mean the route is not registered; 200 would mean it is not guarded.
      expect(response.status).toBe(401);
      expect(response.body).toMatchObject({ statusCode: 401, code: 'UNAUTHENTICATED' });
    });
  });

  it('serves the login route anonymously but still validates the body', async () => {
    const response = await http().post('/v1/auth/login').send({}).expect(400);
    expect(response.body.code).toBe('VALIDATION_FAILED');
    expect(response.body.details.issues.length).toBeGreaterThan(0);
  });

  it('rejects unknown body properties instead of silently dropping them', async () => {
    // Mass-assignment guard: forbidNonWhitelisted turns an unexpected field into a 400.
    const response = await http()
      .post('/v1/auth/login')
      .send({ email: 'someone@example.com', password: 'a-long-enough-password', role: 'OWNER' })
      .expect(400);

    expect(response.body.code).toBe('VALIDATION_FAILED');
    expect(JSON.stringify(response.body.details)).toContain('role');
  });

  it('no longer exposes the global queue-depth endpoint', async () => {
    // Removed rather than scoped: BullMQ counters are per queue, not per tenant, so any
    // ADMIN could infer every other customer's operational volume from them. A 404 here
    // (rather than the 401 every live protected route returns) is what proves the route
    // is gone, not merely guarded.
    const response = await http().get('/v1/jobs/queues');

    expect(response.status).toBe(404);
    expect(response.body.code).toBe('RESOURCE_NOT_FOUND');

    // The tenant-scoped dead-letter routes on the same controller are untouched.
    await http().get('/v1/jobs/failed').expect(401);
  });

  it('returns 404 for an unmatched path, in the standard error shape', async () => {
    const response = await http().get('/v1/not-a-real-resource').expect(404);
    expect(response.body).toMatchObject({ statusCode: 404, code: 'RESOURCE_NOT_FOUND' });
    expect(response.body.requestId).toBeTruthy();
  });

  it('attaches a request id to every response', async () => {
    const response = await http().get('/health/live');
    expect(response.headers['x-request-id']).toMatch(/^[A-Za-z0-9_-]{8,64}$/);
  });

  it('echoes a well-formed client-supplied request id', async () => {
    const response = await http().get('/health/live').set('x-request-id', 'trace-abc-123456');
    expect(response.headers['x-request-id']).toBe('trace-abc-123456');
  });

  it('replaces a malformed client-supplied request id rather than reflecting it', async () => {
    // Reflecting arbitrary header content into logs and error bodies is a log-injection
    // hazard, so anything outside the safe pattern is discarded.
    const response = await http()
      .get('/health/live')
      .set('x-request-id', 'bad id with spaces and <script>');

    expect(response.headers['x-request-id']).not.toContain('<script>');
    expect(response.headers['x-request-id']).toMatch(/^[A-Za-z0-9_-]{8,64}$/);
  });

  it('sets the security headers helmet is configured for', async () => {
    const response = await http().get('/health/live');
    expect(response.headers['x-content-type-options']).toBe('nosniff');
    expect(response.headers['content-security-policy']).toContain("default-src 'none'");
    expect(response.headers['x-powered-by']).toBeUndefined();
  });

  it('exposes Prometheus metrics', async () => {
    const response = await http().get('/metrics').expect(200);
    expect(response.text).toContain('sentinelops_http_requests_total');
  });

  it('records the status the client actually received, not the framework default', async () => {
    // Interceptors run before Nest applies the route status code, so a naive
    // implementation reports 200 for every 401 and 404. Measurement is deferred to the
    // response `finish` event precisely to avoid that, and this is what proves it.
    await http().get('/v1/incidents').expect(401);
    await http().get('/v1/definitely-not-a-route').expect(404);

    const metrics = (await http().get('/metrics').expect(200)).text;

    expect(metrics).toMatch(/sentinelops_http_requests_total\{[^}]*status="401"[^}]*\} [1-9]/);
    expect(metrics).toMatch(/sentinelops_http_requests_total\{[^}]*status="404"[^}]*\} [1-9]/);
    // And the error counter carries the machine-readable code, which only the exception
    // filter knows.
    expect(metrics).toMatch(/sentinelops_http_errors_total\{[^}]*code="UNAUTHENTICATED"[^}]*\}/);
  });

  it('labels metrics with the route template, never the resolved path', async () => {
    // A label containing an id creates one time series per incident and eventually takes
    // the scrape down.
    await http().get('/v1/incidents/11111111-1111-4111-8111-111111111111').expect(401);

    const metrics = (await http().get('/metrics').expect(200)).text;
    expect(metrics).not.toContain('11111111-1111-4111-8111-111111111111');
  });
});
