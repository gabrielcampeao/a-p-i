import { Test } from '@nestjs/testing';
import type { NestExpressApplication } from '@nestjs/platform-express';
import request from 'supertest';
import { AppModule } from '../../src/app.module';
import { AppConfigService } from '../../src/config/app-config.service';
import { configureApp } from '../../src/bootstrap';
import { setupSwagger } from '../../src/swagger';
import type { INestApplication } from '@nestjs/common';
import { PrismaService } from '../../src/database/prisma.service';
import { RedisService } from '../../src/common/redis/redis.service';
import { QueueService } from '../../src/jobs/queue.service';
import { MetricsService } from '../../src/metrics/metrics.service';

/**
 * The two surfaces meant for operators rather than customers: GET /metrics and /docs.
 *
 * Booted with both tokens configured, which is the shape a production deployment is now
 * forced into by configuration validation. The complementary case - the tokens being
 * absent in development - is covered by app-module.spec.ts, which boots the same
 * application from .env.test with neither set.
 */
describe('operator surfaces (/metrics and /docs)', () => {
  const METRICS_TOKEN = 'a-metrics-token-long-enough-to-be-real-0001';
  const DOCS_TOKEN = 'a-docs-token-long-enough-to-be-real-000002';

  let app: NestExpressApplication;
  let metrics: MetricsService;
  const originalEnv = { ...process.env };

  beforeAll(async () => {
    process.env.METRICS_TOKEN = METRICS_TOKEN;
    process.env.DOCS_TOKEN = DOCS_TOKEN;
    process.env.METRICS_ENABLED = 'true';
    process.env.SWAGGER_ENABLED = 'true';

    const moduleRef = await Test.createTestingModule({ imports: [AppModule] })
      .overrideProvider(PrismaService)
      .useValue({ $connect: jest.fn(), $disconnect: jest.fn() })
      .overrideProvider(RedisService)
      .useValue({
        client: {},
        createProducerConnection: () => ({ on: jest.fn() }),
        createWorkerConnection: () => ({ on: jest.fn() }),
        ping: jest.fn(),
      })
      .overrideProvider(QueueService)
      .useValue({ enqueue: jest.fn(), queue: jest.fn(), registerRepeatableJobs: jest.fn() })
      .compile();

    app = moduleRef.createNestApplication<NestExpressApplication>({ logger: false });
    const config = app.get(AppConfigService);
    configureApp(app, config);
    setupSwagger(app, config);
    await app.init();

    metrics = app.get(MetricsService);
  });

  afterAll(async () => {
    await app?.close();
    process.env = { ...originalEnv };
  });

  const http = () => request(app.getHttpServer());

  describe('GET /metrics authentication', () => {
    it('rejects a request with no credential', async () => {
      const response = await http().get('/metrics');
      expect(response.status).toBe(403);
    });

    it('rejects a wrong token', async () => {
      const response = await http()
        .get('/metrics')
        .set('authorization', `Bearer ${'x'.repeat(METRICS_TOKEN.length)}`);
      expect(response.status).toBe(403);
    });

    it('rejects a token that is a prefix of the real one', async () => {
      // Guards against a comparison that stops at the first difference in length.
      const response = await http()
        .get('/metrics')
        .set('authorization', `Bearer ${METRICS_TOKEN.slice(0, -1)}`);
      expect(response.status).toBe(403);
    });

    it('accepts the configured token', async () => {
      const response = await http()
        .get('/metrics')
        .set('authorization', `Bearer ${METRICS_TOKEN}`)
        .expect(200);

      expect(response.text).toContain('sentinelops_http_requests_total');
    });

    it('does not accept the docs token', async () => {
      // The two surfaces are separately credentialed on purpose: a scrape credential
      // handed to a monitoring system must not also unlock the API schema.
      const response = await http().get('/metrics').set('authorization', `Bearer ${DOCS_TOKEN}`);
      expect(response.status).toBe(403);
    });
  });

  describe('GET /metrics response format', () => {
    const scrape = () => http().get('/metrics').set('authorization', `Bearer ${METRICS_TOKEN}`);

    it('is served as Prometheus text, not HTML', async () => {
      // Returning a bare string let Express default to text/html, which turned the
      // exposition into a document the browser would render.
      const response = await scrape().expect(200);

      expect(response.headers['content-type']).toMatch(/^text\/plain/);
      expect(response.headers['content-type']).toContain('version=0.0.4');
      expect(response.headers['content-type']).not.toContain('text/html');
    });

    it('sets nosniff and no-store', async () => {
      const response = await scrape().expect(200);
      expect(response.headers['x-content-type-options']).toBe('nosniff');
      expect(response.headers['cache-control']).toBe('no-store');
    });

    it('does not become an HTML sink when a label carries markup', async () => {
      // A label value is the one place user input reaches this response. Even though the
      // alert source is now normalised to a bounded set, the response itself must not be
      // a place where markup could execute.
      metrics.jobsProcessed.inc({
        queue: '"> <script>alert(1)</script>',
        job: '<img src=x onerror=alert(1)>',
        outcome: 'failure',
      });

      const response = await scrape().expect(200);

      expect(response.headers['content-type']).toMatch(/^text\/plain/);
      // The characters survive as data - Prometheus exposition does not escape them -
      // which is precisely why the content type must not say "html".
      expect(response.text).toContain('<script>');
      expect(response.text).not.toMatch(/^\s*<!doctype html/i);
      // Still parseable as exposition: every non-comment line is "name{labels} value".
      const sample = response.text
        .split('\n')
        .filter((line) => line.startsWith('sentinelops_jobs_processed_total{'));
      expect(sample.length).toBeGreaterThan(0);
      for (const line of sample) {
        expect(line).toMatch(/^sentinelops_jobs_processed_total\{.*\}\s+\d+(\.\d+)?$/);
      }
    });
  });

  describe('/docs authentication', () => {
    it('rejects a request with no credential', async () => {
      const response = await http().get('/docs');
      expect(response.status).toBe(401);
      expect(response.body).toMatchObject({ code: 'UNAUTHENTICATED' });
      expect(response.headers['www-authenticate']).toContain('Bearer');
    });

    it('rejects a wrong token', async () => {
      const response = await http().get('/docs').set('authorization', 'Bearer not-the-docs-token');
      expect(response.status).toBe(401);
    });

    it('protects the machine-readable document too', async () => {
      // The JSON is the reconnaissance-useful artefact; guarding only the HTML UI would
      // miss the point entirely.
      const response = await http().get('/docs/openapi.json');
      expect(response.status).toBe(401);
    });

    it('serves the document with the configured token', async () => {
      const response = await http()
        .get('/docs/openapi.json')
        .set('authorization', `Bearer ${DOCS_TOKEN}`);

      expect(response.status).toBe(200);
      expect(response.body.paths['/v1/incidents']).toBeDefined();
    });

    it('does not accept the metrics token', async () => {
      const response = await http().get('/docs').set('authorization', `Bearer ${METRICS_TOKEN}`);
      expect(response.status).toBe(401);
    });
  });

  describe('setupSwagger fails closed in production', () => {
    // A second layer behind configuration validation. The throw happens before any
    // Swagger document is built, so a stub application is enough to exercise it - and the
    // point is that a future change to env.validation.ts cannot quietly publish the
    // schema without this also having to be removed.
    const stubApp = () => ({ use: jest.fn() }) as unknown as INestApplication;

    const config = (over: Partial<AppConfigService>) =>
      ({ isProduction: false, docsToken: undefined, ...over }) as AppConfigService;

    it('refuses to serve documentation in production with no DOCS_TOKEN', () => {
      expect(() => setupSwagger(stubApp(), config({ isProduction: true }))).toThrow(/DOCS_TOKEN/);
    });

    it('names the alternative of switching documentation off', () => {
      expect(() => setupSwagger(stubApp(), config({ isProduction: true }))).toThrow(
        /SWAGGER_ENABLED=false/,
      );
    });
  });
});

/**
 * The complementary configuration: development, with neither operator token set.
 *
 * Booted separately because the surfaces are wired at startup - this is what proves the
 * hardening did not cost the local workflow, which is the usual way a fail-closed change
 * gets reverted a week later.
 */
describe('operator surfaces in development with no tokens', () => {
  let app: NestExpressApplication;
  const originalEnv = { ...process.env };

  beforeAll(async () => {
    delete process.env.METRICS_TOKEN;
    delete process.env.DOCS_TOKEN;
    process.env.METRICS_ENABLED = 'true';
    process.env.SWAGGER_ENABLED = 'true';

    const moduleRef = await Test.createTestingModule({ imports: [AppModule] })
      .overrideProvider(PrismaService)
      .useValue({ $connect: jest.fn(), $disconnect: jest.fn() })
      .overrideProvider(RedisService)
      .useValue({
        client: {},
        createProducerConnection: () => ({ on: jest.fn() }),
        createWorkerConnection: () => ({ on: jest.fn() }),
        ping: jest.fn(),
      })
      .overrideProvider(QueueService)
      .useValue({ enqueue: jest.fn(), queue: jest.fn(), registerRepeatableJobs: jest.fn() })
      .compile();

    app = moduleRef.createNestApplication<NestExpressApplication>({ logger: false });
    const config = app.get(AppConfigService);
    expect(config.isProduction).toBe(false);
    configureApp(app, config);
    setupSwagger(app, config);
    await app.init();
  });

  afterAll(async () => {
    await app?.close();
    process.env = { ...originalEnv };
  });

  it('serves metrics without a credential', async () => {
    const response = await request(app.getHttpServer()).get('/metrics').expect(200);
    // Still correctly typed even on the unauthenticated development path.
    expect(response.headers['content-type']).toMatch(/^text\/plain/);
  });

  it('serves documentation without a credential', async () => {
    const response = await request(app.getHttpServer()).get('/docs/openapi.json').expect(200);
    expect(response.body.paths['/v1/incidents']).toBeDefined();
  });
});
