import { createConnection, createServer, type Server, type Socket } from 'node:net';
import type { TestContext } from '../helpers/test-app';
import { eventually } from '../helpers/worker-app';
import { http } from '../helpers/fixtures';

/**
 * The rate limiter across a Redis outage and recovery.
 *
 * Redis sits behind a TCP proxy the test controls, so "Redis goes away" and "Redis comes
 * back" are real network events for the application's clients rather than mocks. The
 * contract, which is a documented design decision (docs/SECURITY.md):
 *
 *  - while Redis is unreachable the limiter fails open, the application keeps serving,
 *    readiness reports Redis down, and the fail-open counter moves;
 *  - once Redis returns, limits are enforced again without a restart.
 */
describe('Rate limiter during a Redis outage (integration)', () => {
  let context: TestContext;
  let proxy: Server;
  let proxyPort: number;
  const sockets = new Set<Socket>();
  const upstream = new URL(process.env.REDIS_URL ?? 'redis://127.0.0.1:6379/1');

  const listen = (port = 0) =>
    new Promise<number>((resolve) => {
      proxy = createServer((client) => {
        const server = createConnection(Number(upstream.port || 6379), upstream.hostname);
        sockets.add(client);
        sockets.add(server);
        client.pipe(server).pipe(client);
        const drop = () => {
          client.destroy();
          server.destroy();
        };
        client.on('error', drop);
        server.on('error', drop);
        client.on('close', drop);
        server.on('close', drop);
      });
      proxy.listen(port, '127.0.0.1', () => {
        const address = proxy.address();
        resolve(typeof address === 'object' && address ? address.port : port);
      });
    });

  const cutRedis = async () => {
    await new Promise<void>((resolve) => {
      proxy.close(() => resolve());
      for (const socket of sockets) socket.destroy();
      sockets.clear();
    });
  };

  beforeAll(async () => {
    proxyPort = await listen();
    Object.assign(process.env, {
      APP_ROLE: 'api',
      REDIS_URL: `redis://127.0.0.1:${proxyPort}${upstream.pathname}`,
      RATE_LIMIT_LOGIN: '3',
      RATE_LIMIT_LOGIN_WINDOW: '300',
    });
    const helpers = await import('../helpers/test-app');
    context = await helpers.createTestApp();
    await helpers.resetDatabase(context.prisma);
    await helpers.resetRedis(context.redis);
  }, 60_000);

  afterAll(async () => {
    await context?.app.close();
    await cutRedis().catch(() => undefined);
  });

  let attempt = 0;
  const failedLogin = (email: string) =>
    http(context)
      .post('/v1/auth/login')
      .set('x-test-attempt', String((attempt += 1)))
      .send({ email, password: 'not-the-password-at-all' });

  const failOpenCount = async () => {
    const response = await http(context).get('/metrics').expect(200);
    const line = response.text
      .split('\n')
      .find((row) => row.startsWith('sentinelops_rate_limiter_fail_open_total '));
    return Number(line?.split(' ')[1] ?? 0);
  };

  it('enforces, fails open during the outage, and enforces again after recovery', async () => {
    // Healthy: the fourth attempt within the window is refused.
    for (let i = 0; i < 3; i += 1) await failedLogin('before@outage.test').expect(401);
    await failedLogin('before@outage.test').expect(429);

    // Outage.
    await cutRedis();
    const before = await failOpenCount();
    await eventually(
      async () => (await http(context).get('/health/ready')).status === 503,
      'readiness to report Redis down',
    );
    for (let i = 0; i < 6; i += 1) {
      // Well past the limit, and still answered: failing closed would turn a cache outage
      // into an authentication outage.
      await failedLogin('during@outage.test').expect(401);
    }
    expect((await failOpenCount()) - before).toBeGreaterThanOrEqual(6);

    // Recovery on the same address; the clients reconnect on their own.
    await listen(proxyPort);
    await eventually(
      async () => (await http(context).get('/health/ready')).status === 200,
      'readiness to recover once Redis is back',
      20_000,
    );

    const recovered = await failOpenCount();
    for (let i = 0; i < 3; i += 1) await failedLogin('after@outage.test').expect(401);
    await failedLogin('after@outage.test').expect(429);
    expect(await failOpenCount()).toBe(recovered);
  }, 60_000);
});
