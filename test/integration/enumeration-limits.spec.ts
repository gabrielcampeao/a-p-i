import type { TestContext } from '../helpers/test-app';
import { createTenant, http, TEST_PASSWORD, type TenantFixture } from '../helpers/fixtures';

/**
 * Registration and invitations both reveal whether an email already has an account:
 * registration says "an account with this email already exists", and inviting an existing
 * account yields a pending invitation instead of a new user. Neither can be made uniform
 * without an email transport (see docs/SECURITY.md), so what stands between these
 * endpoints and bulk enumeration is rate limiting - and it has to be bucketed so that
 * trying another address does not buy another budget.
 */
describe('Enumeration throttling on registration and invitations (integration)', () => {
  let context: TestContext;
  let alpha: TenantFixture;
  let beta: TenantFixture;

  beforeAll(async () => {
    Object.assign(process.env, { RATE_LIMIT_REGISTRATION: '3', RATE_LIMIT_MEMBER_INVITE: '3' });
    const helpers = await import('../helpers/test-app');
    context = await helpers.createTestApp();
    await helpers.resetDatabase(context.prisma);
    await helpers.resetRedis(context.redis);
    alpha = await createTenant(context, 'enum-alpha');
    beta = await createTenant(context, 'enum-beta');
    // The fixtures above spent registration budget; each test starts from a full one.
    await helpers.resetRedis(context.redis);
  }, 60_000);

  afterAll(async () => {
    await context?.app.close();
  });

  let counter = 0;
  const register = (email: string) =>
    http(context)
      .post('/v1/auth/register')
      .send({
        email,
        password: TEST_PASSWORD,
        name: 'Probe',
        organizationName: 'Probe org',
        organizationSlug: `enum-probe-${Date.now().toString(36)}-${(counter += 1)}`,
      });

  it('limits registration per client, however many different addresses are tried', async () => {
    // An enumeration script varies the address on every request. Bucketed by IP and
    // email, each of these would have had a budget of its own.
    await register(`fresh-1-${Date.now()}@enum.test`).expect(201);
    await register(alpha.owner.email).expect(409);
    await register(`fresh-2-${Date.now()}@enum.test`).expect(201);

    const blocked = await register(beta.owner.email).expect(429);
    expect(blocked.body.code).toBe('RATE_LIMIT_EXCEEDED');
    await register(`fresh-3-${Date.now()}@enum.test`).expect(429);
  });

  it('limits invitations per inviting user, without affecting other users', async () => {
    const invite = (tenant: TenantFixture, email: string) =>
      http(context)
        .post('/v1/organization/members')
        .set('authorization', `Bearer ${tenant.owner.accessToken}`)
        .send({ email, name: 'Probe', role: 'VIEWER' });

    await invite(alpha, `invitee-1-${Date.now()}@enum.test`).expect(201);
    await invite(alpha, beta.owner.email).expect(201);
    await invite(alpha, `invitee-2-${Date.now()}@enum.test`).expect(201);
    await invite(alpha, `invitee-3-${Date.now()}@enum.test`).expect(429);

    // Another user's budget is separate.
    await invite(beta, `invitee-4-${Date.now()}@enum.test`).expect(201);
  });
});
