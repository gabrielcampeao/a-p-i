import { createHash } from 'node:crypto';
import {
  closeTestApp,
  createTestApp,
  resetDatabase,
  resetRedis,
  type TestContext,
} from '../helpers/test-app';
import { createTenant, http, TEST_PASSWORD, type TenantFixture } from '../helpers/fixtures';
import { RowLockBarrier } from '../helpers/pg-barrier';

/**
 * Session races with a forced interleaving.
 *
 * Each test holds a lock on the refresh token's session row from a separate connection,
 * starts a refresh (whose claim UPDATE queues behind the barrier) and then a revocation,
 * waits until PostgreSQL reports both as blocked, and releases. The refresh therefore
 * always commits its child session while the revocation is already under way - the exact
 * ordering in which, without serialisation, the revocation's UPDATE snapshot predates the
 * child and leaves it live.
 *
 * Every test here was run with SessionService.lockUser turned into a no-op and failed;
 * see docs/security-audit/relatorio-remediacao-seguranca.md.
 */
describe('Session races, forced interleavings (integration)', () => {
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
    tenant = await createTenant(context, 'races');
  });

  const login = async () => {
    const response = await http(context)
      .post('/v1/auth/login')
      .send({ email: tenant.owner.email, password: TEST_PASSWORD, organizationSlug: tenant.slug })
      .expect(200);
    return response.body as { accessToken: string; refreshToken: string };
  };

  const refresh = (refreshToken: string) =>
    http(context).post('/v1/auth/refresh').send({ refreshToken });

  const sessionIdOf = async (refreshToken: string) => {
    const hash = createHash('sha256').update(refreshToken, 'utf8').digest('hex');
    const row = await context.prisma.session.findUniqueOrThrow({ where: { tokenHash: hash } });
    return row;
  };

  /**
   * Runs `refresh(token)` and `revoke()` against a barrier on the token's session row,
   * with the refresh guaranteed to be first in the lock queue.
   */
  const race = async (refreshToken: string, revoke: () => PromiseLike<unknown>) => {
    const session = await sessionIdOf(refreshToken);
    const barrier = await RowLockBarrier.hold('sessions', session.id);

    try {
      const refreshing = refresh(refreshToken).then((r) => r);
      await barrier.waitForWaiters(1);
      const revoking = Promise.resolve(revoke());
      await barrier.waitForWaiters(2);
      await barrier.release();
      const [refreshed] = await Promise.all([refreshing, revoking]);
      return { refreshed, family: session.family };
    } catch (error) {
      await barrier.release().catch(() => undefined);
      throw error;
    }
  };

  const liveInFamily = (family: string) =>
    context.prisma.session.count({ where: { family, revokedAt: null } });

  it('logout racing refresh leaves nothing in the family usable', async () => {
    const device = await login();

    const { refreshed, family } = await race(device.refreshToken, () =>
      http(context)
        .post('/v1/auth/logout')
        .set('authorization', `Bearer ${device.accessToken}`)
        .send({ refreshToken: device.refreshToken })
        .expect(204),
    );

    // The refresh really did win the row and append a child...
    expect(refreshed.status).toBe(200);
    expect(await context.prisma.session.count({ where: { family } })).toBe(2);
    // ...and the logout still covered it.
    expect(await liveInFamily(family)).toBe(0);
    await refresh(refreshed.body.refreshToken as string).expect(401);
  });

  it('logout-all racing refresh leaves no session for the user', async () => {
    const device = await login();
    const other = await login();

    const { refreshed } = await race(device.refreshToken, () =>
      http(context)
        .post('/v1/auth/logout-all')
        .set('authorization', `Bearer ${other.accessToken}`)
        .expect(204),
    );

    expect(refreshed.status).toBe(200);
    expect(
      await context.prisma.session.count({
        where: { userId: tenant.owner.userId, revokedAt: null },
      }),
    ).toBe(0);
    await refresh(refreshed.body.refreshToken as string).expect(401);
    await http(context)
      .get('/v1/auth/me')
      .set('authorization', `Bearer ${refreshed.body.accessToken as string}`)
      .expect(401);
  });

  it('a password reset racing refresh leaves no session for the user', async () => {
    const device = await login();

    await http(context)
      .post('/v1/auth/password-reset/request')
      .send({ email: tenant.owner.email })
      .expect(202);
    const plaintext = 'race-reset-token-known-to-the-test';
    await context.prisma.passwordResetToken.updateMany({
      where: { userId: tenant.owner.userId },
      data: { tokenHash: createHash('sha256').update(plaintext, 'utf8').digest('hex') },
    });

    const { refreshed } = await race(device.refreshToken, () =>
      http(context)
        .post('/v1/auth/password-reset/confirm')
        .send({ token: plaintext, password: 'a-new-password-set-during-the-race' })
        .expect(204),
    );

    expect(refreshed.status).toBe(200);
    expect(
      await context.prisma.session.count({
        where: { userId: tenant.owner.userId, revokedAt: null },
      }),
    ).toBe(0);
    await refresh(refreshed.body.refreshToken as string).expect(401);
  });

  it('two refreshes of one token produce one rotation, and the loser burns the family', async () => {
    const device = await login();
    const session = await sessionIdOf(device.refreshToken);
    const barrier = await RowLockBarrier.hold('sessions', session.id);

    let results;
    try {
      const first = refresh(device.refreshToken).then((r) => r);
      await barrier.waitForWaiters(1);
      const second = refresh(device.refreshToken).then((r) => r);
      await barrier.waitForWaiters(2);
      await barrier.release();
      results = await Promise.all([first, second]);
    } catch (error) {
      await barrier.release().catch(() => undefined);
      throw error;
    }

    expect(results.map((r) => r.status).sort()).toEqual([200, 401]);
    expect(results.find((r) => r.status === 401)?.body.code).toBe('REFRESH_TOKEN_REUSED');
    // Exactly one child was ever appended, and reuse detection revoked the whole chain.
    expect(await context.prisma.session.count({ where: { family: session.family } })).toBe(2);
    expect(await liveInFamily(session.family)).toBe(0);
  });
});
