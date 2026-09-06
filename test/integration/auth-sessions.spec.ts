import {
  closeTestApp,
  createTestApp,
  resetDatabase,
  resetRedis,
  type TestContext,
} from '../helpers/test-app';
import { JwtService } from '@nestjs/jwt';
import { SessionService } from '../../src/auth/session.service';
import { TokenService } from '../../src/auth/token.service';
import { AppConfigService } from '../../src/config/app-config.service';
import {
  addMember,
  createTenant,
  http,
  TEST_PASSWORD,
  type TenantFixture,
} from '../helpers/fixtures';

/**
 * Refresh-token rotation and reuse detection.
 *
 * The property under test is the one that makes a stolen refresh token survivable: a
 * token that has already been rotated must never work again, and presenting one must
 * burn every session in that chain rather than quietly issuing new credentials to
 * whoever asked.
 */
describe('Sessions and refresh rotation (integration)', () => {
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
    tenant = await createTenant(context, 'auth');
  });

  const refresh = (token: string) =>
    http(context).post('/v1/auth/refresh').send({ refreshToken: token });

  const callMe = (accessToken: string) =>
    http(context).get('/v1/auth/me').set('authorization', `Bearer ${accessToken}`);

  it('issues a new token pair and invalidates the presented refresh token', async () => {
    const rotated = await refresh(tenant.ownerRefreshToken).expect(200);

    expect(rotated.body.refreshToken).not.toBe(tenant.ownerRefreshToken);
    expect(rotated.body.accessToken).toBeTruthy();
    await callMe(rotated.body.accessToken).expect(200);
  });

  it('detects reuse of a rotated token and revokes the entire chain', async () => {
    const second = await refresh(tenant.ownerRefreshToken).expect(200);

    // The attacker replays the token they captured before the legitimate client rotated.
    const replay = await refresh(tenant.ownerRefreshToken).expect(401);
    expect(replay.body.code).toBe('REFRESH_TOKEN_REUSED');

    // And the legitimate client's current token is burned too. That is the point: we
    // cannot tell which holder is the thief, so neither gets to continue, and the user
    // is forced to re-authenticate.
    const afterBurn = await refresh(second.body.refreshToken).expect(401);
    expect(afterBurn.body.code).toBe('SESSION_REVOKED');

    const sessions = await context.prisma.session.findMany({
      where: { userId: tenant.owner.userId },
    });
    expect(sessions.every((session) => session.revokedAt !== null)).toBe(true);
    expect(sessions.some((s) => s.revokedReason === 'refresh_token_reuse_detected')).toBe(true);
  });

  it('survives a long rotation chain', async () => {
    let token = tenant.ownerRefreshToken;
    for (let i = 0; i < 5; i += 1) {
      const response = await refresh(token).expect(200);
      token = response.body.refreshToken as string;
    }

    // Only the newest token works; every ancestor is spent.
    await refresh(token).expect(200);
  });

  it('resolves concurrent refreshes of the same token to a single winner', async () => {
    // A client with two tabs, or one that retried. Exactly one rotation may succeed;
    // anything else would mean two live chains from one token.
    const [a, b] = await Promise.all([
      refresh(tenant.ownerRefreshToken),
      refresh(tenant.ownerRefreshToken),
    ]);

    const statuses = [a.status, b.status].sort();
    expect(statuses).toEqual([200, 401]);

    const loser = a.status === 401 ? a : b;
    expect(loser.body.code).toBe('REFRESH_TOKEN_REUSED');
  });

  it('rejects a validly signed token whose session no longer exists', async () => {
    // Deleting the row leaves a token that verifies cryptographically but corresponds to
    // nothing. The only way to hold one is to have captured it, so it is treated as reuse.
    await context.prisma.session.deleteMany({ where: { userId: tenant.owner.userId } });

    const response = await refresh(tenant.ownerRefreshToken).expect(401);
    expect(response.body.code).toBe('REFRESH_TOKEN_REUSED');
  });

  it('rejects an expired refresh token', async () => {
    // createdAt moves with it: sessions_expiry_after_creation requires expires_at to be
    // later than created_at, so backdating only the expiry would violate the constraint.
    await context.prisma.session.updateMany({
      where: { userId: tenant.owner.userId },
      data: {
        createdAt: new Date(Date.now() - 60 * 24 * 3_600_000),
        expiresAt: new Date(Date.now() - 1000),
      },
    });

    const response = await refresh(tenant.ownerRefreshToken).expect(401);
    expect(response.body.code).toBe('TOKEN_EXPIRED');
  });

  it('rejects a forged or tampered refresh token', async () => {
    const tampered = `${tenant.ownerRefreshToken.slice(0, -4)}AAAA`;
    const response = await refresh(tampered).expect(401);
    expect(['TOKEN_INVALID', 'REFRESH_TOKEN_REUSED']).toContain(response.body.code);
  });

  it('refuses an access token presented as a refresh token', async () => {
    // Token confusion: the two are signed with different keys and carry a typ claim, so
    // this must fail on both counts.
    const response = await refresh(tenant.owner.accessToken).expect(401);
    expect(response.body.code).toBe('TOKEN_INVALID');
  });

  it('refuses a refresh token presented as an access token', async () => {
    const response = await callMe(tenant.ownerRefreshToken).expect(401);
    expect(response.body.code).toBe('TOKEN_INVALID');
  });

  describe('logout', () => {
    const logout = (accessToken: string, refreshToken: string) =>
      http(context)
        .post('/v1/auth/logout')
        .set('authorization', `Bearer ${accessToken}`)
        .send({ refreshToken });

    const login = async (email: string, slug: string) => {
      const response = await http(context)
        .post('/v1/auth/login')
        .send({ email, password: TEST_PASSWORD, organizationSlug: slug })
        .expect(200);
      return response.body as { accessToken: string; refreshToken: string };
    };

    const liveSessions = (userId: string) =>
      context.prisma.session.count({ where: { userId, revokedAt: null } });

    const logoutAudits = () => context.prisma.auditLog.count({ where: { action: 'user.logout' } });

    it('revokes the chain the refresh token belongs to', async () => {
      await logout(tenant.owner.accessToken, tenant.ownerRefreshToken).expect(204);

      const response = await refresh(tenant.ownerRefreshToken).expect(401);
      expect(response.body.code).toBe('SESSION_REVOKED');

      const rows = await context.prisma.session.findMany({
        where: { userId: tenant.owner.userId },
      });
      expect(rows.every((row) => row.revokedReason === 'user_logout')).toBe(true);
      expect(await logoutAudits()).toBe(1);
    });

    it("refuses to revoke another user's session, even across organizations", async () => {
      // F8. The attacker is fully authenticated as themselves and has obtained the
      // victim's refresh token. Before the fix, logout revoked whatever family the token
      // named, so this ended the victim's session.
      const attackerTenant = await createTenant(context, 'attacker');

      await logout(attackerTenant.owner.accessToken, tenant.ownerRefreshToken).expect(204);

      // Nothing about the victim changed in the database...
      const victimRows = await context.prisma.session.findMany({
        where: { userId: tenant.owner.userId },
      });
      expect(victimRows).toHaveLength(1);
      expect(victimRows[0]?.revokedAt).toBeNull();
      expect(victimRows[0]?.revokedReason).toBeNull();
      // ...the attacker's own session is untouched, and nothing was audited as a logout...
      expect(await liveSessions(attackerTenant.owner.userId)).toBe(1);
      expect(await logoutAudits()).toBe(0);

      // ...and the victim can still rotate.
      await refresh(tenant.ownerRefreshToken).expect(200);
    });

    it("refuses to revoke another member's session inside the same organization", async () => {
      const member = await addMember(context, tenant, 'RESPONDER');

      await logout(member.accessToken, tenant.ownerRefreshToken).expect(204);

      expect(await liveSessions(tenant.owner.userId)).toBe(1);
      await refresh(tenant.ownerRefreshToken).expect(200);
    });

    it('refuses a foreign token that has already been rotated', async () => {
      // An old token from earlier in the victim's chain still names the live family.
      const rotated = await refresh(tenant.ownerRefreshToken).expect(200);
      const attackerTenant = await createTenant(context, 'attacker');

      await logout(attackerTenant.owner.accessToken, tenant.ownerRefreshToken).expect(204);

      await refresh(rotated.body.refreshToken as string).expect(200);
    });

    it('returns 204 and changes nothing for a malformed or tampered token', async () => {
      await logout(tenant.owner.accessToken, 'not-a-real-token').expect(204);
      await logout(tenant.owner.accessToken, `${tenant.ownerRefreshToken.slice(0, -4)}AAAA`).expect(
        204,
      );

      expect(await liveSessions(tenant.owner.userId)).toBe(1);
      expect(await logoutAudits()).toBe(0);
    });

    it('rejects logout without an authenticated caller', async () => {
      await http(context)
        .post('/v1/auth/logout')
        .send({ refreshToken: tenant.ownerRefreshToken })
        .expect(401);
      expect(await liveSessions(tenant.owner.userId)).toBe(1);
    });

    it('treats an expired refresh token as a no-op', async () => {
      // Same claims, same key, but an exp in the past, so verification itself rejects it.
      const jwt = new JwtService();
      const claims = jwt.decode<Record<string, unknown>>(tenant.ownerRefreshToken);
      const expired = jwt.sign(
        {
          ...claims,
          iat: Math.floor(Date.now() / 1000) - 120,
          exp: Math.floor(Date.now() / 1000) - 60,
        },
        { secret: context.app.get(AppConfigService).jwtRefreshSecret, algorithm: 'HS256' },
      );
      expect(() => context.app.get(TokenService).verifyRefreshToken(expired)).toThrow(/expired/);

      await logout(tenant.owner.accessToken, expired).expect(204);
      expect(await liveSessions(tenant.owner.userId)).toBe(1);
      expect(await logoutAudits()).toBe(0);
    });

    it('invalidates the access token of the session that logged out, immediately', async () => {
      await callMe(tenant.owner.accessToken).expect(200);
      await logout(tenant.owner.accessToken, tenant.ownerRefreshToken).expect(204);

      const response = await callMe(tenant.owner.accessToken).expect(401);
      expect(response.body.code).toBe('SESSION_REVOKED');
    });

    it('is idempotent: logging out a revoked chain again is 204 and audits once', async () => {
      // The second call comes from another device of the same user, because the first
      // device's access token died with its session.
      const other = await login(tenant.owner.email, tenant.slug);

      await logout(tenant.owner.accessToken, tenant.ownerRefreshToken).expect(204);
      await logout(other.accessToken, tenant.ownerRefreshToken).expect(204);

      expect(
        await context.prisma.session.count({
          where: { userId: tenant.owner.userId, revokedAt: null },
        }),
      ).toBe(1); // only the other device
      expect(await logoutAudits()).toBe(1);
    });

    it('handles concurrent logouts of the same chain', async () => {
      const devices = await Promise.all(
        Array.from({ length: 5 }, () => login(tenant.owner.email, tenant.slug)),
      );

      const results = await Promise.all(
        devices.map((device) => logout(device.accessToken, tenant.ownerRefreshToken)),
      );

      expect(results.map((r) => r.status)).toEqual([204, 204, 204, 204, 204]);
      const target = await context.prisma.session.findFirstOrThrow({
        where: {
          tokenHash: context.app.get(TokenService).hashRefreshToken(tenant.ownerRefreshToken),
        },
      });
      expect(target.revokedAt).not.toBeNull();
      // The five devices doing the logging out are unaffected.
      expect(await liveSessions(tenant.owner.userId)).toBe(5);
      // Only the request whose UPDATE actually changed rows records the event.
      expect(await logoutAudits()).toBe(1);
    });

    it('cannot be undone by refreshing afterwards', async () => {
      await logout(tenant.owner.accessToken, tenant.ownerRefreshToken).expect(204);

      const response = await refresh(tenant.ownerRefreshToken).expect(401);
      expect(response.body.code).toBe('SESSION_REVOKED');
      // No new session row was issued to whoever presented it.
      expect(await context.prisma.session.count({ where: { userId: tenant.owner.userId } })).toBe(
        1,
      );
    });

    it('never leaves a live chain when logout races refresh', async () => {
      // Whichever wins, the user logged out, so nothing in the family may remain usable.
      // Without the user-row lock, a child appended by the refresh after logout's UPDATE
      // took its snapshot survived the logout. Repeated to give the interleaving a chance.
      for (let round = 0; round < 10; round += 1) {
        const device = await login(tenant.owner.email, tenant.slug);

        const [out, rotated] = await Promise.all([
          logout(device.accessToken, device.refreshToken),
          refresh(device.refreshToken),
        ]);
        expect(out.status).toBe(204);

        if (rotated.status === 200) {
          const child = rotated.body.refreshToken as string;
          const again = await refresh(child).expect(401);
          expect(again.body.code).toBe('SESSION_REVOKED');
        } else {
          expect(rotated.status).toBe(401);
        }
      }

      // Only the registration session, which never logged out, is still live.
      expect(await liveSessions(tenant.owner.userId)).toBe(1);
    });

    it('never leaves a live session when a password reset races refresh', async () => {
      const sessions = context.app.get(SessionService);
      for (let round = 0; round < 10; round += 1) {
        const device = await login(tenant.owner.email, tenant.slug);

        const [, rotated] = await Promise.all([
          sessions.revokeAllForUser(tenant.owner.userId, 'password_reset'),
          refresh(device.refreshToken),
        ]);

        if (rotated.status === 200) {
          await refresh(rotated.body.refreshToken as string).expect(401);
        }
        expect(await liveSessions(tenant.owner.userId)).toBe(0);
      }
    });

    it('ends only the device that logged out, leaving other sessions alive', async () => {
      const laptop = await login(tenant.owner.email, tenant.slug);
      const phone = await login(tenant.owner.email, tenant.slug);

      await logout(laptop.accessToken, laptop.refreshToken).expect(204);

      await refresh(laptop.refreshToken).expect(401);
      await refresh(phone.refreshToken).expect(200);
      // The registration session is a third device and is also still alive.
      await refresh(tenant.ownerRefreshToken).expect(200);
    });

    it('preserves global revocation through logout-all', async () => {
      const second = await login(tenant.owner.email, tenant.slug);
      await http(context)
        .post('/v1/auth/logout-all')
        .set('authorization', `Bearer ${second.accessToken}`)
        .expect(204);

      expect(await liveSessions(tenant.owner.userId)).toBe(0);
      await refresh(second.refreshToken).expect(401);
      await refresh(tenant.ownerRefreshToken).expect(401);
    });

    it('logout-all invalidates access tokens already in circulation', async () => {
      // Without moving tokensValidFrom forward, a stolen access token would stay usable
      // for the rest of its lifetime after the user signed out everywhere.
      await callMe(tenant.owner.accessToken).expect(200);

      await http(context)
        .post('/v1/auth/logout-all')
        .set('authorization', `Bearer ${tenant.owner.accessToken}`)
        .expect(204);

      const response = await callMe(tenant.owner.accessToken).expect(401);
      expect(response.body.code).toBe('SESSION_REVOKED');
    });
  });

  describe('password reset', () => {
    it('reports success for an unknown address, revealing nothing', async () => {
      // This endpoint must not be usable to discover which addresses are registered.
      const unknown = await http(context)
        .post('/v1/auth/password-reset/request')
        .send({ email: 'nobody@nowhere.local' })
        .expect(202);

      const known = await http(context)
        .post('/v1/auth/password-reset/request')
        .send({ email: tenant.owner.email })
        .expect(202);

      expect(unknown.body).toEqual(known.body);
      expect(await context.prisma.passwordResetToken.count()).toBe(1);
    });

    it('consumes the token once and revokes every existing session', async () => {
      await http(context)
        .post('/v1/auth/password-reset/request')
        .send({ email: tenant.owner.email })
        .expect(202);

      // The raw token is only in the email that this project does not send, so the test
      // reconstructs it the way the service stores it: the hash is all we keep.
      const record = await context.prisma.passwordResetToken.findFirstOrThrow({
        where: { userId: tenant.owner.userId },
      });

      // Re-issue a token we know the plaintext of, mirroring what the service would have
      // mailed. This keeps the test honest about the hashing while remaining runnable.
      const plaintext = 'reset-token-known-to-the-test-only';
      const { createHash } = await import('node:crypto');
      await context.prisma.passwordResetToken.update({
        where: { id: record.id },
        data: { tokenHash: createHash('sha256').update(plaintext, 'utf8').digest('hex') },
      });

      const newPassword = 'a-brand-new-sufficiently-long-password';
      await http(context)
        .post('/v1/auth/password-reset/confirm')
        .send({ token: plaintext, password: newPassword })
        .expect(204);

      // Single use.
      await http(context)
        .post('/v1/auth/password-reset/confirm')
        .send({ token: plaintext, password: newPassword })
        .expect(400);

      // Whoever knew the old password, including an attacker, is now locked out.
      await refresh(tenant.ownerRefreshToken).expect(401);
      await callMe(tenant.owner.accessToken).expect(401);

      await http(context)
        .post('/v1/auth/login')
        .send({ email: tenant.owner.email, password: newPassword })
        .expect(200);

      await http(context)
        .post('/v1/auth/login')
        .send({ email: tenant.owner.email, password: TEST_PASSWORD })
        .expect(401);
    });
  });

  it('lists only live sessions', async () => {
    const rotated = await refresh(tenant.ownerRefreshToken).expect(200);

    const response = await http(context)
      .get('/v1/auth/sessions')
      .set('authorization', `Bearer ${rotated.body.accessToken}`)
      .expect(200);

    // The rotated ancestor is history, not an active session.
    expect(response.body).toHaveLength(1);
    expect(response.body[0].ipAddress).toBeDefined();
  });
});
