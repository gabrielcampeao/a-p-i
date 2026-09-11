import { TokenService } from '../../src/auth/token.service';
import {
  closeTestApp,
  createTestApp,
  resetDatabase,
  resetRedis,
  type TestContext,
} from '../helpers/test-app';
import {
  createApiKey,
  createService,
  createTenant,
  http,
  TEST_PASSWORD,
  type TenantFixture,
} from '../helpers/fixtures';

/**
 * Membership across organizations: invitations to existing accounts, and sessions that
 * stay in the organization they were signed into.
 *
 * Both were defects found against a real database. Inviting an existing account attached
 * it to the inviter's organization with no consent, and refreshing a session silently
 * moved a multi-organization user back into their oldest organization.
 */
describe('Memberships and invitations (integration)', () => {
  let context: TestContext;
  let alpha: TenantFixture;
  let beta: TenantFixture;

  beforeAll(async () => {
    context = await createTestApp();
  });

  afterAll(async () => {
    await closeTestApp(context);
  });

  beforeEach(async () => {
    await resetDatabase(context.prisma);
    await resetRedis(context.redis);
    alpha = await createTenant(context, 'alpha');
    beta = await createTenant(context, 'beta');
  });

  const bearer = (token: string) => ({ authorization: `Bearer ${token}` });

  /** Alpha's owner invites beta's owner, who already has an account. */
  const inviteBetaOwnerToAlpha = async (role = 'RESPONDER') => {
    const response = await http(context)
      .post('/v1/organization/members')
      .set(bearer(alpha.owner.accessToken))
      .send({ email: beta.owner.email, name: 'Ignored for existing accounts', role })
      .expect(201);
    return response.body as { status: string; invitationId: string };
  };

  const membershipsOf = (userId: string) =>
    context.prisma.membership.findMany({ where: { userId }, select: { organizationId: true } });

  describe('inviting an existing account', () => {
    it('creates a pending invitation, not a membership', async () => {
      const body = await inviteBetaOwnerToAlpha();

      expect(body.status).toBe('invited');
      expect(body).not.toHaveProperty('userId');
      expect(body).not.toHaveProperty('temporaryPassword');
      expect(await membershipsOf(beta.owner.userId)).toEqual([
        { organizationId: beta.organizationId },
      ]);

      // Not a member means not listable and not assignable.
      const members = await http(context)
        .get('/v1/organization/members')
        .set(bearer(alpha.owner.accessToken))
        .expect(200);
      expect(JSON.stringify(members.body)).not.toContain(beta.owner.email);

      const service = await createService(context, alpha.owner);
      await http(context)
        .post('/v1/incidents')
        .set(bearer(alpha.owner.accessToken))
        .send({
          serviceId: service.id,
          title: 'Try to page a stranger',
          severity: 'SEV2',
          assigneeId: beta.owner.userId,
        })
        .expect(404);
    });

    it('lets the invitee see and accept it, which creates the membership', async () => {
      const { invitationId } = await inviteBetaOwnerToAlpha('RESPONDER');

      const listed = await http(context)
        .get('/v1/invitations')
        .set(bearer(beta.owner.accessToken))
        .expect(200);
      expect(listed.body).toHaveLength(1);
      expect(listed.body[0].organization.slug).toBe(alpha.slug);
      expect(listed.body[0].role).toBe('RESPONDER');

      const accepted = await http(context)
        .post(`/v1/invitations/${invitationId}/accept`)
        .set(bearer(beta.owner.accessToken))
        .expect(201);
      expect(accepted.body).toEqual({ organizationId: alpha.organizationId });

      const joined = await context.prisma.membership.findUniqueOrThrow({
        where: {
          organizationId_userId: {
            organizationId: alpha.organizationId,
            userId: beta.owner.userId,
          },
        },
      });
      expect(joined.role).toBe('RESPONDER');
      expect(await context.prisma.invitation.count()).toBe(0);
      expect(
        await context.prisma.auditLog.count({
          where: { organizationId: alpha.organizationId, action: 'member.invitation_accepted' },
        }),
      ).toBe(1);
    });

    it("refuses to let anyone else accept or decline someone's invitation", async () => {
      const { invitationId } = await inviteBetaOwnerToAlpha();

      // Alpha's owner created it but is not the invitee.
      await http(context)
        .post(`/v1/invitations/${invitationId}/accept`)
        .set(bearer(alpha.owner.accessToken))
        .expect(404);
      await http(context)
        .delete(`/v1/invitations/${invitationId}`)
        .set(bearer(alpha.owner.accessToken))
        .expect(404);
      // Nor does it show up in anyone else's list.
      const listed = await http(context)
        .get('/v1/invitations')
        .set(bearer(alpha.owner.accessToken))
        .expect(200);
      expect(listed.body).toEqual([]);

      expect(await context.prisma.invitation.count()).toBe(1);
      expect(await membershipsOf(alpha.owner.userId)).toHaveLength(1);
    });

    it('refuses an API key', async () => {
      const { invitationId } = await inviteBetaOwnerToAlpha();
      const key = await createApiKey(context, beta.owner, ['incidents:read']);

      await http(context)
        .post(`/v1/invitations/${invitationId}/accept`)
        .set('x-api-key', key)
        .expect(401);
      expect(await context.prisma.invitation.count()).toBe(1);
    });

    it('does not accept an expired invitation', async () => {
      const { invitationId } = await inviteBetaOwnerToAlpha();
      await context.prisma.invitation.update({
        where: { id: invitationId },
        data: {
          createdAt: new Date(Date.now() - 10 * 86_400_000),
          expiresAt: new Date(Date.now() - 1000),
        },
      });

      await http(context)
        .post(`/v1/invitations/${invitationId}/accept`)
        .set(bearer(beta.owner.accessToken))
        .expect(404);
      expect(await membershipsOf(beta.owner.userId)).toHaveLength(1);
    });

    it('can be declined', async () => {
      const { invitationId } = await inviteBetaOwnerToAlpha();

      await http(context)
        .delete(`/v1/invitations/${invitationId}`)
        .set(bearer(beta.owner.accessToken))
        .expect(204);

      await http(context)
        .post(`/v1/invitations/${invitationId}/accept`)
        .set(bearer(beta.owner.accessToken))
        .expect(404);
      expect(await membershipsOf(beta.owner.userId)).toHaveLength(1);
    });

    it('turns concurrent accepts into exactly one membership', async () => {
      const { invitationId } = await inviteBetaOwnerToAlpha();

      const results = await Promise.all(
        Array.from({ length: 5 }, () =>
          http(context)
            .post(`/v1/invitations/${invitationId}/accept`)
            .set(bearer(beta.owner.accessToken)),
        ),
      );

      expect(results.filter((r) => r.status === 201)).toHaveLength(1);
      expect(results.filter((r) => r.status === 404)).toHaveLength(4);
      expect(await membershipsOf(beta.owner.userId)).toHaveLength(2);
      expect(
        await context.prisma.auditLog.count({ where: { action: 'member.invitation_accepted' } }),
      ).toBe(1);
    });

    it('refreshes a repeated invitation instead of stacking them', async () => {
      await inviteBetaOwnerToAlpha('VIEWER');
      await inviteBetaOwnerToAlpha('RESPONDER');

      const rows = await context.prisma.invitation.findMany();
      expect(rows).toHaveLength(1);
      expect(rows[0]?.role).toBe('RESPONDER');
    });

    it('still reports an existing member as a conflict', async () => {
      const { invitationId } = await inviteBetaOwnerToAlpha();
      await http(context)
        .post(`/v1/invitations/${invitationId}/accept`)
        .set(bearer(beta.owner.accessToken))
        .expect(201);

      await http(context)
        .post('/v1/organization/members')
        .set(bearer(alpha.owner.accessToken))
        .send({ email: beta.owner.email, name: 'Again', role: 'VIEWER' })
        .expect(409);
    });
  });

  describe('sessions of a user in several organizations', () => {
    const joinAlphaAndSignIntoIt = async () => {
      const { invitationId } = await inviteBetaOwnerToAlpha('RESPONDER');
      await http(context)
        .post(`/v1/invitations/${invitationId}/accept`)
        .set(bearer(beta.owner.accessToken))
        .expect(201);

      const login = await http(context)
        .post('/v1/auth/login')
        .send({ email: beta.owner.email, password: TEST_PASSWORD, organizationSlug: alpha.slug })
        .expect(200);
      return login.body as { accessToken: string; refreshToken: string; organizationId: string };
    };

    it('keeps refreshing into the organization the session was signed into', async () => {
      // Beta is this user's oldest membership; the old refresh picked it every time.
      const session = await joinAlphaAndSignIntoIt();
      expect(session.organizationId).toBe(alpha.organizationId);

      let refreshToken = session.refreshToken;
      for (let i = 0; i < 3; i += 1) {
        const refreshed = await http(context)
          .post('/v1/auth/refresh')
          .send({ refreshToken })
          .expect(200);
        expect(refreshed.body.organizationId).toBe(alpha.organizationId);
        expect(refreshed.body.role).toBe('RESPONDER');
        refreshToken = refreshed.body.refreshToken as string;

        const me = await http(context)
          .get('/v1/auth/me')
          .set(bearer(refreshed.body.accessToken as string))
          .expect(200);
        expect(me.body.organizationId).toBe(alpha.organizationId);
      }
    });

    it('ends the session when the user is removed from that organization', async () => {
      const session = await joinAlphaAndSignIntoIt();

      await http(context)
        .delete(`/v1/organization/members/${beta.owner.userId}`)
        .set(bearer(alpha.owner.accessToken))
        .expect(204);

      const refreshed = await http(context)
        .post('/v1/auth/refresh')
        .send({ refreshToken: session.refreshToken })
        .expect(401);
      expect(refreshed.body.code).toBe('NOT_A_MEMBER');

      // The user's own organization is untouched.
      await http(context).get('/v1/auth/me').set(bearer(beta.owner.accessToken)).expect(200);
    });

    it("rejects an access token whose organization does not match its session's", async () => {
      // A validly signed token that names alpha but carries the id of a session signed
      // into beta. Only reachable with the signing key, but the binding is cheap to check.
      const session = await context.prisma.session.findFirstOrThrow({
        where: { userId: beta.owner.userId, organizationId: beta.organizationId },
      });
      await joinAlphaAndSignIntoIt();

      const forged = context.app.get(TokenService).signAccessToken({
        userId: beta.owner.userId,
        organizationId: alpha.organizationId,
        role: 'RESPONDER',
        sessionId: session.id,
      });

      const response = await http(context).get('/v1/auth/me').set(bearer(forged)).expect(401);
      expect(response.body.code).toBe('SESSION_REVOKED');
    });

    it('pins a legacy session with no organization when the answer is unambiguous', async () => {
      await context.prisma.session.updateMany({
        where: { userId: alpha.owner.userId },
        data: { organizationId: null },
      });

      const refreshed = await http(context)
        .post('/v1/auth/refresh')
        .send({ refreshToken: alpha.ownerRefreshToken })
        .expect(200);
      expect(refreshed.body.organizationId).toBe(alpha.organizationId);

      const child = await context.prisma.session.findFirstOrThrow({
        where: { userId: alpha.owner.userId, rotatedAt: null },
      });
      expect(child.organizationId).toBe(alpha.organizationId);
    });

    it('makes a legacy session of a multi-organization user sign in again', async () => {
      await joinAlphaAndSignIntoIt();
      await context.prisma.session.updateMany({
        where: { userId: beta.owner.userId },
        data: { organizationId: null },
      });

      const response = await http(context)
        .post('/v1/auth/refresh')
        .send({ refreshToken: beta.ownerRefreshToken })
        .expect(401);
      expect(response.body.code).toBe('NOT_A_MEMBER');
    });
  });
});
