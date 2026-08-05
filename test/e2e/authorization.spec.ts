import {
  closeTestApp,
  createTestApp,
  resetDatabase,
  resetRedis,
  type TestContext,
} from '../helpers/test-app';
import {
  addMember,
  createApiKey,
  createIncident,
  createService,
  createTenant,
  http,
  type Actor,
  type TenantFixture,
} from '../helpers/fixtures';

/**
 * Authorization, privilege escalation and credential abuse - the negative cases.
 *
 * Every test here is something an attacker or a careless client would actually try.
 */
describe('Authorization and privilege escalation (e2e)', () => {
  let context: TestContext;
  let tenant: TenantFixture;
  let admin: Actor;
  let responder: Actor;
  let viewer: Actor;
  let serviceId: string;

  beforeAll(async () => {
    context = await createTestApp();
    await resetDatabase(context.prisma);
    await resetRedis(context.redis);

    tenant = await createTenant(context, 'rbac');
    admin = await addMember(context, tenant, 'ADMIN');
    responder = await addMember(context, tenant, 'RESPONDER');
    viewer = await addMember(context, tenant, 'VIEWER');
    serviceId = (await createService(context, tenant.owner)).id;
  });

  afterAll(async () => {
    await closeTestApp(context);
  });

  const as = (actor: Actor) => ({ authorization: `Bearer ${actor.accessToken}` });

  describe('VIEWER', () => {
    it('can read', async () => {
      await http(context).get('/v1/incidents').set(as(viewer)).expect(200);
      await http(context).get('/v1/services').set(as(viewer)).expect(200);
      await http(context).get('/v1/runbooks').set(as(viewer)).expect(200);
    });

    it('cannot open an incident', async () => {
      const response = await http(context)
        .post('/v1/incidents')
        .set(as(viewer))
        .send({ title: 'Viewer should not be able to do this', severity: 'SEV3', serviceId })
        .expect(403);

      expect(response.body.code).toBe('INSUFFICIENT_ROLE');
      expect(response.body.details.missing).toContain('incident:write');
    });

    it('cannot acknowledge or resolve', async () => {
      const incident = await createIncident(context, responder, serviceId);

      await http(context)
        .post(`/v1/incidents/${incident.id}/acknowledge`)
        .set(as(viewer))
        .expect(403);

      await http(context)
        .post(`/v1/incidents/${incident.id}/resolve`)
        .set(as(viewer))
        .send({})
        .expect(403);
    });

    it('cannot read the audit trail', async () => {
      await http(context).get('/v1/audit-logs').set(as(viewer)).expect(403);
    });

    it('cannot create services, teams or credentials', async () => {
      await http(context)
        .post('/v1/services')
        .set(as(viewer))
        .send({ key: 'viewer-svc', name: 'Nope' })
        .expect(403);

      await http(context)
        .post('/v1/teams')
        .set(as(viewer))
        .send({ key: 'viewer-team', name: 'Nope' })
        .expect(403);

      await http(context)
        .post('/v1/api-keys')
        .set(as(viewer))
        .send({ name: 'nope', scopes: ['alerts:ingest'] })
        .expect(403);
    });
  });

  describe('RESPONDER', () => {
    it('can work incidents', async () => {
      const incident = await createIncident(context, responder, serviceId);

      await http(context)
        .post(`/v1/incidents/${incident.id}/acknowledge`)
        .set(as(responder))
        .expect(200);

      await http(context)
        .post(`/v1/incidents/${incident.id}/resolve`)
        .set(as(responder))
        .send({})
        .expect(200);
    });

    it('cannot change the configuration that decides who gets paged', async () => {
      // A responder who could edit escalation policies could route their own pages away.
      await http(context)
        .post('/v1/escalation-policies')
        .set(as(responder))
        .send({ name: 'Responder policy', levels: [{ delayMinutes: 5, targets: [] }] })
        .expect(403);

      await http(context)
        .patch(`/v1/services/${serviceId}`)
        .set(as(responder))
        .send({ name: 'Renamed' })
        .expect(403);
    });

    it('cannot read the audit trail or manage webhooks', async () => {
      await http(context).get('/v1/audit-logs').set(as(responder)).expect(403);
      await http(context).get('/v1/webhooks').set(as(responder)).expect(403);
    });
  });

  describe('ADMIN', () => {
    it('can manage the operational configuration', async () => {
      await http(context)
        .post('/v1/teams')
        .set(as(admin))
        .send({ key: 'admin-team', name: 'Admin Team' })
        .expect(201);

      await http(context).get('/v1/audit-logs').set(as(admin)).expect(200);
      await http(context).get('/v1/jobs/failed').set(as(admin)).expect(200);
    });

    it('cannot invite members or change roles', async () => {
      await http(context)
        .post('/v1/organization/members')
        .set(as(admin))
        .send({ email: 'sneaky@rbac.local', name: 'Sneaky', role: 'OWNER' })
        .expect(403);

      await http(context)
        .patch(`/v1/organization/members/${viewer.userId}/role`)
        .set(as(admin))
        .send({ role: 'ADMIN' })
        .expect(403);
    });

    it('cannot update organization settings', async () => {
      await http(context)
        .patch('/v1/organization')
        .set(as(admin))
        .send({ name: 'Renamed by admin' })
        .expect(403);
    });
  });

  describe('privilege escalation', () => {
    it('an owner cannot demote the last owner', async () => {
      // An organization with no owner is unadministrable and unrecoverable.
      const response = await http(context)
        .patch(`/v1/organization/members/${tenant.owner.userId}/role`)
        .set(as(tenant.owner))
        .send({ role: 'ADMIN' })
        .expect(422);

      expect(response.body.code).toBe('LAST_OWNER');
    });

    it('an owner cannot remove the last owner', async () => {
      await http(context)
        .delete(`/v1/organization/members/${tenant.owner.userId}`)
        .set(as(tenant.owner))
        .expect(422);
    });

    it('a role change takes effect on the very next request', async () => {
      // The access token still says RESPONDER; the membership is re-read on every request
      // precisely so a demotion is not delayed by the token lifetime.
      const target = await addMember(context, tenant, 'RESPONDER');

      await http(context)
        .post('/v1/incidents')
        .set(as(target))
        .send({ title: 'Allowed while responder', severity: 'SEV3', serviceId })
        .expect(201);

      await http(context)
        .patch(`/v1/organization/members/${target.userId}/role`)
        .set(as(tenant.owner))
        .send({ role: 'VIEWER' })
        .expect(204);

      const afterDemotion = await http(context)
        .post('/v1/incidents')
        .set(as(target))
        .send({ title: 'Should now be refused', severity: 'SEV3', serviceId })
        .expect(403);

      expect(afterDemotion.body.code).toBe('INSUFFICIENT_ROLE');
    });

    it('removing a member invalidates their token immediately', async () => {
      const target = await addMember(context, tenant, 'RESPONDER');
      await http(context).get('/v1/auth/me').set(as(target)).expect(200);

      await http(context)
        .delete(`/v1/organization/members/${target.userId}`)
        .set(as(tenant.owner))
        .expect(204);

      const response = await http(context).get('/v1/auth/me').set(as(target)).expect(401);
      expect(response.body.code).toBe('NOT_A_MEMBER');
    });

    it('a role cannot be smuggled in through the registration body', async () => {
      // Mass assignment: forbidNonWhitelisted rejects the unexpected property outright.
      const response = await http(context)
        .post('/v1/auth/register')
        .send({
          email: 'massassign@rbac.local',
          password: 'a-sufficiently-long-test-password',
          name: 'Mass Assign',
          organizationName: 'Mass assignment test',
          role: 'OWNER',
          organizationId: tenant.organizationId,
        })
        .expect(400);

      expect(response.body.code).toBe('VALIDATION_FAILED');
    });

    it('an incident cannot be created with a forged organization id', async () => {
      const other = await createTenant(context, 'rbac-other');

      const response = await http(context)
        .post('/v1/incidents')
        .set(as(responder))
        .send({
          title: 'Forged tenant',
          severity: 'SEV3',
          serviceId,
          organizationId: other.organizationId,
        })
        .expect(400);

      expect(response.body.code).toBe('VALIDATION_FAILED');
    });
  });

  describe('token handling', () => {
    it.each([
      ['a garbage token', 'not-a-jwt'],
      ['an empty bearer', ''],
      [
        'a token signed with another key',
        'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJhdHRhY2tlciIsIm9yZyI6ImZha2UiLCJyb2xlIjoiT1dORVIiLCJ0eXAiOiJhY2Nlc3MifQ.wrong-signature',
      ],
    ])('rejects %s', async (_label, token) => {
      const response = await http(context)
        .get('/v1/incidents')
        .set('authorization', `Bearer ${token}`)
        .expect(401);

      expect(['UNAUTHENTICATED', 'TOKEN_INVALID']).toContain(response.body.code);
    });

    it('rejects an expired access token', async () => {
      // Backdating tokensValidFrom is how the application invalidates tokens already in
      // circulation; presenting one afterwards must fail.
      const target = await addMember(context, tenant, 'RESPONDER');
      await context.prisma.user.update({
        where: { id: target.userId },
        data: { tokensValidFrom: new Date(Date.now() + 60_000) },
      });

      const response = await http(context).get('/v1/auth/me').set(as(target)).expect(401);
      expect(response.body.code).toBe('SESSION_REVOKED');
    });
  });

  describe('API keys', () => {
    it('are accepted only on the endpoints that opt in', async () => {
      const key = await createApiKey(context, tenant.owner, ['alerts:ingest', 'incidents:read']);

      await http(context).get('/v1/incidents').set('x-api-key', key).expect(200);

      // A leaked ingestion key must not be able to wander into account management.
      const refused = await http(context)
        .get('/v1/organization/members')
        .set('x-api-key', key)
        .expect(401);

      expect(refused.body.code).toBe('INSUFFICIENT_SCOPE');
    });

    it('are limited to their scopes', async () => {
      const ingestOnly = await createApiKey(context, tenant.owner, ['alerts:ingest']);

      const response = await http(context)
        .get('/v1/incidents')
        .set('x-api-key', ingestOnly)
        .expect(403);

      expect(response.body.code).toBe('INSUFFICIENT_SCOPE');
    });

    it('stop working the moment they are revoked', async () => {
      const created = await http(context)
        .post('/v1/api-keys')
        .set(as(tenant.owner))
        .send({ name: 'to be revoked', scopes: ['incidents:read'] })
        .expect(201);

      const key = created.body.key as string;
      await http(context).get('/v1/incidents').set('x-api-key', key).expect(200);

      await http(context)
        .delete(`/v1/api-keys/${created.body.id}`)
        .set(as(tenant.owner))
        .expect(204);

      await http(context).get('/v1/incidents').set('x-api-key', key).expect(401);
    });

    it('are stored hashed, so the database never holds a working credential', async () => {
      const created = await http(context)
        .post('/v1/api-keys')
        .set(as(tenant.owner))
        .send({ name: 'hashing check', scopes: ['incidents:read'] })
        .expect(201);

      const key = created.body.key as string;
      const row = await context.prisma.apiKey.findUniqueOrThrow({
        where: { id: created.body.id as string },
      });

      expect(row.keyHash).not.toBe(key);
      expect(row.keyHash).toMatch(/^[0-9a-f]{64}$/);
      expect(key).toContain(row.prefix);

      // And it is never returned again.
      const listed = await http(context).get('/v1/api-keys').set(as(tenant.owner)).expect(200);
      expect(JSON.stringify(listed.body)).not.toContain(key);
    });

    it.each([
      ['an unknown key', 'so_deadbeefcafe_totally-made-up-secret-value'],
      ['a malformed key', 'not-a-key'],
      ['an empty key', ''],
    ])('rejects %s', async (_label, key) => {
      const response = await http(context).get('/v1/incidents').set('x-api-key', key);
      expect(response.status).toBe(401);
    });

    it('cannot be created with an unknown scope', async () => {
      await http(context)
        .post('/v1/api-keys')
        .set(as(tenant.owner))
        .send({ name: 'overreach', scopes: ['*'] })
        .expect(400);
    });
  });

  describe('error responses', () => {
    it('never leak internal details', async () => {
      const response = await http(context)
        .get('/v1/incidents/00000000-0000-4000-8000-000000000000')
        .set(as(viewer))
        .expect(404);

      const serialised = JSON.stringify(response.body);
      expect(serialised).not.toMatch(/prisma|postgres|at Object|node_modules|SELECT/i);
      expect(Object.keys(response.body).sort()).toEqual([
        'code',
        'message',
        'requestId',
        'statusCode',
      ]);
    });

    it('rejects a non-uuid path parameter before reaching the database', async () => {
      const response = await http(context)
        .get('/v1/incidents/not-a-uuid')
        .set(as(viewer))
        .expect(400);

      expect(response.body.code).toBe('VALIDATION_FAILED');
    });

    it('rejects a body larger than the configured limit', async () => {
      const response = await http(context)
        .post('/v1/incidents')
        .set(as(responder))
        .send({ title: 'Large', severity: 'SEV3', serviceId, description: 'x'.repeat(400_000) });

      expect([400, 413]).toContain(response.status);
    });
  });
});
