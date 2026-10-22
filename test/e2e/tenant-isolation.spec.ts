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
 * Cross-tenant access, written as the attack.
 *
 * Two organizations exist. Everything organization A owns is enumerated, and
 * organization B is pointed at every one of those ids on every endpoint that accepts
 * one. Nothing may succeed, and nothing may return 403 either - a 403 would confirm the
 * id is real, which is a slower but perfectly good way to enumerate another tenant's
 * data.
 */
describe('Tenant isolation (e2e)', () => {
  let context: TestContext;
  let alpha: TenantFixture;
  let beta: TenantFixture;

  /** Every resource alpha owns, to be probed from beta. */
  let alphaResources: {
    alertId: string;
    alertIncidentId: string;
    serviceId: string;
    teamId: string;
    policyId: string;
    incidentId: string;
    runbookId: string;
    postmortemId: string;
    webhookId: string;
    apiKeyId: string;
    userId: string;
  };

  beforeAll(async () => {
    context = await createTestApp();
    await resetDatabase(context.prisma);
    await resetRedis(context.redis);

    alpha = await createTenant(context, 'alpha');
    beta = await createTenant(context, 'beta');

    const asAlpha = { authorization: `Bearer ${alpha.owner.accessToken}` };

    const service = await createService(context, alpha.owner, { key: 'alpha-service' });

    const team = await http(context)
      .post('/v1/teams')
      .set(asAlpha)
      .send({ key: 'alpha-team', name: 'Alpha Team' })
      .expect(201);

    const policy = await http(context)
      .post('/v1/escalation-policies')
      .set(asAlpha)
      .send({
        name: 'Alpha policy',
        levels: [{ delayMinutes: 5, targets: [{ type: 'TEAM', teamId: team.body.id }] }],
      })
      .expect(201);

    const incident = await createIncident(context, alpha.owner, service.id, {
      title: 'Alpha private incident',
    });

    await http(context)
      .post(`/v1/incidents/${incident.id}/resolve`)
      .set(asAlpha)
      .send({})
      .expect(200);

    const runbook = await http(context)
      .post('/v1/runbooks')
      .set(asAlpha)
      .send({ name: 'Alpha runbook', steps: [{ title: 'Step one' }] })
      .expect(201);

    const postmortem = await http(context)
      .post('/v1/postmortems')
      .set(asAlpha)
      .send({
        incidentId: incident.id,
        title: 'Alpha postmortem',
        summary: 'Confidential internal analysis that beta must never read.',
        rootCause: 'A cause specific to alpha.',
      })
      .expect(201);

    const webhook = await http(context)
      .post('/v1/webhooks')
      .set(asAlpha)
      // Loopback: allowed in test mode and needs no DNS. Registration resolves the host.
      .send({ url: 'http://127.0.0.1:9/alpha-in', events: ['incident.created'] })
      .expect(201);

    const apiKey = await http(context)
      .post('/v1/api-keys')
      .set(asAlpha)
      .send({ name: 'alpha key', scopes: ['alerts:ingest'] })
      .expect(201);

    const alphaKey = await createApiKey(context, alpha.owner);
    const alert = await http(context)
      .post('/v1/alerts')
      .set('x-api-key', alphaKey)
      .send({
        source: 'prometheus',
        serviceId: service.id,
        severity: 'SEV2',
        title: 'Alpha private alert',
      })
      .expect(202);

    alphaResources = {
      alertId: (alert.body as { alertId: string }).alertId,
      alertIncidentId: (alert.body as { incidentId: string }).incidentId,
      serviceId: service.id,
      teamId: team.body.id as string,
      policyId: policy.body.id as string,
      incidentId: incident.id,
      runbookId: runbook.body.id as string,
      postmortemId: postmortem.body.id as string,
      webhookId: webhook.body.id as string,
      apiKeyId: apiKey.body.id as string,
      userId: alpha.owner.userId,
    };
  });

  afterAll(async () => {
    await closeTestApp(context);
  });

  const asBeta = () => ({ authorization: `Bearer ${beta.owner.accessToken}` });

  describe('reads of another tenant resource', () => {
    it.each([
      ['incident', () => `/v1/incidents/${alphaResources.incidentId}`],
      ['incident timeline', () => `/v1/incidents/${alphaResources.incidentId}/timeline`],
      ['service', () => `/v1/services/${alphaResources.serviceId}`],
      ['team', () => `/v1/teams/${alphaResources.teamId}`],
      ['escalation policy', () => `/v1/escalation-policies/${alphaResources.policyId}`],
      ['runbook', () => `/v1/runbooks/${alphaResources.runbookId}`],
      ['runbook version', () => `/v1/runbooks/${alphaResources.runbookId}/versions/1`],
      ['postmortem', () => `/v1/postmortems/${alphaResources.postmortemId}`],
      ['webhook', () => `/v1/webhooks/${alphaResources.webhookId}`],
      ['webhook deliveries', () => `/v1/webhooks/${alphaResources.webhookId}/deliveries`],
      ['alert', () => `/v1/alerts/${alphaResources.alertId}`],
      ['current runbook version', () => `/v1/runbooks/${alphaResources.runbookId}/current`],
    ])('returns 404 for a foreign %s, never 403', async (_label, path) => {
      const response = await http(context).get(path()).set(asBeta());

      expect(response.status).toBe(404);
      expect(response.body.code).toBe('RESOURCE_NOT_FOUND');
    });
  });

  describe('writes to another tenant resource', () => {
    it('cannot update a foreign incident', async () => {
      const response = await http(context)
        .patch(`/v1/incidents/${alphaResources.incidentId}`)
        .set(asBeta())
        .send({ title: 'Vandalised by beta' })
        .expect(404);

      expect(response.body.code).toBe('RESOURCE_NOT_FOUND');

      const untouched = await context.prisma.incident.findUniqueOrThrow({
        where: { id: alphaResources.incidentId },
      });
      expect(untouched.title).toBe('Alpha private incident');
    });

    it('cannot acknowledge or resolve a foreign incident', async () => {
      await http(context)
        .post(`/v1/incidents/${alphaResources.incidentId}/acknowledge`)
        .set(asBeta())
        .expect(404);

      await http(context)
        .post(`/v1/incidents/${alphaResources.incidentId}/resolve`)
        .set(asBeta())
        .send({})
        .expect(404);
    });

    it('cannot append to a foreign incident timeline', async () => {
      await http(context)
        .post(`/v1/incidents/${alphaResources.incidentId}/notes`)
        .set(asBeta())
        .send({ message: 'Injected note' })
        .expect(404);
    });

    it('cannot update or archive a foreign service', async () => {
      await http(context)
        .patch(`/v1/services/${alphaResources.serviceId}`)
        .set(asBeta())
        .send({ name: 'Renamed by beta' })
        .expect(404);

      await http(context)
        .delete(`/v1/services/${alphaResources.serviceId}`)
        .set(asBeta())
        .expect(404);
    });

    it('cannot delete a foreign team or escalation policy', async () => {
      await http(context).delete(`/v1/teams/${alphaResources.teamId}`).set(asBeta()).expect(404);

      await http(context)
        .delete(`/v1/escalation-policies/${alphaResources.policyId}`)
        .set(asBeta())
        .expect(404);
    });

    it('cannot publish or edit a foreign runbook', async () => {
      await http(context)
        .put(`/v1/runbooks/${alphaResources.runbookId}/steps`)
        .set(asBeta())
        .send({ steps: [{ title: 'Injected step' }] })
        .expect(404);

      await http(context)
        .post(`/v1/runbooks/${alphaResources.runbookId}/versions/1/publish`)
        .set(asBeta())
        .expect(404);
    });

    it('cannot publish a foreign postmortem', async () => {
      await http(context)
        .post(`/v1/postmortems/${alphaResources.postmortemId}/publish`)
        .set(asBeta())
        .expect(404);
    });

    it('cannot revoke a foreign API key', async () => {
      await http(context)
        .delete(`/v1/api-keys/${alphaResources.apiKeyId}`)
        .set(asBeta())
        .expect(404);

      const key = await context.prisma.apiKey.findUniqueOrThrow({
        where: { id: alphaResources.apiKeyId },
      });
      expect(key.revokedAt).toBeNull();
    });

    it('cannot rotate a foreign webhook secret or delete the endpoint', async () => {
      await http(context)
        .post(`/v1/webhooks/${alphaResources.webhookId}/rotate-secret`)
        .set(asBeta())
        .expect(404);

      await http(context)
        .delete(`/v1/webhooks/${alphaResources.webhookId}`)
        .set(asBeta())
        .expect(404);
    });
  });

  describe('cross-tenant references in request bodies', () => {
    it('cannot attach a foreign team to its own service', async () => {
      // The foreign key alone would permit this: only an explicit tenant check stops it.
      const response = await http(context)
        .post('/v1/services')
        .set(asBeta())
        .send({ key: 'beta-borrowed', name: 'Borrowed', ownerTeamId: alphaResources.teamId })
        .expect(404);

      expect(response.body.code).toBe('RESOURCE_NOT_FOUND');
    });

    it('cannot use a foreign escalation policy', async () => {
      await http(context)
        .post('/v1/services')
        .set(asBeta())
        .send({
          key: 'beta-borrowed-policy',
          name: 'Borrowed policy',
          escalationPolicyId: alphaResources.policyId,
        })
        .expect(404);
    });

    it('cannot name a foreign user as an escalation target', async () => {
      // Otherwise beta could page an alpha employee, leaking both the incident and the
      // fact that the account exists.
      const team = await http(context)
        .post('/v1/teams')
        .set(asBeta())
        .send({ key: 'beta-team', name: 'Beta Team' })
        .expect(201);

      await http(context)
        .post('/v1/escalation-policies')
        .set(asBeta())
        .send({
          name: 'Beta policy targeting alpha',
          levels: [{ delayMinutes: 5, targets: [{ type: 'USER', userId: alphaResources.userId }] }],
        })
        .expect(404);

      await http(context)
        .post('/v1/escalation-policies')
        .set(asBeta())
        .send({
          name: 'Beta policy borrowing alpha team',
          levels: [{ delayMinutes: 5, targets: [{ type: 'TEAM', teamId: alphaResources.teamId }] }],
        })
        .expect(404);

      expect(team.body.id).toBeTruthy();
    });

    it('cannot assign an incident to a foreign user', async () => {
      const service = await createService(context, beta.owner, { key: 'beta-service' });
      const incident = await createIncident(context, beta.owner, service.id);

      await http(context)
        .patch(`/v1/incidents/${incident.id}`)
        .set(asBeta())
        .send({ assigneeId: alphaResources.userId })
        .expect(404);
    });

    it('cannot add a foreign user to its own team', async () => {
      const team = await http(context)
        .post('/v1/teams')
        .set(asBeta())
        .send({ key: 'beta-team-2', name: 'Beta Team 2' })
        .expect(201);

      await http(context)
        .post(`/v1/teams/${team.body.id}/members`)
        .set(asBeta())
        .send({ userId: alphaResources.userId })
        .expect(404);
    });

    it('cannot write a postmortem for a foreign incident', async () => {
      await http(context)
        .post('/v1/postmortems')
        .set(asBeta())
        .send({
          incidentId: alphaResources.incidentId,
          title: 'Stolen postmortem',
          summary: 'Attempting to attach to another tenant incident.',
        })
        .expect(404);
    });
  });

  describe('listings', () => {
    it('never include another tenant rows', async () => {
      for (const path of [
        '/v1/incidents',
        '/v1/services',
        '/v1/teams',
        '/v1/escalation-policies',
        '/v1/runbooks',
        '/v1/postmortems',
        '/v1/webhooks',
        '/v1/audit-logs',
        '/v1/alerts',
      ]) {
        const response = await http(context).get(`${path}?limit=100`).set(asBeta()).expect(200);
        const serialised = JSON.stringify(response.body);

        expect(serialised).not.toContain(alphaResources.incidentId);
        expect(serialised).not.toContain(alphaResources.serviceId);
        expect(serialised).not.toContain('Alpha private incident');
        expect(serialised).not.toContain('Confidential internal analysis');
      }
    });

    it.each([
      [
        'incidents filtered by a foreign service',
        () => `/v1/incidents?serviceId=${alphaResources.serviceId}`,
      ],
      [
        // The incident the alpha alert actually opened: filtering by an incident with no
        // alerts would come back empty whether or not the tenant scope held.
        'alerts filtered by the foreign incident they belong to',
        () => `/v1/alerts?incidentId=${alphaResources.alertIncidentId}`,
      ],
      [
        'audit logs filtered by a foreign actor',
        () => `/v1/audit-logs?actorId=${alphaResources.userId}`,
      ],
      ['postmortems', () => '/v1/postmortems'],
      ['runbooks', () => '/v1/runbooks'],
      ['failed jobs', () => '/v1/jobs/failed'],
    ])('returns nothing of the other tenant for %s', async (_label, path) => {
      // A filter naming another tenant's id must narrow the caller's own rows, not widen
      // the query to the other tenant's.
      const response = await http(context).get(path()).set(asBeta()).expect(200);
      const serialized = JSON.stringify(response.body);
      for (const id of Object.values(alphaResources)) expect(serialized).not.toContain(id);
    });

    it('scopes API key listings per tenant', async () => {
      const response = await http(context).get('/v1/api-keys').set(asBeta()).expect(200);
      expect(JSON.stringify(response.body)).not.toContain(alphaResources.apiKeyId);
    });

    it('scopes member listings per tenant', async () => {
      const response = await http(context)
        .get('/v1/organization/members')
        .set(asBeta())
        .expect(200);
      expect(JSON.stringify(response.body)).not.toContain(alpha.owner.email);
    });
  });

  describe('machine credentials', () => {
    it('cannot ingest an alert against another tenant service', async () => {
      const betaKey = await createApiKey(context, beta.owner);

      const response = await http(context).post('/v1/alerts').set('x-api-key', betaKey).send({
        source: 'prometheus',
        serviceId: alphaResources.serviceId,
        severity: 'SEV1',
        title: 'Cross-tenant ingestion attempt',
      });

      expect(response.status).toBe(404);
    });

    it('is bound to the organization that issued it', async () => {
      const betaKey = await createApiKey(context, beta.owner, ['incidents:read']);

      const response = await http(context)
        .get(`/v1/incidents/${alphaResources.incidentId}`)
        .set('x-api-key', betaKey);

      expect(response.status).toBe(404);
    });
  });

  describe('a low-privilege member of one tenant', () => {
    let betaViewer: Actor;

    beforeAll(async () => {
      betaViewer = await addMember(context, beta, 'VIEWER');
    });

    it('cannot reach another tenant data either', async () => {
      // Belt and braces: tenancy is enforced independently of role, so a foreign resource
      // is invisible even to a role that would be allowed to read its own.
      const response = await http(context)
        .get(`/v1/incidents/${alphaResources.incidentId}`)
        .set('authorization', `Bearer ${betaViewer.accessToken}`);

      expect(response.status).toBe(404);
    });
  });
});
