import {
  closeTestApp,
  createTestApp,
  resetDatabase,
  resetRedis,
  type TestContext,
} from '../helpers/test-app';
import { http } from '../helpers/fixtures';

/**
 * The complete journey a customer actually performs, in order, through the public API
 * only: sign up, describe the estate, configure escalation, receive an alert from
 * monitoring, work the incident, and write it up afterwards.
 *
 * Deliberately one long test rather than many small ones. The value here is that each
 * step consumes what the previous step returned - which is exactly how a real client
 * uses the API, and exactly the sort of mismatch that per-endpoint tests miss.
 */
describe('End-to-end incident response (e2e)', () => {
  let context: TestContext;

  beforeAll(async () => {
    context = await createTestApp();
    await resetDatabase(context.prisma);
    await resetRedis(context.redis);
  });

  afterAll(async () => {
    await closeTestApp(context);
  });

  const PASSWORD = 'an-adequately-long-demo-password';

  it('takes an organization from sign-up to published postmortem', async () => {
    // --- 1. Register the organization and its first user -------------------
    const registration = await http(context)
      .post('/v1/auth/register')
      .send({
        email: 'owner@journey.local',
        password: PASSWORD,
        name: 'Journey Owner',
        organizationName: 'Journey Engineering',
        organizationSlug: 'journey-engineering',
      })
      .expect(201);

    const owner = registration.body as {
      accessToken: string;
      refreshToken: string;
      organizationId: string;
      role: string;
    };
    expect(owner.role).toBe('OWNER');

    const asOwner = () => ({ authorization: `Bearer ${owner.accessToken}` });

    // --- 2. Add a responder ------------------------------------------------
    const invite = await http(context)
      .post('/v1/organization/members')
      .set(asOwner())
      .send({ email: 'responder@journey.local', name: 'On Call', role: 'RESPONDER' })
      .expect(201);

    const responderLogin = await http(context)
      .post('/v1/auth/login')
      .send({
        email: 'responder@journey.local',
        password: (invite.body as { temporaryPassword: string }).temporaryPassword,
      })
      .expect(200);

    const responder = responderLogin.body as { accessToken: string; userId: string };
    const asResponder = () => ({ authorization: `Bearer ${responder.accessToken}` });

    // --- 3. Build a team ---------------------------------------------------
    const team = await http(context)
      .post('/v1/teams')
      .set(asOwner())
      .send({ key: 'platform', name: 'Platform Engineering' })
      .expect(201);

    await http(context)
      .post(`/v1/teams/${team.body.id}/members`)
      .set(asOwner())
      .send({ userId: responder.userId })
      .expect(204);

    // --- 4. Configure an escalation policy ---------------------------------
    const policy = await http(context)
      .post('/v1/escalation-policies')
      .set(asOwner())
      .send({
        name: 'Critical path',
        repeatCount: 1,
        levels: [
          { delayMinutes: 5, targets: [{ type: 'TEAM', teamId: team.body.id }] },
          { delayMinutes: 10, targets: [{ type: 'USER', userId: responder.userId }] },
        ],
      })
      .expect(201);

    expect(policy.body.levels).toHaveLength(2);
    expect(policy.body.levels[0].position).toBe(1);

    // --- 5. Register a service --------------------------------------------
    const serviceResponse = await http(context)
      .post('/v1/services')
      .set(asOwner())
      .send({
        key: 'api-gateway',
        name: 'API Gateway',
        tier: 'TIER1',
        escalationPolicyId: policy.body.id,
      })
      .expect(201);

    // The service inherits the policy, which is what arms escalation later without the
    // alert having to name one.
    expect(serviceResponse.body.escalationPolicyId).toBe(policy.body.id);

    // --- 6. Publish a runbook ---------------------------------------------
    const runbook = await http(context)
      .post('/v1/runbooks')
      .set(asOwner())
      .send({
        name: 'API Gateway failure',
        ownerTeamId: team.body.id,
        steps: [
          { title: 'Check the gateway health endpoint' },
          { title: 'Check recent deployments' },
        ],
      })
      .expect(201);

    await http(context)
      .post(`/v1/runbooks/${runbook.body.id}/versions/1/publish`)
      .set(asOwner())
      .expect(200);

    // --- 7. Mint an ingestion key for monitoring ---------------------------
    const apiKey = await http(context)
      .post('/v1/api-keys')
      .set(asOwner())
      .send({ name: 'prometheus', scopes: ['alerts:ingest'] })
      .expect(201);

    const machineKey = (apiKey.body as { key: string }).key;

    // --- 8. Monitoring raises an alert, which opens an incident ------------
    context.enqueued.length = 0;

    const ingest = await http(context)
      .post('/v1/alerts')
      .set('x-api-key', machineKey)
      .send({
        source: 'prometheus',
        externalId: 'prom-journey-1',
        serviceKey: 'api-gateway',
        severity: 'SEV1',
        title: 'HTTP 5xx rate above 2% for 5 minutes',
        labels: { alertname: 'GatewayErrorRate', env: 'production' },
      })
      .expect(202);

    expect(ingest.body.outcome).toBe('created');
    const incidentId = ingest.body.incidentId as string;

    // SEV1 arms the first escalation level immediately rather than waiting out the
    // configured delay.
    const escalation = context.enqueued.find((job) => job.queue === 'escalation');
    expect(escalation).toBeDefined();
    expect(escalation?.options?.delay).toBe(0);

    // --- 9. A repeat of the same condition must not open a second incident -
    const repeat = await http(context)
      .post('/v1/alerts')
      .set('x-api-key', machineKey)
      .send({
        source: 'prometheus',
        externalId: 'prom-journey-2',
        serviceKey: 'api-gateway',
        severity: 'SEV1',
        title: 'HTTP 5xx rate above 2% for 5 minutes',
        labels: { alertname: 'GatewayErrorRate', env: 'production' },
      })
      .expect(202);

    expect(repeat.body.outcome).toBe('deduplicated');
    expect(repeat.body.incidentId).toBe(incidentId);

    // --- 10. The responder picks it up -------------------------------------
    const acknowledged = await http(context)
      .post(`/v1/incidents/${incidentId}/acknowledge`)
      .set(asResponder())
      .expect(200);

    expect(acknowledged.body.status).toBe('INVESTIGATING');
    expect(acknowledged.body.acknowledgedAt).toBeTruthy();

    // --- 11. Work the incident through the lifecycle -----------------------
    await http(context)
      .post(`/v1/incidents/${incidentId}/notes`)
      .set(asResponder())
      .send({ message: 'Following the API Gateway failure runbook.' })
      .expect(204);

    await http(context)
      .patch(`/v1/incidents/${incidentId}`)
      .set(asResponder())
      .send({ status: 'IDENTIFIED' })
      .expect(200);

    const mitigating = await http(context)
      .patch(`/v1/incidents/${incidentId}`)
      .set(asResponder())
      .send({ status: 'MITIGATING' })
      .expect(200);

    const resolved = await http(context)
      .post(`/v1/incidents/${incidentId}/resolve`)
      .set(asResponder())
      .send({ expectedVersion: mitigating.body.version })
      .expect(200);

    expect(resolved.body.status).toBe('RESOLVED');
    expect(resolved.body.resolvedAt).toBeTruthy();

    // --- 12. The timeline tells the whole story ----------------------------
    const timeline = await http(context)
      .get(`/v1/incidents/${incidentId}/timeline?order=asc&limit=50`)
      .set(asResponder())
      .expect(200);

    const types = (timeline.body.data as Array<{ type: string }>).map((e) => e.type);
    expect(types).toEqual(
      expect.arrayContaining([
        'CREATED',
        'ALERT_LINKED',
        'ACKNOWLEDGED',
        'NOTE_ADDED',
        'STATUS_CHANGED',
        'RESOLVED',
      ]),
    );

    // --- 13. Write the postmortem ------------------------------------------
    const postmortem = await http(context)
      .post('/v1/postmortems')
      .set(asResponder())
      .send({
        incidentId,
        title: 'Gateway 5xx spike',
        summary: 'A bad deploy raised the error rate above the SLO for eleven minutes.',
        impact: 'Approximately 3% of checkout requests failed.',
        rootCause: 'A misconfigured upstream timeout shipped with the 14:02 deploy.',
        resolution: 'Rolled back, then re-deployed with the timeout set explicitly.',
        actionItems: [{ description: 'Add a timeout assertion to the smoke test', status: 'open' }],
      })
      .expect(201);

    const published = await http(context)
      .post(`/v1/postmortems/${postmortem.body.id}/publish`)
      .set(asOwner())
      .expect(200);

    expect(published.body.status).toBe('PUBLISHED');

    // A published postmortem is frozen.
    const edit = await http(context)
      .patch(`/v1/postmortems/${postmortem.body.id}`)
      .set(asOwner())
      .send({ summary: 'Quietly rewriting history after everyone has read it.' })
      .expect(409);
    expect(edit.body.code).toBe('POSTMORTEM_IMMUTABLE');

    // --- 14. The audit trail records the whole thing ------------------------
    const audit = await http(context).get('/v1/audit-logs?limit=100').set(asOwner()).expect(200);

    const actions = (audit.body.data as Array<{ action: string }>).map((e) => e.action);
    expect(actions).toEqual(
      expect.arrayContaining([
        'organization.created',
        'member.invited',
        'team.created',
        'escalation_policy.created',
        'service.created',
        'runbook.published',
        'api_key.created',
        'alert.ingested',
        'incident.acknowledged',
        'incident.resolved',
        'postmortem.created',
        'postmortem.published',
      ]),
    );

    // --- 15. Close the incident --------------------------------------------
    const closed = await http(context)
      .post(`/v1/incidents/${incidentId}/close`)
      .set(asResponder())
      .send({})
      .expect(200);

    expect(closed.body.status).toBe('CLOSED');
    expect(closed.body.closedAt).toBeTruthy();
    // Closing preserves the resolution time, which is what MTTR is computed from.
    expect(closed.body.resolvedAt).toBeTruthy();
  });

  it('reports ready once both dependencies answer', async () => {
    const response = await http(context).get('/health/ready').expect(200);

    expect(response.body.status).toBe('ok');
    expect(response.body.dependencies.database.status).toBe('up');
    expect(response.body.dependencies.redis.status).toBe('up');
  });
});
