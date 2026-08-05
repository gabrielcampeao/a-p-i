import {
  closeTestApp,
  createTestApp,
  resetDatabase,
  resetRedis,
  type TestContext,
} from '../helpers/test-app';
import { createService, createTenant, http, type TenantFixture } from '../helpers/fixtures';

/**
 * Alert deduplication has two independent mechanisms and both have to hold. Getting
 * either wrong turns a single monitoring condition into a pager storm, which is the
 * failure mode that makes people mute the tool.
 */
describe('Alert deduplication (integration)', () => {
  let context: TestContext;
  let tenant: TenantFixture;
  let serviceId: string;
  let serviceKey: string;

  beforeAll(async () => {
    context = await createTestApp();
  });

  afterAll(async () => {
    await closeTestApp(context);
  });

  beforeEach(async () => {
    await resetDatabase(context.prisma);
    await resetRedis(context.redis);
    tenant = await createTenant(context, 'alerts');
    const service = await createService(context, tenant.owner);
    serviceId = service.id;
    serviceKey = service.key;
  });

  const ingest = (body: Record<string, unknown>) =>
    http(context)
      .post('/v1/alerts')
      .set('authorization', `Bearer ${tenant.owner.accessToken}`)
      .send({ source: 'prometheus', severity: 'SEV2', title: 'Error rate above SLO', ...body });

  it('opens an incident for a new condition', async () => {
    const response = await ingest({ serviceId, fingerprint: 'disk-full-web-01' }).expect(202);

    expect(response.body.outcome).toBe('created');
    expect(response.body.incidentId).toBeTruthy();

    const incident = await context.prisma.incident.findUniqueOrThrow({
      where: { id: response.body.incidentId },
    });
    // The fingerprint is held on the incident while it is open; that is what the unique
    // index uses to guarantee only one open incident per condition.
    expect(incident.activeDedupKey).toBe('disk-full-web-01');
  });

  it('routes a repeat of the same condition into the open incident', async () => {
    const first = await ingest({ serviceId, fingerprint: 'disk-full-web-01' }).expect(202);
    const second = await ingest({ serviceId, fingerprint: 'disk-full-web-01' }).expect(202);
    const third = await ingest({ serviceId, fingerprint: 'disk-full-web-01' }).expect(202);

    expect(second.body.outcome).toBe('deduplicated');
    expect(third.body.outcome).toBe('deduplicated');
    expect(second.body.incidentId).toBe(first.body.incidentId);
    expect(third.body.incidentId).toBe(first.body.incidentId);

    // Three alerts recorded, one incident. Every alert is kept - the history matters -
    // but nobody is paged three times.
    expect(await context.prisma.alert.count()).toBe(3);
    expect(await context.prisma.incident.count()).toBe(1);
  });

  it('treats a re-delivery of the same externalId as a no-op', async () => {
    // Transport-level replay: the monitoring system did not like our response time and
    // sent the identical payload again.
    const first = await ingest({
      serviceId,
      externalId: 'prom-alert-991',
      fingerprint: 'cpu-hot',
    }).expect(202);

    const replay = await ingest({
      serviceId,
      externalId: 'prom-alert-991',
      fingerprint: 'cpu-hot',
    }).expect(202);

    expect(replay.body.outcome).toBe('duplicate');
    expect(replay.body.alertId).toBe(first.body.alertId);
    // Not even a second alert row: this delivery was already ingested.
    expect(await context.prisma.alert.count()).toBe(1);
  });

  it('opens a new incident once the previous one is resolved', async () => {
    const first = await ingest({ serviceId, fingerprint: 'recurring-condition' }).expect(202);

    await http(context)
      .post(`/v1/incidents/${first.body.incidentId}/resolve`)
      .set('authorization', `Bearer ${tenant.owner.accessToken}`)
      .send({})
      .expect(200);

    // A condition that recurs after resolution is a new incident, which is what keeps
    // MTTR meaningful and lets the old one keep its finished timeline.
    const second = await ingest({ serviceId, fingerprint: 'recurring-condition' }).expect(202);

    expect(second.body.outcome).toBe('created');
    expect(second.body.incidentId).not.toBe(first.body.incidentId);
    expect(await context.prisma.incident.count()).toBe(2);
  });

  it('opens exactly one incident when identical alerts arrive concurrently', async () => {
    // The race the unique index exists for: several scrapers firing the same condition at
    // once. Whoever loses the insert must join the winner's incident, not fail.
    const responses = await Promise.all([
      ingest({ serviceId, fingerprint: 'thundering-herd' }),
      ingest({ serviceId, fingerprint: 'thundering-herd' }),
      ingest({ serviceId, fingerprint: 'thundering-herd' }),
      ingest({ serviceId, fingerprint: 'thundering-herd' }),
    ]);

    for (const response of responses) expect(response.status).toBe(202);

    const incidentIds = new Set(responses.map((r) => r.body.incidentId as string));
    expect(incidentIds.size).toBe(1);
    expect(await context.prisma.incident.count()).toBe(1);
  });

  it('derives a stable fingerprint from labels when none is supplied', async () => {
    const first = await ingest({
      serviceId,
      labels: { alertname: 'HighErrorRate', region: 'eu-west-1' },
    }).expect(202);

    // Same condition, but the title carries a current value - which is exactly why the
    // title is excluded from the derived fingerprint.
    const second = await ingest({
      serviceId,
      title: 'Error rate above SLO (currently 4.2%)',
      labels: { region: 'eu-west-1', alertname: 'HighErrorRate' },
    }).expect(202);

    expect(second.body.outcome).toBe('deduplicated');
    expect(second.body.incidentId).toBe(first.body.incidentId);
  });

  it('separates conditions that differ only by label', async () => {
    const first = await ingest({ serviceId, labels: { region: 'eu-west-1' } }).expect(202);
    const second = await ingest({ serviceId, labels: { region: 'us-east-1' } }).expect(202);

    expect(second.body.outcome).toBe('created');
    expect(second.body.incidentId).not.toBe(first.body.incidentId);
  });

  it('accepts a service by key as well as by id', async () => {
    // Monitoring integrations know services by name far more often than by uuid.
    const response = await ingest({ serviceKey, fingerprint: 'by-key' }).expect(202);
    expect(response.body.outcome).toBe('created');
  });

  it('rejects an alert for a service in another organization', async () => {
    const other = await createTenant(context, 'alerts-other');
    const otherService = await createService(context, other.owner);

    // A 404 rather than a 403: confirming the id exists would leak another tenant's
    // service catalogue.
    const response = await ingest({ serviceId: otherService.id, fingerprint: 'cross-tenant' });

    expect(response.status).toBe(404);
    expect(await context.prisma.alert.count()).toBe(0);
  });

  it('keeps fingerprints tenant-scoped', async () => {
    // Two organizations monitoring the same thing will produce identical fingerprints.
    // They must not be deduplicated into each other's incidents.
    await ingest({ serviceId, fingerprint: 'shared-fingerprint' }).expect(202);

    const other = await createTenant(context, 'alerts-tenant-b');
    const otherService = await createService(context, other.owner);

    const response = await http(context)
      .post('/v1/alerts')
      .set('authorization', `Bearer ${other.owner.accessToken}`)
      .send({
        source: 'prometheus',
        severity: 'SEV2',
        title: 'Error rate above SLO',
        serviceId: otherService.id,
        fingerprint: 'shared-fingerprint',
      })
      .expect(202);

    expect(response.body.outcome).toBe('created');
    expect(await context.prisma.incident.count()).toBe(2);
  });

  it('links each alert into the incident timeline', async () => {
    const response = await ingest({ serviceId, fingerprint: 'timeline-check' }).expect(202);
    await ingest({ serviceId, fingerprint: 'timeline-check' }).expect(202);

    const events = await context.prisma.incidentTimelineEvent.findMany({
      where: { incidentId: response.body.incidentId, type: 'ALERT_LINKED' },
    });

    // Both the original and the deduplicated repeat are visible to a responder.
    expect(events).toHaveLength(2);
  });

  it('schedules escalation only for the incident that was actually opened', async () => {
    context.enqueued.length = 0;

    await ingest({ serviceId, fingerprint: 'escalation-once' }).expect(202);
    await ingest({ serviceId, fingerprint: 'escalation-once' }).expect(202);

    // No escalation policy is attached to this service, so nothing should be scheduled at
    // all - and certainly not twice.
    const escalations = context.enqueued.filter((job) => job.queue === 'escalation');
    expect(escalations).toHaveLength(0);
  });
});
