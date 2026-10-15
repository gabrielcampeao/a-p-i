import {
  closeTestApp,
  createTestApp,
  resetDatabase,
  resetRedis,
  type TestContext,
} from '../helpers/test-app';
import {
  addMember,
  createIncident,
  createService,
  createTenant,
  http,
  type TenantFixture,
} from '../helpers/fixtures';

describe('Incident lifecycle (integration)', () => {
  let context: TestContext;
  let tenant: TenantFixture;
  let serviceId: string;

  beforeAll(async () => {
    context = await createTestApp();
  });

  afterAll(async () => {
    await closeTestApp(context);
  });

  beforeEach(async () => {
    await resetDatabase(context.prisma);
    await resetRedis(context.redis);
    tenant = await createTenant(context, 'lifecycle');
    serviceId = (await createService(context, tenant.owner)).id;
  });

  const auth = () => ({ authorization: `Bearer ${tenant.owner.accessToken}` });

  const patch = (id: string, body: Record<string, unknown>) =>
    http(context).patch(`/v1/incidents/${id}`).set(auth()).send(body);

  describe('transactional outbox', () => {
    it('commits the incident and its event together, or neither', async () => {
      const { OutboxService } = await import('../../src/common/events/outbox.service');
      const record = jest
        .spyOn(context.app.get(OutboxService), 'record')
        .mockRejectedValueOnce(new Error('outbox write failed'));

      try {
        await http(context)
          .post('/v1/incidents')
          .set(auth())
          .send({ title: 'Must not half-exist', severity: 'SEV2', serviceId })
          .expect(500);
      } finally {
        record.mockRestore();
      }

      // No incident without its event: the webhook subscribers would never hear of it.
      const where = { organizationId: tenant.organizationId };
      expect(await context.prisma.incident.count({ where })).toBe(0);
      expect(await context.prisma.outboxEvent.count({ where })).toBe(0);
      expect(
        await context.prisma.auditLog.count({ where: { ...where, action: 'incident.created' } }),
      ).toBe(0);

      // The per-tenant number was rolled back with it, so the sequence has no gap.
      const created = await createIncident(context, tenant.owner, serviceId);
      expect(created.number).toBe(1);
      expect(await context.prisma.outboxEvent.count({ where })).toBe(1);
    });
  });

  describe('numbering', () => {
    it('numbers incidents sequentially per tenant, starting at 1', async () => {
      const first = await createIncident(context, tenant.owner, serviceId);
      const second = await createIncident(context, tenant.owner, serviceId);

      expect(first.number).toBe(1);
      expect(second.number).toBe(2);
    });

    it('numbers each tenant independently', async () => {
      await createIncident(context, tenant.owner, serviceId);
      await createIncident(context, tenant.owner, serviceId);

      const other = await createTenant(context, 'lifecycle-other');
      const otherService = await createService(context, other.owner);
      const theirs = await createIncident(context, other.owner, otherService.id);

      // A global sequence would have made this 3 and leaked our volume to them.
      expect(theirs.number).toBe(1);
    });

    it('assigns distinct numbers under concurrent creation', async () => {
      // The advisory lock in next_incident_number is what makes this safe; without it
      // these would collide on the (organization_id, number) unique index.
      const responses = await Promise.all(
        Array.from({ length: 8 }, (_, i) =>
          http(context)
            .post('/v1/incidents')
            .set(auth())
            .send({ title: `Concurrent ${i}`, severity: 'SEV3', serviceId }),
        ),
      );

      for (const response of responses) expect(response.status).toBe(201);

      const numbers = responses.map((r) => r.body.number as number);
      expect(new Set(numbers).size).toBe(8);
      expect([...numbers].sort((a, b) => a - b)).toEqual([1, 2, 3, 4, 5, 6, 7, 8]);
    });
  });

  describe('state machine', () => {
    it('walks the documented path and records every transition on the timeline', async () => {
      const incident = await createIncident(context, tenant.owner, serviceId);

      for (const status of ['INVESTIGATING', 'IDENTIFIED', 'MITIGATING', 'RESOLVED', 'CLOSED']) {
        await patch(incident.id, { status }).expect(200);
      }

      const timeline = await http(context)
        .get(`/v1/incidents/${incident.id}/timeline`)
        .set(auth())
        .expect(200);

      const types = (timeline.body.data as Array<{ type: string }>).map((e) => e.type);
      expect(types).toContain('CREATED');
      expect(types).toContain('STATUS_CHANGED');
      expect(types).toContain('RESOLVED');
      expect(types).toContain('CLOSED');
    });

    it('rejects an illegal transition and says what would be allowed', async () => {
      const incident = await createIncident(context, tenant.owner, serviceId);
      await patch(incident.id, { status: 'RESOLVED' }).expect(200);

      const response = await patch(incident.id, { status: 'INVESTIGATING' }).expect(422);

      expect(response.body.code).toBe('INCIDENT_INVALID_TRANSITION');
      expect(response.body.message).toContain('RESOLVED to INVESTIGATING');
      expect(response.body.details.allowed).toEqual(['CLOSED']);
    });

    it('sets the lifecycle timestamps the database constraints require', async () => {
      const incident = await createIncident(context, tenant.owner, serviceId);

      await patch(incident.id, { status: 'RESOLVED' }).expect(200);
      let row = await context.prisma.incident.findUniqueOrThrow({ where: { id: incident.id } });
      expect(row.resolvedAt).not.toBeNull();
      expect(row.closedAt).toBeNull();

      await patch(incident.id, { status: 'CLOSED' }).expect(200);
      row = await context.prisma.incident.findUniqueOrThrow({ where: { id: incident.id } });
      // Closing must not clear resolvedAt; incidents_resolved_matches_status would reject
      // the write if it did.
      expect(row.resolvedAt).not.toBeNull();
      expect(row.closedAt).not.toBeNull();
    });

    it('refuses to change severity after resolution', async () => {
      const incident = await createIncident(context, tenant.owner, serviceId);
      await patch(incident.id, { status: 'RESOLVED' }).expect(200);

      // Rewriting severity after the fact would silently rewrite the incident statistics.
      const response = await patch(incident.id, { severity: 'SEV1' }).expect(422);
      expect(response.body.code).toBe('INCIDENT_INVALID_TRANSITION');
    });
  });

  describe('acknowledgement', () => {
    it('stops escalation, records the responder and moves TRIGGERED to INVESTIGATING', async () => {
      const incident = await createIncident(context, tenant.owner, serviceId);

      const response = await http(context)
        .post(`/v1/incidents/${incident.id}/acknowledge`)
        .set(auth())
        .expect(200);

      expect(response.body.status).toBe('INVESTIGATING');
      expect(response.body.acknowledgedAt).toBeTruthy();
      expect(response.body.assigneeId).toBe(tenant.owner.userId);

      const responders = await context.prisma.incidentResponder.count({
        where: { incidentId: incident.id },
      });
      expect(responders).toBe(1);
    });

    it('rejects a second acknowledgement rather than silently succeeding', async () => {
      // The second responder needs to know somebody is already on it.
      const incident = await createIncident(context, tenant.owner, serviceId);

      await http(context).post(`/v1/incidents/${incident.id}/acknowledge`).set(auth()).expect(200);

      const response = await http(context)
        .post(`/v1/incidents/${incident.id}/acknowledge`)
        .set(auth())
        .expect(409);

      expect(response.body.code).toBe('INCIDENT_ALREADY_ACKNOWLEDGED');
    });

    it('acknowledges exactly once under concurrent requests', async () => {
      const incident = await createIncident(context, tenant.owner, serviceId);

      const responses = await Promise.all([
        http(context).post(`/v1/incidents/${incident.id}/acknowledge`).set(auth()),
        http(context).post(`/v1/incidents/${incident.id}/acknowledge`).set(auth()),
        http(context).post(`/v1/incidents/${incident.id}/acknowledge`).set(auth()),
      ]);

      expect(responses.filter((r) => r.status === 200)).toHaveLength(1);
      expect(responses.filter((r) => r.status === 409)).toHaveLength(2);

      const events = await context.prisma.incidentTimelineEvent.count({
        where: { incidentId: incident.id, type: 'ACKNOWLEDGED' },
      });
      expect(events).toBe(1);
    });

    it('cannot acknowledge a resolved incident', async () => {
      const incident = await createIncident(context, tenant.owner, serviceId);
      await patch(incident.id, { status: 'RESOLVED' }).expect(200);

      const response = await http(context)
        .post(`/v1/incidents/${incident.id}/acknowledge`)
        .set(auth())
        .expect(422);

      expect(response.body.code).toBe('INCIDENT_INVALID_TRANSITION');
    });
  });

  describe('optimistic concurrency', () => {
    it('rejects a write based on a stale version', async () => {
      const incident = await createIncident(context, tenant.owner, serviceId);

      await patch(incident.id, {
        title: 'First writer wins',
        expectedVersion: incident.version,
      }).expect(200);

      // Two responders both loaded the incident and both submitted. Last-write-wins would
      // discard the first edit without anybody noticing.
      const stale = await patch(incident.id, {
        title: 'Second writer, stale read',
        expectedVersion: incident.version,
      }).expect(409);

      expect(stale.body.code).toBe('CONCURRENT_MODIFICATION');

      const row = await context.prisma.incident.findUniqueOrThrow({ where: { id: incident.id } });
      expect(row.title).toBe('First writer wins');
    });

    it('lets exactly one of several concurrent writers with the same version win', async () => {
      const incident = await createIncident(context, tenant.owner, serviceId);

      const results = await Promise.all(
        Array.from({ length: 6 }, (_, index) =>
          patch(incident.id, { title: `Writer ${index}`, expectedVersion: incident.version }),
        ),
      );

      const winners = results.filter((r) => r.status === 200);
      expect(winners).toHaveLength(1);
      expect(results.filter((r) => r.status === 409)).toHaveLength(5);

      // The row holds the winner's write and moved forward by exactly one version, and the
      // timeline recorded one update rather than six.
      const row = await context.prisma.incident.findUniqueOrThrow({ where: { id: incident.id } });
      expect(row.title).toBe(winners[0]?.body.title);
      expect(row.version).toBe(incident.version + 1);
    });

    it('never loses a status transition to a concurrent edit', async () => {
      const incident = await createIncident(context, tenant.owner, serviceId);

      const [resolve, rename] = await Promise.all([
        http(context)
          .post(`/v1/incidents/${incident.id}/resolve`)
          .set('authorization', `Bearer ${tenant.owner.accessToken}`)
          .send({}),
        patch(incident.id, { title: 'Renamed meanwhile', expectedVersion: incident.version }),
      ]);

      const row = await context.prisma.incident.findUniqueOrThrow({ where: { id: incident.id } });
      expect(resolve.status).toBe(200);
      expect(row.status).toBe('RESOLVED');
      expect(row.resolvedAt).not.toBeNull();
      // Either the rename landed first and resolve built on it, or it lost the race.
      expect([200, 409]).toContain(rename.status);
      if (rename.status === 409) expect(row.title).not.toBe('Renamed meanwhile');
    });

    it('allows a write that carries the current version', async () => {
      const incident = await createIncident(context, tenant.owner, serviceId);

      const updated = await patch(incident.id, {
        title: 'Updated',
        expectedVersion: incident.version,
      }).expect(200);

      await patch(incident.id, {
        title: 'Updated again',
        expectedVersion: updated.body.version,
      }).expect(200);
    });

    it('permits an unconditional write when no version is supplied', async () => {
      // Opting out is allowed - a one-off correction should not require a read first.
      const incident = await createIncident(context, tenant.owner, serviceId);
      await patch(incident.id, { title: 'Unconditional' }).expect(200);
    });
  });

  describe('assignment and responders', () => {
    it('refuses to assign a user from another organization', async () => {
      const other = await createTenant(context, 'lifecycle-outsider');
      const incident = await createIncident(context, tenant.owner, serviceId);

      // Assigning a stranger would disclose the incident to them and confirm that their
      // account exists.
      const response = await patch(incident.id, { assigneeId: other.owner.userId }).expect(404);
      expect(response.body.code).toBe('RESOURCE_NOT_FOUND');
    });

    it('adds a responder idempotently', async () => {
      const responder = await addMember(context, tenant, 'RESPONDER');
      const incident = await createIncident(context, tenant.owner, serviceId);

      const add = () =>
        http(context)
          .post(`/v1/incidents/${incident.id}/responders`)
          .set(auth())
          .send({ userId: responder.userId });

      await add().expect(204);
      await add().expect(204);

      expect(
        await context.prisma.incidentResponder.count({ where: { incidentId: incident.id } }),
      ).toBe(1);
    });

    it('appends notes to the timeline', async () => {
      const incident = await createIncident(context, tenant.owner, serviceId);

      await http(context)
        .post(`/v1/incidents/${incident.id}/notes`)
        .set(auth())
        .send({ message: 'Rolled back deploy 4f21ac; error rate falling.' })
        .expect(204);

      const notes = await context.prisma.incidentTimelineEvent.findMany({
        where: { incidentId: incident.id, type: 'NOTE_ADDED' },
      });
      expect(notes[0]?.message).toContain('4f21ac');
    });
  });

  describe('listing', () => {
    it('pages with a stable cursor', async () => {
      for (let i = 0; i < 7; i += 1) {
        await createIncident(context, tenant.owner, serviceId, { title: `Incident ${i}` });
      }

      const first = await http(context).get('/v1/incidents?limit=3').set(auth()).expect(200);
      expect(first.body.data).toHaveLength(3);
      expect(first.body.hasMore).toBe(true);

      const second = await http(context)
        .get(`/v1/incidents?limit=3&cursor=${encodeURIComponent(first.body.nextCursor as string)}`)
        .set(auth())
        .expect(200);

      const firstIds = (first.body.data as Array<{ id: string }>).map((i) => i.id);
      const secondIds = (second.body.data as Array<{ id: string }>).map((i) => i.id);

      // No overlap between pages is the whole point of keyset pagination.
      expect(secondIds.filter((id) => firstIds.includes(id))).toHaveLength(0);
    });

    it('filters by status and severity', async () => {
      const resolved = await createIncident(context, tenant.owner, serviceId);
      await patch(resolved.id, { status: 'RESOLVED' }).expect(200);
      await createIncident(context, tenant.owner, serviceId, { severity: 'SEV1' });

      const active = await http(context)
        .get('/v1/incidents?activeOnly=true')
        .set(auth())
        .expect(200);
      expect(active.body.data).toHaveLength(1);

      const sev1 = await http(context).get('/v1/incidents?severity=SEV1').set(auth()).expect(200);
      expect(sev1.body.data).toHaveLength(1);
    });

    it('rejects a malformed cursor with a client error', async () => {
      const response = await http(context)
        .get('/v1/incidents?cursor=%20not-a-cursor%20')
        .set(auth())
        .expect(400);

      expect(response.body.code).toBe('VALIDATION_FAILED');
    });
  });
});
