import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import type { TestContext } from '../helpers/test-app';
import { createWorkerApp, eventually } from '../helpers/worker-app';
import { createService, createTenant, http, type TenantFixture } from '../helpers/fixtures';

interface Captured {
  headers: Record<string, string | undefined>;
  body: string;
  at: number;
}

/**
 * The background system against real BullMQ: the outbox relay, webhook delivery with
 * retries and dead-lettering, escalation, and graceful shutdown.
 *
 * Slower than the other suites by design - backoff is real time - so the retry budget
 * and timeouts are turned down through the environment instead of being mocked away.
 */
describe('Queues and workers against real Redis (integration)', () => {
  let context: TestContext;
  let tenant: TenantFixture;
  let receiver: Server;
  let receiverUrl: string;
  let captured: Captured[];
  let respond: { status: number; delayMs?: number };

  beforeAll(async () => {
    context = await createWorkerApp({ WEBHOOK_MAX_ATTEMPTS: '2', WEBHOOK_TIMEOUT_MS: '3000' });

    receiver = createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on('data', (chunk: Buffer) => chunks.push(chunk));
      req.on('end', () => {
        captured.push({
          headers: req.headers as Record<string, string | undefined>,
          body: Buffer.concat(chunks).toString('utf8'),
          at: Date.now(),
        });
        const reply = () => {
          res.statusCode = respond.status;
          res.end('ok');
        };
        if (respond.delayMs) setTimeout(reply, respond.delayMs);
        else reply();
      });
    });
    await new Promise<void>((resolve) => receiver.listen(0, '127.0.0.1', resolve));
    receiverUrl = `http://127.0.0.1:${(receiver.address() as AddressInfo).port}/hook`;
  }, 60_000);

  afterAll(async () => {
    // Closed by the shutdown test; closing twice is harmless.
    await context?.app.close().catch(() => undefined);
    await new Promise<void>((resolve) => receiver.close(() => resolve()));
  });

  beforeEach(async () => {
    const { resetDatabase } = await import('../helpers/test-app');
    await resetDatabase(context.prisma);
    captured = [];
    respond = { status: 200 };
    tenant = await createTenant(context, 'queues');
  });

  const auth = () => ({ authorization: `Bearer ${tenant.owner.accessToken}` });

  const registerWebhook = async () => {
    const response = await http(context)
      .post('/v1/webhooks')
      .set(auth())
      .send({ url: receiverUrl, events: ['incident.created'] })
      .expect(201);
    return response.body as { id: string; secret: string };
  };

  const openIncident = async (serviceId: string, severity = 'SEV3') => {
    const response = await http(context)
      .post('/v1/incidents')
      .set(auth())
      .send({ title: 'Queue test incident', severity, serviceId })
      .expect(201);
    return response.body as { id: string };
  };

  it('accepts every deterministic job id the application builds', async () => {
    const { jobId } = await import('../../src/jobs/job-id');
    const { deliveryJob } = await import('../../src/webhooks/webhook-dispatcher.service');
    const { QueueService } = await import('../../src/jobs/queue.service');
    const queue = context.app.get(QueueService).queue('maintenance');

    const uuid = '6f1c2b7e-3a4d-4e5f-8a9b-0c1d2e3f4a5b';
    const ids = [
      jobId('escalate', uuid, 0, 1),
      jobId('notify', uuid, 0, 1, uuid),
      jobId('stale', uuid),
      jobId('postmortem', uuid, '2026-09-15'),
      jobId('retry', uuid, Date.now()),
      deliveryJob({ id: uuid, organizationId: uuid }, 3)[3].jobId as string,
    ];

    for (const id of ids) {
      // A real add() - the validation that used to throw lives in BullMQ, not in our code.
      await queue.add('probe', {}, { jobId: id, delay: 60_000 });
    }
    for (const id of ids) {
      expect(await queue.getJob(id)).toBeDefined();
      await queue.remove(id);
    }
  });

  it('relays an outbox event and delivers a signed webhook through the real workers', async () => {
    const webhook = await registerWebhook();
    const service = await createService(context, tenant.owner);
    const incident = await openIncident(service.id);

    const delivery = await eventually(
      () => Promise.resolve(captured[0]),
      'the receiver to get the delivery',
    );

    const { verifySignature } = await import('../../src/webhooks/webhook-signature');
    const envelope = JSON.parse(delivery.body) as { id: string; data: { id: string } };
    expect(envelope.data.id).toBe(incident.id);
    expect(
      verifySignature({
        header: delivery.headers['x-sentinelops-signature'] ?? '',
        body: delivery.body,
        secret: webhook.secret,
        eventId: envelope.id,
      }),
    ).toEqual({ valid: true });

    const row = await eventually(
      () =>
        context.prisma.webhookDelivery.findFirst({
          where: { webhookId: webhook.id, status: 'DELIVERED' },
        }),
      'the delivery row to be marked delivered',
    );
    expect(row.attempt).toBe(1);
    const event = await context.prisma.outboxEvent.findUniqueOrThrow({
      where: { id: envelope.id },
    });
    expect(event.publishedAt).not.toBeNull();
    // Exactly one request, even though the relay ticks every two seconds.
    await new Promise((resolve) => setTimeout(resolve, 2_500));
    expect(captured).toHaveLength(1);
  }, 30_000);

  it('retries with backoff, marks the delivery failed, and dead-letters it to its tenant', async () => {
    respond = { status: 500 };
    const webhook = await registerWebhook();
    const service = await createService(context, tenant.owner);
    await openIncident(service.id);

    const failed = await eventually(
      () =>
        context.prisma.failedJob.findFirst({
          where: { queue: 'webhook-delivery' },
        }),
      'the delivery to be dead-lettered',
      30_000,
    );

    // WEBHOOK_MAX_ATTEMPTS=2: one retry, after the exponential backoff's 2s base.
    expect(captured).toHaveLength(2);
    const gap = (captured[1]?.at ?? 0) - (captured[0]?.at ?? 0);
    expect(gap).toBeGreaterThanOrEqual(1_900);

    expect(failed.organizationId).toBe(tenant.organizationId);
    expect(failed.attemptsMade).toBe(2);
    expect(failed.failedReason).toMatch(/returned 500/);

    const delivery = await context.prisma.webhookDelivery.findFirstOrThrow({
      where: { webhookId: webhook.id },
    });
    // Final, not PENDING - PENDING is what the maintenance sweep re-queues forever.
    expect(delivery.status).toBe('FAILED');
    expect(delivery.error).toMatch(/Retries exhausted/);

    // The tenant can see it, and replaying it once the endpoint recovers delivers it.
    const listed = await http(context).get('/v1/jobs/failed').set(auth()).expect(200);
    expect(listed.body.data.map((row: { id: string }) => row.id)).toContain(failed.id);

    respond = { status: 200 };
    await http(context).post(`/v1/jobs/failed/${failed.id}/retry`).set(auth()).expect(202);
    await eventually(
      () =>
        context.prisma.webhookDelivery.findFirst({
          where: { id: delivery.id, status: 'DELIVERED' },
        }),
      'the replayed delivery to succeed',
    );
    expect(captured).toHaveLength(3);
  }, 60_000);

  it('does not let one failing outbox event hold back the rest of the batch', async () => {
    await registerWebhook();
    const service = await createService(context, tenant.owner);

    const { WebhookDispatcher } = await import('../../src/webhooks/webhook-dispatcher.service');
    const dispatcher = context.app.get(WebhookDispatcher);
    const original = dispatcher.fanOut.bind(dispatcher);
    let poisonId: string | undefined;
    const fanOut = jest.spyOn(dispatcher, 'fanOut').mockImplementation((event) => {
      poisonId ??= event.id;
      return event.id === poisonId ? Promise.reject(new Error('malformed event')) : original(event);
    });

    try {
      await openIncident(service.id); // becomes the poison event
      const healthy = await openIncident(service.id);

      // With the lock-wait deadlock, the batch stalled until the transaction timed out and
      // rolled back, taking the healthy event with it, on every tick.
      const delivered = await eventually(
        () =>
          Promise.resolve(
            captured.find(
              (request) =>
                (JSON.parse(request.body) as { data: { id: string } }).data.id === healthy.id,
            ),
          ),
        'the healthy event to be delivered',
        8_000,
      );
      expect(delivered).toBeDefined();

      const poison = await context.prisma.outboxEvent.findUniqueOrThrow({
        where: { id: poisonId as string },
      });
      expect(poison.publishedAt).toBeNull();
      expect(poison.attempts).toBeGreaterThanOrEqual(1);
      expect(poison.lastError).toBe('malformed event');
    } finally {
      fanOut.mockRestore();
    }
  }, 30_000);

  it('relays each event exactly once when several relays run at the same moment', async () => {
    await registerWebhook();
    const service = await createService(context, tenant.owner);
    const incidents = [];
    for (let i = 0; i < 12; i += 1) incidents.push(await openIncident(service.id));

    // Three relays at once, on top of the repeatable tick that is also running. The claim
    // is FOR UPDATE SKIP LOCKED, so they must take disjoint batches.
    const { OutboxRelayWorker } = await import('../../src/jobs/workers/outbox-relay.worker');
    const worker = context.app.get(OutboxRelayWorker);
    // process() is protected; the relay ignores its job argument.
    const relay = (Reflect.get(worker, 'process') as (job: unknown) => Promise<void>).bind(worker);
    await Promise.all([relay({}), relay({}), relay({})]);

    await eventually(
      () => Promise.resolve(captured.length >= incidents.length),
      'every incident to be delivered',
    );
    // Give any duplicate time to show up before asserting there is none.
    await new Promise((resolve) => setTimeout(resolve, 2_500));

    const deliveredIds = captured.map(
      (request) => (JSON.parse(request.body) as { data: { id: string } }).data.id,
    );
    expect(deliveredIds.sort()).toEqual(incidents.map((incident) => incident.id).sort());
    expect(await context.prisma.webhookDelivery.count()).toBe(incidents.length);
  }, 40_000);

  it('escalates a SEV1 incident through the real escalation and notification queues', async () => {
    const policy = await http(context)
      .post('/v1/escalation-policies')
      .set(auth())
      .send({
        name: 'Page the owner',
        levels: [{ delayMinutes: 5, targets: [{ type: 'USER', userId: tenant.owner.userId }] }],
      })
      .expect(201);
    const service = await createService(context, tenant.owner, {
      escalationPolicyId: policy.body.id as string,
    });

    // Used to be a 500: scheduling threw on the job id after the incident committed.
    const incident = await openIncident(service.id, 'SEV1');

    await eventually(
      () =>
        context.prisma.incident.findFirst({
          where: { id: incident.id, escalationLevel: 1 },
        }),
      'the incident to escalate to level one',
    );

    const { QueueService } = await import('../../src/jobs/queue.service');
    const { jobId } = await import('../../src/jobs/job-id');
    const notifications = context.app.get(QueueService).queue('notifications');
    const notifyId = jobId('notify', incident.id, 0, 1, tenant.owner.userId);
    await eventually(
      async () => (await notifications.getJob(notifyId))?.finishedOn,
      'the escalation notification to be processed',
    );

    // A duplicate delivery of the same rung - BullMQ is at-least-once - pages nobody.
    const escalations = context.app.get(QueueService).queue('escalation');
    await escalations.add(
      'escalate-incident',
      { incidentId: incident.id, organizationId: tenant.organizationId, level: 1, round: 0 },
      { jobId: jobId('duplicate', incident.id) },
    );
    await eventually(
      async () => (await escalations.getJob(jobId('duplicate', incident.id)))?.finishedOn,
      'the duplicate escalation job to finish',
    );

    const escalated = await context.prisma.incidentTimelineEvent.count({
      where: { incidentId: incident.id, type: 'ESCALATED' },
    });
    expect(escalated).toBe(1);
    expect(await context.prisma.failedJob.count()).toBe(0);
  }, 30_000);

  it('drains an in-flight job before closing Postgres and Redis on shutdown', async () => {
    respond = { status: 200, delayMs: 1_500 };
    const webhook = await registerWebhook();
    const service = await createService(context, tenant.owner);
    await openIncident(service.id);

    // Wait until the request is in flight, then shut down while the receiver is still
    // holding it.
    await eventually(() => Promise.resolve(captured[0]), 'the delivery to start', 10_000);
    const prisma = context.prisma;
    await context.app.close();

    // The worker finished the job - which needs Postgres to record the outcome - before
    // the pool was closed. A new client reads the result.
    const { PrismaClient } = await import('@prisma/client');
    const { PrismaPg } = await import('@prisma/adapter-pg');
    const reader = new PrismaClient({
      adapter: new PrismaPg({ connectionString: process.env.DATABASE_URL }),
    });
    try {
      const delivery = await reader.webhookDelivery.findFirstOrThrow({
        where: { webhookId: webhook.id },
      });
      expect(delivery.status).toBe('DELIVERED');
    } finally {
      await reader.$disconnect();
    }
    expect(prisma).toBeDefined();
  }, 30_000);
});
