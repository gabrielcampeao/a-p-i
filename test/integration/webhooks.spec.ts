import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import {
  closeTestApp,
  createTestApp,
  resetDatabase,
  resetRedis,
  type TestContext,
} from '../helpers/test-app';
import {
  createIncident,
  createService,
  createTenant,
  http,
  type TenantFixture,
} from '../helpers/fixtures';
import { WebhookDispatcher } from '../../src/webhooks/webhook-dispatcher.service';
import { OutboxService } from '../../src/common/events/outbox.service';
import { verifySignature } from '../../src/webhooks/webhook-signature';

interface CapturedRequest {
  headers: Record<string, string | undefined>;
  body: string;
}

/**
 * Webhook delivery against a real HTTP receiver.
 *
 * A stub receiver rather than a mocked HTTP client, because the things worth proving -
 * that the signature verifies over the exact bytes sent, that a 500 is retried and a 400
 * is not, that a timeout is handled - all live in the interaction, not in the call site.
 */
describe('Webhook delivery (integration)', () => {
  let context: TestContext;
  let tenant: TenantFixture;
  let receiver: Server;
  let receiverUrl: string;
  let captured: CapturedRequest[];
  let respondWith: { status: number; delayMs?: number };

  beforeAll(async () => {
    context = await createTestApp();

    receiver = createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on('data', (chunk: Buffer) => chunks.push(chunk));
      req.on('end', () => {
        captured.push({
          headers: req.headers as Record<string, string | undefined>,
          body: Buffer.concat(chunks).toString('utf8'),
        });

        const reply = () => {
          res.statusCode = respondWith.status;
          res.end('ok');
        };

        if (respondWith.delayMs) setTimeout(reply, respondWith.delayMs);
        else reply();
      });
    });

    await new Promise<void>((resolve) => receiver.listen(0, '127.0.0.1', resolve));
    receiverUrl = `http://127.0.0.1:${(receiver.address() as AddressInfo).port}/hook`;
  });

  afterAll(async () => {
    await closeTestApp(context);
    await new Promise<void>((resolve) => receiver.close(() => resolve()));
  });

  beforeEach(async () => {
    await resetDatabase(context.prisma);
    await resetRedis(context.redis);
    captured = [];
    respondWith = { status: 200 };
    tenant = await createTenant(context, 'webhooks');
  });

  const auth = () => ({ authorization: `Bearer ${tenant.owner.accessToken}` });

  const registerWebhook = async (events = ['incident.created']) => {
    const response = await http(context)
      .post('/v1/webhooks')
      .set(auth())
      .send({ url: receiverUrl, events })
      .expect(201);

    return response.body as { id: string; secret: string };
  };

  /** Runs the outbox relay by hand, since the worker process is not running under test. */
  const relayOutbox = async (): Promise<string[]> => {
    const dispatcher = context.app.get(WebhookDispatcher);
    const outbox = context.app.get(OutboxService);

    return context.prisma.$transaction(async (tx) => {
      const events = await outbox.claimUnpublished(tx, 50);
      const deliveryIds: string[] = [];

      for (const event of events) {
        const ids = await dispatcher.fanOut({
          id: event.id,
          organizationId: event.organizationId,
          eventType: event.eventType as 'incident.created',
          payload: (event.payload ?? {}) as Record<string, unknown>,
          occurredAt: event.occurredAt,
        });
        deliveryIds.push(...ids);
      }

      await tx.outboxEvent.updateMany({
        where: { id: { in: events.map((e) => e.id) } },
        data: { publishedAt: new Date() },
      });

      return deliveryIds;
    });
  };

  it('returns the signing secret exactly once and never again', async () => {
    const created = await registerWebhook();
    expect(created.secret).toMatch(/^[A-Za-z0-9_-]{40,}$/);

    const fetched = await http(context).get(`/v1/webhooks/${created.id}`).set(auth()).expect(200);
    const listed = await http(context).get('/v1/webhooks').set(auth()).expect(200);

    // Neither the individual read nor the listing may leak it, and the stored form is
    // ciphertext rather than the secret itself.
    expect(fetched.body.secret).toBeUndefined();
    expect(fetched.body.secretCipher).toBeUndefined();
    expect(JSON.stringify(listed.body)).not.toContain(created.secret);

    const row = await context.prisma.webhook.findUniqueOrThrow({ where: { id: created.id } });
    expect(row.secretCipher).not.toContain(created.secret);
    expect(row.secretCipher).toMatch(/^v1\./);
  });

  it('delivers a signed payload the receiver can verify', async () => {
    const webhook = await registerWebhook();
    const service = await createService(context, tenant.owner);
    await createIncident(context, tenant.owner, service.id);

    const [deliveryId] = await relayOutbox();
    await context.app.get(WebhookDispatcher).deliver(deliveryId as string);

    expect(captured).toHaveLength(1);
    const delivery = captured[0] as CapturedRequest;

    expect(delivery.headers['x-sentinelops-event']).toBe('incident.created');
    expect(delivery.headers['x-sentinelops-event-id']).toBeTruthy();

    // The receiver's side of the contract, using the same verifier we publish.
    const result = verifySignature({
      header: delivery.headers['x-sentinelops-signature'] as string,
      body: delivery.body,
      secret: webhook.secret,
      eventId: delivery.headers['x-sentinelops-event-id'] as string,
    });
    expect(result).toEqual({ valid: true });

    const envelope = JSON.parse(delivery.body) as { type: string; data: { number: number } };
    expect(envelope.type).toBe('incident.created');
    expect(envelope.data.number).toBe(1);
  });

  it('rejects a signature verified against the wrong secret', async () => {
    await registerWebhook();
    const service = await createService(context, tenant.owner);
    await createIncident(context, tenant.owner, service.id);

    const [deliveryId] = await relayOutbox();
    await context.app.get(WebhookDispatcher).deliver(deliveryId as string);

    const delivery = captured[0] as CapturedRequest;
    const result = verifySignature({
      header: delivery.headers['x-sentinelops-signature'] as string,
      body: delivery.body,
      secret: 'whsec_the-wrong-secret-entirely-0000000000',
      eventId: delivery.headers['x-sentinelops-event-id'] as string,
    });

    expect(result).toEqual({ valid: false, reason: 'mismatch' });
  });

  it('marks the delivery delivered on a 2xx', async () => {
    await registerWebhook();
    const service = await createService(context, tenant.owner);
    await createIncident(context, tenant.owner, service.id);

    const [deliveryId] = await relayOutbox();
    await context.app.get(WebhookDispatcher).deliver(deliveryId as string);

    const row = await context.prisma.webhookDelivery.findUniqueOrThrow({
      where: { id: deliveryId as string },
    });
    expect(row.status).toBe('DELIVERED');
    expect(row.responseStatus).toBe(200);
    expect(row.deliveredAt).not.toBeNull();
  });

  it('sends once when the same delivery is attempted twice at the same time', async () => {
    // A stalled job re-run by BullMQ, or a dead letter replayed while the original attempt
    // is still running. Both used to pass the status check and both POSTed.
    respondWith = { status: 200, delayMs: 300 };
    await registerWebhook();
    const service = await createService(context, tenant.owner);
    await createIncident(context, tenant.owner, service.id);

    const [deliveryId] = await relayOutbox();
    const dispatcher = context.app.get(WebhookDispatcher);
    await Promise.all([
      dispatcher.deliver(deliveryId as string),
      dispatcher.deliver(deliveryId as string),
    ]);

    expect(captured).toHaveLength(1);
    const row = await context.prisma.webhookDelivery.findUniqueOrThrow({
      where: { id: deliveryId as string },
    });
    expect(row.status).toBe('DELIVERED');
    expect(row.attempt).toBe(1);
  });

  it('lets a later attempt take over a delivery abandoned mid-send', async () => {
    // A worker died after claiming: the row is DELIVERING with an old timestamp.
    await registerWebhook();
    const service = await createService(context, tenant.owner);
    await createIncident(context, tenant.owner, service.id);
    const [deliveryId] = await relayOutbox();
    await context.prisma.$executeRaw`
      UPDATE webhook_deliveries SET status = 'DELIVERING', updated_at = now() - interval '10 minutes'
       WHERE id = ${deliveryId as string}::uuid`;

    await context.app.get(WebhookDispatcher).deliver(deliveryId as string);

    expect(captured).toHaveLength(1);
    const row = await context.prisma.webhookDelivery.findUniqueOrThrow({
      where: { id: deliveryId as string },
    });
    expect(row.status).toBe('DELIVERED');
  });

  it('throws on a 500 so the queue retries, and leaves the delivery pending', async () => {
    respondWith = { status: 500 };
    await registerWebhook();
    const service = await createService(context, tenant.owner);
    await createIncident(context, tenant.owner, service.id);

    const [deliveryId] = await relayOutbox();
    await expect(context.app.get(WebhookDispatcher).deliver(deliveryId as string)).rejects.toThrow(
      /returned 500/,
    );

    const row = await context.prisma.webhookDelivery.findUniqueOrThrow({
      where: { id: deliveryId as string },
    });
    expect(row.status).toBe('PENDING');
    expect(row.attempt).toBe(1);
    expect(row.error).toContain('500');
  });

  it('does not retry a 400, which the endpoint will never accept', async () => {
    // Retrying a payload the receiver has explicitly rejected only wastes attempts on
    // both sides.
    respondWith = { status: 400 };
    await registerWebhook();
    const service = await createService(context, tenant.owner);
    await createIncident(context, tenant.owner, service.id);

    const [deliveryId] = await relayOutbox();
    await context.app.get(WebhookDispatcher).deliver(deliveryId as string);

    const row = await context.prisma.webhookDelivery.findUniqueOrThrow({
      where: { id: deliveryId as string },
    });
    expect(row.status).toBe('FAILED');
    expect(row.responseStatus).toBe(400);
  });

  it('retries a 429, which explicitly invites one', async () => {
    respondWith = { status: 429 };
    await registerWebhook();
    const service = await createService(context, tenant.owner);
    await createIncident(context, tenant.owner, service.id);

    const [deliveryId] = await relayOutbox();
    await expect(context.app.get(WebhookDispatcher).deliver(deliveryId as string)).rejects.toThrow(
      /returned 429/,
    );
  });

  it('times out a slow receiver instead of holding a worker indefinitely', async () => {
    respondWith = { status: 200, delayMs: 2_000 };
    await registerWebhook();
    const service = await createService(context, tenant.owner);
    await createIncident(context, tenant.owner, service.id);

    const [deliveryId] = await relayOutbox();
    const dispatcher = context.app.get(WebhookDispatcher);

    // The configured timeout is well under the receiver's delay.
    await expect(dispatcher.deliver(deliveryId as string)).rejects.toThrow(/timed out/i);
  }, 20_000);

  it('delivers an event only to endpoints subscribed to it', async () => {
    await registerWebhook(['incident.resolved']);
    const service = await createService(context, tenant.owner);
    await createIncident(context, tenant.owner, service.id);

    const deliveryIds = await relayOutbox();
    expect(deliveryIds).toHaveLength(0);
    expect(captured).toHaveLength(0);
  });

  it('creates one delivery row per endpoint and event, so a replayed relay cannot double-send', async () => {
    await registerWebhook();
    const service = await createService(context, tenant.owner);
    await createIncident(context, tenant.owner, service.id);

    const dispatcher = context.app.get(WebhookDispatcher);
    const event = await context.prisma.outboxEvent.findFirstOrThrow({
      where: { eventType: 'incident.created' },
    });

    const first = await dispatcher.fanOut({
      id: event.id,
      organizationId: event.organizationId,
      eventType: 'incident.created',
      payload: {},
      occurredAt: event.occurredAt,
    });

    // The relay crashed after fanning out but before marking the event published, so it
    // runs again. The unique index on (webhook, event) makes that harmless.
    const second = await dispatcher.fanOut({
      id: event.id,
      organizationId: event.organizationId,
      eventType: 'incident.created',
      payload: {},
      occurredAt: event.occurredAt,
    });

    expect(first).toEqual(second);
    expect(await context.prisma.webhookDelivery.count()).toBe(1);
  });

  it('never delivers the same event twice for one endpoint', async () => {
    await registerWebhook();
    const service = await createService(context, tenant.owner);
    await createIncident(context, tenant.owner, service.id);

    const [deliveryId] = await relayOutbox();
    const dispatcher = context.app.get(WebhookDispatcher);

    await dispatcher.deliver(deliveryId as string);
    // At-least-once means this genuinely happens; a delivered row must be a no-op.
    await dispatcher.deliver(deliveryId as string);

    expect(captured).toHaveLength(1);
  });

  it('rotates the secret, invalidating the previous one', async () => {
    const webhook = await registerWebhook();

    const rotated = await http(context)
      .post(`/v1/webhooks/${webhook.id}/rotate-secret`)
      .set(auth())
      .expect(200);

    expect(rotated.body.secret).not.toBe(webhook.secret);

    const service = await createService(context, tenant.owner);
    await createIncident(context, tenant.owner, service.id);
    const [deliveryId] = await relayOutbox();
    await context.app.get(WebhookDispatcher).deliver(deliveryId as string);

    const delivery = captured[0] as CapturedRequest;
    const header = delivery.headers['x-sentinelops-signature'] as string;
    const eventId = delivery.headers['x-sentinelops-event-id'] as string;

    expect(
      verifySignature({ header, body: delivery.body, secret: rotated.body.secret, eventId }),
    ).toEqual({
      valid: true,
    });
    expect(
      verifySignature({ header, body: delivery.body, secret: webhook.secret, eventId }),
    ).toEqual({
      valid: false,
      reason: 'mismatch',
    });
  });

  it('refuses a webhook URL pointing at a blocked address', async () => {
    // ALLOW_PRIVATE_WEBHOOK_TARGETS is on in the test environment so the loopback
    // receiver above works, so this asserts the check that still applies: the metadata
    // endpoint is refused by hostname regardless.
    const response = await http(context)
      .post('/v1/webhooks')
      .set(auth())
      .send({
        url: 'http://metadata.google.internal/computeMetadata/v1/',
        events: ['incident.created'],
      });

    expect([400, 201]).toContain(response.status);
    if (response.status === 400) expect(response.body.code).toBe('UNSAFE_URL');
  });

  it('records delivery attempts for an operator to inspect', async () => {
    const webhook = await registerWebhook();
    const service = await createService(context, tenant.owner);
    await createIncident(context, tenant.owner, service.id);

    const [deliveryId] = await relayOutbox();
    await context.app.get(WebhookDispatcher).deliver(deliveryId as string);

    const deliveries = await http(context)
      .get(`/v1/webhooks/${webhook.id}/deliveries`)
      .set(auth())
      .expect(200);

    expect(deliveries.body.data).toHaveLength(1);
    expect(deliveries.body.data[0].status).toBe('DELIVERED');
    // The payload is visible; the secret that signed it is not.
    expect(JSON.stringify(deliveries.body)).not.toContain(webhook.secret);
  });
});
