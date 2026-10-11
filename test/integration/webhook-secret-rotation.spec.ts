import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import type { TestContext } from '../helpers/test-app';
import { createTenant, http, type TenantFixture } from '../helpers/fixtures';

interface Captured {
  headers: Record<string, string | undefined>;
  body: string;
}

const KEY_A = 'rotation-test-key-a-000000000000000000000000000001';
const KEY_B = 'rotation-test-key-b-000000000000000000000000000002';
const KEY_C = 'rotation-test-key-c-000000000000000000000000000003';

/**
 * Rotating WEBHOOK_SIGNING_SECRET, the key endpoint secrets are encrypted under.
 *
 * Configuration is read once per module load, so each phase resets the module registry
 * and boots a fresh application - the same thing a redeploy with new variables does.
 */
describe('Webhook secret key rotation (integration)', () => {
  let context: TestContext | undefined;
  let tenant: TenantFixture;
  let receiver: Server;
  let receiverUrl: string;
  const captured: Captured[] = [];
  const originalEnv = { ...process.env };

  const boot = async (current: string, previous: string[] = []) => {
    await context?.app.close();
    jest.resetModules();
    process.env.WEBHOOK_SIGNING_SECRET = current;
    process.env.WEBHOOK_SIGNING_SECRET_PREVIOUS = previous.join(',');
    const { createTestApp } = await import('../helpers/test-app');
    context = await createTestApp();
    return context;
  };

  const app = () => {
    if (!context) throw new Error('application not booted');
    return context;
  };

  beforeAll(async () => {
    receiver = createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on('data', (chunk: Buffer) => chunks.push(chunk));
      req.on('end', () => {
        captured.push({
          headers: req.headers as Record<string, string | undefined>,
          body: Buffer.concat(chunks).toString('utf8'),
        });
        res.end('ok');
      });
    });
    await new Promise<void>((resolve) => receiver.listen(0, '127.0.0.1', resolve));
    receiverUrl = `http://127.0.0.1:${(receiver.address() as AddressInfo).port}/hook`;

    await boot(KEY_A);
    const { resetDatabase, resetRedis } = await import('../helpers/test-app');
    await resetDatabase(app().prisma);
    await resetRedis(app().redis);
    tenant = await createTenant(app(), 'rotation');
  }, 60_000);

  afterAll(async () => {
    await context?.app.close();
    process.env = originalEnv;
    await new Promise<void>((resolve) => receiver.close(() => resolve()));
  });

  const register = async () => {
    const response = await http(app())
      .post('/v1/webhooks')
      .set('authorization', `Bearer ${tenant.owner.accessToken}`)
      .send({ url: receiverUrl, events: ['incident.created'] })
      .expect(201);
    return response.body as { id: string; secret: string };
  };

  /** Queues a test event and performs the delivery attempt directly. */
  const deliverTestEvent = async (webhookId: string) => {
    const queued = await http(app())
      .post(`/v1/webhooks/${webhookId}/test`)
      .set('authorization', `Bearer ${tenant.owner.accessToken}`)
      .expect(202);
    const deliveryId = (queued.body as { deliveryId: string }).deliveryId;
    const { WebhookDispatcher } = await import('../../src/webhooks/webhook-dispatcher.service');
    const outcome = await app()
      .app.get(WebhookDispatcher)
      .deliver(deliveryId)
      .then(() => null)
      .catch((error: Error) => error);
    return { deliveryId, error: outcome };
  };

  const verifiesWith = async (request: Captured | undefined, secret: string) => {
    const { verifySignature } = await import('../../src/webhooks/webhook-signature');
    if (!request) return false;
    const envelope = JSON.parse(request.body) as { id: string };
    return verifySignature({
      header: request.headers['x-sentinelops-signature'] ?? '',
      body: request.body,
      secret,
      eventId: envelope.id,
    }).valid;
  };

  const cipherOf = async (webhookId: string) =>
    (await app().prisma.webhook.findUniqueOrThrow({ where: { id: webhookId } })).secretCipher;

  it('keeps delivering through a rotation and migrates secrets to the new key', async () => {
    // Registered under key A.
    const used = await register();
    const idle = await register();
    const usedCipherA = await cipherOf(used.id);
    const idleCipherA = await cipherOf(idle.id);

    // Deploy with key B, key A retired but still readable.
    await boot(KEY_B, [KEY_A]);

    const first = await deliverTestEvent(used.id);
    expect(first.error).toBeNull();
    // The customer's secret did not change: their verification keeps working.
    expect(await verifiesWith(captured.at(-1), used.secret)).toBe(true);
    // Reading it with the retired key re-encrypted it under the current one.
    expect(await cipherOf(used.id)).not.toBe(usedCipherA);

    // The endpoint that delivered nothing is migrated by the sweep.
    const { WebhooksService } = await import('../../src/webhooks/webhooks.service');
    const sweep = await app().app.get(WebhooksService).reencryptSecrets();
    expect(sweep).toEqual({ migrated: 1, unreadable: 0 });
    expect(await cipherOf(idle.id)).not.toBe(idleCipherA);

    // Key A removed entirely: both endpoints still work, so the migration really happened.
    await boot(KEY_B);
    for (const webhook of [used, idle]) {
      const delivery = await deliverTestEvent(webhook.id);
      expect(delivery.error).toBeNull();
      expect(await verifiesWith(captured.at(-1), webhook.secret)).toBe(true);
    }
  }, 60_000);

  it('fails a delivery visibly, never silently, when no configured key can decrypt the secret', async () => {
    await boot(KEY_B);
    const webhook = await register();

    // A key rotated without listing the old one.
    await boot(KEY_C);
    const before = captured.length;
    const { deliveryId, error } = await deliverTestEvent(webhook.id);

    expect(error?.message).toMatch(/does not decrypt/);
    expect(captured.length).toBe(before);
    const row = await app().prisma.webhookDelivery.findUniqueOrThrow({ where: { id: deliveryId } });
    // Released for retry with the reason recorded - not stuck in DELIVERING, where every
    // retry would find it claimed and give up without a trace.
    expect(row.status).toBe('PENDING');
    expect(row.error).toMatch(/does not decrypt/);

    await boot(KEY_C, [KEY_A]);
    // Imported after boot: resetting the module registry gives every class a new identity.
    const { WebhooksService } = await import('../../src/webhooks/webhooks.service');
    // Key B was never listed, so every endpoint in the table - including the ones from the
    // previous test, encrypted under B - is reported rather than silently skipped.
    expect(await app().app.get(WebhooksService).reencryptSecrets()).toEqual({
      migrated: 0,
      unreadable: await app().prisma.webhook.count(),
    });
  }, 60_000);
});
