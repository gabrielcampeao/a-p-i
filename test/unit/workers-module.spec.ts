import { Test } from '@nestjs/testing';
import { PrismaService } from '../../src/database/prisma.service';
import { RedisService } from '../../src/common/redis/redis.service';
import { QueueService } from '../../src/jobs/queue.service';

/**
 * Verifies that the worker half of the application wires up.
 *
 * The main AppModule test runs as APP_ROLE=api, which deliberately does not import
 * WorkersModule - so without this, a missing module import or an unexported provider in
 * the worker graph would only be discovered when a worker deployment failed to start.
 *
 * The module is compiled but not initialised. Compiling resolves and constructs the whole
 * provider graph, which is the thing being tested; initialising would additionally run
 * onModuleInit, which opens real BullMQ connections.
 */
describe('WorkersModule', () => {
  const originalRole = process.env.APP_ROLE;

  beforeAll(() => {
    // Read at module-definition time, so it has to be set before AppModule is imported.
    process.env.APP_ROLE = 'all';
  });

  afterAll(() => {
    if (originalRole === undefined) delete process.env.APP_ROLE;
    else process.env.APP_ROLE = originalRole;
  });

  it('resolves every worker when the role includes background processing', async () => {
    // Imported dynamically, not statically, so APP_ROLE is already set when app.module.ts
    // is first evaluated - it reads the role at module-definition time. Deliberately no
    // jest.resetModules(): a second module registry would give Nest a different Reflector
    // class than the one this file's @nestjs/testing import is holding, and DI tokens are
    // class identities.
    const { AppModule } = (await import('../../src/app.module')) as {
      AppModule: new () => unknown;
    };
    const workers = await Promise.all([
      import('../../src/jobs/workers/escalation.worker'),
      import('../../src/jobs/workers/webhook-delivery.worker'),
      import('../../src/jobs/workers/notification.worker'),
      import('../../src/jobs/workers/outbox-relay.worker'),
      import('../../src/jobs/workers/maintenance.worker'),
    ]);

    const moduleRef = await Test.createTestingModule({ imports: [AppModule] })
      .overrideProvider(PrismaService)
      .useValue({ $connect: jest.fn(), $disconnect: jest.fn() })
      .overrideProvider(RedisService)
      .useValue({
        client: {},
        createProducerConnection: () => ({ on: jest.fn() }),
        createWorkerConnection: () => ({ on: jest.fn() }),
        ping: jest.fn(),
      })
      .overrideProvider(QueueService)
      .useValue({ enqueue: jest.fn(), queue: jest.fn(), registerRepeatableJobs: jest.fn() })
      .compile();

    const [escalation, delivery, notification, relay, maintenance] = workers;

    // Each resolves, which means its whole constructor dependency chain resolved too.
    expect(moduleRef.get(escalation.EscalationWorker, { strict: false })).toBeDefined();
    expect(moduleRef.get(delivery.WebhookDeliveryWorker, { strict: false })).toBeDefined();
    expect(moduleRef.get(notification.NotificationWorker, { strict: false })).toBeDefined();
    expect(moduleRef.get(relay.OutboxRelayWorker, { strict: false })).toBeDefined();
    expect(moduleRef.get(maintenance.MaintenanceWorker, { strict: false })).toBeDefined();

    await moduleRef.close();
  });
});
