import { FailedJobStatus } from '@prisma/client';
import { QueueService } from '../../src/jobs/queue.service';
import {
  closeTestApp,
  createTestApp,
  resetDatabase,
  resetRedis,
  type TestContext,
} from '../helpers/test-app';
import { createTenant, http, type TenantFixture } from '../helpers/fixtures';
import { RowLockBarrier } from '../helpers/pg-barrier';

/**
 * The dead-letter API and the audit trail, from the tenant boundary inwards.
 *
 * Failed-job rows are inserted directly: producing them through a real worker is covered
 * by the queue tests, and what matters here is who can see and act on them.
 */
describe('Failed jobs and audit trail (integration)', () => {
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
    context.enqueued.length = 0;
    alpha = await createTenant(context, 'alpha');
    beta = await createTenant(context, 'beta');
  });

  const as = (tenant: TenantFixture) => ({
    authorization: `Bearer ${tenant.owner.accessToken}`,
  });

  let jobCounter = 0;
  const failedJob = (organizationId: string | null) =>
    context.prisma.failedJob.create({
      data: {
        organizationId,
        queue: 'notifications',
        jobId: `job-${++jobCounter}`,
        jobName: 'notify-user',
        attemptsMade: 5,
        failedReason: 'SMTP relay refused the connection',
        payload: { organizationId, incidentId: '00000000-0000-4000-8000-000000000000' },
      },
    });

  describe('tenant isolation', () => {
    it('lists only the caller organization jobs, never platform-level ones', async () => {
      const alphaJob = await failedJob(alpha.organizationId);
      await failedJob(beta.organizationId);
      await failedJob(null);

      const response = await http(context).get('/v1/jobs/failed').set(as(alpha)).expect(200);

      const ids = (response.body.data as Array<{ id: string }>).map((row) => row.id);
      expect(ids).toEqual([alphaJob.id]);
    });

    it.each([
      ['read', (id: string) => http(context).get(`/v1/jobs/failed/${id}`)],
      ['retry', (id: string) => http(context).post(`/v1/jobs/failed/${id}/retry`)],
      ['discard', (id: string) => http(context).delete(`/v1/jobs/failed/${id}`)],
    ])('returns 404 when another tenant tries to %s a job', async (_label, call) => {
      const alphaJob = await failedJob(alpha.organizationId);

      const response = await call(alphaJob.id).set(as(beta));
      expect(response.status).toBe(404);

      const row = await context.prisma.failedJob.findUniqueOrThrow({ where: { id: alphaJob.id } });
      expect(row.status).toBe(FailedJobStatus.FAILED);
      expect(context.enqueued).toHaveLength(0);
    });

    it('never exposes a platform-level job by id', async () => {
      const platformJob = await failedJob(null);
      await http(context).get(`/v1/jobs/failed/${platformJob.id}`).set(as(alpha)).expect(404);
      await http(context)
        .post(`/v1/jobs/failed/${platformJob.id}/retry`)
        .set(as(alpha))
        .expect(404);
    });

    it('scopes the audit trail to the caller organization', async () => {
      const alphaTrail = await http(context).get('/v1/audit-logs').set(as(alpha)).expect(200);
      const betaTrail = await http(context).get('/v1/audit-logs').set(as(beta)).expect(200);

      const orgsIn = (body: { data: Array<{ organizationId: string }> }) =>
        new Set(body.data.map((row) => row.organizationId));

      expect(alphaTrail.body.data.length).toBeGreaterThan(0);
      expect(orgsIn(alphaTrail.body)).toEqual(new Set([alpha.organizationId]));
      expect(orgsIn(betaTrail.body)).toEqual(new Set([beta.organizationId]));
    });

    it('cannot filter its way into another tenant audit trail', async () => {
      const response = await http(context)
        .get('/v1/audit-logs')
        .query({ actorId: beta.owner.userId })
        .set(as(alpha))
        .expect(200);
      expect(response.body.data).toEqual([]);
    });
  });

  describe('retry and discard', () => {
    it('re-enqueues once and records who retried it', async () => {
      const job = await failedJob(alpha.organizationId);

      await http(context).post(`/v1/jobs/failed/${job.id}/retry`).set(as(alpha)).expect(202);

      expect(context.enqueued).toHaveLength(1);
      expect(context.enqueued[0]).toMatchObject({ queue: 'notifications', name: 'notify-user' });
      const row = await context.prisma.failedJob.findUniqueOrThrow({ where: { id: job.id } });
      expect(row.status).toBe(FailedJobStatus.RETRIED);
      expect(row.retriedById).toBe(alpha.owner.userId);
    });

    it('enqueues exactly once when retries arrive concurrently', async () => {
      const job = await failedJob(alpha.organizationId);

      // Every retry is held at its claim on the same row before any is allowed through,
      // so all five really do race - requests that merely arrived close together would
      // also produce one 202 if they happened to run one after another.
      const barrier = await RowLockBarrier.hold('failed_jobs', job.id);
      let results;
      try {
        const pending = Array.from({ length: 5 }, () =>
          http(context)
            .post(`/v1/jobs/failed/${job.id}/retry`)
            .set(as(alpha))
            .then((r) => r),
        );
        await barrier.waitForWaiters(5);
        await barrier.release();
        results = await Promise.all(pending);
      } catch (error) {
        await barrier.release().catch(() => undefined);
        throw error;
      }

      expect(results.map((r) => r.status).sort()).toEqual([202, 409, 409, 409, 409]);
      expect(context.enqueued).toHaveLength(1);
      expect(await context.prisma.auditLog.count({ where: { action: 'failed_job.retried' } })).toBe(
        1,
      );
    });

    it('refuses to retry a discarded job, or discard a retried one', async () => {
      const discarded = await failedJob(alpha.organizationId);
      const retried = await failedJob(alpha.organizationId);

      await http(context).delete(`/v1/jobs/failed/${discarded.id}`).set(as(alpha)).expect(204);
      // Discarding again is a no-op, not an error.
      await http(context).delete(`/v1/jobs/failed/${discarded.id}`).set(as(alpha)).expect(204);
      await http(context).post(`/v1/jobs/failed/${discarded.id}/retry`).set(as(alpha)).expect(409);

      await http(context).post(`/v1/jobs/failed/${retried.id}/retry`).set(as(alpha)).expect(202);
      await http(context).delete(`/v1/jobs/failed/${retried.id}`).set(as(alpha)).expect(409);

      expect(context.enqueued).toHaveLength(1);
    });

    it('leaves the job retryable when enqueueing fails', async () => {
      const job = await failedJob(alpha.organizationId);
      const enqueue = jest
        .spyOn(context.app.get(QueueService), 'enqueue')
        .mockRejectedValueOnce(new Error('Redis is unavailable'));

      try {
        await http(context).post(`/v1/jobs/failed/${job.id}/retry`).set(as(alpha)).expect(500);
      } finally {
        enqueue.mockRestore();
      }

      const row = await context.prisma.failedJob.findUniqueOrThrow({ where: { id: job.id } });
      expect(row.status).toBe(FailedJobStatus.FAILED);
      expect(row.retriedById).toBeNull();

      await http(context).post(`/v1/jobs/failed/${job.id}/retry`).set(as(alpha)).expect(202);
    });
  });
});
