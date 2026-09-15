import { jobId } from '../../src/jobs/job-id';

/**
 * BullMQ rejects custom ids containing ':' (unless they have exactly three parts) and ids
 * that parse as integers. The shapes that used to be built by hand broke the first rule
 * and made every escalation and webhook enqueue throw; the real-queue integration suite
 * proves the ids against BullMQ itself, this pins the rules without Redis.
 */
describe('jobId', () => {
  const uuid = '6f1c2b7e-3a4d-4e5f-8a9b-0c1d2e3f4a5b';

  it('joins the parts with underscores', () => {
    expect(jobId('escalate', uuid, 0, 1)).toBe(`escalate_${uuid}_0_1`);
  });

  it('is deterministic, which is what makes enqueueing idempotent', () => {
    expect(jobId('notify', uuid, 0, 1, uuid)).toBe(jobId('notify', uuid, 0, 1, uuid));
  });

  it('distinguishes every part', () => {
    expect(jobId('escalate', uuid, 0, 1)).not.toBe(jobId('escalate', uuid, 1, 0));
  });

  it.each([
    ['a colon in a part', () => jobId('deliver', 'a:b')],
    ['a colon in the kind', () => jobId('deliver:x', uuid)],
    ['an integer id', () => jobId('42')],
  ])('refuses %s', (_label, build) => {
    expect(build).toThrow(/BullMQ rejects/);
  });
});
