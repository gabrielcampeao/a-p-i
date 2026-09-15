/**
 * Builds deterministic BullMQ job ids.
 *
 * A deterministic id is how this codebase makes enqueueing idempotent: BullMQ ignores an
 * add() whose id already exists. But BullMQ also validates custom ids - it rejects an id
 * that parses as an integer, and (as of 5.x) any id containing ':' unless it happens to
 * have exactly three ':'-separated parts, a shape it reserves for repeatable jobs.
 *
 * Every id here was once written as `kind:part:part`, and most had two or four parts, so
 * add() threw for escalations, escalation notifications, stale-incident notices and
 * webhook deliveries. Unit tests replaced the queue and never saw it. All producers now
 * build ids through this function, which refuses anything BullMQ would refuse.
 */
export function jobId(kind: string, ...parts: Array<string | number>): string {
  const id = [kind, ...parts.map(String)].join('_');

  if (id.includes(':')) {
    throw new Error(`Job id "${id}" contains ':', which BullMQ rejects`);
  }
  if (String(parseInt(id, 10)) === id) {
    throw new Error(`Job id "${id}" is an integer, which BullMQ rejects`);
  }
  return id;
}
