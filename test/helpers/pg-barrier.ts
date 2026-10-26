import { Client } from 'pg';

/**
 * Deterministic interleaving for race tests.
 *
 * Firing two requests with Promise.all and hoping they overlap proves little: most runs
 * never hit the dangerous ordering, so a test can pass with the protection removed. A
 * barrier holds a row lock from a separate connection, lets the racing operations pile up
 * behind it in a known order, confirms from pg_stat_activity that they really are waiting,
 * and only then releases them.
 */
export class RowLockBarrier {
  private constructor(private readonly client: Client) {}

  /** Opens a transaction that holds FOR UPDATE on one row until release(). */
  static async hold(
    table: 'sessions' | 'users' | 'failed_jobs' | 'incidents',
    id: string,
  ): Promise<RowLockBarrier> {
    const client = new Client({ connectionString: connectionString() });
    await client.connect();
    await client.query('BEGIN');
    // The table name comes from the union type above, never from input.
    await client.query(`SELECT 1 FROM ${table} WHERE id = $1 FOR UPDATE`, [id]);
    return new RowLockBarrier(client);
  }

  /**
   * Resolves once at least `count` other backends in this database are waiting on a lock.
   * Checking the database's own view is what makes the ordering a fact rather than a hope.
   */
  async waitForWaiters(count: number, timeoutMs = 10_000): Promise<void> {
    const deadline = Date.now() + timeoutMs;
    for (;;) {
      // Statistics views are snapshotted once per transaction, and this connection is
      // inside the barrier's transaction - without clearing, every poll would see the
      // state from the first one.
      await this.client.query('SELECT pg_stat_clear_snapshot()');
      const result = await this.client.query<{ waiting: string }>(
        `SELECT count(*) AS waiting FROM pg_stat_activity
          WHERE datname = current_database() AND wait_event_type = 'Lock'
            AND pid <> pg_backend_pid()`,
      );
      if (Number(result.rows[0]?.waiting ?? 0) >= count) return;
      if (Date.now() > deadline) {
        const activity = await this.client.query<{ state: string; wait: string; query: string }>(
          `SELECT pid || ' ' || state AS state,
                  coalesce(wait_event_type || ':' || wait_event, '-') AS wait,
                  query
             FROM pg_stat_activity
            WHERE datname = current_database() AND pid <> pg_backend_pid()`,
        );
        const detail = activity.rows.map(
          (r) => `  [${r.state} ${r.wait}] ${r.query.replace(/\s+/g, ' ').slice(0, 220)}`,
        );
        throw new Error(
          [`Timed out waiting for ${count} lock waiter(s); saw ${result.rows[0]?.waiting}`]
            .concat(detail)
            .join('\n'),
        );
      }
      await new Promise((resolve) => setTimeout(resolve, 25));
    }
  }

  async release(): Promise<void> {
    try {
      await this.client.query('COMMIT');
    } finally {
      await this.client.end();
    }
  }
}

function connectionString(): string {
  const url = new URL(process.env.DATABASE_URL ?? '');
  // Prisma's ?schema= parameter means nothing to node-postgres.
  url.searchParams.delete('schema');
  return url.toString();
}
