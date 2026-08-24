/**
 * Safety checks that run before the development seed touches a database.
 *
 * The seed is destructive - it deletes and rebuilds the demo organization - and it plants
 * accounts whose password is published in the repository. Guarding it on NODE_ENV is not
 * enough: NODE_ENV is usually set inside the container, not in the shell of an operator
 * running a maintenance command, so `npm run db:seed` with DATABASE_URL pointing at a
 * real database would sail straight past that check.
 *
 * The guard therefore inspects the thing that actually decides where the writes land -
 * the connection target - and requires an explicit confirmation for anything that is not
 * a loopback address.
 *
 * Kept free of Nest and Prisma imports so it can be unit tested directly.
 */

export const SEED_CONFIRM_VAR = 'SEED_CONFIRM';
export const SEED_CONFIRM_VALUE = 'yes';

export type TargetKind = 'loopback' | 'remote' | 'unknown';

export interface DatabaseTarget {
  /** Hostname as written in the URL, lowercased. Empty for a unix socket. */
  host: string;
  kind: TargetKind;
}

/**
 * Loopback names and addresses. Anything outside this list - including Docker service
 * names like `postgres`, `host.docker.internal`, and private-range addresses - counts as
 * remote, because a hostname alone cannot tell a developer's container apart from a
 * production cluster's service.
 */
const LOOPBACK_HOSTNAMES = new Set([
  'localhost',
  'localhost.localdomain',
  '::1',
  '0:0:0:0:0:0:0:1',
]);

function isLoopbackAddress(host: string): boolean {
  if (LOOPBACK_HOSTNAMES.has(host)) return true;
  // The whole 127.0.0.0/8 block, not just 127.0.0.1.
  return /^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(host);
}

/**
 * Extracts the connection target from a PostgreSQL URL.
 *
 * `new URL` keeps IPv6 hosts in brackets and percent-encodes nothing useful here, so the
 * brackets are stripped before comparison. A URL that cannot be parsed is reported as
 * `unknown`, which the caller treats as unsafe rather than assuming the best.
 */
export function classifyDatabaseTarget(databaseUrl: string | undefined): DatabaseTarget {
  if (!databaseUrl) return { host: '', kind: 'unknown' };

  let url: URL;
  try {
    url = new URL(databaseUrl);
  } catch {
    return { host: '', kind: 'unknown' };
  }

  const host = url.hostname.toLowerCase().replace(/^\[|\]$/g, '');

  // No host means a unix domain socket (…?host=/var/run/postgresql), which is local by
  // construction - a socket path cannot reach another machine.
  if (host === '') return { host: '', kind: 'loopback' };

  return { host, kind: isLoopbackAddress(host) ? 'loopback' : 'remote' };
}

export function isSeedConfirmed(confirmValue: string | undefined): boolean {
  return (confirmValue ?? '').trim().toLowerCase() === SEED_CONFIRM_VALUE;
}

export interface SeedGuardInput {
  databaseUrl: string | undefined;
  nodeEnv: string | undefined;
  confirm: string | undefined;
}

/**
 * Throws unless it is safe to seed. Returns the classified target so the caller can log
 * where it is about to write.
 */
export function assertSeedTargetAllowed(input: SeedGuardInput): DatabaseTarget {
  // NODE_ENV=production is an absolute refusal, not something confirmation can override.
  // It is a weak signal on its own, which is why it is only the first of two checks.
  if (input.nodeEnv === 'production') {
    throw new Error(
      'Refusing to seed: NODE_ENV=production. The seed creates accounts whose password ' +
        'is published in this repository and deletes the demo organization if it exists.',
    );
  }

  const target = classifyDatabaseTarget(input.databaseUrl);

  if (target.kind === 'unknown') {
    throw new Error(
      'Refusing to seed: DATABASE_URL is missing or could not be parsed, so the target ' +
        'database cannot be verified.',
    );
  }

  if (target.kind === 'remote' && !isSeedConfirmed(input.confirm)) {
    throw new Error(
      `Refusing to seed: DATABASE_URL points at "${target.host}", which is not a loopback ` +
        'address. Seeding is destructive and plants publicly known demo credentials.\n' +
        `If this really is a disposable database, re-run with ${SEED_CONFIRM_VAR}=${SEED_CONFIRM_VALUE}.`,
    );
  }

  return target;
}
