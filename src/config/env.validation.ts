import { z } from 'zod';

const DURATION_PATTERN = /^\d+(ms|s|m|h|d)$/;

const duration = (label: string) =>
  z.string().regex(DURATION_PATTERN, `${label} must look like 15m, 24h or 30d`);

const positiveInt = (fallback: number) => z.coerce.number().int().positive().default(fallback);

/** Env values are always strings, so booleans are normalised before validation. */
const bool = (fallback: boolean) =>
  z.preprocess((value) => {
    if (value === undefined || value === '') return fallback;
    if (typeof value === 'boolean') return value;
    return typeof value === 'string' && value.toLowerCase() === 'true';
  }, z.boolean());

const urlWithScheme = (label: string, scheme: string) =>
  z.string().refine((value) => value.startsWith(scheme), {
    message: `${label} must be a ${scheme} connection string`,
  });

/**
 * A secret is only a secret if it is long enough to survive an offline guess. 32
 * characters is the floor; production additionally refuses anything that still looks
 * like a placeholder.
 */
const secret = (label: string) => z.string().min(32, `${label} must be at least 32 characters`);

/**
 * Bearer token guarding an operator surface (/metrics, /docs). Optional, because those
 * surfaces are unauthenticated conveniences in development - but never weak: a token
 * short enough to guess is worse than none, because it looks like protection.
 */
const operatorToken = (label: string) =>
  z
    .string()
    .min(32, `${label} must be at least 32 characters when set`)
    .optional()
    // An empty string in a .env file means "not configured", not "the empty token".
    .or(z.literal('').transform(() => undefined));

const MIN_DISTINCT_SECRET_CHARACTERS = 10;

/**
 * Credentials that are known to be defaults: the ones this repository documents for local
 * development, and the ones every database image and tutorial uses. A production database
 * reachable with them is one guess away from compromise.
 */
const KNOWN_DATABASE_PASSWORDS = new Set([
  'sentinelops',
  'postgres',
  'password',
  'changeme',
  'admin',
  'secret',
  'root',
]);

function weakDatabaseCredentials(databaseUrl: string): string | null {
  let url: URL;
  try {
    url = new URL(databaseUrl);
  } catch {
    return null; // the URL rule above already reports it
  }
  // A socket or IAM/cert-authenticated connection legitimately carries no password.
  if (!url.hostname || url.searchParams.has('sslcert')) return null;

  const password = decodeURIComponent(url.password);
  if (!password) {
    return 'DATABASE_URL has no password; production must not connect without credentials';
  }
  if (
    KNOWN_DATABASE_PASSWORDS.has(password.toLowerCase()) ||
    password === decodeURIComponent(url.username)
  ) {
    return 'DATABASE_URL uses a well-known default password; set a generated one';
  }
  return null;
}

export const envSchema = z
  .object({
    NODE_ENV: z.enum(['development', 'test', 'production']).default('development'),
    APP_ROLE: z.enum(['api', 'worker', 'all']).default('all'),
    PORT: positiveInt(3000),
    CORS_ORIGINS: z.string().default('*'),
    BODY_LIMIT: z.string().default('256kb'),
    TRUST_PROXY_HOPS: z.coerce.number().int().min(0).max(10).default(0),

    DATABASE_URL: urlWithScheme('DATABASE_URL', 'postgres'),
    REDIS_URL: urlWithScheme('REDIS_URL', 'redis'),

    JWT_SECRET: secret('JWT_SECRET'),
    JWT_REFRESH_SECRET: secret('JWT_REFRESH_SECRET'),
    WEBHOOK_SIGNING_SECRET: secret('WEBHOOK_SIGNING_SECRET'),
    // Retired WEBHOOK_SIGNING_SECRET values, comma-separated, accepted for decrypting
    // endpoint secrets while they are re-encrypted under the current key.
    WEBHOOK_SIGNING_SECRET_PREVIOUS: z
      .string()
      .default('')
      .transform((raw) =>
        raw
          .split(',')
          .map((value) => value.trim())
          .filter((value) => value.length > 0),
      )
      .pipe(
        z.array(
          z
            .string()
            .min(32, 'each WEBHOOK_SIGNING_SECRET_PREVIOUS key must be at least 32 characters'),
        ),
      ),

    ACCESS_TOKEN_TTL: duration('ACCESS_TOKEN_TTL').default('15m'),
    REFRESH_TOKEN_TTL: duration('REFRESH_TOKEN_TTL').default('30d'),
    PASSWORD_RESET_TTL: duration('PASSWORD_RESET_TTL').default('1h'),
    EMAIL_VERIFICATION_TTL: duration('EMAIL_VERIFICATION_TTL').default('24h'),

    RATE_LIMIT_GLOBAL: positiveInt(300),
    RATE_LIMIT_GLOBAL_WINDOW: positiveInt(60),
    RATE_LIMIT_LOGIN: positiveInt(10),
    RATE_LIMIT_LOGIN_WINDOW: positiveInt(300),
    RATE_LIMIT_REGISTRATION: positiveInt(10),
    RATE_LIMIT_REGISTRATION_WINDOW: positiveInt(3600),
    RATE_LIMIT_MEMBER_INVITE: positiveInt(30),
    RATE_LIMIT_MEMBER_INVITE_WINDOW: positiveInt(3600),
    RATE_LIMIT_PASSWORD_RESET: positiveInt(5),
    RATE_LIMIT_PASSWORD_RESET_WINDOW: positiveInt(900),
    RATE_LIMIT_ALERT_INGEST: positiveInt(600),
    RATE_LIMIT_ALERT_INGEST_WINDOW: positiveInt(60),

    IDEMPOTENCY_TTL_HOURS: positiveInt(24),
    STALE_INCIDENT_MINUTES: positiveInt(60),
    POSTMORTEM_REMINDER_HOURS: positiveInt(48),
    WEBHOOK_TIMEOUT_MS: positiveInt(5000),
    WEBHOOK_MAX_ATTEMPTS: positiveInt(6),
    WEBHOOK_FAILURE_THRESHOLD: positiveInt(20),
    ALLOW_PRIVATE_WEBHOOK_TARGETS: bool(false),

    LOG_LEVEL: z
      .enum(['fatal', 'error', 'warn', 'info', 'debug', 'trace', 'silent'])
      .default('info'),
    LOG_PRETTY: bool(false),
    METRICS_ENABLED: bool(true),
    METRICS_TOKEN: operatorToken('METRICS_TOKEN'),
    SWAGGER_ENABLED: bool(true),
    DOCS_TOKEN: operatorToken('DOCS_TOKEN'),
  })
  .superRefine((env, ctx) => {
    const reject = (path: string, message: string) =>
      ctx.addIssue({ code: 'custom', path: [path], message });

    // Distinct signing keys: if the access-token key also signs refresh tokens, a leaked
    // access secret becomes a refresh-token forgery primitive.
    const secrets = [env.JWT_SECRET, env.JWT_REFRESH_SECRET, env.WEBHOOK_SIGNING_SECRET];
    if (new Set(secrets).size !== secrets.length) {
      reject('JWT_SECRET', 'JWT_SECRET, JWT_REFRESH_SECRET and WEBHOOK_SIGNING_SECRET must differ');
    }

    // Operator tokens must not be a signing key wearing a different name: a bearer token
    // is handed to a scraper and travels far more widely than a signing key should.
    const reused = [env.METRICS_TOKEN, env.DOCS_TOKEN].filter(
      (token): token is string => typeof token === 'string' && secrets.includes(token),
    );
    if (reused.length > 0) {
      reject('METRICS_TOKEN', 'METRICS_TOKEN and DOCS_TOKEN must not reuse a signing secret');
    }
    if (env.WEBHOOK_SIGNING_SECRET_PREVIOUS.includes(env.WEBHOOK_SIGNING_SECRET)) {
      reject(
        'WEBHOOK_SIGNING_SECRET_PREVIOUS',
        'WEBHOOK_SIGNING_SECRET_PREVIOUS must not contain the current WEBHOOK_SIGNING_SECRET',
      );
    }
    if (env.METRICS_TOKEN && env.METRICS_TOKEN === env.DOCS_TOKEN) {
      reject('DOCS_TOKEN', 'DOCS_TOKEN must differ from METRICS_TOKEN');
    }

    if (env.NODE_ENV !== 'production') return;

    // These checks only matter where a weak default is actually reachable by a user, so
    // they are scoped to production rather than blocking developers from booting.
    const placeholders: ReadonlyArray<readonly [string, string | undefined]> = [
      ['JWT_SECRET', env.JWT_SECRET],
      ['JWT_REFRESH_SECRET', env.JWT_REFRESH_SECRET],
      ['WEBHOOK_SIGNING_SECRET', env.WEBHOOK_SIGNING_SECRET],
      ['METRICS_TOKEN', env.METRICS_TOKEN],
      ['DOCS_TOKEN', env.DOCS_TOKEN],
      ...env.WEBHOOK_SIGNING_SECRET_PREVIOUS.map(
        (value) => ['WEBHOOK_SIGNING_SECRET_PREVIOUS', value] as const,
      ),
    ];
    for (const [name, value] of placeholders) {
      if (value && /dev-only|not-used|change-?me|placeholder|example/i.test(value)) {
        reject(name, `${name} still contains a development placeholder`);
      } else if (value && new Set(value).size < MIN_DISTINCT_SECRET_CHARACTERS) {
        // Length alone accepted forty copies of one character. This is not an entropy
        // estimate, just a floor that catches obviously hand-typed values.
        reject(name, `${name} looks low-entropy; generate it with: openssl rand -base64 48`);
      }
    }

    const databaseCredentialProblem = weakDatabaseCredentials(env.DATABASE_URL);
    if (databaseCredentialProblem) reject('DATABASE_URL', databaseCredentialProblem);

    // Fail closed on the operator surfaces. Leaving these optional in production is how
    // /metrics and /docs end up publicly readable on a deployment that set only the
    // variables the README marks as required.
    if (env.METRICS_ENABLED && !env.METRICS_TOKEN) {
      reject(
        'METRICS_TOKEN',
        'METRICS_TOKEN is required in production when METRICS_ENABLED is true. ' +
          'Generate one with: openssl rand -base64 48 (or set METRICS_ENABLED=false)',
      );
    }
    if (env.SWAGGER_ENABLED && !env.DOCS_TOKEN) {
      reject(
        'DOCS_TOKEN',
        'DOCS_TOKEN is required in production when SWAGGER_ENABLED is true. ' +
          'Generate one with: openssl rand -base64 48 (or set SWAGGER_ENABLED=false)',
      );
    }

    const origins = env.CORS_ORIGINS.split(',').map((origin) => origin.trim());
    if (origins.includes('*')) {
      // A '*' inside a list is not a wildcard to the CORS middleware - it matches nothing -
      // but it records an intent to allow everything, which production must not carry.
      reject('CORS_ORIGINS', 'CORS_ORIGINS must list explicit origins in production');
    }
    if (env.LOG_PRETTY) {
      reject('LOG_PRETTY', 'LOG_PRETTY must be false in production; log collectors expect JSON');
    }
    if (env.ALLOW_PRIVATE_WEBHOOK_TARGETS) {
      reject(
        'ALLOW_PRIVATE_WEBHOOK_TARGETS',
        'Private webhook targets must stay disabled in production (SSRF)',
      );
    }
  });

export type Env = z.infer<typeof envSchema>;

export function validateEnv(raw: Record<string, unknown>): Env {
  const parsed = envSchema.safeParse(raw);
  if (parsed.success) return parsed.data;

  const details = parsed.error.issues
    .map((issue) => `  - ${issue.path.join('.') || '(root)'}: ${issue.message}`)
    .join('\n');
  throw new Error(`Invalid environment configuration:\n${details}`);
}
