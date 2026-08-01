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

    ACCESS_TOKEN_TTL: duration('ACCESS_TOKEN_TTL').default('15m'),
    REFRESH_TOKEN_TTL: duration('REFRESH_TOKEN_TTL').default('30d'),
    PASSWORD_RESET_TTL: duration('PASSWORD_RESET_TTL').default('1h'),
    EMAIL_VERIFICATION_TTL: duration('EMAIL_VERIFICATION_TTL').default('24h'),

    RATE_LIMIT_GLOBAL: positiveInt(300),
    RATE_LIMIT_GLOBAL_WINDOW: positiveInt(60),
    RATE_LIMIT_LOGIN: positiveInt(10),
    RATE_LIMIT_LOGIN_WINDOW: positiveInt(300),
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
    METRICS_TOKEN: z.string().optional(),
    SWAGGER_ENABLED: bool(true),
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

    if (env.NODE_ENV !== 'production') return;

    // These checks only matter where a weak default is actually reachable by a user, so
    // they are scoped to production rather than blocking developers from booting.
    const placeholders: ReadonlyArray<readonly [string, string]> = [
      ['JWT_SECRET', env.JWT_SECRET],
      ['JWT_REFRESH_SECRET', env.JWT_REFRESH_SECRET],
      ['WEBHOOK_SIGNING_SECRET', env.WEBHOOK_SIGNING_SECRET],
    ];
    for (const [name, value] of placeholders) {
      if (/dev-only|change-?me|placeholder|example/i.test(value)) {
        reject(name, `${name} still contains a development placeholder`);
      }
    }

    if (env.CORS_ORIGINS.trim() === '*') {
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
