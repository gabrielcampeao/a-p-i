import { Injectable } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { type Env } from './env.validation';

export interface RateLimitRule {
  limit: number;
  windowSeconds: number;
}

/**
 * The single read path for configuration. Everything below is already validated and
 * coerced by the Zod schema, so callers get real numbers and booleans instead of
 * strings, and an ESLint rule keeps `process.env` out of the rest of the codebase.
 */
@Injectable()
export class AppConfigService {
  constructor(private readonly config: ConfigService<Env, true>) {}

  private get<K extends keyof Env>(key: K): Env[K] {
    return this.config.get(key, { infer: true });
  }

  get nodeEnv(): Env['NODE_ENV'] {
    return this.get('NODE_ENV');
  }
  get isProduction(): boolean {
    return this.nodeEnv === 'production';
  }
  get isTest(): boolean {
    return this.nodeEnv === 'test';
  }
  get appRole(): Env['APP_ROLE'] {
    return this.get('APP_ROLE');
  }
  get servesHttp(): boolean {
    return this.appRole !== 'worker';
  }
  get runsWorkers(): boolean {
    return this.appRole !== 'api';
  }

  get port(): number {
    return this.get('PORT');
  }
  get bodyLimit(): string {
    return this.get('BODY_LIMIT');
  }
  get trustProxyHops(): number {
    return this.get('TRUST_PROXY_HOPS');
  }

  /** `*` means "reflect any origin"; otherwise an explicit allow-list. */
  get corsOrigins(): '*' | string[] {
    const raw = this.get('CORS_ORIGINS').trim();
    if (raw === '*') return '*';
    return raw
      .split(',')
      .map((origin) => origin.trim())
      .filter(Boolean);
  }

  get databaseUrl(): string {
    return this.get('DATABASE_URL');
  }
  get redisUrl(): string {
    return this.get('REDIS_URL');
  }

  get jwtSecret(): string {
    return this.get('JWT_SECRET');
  }
  get jwtRefreshSecret(): string {
    return this.get('JWT_REFRESH_SECRET');
  }
  get webhookSigningSecret(): string {
    return this.get('WEBHOOK_SIGNING_SECRET');
  }
  /** Current key first, then retired keys still accepted for decryption. */
  get webhookSecretKeys(): string[] {
    return [this.get('WEBHOOK_SIGNING_SECRET'), ...this.get('WEBHOOK_SIGNING_SECRET_PREVIOUS')];
  }

  get accessTokenTtl(): string {
    return this.get('ACCESS_TOKEN_TTL');
  }
  get refreshTokenTtl(): string {
    return this.get('REFRESH_TOKEN_TTL');
  }
  get passwordResetTtl(): string {
    return this.get('PASSWORD_RESET_TTL');
  }
  get emailVerificationTtl(): string {
    return this.get('EMAIL_VERIFICATION_TTL');
  }

  get rateLimits(): Record<
    'global' | 'login' | 'registration' | 'passwordReset' | 'alertIngest' | 'memberInvite',
    RateLimitRule
  > {
    return {
      global: {
        limit: this.get('RATE_LIMIT_GLOBAL'),
        windowSeconds: this.get('RATE_LIMIT_GLOBAL_WINDOW'),
      },
      login: {
        limit: this.get('RATE_LIMIT_LOGIN'),
        windowSeconds: this.get('RATE_LIMIT_LOGIN_WINDOW'),
      },
      registration: {
        limit: this.get('RATE_LIMIT_REGISTRATION'),
        windowSeconds: this.get('RATE_LIMIT_REGISTRATION_WINDOW'),
      },
      memberInvite: {
        limit: this.get('RATE_LIMIT_MEMBER_INVITE'),
        windowSeconds: this.get('RATE_LIMIT_MEMBER_INVITE_WINDOW'),
      },
      passwordReset: {
        limit: this.get('RATE_LIMIT_PASSWORD_RESET'),
        windowSeconds: this.get('RATE_LIMIT_PASSWORD_RESET_WINDOW'),
      },
      alertIngest: {
        limit: this.get('RATE_LIMIT_ALERT_INGEST'),
        windowSeconds: this.get('RATE_LIMIT_ALERT_INGEST_WINDOW'),
      },
    };
  }

  get idempotencyTtlHours(): number {
    return this.get('IDEMPOTENCY_TTL_HOURS');
  }
  get staleIncidentMinutes(): number {
    return this.get('STALE_INCIDENT_MINUTES');
  }
  get postmortemReminderHours(): number {
    return this.get('POSTMORTEM_REMINDER_HOURS');
  }
  get webhookTimeoutMs(): number {
    return this.get('WEBHOOK_TIMEOUT_MS');
  }
  get webhookMaxAttempts(): number {
    return this.get('WEBHOOK_MAX_ATTEMPTS');
  }
  get webhookFailureThreshold(): number {
    return this.get('WEBHOOK_FAILURE_THRESHOLD');
  }
  get allowPrivateWebhookTargets(): boolean {
    return this.get('ALLOW_PRIVATE_WEBHOOK_TARGETS');
  }

  get logLevel(): Env['LOG_LEVEL'] {
    return this.get('LOG_LEVEL');
  }
  get logPretty(): boolean {
    // Never in production (log collectors want JSON) and never under test, where the
    // pino-pretty worker thread cannot be resolved from inside a Jest sandbox.
    return this.get('LOG_PRETTY') && !this.isProduction && !this.isTest;
  }
  get metricsEnabled(): boolean {
    return this.get('METRICS_ENABLED');
  }
  get metricsToken(): string | undefined {
    return this.get('METRICS_TOKEN') || undefined;
  }
  get swaggerEnabled(): boolean {
    return this.get('SWAGGER_ENABLED');
  }
  /**
   * Bearer token guarding /docs. Kept separate from the metrics token so that handing a
   * scrape credential to a monitoring system does not also hand over the API schema.
   */
  get docsToken(): string | undefined {
    return this.get('DOCS_TOKEN') || undefined;
  }
}
