import { validateEnv } from '../../src/config/env.validation';
import { parseDuration, addDuration } from '../../src/common/time/duration';

/**
 * Configuration is validated at boot and the process refuses to start if it is wrong.
 * These tests pin the rules that keep an insecure deployment from coming up quietly,
 * which is the failure mode nobody notices until it matters.
 */
describe('environment validation', () => {
  const valid = {
    DATABASE_URL: 'postgresql://user:pass@localhost:5432/db',
    REDIS_URL: 'redis://localhost:6379',
    JWT_SECRET: 'a-sufficiently-long-access-secret-0000001',
    JWT_REFRESH_SECRET: 'a-sufficiently-long-refresh-secret-000002',
    WEBHOOK_SIGNING_SECRET: 'a-sufficiently-long-webhook-secret-000003',
  };

  it('accepts a minimal valid configuration and applies defaults', () => {
    const env = validateEnv(valid);

    expect(env.NODE_ENV).toBe('development');
    expect(env.PORT).toBe(3000);
    expect(env.APP_ROLE).toBe('all');
    expect(env.ACCESS_TOKEN_TTL).toBe('15m');
    // Safe by default: reaching private networks must be opted into, not opted out of.
    expect(env.ALLOW_PRIVATE_WEBHOOK_TARGETS).toBe(false);
  });

  it('coerces numeric and boolean strings to real types', () => {
    const env = validateEnv({
      ...valid,
      PORT: '8080',
      METRICS_ENABLED: 'false',
      LOG_PRETTY: 'true',
    });

    expect(env.PORT).toBe(8080);
    expect(env.METRICS_ENABLED).toBe(false);
    expect(env.LOG_PRETTY).toBe(true);
  });

  describe('rejects', () => {
    it.each([
      ['a short secret', { JWT_SECRET: 'too-short' }, /at least 32 characters/],
      ['a non-postgres DATABASE_URL', { DATABASE_URL: 'mysql://localhost/db' }, /postgres/],
      ['a non-redis REDIS_URL', { REDIS_URL: 'http://localhost:6379' }, /redis/],
      ['a malformed duration', { ACCESS_TOKEN_TTL: '15 minutes' }, /15m, 24h or 30d/],
      ['a zero port', { PORT: '0' }, /PORT/],
      ['an unknown NODE_ENV', { NODE_ENV: 'staging' }, /NODE_ENV/],
    ])('%s', (_label, override, expected) => {
      expect(() => validateEnv({ ...valid, ...override })).toThrow(expected);
    });

    it('reusing one secret for two purposes', () => {
      // If the access-token key also signs refresh tokens, leaking one turns into the
      // ability to forge the other.
      expect(() => validateEnv({ ...valid, JWT_REFRESH_SECRET: valid.JWT_SECRET })).toThrow(
        /must differ/,
      );
    });

    it('reports every problem at once rather than one per restart', () => {
      expect(() => validateEnv({ ...valid, JWT_SECRET: 'short', PORT: 'abc' })).toThrow(
        /JWT_SECRET[\s\S]*PORT|PORT[\s\S]*JWT_SECRET/,
      );
    });
  });

  describe('production hardening', () => {
    const production = {
      ...valid,
      NODE_ENV: 'production',
      CORS_ORIGINS: 'https://app.example.com',
    };

    it('accepts a properly configured production environment', () => {
      expect(() => validateEnv(production)).not.toThrow();
    });

    it('refuses secrets that still look like the shipped placeholders', () => {
      // The single most likely production mistake: copying .env.example and changing only
      // the database URL.
      expect(() =>
        validateEnv({
          ...production,
          JWT_SECRET: 'dev-only-access-token-secret-change-me-0123456789',
        }),
      ).toThrow(/development placeholder/);
    });

    it('refuses a wildcard CORS origin', () => {
      expect(() => validateEnv({ ...production, CORS_ORIGINS: '*' })).toThrow(
        /explicit origins in production/,
      );
    });

    it('refuses pretty logging, which log collectors cannot parse', () => {
      expect(() => validateEnv({ ...production, LOG_PRETTY: 'true' })).toThrow(/LOG_PRETTY/);
    });

    it('refuses to allow private webhook targets', () => {
      // The SSRF escape hatch is for local development only; enabling it in production
      // would make the entire internal network reachable through a webhook URL.
      expect(() => validateEnv({ ...production, ALLOW_PRIVATE_WEBHOOK_TARGETS: 'true' })).toThrow(
        /SSRF/,
      );
    });

    it('applies none of these checks outside production', () => {
      expect(() =>
        validateEnv({
          ...valid,
          NODE_ENV: 'development',
          CORS_ORIGINS: '*',
          LOG_PRETTY: 'true',
          ALLOW_PRIVATE_WEBHOOK_TARGETS: 'true',
        }),
      ).not.toThrow();
    });
  });
});

describe('duration parsing', () => {
  it.each([
    ['500ms', 500],
    ['30s', 30_000],
    ['15m', 900_000],
    ['24h', 86_400_000],
    ['30d', 2_592_000_000],
  ])('parses %s', (input, expected) => {
    expect(parseDuration(input)).toBe(expected);
  });

  it.each([['15'], ['m'], ['15 m'], ['-5m'], ['1.5h'], ['1w'], ['']])('rejects %p', (input) => {
    expect(() => parseDuration(input)).toThrow(/Cannot parse duration/);
  });

  it('adds a duration to a date', () => {
    const from = new Date('2026-03-01T00:00:00.000Z');
    expect(addDuration(from, '90m').toISOString()).toBe('2026-03-01T01:30:00.000Z');
  });

  it('agrees with what jsonwebtoken is given, so exp and expires_at cannot drift', () => {
    // The same string is handed to the JWT library for exp and used here for the database
    // column; if these two disagreed, a session row could outlive its own token.
    const ttl = '15m';
    const expected = new Date(Date.now() + 15 * 60_000).getTime();
    expect(Math.abs(addDuration(new Date(), ttl).getTime() - expected)).toBeLessThan(50);
  });
});
