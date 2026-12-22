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

  describe('WEBHOOK_SIGNING_SECRET_PREVIOUS', () => {
    const retired = 'a-retired-webhook-secret-long-enough-000004';

    it('defaults to no retired keys', () => {
      expect(validateEnv(valid).WEBHOOK_SIGNING_SECRET_PREVIOUS).toEqual([]);
    });

    it('parses a comma-separated list, ignoring blanks and whitespace', () => {
      const env = validateEnv({
        ...valid,
        WEBHOOK_SIGNING_SECRET_PREVIOUS: ` ${retired} ,, a-second-retired-secret-long-enough-000005 `,
      });
      expect(env.WEBHOOK_SIGNING_SECRET_PREVIOUS).toEqual([
        retired,
        'a-second-retired-secret-long-enough-000005',
      ]);
    });

    it('refuses a short retired key', () => {
      expect(() => validateEnv({ ...valid, WEBHOOK_SIGNING_SECRET_PREVIOUS: 'short' })).toThrow(
        /at least 32 characters/,
      );
    });

    it('refuses the current key listed as retired', () => {
      expect(() =>
        validateEnv({
          ...valid,
          WEBHOOK_SIGNING_SECRET_PREVIOUS: valid.WEBHOOK_SIGNING_SECRET,
        }),
      ).toThrow(/must not contain the current/);
    });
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
      // The operator surfaces are off by default in these fixtures so that each test
      // exercises one rule at a time; they have their own describe block below.
      METRICS_ENABLED: 'false',
      SWAGGER_ENABLED: 'false',
    };

    it('accepts a properly configured production environment', () => {
      expect(() => validateEnv(production)).not.toThrow();
    });

    describe('database credentials', () => {
      const withDatabase = (url: string) => ({ ...production, DATABASE_URL: url });

      it.each([
        ['the documented development default', 'postgresql://sentinelops:sentinelops@db:5432/app'],
        ['the image default', 'postgresql://postgres:postgres@db:5432/app'],
        ['a well-known password', 'postgresql://app:Password@db:5432/app'],
        ['a password equal to the user name', 'postgresql://reporting:reporting@db:5432/app'],
        ['no password at all', 'postgresql://app@db:5432/app'],
      ])('refuses %s', (_label, url) => {
        expect(() => validateEnv(withDatabase(url))).toThrow(/DATABASE_URL/);
      });

      it('accepts a generated password, including one that needs URL encoding', () => {
        expect(() =>
          validateEnv(withDatabase('postgresql://app:Vq7r%2FT2m%40Z9xLp4@db:5432/app')),
        ).not.toThrow();
      });

      it('accepts certificate authentication, which carries no password', () => {
        expect(() =>
          validateEnv(withDatabase('postgresql://app@db:5432/app?sslcert=/run/secrets/client.crt')),
        ).not.toThrow();
      });

      it('leaves development alone', () => {
        expect(() =>
          validateEnv({
            ...valid,
            DATABASE_URL: 'postgresql://sentinelops:sentinelops@localhost/app',
          }),
        ).not.toThrow();
      });
    });

    it('refuses a long secret with almost no distinct characters', () => {
      expect(() => validateEnv({ ...production, JWT_SECRET: 'a'.repeat(40) })).toThrow(
        /JWT_SECRET looks low-entropy/,
      );
      expect(() =>
        validateEnv({ ...production, JWT_REFRESH_SECRET: 'abababababababababababababababab' }),
      ).toThrow(/JWT_REFRESH_SECRET looks low-entropy/);
    });

    it('refuses a wildcard hidden inside an origin list', () => {
      expect(() =>
        validateEnv({ ...production, CORS_ORIGINS: 'https://app.example.com, *' }),
      ).toThrow(/CORS_ORIGINS/);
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

    it('refuses the secrets written in the CI workflow', () => {
      expect(() =>
        validateEnv({ ...production, JWT_SECRET: 'ci-access-secret-not-used-anywhere-real-000001' }),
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

    describe('operator surfaces fail closed', () => {
      // The audited defect: METRICS_TOKEN and DOCS_TOKEN were optional with no production
      // check, so a deploy that set only the variables the README marks as required came
      // up with /metrics and /docs publicly readable.
      const token = (suffix: string) => `an-operator-token-long-enough-to-be-real-${suffix}`;

      it('refuses to boot with metrics enabled and no METRICS_TOKEN', () => {
        expect(() =>
          validateEnv({ ...production, METRICS_ENABLED: 'true', SWAGGER_ENABLED: 'false' }),
        ).toThrow(/METRICS_TOKEN is required in production/);
      });

      it('boots with metrics enabled and a token configured', () => {
        expect(() =>
          validateEnv({
            ...production,
            METRICS_ENABLED: 'true',
            METRICS_TOKEN: token('metrics'),
            SWAGGER_ENABLED: 'false',
          }),
        ).not.toThrow();
      });

      it('boots with metrics switched off and no token', () => {
        // Turning the surface off is a legitimate alternative to protecting it.
        expect(() =>
          validateEnv({ ...production, METRICS_ENABLED: 'false', SWAGGER_ENABLED: 'false' }),
        ).not.toThrow();
      });

      it('refuses to boot with Swagger enabled and no DOCS_TOKEN', () => {
        expect(() =>
          validateEnv({ ...production, METRICS_ENABLED: 'false', SWAGGER_ENABLED: 'true' }),
        ).toThrow(/DOCS_TOKEN is required in production/);
      });

      it('boots with Swagger enabled and a docs token configured', () => {
        expect(() =>
          validateEnv({
            ...production,
            METRICS_ENABLED: 'false',
            SWAGGER_ENABLED: 'true',
            DOCS_TOKEN: token('docs'),
          }),
        ).not.toThrow();
      });

      it('reports both surfaces at once when both are unprotected', () => {
        const attempt = () =>
          validateEnv({ ...production, METRICS_ENABLED: 'true', SWAGGER_ENABLED: 'true' });

        expect(attempt).toThrow(/METRICS_TOKEN/);
        expect(attempt).toThrow(/DOCS_TOKEN/);
      });

      it('rejects a token short enough to guess', () => {
        // A weak token is worse than none: it looks like protection.
        expect(() => validateEnv({ ...valid, METRICS_TOKEN: 'short-token' })).toThrow(
          /at least 32 characters/,
        );
      });

      it('rejects a token that still contains a placeholder', () => {
        expect(() =>
          validateEnv({
            ...production,
            METRICS_ENABLED: 'true',
            SWAGGER_ENABLED: 'false',
            METRICS_TOKEN: 'dev-only-metrics-token-change-me-0123456789',
          }),
        ).toThrow(/development placeholder/);
      });

      it('rejects an operator token that reuses a signing secret', () => {
        // A bearer token is handed to a scraper and travels far more widely than a
        // signing key should.
        expect(() => validateEnv({ ...valid, METRICS_TOKEN: valid.JWT_SECRET })).toThrow(
          /must not reuse a signing secret/,
        );
      });

      it('rejects the same token guarding both surfaces', () => {
        expect(() =>
          validateEnv({ ...valid, METRICS_TOKEN: token('same'), DOCS_TOKEN: token('same') }),
        ).toThrow(/DOCS_TOKEN must differ/);
      });

      it('treats an empty token as unset rather than as the empty token', () => {
        expect(
          validateEnv({ ...valid, METRICS_TOKEN: '', DOCS_TOKEN: '' }).METRICS_TOKEN,
        ).toBeUndefined();
      });

      it('leaves development free of both requirements', () => {
        // The convenience that makes the surfaces usable locally is preserved.
        const env = validateEnv({ ...valid, METRICS_ENABLED: 'true', SWAGGER_ENABLED: 'true' });
        expect(env.METRICS_TOKEN).toBeUndefined();
        expect(env.DOCS_TOKEN).toBeUndefined();
      });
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
