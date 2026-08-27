import { readFileSync } from 'node:fs';
import { join } from 'node:path';

/**
 * Invariants of the committed Compose stack.
 *
 * Docker is not available in every environment this suite runs in, so rather than
 * shelling out to `docker compose config`, these tests assert the two properties that
 * carry the security weight and can be verified from the file itself:
 *
 *  1. No secret value is written in the file. The previous version embedded JWT signing
 *     keys, which meant anyone who deployed the stack was running with keys published in
 *     the repository - enough to forge an access token for any user of any organization.
 *  2. Every sensitive value uses the `${VAR:?message}` form, so Compose aborts with a
 *     named error instead of falling back to a value that would then be public.
 *
 * `docker compose config` is still the authoritative check and is documented in the
 * README; this guards the file against regression in environments without Docker.
 */
describe('docker-compose.yml', () => {
  const root = join(__dirname, '..', '..');
  const compose = readFileSync(join(root, 'docker-compose.yml'), 'utf8');
  const envExample = readFileSync(join(root, '.env.example'), 'utf8');

  /** Variables Compose will refuse to start without: the `${VAR:?...}` form. */
  const required = [...compose.matchAll(/\$\{([A-Z_]+):\?/g)].map((m) => m[1] as string);

  it('requires every sensitive value through the failing interpolation form', () => {
    for (const variable of [
      'JWT_SECRET',
      'JWT_REFRESH_SECRET',
      'WEBHOOK_SIGNING_SECRET',
      'POSTGRES_PASSWORD',
    ]) {
      expect(required).toContain(variable);
    }
  });

  it('embeds no secret literal', () => {
    // The exact strings the audited version shipped, plus the generic shapes.
    for (const leaked of [
      'dev-only-access-token-secret',
      'dev-only-refresh-token-secret',
      'dev-only-webhook-signing-secret',
      'POSTGRES_PASSWORD: sentinelops',
    ]) {
      expect(compose).not.toContain(leaked);
    }
  });

  it('never assigns a secret a literal default', () => {
    // `${VAR:-fallback}` on a secret would reintroduce exactly the problem: a value that
    // is public because it lives in the repository.
    const defaulted = [...compose.matchAll(/\$\{([A-Z_]+):-([^}]*)\}/g)];

    for (const [, variable, fallback] of defaulted) {
      const sensitive = /SECRET|PASSWORD|TOKEN/.test(variable as string);
      if (sensitive) {
        // A token may default to empty (meaning "not configured"), never to a value.
        expect(fallback).toBe('');
      }
    }
  });

  it('every required variable is present in .env.example, so cp + up works', () => {
    // The hardening is only sustainable if the documented local workflow still works in
    // one step; otherwise somebody reverts it.
    for (const variable of new Set(required)) {
      expect(envExample).toMatch(new RegExp(`^${variable}=`, 'm'));
    }
  });

  it('declares itself development-only and explains why', () => {
    expect(compose).toMatch(/LOCAL DEVELOPMENT ONLY/);
    expect(compose).toMatch(/Do not deploy this file/);
  });

  it('keeps the development-only settings explicit rather than hidden', () => {
    // These are genuinely required locally; the requirement is that a reader sees them
    // and understands they are unsafe elsewhere, not that they are removed.
    expect(compose).toContain('NODE_ENV: development');
    expect(compose).toMatch(/CORS_ORIGINS: '\*'/);
    expect(compose).toMatch(/ALLOW_PRIVATE_WEBHOOK_TARGETS: 'true'/);
    expect(compose).toMatch(/refuses to start/);
  });

  it('does not set NODE_ENV=production anywhere', () => {
    // Promoting this stack by flipping one variable must not be possible: the other
    // settings would then be rejected at boot, which is the intended backstop.
    expect(compose).not.toMatch(/NODE_ENV:\s*production/);
  });
});
