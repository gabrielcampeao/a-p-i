import {
  canonicalJson,
  decryptSecret,
  decryptSecretWithRotation,
  encryptSecret,
  generateToken,
  safeEqual,
  sha256,
} from '../../src/common/crypto/crypto.util';
import { PasswordService } from '../../src/common/crypto/password.service';
import { redactJobPayload } from '../../src/jobs/dead-letter.service';

describe('crypto utilities', () => {
  describe('generateToken', () => {
    it('produces URL-safe output with no padding', () => {
      // These end up in URLs and headers; a raw base64 '+' or '/' would need escaping and
      // eventually would not be escaped somewhere.
      expect(generateToken()).toMatch(/^[A-Za-z0-9_-]+$/);
    });

    it('does not repeat', () => {
      const tokens = new Set(Array.from({ length: 500 }, () => generateToken()));
      expect(tokens.size).toBe(500);
    });

    it('carries at least 256 bits by default', () => {
      // 32 bytes encoded as base64url is 43 characters.
      expect(generateToken().length).toBeGreaterThanOrEqual(43);
    });
  });

  describe('safeEqual', () => {
    it('compares equal strings as equal', () => {
      expect(safeEqual('abc123', 'abc123')).toBe(true);
    });

    it.each([
      ['abc123', 'abc124'],
      ['abc123', 'abc12'],
      ['', 'a'],
      ['abc', 'ABC'],
    ])('reports %s and %s as different', (a, b) => {
      expect(safeEqual(a, b)).toBe(false);
    });

    it('does not throw on differing lengths', () => {
      // timingSafeEqual throws on mismatched buffer lengths; the wrapper has to handle
      // that or every comparison against a short input becomes a 500.
      expect(() => safeEqual('short', 'considerably-longer-value')).not.toThrow();
    });
  });

  describe('sha256', () => {
    it('produces a stable 64-character hex digest', () => {
      expect(sha256('sentinelops')).toMatch(/^[0-9a-f]{64}$/);
      expect(sha256('sentinelops')).toBe(sha256('sentinelops'));
    });

    it('changes completely for a one-character difference', () => {
      expect(sha256('sentinelops')).not.toBe(sha256('sentinelopt'));
    });
  });

  describe('authenticated encryption', () => {
    const master = 'a-master-secret-long-enough-to-be-real-0001';
    const purpose = 'webhook-endpoint-secret';

    it('round-trips a value', () => {
      const cipher = encryptSecret('whsec_abc123', master, purpose);
      expect(decryptSecret(cipher, master, purpose)).toBe('whsec_abc123');
    });

    it('produces different ciphertext each time for the same plaintext', () => {
      // A random IV per encryption. Deterministic ciphertext would let an observer tell
      // that two endpoints share a secret.
      const first = encryptSecret('same-value', master, purpose);
      const second = encryptSecret('same-value', master, purpose);
      expect(first).not.toBe(second);
      expect(decryptSecret(first, master, purpose)).toBe(decryptSecret(second, master, purpose));
    });

    it('carries a version prefix so the format can be migrated later', () => {
      expect(encryptSecret('x', master, purpose)).toMatch(/^v1\./);
    });

    it('refuses to decrypt with a different master secret', () => {
      const cipher = encryptSecret('whsec_abc123', master, purpose);
      expect(() => decryptSecret(cipher, `${master}-other`, purpose)).toThrow();
    });

    it('refuses to decrypt under a different purpose', () => {
      // The purpose is HKDF context. Without it, a ciphertext from one feature could be
      // decrypted by another, turning any decrypting endpoint into an oracle for all of
      // them.
      const cipher = encryptSecret('whsec_abc123', master, purpose);
      expect(() => decryptSecret(cipher, master, 'some-other-purpose')).toThrow();
    });

    describe('key rotation', () => {
      const previous = 'a-retired-master-secret-long-enough-0000002';

      it('reports the current key as index 0', () => {
        const cipher = encryptSecret('whsec_new', master, purpose);
        expect(decryptSecretWithRotation(cipher, [master, previous], purpose)).toEqual({
          plaintext: 'whsec_new',
          keyIndex: 0,
        });
      });

      it('falls back to a retired key and says so, so the caller can re-encrypt', () => {
        const cipher = encryptSecret('whsec_old', previous, purpose);
        expect(decryptSecretWithRotation(cipher, [master, previous], purpose)).toEqual({
          plaintext: 'whsec_old',
          keyIndex: 1,
        });
      });

      it('fails when no configured key authenticates the value', () => {
        const cipher = encryptSecret(
          'whsec_lost',
          'an-unlisted-master-secret-long-enough-03',
          purpose,
        );
        expect(() => decryptSecretWithRotation(cipher, [master, previous], purpose)).toThrow(
          /does not decrypt/,
        );
      });

      it('does not accept a retired key for a different purpose', () => {
        const cipher = encryptSecret('whsec_old', previous, 'another-purpose');
        expect(() => decryptSecretWithRotation(cipher, [master, previous], purpose)).toThrow();
      });
    });

    it('rejects tampered ciphertext rather than returning garbage', () => {
      // This is what the GCM authentication tag buys: a flipped bit is an error, not a
      // silently corrupted secret.
      const cipher = encryptSecret('whsec_abc123', master, purpose);
      const parts = cipher.split('.');
      const flipped = Buffer.from(parts[3] as string, 'base64url');
      flipped[0] = (flipped[0] ?? 0) ^ 0xff;

      const tampered = [parts[0], parts[1], parts[2], flipped.toString('base64url')].join('.');
      expect(() => decryptSecret(tampered, master, purpose)).toThrow();
    });

    it.each([['plain-text'], ['v1.only'], ['v2.a.b.c'], ['']])(
      'rejects the malformed value %p',
      (value) => {
        expect(() => decryptSecret(value, master, purpose)).toThrow();
      },
    );
  });

  describe('canonicalJson', () => {
    it('is insensitive to key order', () => {
      // This is what makes the idempotency request hash usable: two clients sending the
      // same body with different key order must be recognised as the same request.
      expect(canonicalJson({ b: 1, a: 2 })).toBe(canonicalJson({ a: 2, b: 1 }));
    });

    it('sorts keys at every depth', () => {
      expect(canonicalJson({ outer: { z: 1, a: 2 } })).toBe(
        canonicalJson({ outer: { a: 2, z: 1 } }),
      );
    });

    it('preserves array order, which is meaningful', () => {
      expect(canonicalJson([1, 2, 3])).not.toBe(canonicalJson([3, 2, 1]));
    });

    it('distinguishes values that differ', () => {
      expect(canonicalJson({ a: 1 })).not.toBe(canonicalJson({ a: 2 }));
      expect(canonicalJson({ a: '1' })).not.toBe(canonicalJson({ a: 1 }));
    });

    it('drops undefined properties, matching JSON semantics', () => {
      expect(canonicalJson({ a: 1, b: undefined })).toBe(canonicalJson({ a: 1 }));
    });

    it('handles null and primitives', () => {
      expect(canonicalJson(null)).toBe('null');
      expect(canonicalJson(42)).toBe('42');
      expect(canonicalJson('x')).toBe('"x"');
    });
  });
});

describe('PasswordService', () => {
  const passwords = new PasswordService();

  it('hashes with Argon2id and verifies the result', async () => {
    const hash = await passwords.hash('correct-horse-battery-staple');

    expect(hash).toMatch(/^\$argon2id\$/);
    expect(await passwords.verify(hash, 'correct-horse-battery-staple')).toBe(true);
  });

  it('never stores the password itself', async () => {
    const hash = await passwords.hash('correct-horse-battery-staple');
    expect(hash).not.toContain('correct-horse');
  });

  it('salts: the same password hashes differently every time', async () => {
    const [first, second] = await Promise.all([
      passwords.hash('identical-password-value'),
      passwords.hash('identical-password-value'),
    ]);
    expect(first).not.toBe(second);
  });

  it('rejects a wrong password', async () => {
    const hash = await passwords.hash('correct-horse-battery-staple');
    expect(await passwords.verify(hash, 'correct-horse-battery-stapl')).toBe(false);
  });

  it('fails closed on a corrupted stored hash instead of throwing', async () => {
    expect(await passwords.verify('not-a-hash', 'anything')).toBe(false);
    expect(await passwords.verify('', 'anything')).toBe(false);
  });

  it('burnTime does real work, so it actually equalises login timing', async () => {
    // If the dummy hash were malformed, verify() would fail instantly and the timing
    // side channel this exists to close would still be wide open.
    const startedAt = process.hrtime.bigint();
    await passwords.burnTime('some-password');
    const elapsedMs = Number(process.hrtime.bigint() - startedAt) / 1e6;

    expect(elapsedMs).toBeGreaterThan(5);
  });
});

describe('job payload redaction', () => {
  it('redacts sensitive keys at any depth and in any case', () => {
    const redacted = redactJobPayload({
      incidentId: 'inc-1',
      apiKey: 'so_live_secret',
      nested: { refreshToken: 'rt_secret', Authorization: 'Bearer abc', safe: 'kept' },
    }) as Record<string, unknown>;

    expect(redacted['incidentId']).toBe('inc-1');
    expect(redacted['apiKey']).toBe('[redacted]');

    const nested = redacted['nested'] as Record<string, unknown>;
    expect(nested['refreshToken']).toBe('[redacted]');
    expect(nested['Authorization']).toBe('[redacted]');
    expect(nested['safe']).toBe('kept');
  });

  it('redacts inside arrays', () => {
    const redacted = redactJobPayload([{ secret: 'a' }, { keep: 'b' }]) as Array<
      Record<string, unknown>
    >;
    expect(redacted[0]?.['secret']).toBe('[redacted]');
    expect(redacted[1]?.['keep']).toBe('b');
  });

  it('truncates rather than recursing without bound', () => {
    // A cyclic or pathologically deep payload must not be able to stall the failure
    // handler, which runs at the worst possible moment.
    const deep: Record<string, unknown> = {};
    let cursor = deep;
    for (let i = 0; i < 20; i += 1) {
      cursor['next'] = {};
      cursor = cursor['next'] as Record<string, unknown>;
    }

    expect(() => redactJobPayload(deep)).not.toThrow();
    expect(JSON.stringify(redactJobPayload(deep))).toContain('[truncated]');
  });

  it('passes primitives through unchanged', () => {
    expect(redactJobPayload('plain')).toBe('plain');
    expect(redactJobPayload(7)).toBe(7);
    expect(redactJobPayload(null)).toBeNull();
  });
});
