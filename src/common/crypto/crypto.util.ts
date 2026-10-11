import {
  createCipheriv,
  createDecipheriv,
  createHash,
  hkdfSync,
  randomBytes,
  timingSafeEqual,
} from 'node:crypto';

/** URL-safe random token. 32 bytes of entropy is the floor for anything bearer-like. */
export function generateToken(bytes = 32): string {
  return randomBytes(bytes).toString('base64url');
}

export function sha256(value: string): string {
  return createHash('sha256').update(value, 'utf8').digest('hex');
}

/**
 * Constant-time string comparison. Falls back to a length check first, which leaks only
 * the length - unavoidable, and not sensitive for the values compared here.
 */
export function safeEqual(a: string, b: string): boolean {
  const left = Buffer.from(a, 'utf8');
  const right = Buffer.from(b, 'utf8');
  if (left.length !== right.length) return false;
  return timingSafeEqual(left, right);
}

const ENCRYPTION_ALGORITHM = 'aes-256-gcm';
const IV_LENGTH = 12;
const AUTH_TAG_LENGTH = 16;
const CIPHER_VERSION = 'v1';

/**
 * Derives a purpose-bound 256-bit key from a master secret. Using HKDF with a distinct
 * `purpose` means the same configured secret can protect several kinds of data without
 * any one of them becoming a decryption oracle for the others.
 */
function deriveKey(masterSecret: string, purpose: string): Buffer {
  return Buffer.from(
    hkdfSync(
      'sha256',
      Buffer.from(masterSecret, 'utf8'),
      Buffer.alloc(0),
      Buffer.from(purpose, 'utf8'),
      32,
    ),
  );
}

/**
 * AES-256-GCM with a random IV, serialised as `v1.<iv>.<tag>.<ciphertext>`. The version
 * prefix exists so a future key rotation can be rolled out without guessing at the
 * format of rows already in the table.
 */
export function encryptSecret(plaintext: string, masterSecret: string, purpose: string): string {
  const iv = randomBytes(IV_LENGTH);
  const cipher = createCipheriv(ENCRYPTION_ALGORITHM, deriveKey(masterSecret, purpose), iv, {
    authTagLength: AUTH_TAG_LENGTH,
  });
  const ciphertext = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  return [
    CIPHER_VERSION,
    iv.toString('base64url'),
    cipher.getAuthTag().toString('base64url'),
    ciphertext.toString('base64url'),
  ].join('.');
}

export function decryptSecret(serialized: string, masterSecret: string, purpose: string): string {
  const [version, iv, tag, ciphertext] = serialized.split('.');
  if (version !== CIPHER_VERSION || !iv || !tag || !ciphertext) {
    throw new Error('Malformed encrypted value');
  }

  const decipher = createDecipheriv(
    ENCRYPTION_ALGORITHM,
    deriveKey(masterSecret, purpose),
    Buffer.from(iv, 'base64url'),
    { authTagLength: AUTH_TAG_LENGTH },
  );
  decipher.setAuthTag(Buffer.from(tag, 'base64url'));

  return Buffer.concat([
    decipher.update(Buffer.from(ciphertext, 'base64url')),
    decipher.final(),
  ]).toString('utf8');
}

/**
 * Decrypts with the first key that authenticates the value.
 *
 * `keys[0]` is the current key; the rest are retired keys still accepted for reading. The
 * GCM tag makes a wrong key fail rather than yield garbage, so trying keys in order is
 * safe. `keyIndex` tells the caller whether the value should be re-encrypted under the
 * current key.
 */
export function decryptSecretWithRotation(
  serialized: string,
  keys: readonly string[],
  purpose: string,
): { plaintext: string; keyIndex: number } {
  for (const [keyIndex, key] of keys.entries()) {
    try {
      return { plaintext: decryptSecret(serialized, key, purpose), keyIndex };
    } catch {
      // Try the next key.
    }
  }
  throw new Error('Encrypted value does not decrypt with the current or any previous key');
}

/**
 * Stable JSON serialisation: object keys are emitted in sorted order at every depth, so
 * two semantically identical request bodies hash to the same value regardless of the
 * order the client happened to write them in. Used by idempotency.
 */
export function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== 'object') return JSON.stringify(value) ?? 'null';
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(',')}]`;

  const entries = Object.entries(value as Record<string, unknown>)
    .filter(([, v]) => v !== undefined)
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
    .map(([key, v]) => `${JSON.stringify(key)}:${canonicalJson(v)}`);

  return `{${entries.join(',')}}`;
}
