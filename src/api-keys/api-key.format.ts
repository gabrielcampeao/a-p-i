import { randomBytes } from 'node:crypto';
import { generateToken, sha256 } from '../common/crypto/crypto.util';

/**
 * The wire format of a machine credential, in one place.
 *
 *     so_a1b2c3d4e5f6_<43 characters of base64url>
 *     └── public prefix ──┘└────── secret ────────┘
 *
 * Deliberately free of NestJS and Prisma imports: the development seed needs to mint a
 * demo key without booting the application container, and duplicating the format there
 * is how the two drift apart.
 */
export const API_KEY_PREFIX = 'so';

export interface GeneratedApiKey {
  /** Returned to the caller exactly once; never persisted. */
  key: string;
  /** Public, indexed identifier used to find the row in O(1). */
  prefix: string;
  /** The only representation that is stored. */
  keyHash: string;
}

export function generateApiKey(): GeneratedApiKey {
  const prefix = `${API_KEY_PREFIX}_${randomBytes(6).toString('hex')}`;
  const key = `${prefix}_${generateToken(32)}`;
  return { key, prefix, keyHash: hashApiKey(key) };
}

export function hashApiKey(rawKey: string): string {
  return sha256(rawKey);
}

/**
 * Extracts the lookup prefix from a presented key, or null if it is not well formed.
 *
 * Splits on the first two separators only: the secret half is base64url, which
 * legitimately contains underscores, so splitting on every one of them would reject a
 * large fraction of valid keys.
 */
export function parseApiKeyPrefix(rawKey: string): string | null {
  const firstSeparator = rawKey.indexOf('_');
  const secondSeparator = rawKey.indexOf('_', firstSeparator + 1);

  if (firstSeparator === -1 || secondSeparator === -1) return null;
  if (rawKey.slice(0, firstSeparator) !== API_KEY_PREFIX) return null;
  // An empty secret half would make the prefix alone sufficient to authenticate.
  if (secondSeparator === rawKey.length - 1) return null;

  return rawKey.slice(0, secondSeparator);
}
