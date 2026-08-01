import { createHmac, timingSafeEqual } from 'node:crypto';

export const SIGNATURE_HEADER = 'x-sentinelops-signature';
export const TIMESTAMP_HEADER = 'x-sentinelops-timestamp';
export const EVENT_ID_HEADER = 'x-sentinelops-event-id';
export const EVENT_TYPE_HEADER = 'x-sentinelops-event';

/** How far a delivery's timestamp may be from the receiver's clock. */
export const DEFAULT_TOLERANCE_SECONDS = 300;

const SCHEME = 'v1';

export interface SignatureInput {
  /** Unix seconds. Part of the signed material, which is what defeats replay. */
  timestamp: number;
  eventId: string;
  body: string;
  secret: string;
}

/**
 * Builds the string that is actually signed.
 *
 * Signing the raw body alone would let an attacker who captured one delivery replay it
 * forever. Binding the timestamp and event id into the signed material means a captured
 * request is only valid inside the tolerance window, and only once - the receiver
 * rejects an event id it has already processed.
 *
 * The scheme prefix lets a future v2 (different hash, different layout) roll out without
 * receivers having to guess which format they are looking at.
 */
export function signaturePayload(input: Omit<SignatureInput, 'secret'>): string {
  return `${SCHEME}:${input.timestamp}:${input.eventId}:${input.body}`;
}

export function signPayload(input: SignatureInput): string {
  const digest = createHmac('sha256', input.secret)
    .update(signaturePayload(input), 'utf8')
    .digest('hex');

  // The header carries the timestamp too, so a receiver can verify without having to
  // trust a separate header for the value that was signed.
  return `${SCHEME},t=${input.timestamp},s=${digest}`;
}

export interface ParsedSignature {
  scheme: string;
  timestamp: number;
  digest: string;
}

export function parseSignature(header: string): ParsedSignature | null {
  const parts = header.split(',').map((part) => part.trim());
  const scheme = parts[0];
  if (scheme !== SCHEME) return null;

  let timestamp: number | undefined;
  let digest: string | undefined;

  for (const part of parts.slice(1)) {
    const [key, value] = part.split('=');
    if (key === 't' && value) timestamp = Number(value);
    if (key === 's' && value) digest = value;
  }

  if (timestamp === undefined || !Number.isFinite(timestamp) || !digest) return null;
  return { scheme, timestamp, digest };
}

export interface VerifyOptions {
  header: string;
  body: string;
  secret: string;
  eventId: string;
  toleranceSeconds?: number;
  /** Injectable clock, so the tolerance window is testable without waiting. */
  now?: () => number;
}

export type VerificationResult =
  { valid: true } | { valid: false; reason: 'malformed' | 'stale' | 'future' | 'mismatch' };

/**
 * Verifies an inbound delivery. Shipped as part of the API so integrators can use the
 * exact code the sender uses, and exercised by our own tests.
 */
export function verifySignature(options: VerifyOptions): VerificationResult {
  const parsed = parseSignature(options.header);
  if (!parsed) return { valid: false, reason: 'malformed' };

  const tolerance = options.toleranceSeconds ?? DEFAULT_TOLERANCE_SECONDS;
  const nowSeconds = Math.floor((options.now?.() ?? Date.now()) / 1000);
  const drift = nowSeconds - parsed.timestamp;

  if (drift > tolerance) return { valid: false, reason: 'stale' };
  // A timestamp far in the future is either a badly skewed clock or an attempt to mint a
  // signature that stays valid for a long time.
  if (drift < -tolerance) return { valid: false, reason: 'future' };

  const expected = createHmac('sha256', options.secret)
    .update(
      signaturePayload({
        timestamp: parsed.timestamp,
        eventId: options.eventId,
        body: options.body,
      }),
      'utf8',
    )
    .digest();

  let presented: Buffer;
  try {
    presented = Buffer.from(parsed.digest, 'hex');
  } catch {
    return { valid: false, reason: 'malformed' };
  }

  if (presented.length !== expected.length) return { valid: false, reason: 'mismatch' };
  // Constant time: a byte-by-byte comparison that returns early leaks how much of a
  // forged signature was correct, which is enough to forge the rest one byte at a time.
  if (!timingSafeEqual(presented, expected)) return { valid: false, reason: 'mismatch' };

  return { valid: true };
}
