import {
  DEFAULT_TOLERANCE_SECONDS,
  parseSignature,
  signPayload,
  verifySignature,
} from '../../src/webhooks/webhook-signature';

describe('webhook signatures', () => {
  const secret = 'whsec_a-test-signing-secret-value-0123456789';
  const eventId = '7d5f1c2e-3a4b-4c5d-8e9f-0a1b2c3d4e5f';
  const body = JSON.stringify({ id: eventId, type: 'incident.created', data: { number: 42 } });
  const timestamp = 1_772_000_000;
  const at = (seconds: number) => () => seconds * 1000;

  it('produces a scheme-prefixed header carrying the timestamp', () => {
    const header = signPayload({ timestamp, eventId, body, secret });

    expect(header).toMatch(/^v1,t=\d+,s=[0-9a-f]{64}$/);
    // The receiver must be able to read the signed timestamp from the signature itself
    // rather than trusting a separate header that an attacker could rewrite.
    expect(parseSignature(header)).toEqual({ scheme: 'v1', timestamp, digest: expect.any(String) });
  });

  it('is deterministic for identical input', () => {
    const first = signPayload({ timestamp, eventId, body, secret });
    const second = signPayload({ timestamp, eventId, body, secret });
    expect(first).toBe(second);
  });

  it('verifies a signature it produced', () => {
    const header = signPayload({ timestamp, eventId, body, secret });
    expect(verifySignature({ header, body, secret, eventId, now: at(timestamp + 5) })).toEqual({
      valid: true,
    });
  });

  describe('rejects', () => {
    const header = signPayload({ timestamp, eventId, body, secret });

    it('a tampered body', () => {
      const tampered = body.replace('42', '43');
      expect(
        verifySignature({ header, body: tampered, secret, eventId, now: at(timestamp) }),
      ).toEqual({ valid: false, reason: 'mismatch' });
    });

    it('the wrong secret', () => {
      expect(
        verifySignature({ header, body, secret: `${secret}x`, eventId, now: at(timestamp) }),
      ).toEqual({ valid: false, reason: 'mismatch' });
    });

    it('a different event id with an otherwise identical body', () => {
      // The event id is part of the signed material, which is what lets a receiver
      // deduplicate retries without weakening the signature.
      expect(
        verifySignature({
          header,
          body,
          secret,
          eventId: '00000000-0000-4000-8000-000000000000',
          now: at(timestamp),
        }),
      ).toEqual({ valid: false, reason: 'mismatch' });
    });

    it('a replay outside the tolerance window', () => {
      // A captured delivery replayed an hour later. Without the timestamp in the signed
      // payload, this would verify forever.
      const result = verifySignature({
        header,
        body,
        secret,
        eventId,
        now: at(timestamp + DEFAULT_TOLERANCE_SECONDS + 1),
      });
      expect(result).toEqual({ valid: false, reason: 'stale' });
    });

    it('a timestamp far in the future', () => {
      // Either a badly skewed clock or an attempt to mint a long-lived signature.
      expect(
        verifySignature({
          header,
          body,
          secret,
          eventId,
          now: at(timestamp - DEFAULT_TOLERANCE_SECONDS - 1),
        }),
      ).toEqual({ valid: false, reason: 'future' });
    });

    it.each([
      ['', 'empty'],
      ['nonsense', 'unparseable'],
      ['v1,s=abc', 'missing timestamp'],
      ['v1,t=123', 'missing digest'],
      // An unknown scheme must fail closed rather than fall back to a weaker check.
      ['v2,t=123,s=abc', 'unknown scheme'],
    ])('a %s signature header (%s)', (candidate) => {
      expect(verifySignature({ header: candidate, body, secret, eventId })).toEqual({
        valid: false,
        reason: 'malformed',
      });
    });

    it('a digest of the wrong length', () => {
      expect(
        verifySignature({
          header: 'v1,t=1772000000,s=ab',
          body,
          secret,
          eventId,
          now: at(timestamp),
        }),
      ).toEqual({ valid: false, reason: 'mismatch' });
    });
  });

  it('accepts a delivery right at the edge of the tolerance window', () => {
    const header = signPayload({ timestamp, eventId, body, secret });
    expect(
      verifySignature({
        header,
        body,
        secret,
        eventId,
        now: at(timestamp + DEFAULT_TOLERANCE_SECONDS),
      }),
    ).toEqual({ valid: true });
  });

  it('honours a custom tolerance', () => {
    const header = signPayload({ timestamp, eventId, body, secret });
    expect(
      verifySignature({
        header,
        body,
        secret,
        eventId,
        toleranceSeconds: 10,
        now: at(timestamp + 11),
      }),
    ).toEqual({ valid: false, reason: 'stale' });
  });
});
