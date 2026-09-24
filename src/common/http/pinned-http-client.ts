import { Injectable } from '@nestjs/common';
import { request as httpRequest } from 'node:http';
import { request as httpsRequest } from 'node:https';
import type { LookupAddress, LookupOptions } from 'node:dns';
import { isIP } from 'node:net';
import { AppConfigService } from '../../config/app-config.service';
import { assertSafeUrl, classifyBlockedIp, UnsafeUrlError } from './url-safety';

export interface OutboundRequest {
  url: string;
  method?: 'POST' | 'GET' | 'PUT';
  headers?: Record<string, string>;
  body?: string;
  timeoutMs?: number;
}

export interface OutboundResponse {
  status: number;
  /** Truncated: a misbehaving endpoint must not be able to fill our database. */
  body: string;
  durationMs: number;
}

const MAX_RESPONSE_BYTES = 8 * 1024;

type LookupCallback = (
  error: NodeJS.ErrnoException | null,
  address: string | LookupAddress[],
  family?: number,
) => void;

/**
 * A `lookup` that ignores the hostname and answers with the address already validated.
 *
 * It must honour `options.all`. Since Node 20 sockets default to autoSelectFamily
 * ("happy eyeballs"), which calls lookup with `{ all: true }` and expects an array back.
 * Answering with the single-address signature in that mode makes Node read `undefined`
 * as the address and fail with "Invalid IP address: undefined" - every delivery to a
 * hostname URL failed that way before this was handled.
 *
 * Exported for tests.
 */
export function pinnedLookup(pinnedAddress: string, allowPrivateTargets: boolean) {
  return (_hostname: string, options: LookupOptions, callback: LookupCallback): void => {
    // Defence in depth: the address was validated moments ago, but this is the last line
    // of code before a socket is opened, so it re-checks rather than trusts.
    if (!allowPrivateTargets && classifyBlockedIp(pinnedAddress)) {
      callback(new UnsafeUrlError('Pinned address is not routable'), '', 0);
      return;
    }
    const family = isIP(pinnedAddress);
    if (options.all) callback(null, [{ address: pinnedAddress, family }]);
    else callback(null, pinnedAddress, family);
  };
}

/**
 * The only way this application makes outbound HTTP calls to customer-supplied URLs.
 *
 * Two things make it safe rather than merely convenient:
 *
 *  1. The URL is validated (see assertSafeUrl) before anything is sent.
 *  2. The socket connects to an address that was already validated, via a custom
 *     `lookup`. A second DNS query would let an attacker answer "public IP" for the
 *     check and "169.254.169.254" for the connection - classic DNS rebinding.
 *
 * Redirects are not followed, because a 302 is an attacker-controlled second URL and
 * re-validating it correctly is harder than simply refusing. Every request is bounded by
 * an overall deadline, not only a socket idle timeout.
 */
@Injectable()
export class PinnedHttpClient {
  constructor(private readonly config: AppConfigService) {}

  async send(options: OutboundRequest): Promise<OutboundResponse> {
    const allowPrivateTargets = this.config.allowPrivateWebhookTargets;
    const safe = await assertSafeUrl(options.url, { allowPrivateTargets });

    const pinnedAddress = safe.addresses[0];
    if (!pinnedAddress) throw new UnsafeUrlError('URL did not resolve to any address');
    const timeoutMs = options.timeoutMs ?? this.config.webhookTimeoutMs;
    const startedAt = Date.now();

    return new Promise<OutboundResponse>((resolvePromise, rejectPromise) => {
      const send = safe.url.protocol === 'https:' ? httpsRequest : httpRequest;

      let settled = false;
      let deadline: NodeJS.Timeout | undefined = undefined;
      const resolve = (value: OutboundResponse) => {
        if (settled) return;
        settled = true;
        clearTimeout(deadline);
        resolvePromise(value);
      };
      const reject = (error: Error) => {
        if (settled) return;
        settled = true;
        clearTimeout(deadline);
        rejectPromise(error);
      };

      const req = send(
        safe.url,
        {
          method: options.method ?? 'POST',
          headers: options.headers ?? {},
          timeout: timeoutMs,
          // Sending the hostname as SNI/Host while dialling the pinned IP keeps TLS
          // verification and virtual hosting working. SNI may not carry an IP address
          // (RFC 6066), so an IP-literal URL sends none.
          servername:
            safe.url.protocol === 'https:' && !isIP(safe.url.hostname.replace(/^\[|\]$/g, ''))
              ? safe.url.hostname
              : undefined,
          lookup: pinnedLookup(pinnedAddress, allowPrivateTargets),
        },
        (res) => {
          const chunks: Buffer[] = [];
          let received = 0;
          const snapshot = (): OutboundResponse => ({
            status: res.statusCode ?? 0,
            body: Buffer.concat(chunks).toString('utf8').slice(0, MAX_RESPONSE_BYTES),
            durationMs: Date.now() - startedAt,
          });

          // Once the status line has arrived the receiver has answered; a body that is
          // still dribbling in when the deadline fires does not change that answer.
          clearTimeout(deadline);
          deadline = setTimeout(
            () => {
              resolve(snapshot());
              res.destroy();
            },
            Math.max(0, timeoutMs - (Date.now() - startedAt)),
          );

          res.on('data', (chunk: Buffer) => {
            received += chunk.length;
            if (received <= MAX_RESPONSE_BYTES) chunks.push(chunk);
            else res.destroy();
          });

          res.on('end', () => resolve(snapshot()));

          // A response truncated by our own destroy() still counts as delivered - the
          // endpoint received the payload, which is all a webhook promises.
          res.on('close', () => resolve(snapshot()));
        },
      );

      // Two limits. `timeout` on the request is only a socket *idle* timeout: a receiver
      // that sends one byte every few seconds never trips it and would hold a worker slot
      // for as long as it liked. The deadline bounds the whole exchange.
      const timedOut = () => new Error(`Request timed out after ${timeoutMs}ms`);
      deadline = setTimeout(() => req.destroy(timedOut()), timeoutMs);
      req.on('timeout', () => req.destroy(timedOut()));
      req.on('error', reject);

      if (options.body) req.write(options.body);
      req.end();
    });
  }
}
