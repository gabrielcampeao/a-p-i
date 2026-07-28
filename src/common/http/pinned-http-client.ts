import { Injectable } from '@nestjs/common';
import { request as httpRequest } from 'node:http';
import { request as httpsRequest } from 'node:https';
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
 * re-validating it correctly is harder than simply refusing.
 */
@Injectable()
export class PinnedHttpClient {
  constructor(private readonly config: AppConfigService) {}

  async send(options: OutboundRequest): Promise<OutboundResponse> {
    const allowPrivateTargets = this.config.allowPrivateWebhookTargets;
    const safe = await assertSafeUrl(options.url, { allowPrivateTargets });

    const pinnedAddress = safe.addresses[0];
    const timeoutMs = options.timeoutMs ?? this.config.webhookTimeoutMs;
    const startedAt = Date.now();

    return new Promise<OutboundResponse>((resolve, reject) => {
      const send = safe.url.protocol === 'https:' ? httpsRequest : httpRequest;

      const req = send(
        safe.url,
        {
          method: options.method ?? 'POST',
          headers: options.headers ?? {},
          timeout: timeoutMs,
          // Sending the hostname as SNI/Host while dialling the pinned IP keeps TLS
          // verification and virtual hosting working.
          servername: safe.url.protocol === 'https:' ? safe.url.hostname : undefined,
          lookup: pinnedAddress
            ? (_hostname, _opts, callback) => {
                const family = isIP(pinnedAddress);
                if (!allowPrivateTargets && classifyBlockedIp(pinnedAddress)) {
                  callback(new UnsafeUrlError('Pinned address is not routable'), '', 0);
                  return;
                }
                callback(null, pinnedAddress, family);
              }
            : undefined,
        },
        (res) => {
          const chunks: Buffer[] = [];
          let received = 0;

          res.on('data', (chunk: Buffer) => {
            received += chunk.length;
            if (received <= MAX_RESPONSE_BYTES) chunks.push(chunk);
            else res.destroy();
          });

          res.on('end', () =>
            resolve({
              status: res.statusCode ?? 0,
              body: Buffer.concat(chunks).toString('utf8').slice(0, MAX_RESPONSE_BYTES),
              durationMs: Date.now() - startedAt,
            }),
          );

          // A response truncated by our own destroy() still counts as delivered - the
          // endpoint received the payload, which is all a webhook promises.
          res.on('close', () =>
            resolve({
              status: res.statusCode ?? 0,
              body: Buffer.concat(chunks).toString('utf8').slice(0, MAX_RESPONSE_BYTES),
              durationMs: Date.now() - startedAt,
            }),
          );
        },
      );

      req.on('timeout', () => {
        req.destroy(new Error(`Request timed out after ${timeoutMs}ms`));
      });
      req.on('error', reject);

      if (options.body) req.write(options.body);
      req.end();
    });
  }
}
