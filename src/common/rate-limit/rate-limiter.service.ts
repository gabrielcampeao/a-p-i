import { Injectable, Logger } from '@nestjs/common';
import { randomUUID } from 'node:crypto';
import { RedisService } from '../redis/redis.service';
import { MetricsService } from '../../metrics/metrics.service';

export interface RateLimitDecision {
  allowed: boolean;
  limit: number;
  remaining: number;
  /** Seconds until the caller may retry. Only meaningful when allowed is false. */
  retryAfterSeconds: number;
  resetAt: Date;
}

/**
 * Sliding-window rate limiter backed by a Redis sorted set.
 *
 * A fixed-window counter is cheaper but lets a caller spend the whole budget in the last
 * millisecond of one window and again in the first of the next - twice the intended rate
 * across a window boundary, which matters for a login endpoint. Keeping a timestamp per
 * request costs O(limit) entries per key, which at these limits is a few hundred bytes.
 *
 * The whole read-decide-write sequence runs as one Lua script, so it is atomic: two
 * requests arriving at the same instant on different instances cannot both observe the
 * same "one slot left".
 */
const SLIDING_WINDOW_SCRIPT = `
local key     = KEYS[1]
local now     = tonumber(ARGV[1])
local window  = tonumber(ARGV[2])
local limit   = tonumber(ARGV[3])
local member  = ARGV[4]

redis.call('ZREMRANGEBYSCORE', key, 0, now - window)
local used = redis.call('ZCARD', key)

if used < limit then
  redis.call('ZADD', key, now, member)
  redis.call('PEXPIRE', key, window)
  return {1, limit - used - 1, 0}
end

local oldest = redis.call('ZRANGE', key, 0, 0, 'WITHSCORES')
local retry_in = (tonumber(oldest[2]) + window) - now
redis.call('PEXPIRE', key, window)
return {0, 0, retry_in}
`;

const FAIL_OPEN_LOG_INTERVAL_MS = 10_000;

@Injectable()
export class RateLimiterService {
  private readonly logger = new Logger(RateLimiterService.name);
  private scriptSha?: string;
  private lastFailOpenLogAt = 0;
  private suppressedFailOpenLogs = 0;

  constructor(
    private readonly redis: RedisService,
    private readonly metrics: MetricsService,
  ) {}

  async consume(key: string, limit: number, windowSeconds: number): Promise<RateLimitDecision> {
    const now = Date.now();
    const windowMs = windowSeconds * 1000;

    try {
      const [allowed, remaining, retryInMs] = await this.run(
        `ratelimit:${key}`,
        now,
        windowMs,
        limit,
      );

      const retryAfterSeconds = Math.max(1, Math.ceil(retryInMs / 1000));
      return {
        allowed: allowed === 1,
        limit,
        remaining: Math.max(0, remaining),
        retryAfterSeconds: allowed === 1 ? 0 : retryAfterSeconds,
        resetAt: new Date(now + (allowed === 1 ? windowMs : retryInMs)),
      };
    } catch (error) {
      // Fail open, loudly.
      //
      // If Redis is unreachable the instance is already failing its readiness probe and
      // is being drained. Failing closed here would convert a cache outage into a total
      // authentication outage, which is the larger incident. The counter and the log line
      // exist so this never passes unnoticed - see docs/SECURITY.md for the trade-off.
      this.metrics.rateLimiterFailOpen.inc();
      this.logFailOpen(error as Error);
      return {
        allowed: true,
        limit,
        remaining: limit,
        retryAfterSeconds: 0,
        resetAt: new Date(now + windowMs),
      };
    }
  }

  /**
   * One line per interval rather than one per request. During an outage every request
   * lands here, and an error log per request buries everything else an operator needs to
   * see; the counter carries the exact volume. No key is logged - it identifies a caller.
   */
  private logFailOpen(error: Error): void {
    const now = Date.now();
    if (now - this.lastFailOpenLogAt < FAIL_OPEN_LOG_INTERVAL_MS) {
      this.suppressedFailOpenLogs += 1;
      return;
    }
    this.logger.error(
      `Rate limiter unavailable, allowing requests (fail open): ${error.message}` +
        (this.suppressedFailOpenLogs > 0
          ? ` (${this.suppressedFailOpenLogs} more since the last report)`
          : ''),
    );
    this.lastFailOpenLogAt = now;
    this.suppressedFailOpenLogs = 0;
  }

  private async run(
    key: string,
    now: number,
    windowMs: number,
    limit: number,
  ): Promise<[number, number, number]> {
    const args = [String(now), String(windowMs), String(limit), `${now}:${randomUUID()}`];

    // EVALSHA avoids shipping the script body on every call; the NOSCRIPT fallback covers
    // a Redis that was restarted or had its script cache flushed.
    this.scriptSha ??= (await this.redis.client.script('LOAD', SLIDING_WINDOW_SCRIPT)) as string;

    try {
      return (await this.redis.client.evalsha(this.scriptSha, 1, key, ...args)) as [
        number,
        number,
        number,
      ];
    } catch (error) {
      if (!(error as Error).message.includes('NOSCRIPT')) throw error;
      this.scriptSha = undefined;
      return (await this.redis.client.eval(SLIDING_WINDOW_SCRIPT, 1, key, ...args)) as [
        number,
        number,
        number,
      ];
    }
  }

  /** Used by tests and by the "unlock this account" administrative path. */
  async reset(key: string): Promise<void> {
    await this.redis.client.del(`ratelimit:${key}`);
  }
}
