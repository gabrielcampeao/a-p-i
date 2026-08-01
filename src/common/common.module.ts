import { Global, Module } from '@nestjs/common';
import { RedisService } from './redis/redis.service';
import { RateLimiterService } from './rate-limit/rate-limiter.service';
import { OutboxService } from './events/outbox.service';
import { PinnedHttpClient } from './http/pinned-http-client';
import { PasswordService } from './crypto/password.service';

/**
 * Infrastructure every module needs: Redis, rate limiting, the outbox and the one
 * sanctioned outbound HTTP client. Global so these are not re-imported everywhere, and
 * so there is exactly one instance of each connection pool in the process.
 */
@Global()
@Module({
  providers: [RedisService, RateLimiterService, OutboxService, PinnedHttpClient, PasswordService],
  exports: [RedisService, RateLimiterService, OutboxService, PinnedHttpClient, PasswordService],
})
export class CommonModule {}
