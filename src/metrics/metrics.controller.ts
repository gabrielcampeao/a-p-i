import {
  Controller,
  ForbiddenException,
  Get,
  Header,
  Headers,
  NotFoundException,
  VERSION_NEUTRAL,
} from '@nestjs/common';
import { ApiExcludeController } from '@nestjs/swagger';
import { AppConfigService } from '../config/app-config.service';
import { Public } from '../auth/decorators/public.decorator';
import { safeEqual } from '../common/crypto/crypto.util';
import { MetricsService } from './metrics.service';

/**
 * Prometheus scrape endpoint. Excluded from the OpenAPI document: it is infrastructure,
 * not part of the customer-facing contract, and its output format is not JSON.
 */
@ApiExcludeController()
// Version-neutral: a Prometheus scrape config should not have to be rewritten when the
// API contract version changes.
@Controller({ version: VERSION_NEUTRAL })
export class MetricsController {
  constructor(
    private readonly metrics: MetricsService,
    private readonly config: AppConfigService,
  ) {}

  @Public()
  @Get('metrics')
  @Header('Cache-Control', 'no-store')
  async scrape(@Headers('authorization') authorization?: string): Promise<string> {
    // 404 rather than 403 when disabled: an operator who turned metrics off should not
    // have the endpoint advertise that it exists.
    if (!this.config.metricsEnabled) throw new NotFoundException();

    const expected = this.config.metricsToken;
    if (expected) {
      const presented = authorization?.replace(/^Bearer\s+/i, '') ?? '';
      if (!safeEqual(presented, expected)) throw new ForbiddenException();
    }

    return this.metrics.render();
  }
}
