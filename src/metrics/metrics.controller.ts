import {
  Controller,
  ForbiddenException,
  Get,
  Header,
  Headers,
  InternalServerErrorException,
  NotFoundException,
  Res,
  VERSION_NEUTRAL,
} from '@nestjs/common';
import { ApiExcludeController } from '@nestjs/swagger';
import type { Response } from 'express';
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
  // Scrape output is not a document; telling the browser so removes any chance of it
  // being rendered. See the Content-Type note below.
  @Header('X-Content-Type-Options', 'nosniff')
  async scrape(
    @Res({ passthrough: true }) response: Response,
    @Headers('authorization') authorization?: string,
  ): Promise<string> {
    // 404 rather than 403 when disabled: an operator who turned metrics off should not
    // have the endpoint advertise that it exists.
    if (!this.config.metricsEnabled) throw new NotFoundException();

    const expected = this.config.metricsToken;

    // Fail closed. Configuration validation already refuses to boot a production process
    // with metrics enabled and no token, so this branch is unreachable in practice - but
    // an unauthenticated metrics endpoint is exactly the thing that must not depend on a
    // single check being correct.
    if (this.config.isProduction && !expected) {
      throw new InternalServerErrorException();
    }

    if (expected) {
      const presented = authorization?.replace(/^Bearer\s+/i, '') ?? '';
      if (!safeEqual(presented, expected)) throw new ForbiddenException();
    }

    // Without this the handler returns a bare string and Express falls back to
    // `text/html`, so a metric label carrying markup would be served as a document.
    // prom-client already knows the correct exposition type; use it rather than a literal.
    response.type(this.metrics.contentType);

    return this.metrics.render();
  }
}
