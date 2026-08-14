import { Injectable, type NestMiddleware } from '@nestjs/common';
import type { NextFunction, Request, Response } from 'express';
import { routeTemplate } from '../common/http/route-template';
import { MetricsService } from './metrics.service';

/**
 * Records request count and latency for every request.
 *
 * Middleware rather than an interceptor, for two reasons that only show up once you look
 * at the output:
 *
 *  - Guards run *before* interceptors, so an interceptor never sees a request rejected by
 *    authentication. Every 401 would be missing from the request counter - which is
 *    exactly the traffic you most want to see during an incident.
 *  - Unmatched paths never reach an interceptor either, so 404s would be invisible too.
 *
 * Measurement is taken on the response's `finish` event, not when the handler returns:
 * Nest applies the route's status code after interceptors complete, so reading it any
 * earlier reports 200 for every 201 and 204.
 *
 * `routeTemplate` is read inside the callback because routing has not happened yet when
 * the middleware runs - by `finish`, `req.route` is populated.
 */
@Injectable()
export class HttpMetricsMiddleware implements NestMiddleware {
  constructor(private readonly metrics: MetricsService) {}

  use(req: Request, res: Response, next: NextFunction): void {
    const startedAt = process.hrtime.bigint();

    res.once('finish', () => {
      const labels = {
        method: req.method,
        route: routeTemplate(req),
        status: String(res.statusCode),
      };

      this.metrics.httpRequests.inc(labels);
      this.metrics.httpDuration.observe(labels, Number(process.hrtime.bigint() - startedAt) / 1e9);
    });

    next();
  }
}
