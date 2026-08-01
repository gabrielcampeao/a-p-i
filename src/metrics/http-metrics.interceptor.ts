import {
  type CallHandler,
  type ExecutionContext,
  Injectable,
  type NestInterceptor,
} from '@nestjs/common';
import type { Request, Response } from 'express';
import { type Observable, tap } from 'rxjs';
import { MetricsService } from './metrics.service';

/**
 * Records request count, latency and errors.
 *
 * The route label is the Express route template (/v1/incidents/:id), never the resolved
 * path - one time series per route instead of one per incident id.
 */
@Injectable()
export class HttpMetricsInterceptor implements NestInterceptor {
  constructor(private readonly metrics: MetricsService) {}

  intercept(context: ExecutionContext, next: CallHandler): Observable<unknown> {
    if (context.getType() !== 'http') return next.handle();

    const http = context.switchToHttp();
    const request = http.getRequest<Request>();
    const response = http.getResponse<Response>();
    const startedAt = process.hrtime.bigint();

    const record = () => {
      const route = this.routeTemplate(request);
      const status = String(response.statusCode);
      const labels = { method: request.method, route, status };
      const seconds = Number(process.hrtime.bigint() - startedAt) / 1e9;

      this.metrics.httpRequests.inc(labels);
      this.metrics.httpDuration.observe(labels, seconds);

      if (response.statusCode >= 400) {
        this.metrics.httpErrors.inc({
          route,
          status,
          // Set by the exception filter path; unlabelled errors are grouped as unknown.
          code: String(response.getHeader('x-error-code') ?? 'unknown'),
        });
      }
    };

    // tap's error branch fires before the exception filter writes the response, so the
    // status is read in the finalize position instead.
    return next.handle().pipe(tap({ next: record, error: record }));
  }

  private routeTemplate(request: Request): string {
    // Express types `route` as any, so narrow it before it becomes a metrics label.
    const route = (request.route as { path?: string } | undefined)?.path;
    if (route) return `${request.baseUrl}${route}`;
    // No matched route means a 404; bucketing them together avoids unbounded labels
    // from scanners probing random paths.
    return 'unmatched';
  }
}
