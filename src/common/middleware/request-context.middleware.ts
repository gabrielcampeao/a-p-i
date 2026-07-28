import { Injectable, type NestMiddleware } from '@nestjs/common';
import { randomUUID } from 'node:crypto';
import type { NextFunction, Request, Response } from 'express';
import { RequestContextStore } from '../context/request-context';

export const REQUEST_ID_HEADER = 'x-request-id';

/**
 * Client-supplied ids are accepted so a trace can span services, but only after being
 * constrained: an unbounded header would end up in logs, metrics labels and error
 * bodies, which is a log-injection and cardinality-explosion hazard.
 */
const SAFE_REQUEST_ID = /^[A-Za-z0-9_-]{8,64}$/;

export function normalizeRequestId(candidate: unknown): string {
  return typeof candidate === 'string' && SAFE_REQUEST_ID.test(candidate)
    ? candidate
    : randomUUID();
}

@Injectable()
export class RequestContextMiddleware implements NestMiddleware {
  use(req: Request, res: Response, next: NextFunction): void {
    const requestId = normalizeRequestId(req.headers[REQUEST_ID_HEADER]);
    res.setHeader(REQUEST_ID_HEADER, requestId);

    RequestContextStore.run(
      {
        requestId,
        ipAddress: req.ip,
        userAgent: req.headers['user-agent']?.slice(0, 512),
        route: `${req.method} ${req.path}`,
      },
      () => next(),
    );
  }
}
