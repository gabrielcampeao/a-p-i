import type { Request } from 'express';

const UNMATCHED = 'unmatched';

/**
 * The matched route template (`/v1/incidents/:id`), never the resolved path.
 *
 * Used for metric labels and idempotency scoping. A label containing an incident id
 * creates one time series per incident and eventually takes the scrape down; an
 * idempotency key scoped to a resolved path would namespace retries differently from the
 * original request.
 *
 * Express types `route` as `any`, so it is narrowed here rather than trusted at each call
 * site. An unmatched request has no route - a 404 - and is bucketed under one label so a
 * scanner probing random paths cannot inflate cardinality either.
 */
export function routeTemplate(request: Request): string {
  const route = (request.route as { path?: string } | undefined)?.path;
  if (!route) return UNMATCHED;

  // When nothing matched, Express leaves the last middleware's own wildcard pattern
  // ("/{*path}") on the request. Reporting that as the route would be actively
  // misleading, so it is normalised to the same bucket as a genuinely unmatched request.
  if (route.includes('*')) return UNMATCHED;

  return `${request.baseUrl}${route}`;
}
