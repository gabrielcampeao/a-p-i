import { type LoggerService, VersioningType } from '@nestjs/common';
import type { INestApplicationContext } from '@nestjs/common';
import type { NestExpressApplication } from '@nestjs/platform-express';
import compression from 'compression';
import helmet from 'helmet';
import { json, urlencoded } from 'express';
import type { AppConfigService } from './config/app-config.service';

/**
 * Installs the application logger and releases the log lines buffered during startup.
 *
 * With bufferLogs, NestFactory.create() only flushes the buffer when the HTTP server
 * starts listening - useLogger() alone does not. The worker role never listens, so its
 * logs stayed in the in-memory buffer for the life of the process: a production worker
 * wrote nothing at all, and the buffer grew with every job. Flushing here covers both roles.
 */
export function attachLogger(app: INestApplicationContext, logger: LoggerService): void {
  app.useLogger(logger);
  app.flushLogs();
}

/**
 * Everything that turns a bare Nest application into the SentinelOps HTTP surface.
 *
 * Kept out of main.ts so the end-to-end tests can build an application that is
 * configured identically. A test suite that skips this would be testing a different
 * application than the one that ships - no URL versioning, no body limits, no security
 * headers - and would happily pass while production behaved differently.
 */
export function configureApp(app: NestExpressApplication, config: AppConfigService): void {
  app.use(
    helmet({
      // This is a JSON API, not a document server. A restrictive policy costs nothing
      // here and limits the damage if a payload is ever rendered somewhere downstream.
      contentSecurityPolicy: {
        directives: {
          defaultSrc: ["'none'"],
          frameAncestors: ["'none'"],
          baseUri: ["'none'"],
        },
      },
      // Swagger UI loads its own assets when documentation is enabled.
      crossOriginEmbedderPolicy: false,
      hsts: config.isProduction ? { maxAge: 31_536_000, includeSubDomains: true } : false,
    }),
  );

  app.use(compression());

  // Well below the Express default. Nothing this API accepts is large, and an unbounded
  // body is free memory pressure for anyone who asks.
  app.use(json({ limit: config.bodyLimit }));
  app.use(urlencoded({ extended: false, limit: config.bodyLimit }));

  // Trust exactly as many proxy hops as are actually deployed. `trust proxy: true` would
  // let any client spoof X-Forwarded-For, and so spoof the identity the rate limiter
  // buckets requests by.
  app.set('trust proxy', config.trustProxyHops);
  app.disable('x-powered-by');

  const origins = config.corsOrigins;
  app.enableCors({
    origin: origins === '*' ? true : origins,
    credentials: true,
    methods: ['GET', 'POST', 'PATCH', 'PUT', 'DELETE', 'OPTIONS'],
    allowedHeaders: [
      'Content-Type',
      'Authorization',
      'X-API-Key',
      'Idempotency-Key',
      'X-Request-Id',
    ],
    exposedHeaders: [
      'X-Request-Id',
      'RateLimit-Limit',
      'RateLimit-Remaining',
      'RateLimit-Reset',
      'Retry-After',
      'Idempotent-Replay',
    ],
    maxAge: 600,
  });

  app.enableVersioning({ type: VersioningType.URI, defaultVersion: '1' });

  // Lets Nest run the shutdown hooks on SIGTERM: workers drain in
  // beforeApplicationShutdown, then the HTTP server closes, then the database, queues and
  // Redis close in onApplicationShutdown.
  app.enableShutdownHooks();
}
