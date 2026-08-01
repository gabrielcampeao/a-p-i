import { randomUUID } from 'node:crypto';
import type { Params } from 'nestjs-pino';
import type { AppConfigService } from '../../config/app-config.service';
import { RequestContextStore } from '../context/request-context';
import { REQUEST_ID_HEADER } from '../middleware/request-context.middleware';

/**
 * Paths pino must never serialise. Redaction is belt-and-braces - the request logger is
 * already configured to emit only a handful of fields - but a future contributor adding
 * `log.info({ req })` should not be one keystroke away from writing an Authorization
 * header into the log pipeline.
 */
export const REDACTED_PATHS = [
  'req.headers.authorization',
  'req.headers.cookie',
  'req.headers["x-api-key"]',
  'req.headers["idempotency-key"]',
  'res.headers["set-cookie"]',
  'password',
  'newPassword',
  'currentPassword',
  '*.password',
  'passwordHash',
  '*.passwordHash',
  'token',
  '*.token',
  'accessToken',
  'refreshToken',
  '*.refreshToken',
  'secret',
  '*.secret',
  'secretCipher',
  '*.secretCipher',
  'apiKey',
  '*.apiKey',
  'keyHash',
  '*.keyHash',
  'signature',
  '*.signature',
] as const;

/** Health and metrics scrapes would otherwise dominate the log volume. */
const SILENT_ROUTES = new Set(['/health/live', '/health/ready', '/metrics']);

export function buildLoggerParams(config: AppConfigService): Params {
  return {
    pinoHttp: {
      level: config.logLevel,
      // Reuse the id the middleware already put on the response, so a log line, the
      // x-request-id header and the error body all agree.
      genReqId: (_req, res) => {
        const existing = res.getHeader(REQUEST_ID_HEADER);
        return typeof existing === 'string' ? existing : randomUUID();
      },
      redact: { paths: [...REDACTED_PATHS], censor: '[redacted]' },
      autoLogging: {
        ignore: (req) => SILENT_ROUTES.has((req.url ?? '').split('?')[0] ?? ''),
      },
      // Explicit serialisers: whatever is not listed here simply cannot leak.
      serializers: {
        req: (req: { method: string; url: string }) => ({
          method: req.method,
          url: (req.url ?? '').split('?')[0],
        }),
        res: (res: { statusCode: number }) => ({ statusCode: res.statusCode }),
        err: (err: Error & { code?: string }) => ({
          type: err.name,
          message: err.message,
          code: err.code,
          // Stacks are operational data, not user-facing; they stay in the log only.
          stack: config.isProduction ? undefined : err.stack,
        }),
      },
      customProps: () => {
        const context = RequestContextStore.get();
        if (!context) return {};
        return {
          organizationId: context.organizationId,
          userId: context.userId,
          apiKeyId: context.apiKeyId,
        };
      },
      customSuccessMessage: (req, res, responseTime) =>
        `${req.method} ${(req.url ?? '').split('?')[0]} ${res.statusCode} ${responseTime}ms`,
      transport: config.logPretty
        ? { target: 'pino-pretty', options: { singleLine: true, translateTime: 'HH:MM:ss.l' } }
        : undefined,
    },
  };
}
