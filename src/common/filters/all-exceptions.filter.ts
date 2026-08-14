import {
  type ArgumentsHost,
  Catch,
  type ExceptionFilter,
  HttpException,
  HttpStatus,
  Logger,
} from '@nestjs/common';
import type { Request, Response } from 'express';
import { AppError, ErrorCode, type ErrorCodeValue } from '../errors/app-error';
import { RequestContextStore } from '../context/request-context';
import { routeTemplate } from '../http/route-template';
import { MetricsService } from '../../metrics/metrics.service';
import {
  isForeignKeyViolation,
  isRecordNotFound,
  isUniqueViolation,
} from '../../database/prisma-errors';

export interface ErrorResponseBody {
  statusCode: number;
  code: ErrorCodeValue;
  message: string;
  requestId: string;
  details?: Record<string, unknown>;
}

interface NormalizedError {
  status: number;
  code: ErrorCodeValue;
  message: string;
  details?: Record<string, unknown>;
}

/**
 * Fallback mapping for HttpExceptions raised by the framework or by third-party code,
 * which carry a status but none of our error codes. Anything this application throws
 * deliberately is an AppError and names its own code.
 */
const STATUS_ERROR_CODES: Readonly<Record<number, ErrorCodeValue>> = {
  [HttpStatus.BAD_REQUEST]: ErrorCode.VALIDATION_FAILED,
  [HttpStatus.UNAUTHORIZED]: ErrorCode.UNAUTHENTICATED,
  [HttpStatus.FORBIDDEN]: ErrorCode.FORBIDDEN,
  [HttpStatus.NOT_FOUND]: ErrorCode.RESOURCE_NOT_FOUND,
  [HttpStatus.CONFLICT]: ErrorCode.RESOURCE_CONFLICT,
  [HttpStatus.PAYLOAD_TOO_LARGE]: ErrorCode.PAYLOAD_TOO_LARGE,
  [HttpStatus.UNPROCESSABLE_ENTITY]: ErrorCode.VALIDATION_FAILED,
  [HttpStatus.TOO_MANY_REQUESTS]: ErrorCode.RATE_LIMIT_EXCEEDED,
  [HttpStatus.SERVICE_UNAVAILABLE]: ErrorCode.SERVICE_UNAVAILABLE,
};

/**
 * Single exit point for every error the API produces.
 *
 * The contract is deliberately narrow: clients get a status, a stable machine-readable
 * `code`, a human message and the request id. Anything that is not a deliberate
 * AppError or HttpException is a bug, and bugs are reported as an opaque 500 - the
 * detail goes to the log, where it is useful, rather than to the caller, where it is a
 * disclosure risk.
 */
@Catch()
export class AllExceptionsFilter implements ExceptionFilter {
  private readonly logger = new Logger('ExceptionFilter');

  constructor(private readonly metrics: MetricsService) {}

  catch(exception: unknown, host: ArgumentsHost): void {
    const http = host.switchToHttp();
    const response = http.getResponse<Response>();
    const request = http.getRequest<Request>();

    const normalized = this.normalize(exception);
    const requestId = RequestContextStore.requestId() ?? 'unknown';

    const body: ErrorResponseBody = {
      statusCode: normalized.status,
      code: normalized.code,
      message: normalized.message,
      requestId,
    };
    if (normalized.details) body.details = normalized.details;

    this.log(exception, normalized, request);

    // Counted here rather than in the metrics interceptor: this is the only place that
    // knows the machine-readable code, which is the label an operator actually filters on.
    this.metrics.httpErrors.inc({
      route: routeTemplate(request),
      status: String(normalized.status),
      code: normalized.code,
    });

    if (response.headersSent) return;
    response.status(normalized.status).json(body);
  }

  private normalize(exception: unknown): NormalizedError {
    if (exception instanceof AppError) {
      return {
        status: exception.getStatus(),
        code: exception.code,
        message: exception.message,
        details: exception.details,
      };
    }

    if (exception instanceof HttpException) {
      return this.fromHttpException(exception);
    }

    // body-parser rejects an oversized or malformed body before the request ever reaches
    // a controller, and it throws a plain Error carrying a status rather than an
    // HttpException. Without this branch those would surface as an opaque 500, which is
    // both wrong and unhelpful to the client that sent them.
    const bodyParserError = this.asBodyParserError(exception);
    if (bodyParserError) return bodyParserError;

    // Prisma constraint failures that no service translated. Mapping them here keeps a
    // missed edge case from surfacing as a 500 with a schema-revealing message.
    if (isUniqueViolation(exception)) {
      return {
        status: HttpStatus.CONFLICT,
        code: ErrorCode.RESOURCE_CONFLICT,
        message: 'A resource with these values already exists',
      };
    }
    if (isRecordNotFound(exception)) {
      return {
        status: HttpStatus.NOT_FOUND,
        code: ErrorCode.RESOURCE_NOT_FOUND,
        message: 'Resource not found',
      };
    }
    if (isForeignKeyViolation(exception)) {
      return {
        status: HttpStatus.BAD_REQUEST,
        code: ErrorCode.VALIDATION_FAILED,
        message: 'A referenced resource does not exist',
      };
    }

    return {
      status: HttpStatus.INTERNAL_SERVER_ERROR,
      code: ErrorCode.INTERNAL_ERROR,
      message: 'An unexpected error occurred',
    };
  }

  private fromHttpException(exception: HttpException): NormalizedError {
    const status = exception.getStatus();
    const payload = exception.getResponse();

    // The global ValidationPipe throws a BadRequestException whose payload carries the
    // per-field messages; surface those, since a client cannot fix what it cannot see.
    if (typeof payload === 'object' && payload !== null) {
      const record = payload as Record<string, unknown>;
      const messages = record['message'];

      if (Array.isArray(messages)) {
        return {
          status,
          code: ErrorCode.VALIDATION_FAILED,
          message: 'Request validation failed',
          details: { issues: messages.map(String).slice(0, 25) },
        };
      }

      if (typeof record['code'] === 'string') {
        return {
          status,
          code: record['code'] as ErrorCodeValue,
          message: typeof record['message'] === 'string' ? record['message'] : exception.message,
        };
      }
    }

    return { status, code: this.codeForStatus(status), message: exception.message };
  }

  private asBodyParserError(exception: unknown): NormalizedError | null {
    if (typeof exception !== 'object' || exception === null) return null;

    const candidate = exception as { type?: unknown; status?: unknown };
    if (typeof candidate.type !== 'string' || !candidate.type.startsWith('entity.')) return null;

    const status = typeof candidate.status === 'number' ? candidate.status : 400;
    return status === 413
      ? {
          status,
          code: ErrorCode.PAYLOAD_TOO_LARGE,
          message: 'Request body exceeds the maximum accepted size',
        }
      : {
          status: HttpStatus.BAD_REQUEST,
          code: ErrorCode.VALIDATION_FAILED,
          // Deliberately not the parser's own message, which can echo body content back.
          message: 'Request body could not be parsed',
        };
  }

  private codeForStatus(status: number): ErrorCodeValue {
    return STATUS_ERROR_CODES[status] ?? ErrorCode.INTERNAL_ERROR;
  }

  private log(exception: unknown, normalized: NormalizedError, request: Request): void {
    const where = `${request.method} ${request.path}`;

    if (normalized.status >= 500) {
      this.logger.error(
        `${where} -> ${normalized.status} ${normalized.code}`,
        exception instanceof Error ? exception.stack : String(exception),
      );
      return;
    }

    // 4xx is the client's problem, not an incident; debug keeps it available when
    // someone is actually debugging without polluting production logs.
    this.logger.debug(`${where} -> ${normalized.status} ${normalized.code}`);
  }
}
