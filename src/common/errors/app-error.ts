import { HttpException, HttpStatus } from '@nestjs/common';

/**
 * Machine-readable error codes. Clients branch on `code`, never on `message` - the
 * message is for humans and may be reworded at any time.
 */
export const ErrorCode = {
  VALIDATION_FAILED: 'VALIDATION_FAILED',
  UNAUTHENTICATED: 'UNAUTHENTICATED',
  INVALID_CREDENTIALS: 'INVALID_CREDENTIALS',
  TOKEN_EXPIRED: 'TOKEN_EXPIRED',
  TOKEN_INVALID: 'TOKEN_INVALID',
  REFRESH_TOKEN_REUSED: 'REFRESH_TOKEN_REUSED',
  SESSION_REVOKED: 'SESSION_REVOKED',
  EMAIL_ALREADY_REGISTERED: 'EMAIL_ALREADY_REGISTERED',
  ORGANIZATION_SLUG_TAKEN: 'ORGANIZATION_SLUG_TAKEN',

  FORBIDDEN: 'FORBIDDEN',
  INSUFFICIENT_ROLE: 'INSUFFICIENT_ROLE',
  INSUFFICIENT_SCOPE: 'INSUFFICIENT_SCOPE',
  ORGANIZATION_CONTEXT_REQUIRED: 'ORGANIZATION_CONTEXT_REQUIRED',
  NOT_A_MEMBER: 'NOT_A_MEMBER',
  LAST_OWNER: 'LAST_OWNER',

  RESOURCE_NOT_FOUND: 'RESOURCE_NOT_FOUND',
  RESOURCE_CONFLICT: 'RESOURCE_CONFLICT',
  CONCURRENT_MODIFICATION: 'CONCURRENT_MODIFICATION',

  INCIDENT_INVALID_TRANSITION: 'INCIDENT_INVALID_TRANSITION',
  INCIDENT_ALREADY_ACKNOWLEDGED: 'INCIDENT_ALREADY_ACKNOWLEDGED',
  INCIDENT_NOT_RESOLVED: 'INCIDENT_NOT_RESOLVED',
  POSTMORTEM_ALREADY_EXISTS: 'POSTMORTEM_ALREADY_EXISTS',
  POSTMORTEM_IMMUTABLE: 'POSTMORTEM_IMMUTABLE',
  RUNBOOK_VERSION_IMMUTABLE: 'RUNBOOK_VERSION_IMMUTABLE',
  ESCALATION_POLICY_INVALID: 'ESCALATION_POLICY_INVALID',

  IDEMPOTENCY_KEY_REQUIRED: 'IDEMPOTENCY_KEY_REQUIRED',
  IDEMPOTENCY_KEY_INVALID: 'IDEMPOTENCY_KEY_INVALID',
  IDEMPOTENCY_KEY_REUSED: 'IDEMPOTENCY_KEY_REUSED',
  IDEMPOTENCY_IN_PROGRESS: 'IDEMPOTENCY_IN_PROGRESS',

  RATE_LIMIT_EXCEEDED: 'RATE_LIMIT_EXCEEDED',
  PAYLOAD_TOO_LARGE: 'PAYLOAD_TOO_LARGE',
  UNSAFE_URL: 'UNSAFE_URL',
  WEBHOOK_SIGNATURE_INVALID: 'WEBHOOK_SIGNATURE_INVALID',

  SERVICE_UNAVAILABLE: 'SERVICE_UNAVAILABLE',
  INTERNAL_ERROR: 'INTERNAL_ERROR',
} as const;

export type ErrorCodeValue = (typeof ErrorCode)[keyof typeof ErrorCode];

export interface AppErrorOptions {
  /** Safe-to-serialise context, e.g. which transition was rejected. Never secrets. */
  details?: Record<string, unknown>;
  cause?: unknown;
}

/**
 * Base class for every error this application raises deliberately. Anything that is not
 * an AppError reaching the exception filter is treated as a bug and reported as an
 * opaque 500, because we cannot vouch for what its message contains.
 */
export class AppError extends HttpException {
  readonly code: ErrorCodeValue;
  readonly details?: Record<string, unknown>;

  constructor(
    status: HttpStatus,
    code: ErrorCodeValue,
    message: string,
    options: AppErrorOptions = {},
  ) {
    super({ code, message }, status, { cause: options.cause });
    this.code = code;
    if (options.details) this.details = options.details;
  }
}

export class BadRequestError extends AppError {
  constructor(code: ErrorCodeValue, message: string, options?: AppErrorOptions) {
    super(HttpStatus.BAD_REQUEST, code, message, options);
  }
}

export class UnauthorizedError extends AppError {
  constructor(
    code: ErrorCodeValue = ErrorCode.UNAUTHENTICATED,
    message = 'Authentication required',
    options?: AppErrorOptions,
  ) {
    super(HttpStatus.UNAUTHORIZED, code, message, options);
  }
}

export class ForbiddenError extends AppError {
  constructor(
    code: ErrorCodeValue = ErrorCode.FORBIDDEN,
    message = 'You do not have access to this resource',
    options?: AppErrorOptions,
  ) {
    super(HttpStatus.FORBIDDEN, code, message, options);
  }
}

/**
 * Used for both "does not exist" and "exists in another tenant". Collapsing the two is
 * deliberate: a 403 on a foreign resource would confirm that the id is real, turning
 * the API into an enumeration oracle.
 */
export class NotFoundError extends AppError {
  constructor(resource: string, options?: AppErrorOptions) {
    super(
      HttpStatus.NOT_FOUND,
      ErrorCode.RESOURCE_NOT_FOUND,
      `${resource} not found`,
      options,
    );
  }
}

export class ConflictError extends AppError {
  constructor(code: ErrorCodeValue, message: string, options?: AppErrorOptions) {
    super(HttpStatus.CONFLICT, code, message, options);
  }
}

export class UnprocessableError extends AppError {
  constructor(code: ErrorCodeValue, message: string, options?: AppErrorOptions) {
    super(HttpStatus.UNPROCESSABLE_ENTITY, code, message, options);
  }
}

export class TooManyRequestsError extends AppError {
  constructor(message = 'Rate limit exceeded', options?: AppErrorOptions) {
    super(HttpStatus.TOO_MANY_REQUESTS, ErrorCode.RATE_LIMIT_EXCEEDED, message, options);
  }
}

export class ServiceUnavailableError extends AppError {
  constructor(message: string, options?: AppErrorOptions) {
    super(HttpStatus.SERVICE_UNAVAILABLE, ErrorCode.SERVICE_UNAVAILABLE, message, options);
  }
}
