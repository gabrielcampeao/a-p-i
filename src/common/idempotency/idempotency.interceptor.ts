import {
  type CallHandler,
  type ExecutionContext,
  Injectable,
  Logger,
  type NestInterceptor,
  SetMetadata,
} from '@nestjs/common';
import { Reflector } from '@nestjs/core';
import { IdempotencyStatus, type Prisma } from '@prisma/client';
import type { Request, Response } from 'express';
import { type Observable, from, of, switchMap, tap } from 'rxjs';
import { PrismaService } from '../../database/prisma.service';
import { AppConfigService } from '../../config/app-config.service';
import { isUniqueViolation } from '../../database/prisma-errors';
import type { Principal } from '../../auth/principal';
import { canonicalJson, sha256 } from '../crypto/crypto.util';
import { routeTemplate } from '../http/route-template';
import { BadRequestError, ConflictError, ErrorCode, UnprocessableError } from '../errors/app-error';

export const IDEMPOTENT_KEY = 'idempotency:enabled';
export const IDEMPOTENCY_HEADER = 'idempotency-key';

/** Marks a mutation as safe to retry with an Idempotency-Key header. */
export const Idempotent = () => SetMetadata(IDEMPOTENT_KEY, true);

/**
 * An in-flight request whose handler died mid-way - process killed, connection dropped -
 * leaves an IN_PROGRESS row behind. After this long the row is assumed abandoned and a
 * retry may take it over, rather than the key being poisoned forever.
 */
const STALE_LOCK_MS = 60_000;

const KEY_PATTERN = /^[A-Za-z0-9_.:-]{16,128}$/;

/**
 * Makes selected mutations safe to retry.
 *
 * Network timeouts are indistinguishable from failures at the client, so any well-built
 * integration retries - and without this, a retried "create incident" opens a second
 * incident during an outage, which is precisely when nobody has attention to spare for
 * duplicates.
 *
 * The guarantee comes from the database, not from a lock: the unique index on
 * (organization_id, endpoint, key) means exactly one concurrent request wins the INSERT.
 * The loser does not guess - it reads the winner's row and either replays the stored
 * response or reports that the original is still running.
 */
@Injectable()
export class IdempotencyInterceptor implements NestInterceptor {
  private readonly logger = new Logger(IdempotencyInterceptor.name);

  constructor(
    private readonly reflector: Reflector,
    private readonly prisma: PrismaService,
    private readonly config: AppConfigService,
  ) {}

  intercept(context: ExecutionContext, next: CallHandler): Observable<unknown> {
    const enabled = this.reflector.getAllAndOverride<boolean>(IDEMPOTENT_KEY, [
      context.getHandler(),
      context.getClass(),
    ]);
    if (!enabled || context.getType() !== 'http') return next.handle();

    const http = context.switchToHttp();
    const request = http.getRequest<Request & { principal?: Principal }>();
    const response = http.getResponse<Response>();

    const rawKey = request.headers[IDEMPOTENCY_HEADER];
    // The header is optional: a client that does not retry does not need it. Once
    // supplied, it is honoured strictly.
    if (typeof rawKey !== 'string' || rawKey.length === 0) return next.handle();

    if (!KEY_PATTERN.test(rawKey)) {
      throw new BadRequestError(
        ErrorCode.IDEMPOTENCY_KEY_INVALID,
        'Idempotency-Key must be 16-128 characters of [A-Za-z0-9_.:-]; a UUID is a good choice',
      );
    }

    const organizationId = request.principal?.organizationId;
    if (!organizationId) return next.handle();

    const endpoint = `${request.method} ${routeTemplate(request)}`;
    const requestHash = sha256(canonicalJson(request.body));

    return from(this.begin({ organizationId, endpoint, key: rawKey, requestHash })).pipe(
      switchMap((outcome) => {
        if (outcome.kind === 'replay') {
          response.setHeader('Idempotent-Replay', 'true');
          response.status(outcome.status);
          return of(outcome.body);
        }

        return next.handle().pipe(
          tap({
            next: (body) => {
              // Deferred to `finish` because interceptors run before Nest applies the
              // route's status code: reading response.statusCode here would record 200
              // for a 201, and the replay would then answer 200 as well.
              response.once('finish', () => {
                void this.complete(outcome.id, response.statusCode, body);
              });
            },
            // A failed attempt must not poison the key: releasing the row lets the client
            // retry the same key and actually succeed.
            error: () => {
              void this.release(outcome.id);
            },
          }),
        );
      }),
    );
  }

  private async begin(input: {
    organizationId: string;
    endpoint: string;
    key: string;
    requestHash: string;
  }): Promise<{ kind: 'proceed'; id: string } | { kind: 'replay'; status: number; body: unknown }> {
    const expiresAt = new Date(Date.now() + this.config.idempotencyTtlHours * 3_600_000);

    try {
      const created = await this.prisma.idempotencyKey.create({
        data: { ...input, status: IdempotencyStatus.IN_PROGRESS, expiresAt },
        select: { id: true },
      });
      return { kind: 'proceed', id: created.id };
    } catch (error) {
      if (!isUniqueViolation(error)) throw error;
      return this.resolveExisting(input, expiresAt);
    }
  }

  private async resolveExisting(
    input: { organizationId: string; endpoint: string; key: string; requestHash: string },
    expiresAt: Date,
  ): Promise<{ kind: 'proceed'; id: string } | { kind: 'replay'; status: number; body: unknown }> {
    const existing = await this.prisma.idempotencyKey.findUnique({
      where: {
        organizationId_endpoint_key: {
          organizationId: input.organizationId,
          endpoint: input.endpoint,
          key: input.key,
        },
      },
    });

    // Lost the race and the winner has since expired and been swept: start over.
    if (!existing) return this.begin(input);

    if (existing.expiresAt.getTime() <= Date.now()) {
      await this.prisma.idempotencyKey
        .delete({ where: { id: existing.id } })
        .catch(() => undefined);
      return this.begin(input);
    }

    // Same key, different body. Serving the first response would be a silent lie about
    // what the caller just asked for, so this is always an error.
    if (existing.requestHash !== input.requestHash) {
      throw new UnprocessableError(
        ErrorCode.IDEMPOTENCY_KEY_REUSED,
        'This Idempotency-Key was already used with a different request body',
      );
    }

    if (existing.status === IdempotencyStatus.COMPLETED) {
      return {
        kind: 'replay',
        status: existing.responseStatus ?? 200,
        body: existing.responseBody,
      };
    }

    if (Date.now() - existing.lockedAt.getTime() > STALE_LOCK_MS) {
      // Take over the abandoned attempt, but only if nobody else has: the conditional
      // update means exactly one of several waiting retries wins.
      const claimed = await this.prisma.idempotencyKey.updateMany({
        where: {
          id: existing.id,
          status: IdempotencyStatus.IN_PROGRESS,
          lockedAt: existing.lockedAt,
        },
        data: { lockedAt: new Date(), expiresAt },
      });
      if (claimed.count === 1) return { kind: 'proceed', id: existing.id };
    }

    throw new ConflictError(
      ErrorCode.IDEMPOTENCY_IN_PROGRESS,
      'A request with this Idempotency-Key is still in progress; retry shortly',
    );
  }

  private async complete(id: string, status: number, body: unknown): Promise<void> {
    await this.prisma.idempotencyKey
      .update({
        where: { id },
        data: {
          status: IdempotencyStatus.COMPLETED,
          responseStatus: status,
          responseBody: (body ?? null) as Prisma.InputJsonValue,
          completedAt: new Date(),
        },
      })
      .catch((error: unknown) => {
        // The response has already been sent, so this cannot fail the request. It must not
        // be silent either: the key stays IN_PROGRESS, retries get 409, and once the lock
        // goes stale a retry takes over and executes the request a second time.
        this.logger.error(
          `Could not record completion of idempotency key ${id}; a retry after ${STALE_LOCK_MS}ms may re-execute the request: ${(error as Error).message}`,
        );
      });
  }

  private async release(id: string): Promise<void> {
    await this.prisma.idempotencyKey.delete({ where: { id } }).catch((error: unknown) => {
      this.logger.warn(
        `Could not release idempotency key ${id} after a failed request; retries get 409 until the lock goes stale: ${(error as Error).message}`,
      );
    });
  }
}
