import { Injectable } from '@nestjs/common';
import { randomBytes } from 'node:crypto';
import type { ApiKey } from '@prisma/client';
import { PrismaService } from '../database/prisma.service';
import { generateToken, safeEqual, sha256 } from '../common/crypto/crypto.util';
import { BadRequestError, ErrorCode, NotFoundError } from '../common/errors/app-error';
import { isApiKeyScope } from '../auth/rbac/permissions';

export interface PublicApiKey {
  id: string;
  name: string;
  prefix: string;
  scopes: string[];
  expiresAt: Date | null;
  revokedAt: Date | null;
  lastUsedAt: Date | null;
  createdAt: Date;
}

export interface CreatedApiKey extends PublicApiKey {
  /** Returned exactly once. Nothing in the system can recover it afterwards. */
  key: string;
}

const KEY_PREFIX = 'so';

/**
 * Machine credentials for alert ingestion and automation.
 *
 * The stored form is a SHA-256 digest, not the key itself, so a database dump does not
 * hand out working credentials. SHA-256 rather than Argon2 is deliberate here and is not
 * the same trade-off as passwords: an API key is 256 bits of our own randomness, so
 * there is no dictionary to run against it, and ingestion authenticates on every alert -
 * a deliberately slow KDF would turn the hot path into a CPU bottleneck.
 *
 * The public `prefix` makes lookup a single indexed read. Without it, authentication
 * would have to hash-and-compare against every key in the table.
 */
@Injectable()
export class ApiKeysService {
  constructor(private readonly prisma: PrismaService) {}

  async create(input: {
    organizationId: string;
    name: string;
    scopes: string[];
    expiresAt?: Date | null;
    createdById: string;
  }): Promise<CreatedApiKey> {
    const unknown = input.scopes.filter((scope) => !isApiKeyScope(scope));
    if (unknown.length > 0) {
      throw new BadRequestError(ErrorCode.VALIDATION_FAILED, 'Unknown API key scope', {
        details: { scopes: unknown },
      });
    }
    if (input.scopes.length === 0) {
      throw new BadRequestError(ErrorCode.VALIDATION_FAILED, 'An API key needs at least one scope');
    }

    const prefix = `${KEY_PREFIX}_${randomBytes(6).toString('hex')}`;
    const secret = generateToken(32);
    const key = `${prefix}_${secret}`;

    const record = await this.prisma.apiKey.create({
      data: {
        organizationId: input.organizationId,
        name: input.name,
        prefix,
        keyHash: sha256(key),
        scopes: [...new Set(input.scopes)],
        expiresAt: input.expiresAt ?? null,
        createdById: input.createdById,
      },
    });

    return { ...this.toPublic(record), key };
  }

  async list(organizationId: string): Promise<PublicApiKey[]> {
    const keys = await this.prisma.apiKey.findMany({
      where: { organizationId },
      orderBy: { createdAt: 'desc' },
      take: 200,
    });
    return keys.map((key) => this.toPublic(key));
  }

  async revoke(organizationId: string, id: string): Promise<void> {
    // updateMany with the tenant in the predicate: a single-row update by id would
    // happily revoke another organization's key.
    const result = await this.prisma.apiKey.updateMany({
      where: { id, organizationId, revokedAt: null },
      data: { revokedAt: new Date() },
    });
    if (result.count === 0) throw new NotFoundError('API key');
  }

  /**
   * Resolves a presented key. Returns null for every failure mode - unknown, revoked,
   * expired, malformed - so the caller cannot turn this into an oracle that tells an
   * attacker which of their guesses named a real key.
   */
  async authenticate(rawKey: string): Promise<ApiKey | null> {
    // Split on the first two separators only. The secret is base64url, which legitimately
    // contains underscores, so splitting on every one of them would reject most keys.
    const firstSeparator = rawKey.indexOf('_');
    const secondSeparator = rawKey.indexOf('_', firstSeparator + 1);
    if (firstSeparator === -1 || secondSeparator === -1) return null;
    if (rawKey.slice(0, firstSeparator) !== KEY_PREFIX) return null;
    if (secondSeparator === rawKey.length - 1) return null;

    const prefix = rawKey.slice(0, secondSeparator);
    const record = await this.prisma.apiKey.findUnique({ where: { prefix } });
    if (!record) return null;

    if (!safeEqual(record.keyHash, sha256(rawKey))) return null;
    if (record.revokedAt) return null;
    if (record.expiresAt && record.expiresAt.getTime() <= Date.now()) return null;

    return record;
  }

  /**
   * Fire-and-forget last-used stamp. Deliberately not awaited by the auth guard: a write
   * on every ingested alert would add a round trip to the hottest path in the system,
   * and losing a few seconds of precision on this field costs nothing.
   */
  touch(id: string): void {
    void this.prisma.apiKey
      .update({ where: { id }, data: { lastUsedAt: new Date() } })
      .catch(() => undefined);
  }

  private toPublic(key: ApiKey): PublicApiKey {
    return {
      id: key.id,
      name: key.name,
      prefix: key.prefix,
      scopes: key.scopes,
      expiresAt: key.expiresAt,
      revokedAt: key.revokedAt,
      lastUsedAt: key.lastUsedAt,
      createdAt: key.createdAt,
    };
  }
}
