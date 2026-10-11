import { Injectable, Logger } from '@nestjs/common';
import { type Prisma, type Webhook, WebhookStatus } from '@prisma/client';
import { PrismaService } from '../database/prisma.service';
import { AppConfigService } from '../config/app-config.service';
import { BadRequestError, ErrorCode, NotFoundError } from '../common/errors/app-error';
import {
  decryptSecretWithRotation,
  encryptSecret,
  generateToken,
} from '../common/crypto/crypto.util';
import { cursorFilter, decodeCursor, toPage, type Page } from '../common/pagination/cursor';
import { assertSafeUrl, UnsafeUrlError } from '../common/http/url-safety';
import { isDomainEvent } from '../common/events/domain-events';

/** Key-derivation label, so this ciphertext can never be decrypted in another context. */
const WEBHOOK_SECRET_PURPOSE = 'webhook-endpoint-secret';

export interface PublicWebhook {
  id: string;
  url: string;
  description: string | null;
  events: string[];
  status: WebhookStatus;
  failureCount: number;
  lastSuccessAt: Date | null;
  lastFailureAt: Date | null;
  createdAt: Date;
}

@Injectable()
export class WebhooksService {
  private readonly logger = new Logger(WebhooksService.name);

  constructor(
    private readonly prisma: PrismaService,
    private readonly config: AppConfigService,
  ) {}

  /**
   * Registers an endpoint.
   *
   * The URL is validated before it is ever stored, not just before it is called: an
   * endpoint that only fails at delivery time leaves an SSRF payload sitting in the
   * database waiting for a future code path to pick it up.
   *
   * The signing secret is generated here and returned exactly once. It is encrypted at
   * rest with a key derived from WEBHOOK_SIGNING_SECRET, so reading the database is not
   * enough to forge deliveries.
   */
  async create(
    organizationId: string,
    input: { url: string; description?: string; events: string[] },
  ): Promise<PublicWebhook & { secret: string }> {
    await this.assertDeliverable(input.url);
    this.assertKnownEvents(input.events);

    const secret = generateToken(32);
    const webhook = await this.prisma.webhook.create({
      data: {
        organizationId,
        url: input.url,
        description: input.description ?? null,
        events: [...new Set(input.events)],
        secretCipher: encryptSecret(
          secret,
          this.config.webhookSigningSecret,
          WEBHOOK_SECRET_PURPOSE,
        ),
      },
    });

    return { ...this.toPublic(webhook), secret };
  }

  async list(query: {
    organizationId: string;
    cursor?: string;
    limit: number;
    order: 'asc' | 'desc';
  }): Promise<Page<PublicWebhook & { createdAt: Date; id: string }>> {
    const where: Prisma.WebhookWhereInput = {
      organizationId: query.organizationId,
      ...(query.cursor ? cursorFilter(decodeCursor(query.cursor), query.order) : {}),
    };

    const rows = await this.prisma.webhook.findMany({
      where,
      orderBy: [{ createdAt: query.order }, { id: query.order }],
      take: query.limit + 1,
    });

    // Mapped to the public shape before pagination so secretCipher cannot escape through
    // this path even if someone later adds a field to the model.
    return toPage(
      rows.map((row) => this.toPublic(row)),
      query.limit,
    );
  }

  async findById(organizationId: string, id: string): Promise<PublicWebhook> {
    return this.toPublic(await this.findRow(organizationId, id));
  }

  async update(
    organizationId: string,
    id: string,
    input: { url?: string; description?: string | null; events?: string[]; status?: WebhookStatus },
  ): Promise<PublicWebhook> {
    await this.findRow(organizationId, id);
    if (input.url) await this.assertDeliverable(input.url);
    if (input.events) this.assertKnownEvents(input.events);

    await this.prisma.webhook.updateMany({
      where: { id, organizationId },
      data: {
        ...(input.url !== undefined ? { url: input.url } : {}),
        ...(input.description !== undefined ? { description: input.description } : {}),
        ...(input.events !== undefined ? { events: [...new Set(input.events)] } : {}),
        ...(input.status !== undefined
          ? // Re-enabling clears the failure counter, otherwise an endpoint that was
            // auto-disabled would be disabled again by its historical failures.
            {
              status: input.status,
              ...(input.status === WebhookStatus.ACTIVE ? { failureCount: 0 } : {}),
            }
          : {}),
      },
    });

    return this.findById(organizationId, id);
  }

  /** Issues a new signing secret and returns it once. The old one stops working at once. */
  async rotateSecret(organizationId: string, id: string): Promise<{ secret: string }> {
    await this.findRow(organizationId, id);
    const secret = generateToken(32);

    await this.prisma.webhook.updateMany({
      where: { id, organizationId },
      data: {
        secretCipher: encryptSecret(
          secret,
          this.config.webhookSigningSecret,
          WEBHOOK_SECRET_PURPOSE,
        ),
      },
    });

    return { secret };
  }

  async delete(organizationId: string, id: string): Promise<void> {
    const result = await this.prisma.webhook.deleteMany({ where: { id, organizationId } });
    if (result.count === 0) throw new NotFoundError('Webhook');
  }

  /**
   * Internal: used by the dispatcher, never reachable from a controller.
   *
   * Key rotation: endpoint secrets are encrypted under a key derived from
   * WEBHOOK_SIGNING_SECRET. Changing that variable used to make every stored secret
   * undecryptable, and with it every webhook. Retired keys listed in
   * WEBHOOK_SIGNING_SECRET_PREVIOUS are still accepted here, and a secret read with one is
   * re-encrypted under the current key on the spot, so rotation completes as endpoints are
   * used (and the maintenance sweep covers the ones that are not).
   */
  async revealSecret(webhookId: string): Promise<string> {
    const webhook = await this.prisma.webhook.findUniqueOrThrow({
      where: { id: webhookId },
      select: { secretCipher: true },
    });
    const { plaintext, keyIndex } = decryptSecretWithRotation(
      webhook.secretCipher,
      this.config.webhookSecretKeys,
      WEBHOOK_SECRET_PURPOSE,
    );
    if (keyIndex > 0) await this.reencrypt(webhookId, webhook.secretCipher, plaintext);
    return plaintext;
  }

  /**
   * Re-encrypts every endpoint secret still under a retired key. Returns how many were
   * migrated and how many could not be decrypted with any configured key - the latter
   * need their secret rotated by the customer, and are logged.
   */
  async reencryptSecrets(batchSize = 500): Promise<{ migrated: number; unreadable: number }> {
    const keys = this.config.webhookSecretKeys;
    if (keys.length === 1) return { migrated: 0, unreadable: 0 };

    let migrated = 0;
    let unreadable = 0;
    let cursor: string | undefined;
    for (;;) {
      const rows = await this.prisma.webhook.findMany({
        select: { id: true, secretCipher: true },
        orderBy: { id: 'asc' },
        take: batchSize,
        ...(cursor ? { cursor: { id: cursor }, skip: 1 } : {}),
      });
      if (rows.length === 0) break;

      for (const row of rows) {
        try {
          const { plaintext, keyIndex } = decryptSecretWithRotation(
            row.secretCipher,
            keys,
            WEBHOOK_SECRET_PURPOSE,
          );
          if (keyIndex > 0 && (await this.reencrypt(row.id, row.secretCipher, plaintext))) {
            migrated += 1;
          }
        } catch {
          unreadable += 1;
          this.logger.error(`Webhook ${row.id} secret does not decrypt with any configured key`);
        }
      }
      cursor = rows[rows.length - 1]?.id;
    }
    return { migrated, unreadable };
  }

  /** Conditional on the ciphertext being unchanged, so a concurrent secret rotation wins. */
  private async reencrypt(
    webhookId: string,
    previous: string,
    plaintext: string,
  ): Promise<boolean> {
    const result = await this.prisma.webhook.updateMany({
      where: { id: webhookId, secretCipher: previous },
      data: {
        secretCipher: encryptSecret(
          plaintext,
          this.config.webhookSigningSecret,
          WEBHOOK_SECRET_PURPOSE,
        ),
      },
    });
    return result.count === 1;
  }

  /** Endpoints subscribed to an event type, for the outbox relay to fan out to. */
  async subscribersFor(organizationId: string, eventType: string) {
    return this.prisma.webhook.findMany({
      where: { organizationId, status: WebhookStatus.ACTIVE, events: { has: eventType } },
      select: { id: true, url: true },
    });
  }

  async recordSuccess(webhookId: string): Promise<void> {
    await this.prisma.webhook.update({
      where: { id: webhookId },
      data: { lastSuccessAt: new Date(), failureCount: 0 },
    });
  }

  /**
   * Counts a failure and disables an endpoint that has been failing for a long time.
   *
   * Without this, a customer who decommissions a receiver leaves us retrying forever, and
   * their dead endpoint slowly consumes a worker's attention that live endpoints need.
   */
  async recordFailure(webhookId: string): Promise<void> {
    const webhook = await this.prisma.webhook.update({
      where: { id: webhookId },
      data: { lastFailureAt: new Date(), failureCount: { increment: 1 } },
      select: { id: true, failureCount: true, status: true },
    });

    if (
      webhook.failureCount >= this.config.webhookFailureThreshold &&
      webhook.status === WebhookStatus.ACTIVE
    ) {
      await this.prisma.webhook.update({
        where: { id: webhookId },
        data: { status: WebhookStatus.DISABLED },
      });
      this.logger.warn(
        `Webhook ${webhookId} disabled after ${webhook.failureCount} consecutive failures`,
      );
    }
  }

  async listDeliveries(query: {
    organizationId: string;
    webhookId: string;
    cursor?: string;
    limit: number;
    order: 'asc' | 'desc';
  }) {
    await this.findRow(query.organizationId, query.webhookId);

    const rows = await this.prisma.webhookDelivery.findMany({
      where: {
        webhookId: query.webhookId,
        organizationId: query.organizationId,
        ...(query.cursor ? cursorFilter(decodeCursor(query.cursor), query.order) : {}),
      },
      orderBy: [{ createdAt: query.order }, { id: query.order }],
      take: query.limit + 1,
    });

    return toPage(rows, query.limit);
  }

  private async findRow(organizationId: string, id: string): Promise<Webhook> {
    const webhook = await this.prisma.webhook.findFirst({ where: { id, organizationId } });
    if (!webhook) throw new NotFoundError('Webhook');
    return webhook;
  }

  private async assertDeliverable(url: string): Promise<void> {
    try {
      await assertSafeUrl(url, { allowPrivateTargets: this.config.allowPrivateWebhookTargets });
    } catch (error) {
      if (error instanceof UnsafeUrlError) {
        throw new BadRequestError(ErrorCode.UNSAFE_URL, `Webhook URL rejected: ${error.reason}`);
      }
      throw error;
    }
  }

  private assertKnownEvents(events: string[]): void {
    const unknown = events.filter((event) => !isDomainEvent(event));
    if (unknown.length > 0) {
      throw new BadRequestError(ErrorCode.VALIDATION_FAILED, 'Unknown webhook event type', {
        details: { events: unknown },
      });
    }
  }

  /**
   * The only serialisation of a webhook that leaves this service. secretCipher is not in
   * the returned shape, so no controller can leak it by accident.
   */
  private toPublic(webhook: Webhook): PublicWebhook {
    return {
      id: webhook.id,
      url: webhook.url,
      description: webhook.description,
      events: webhook.events,
      status: webhook.status,
      failureCount: webhook.failureCount,
      lastSuccessAt: webhook.lastSuccessAt,
      lastFailureAt: webhook.lastFailureAt,
      createdAt: webhook.createdAt,
    };
  }
}
