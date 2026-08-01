import { Injectable, Logger } from '@nestjs/common';
import { ActorType, type Prisma } from '@prisma/client';
import { PrismaService } from '../database/prisma.service';
import { RequestContextStore } from '../common/context/request-context';
import { cursorFilter, decodeCursor, toPage, type Page } from '../common/pagination/cursor';
import {
  principalActorId,
  principalActorType,
  principalLabel,
  type Principal,
} from '../auth/principal';
import { AuditAction, type AuditActionValue } from './audit-actions';

export interface AuditEntry {
  organizationId: string;
  action: AuditActionValue;
  resourceType: string;
  resourceId?: string | null;
  metadata?: Record<string, unknown>;
  actor: Principal | { type: ActorType; id?: string | null; label?: string | null };
}

export interface AuditQuery {
  organizationId: string;
  action?: string;
  actorId?: string;
  resourceType?: string;
  from?: Date;
  to?: Date;
  cursor?: string;
  limit: number;
  order: 'asc' | 'desc';
}

/**
 * Security-relevant history.
 *
 * Two properties matter and both are enforced outside this class: rows cannot be altered
 * (a database trigger rejects UPDATE and DELETE), and rows cannot be read across tenants
 * (every query here takes organizationId, and the controller sources it from the
 * verified principal).
 */
@Injectable()
export class AuditService {
  private readonly logger = new Logger(AuditService.name);

  constructor(private readonly prisma: PrismaService) {}

  /**
   * Records an event.
   *
   * Auditing never fails the operation it describes: an audit write that throws would
   * roll back a legitimate incident acknowledgement, which is a worse outcome than a
   * missing row. The failure is logged at error level so the gap is visible.
   */
  async record(entry: AuditEntry): Promise<void> {
    // A few auth paths run before any tenant is known - a failed login for an account
    // with no membership, for instance. There is no tenant to attribute the row to, and
    // inventing one would corrupt another organization's trail.
    if (!entry.organizationId) return;

    try {
      await this.prisma.auditLog.create({ data: this.toRow(entry) });
    } catch (error) {
      this.logger.error(
        `Failed to write audit entry ${entry.action} for organization ${entry.organizationId}`,
        error instanceof Error ? error.stack : String(error),
      );
    }
  }

  /**
   * Records inside an existing transaction. Use this where the audit row must share the
   * fate of the change - role grants, for instance, where a committed privilege change
   * with no audit trail is exactly the scenario auditing exists for.
   */
  recordInTransaction(tx: Prisma.TransactionClient, entry: AuditEntry): Promise<unknown> {
    return tx.auditLog.create({ data: this.toRow(entry) });
  }

  async query(query: AuditQuery): Promise<Page<{ createdAt: Date; id: string }>> {
    const where: Prisma.AuditLogWhereInput = {
      organizationId: query.organizationId,
      ...(query.action ? { action: query.action } : {}),
      ...(query.actorId ? { actorId: query.actorId } : {}),
      ...(query.resourceType ? { resourceType: query.resourceType } : {}),
      ...(query.from || query.to
        ? {
            createdAt: {
              ...(query.from ? { gte: query.from } : {}),
              ...(query.to ? { lte: query.to } : {}),
            },
          }
        : {}),
      ...(query.cursor ? cursorFilter(decodeCursor(query.cursor), query.order) : {}),
    };

    const rows = await this.prisma.auditLog.findMany({
      where,
      orderBy: [{ createdAt: query.order }, { id: query.order }],
      take: query.limit + 1,
    });

    return toPage(rows, query.limit);
  }

  private toRow(entry: AuditEntry): Prisma.AuditLogUncheckedCreateInput {
    const context = RequestContextStore.get();
    const actor =
      'kind' in entry.actor
        ? {
            actorType: principalActorType(entry.actor),
            actorId: principalActorId(entry.actor),
            actorLabel: principalLabel(entry.actor),
          }
        : {
            actorType: entry.actor.type,
            actorId: entry.actor.id ?? null,
            actorLabel: entry.actor.label ?? null,
          };

    return {
      organizationId: entry.organizationId,
      action: entry.action,
      resourceType: entry.resourceType,
      resourceId: entry.resourceId ?? null,
      metadata: (entry.metadata ?? {}) as Prisma.InputJsonValue,
      ...actor,
      // Request metadata comes from the ambient context so callers cannot forget it, and
      // so a background job simply records nothing rather than inventing an IP.
      ipAddress: context?.ipAddress ?? null,
      userAgent: context?.userAgent?.slice(0, 512) ?? null,
      requestId: context?.requestId ?? null,
    };
  }
}

export { AuditAction };
