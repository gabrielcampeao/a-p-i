import {
  Controller,
  Delete,
  Get,
  HttpCode,
  HttpStatus,
  Param,
  ParseUUIDPipe,
  Post,
  Query,
} from '@nestjs/common';
import { ApiBearerAuth, ApiOperation, ApiPropertyOptional, ApiTags } from '@nestjs/swagger';
import { FailedJobStatus } from '@prisma/client';
import { IsEnum, IsOptional, IsString, MaxLength } from 'class-validator';
import { CursorPaginationQuery } from '../common/pagination/pagination.dto';
import { CurrentOrg, CurrentUser } from '../auth/decorators/current-principal.decorator';
import { RequirePermissions } from '../auth/decorators/require-permissions.decorator';
import type { UserPrincipal } from '../auth/principal';
import { Permission } from '../auth/rbac/permissions';
import { AuditAction } from '../audit/audit-actions';
import { AuditService } from '../audit/audit.service';
import { DeadLetterService } from './dead-letter.service';
import { QueueService } from './queue.service';

export class ListFailedJobsQueryDto extends CursorPaginationQuery {
  @ApiPropertyOptional({ enum: FailedJobStatus })
  @IsOptional()
  @IsEnum(FailedJobStatus)
  status?: FailedJobStatus;

  @ApiPropertyOptional({ example: 'webhook-delivery' })
  @IsOptional()
  @IsString()
  @MaxLength(64)
  queue?: string;
}

/**
 * Operational surface for the queue system.
 *
 * Deliberately tenant-scoped: an ADMIN sees the jobs that belong to their organization
 * and nothing else. Platform-level jobs - the outbox relay, maintenance sweeps - carry no
 * organization id and are therefore invisible here; they belong on the operator's
 * dashboard, not in a customer-facing API.
 */
@ApiTags('Jobs')
@ApiBearerAuth()
@Controller({ path: 'jobs', version: '1' })
export class JobsController {
  constructor(
    private readonly deadLetters: DeadLetterService,
    private readonly queues: QueueService,
    private readonly audit: AuditService,
  ) {}

  @Get('failed')
  @RequirePermissions(Permission.JobRead)
  @ApiOperation({
    summary: 'List jobs that exhausted their retries',
    description:
      'Payloads are stored redacted, so inspecting the dead-letter queue never exposes ' +
      'credentials that happened to ride along on a job.',
  })
  list(@CurrentOrg() organizationId: string, @Query() query: ListFailedJobsQueryDto) {
    return this.deadLetters.list({
      organizationId,
      status: query.status,
      queue: query.queue,
      cursor: query.cursor,
      limit: query.limit,
      order: query.order,
    });
  }

  @Get('failed/:id')
  @RequirePermissions(Permission.JobRead)
  @ApiOperation({ summary: 'Inspect one failed job, including its error and stack trace' })
  findOne(@CurrentOrg() organizationId: string, @Param('id', ParseUUIDPipe) id: string) {
    return this.deadLetters.findById(organizationId, id);
  }

  @Post('failed/:id/retry')
  @HttpCode(HttpStatus.ACCEPTED)
  @RequirePermissions(Permission.JobRetry)
  @ApiOperation({
    summary: 'Re-enqueue a failed job',
    description: 'Enqueued with a fresh job id, so the original record is kept for the trail.',
  })
  async retry(
    @CurrentOrg() organizationId: string,
    @CurrentUser() user: UserPrincipal,
    @Param('id', ParseUUIDPipe) id: string,
  ) {
    await this.deadLetters.retry(organizationId, id, user.userId);
    await this.audit.record({
      organizationId,
      action: AuditAction.FailedJobRetried,
      resourceType: 'failed_job',
      resourceId: id,
      actor: user,
    });
    return { status: 'queued' };
  }

  @Delete('failed/:id')
  @HttpCode(HttpStatus.NO_CONTENT)
  @RequirePermissions(Permission.JobRetry)
  @ApiOperation({
    summary: 'Discard a failed job',
    description: 'Marks it as deliberately abandoned. The record itself is kept.',
  })
  async discard(
    @CurrentOrg() organizationId: string,
    @CurrentUser() user: UserPrincipal,
    @Param('id', ParseUUIDPipe) id: string,
  ): Promise<void> {
    await this.deadLetters.discard(organizationId, id);
    await this.audit.record({
      organizationId,
      action: AuditAction.FailedJobDiscarded,
      resourceType: 'failed_job',
      resourceId: id,
      actor: user,
    });
  }

  @Get('queues')
  @RequirePermissions(Permission.JobRead)
  @ApiOperation({
    summary: 'Queue depth by state',
    description: 'The same numbers exposed as sentinelops_queue_depth on /metrics.',
  })
  async queueDepth() {
    await this.queues.refreshDepthMetrics();
    const counts = await Promise.all(
      ['escalation', 'notifications', 'webhook-delivery', 'outbox-relay', 'maintenance'].map(
        async (name) => ({
          queue: name,
          counts: await this.queues
            .queue(name as never)
            .getJobCounts('waiting', 'active', 'delayed', 'failed'),
        }),
      ),
    );
    return counts;
  }
}
