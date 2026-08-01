import { Controller, Get, Query } from '@nestjs/common';
import { ApiBearerAuth, ApiOperation, ApiTags } from '@nestjs/swagger';
import { Type } from 'class-transformer';
import { IsDate, IsOptional, IsString, MaxLength } from 'class-validator';
import { ApiPropertyOptional } from '@nestjs/swagger';
import { CursorPaginationQuery } from '../common/pagination/pagination.dto';
import { CurrentOrg } from '../auth/decorators/current-principal.decorator';
import { RequirePermissions } from '../auth/decorators/require-permissions.decorator';
import { Permission } from '../auth/rbac/permissions';
import { AuditService } from './audit.service';

export class AuditLogQuery extends CursorPaginationQuery {
  @ApiPropertyOptional({ example: 'incident.resolved', description: 'Exact action to match.' })
  @IsOptional()
  @IsString()
  @MaxLength(64)
  action?: string;

  @ApiPropertyOptional({ description: 'Filter to a single actor.' })
  @IsOptional()
  @IsString()
  @MaxLength(64)
  actorId?: string;

  @ApiPropertyOptional({ example: 'incident' })
  @IsOptional()
  @IsString()
  @MaxLength(64)
  resourceType?: string;

  @ApiPropertyOptional({ description: 'Inclusive lower bound on createdAt (ISO 8601).' })
  @IsOptional()
  @Type(() => Date)
  @IsDate()
  from?: Date;

  @ApiPropertyOptional({ description: 'Inclusive upper bound on createdAt (ISO 8601).' })
  @IsOptional()
  @Type(() => Date)
  @IsDate()
  to?: Date;
}

@ApiTags('Audit')
@ApiBearerAuth()
@Controller({ path: 'audit-logs', version: '1' })
export class AuditController {
  constructor(private readonly audit: AuditService) {}

  @Get()
  @RequirePermissions(Permission.AuditRead)
  @ApiOperation({
    summary: 'Read the organization audit trail',
    description:
      'Cursor paginated, newest first. The trail is append-only: there is deliberately no ' +
      'endpoint to modify or delete entries, and the database rejects both.',
  })
  list(@CurrentOrg() organizationId: string, @Query() query: AuditLogQuery) {
    return this.audit.query({
      organizationId,
      action: query.action,
      actorId: query.actorId,
      resourceType: query.resourceType,
      from: query.from,
      to: query.to,
      cursor: query.cursor,
      limit: query.limit,
      order: query.order,
    });
  }
}
