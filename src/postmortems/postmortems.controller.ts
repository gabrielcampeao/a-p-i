import {
  Body,
  Controller,
  Get,
  HttpCode,
  HttpStatus,
  Param,
  ParseUUIDPipe,
  Patch,
  Post,
  Query,
} from '@nestjs/common';
import {
  ApiBearerAuth,
  ApiOperation,
  ApiProperty,
  ApiPropertyOptional,
  ApiTags,
} from '@nestjs/swagger';
import { PostmortemStatus } from '@prisma/client';
import { Type } from 'class-transformer';
import {
  ArrayMaxSize,
  IsArray,
  IsEnum,
  IsISO8601,
  IsIn,
  IsOptional,
  IsString,
  IsUUID,
  MaxLength,
  MinLength,
  ValidateNested,
} from 'class-validator';
import { CursorPaginationQuery } from '../common/pagination/pagination.dto';
import {
  CurrentOrg,
  CurrentPrincipal,
  CurrentUser,
} from '../auth/decorators/current-principal.decorator';
import { RequirePermissions } from '../auth/decorators/require-permissions.decorator';
import type { Principal, UserPrincipal } from '../auth/principal';
import { Permission } from '../auth/rbac/permissions';
import { AuditAction } from '../audit/audit-actions';
import { AuditService } from '../audit/audit.service';
import { PostmortemsService } from './postmortems.service';

export class ActionItemDto {
  @ApiProperty({ example: 'Add a circuit breaker around the payments provider call' })
  @IsString()
  @MinLength(3)
  @MaxLength(500)
  description!: string;

  @ApiPropertyOptional({ description: 'Free text: a person, a team, or a ticket reference.' })
  @IsOptional()
  @IsString()
  @MaxLength(120)
  owner?: string;

  @ApiPropertyOptional({ example: '2026-04-01T00:00:00.000Z' })
  @IsOptional()
  @IsISO8601()
  dueAt?: string;

  @ApiPropertyOptional({ enum: ['open', 'in_progress', 'done'], default: 'open' })
  @IsOptional()
  @IsIn(['open', 'in_progress', 'done'])
  status?: 'open' | 'in_progress' | 'done';
}

export class CreatePostmortemDto {
  @ApiProperty()
  @IsUUID()
  incidentId!: string;

  @ApiProperty({ example: 'Checkout unavailable for 42 minutes' })
  @IsString()
  @MinLength(3)
  @MaxLength(200)
  title!: string;

  @ApiProperty()
  @IsString()
  @MinLength(10)
  @MaxLength(20_000)
  summary!: string;

  @ApiPropertyOptional()
  @IsOptional()
  @IsString()
  @MaxLength(20_000)
  impact?: string;

  @ApiPropertyOptional({ description: 'Required before the postmortem can be published.' })
  @IsOptional()
  @IsString()
  @MaxLength(20_000)
  rootCause?: string;

  @ApiPropertyOptional()
  @IsOptional()
  @IsString()
  @MaxLength(20_000)
  resolution?: string;

  @ApiPropertyOptional({ type: [ActionItemDto] })
  @IsOptional()
  @IsArray()
  @ArrayMaxSize(50)
  @ValidateNested({ each: true })
  @Type(() => ActionItemDto)
  actionItems?: ActionItemDto[];
}

export class UpdatePostmortemDto {
  @ApiPropertyOptional()
  @IsOptional()
  @IsString()
  @MinLength(3)
  @MaxLength(200)
  title?: string;

  @ApiPropertyOptional()
  @IsOptional()
  @IsString()
  @MinLength(10)
  @MaxLength(20_000)
  summary?: string;

  @ApiPropertyOptional()
  @IsOptional()
  @IsString()
  @MaxLength(20_000)
  impact?: string;

  @ApiPropertyOptional()
  @IsOptional()
  @IsString()
  @MaxLength(20_000)
  rootCause?: string;

  @ApiPropertyOptional()
  @IsOptional()
  @IsString()
  @MaxLength(20_000)
  resolution?: string;

  @ApiPropertyOptional({ type: [ActionItemDto] })
  @IsOptional()
  @IsArray()
  @ArrayMaxSize(50)
  @ValidateNested({ each: true })
  @Type(() => ActionItemDto)
  actionItems?: ActionItemDto[];
}

export class ListPostmortemsQueryDto extends CursorPaginationQuery {
  @ApiPropertyOptional({ enum: PostmortemStatus })
  @IsOptional()
  @IsEnum(PostmortemStatus)
  status?: PostmortemStatus;
}

@ApiTags('Postmortems')
@ApiBearerAuth()
@Controller({ path: 'postmortems', version: '1' })
export class PostmortemsController {
  constructor(
    private readonly postmortems: PostmortemsService,
    private readonly audit: AuditService,
  ) {}

  @Post()
  @HttpCode(HttpStatus.CREATED)
  @RequirePermissions(Permission.PostmortemWrite)
  @ApiOperation({
    summary: 'Start a postmortem for a resolved incident',
    description: 'One per incident. The incident must be RESOLVED or CLOSED.',
  })
  async create(
    @CurrentOrg() organizationId: string,
    @CurrentUser() user: UserPrincipal,
    @Body() dto: CreatePostmortemDto,
  ) {
    const postmortem = await this.postmortems.create(
      organizationId,
      dto.incidentId,
      user.userId,
      dto,
    );
    await this.audit.record({
      organizationId,
      action: AuditAction.PostmortemCreated,
      resourceType: 'postmortem',
      resourceId: postmortem.id,
      metadata: { incidentId: dto.incidentId },
      actor: user,
    });
    return postmortem;
  }

  @Get()
  @RequirePermissions(Permission.PostmortemRead)
  @ApiOperation({ summary: 'List postmortems' })
  list(@CurrentOrg() organizationId: string, @Query() query: ListPostmortemsQueryDto) {
    return this.postmortems.list({
      organizationId,
      status: query.status,
      cursor: query.cursor,
      limit: query.limit,
      order: query.order,
    });
  }

  @Get(':id')
  @RequirePermissions(Permission.PostmortemRead)
  @ApiOperation({ summary: 'Fetch a postmortem' })
  findOne(@CurrentOrg() organizationId: string, @Param('id', ParseUUIDPipe) id: string) {
    return this.postmortems.findById(organizationId, id);
  }

  @Patch(':id')
  @RequirePermissions(Permission.PostmortemWrite)
  @ApiOperation({
    summary: 'Edit a draft postmortem',
    description: 'Published postmortems are immutable and return 409.',
  })
  async update(
    @CurrentOrg() organizationId: string,
    @CurrentPrincipal() principal: Principal,
    @Param('id', ParseUUIDPipe) id: string,
    @Body() dto: UpdatePostmortemDto,
  ) {
    const postmortem = await this.postmortems.update(organizationId, id, dto);
    await this.audit.record({
      organizationId,
      action: AuditAction.PostmortemUpdated,
      resourceType: 'postmortem',
      resourceId: id,
      actor: principal,
    });
    return postmortem;
  }

  @Post(':id/publish')
  @HttpCode(HttpStatus.OK)
  @RequirePermissions(Permission.PostmortemPublish)
  @ApiOperation({
    summary: 'Publish a postmortem',
    description: 'Freezes the document and emits postmortem.published to subscribers.',
  })
  async publish(
    @CurrentOrg() organizationId: string,
    @CurrentPrincipal() principal: Principal,
    @Param('id', ParseUUIDPipe) id: string,
  ) {
    const postmortem = await this.postmortems.publish(organizationId, id);
    await this.audit.record({
      organizationId,
      action: AuditAction.PostmortemPublished,
      resourceType: 'postmortem',
      resourceId: id,
      actor: principal,
    });
    return postmortem;
  }

  @Post(':id/revert')
  @HttpCode(HttpStatus.OK)
  @RequirePermissions(Permission.PostmortemPublish)
  @ApiOperation({
    summary: 'Return a published postmortem to draft',
    description: 'Recorded in the audit trail, since it changes a document others have read.',
  })
  async revert(
    @CurrentOrg() organizationId: string,
    @CurrentPrincipal() principal: Principal,
    @Param('id', ParseUUIDPipe) id: string,
  ) {
    const postmortem = await this.postmortems.revertToDraft(organizationId, id);
    await this.audit.record({
      organizationId,
      action: AuditAction.PostmortemUpdated,
      resourceType: 'postmortem',
      resourceId: id,
      metadata: { revertedToDraft: true },
      actor: principal,
    });
    return postmortem;
  }
}
