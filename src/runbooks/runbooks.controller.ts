import {
  Body,
  Controller,
  Delete,
  Get,
  HttpCode,
  HttpStatus,
  Param,
  ParseIntPipe,
  ParseUUIDPipe,
  Patch,
  Post,
  Put,
  Query,
} from '@nestjs/common';
import {
  ApiBearerAuth,
  ApiOperation,
  ApiProperty,
  ApiPropertyOptional,
  ApiTags,
} from '@nestjs/swagger';
import { RunbookStatus } from '@prisma/client';
import { Type } from 'class-transformer';
import {
  ArrayMaxSize,
  ArrayMinSize,
  IsArray,
  IsEnum,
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
import { RunbooksService } from './runbooks.service';

export class RunbookStepDto {
  @ApiProperty({ example: 'Check the API health endpoint' })
  @IsString()
  @MinLength(1)
  @MaxLength(200)
  title!: string;

  @ApiPropertyOptional()
  @IsOptional()
  @IsString()
  @MaxLength(5_000)
  description?: string;

  @ApiPropertyOptional({
    example: 'curl -sf https://api.internal/health',
    description:
      'Reference text shown to the responder. SentinelOps never executes it - a platform ' +
      'that runs operator-supplied shell commands is a remote code execution feature.',
  })
  @IsOptional()
  @IsString()
  @MaxLength(2_000)
  command?: string;
}

export class CreateRunbookDto {
  @ApiProperty({ example: 'API Gateway failure' })
  @IsString()
  @MinLength(3)
  @MaxLength(160)
  name!: string;

  @ApiPropertyOptional()
  @IsOptional()
  @IsString()
  @MaxLength(2_000)
  description?: string;

  @ApiPropertyOptional()
  @IsOptional()
  @IsUUID()
  ownerTeamId?: string;

  @ApiProperty({ type: [RunbookStepDto] })
  @IsArray()
  @ArrayMinSize(1)
  @ArrayMaxSize(100)
  @ValidateNested({ each: true })
  @Type(() => RunbookStepDto)
  steps!: RunbookStepDto[];
}

export class UpdateRunbookDto {
  @ApiPropertyOptional()
  @IsOptional()
  @IsString()
  @MinLength(3)
  @MaxLength(160)
  name?: string;

  @ApiPropertyOptional({ nullable: true })
  @IsOptional()
  @IsString()
  @MaxLength(2_000)
  description?: string | null;

  @ApiPropertyOptional({ nullable: true })
  @IsOptional()
  @IsUUID()
  ownerTeamId?: string | null;
}

export class SaveRunbookStepsDto {
  @ApiProperty({ type: [RunbookStepDto] })
  @IsArray()
  @ArrayMinSize(1)
  @ArrayMaxSize(100)
  @ValidateNested({ each: true })
  @Type(() => RunbookStepDto)
  steps!: RunbookStepDto[];

  @ApiPropertyOptional({ example: 'Added rollback step after the March outage' })
  @IsOptional()
  @IsString()
  @MaxLength(1_000)
  changelog?: string;
}

export class ListRunbooksQueryDto extends CursorPaginationQuery {
  @ApiPropertyOptional({ enum: RunbookStatus })
  @IsOptional()
  @IsEnum(RunbookStatus)
  status?: RunbookStatus;
}

@ApiTags('Runbooks')
@ApiBearerAuth()
@Controller({ path: 'runbooks', version: '1' })
export class RunbooksController {
  constructor(
    private readonly runbooks: RunbooksService,
    private readonly audit: AuditService,
  ) {}

  @Post()
  @HttpCode(HttpStatus.CREATED)
  @RequirePermissions(Permission.RunbookWrite)
  @ApiOperation({ summary: 'Create a runbook with its first draft version' })
  async create(
    @CurrentOrg() organizationId: string,
    @CurrentPrincipal() principal: Principal,
    @Body() dto: CreateRunbookDto,
  ) {
    const runbook = await this.runbooks.create(organizationId, dto);
    await this.audit.record({
      organizationId,
      action: AuditAction.RunbookCreated,
      resourceType: 'runbook',
      resourceId: runbook.id,
      metadata: { name: runbook.name },
      actor: principal,
    });
    return runbook;
  }

  @Get()
  @RequirePermissions(Permission.RunbookRead)
  @ApiOperation({ summary: 'List runbooks with their recent versions' })
  list(@CurrentOrg() organizationId: string, @Query() query: ListRunbooksQueryDto) {
    return this.runbooks.list({
      organizationId,
      status: query.status,
      cursor: query.cursor,
      limit: query.limit,
      order: query.order,
    });
  }

  @Get(':id')
  @RequirePermissions(Permission.RunbookRead)
  @ApiOperation({ summary: 'Fetch a runbook' })
  findOne(@CurrentOrg() organizationId: string, @Param('id', ParseUUIDPipe) id: string) {
    return this.runbooks.findById(organizationId, id);
  }

  @Get(':id/current')
  @RequirePermissions(Permission.RunbookRead)
  @ApiOperation({
    summary: 'Fetch the version a responder should follow',
    description: 'The published version when there is one, otherwise the latest draft.',
  })
  current(@CurrentOrg() organizationId: string, @Param('id', ParseUUIDPipe) id: string) {
    return this.runbooks.getCurrentVersion(organizationId, id);
  }

  @Get(':id/versions/:version')
  @RequirePermissions(Permission.RunbookRead)
  @ApiOperation({
    summary: 'Fetch a specific version',
    description:
      'Published versions are immutable, so this is a stable reference for a postmortem.',
  })
  version(
    @CurrentOrg() organizationId: string,
    @Param('id', ParseUUIDPipe) id: string,
    @Param('version', ParseIntPipe) version: number,
  ) {
    return this.runbooks.getVersion(organizationId, id, version);
  }

  @Patch(':id')
  @RequirePermissions(Permission.RunbookWrite)
  @ApiOperation({ summary: 'Update runbook metadata', description: 'Does not touch step content.' })
  async update(
    @CurrentOrg() organizationId: string,
    @CurrentPrincipal() principal: Principal,
    @Param('id', ParseUUIDPipe) id: string,
    @Body() dto: UpdateRunbookDto,
  ) {
    const runbook = await this.runbooks.updateMetadata(organizationId, id, dto);
    await this.audit.record({
      organizationId,
      action: AuditAction.RunbookUpdated,
      resourceType: 'runbook',
      resourceId: id,
      actor: principal,
    });
    return runbook;
  }

  @Put(':id/steps')
  @RequirePermissions(Permission.RunbookWrite)
  @ApiOperation({
    summary: 'Save runbook steps',
    description:
      'Edits the current draft in place. If the newest version is published, a new draft ' +
      'version is opened instead - published versions are never modified.',
  })
  async saveSteps(
    @CurrentOrg() organizationId: string,
    @CurrentUser() user: UserPrincipal,
    @Param('id', ParseUUIDPipe) id: string,
    @Body() dto: SaveRunbookStepsDto,
  ) {
    const result = await this.runbooks.saveSteps(organizationId, id, {
      steps: dto.steps,
      changelog: dto.changelog,
      authorId: user.userId,
    });

    await this.audit.record({
      organizationId,
      action: AuditAction.RunbookUpdated,
      resourceType: 'runbook',
      resourceId: id,
      metadata: { version: result.version, newVersion: result.created },
      actor: user,
    });

    return result;
  }

  @Post(':id/versions/:version/publish')
  @HttpCode(HttpStatus.OK)
  @RequirePermissions(Permission.RunbookPublish)
  @ApiOperation({
    summary: 'Publish a draft version',
    description: 'Freezes the version. Publishing an already published version returns 409.',
  })
  async publish(
    @CurrentOrg() organizationId: string,
    @CurrentPrincipal() principal: Principal,
    @Param('id', ParseUUIDPipe) id: string,
    @Param('version', ParseIntPipe) version: number,
  ) {
    const runbook = await this.runbooks.publish(organizationId, id, version);
    await this.audit.record({
      organizationId,
      action: AuditAction.RunbookPublished,
      resourceType: 'runbook',
      resourceId: id,
      metadata: { version },
      actor: principal,
    });
    return runbook;
  }

  @Delete(':id')
  @RequirePermissions(Permission.RunbookWrite)
  @ApiOperation({
    summary: 'Archive a runbook',
    description: 'History is kept so past incidents still reference something real.',
  })
  archive(@CurrentOrg() organizationId: string, @Param('id', ParseUUIDPipe) id: string) {
    return this.runbooks.archive(organizationId, id);
  }
}
