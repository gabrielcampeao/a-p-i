import {
  Body,
  Controller,
  Delete,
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
import { IsOptional, IsString, IsUUID, Matches, MaxLength } from 'class-validator';
import { CursorPaginationQuery } from '../common/pagination/pagination.dto';
import { CurrentOrg, CurrentPrincipal } from '../auth/decorators/current-principal.decorator';
import { RequirePermissions } from '../auth/decorators/require-permissions.decorator';
import type { Principal } from '../auth/principal';
import { Permission } from '../auth/rbac/permissions';
import { AuditAction } from '../audit/audit-actions';
import { AuditService } from '../audit/audit.service';
import { TeamsService } from './teams.service';

export class CreateTeamDto {
  @ApiProperty({ example: 'platform' })
  @IsString()
  @Matches(/^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/, {
    message: 'key must be lowercase alphanumeric with internal hyphens',
  })
  key!: string;

  @ApiProperty({ example: 'Platform Engineering' })
  @IsString()
  @MaxLength(120)
  name!: string;

  @ApiPropertyOptional()
  @IsOptional()
  @IsString()
  @MaxLength(2000)
  description?: string;
}

export class UpdateTeamDto {
  @ApiPropertyOptional()
  @IsOptional()
  @IsString()
  @MaxLength(120)
  name?: string;

  @ApiPropertyOptional({ nullable: true })
  @IsOptional()
  @IsString()
  @MaxLength(2000)
  description?: string | null;
}

export class AddTeamMemberDto {
  @ApiProperty({ description: 'Must already be a member of the organization.' })
  @IsUUID()
  userId!: string;
}

@ApiTags('Teams')
@ApiBearerAuth()
@Controller({ path: 'teams', version: '1' })
export class TeamsController {
  constructor(
    private readonly teams: TeamsService,
    private readonly audit: AuditService,
  ) {}

  @Post()
  @HttpCode(HttpStatus.CREATED)
  @RequirePermissions(Permission.TeamWrite)
  @ApiOperation({ summary: 'Create a team' })
  async create(
    @CurrentOrg() organizationId: string,
    @CurrentPrincipal() principal: Principal,
    @Body() dto: CreateTeamDto,
  ) {
    const team = await this.teams.create(organizationId, dto);
    await this.audit.record({
      organizationId,
      action: AuditAction.TeamCreated,
      resourceType: 'team',
      resourceId: team.id,
      metadata: { key: team.key },
      actor: principal,
    });
    return team;
  }

  @Get()
  @RequirePermissions(Permission.TeamRead)
  @ApiOperation({ summary: 'List teams' })
  list(@CurrentOrg() organizationId: string, @Query() query: CursorPaginationQuery) {
    return this.teams.list({
      organizationId,
      cursor: query.cursor,
      limit: query.limit,
      order: query.order,
    });
  }

  @Get(':id')
  @RequirePermissions(Permission.TeamRead)
  @ApiOperation({ summary: 'Fetch a team with its members' })
  findOne(@CurrentOrg() organizationId: string, @Param('id', ParseUUIDPipe) id: string) {
    return this.teams.findById(organizationId, id);
  }

  @Patch(':id')
  @RequirePermissions(Permission.TeamWrite)
  @ApiOperation({ summary: 'Update a team' })
  async update(
    @CurrentOrg() organizationId: string,
    @CurrentPrincipal() principal: Principal,
    @Param('id', ParseUUIDPipe) id: string,
    @Body() dto: UpdateTeamDto,
  ) {
    const team = await this.teams.update(organizationId, id, dto);
    await this.audit.record({
      organizationId,
      action: AuditAction.TeamUpdated,
      resourceType: 'team',
      resourceId: id,
      actor: principal,
    });
    return team;
  }

  @Post(':id/members')
  @HttpCode(HttpStatus.NO_CONTENT)
  @RequirePermissions(Permission.TeamWrite)
  @ApiOperation({ summary: 'Add a member to a team', description: 'Idempotent.' })
  async addMember(
    @CurrentOrg() organizationId: string,
    @CurrentPrincipal() principal: Principal,
    @Param('id', ParseUUIDPipe) id: string,
    @Body() dto: AddTeamMemberDto,
  ): Promise<void> {
    await this.teams.addMember(organizationId, id, dto.userId);
    await this.audit.record({
      organizationId,
      action: AuditAction.TeamMemberAdded,
      resourceType: 'team',
      resourceId: id,
      metadata: { userId: dto.userId },
      actor: principal,
    });
  }

  @Delete(':id/members/:userId')
  @HttpCode(HttpStatus.NO_CONTENT)
  @RequirePermissions(Permission.TeamWrite)
  @ApiOperation({ summary: 'Remove a member from a team' })
  async removeMember(
    @CurrentOrg() organizationId: string,
    @CurrentPrincipal() principal: Principal,
    @Param('id', ParseUUIDPipe) id: string,
    @Param('userId', ParseUUIDPipe) userId: string,
  ): Promise<void> {
    await this.teams.removeMember(organizationId, id, userId);
    await this.audit.record({
      organizationId,
      action: AuditAction.TeamMemberRemoved,
      resourceType: 'team',
      resourceId: id,
      metadata: { userId },
      actor: principal,
    });
  }

  @Delete(':id')
  @HttpCode(HttpStatus.NO_CONTENT)
  @RequirePermissions(Permission.TeamWrite)
  @ApiOperation({ summary: 'Delete a team' })
  delete(
    @CurrentOrg() organizationId: string,
    @Param('id', ParseUUIDPipe) id: string,
  ): Promise<void> {
    return this.teams.delete(organizationId, id);
  }
}
