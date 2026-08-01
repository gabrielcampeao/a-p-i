import {
  Body,
  Controller,
  Delete,
  Get,
  HttpCode,
  HttpStatus,
  Param,
  ParseUUIDPipe,
  Post,
  Put,
  Query,
} from '@nestjs/common';
import { ApiBearerAuth, ApiOperation, ApiTags } from '@nestjs/swagger';
import { CursorPaginationQuery } from '../common/pagination/pagination.dto';
import { CurrentOrg, CurrentPrincipal } from '../auth/decorators/current-principal.decorator';
import { RequirePermissions } from '../auth/decorators/require-permissions.decorator';
import type { Principal } from '../auth/principal';
import { Permission } from '../auth/rbac/permissions';
import { AuditAction } from '../audit/audit-actions';
import { AuditService } from '../audit/audit.service';
import { EscalationPolicyDto } from './dto/escalation-policy.dto';
import { EscalationPoliciesService } from './escalation-policies.service';

@ApiTags('Escalation policies')
@ApiBearerAuth()
@Controller({ path: 'escalation-policies', version: '1' })
export class EscalationPoliciesController {
  constructor(
    private readonly policies: EscalationPoliciesService,
    private readonly audit: AuditService,
  ) {}

  @Post()
  @HttpCode(HttpStatus.CREATED)
  @RequirePermissions(Permission.EscalationWrite)
  @ApiOperation({
    summary: 'Create an escalation policy',
    description:
      'Levels are stored in the order given. Every referenced team and user must belong ' +
      'to the calling organization.',
  })
  async create(
    @CurrentOrg() organizationId: string,
    @CurrentPrincipal() principal: Principal,
    @Body() dto: EscalationPolicyDto,
  ) {
    const policy = await this.policies.create(organizationId, dto);
    await this.audit.record({
      organizationId,
      action: AuditAction.EscalationPolicyCreated,
      resourceType: 'escalation_policy',
      resourceId: policy.id,
      metadata: { name: policy.name, levels: policy.levels.length },
      actor: principal,
    });
    return policy;
  }

  @Get()
  @RequirePermissions(Permission.EscalationRead)
  @ApiOperation({ summary: 'List escalation policies with their levels and targets' })
  list(@CurrentOrg() organizationId: string, @Query() query: CursorPaginationQuery) {
    return this.policies.list({
      organizationId,
      cursor: query.cursor,
      limit: query.limit,
      order: query.order,
    });
  }

  @Get(':id')
  @RequirePermissions(Permission.EscalationRead)
  @ApiOperation({ summary: 'Fetch an escalation policy' })
  findOne(@CurrentOrg() organizationId: string, @Param('id', ParseUUIDPipe) id: string) {
    return this.policies.findById(organizationId, id);
  }

  @Put(':id')
  @RequirePermissions(Permission.EscalationWrite)
  @ApiOperation({
    summary: 'Replace an escalation policy',
    description:
      'PUT rather than PATCH: the ladder is replaced as a unit so that a policy is never ' +
      'briefly missing a level while it is being edited.',
  })
  async update(
    @CurrentOrg() organizationId: string,
    @CurrentPrincipal() principal: Principal,
    @Param('id', ParseUUIDPipe) id: string,
    @Body() dto: EscalationPolicyDto,
  ) {
    const policy = await this.policies.update(organizationId, id, dto);
    await this.audit.record({
      organizationId,
      action: AuditAction.EscalationPolicyUpdated,
      resourceType: 'escalation_policy',
      resourceId: id,
      metadata: { levels: policy.levels.length },
      actor: principal,
    });
    return policy;
  }

  @Delete(':id')
  @HttpCode(HttpStatus.NO_CONTENT)
  @RequirePermissions(Permission.EscalationWrite)
  @ApiOperation({ summary: 'Delete an escalation policy' })
  async delete(
    @CurrentOrg() organizationId: string,
    @CurrentPrincipal() principal: Principal,
    @Param('id', ParseUUIDPipe) id: string,
  ): Promise<void> {
    await this.policies.delete(organizationId, id);
    await this.audit.record({
      organizationId,
      action: AuditAction.EscalationPolicyDeleted,
      resourceType: 'escalation_policy',
      resourceId: id,
      actor: principal,
    });
  }
}
