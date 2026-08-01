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
import { ApiBearerAuth, ApiOperation, ApiTags } from '@nestjs/swagger';
import { CurrentOrg, CurrentPrincipal } from '../auth/decorators/current-principal.decorator';
import { AllowApiKey } from '../auth/decorators/allow-api-key.decorator';
import { RequirePermissions } from '../auth/decorators/require-permissions.decorator';
import type { Principal } from '../auth/principal';
import { Permission } from '../auth/rbac/permissions';
import { AuditAction } from '../audit/audit-actions';
import { AuditService } from '../audit/audit.service';
import { CreateServiceDto, ListServicesQueryDto, UpdateServiceDto } from './dto/service.dto';
import { ServicesService } from './services.service';

@ApiTags('Services')
@ApiBearerAuth()
@Controller({ path: 'services', version: '1' })
export class ServicesController {
  constructor(
    private readonly services: ServicesService,
    private readonly audit: AuditService,
  ) {}

  @Post()
  @HttpCode(HttpStatus.CREATED)
  @RequirePermissions(Permission.ServiceWrite)
  @ApiOperation({ summary: 'Register a service in the catalogue' })
  async create(
    @CurrentOrg() organizationId: string,
    @CurrentPrincipal() principal: Principal,
    @Body() dto: CreateServiceDto,
  ) {
    const service = await this.services.create(organizationId, dto);
    await this.audit.record({
      organizationId,
      action: AuditAction.ServiceCreated,
      resourceType: 'service',
      resourceId: service.id,
      metadata: { key: service.key, tier: service.tier },
      actor: principal,
    });
    return service;
  }

  @Get()
  @AllowApiKey()
  @RequirePermissions(Permission.ServiceRead)
  @ApiOperation({ summary: 'List services', description: 'Cursor paginated, newest first.' })
  list(@CurrentOrg() organizationId: string, @Query() query: ListServicesQueryDto) {
    return this.services.list({
      organizationId,
      status: query.status,
      tier: query.tier,
      includeArchived: query.includeArchived,
      cursor: query.cursor,
      limit: query.limit,
      order: query.order,
    });
  }

  @Get(':id')
  @AllowApiKey()
  @RequirePermissions(Permission.ServiceRead)
  @ApiOperation({
    summary: 'Fetch a service',
    description: 'Returns 404 for ids belonging to another organization, never 403.',
  })
  findOne(@CurrentOrg() organizationId: string, @Param('id', ParseUUIDPipe) id: string) {
    return this.services.findById(organizationId, id);
  }

  @Patch(':id')
  @RequirePermissions(Permission.ServiceWrite)
  @ApiOperation({ summary: 'Update a service' })
  async update(
    @CurrentOrg() organizationId: string,
    @CurrentPrincipal() principal: Principal,
    @Param('id', ParseUUIDPipe) id: string,
    @Body() dto: UpdateServiceDto,
  ) {
    const service = await this.services.update(organizationId, id, dto);
    await this.audit.record({
      organizationId,
      action: AuditAction.ServiceUpdated,
      resourceType: 'service',
      resourceId: id,
      metadata: { fields: Object.keys(dto) },
      actor: principal,
    });
    return service;
  }

  @Delete(':id')
  @RequirePermissions(Permission.ServiceWrite)
  @ApiOperation({
    summary: 'Archive a service',
    description:
      'Services are archived rather than deleted so that historical incidents keep ' +
      'pointing at something real.',
  })
  async archive(
    @CurrentOrg() organizationId: string,
    @CurrentPrincipal() principal: Principal,
    @Param('id', ParseUUIDPipe) id: string,
  ) {
    const service = await this.services.archive(organizationId, id);
    await this.audit.record({
      organizationId,
      action: AuditAction.ServiceArchived,
      resourceType: 'service',
      resourceId: id,
      actor: principal,
    });
    return service;
  }
}
