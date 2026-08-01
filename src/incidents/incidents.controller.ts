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
  ApiConflictResponse,
  ApiHeader,
  ApiOperation,
  ApiSecurity,
  ApiTags,
  ApiUnprocessableEntityResponse,
} from '@nestjs/swagger';
import { CursorPaginationQuery } from '../common/pagination/pagination.dto';
import { Idempotent } from '../common/idempotency/idempotency.interceptor';
import { CurrentOrg, CurrentPrincipal } from '../auth/decorators/current-principal.decorator';
import { AllowApiKey } from '../auth/decorators/allow-api-key.decorator';
import { RequirePermissions } from '../auth/decorators/require-permissions.decorator';
import type { Principal } from '../auth/principal';
import { Permission } from '../auth/rbac/permissions';
import { AuditAction } from '../audit/audit-actions';
import { AuditService } from '../audit/audit.service';
import {
  AddNoteDto,
  AddResponderDto,
  CreateIncidentDto,
  ListIncidentsQueryDto,
  ResolveIncidentDto,
  UpdateIncidentDto,
} from './dto/incident.dto';
import { IncidentsService } from './incidents.service';

@ApiTags('Incidents')
@ApiBearerAuth()
@ApiSecurity('api-key')
@Controller({ path: 'incidents', version: '1' })
export class IncidentsController {
  constructor(
    private readonly incidents: IncidentsService,
    private readonly audit: AuditService,
  ) {}

  @Post()
  @HttpCode(HttpStatus.CREATED)
  @AllowApiKey()
  @Idempotent()
  @RequirePermissions(Permission.IncidentWrite)
  @ApiHeader({
    name: 'Idempotency-Key',
    required: false,
    description:
      'Optional but strongly recommended. Repeating a request with the same key returns ' +
      'the original incident instead of opening a second one. 16-128 characters; a UUID ' +
      'is a good choice.',
  })
  @ApiOperation({ summary: 'Open an incident' })
  @ApiConflictResponse({ description: 'IDEMPOTENCY_IN_PROGRESS' })
  async create(
    @CurrentOrg() organizationId: string,
    @CurrentPrincipal() principal: Principal,
    @Body() dto: CreateIncidentDto,
  ) {
    const incident = await this.incidents.create(organizationId, principal, dto);
    await this.audit.record({
      organizationId,
      action: AuditAction.IncidentCreated,
      resourceType: 'incident',
      resourceId: incident.id,
      metadata: { number: incident.number, severity: incident.severity },
      actor: principal,
    });
    return incident;
  }

  @Get()
  @AllowApiKey()
  @RequirePermissions(Permission.IncidentRead)
  @ApiOperation({
    summary: 'List incidents',
    description:
      'Cursor paginated over (createdAt, id). Offset pagination is deliberately not ' +
      'offered here: incident feeds are high volume and shift constantly under the reader.',
  })
  list(@CurrentOrg() organizationId: string, @Query() query: ListIncidentsQueryDto) {
    return this.incidents.list({
      organizationId,
      status: query.status,
      severity: query.severity,
      serviceId: query.serviceId,
      assigneeId: query.assigneeId,
      activeOnly: query.activeOnly,
      cursor: query.cursor,
      limit: query.limit,
      order: query.order,
    });
  }

  @Get(':id')
  @AllowApiKey()
  @RequirePermissions(Permission.IncidentRead)
  @ApiOperation({
    summary: 'Fetch an incident',
    description:
      'An id belonging to another organization returns 404, not 403 - a 403 would confirm ' +
      'that the id exists.',
  })
  findOne(@CurrentOrg() organizationId: string, @Param('id', ParseUUIDPipe) id: string) {
    return this.incidents.findById(organizationId, id);
  }

  @Get(':id/timeline')
  @RequirePermissions(Permission.IncidentRead)
  @ApiOperation({ summary: 'Read the incident timeline' })
  timeline(
    @CurrentOrg() organizationId: string,
    @Param('id', ParseUUIDPipe) id: string,
    @Query() query: CursorPaginationQuery,
  ) {
    return this.incidents.timeline(organizationId, id, {
      cursor: query.cursor,
      limit: query.limit,
      order: query.order,
    });
  }

  @Patch(':id')
  @AllowApiKey()
  @RequirePermissions(Permission.IncidentWrite)
  @ApiOperation({
    summary: 'Update an incident',
    description:
      'Status changes must follow the lifecycle state machine. Supply expectedVersion to ' +
      'make the write conditional on nobody else having changed the incident.',
  })
  @ApiUnprocessableEntityResponse({ description: 'INCIDENT_INVALID_TRANSITION' })
  @ApiConflictResponse({ description: 'CONCURRENT_MODIFICATION' })
  async update(
    @CurrentOrg() organizationId: string,
    @CurrentPrincipal() principal: Principal,
    @Param('id', ParseUUIDPipe) id: string,
    @Body() dto: UpdateIncidentDto,
  ) {
    const incident = await this.incidents.update(organizationId, id, principal, dto);
    await this.audit.record({
      organizationId,
      action: AuditAction.IncidentUpdated,
      resourceType: 'incident',
      resourceId: id,
      metadata: { fields: Object.keys(dto), status: incident.status },
      actor: principal,
    });
    return incident;
  }

  @Post(':id/acknowledge')
  @HttpCode(HttpStatus.OK)
  @AllowApiKey()
  @RequirePermissions(Permission.IncidentAcknowledge)
  @ApiOperation({
    summary: 'Acknowledge an incident',
    description:
      'Stops the escalation ladder and records who picked it up. Acknowledging an already ' +
      'acknowledged incident returns 409 rather than silently succeeding.',
  })
  @ApiConflictResponse({ description: 'INCIDENT_ALREADY_ACKNOWLEDGED' })
  async acknowledge(
    @CurrentOrg() organizationId: string,
    @CurrentPrincipal() principal: Principal,
    @Param('id', ParseUUIDPipe) id: string,
  ) {
    const incident = await this.incidents.acknowledge(organizationId, id, principal);
    await this.audit.record({
      organizationId,
      action: AuditAction.IncidentAcknowledged,
      resourceType: 'incident',
      resourceId: id,
      actor: principal,
    });
    return incident;
  }

  @Post(':id/resolve')
  @HttpCode(HttpStatus.OK)
  @AllowApiKey()
  @RequirePermissions(Permission.IncidentResolve)
  @ApiOperation({ summary: 'Resolve an incident' })
  async resolve(
    @CurrentOrg() organizationId: string,
    @CurrentPrincipal() principal: Principal,
    @Param('id', ParseUUIDPipe) id: string,
    @Body() dto: ResolveIncidentDto,
  ) {
    const incident = await this.incidents.resolve(
      organizationId,
      id,
      principal,
      dto.expectedVersion,
    );
    await this.audit.record({
      organizationId,
      action: AuditAction.IncidentResolved,
      resourceType: 'incident',
      resourceId: id,
      actor: principal,
    });
    return incident;
  }

  @Post(':id/close')
  @HttpCode(HttpStatus.OK)
  @RequirePermissions(Permission.IncidentResolve)
  @ApiOperation({
    summary: 'Close a resolved incident',
    description: 'Only reachable from RESOLVED. Closing is final.',
  })
  async close(
    @CurrentOrg() organizationId: string,
    @CurrentPrincipal() principal: Principal,
    @Param('id', ParseUUIDPipe) id: string,
    @Body() dto: ResolveIncidentDto,
  ) {
    const incident = await this.incidents.close(organizationId, id, principal, dto.expectedVersion);
    await this.audit.record({
      organizationId,
      action: AuditAction.IncidentClosed,
      resourceType: 'incident',
      resourceId: id,
      actor: principal,
    });
    return incident;
  }

  @Post(':id/notes')
  @HttpCode(HttpStatus.NO_CONTENT)
  @RequirePermissions(Permission.IncidentWrite)
  @ApiOperation({ summary: 'Append a note to the timeline' })
  addNote(
    @CurrentOrg() organizationId: string,
    @CurrentPrincipal() principal: Principal,
    @Param('id', ParseUUIDPipe) id: string,
    @Body() dto: AddNoteDto,
  ): Promise<void> {
    return this.incidents.addNote(organizationId, id, principal, dto.message);
  }

  @Post(':id/responders')
  @HttpCode(HttpStatus.NO_CONTENT)
  @RequirePermissions(Permission.IncidentWrite)
  @ApiOperation({ summary: 'Add a responder', description: 'Idempotent.' })
  addResponder(
    @CurrentOrg() organizationId: string,
    @CurrentPrincipal() principal: Principal,
    @Param('id', ParseUUIDPipe) id: string,
    @Body() dto: AddResponderDto,
  ): Promise<void> {
    return this.incidents.addResponder(organizationId, id, principal, dto.userId);
  }
}
