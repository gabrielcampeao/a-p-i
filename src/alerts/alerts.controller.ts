import {
  Body,
  Controller,
  Get,
  HttpCode,
  HttpStatus,
  Param,
  ParseUUIDPipe,
  Post,
  Query,
} from '@nestjs/common';
import { ApiBearerAuth, ApiOkResponse, ApiOperation, ApiSecurity, ApiTags } from '@nestjs/swagger';
import { RateLimit } from '../common/rate-limit/rate-limit.guard';
import { Idempotent } from '../common/idempotency/idempotency.interceptor';
import { CurrentOrg, CurrentPrincipal } from '../auth/decorators/current-principal.decorator';
import { AllowApiKey } from '../auth/decorators/allow-api-key.decorator';
import { RequirePermissions } from '../auth/decorators/require-permissions.decorator';
import type { Principal } from '../auth/principal';
import { Permission } from '../auth/rbac/permissions';
import { AuditAction } from '../audit/audit-actions';
import { AuditService } from '../audit/audit.service';
import { AlertIngestResponse, IngestAlertDto, ListAlertsQueryDto } from './dto/alert.dto';
import { AlertsService } from './alerts.service';

@ApiTags('Alerts')
@ApiBearerAuth()
@ApiSecurity('api-key')
@Controller({ path: 'alerts', version: '1' })
export class AlertsController {
  constructor(
    private readonly alerts: AlertsService,
    private readonly audit: AuditService,
  ) {}

  @Post()
  @HttpCode(HttpStatus.ACCEPTED)
  @AllowApiKey()
  @Idempotent()
  @RateLimit('alertIngest')
  @RequirePermissions(Permission.AlertIngest)
  @ApiOperation({
    summary: 'Ingest an alert',
    description:
      'The machine-facing entry point, normally called with an API key holding the ' +
      'alerts:ingest scope. Deduplicated twice over: an externalId that has been seen ' +
      'before is a no-op, and an alert whose fingerprint matches an open incident joins ' +
      'that incident rather than opening another.',
  })
  @ApiOkResponse({ type: AlertIngestResponse })
  async ingest(
    @CurrentOrg() organizationId: string,
    @CurrentPrincipal() principal: Principal,
    @Body() dto: IngestAlertDto,
  ): Promise<AlertIngestResponse> {
    const result = await this.alerts.ingest(organizationId, principal, dto);

    // Only genuinely new conditions are audited. A SEV3 repeating every 30 seconds would
    // otherwise bury every other entry in the trail.
    if (result.outcome === 'created') {
      await this.audit.record({
        organizationId,
        action: AuditAction.AlertIngested,
        resourceType: 'alert',
        resourceId: result.alert.id,
        metadata: { source: dto.source, severity: dto.severity, incidentId: result.incidentId },
        actor: principal,
      });
    }

    return {
      alertId: result.alert.id,
      incidentId: result.incidentId,
      outcome: result.outcome,
    };
  }

  @Get()
  @AllowApiKey()
  @RequirePermissions(Permission.AlertRead)
  @ApiOperation({ summary: 'List ingested alerts' })
  list(@CurrentOrg() organizationId: string, @Query() query: ListAlertsQueryDto) {
    return this.alerts.list({
      organizationId,
      status: query.status,
      source: query.source,
      incidentId: query.incidentId,
      cursor: query.cursor,
      limit: query.limit,
      order: query.order,
    });
  }

  @Get(':id')
  @RequirePermissions(Permission.AlertRead)
  @ApiOperation({ summary: 'Fetch an alert' })
  findOne(@CurrentOrg() organizationId: string, @Param('id', ParseUUIDPipe) id: string) {
    return this.alerts.findById(organizationId, id);
  }
}
