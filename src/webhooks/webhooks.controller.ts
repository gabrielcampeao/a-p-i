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
import { WebhookStatus } from '@prisma/client';
import {
  ArrayMaxSize,
  ArrayMinSize,
  IsArray,
  IsEnum,
  IsIn,
  IsOptional,
  IsString,
  IsUrl,
  MaxLength,
} from 'class-validator';
import { CursorPaginationQuery } from '../common/pagination/pagination.dto';
import { ALL_DOMAIN_EVENTS } from '../common/events/domain-events';
import { CurrentOrg, CurrentPrincipal } from '../auth/decorators/current-principal.decorator';
import { RequirePermissions } from '../auth/decorators/require-permissions.decorator';
import type { Principal } from '../auth/principal';
import { Permission } from '../auth/rbac/permissions';
import { AuditAction } from '../audit/audit-actions';
import { AuditService } from '../audit/audit.service';
import { QueueService } from '../jobs/queue.service';
import { AppConfigService } from '../config/app-config.service';
import { deliveryJob, WebhookDispatcher } from './webhook-dispatcher.service';
import { WebhooksService } from './webhooks.service';

export class CreateWebhookDto {
  @ApiProperty({ example: 'https://hooks.example.com/sentinelops' })
  @IsUrl({ require_protocol: true, protocols: ['http', 'https'] })
  @MaxLength(2000)
  url!: string;

  @ApiPropertyOptional()
  @IsOptional()
  @IsString()
  @MaxLength(500)
  description?: string;

  @ApiProperty({ isArray: true, enum: ALL_DOMAIN_EVENTS })
  @IsArray()
  @ArrayMinSize(1)
  @ArrayMaxSize(20)
  @IsIn(ALL_DOMAIN_EVENTS, { each: true })
  events!: string[];
}

export class UpdateWebhookDto {
  @ApiPropertyOptional()
  @IsOptional()
  @IsUrl({ require_protocol: true, protocols: ['http', 'https'] })
  @MaxLength(2000)
  url?: string;

  @ApiPropertyOptional({ nullable: true })
  @IsOptional()
  @IsString()
  @MaxLength(500)
  description?: string | null;

  @ApiPropertyOptional({ isArray: true, enum: ALL_DOMAIN_EVENTS })
  @IsOptional()
  @IsArray()
  @ArrayMinSize(1)
  @ArrayMaxSize(20)
  @IsIn(ALL_DOMAIN_EVENTS, { each: true })
  events?: string[];

  @ApiPropertyOptional({ enum: WebhookStatus })
  @IsOptional()
  @IsEnum(WebhookStatus)
  status?: WebhookStatus;
}

@ApiTags('Webhooks')
@ApiBearerAuth()
@Controller({ path: 'webhooks', version: '1' })
export class WebhooksController {
  constructor(
    private readonly webhooks: WebhooksService,
    private readonly dispatcher: WebhookDispatcher,
    private readonly queues: QueueService,
    private readonly audit: AuditService,
    private readonly config: AppConfigService,
  ) {}

  @Post()
  @HttpCode(HttpStatus.CREATED)
  @RequirePermissions(Permission.WebhookWrite)
  @ApiOperation({
    summary: 'Register a webhook endpoint',
    description:
      'The response contains the signing secret. It is shown once and encrypted at rest; ' +
      'no later response, including GET, will ever return it. URLs resolving to private ' +
      'or link-local addresses are rejected.',
  })
  async create(
    @CurrentOrg() organizationId: string,
    @CurrentPrincipal() principal: Principal,
    @Body() dto: CreateWebhookDto,
  ) {
    const webhook = await this.webhooks.create(organizationId, dto);
    await this.audit.record({
      organizationId,
      action: AuditAction.WebhookCreated,
      resourceType: 'webhook',
      resourceId: webhook.id,
      // The URL is recorded; the secret deliberately is not.
      metadata: { url: webhook.url, events: webhook.events },
      actor: principal,
    });
    return webhook;
  }

  @Get()
  @RequirePermissions(Permission.WebhookRead)
  @ApiOperation({ summary: 'List webhook endpoints' })
  list(@CurrentOrg() organizationId: string, @Query() query: CursorPaginationQuery) {
    return this.webhooks.list({
      organizationId,
      cursor: query.cursor,
      limit: query.limit,
      order: query.order,
    });
  }

  @Get(':id')
  @RequirePermissions(Permission.WebhookRead)
  @ApiOperation({ summary: 'Fetch a webhook endpoint' })
  findOne(@CurrentOrg() organizationId: string, @Param('id', ParseUUIDPipe) id: string) {
    return this.webhooks.findById(organizationId, id);
  }

  @Get(':id/deliveries')
  @RequirePermissions(Permission.WebhookRead)
  @ApiOperation({
    summary: 'Inspect delivery attempts',
    description: 'Shows status, attempt count and the response code for each event.',
  })
  deliveries(
    @CurrentOrg() organizationId: string,
    @Param('id', ParseUUIDPipe) id: string,
    @Query() query: CursorPaginationQuery,
  ) {
    return this.webhooks.listDeliveries({
      organizationId,
      webhookId: id,
      cursor: query.cursor,
      limit: query.limit,
      order: query.order,
    });
  }

  @Patch(':id')
  @RequirePermissions(Permission.WebhookWrite)
  @ApiOperation({ summary: 'Update a webhook endpoint' })
  async update(
    @CurrentOrg() organizationId: string,
    @CurrentPrincipal() principal: Principal,
    @Param('id', ParseUUIDPipe) id: string,
    @Body() dto: UpdateWebhookDto,
  ) {
    const webhook = await this.webhooks.update(organizationId, id, dto);
    await this.audit.record({
      organizationId,
      action: AuditAction.WebhookUpdated,
      resourceType: 'webhook',
      resourceId: id,
      metadata: { fields: Object.keys(dto) },
      actor: principal,
    });
    return webhook;
  }

  @Post(':id/rotate-secret')
  @HttpCode(HttpStatus.OK)
  @RequirePermissions(Permission.WebhookWrite)
  @ApiOperation({
    summary: 'Rotate the signing secret',
    description: 'The previous secret stops being accepted immediately.',
  })
  async rotateSecret(
    @CurrentOrg() organizationId: string,
    @CurrentPrincipal() principal: Principal,
    @Param('id', ParseUUIDPipe) id: string,
  ) {
    const result = await this.webhooks.rotateSecret(organizationId, id);
    await this.audit.record({
      organizationId,
      action: AuditAction.WebhookSecretRotated,
      resourceType: 'webhook',
      resourceId: id,
      actor: principal,
    });
    return result;
  }

  @Post(':id/test')
  @HttpCode(HttpStatus.ACCEPTED)
  @RequirePermissions(Permission.WebhookWrite)
  @ApiOperation({
    summary: 'Queue a test delivery',
    description: 'Sends a signed sample payload so an integration can be verified end to end.',
  })
  async test(@CurrentOrg() organizationId: string, @Param('id', ParseUUIDPipe) id: string) {
    const delivery = await this.dispatcher.sendTestEvent(organizationId, id);
    const deliveryId = delivery.deliveryId;
    await this.queues.enqueue(
      ...deliveryJob({ id: deliveryId, organizationId }, this.config.webhookMaxAttempts),
    );
    return { deliveryId, status: 'queued' };
  }

  @Delete(':id')
  @HttpCode(HttpStatus.NO_CONTENT)
  @RequirePermissions(Permission.WebhookWrite)
  @ApiOperation({ summary: 'Delete a webhook endpoint' })
  async delete(
    @CurrentOrg() organizationId: string,
    @CurrentPrincipal() principal: Principal,
    @Param('id', ParseUUIDPipe) id: string,
  ): Promise<void> {
    await this.webhooks.delete(organizationId, id);
    await this.audit.record({
      organizationId,
      action: AuditAction.WebhookDeleted,
      resourceType: 'webhook',
      resourceId: id,
      actor: principal,
    });
  }
}
