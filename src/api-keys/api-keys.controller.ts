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
} from '@nestjs/common';
import {
  ApiBearerAuth,
  ApiOperation,
  ApiProperty,
  ApiPropertyOptional,
  ApiTags,
} from '@nestjs/swagger';
import { Type } from 'class-transformer';
import {
  ArrayMaxSize,
  ArrayMinSize,
  IsArray,
  IsDate,
  IsIn,
  IsOptional,
  IsString,
  MaxLength,
  MinDate,
} from 'class-validator';
import { CurrentOrg, CurrentUser } from '../auth/decorators/current-principal.decorator';
import { RequirePermissions } from '../auth/decorators/require-permissions.decorator';
import type { UserPrincipal } from '../auth/principal';
import { ALL_API_KEY_SCOPES, Permission } from '../auth/rbac/permissions';
import { AuditAction } from '../audit/audit-actions';
import { AuditService } from '../audit/audit.service';
import { ApiKeysService } from './api-keys.service';

export class CreateApiKeyDto {
  @ApiProperty({ example: 'prometheus-alertmanager' })
  @IsString()
  @MaxLength(80)
  name!: string;

  @ApiProperty({
    isArray: true,
    enum: ALL_API_KEY_SCOPES,
    description: 'Grant the narrowest set that makes the integration work.',
  })
  @IsArray()
  @ArrayMinSize(1)
  @ArrayMaxSize(10)
  @IsIn(ALL_API_KEY_SCOPES, { each: true })
  scopes!: string[];

  @ApiPropertyOptional({
    description: 'Optional expiry (ISO 8601). Keys without one are valid until revoked.',
  })
  @IsOptional()
  @Type(() => Date)
  @IsDate()
  @MinDate(() => new Date(), { message: 'expiresAt must be in the future' })
  expiresAt?: Date;
}

@ApiTags('API keys')
@ApiBearerAuth()
@Controller({ path: 'api-keys', version: '1' })
export class ApiKeysController {
  constructor(
    private readonly apiKeys: ApiKeysService,
    private readonly audit: AuditService,
  ) {}

  @Post()
  @HttpCode(HttpStatus.CREATED)
  @RequirePermissions(Permission.ApiKeyWrite)
  @ApiOperation({
    summary: 'Create an API key',
    description:
      'The response contains the only copy of the key that will ever exist. Only a hash ' +
      'is stored, so a lost key must be revoked and replaced rather than recovered.',
  })
  async create(
    @CurrentOrg() organizationId: string,
    @CurrentUser() user: UserPrincipal,
    @Body() dto: CreateApiKeyDto,
  ) {
    const created = await this.apiKeys.create({
      organizationId,
      name: dto.name,
      scopes: dto.scopes,
      expiresAt: dto.expiresAt ?? null,
      createdById: user.userId,
    });

    await this.audit.record({
      organizationId,
      action: AuditAction.ApiKeyCreated,
      resourceType: 'api_key',
      resourceId: created.id,
      // The prefix is a public identifier, so it is safe - and useful - in the trail.
      metadata: { name: created.name, prefix: created.prefix, scopes: created.scopes },
      actor: user,
    });

    return created;
  }

  @Get()
  @RequirePermissions(Permission.ApiKeyRead)
  @ApiOperation({
    summary: 'List API keys',
    description: 'Returns metadata only. Key material is never included.',
  })
  list(@CurrentOrg() organizationId: string) {
    return this.apiKeys.list(organizationId);
  }

  @Delete(':id')
  @HttpCode(HttpStatus.NO_CONTENT)
  @RequirePermissions(Permission.ApiKeyWrite)
  @ApiOperation({ summary: 'Revoke an API key immediately' })
  async revoke(
    @CurrentOrg() organizationId: string,
    @CurrentUser() user: UserPrincipal,
    @Param('id', ParseUUIDPipe) id: string,
  ): Promise<void> {
    await this.apiKeys.revoke(organizationId, id);
    await this.audit.record({
      organizationId,
      action: AuditAction.ApiKeyRevoked,
      resourceType: 'api_key',
      resourceId: id,
      actor: user,
    });
  }
}
