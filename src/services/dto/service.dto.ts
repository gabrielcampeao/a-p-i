import { ApiProperty, ApiPropertyOptional } from '@nestjs/swagger';
import { ServiceStatus, ServiceTier } from '@prisma/client';
import { Transform, Type } from 'class-transformer';
import {
  IsBoolean,
  IsEnum,
  IsOptional,
  IsString,
  IsUUID,
  Matches,
  MaxLength,
} from 'class-validator';
import { CursorPaginationQuery } from '../../common/pagination/pagination.dto';

export class CreateServiceDto {
  @ApiProperty({
    example: 'api-gateway',
    description: 'Stable identifier used by monitoring integrations. Unique per organization.',
  })
  @IsString()
  @Matches(/^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/, {
    message: 'key must be lowercase alphanumeric with internal hyphens',
  })
  key!: string;

  @ApiProperty({ example: 'API Gateway' })
  @IsString()
  @MaxLength(120)
  name!: string;

  @ApiPropertyOptional()
  @IsOptional()
  @IsString()
  @MaxLength(2000)
  description?: string;

  @ApiPropertyOptional({ enum: ServiceTier, default: ServiceTier.TIER3 })
  @IsOptional()
  @IsEnum(ServiceTier)
  tier?: ServiceTier;

  @ApiPropertyOptional({ description: 'Team that owns the service. Must be in this organization.' })
  @IsOptional()
  @IsUUID()
  ownerTeamId?: string;

  @ApiPropertyOptional({
    description: 'Escalation policy applied to incidents on this service when none is given.',
  })
  @IsOptional()
  @IsUUID()
  escalationPolicyId?: string;
}

export class UpdateServiceDto {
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

  @ApiPropertyOptional({ enum: ServiceTier })
  @IsOptional()
  @IsEnum(ServiceTier)
  tier?: ServiceTier;

  @ApiPropertyOptional({ enum: ServiceStatus })
  @IsOptional()
  @IsEnum(ServiceStatus)
  status?: ServiceStatus;

  @ApiPropertyOptional({ nullable: true })
  @IsOptional()
  @IsUUID()
  ownerTeamId?: string | null;

  @ApiPropertyOptional({ nullable: true })
  @IsOptional()
  @IsUUID()
  escalationPolicyId?: string | null;
}

export class ListServicesQueryDto extends CursorPaginationQuery {
  @ApiPropertyOptional({ enum: ServiceStatus })
  @IsOptional()
  @IsEnum(ServiceStatus)
  status?: ServiceStatus;

  @ApiPropertyOptional({ enum: ServiceTier })
  @IsOptional()
  @IsEnum(ServiceTier)
  tier?: ServiceTier;

  @ApiPropertyOptional({ default: false })
  @IsOptional()
  @Type(() => Boolean)
  @Transform(({ value }) => value === true || value === 'true')
  @IsBoolean()
  includeArchived?: boolean;
}
