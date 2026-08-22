import { ApiProperty, ApiPropertyOptional } from '@nestjs/swagger';
import { AlertStatus, IncidentSeverity } from '@prisma/client';
import {
  IsEnum,
  IsObject,
  IsOptional,
  IsString,
  IsUUID,
  Matches,
  MaxLength,
  MinLength,
  ValidateIf,
} from 'class-validator';
import { CursorPaginationQuery } from '../../common/pagination/pagination.dto';

export class IngestAlertDto {
  @ApiProperty({
    example: 'prometheus',
    description:
      'Monitoring system that produced the alert. Stored verbatim. Recognised values ' +
      '(prometheus, alertmanager, datadog, grafana, cloudwatch, sentry, newrelic, manual) ' +
      'are reported individually in metrics; anything else is counted as "other", which ' +
      'keeps the metric label set finite.',
  })
  @IsString()
  @MinLength(1)
  @MaxLength(64)
  source!: string;

  @ApiPropertyOptional({
    description:
      'Identifier in the source system. When supplied, re-delivering the same id is a ' +
      'no-op, which makes ingestion safe for at-least-once senders.',
  })
  @IsOptional()
  @IsString()
  @MaxLength(200)
  externalId?: string;

  @ApiPropertyOptional({
    description:
      'Deduplication key identifying the underlying condition. Derived from service, ' +
      'source and labels when omitted. Repeats sharing a fingerprint join the same ' +
      'open incident instead of opening new ones.',
  })
  @IsOptional()
  @IsString()
  @MaxLength(200)
  fingerprint?: string;

  @ApiPropertyOptional({ description: 'Affected service by id. Provide this or serviceKey.' })
  @ValidateIf((dto: IngestAlertDto) => !dto.serviceKey)
  @IsUUID()
  serviceId?: string;

  @ApiPropertyOptional({ example: 'api-gateway', description: 'Affected service by key.' })
  @ValidateIf((dto: IngestAlertDto) => !dto.serviceId)
  @IsString()
  @Matches(/^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/)
  serviceKey?: string;

  @ApiProperty({ enum: IncidentSeverity })
  @IsEnum(IncidentSeverity)
  severity!: IncidentSeverity;

  @ApiProperty({ example: 'HTTP 5xx rate above 2% for 5 minutes' })
  @IsString()
  @MinLength(3)
  @MaxLength(200)
  title!: string;

  @ApiPropertyOptional()
  @IsOptional()
  @IsString()
  @MaxLength(10_000)
  description?: string;

  @ApiPropertyOptional({
    description: 'Source labels, stored as-is and used for fingerprinting.',
    example: { alertname: 'HighErrorRate', env: 'production', region: 'eu-west-1' },
  })
  @IsOptional()
  @IsObject()
  labels?: Record<string, string>;
}

export class ListAlertsQueryDto extends CursorPaginationQuery {
  @ApiPropertyOptional({ enum: AlertStatus })
  @IsOptional()
  @IsEnum(AlertStatus)
  status?: AlertStatus;

  @ApiPropertyOptional()
  @IsOptional()
  @IsString()
  @MaxLength(64)
  source?: string;

  @ApiPropertyOptional()
  @IsOptional()
  @IsUUID()
  incidentId?: string;
}

export class AlertIngestResponse {
  @ApiProperty()
  alertId!: string;

  @ApiProperty()
  incidentId!: string;

  @ApiProperty({
    enum: ['created', 'deduplicated', 'duplicate'],
    description:
      'created - a new incident was opened. deduplicated - the alert joined an open ' +
      'incident for the same condition. duplicate - this exact delivery was already ' +
      'ingested and nothing changed.',
  })
  outcome!: string;
}
