import { ApiProperty, ApiPropertyOptional } from '@nestjs/swagger';
import { IncidentSeverity, IncidentStatus } from '@prisma/client';
import { Transform, Type } from 'class-transformer';
import {
  IsArray,
  IsBoolean,
  IsEnum,
  IsInt,
  IsOptional,
  IsString,
  IsUUID,
  MaxLength,
  Min,
  MinLength,
} from 'class-validator';
import { CursorPaginationQuery } from '../../common/pagination/pagination.dto';

/** Accepts ?status=A&status=B and ?status=A,B; both are common in the wild. */
const toEnumArray = ({ value }: { value: unknown }): unknown => {
  if (value === undefined || value === null) return undefined;
  const raw = Array.isArray(value) ? value : typeof value === 'string' ? value.split(',') : [];
  return raw.map((entry) => (typeof entry === 'string' ? entry.trim() : '')).filter(Boolean);
};

export class CreateIncidentDto {
  @ApiProperty({ example: 'Checkout latency above SLO' })
  @IsString()
  @MinLength(3)
  @MaxLength(200)
  title!: string;

  @ApiPropertyOptional()
  @IsOptional()
  @IsString()
  @MaxLength(10_000)
  description?: string;

  @ApiProperty({ enum: IncidentSeverity, example: IncidentSeverity.SEV2 })
  @IsEnum(IncidentSeverity)
  severity!: IncidentSeverity;

  @ApiProperty({ description: 'Affected service. Must belong to the calling organization.' })
  @IsUUID()
  serviceId!: string;

  @ApiPropertyOptional({ description: 'Must be a member of the organization.' })
  @IsOptional()
  @IsUUID()
  assigneeId?: string;

  @ApiPropertyOptional({
    description: "Overrides the service's default escalation policy for this incident.",
  })
  @IsOptional()
  @IsUUID()
  escalationPolicyId?: string;
}

export class UpdateIncidentDto {
  @ApiPropertyOptional()
  @IsOptional()
  @IsString()
  @MinLength(3)
  @MaxLength(200)
  title?: string;

  @ApiPropertyOptional({ nullable: true })
  @IsOptional()
  @IsString()
  @MaxLength(10_000)
  description?: string | null;

  @ApiPropertyOptional({ enum: IncidentSeverity })
  @IsOptional()
  @IsEnum(IncidentSeverity)
  severity?: IncidentSeverity;

  @ApiPropertyOptional({
    enum: IncidentStatus,
    description:
      'Must be a legal transition from the current status; otherwise the request fails ' +
      'with INCIDENT_INVALID_TRANSITION and lists the permitted targets.',
  })
  @IsOptional()
  @IsEnum(IncidentStatus)
  status?: IncidentStatus;

  @ApiPropertyOptional({ nullable: true })
  @IsOptional()
  @IsUUID()
  assigneeId?: string | null;

  @ApiPropertyOptional({
    description:
      'The version returned by your last read. When supplied, the update is rejected with ' +
      'CONCURRENT_MODIFICATION if anyone else has changed the incident since.',
  })
  @IsOptional()
  @Type(() => Number)
  @IsInt()
  @Min(0)
  expectedVersion?: number;
}

export class ResolveIncidentDto {
  @ApiPropertyOptional({ description: 'Optimistic concurrency token from your last read.' })
  @IsOptional()
  @Type(() => Number)
  @IsInt()
  @Min(0)
  expectedVersion?: number;
}

export class AddNoteDto {
  @ApiProperty({ example: 'Rolled back deploy 4f21ac; error rate falling.' })
  @IsString()
  @MinLength(1)
  @MaxLength(5_000)
  message!: string;
}

export class AddResponderDto {
  @ApiProperty()
  @IsUUID()
  userId!: string;
}

export class ListIncidentsQueryDto extends CursorPaginationQuery {
  @ApiPropertyOptional({ enum: IncidentStatus, isArray: true })
  @IsOptional()
  @Transform(toEnumArray)
  @IsArray()
  @IsEnum(IncidentStatus, { each: true })
  status?: IncidentStatus[];

  @ApiPropertyOptional({ enum: IncidentSeverity, isArray: true })
  @IsOptional()
  @Transform(toEnumArray)
  @IsArray()
  @IsEnum(IncidentSeverity, { each: true })
  severity?: IncidentSeverity[];

  @ApiPropertyOptional()
  @IsOptional()
  @IsUUID()
  serviceId?: string;

  @ApiPropertyOptional()
  @IsOptional()
  @IsUUID()
  assigneeId?: string;

  @ApiPropertyOptional({
    description: 'Shortcut for everything not yet RESOLVED or CLOSED.',
    default: false,
  })
  @IsOptional()
  @Transform(({ value }) => value === true || value === 'true')
  @IsBoolean()
  activeOnly?: boolean;
}
