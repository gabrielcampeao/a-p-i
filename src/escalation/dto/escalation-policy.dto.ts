import { ApiProperty, ApiPropertyOptional } from '@nestjs/swagger';
import { EscalationTargetType } from '@prisma/client';
import { Type } from 'class-transformer';
import {
  ArrayMaxSize,
  ArrayMinSize,
  IsArray,
  IsEnum,
  IsInt,
  IsOptional,
  IsString,
  IsUUID,
  Max,
  MaxLength,
  Min,
  ValidateNested,
} from 'class-validator';

export class EscalationTargetDto {
  @ApiProperty({ enum: EscalationTargetType })
  @IsEnum(EscalationTargetType)
  type!: EscalationTargetType;

  @ApiPropertyOptional({ description: 'Required when type is TEAM.' })
  @IsOptional()
  @IsUUID()
  teamId?: string;

  @ApiPropertyOptional({ description: 'Required when type is USER.' })
  @IsOptional()
  @IsUUID()
  userId?: string;
}

export class EscalationLevelDto {
  @ApiProperty({
    minimum: 0,
    maximum: 1440,
    description:
      'Minutes to wait for an acknowledgement before moving to the next level. 0 on the ' +
      'first level means page immediately.',
    example: 5,
  })
  @IsInt()
  @Min(0)
  @Max(1440)
  delayMinutes!: number;

  @ApiProperty({ type: [EscalationTargetDto] })
  @IsArray()
  @ArrayMinSize(1)
  @ArrayMaxSize(20)
  @ValidateNested({ each: true })
  @Type(() => EscalationTargetDto)
  targets!: EscalationTargetDto[];
}

export class EscalationPolicyDto {
  @ApiProperty({ example: 'Payments critical path' })
  @IsString()
  @MaxLength(120)
  name!: string;

  @ApiPropertyOptional()
  @IsOptional()
  @IsString()
  @MaxLength(2000)
  description?: string;

  @ApiPropertyOptional({
    minimum: 0,
    maximum: 10,
    default: 0,
    description: 'How many times to walk the ladder again if nobody acknowledges.',
  })
  @IsOptional()
  @IsInt()
  @Min(0)
  @Max(10)
  repeatCount?: number;

  @ApiProperty({
    type: [EscalationLevelDto],
    description: 'Ordered from first to last. Position is assigned from array order.',
  })
  @IsArray()
  @ArrayMinSize(1)
  @ArrayMaxSize(10)
  @ValidateNested({ each: true })
  @Type(() => EscalationLevelDto)
  levels!: EscalationLevelDto[];
}
