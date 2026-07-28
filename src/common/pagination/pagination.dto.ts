import { ApiProperty, ApiPropertyOptional } from '@nestjs/swagger';
import { Type } from 'class-transformer';
import { IsIn, IsInt, IsOptional, IsString, Max, MaxLength, Min } from 'class-validator';

export class CursorPaginationQuery {
  @ApiPropertyOptional({
    description: 'Opaque cursor from the previous response. Omit to start at the first page.',
  })
  @IsOptional()
  @IsString()
  @MaxLength(256)
  cursor?: string;

  @ApiPropertyOptional({
    description: 'Page size.',
    minimum: 1,
    maximum: 100,
    default: 25,
  })
  @IsOptional()
  @Type(() => Number)
  @IsInt()
  @Min(1)
  @Max(100)
  limit = 25;

  @ApiPropertyOptional({
    description: 'Sort direction on creation time.',
    enum: ['asc', 'desc'],
    default: 'desc',
  })
  @IsOptional()
  @IsIn(['asc', 'desc'])
  order: 'asc' | 'desc' = 'desc';
}

/**
 * Swagger cannot infer the element type of a generic, so each controller declares the
 * concrete shape with ApiOkResponse and this class documents the envelope.
 */
export class PaginatedResponse<T> {
  @ApiProperty({ isArray: true })
  data!: T[];

  @ApiProperty({
    nullable: true,
    description: 'Pass as ?cursor= to fetch the next page. null when the feed is exhausted.',
  })
  nextCursor!: string | null;

  @ApiProperty({ description: 'Whether another page exists.' })
  hasMore!: boolean;
}
