import { ApiProperty, ApiPropertyOptional } from '@nestjs/swagger';
import { Transform } from 'class-transformer';
import {
  IsEmail,
  IsNotEmpty,
  IsOptional,
  IsString,
  Matches,
  MaxLength,
  MinLength,
} from 'class-validator';

/** Applied to every email field so the lowercase CHECK constraint can never be hit. */
const normalizeEmail = ({ value }: { value: unknown }) =>
  typeof value === 'string' ? value.trim().toLowerCase() : value;

const trim = ({ value }: { value: unknown }) => (typeof value === 'string' ? value.trim() : value);

/**
 * Password policy: length over composition rules.
 *
 * NIST SP 800-63B deprecated forced symbol-and-digit mixes because they push users
 * towards "Password1!" and a sticky note. A 12-character minimum with a generous ceiling
 * is both stronger and less annoying. The 128-character cap is a denial-of-service guard:
 * Argon2 cost scales with input, so unbounded input is a free CPU-burning primitive.
 */
export class PasswordField {
  @ApiProperty({ minLength: 12, maxLength: 128, example: 'correct-horse-battery-staple' })
  @IsString()
  @MinLength(12, { message: 'password must be at least 12 characters' })
  @MaxLength(128)
  password!: string;
}

export class RegisterDto {
  @ApiProperty({ example: 'owner@acme.local' })
  @IsEmail()
  @MaxLength(254)
  @Transform(normalizeEmail)
  email!: string;

  @ApiProperty({ minLength: 12, maxLength: 128 })
  @IsString()
  @MinLength(12, { message: 'password must be at least 12 characters' })
  @MaxLength(128)
  password!: string;

  @ApiProperty({ example: 'Dana Okafor' })
  @IsString()
  @IsNotEmpty()
  @MaxLength(120)
  @Transform(trim)
  name!: string;

  @ApiProperty({ example: 'Acme Engineering', description: 'Name of the organization to create.' })
  @IsString()
  @IsNotEmpty()
  @MaxLength(120)
  @Transform(trim)
  organizationName!: string;

  @ApiPropertyOptional({
    example: 'acme-engineering',
    description: 'URL-safe identifier. Derived from the organization name when omitted.',
  })
  @IsOptional()
  @IsString()
  @Matches(/^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/, {
    message: 'slug must be lowercase alphanumeric with internal hyphens',
  })
  organizationSlug?: string;
}

export class LoginDto {
  @ApiProperty({ example: 'responder@acme.local' })
  @IsEmail()
  @MaxLength(254)
  @Transform(normalizeEmail)
  email!: string;

  @ApiProperty()
  @IsString()
  @MaxLength(128)
  password!: string;

  @ApiPropertyOptional({
    description:
      'Required only when the account belongs to more than one organization. ' +
      'The response lists the available slugs when it is needed and missing.',
  })
  @IsOptional()
  @IsString()
  @MaxLength(63)
  organizationSlug?: string;
}

export class RefreshDto {
  @ApiProperty({ description: 'The refresh token returned by login or a previous refresh.' })
  @IsString()
  @IsNotEmpty()
  @MaxLength(4096)
  refreshToken!: string;
}

export class RequestPasswordResetDto {
  @ApiProperty()
  @IsEmail()
  @MaxLength(254)
  @Transform(normalizeEmail)
  email!: string;
}

export class ResetPasswordDto {
  @ApiProperty({ description: 'Token from the password reset email.' })
  @IsString()
  @IsNotEmpty()
  @MaxLength(512)
  token!: string;

  @ApiProperty({ minLength: 12, maxLength: 128 })
  @IsString()
  @MinLength(12, { message: 'password must be at least 12 characters' })
  @MaxLength(128)
  password!: string;
}

export class VerifyEmailDto {
  @ApiProperty()
  @IsString()
  @IsNotEmpty()
  @MaxLength(512)
  token!: string;
}

export class AuthTokensResponse {
  @ApiProperty()
  accessToken!: string;

  @ApiProperty()
  refreshToken!: string;

  @ApiProperty({ example: 'Bearer' })
  tokenType!: string;

  @ApiProperty({ description: 'Access token lifetime in seconds.', example: 900 })
  expiresIn!: number;

  @ApiProperty()
  organizationId!: string;

  @ApiProperty({ enum: ['OWNER', 'ADMIN', 'RESPONDER', 'VIEWER'] })
  role!: string;

  @ApiProperty()
  userId!: string;
}
