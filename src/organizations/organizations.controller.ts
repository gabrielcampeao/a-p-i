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
} from '@nestjs/common';
import {
  ApiBearerAuth,
  ApiOperation,
  ApiProperty,
  ApiPropertyOptional,
  ApiTags,
} from '@nestjs/swagger';
import { Role } from '@prisma/client';
import { Transform } from 'class-transformer';
import { IsEmail, IsEnum, IsOptional, IsString, MaxLength, MinLength } from 'class-validator';
import { CurrentOrg, CurrentUser } from '../auth/decorators/current-principal.decorator';
import { RequirePermissions } from '../auth/decorators/require-permissions.decorator';
import type { UserPrincipal } from '../auth/principal';
import { Permission } from '../auth/rbac/permissions';
import { RateLimit } from '../common/rate-limit/rate-limit.guard';
import { OrganizationsService } from './organizations.service';

export class UpdateOrganizationDto {
  @ApiPropertyOptional()
  @IsOptional()
  @IsString()
  @MinLength(2)
  @MaxLength(120)
  name?: string;

  @ApiPropertyOptional({
    description: 'Billing plan label. Metadata only - this project bills nobody.',
  })
  @IsOptional()
  @IsString()
  @MaxLength(40)
  plan?: string;
}

export class InviteMemberDto {
  @ApiProperty()
  @IsEmail()
  @MaxLength(254)
  @Transform(({ value }): unknown =>
    typeof value === 'string' ? value.trim().toLowerCase() : value,
  )
  email!: string;

  @ApiProperty()
  @IsString()
  @MinLength(1)
  @MaxLength(120)
  name!: string;

  @ApiProperty({ enum: Role, description: 'Cannot exceed the inviter’s own role.' })
  @IsEnum(Role)
  role!: Role;
}

export class ChangeRoleDto {
  @ApiProperty({ enum: Role })
  @IsEnum(Role)
  role!: Role;
}

@ApiTags('Organization')
@ApiBearerAuth()
@Controller({ path: 'organization', version: '1' })
export class OrganizationsController {
  constructor(private readonly organizations: OrganizationsService) {}

  @Get()
  @RequirePermissions(Permission.OrganizationRead)
  @ApiOperation({
    summary: 'Fetch the calling organization',
    description:
      'There is no GET /organizations/:id by design. The organization is taken from the ' +
      'authenticated principal, so there is no id for a caller to tamper with.',
  })
  find(@CurrentOrg() organizationId: string) {
    return this.organizations.find(organizationId);
  }

  @Patch()
  @RequirePermissions(Permission.OrganizationUpdate)
  @ApiOperation({ summary: 'Update organization settings' })
  update(
    @CurrentOrg() organizationId: string,
    @CurrentUser() user: UserPrincipal,
    @Body() dto: UpdateOrganizationDto,
  ) {
    return this.organizations.update(organizationId, user, dto);
  }

  @Get('members')
  @RequirePermissions(Permission.MemberRead)
  @ApiOperation({ summary: 'List organization members and their roles' })
  listMembers(@CurrentOrg() organizationId: string) {
    return this.organizations.listMembers(organizationId);
  }

  @Post('members')
  @HttpCode(HttpStatus.CREATED)
  @RequirePermissions(Permission.MemberInvite)
  // Per inviting user. Anyone can create an organization and so reach this endpoint, and
  // the response distinguishes an existing account from a new one.
  @RateLimit('memberInvite')
  @ApiOperation({
    summary: 'Add a member',
    description:
      'For an address with no account, creates one and returns a one-time password to hand ' +
      'over out of band (there is no mail transport). For an existing account, creates a ' +
      'pending invitation the account holder must accept via /v1/invitations.',
  })
  invite(
    @CurrentOrg() organizationId: string,
    @CurrentUser() user: UserPrincipal,
    @Body() dto: InviteMemberDto,
  ) {
    return this.organizations.inviteMember(organizationId, user, dto);
  }

  @Patch('members/:userId/role')
  @HttpCode(HttpStatus.NO_CONTENT)
  @RequirePermissions(Permission.MemberUpdateRole)
  @ApiOperation({
    summary: "Change a member's role",
    description:
      'Refused when it would grant a role above the caller’s own, target someone who ' +
      'outranks them, or demote the last OWNER.',
  })
  changeRole(
    @CurrentOrg() organizationId: string,
    @CurrentUser() user: UserPrincipal,
    @Param('userId', ParseUUIDPipe) userId: string,
    @Body() dto: ChangeRoleDto,
  ): Promise<void> {
    return this.organizations.changeRole(organizationId, user, userId, dto.role);
  }

  @Delete('members/:userId')
  @HttpCode(HttpStatus.NO_CONTENT)
  @RequirePermissions(Permission.MemberRemove)
  @ApiOperation({ summary: 'Remove a member from the organization' })
  removeMember(
    @CurrentOrg() organizationId: string,
    @CurrentUser() user: UserPrincipal,
    @Param('userId', ParseUUIDPipe) userId: string,
  ): Promise<void> {
    return this.organizations.removeMember(organizationId, user, userId);
  }
}
