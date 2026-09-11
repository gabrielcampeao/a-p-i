import {
  Controller,
  Delete,
  Get,
  HttpCode,
  HttpStatus,
  Param,
  ParseUUIDPipe,
  Post,
} from '@nestjs/common';
import { ApiBearerAuth, ApiOperation, ApiTags } from '@nestjs/swagger';
import { CurrentUser } from '../auth/decorators/current-principal.decorator';
import type { UserPrincipal } from '../auth/principal';
import { OrganizationsService } from './organizations.service';

/**
 * Invitations addressed to the signed-in account.
 *
 * Deliberately not under /organization: these belong to the invitee, not to the
 * organization the caller is currently signed into, and they need no permission beyond
 * being that person. API keys are refused (no @AllowApiKey) - accepting a membership is
 * something only the human account holder may do.
 */
@ApiTags('Invitations')
@ApiBearerAuth()
@Controller({ path: 'invitations', version: '1' })
export class InvitationsController {
  constructor(private readonly organizations: OrganizationsService) {}

  @Get()
  @ApiOperation({ summary: 'List pending invitations for the signed-in account' })
  list(@CurrentUser() user: UserPrincipal) {
    return this.organizations.listInvitationsFor(user.userId);
  }

  @Post(':id/accept')
  @ApiOperation({
    summary: 'Accept an invitation and join the organization',
    description:
      'Returns the organization id. Sign in again with that organization slug to get tokens ' +
      'for it. Unknown, expired and other people’s invitations all return 404.',
  })
  accept(@CurrentUser() user: UserPrincipal, @Param('id', ParseUUIDPipe) id: string) {
    return this.organizations.acceptInvitation(user.userId, id);
  }

  @Delete(':id')
  @HttpCode(HttpStatus.NO_CONTENT)
  @ApiOperation({ summary: 'Decline an invitation' })
  decline(
    @CurrentUser() user: UserPrincipal,
    @Param('id', ParseUUIDPipe) id: string,
  ): Promise<void> {
    return this.organizations.declineInvitation(user.userId, id);
  }
}
