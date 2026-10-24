import { Body, Controller, Get, HttpCode, HttpStatus, Post, Req } from '@nestjs/common';
import {
  ApiBearerAuth,
  ApiBody,
  ApiOkResponse,
  ApiOperation,
  ApiTags,
  ApiTooManyRequestsResponse,
  ApiUnauthorizedResponse,
} from '@nestjs/swagger';
import type { Request } from 'express';
import { RateLimit } from '../common/rate-limit/rate-limit.guard';
import { Public } from './decorators/public.decorator';
import { CurrentUser } from './decorators/current-principal.decorator';
import type { UserPrincipal } from './principal';
import { AuthService, type AuthTokens } from './auth.service';
import { SessionService, type SessionContext } from './session.service';
import {
  AuthTokensResponse,
  LoginDto,
  RefreshDto,
  RegisterDto,
  RequestPasswordResetDto,
  ResetPasswordDto,
  VerifyEmailDto,
} from './dto/auth.dto';

@ApiTags('Authentication')
@Controller({ path: 'auth', version: '1' })
export class AuthController {
  constructor(
    private readonly auth: AuthService,
    private readonly sessions: SessionService,
  ) {}

  @Public()
  @RateLimit('registration')
  @Post('register')
  @HttpCode(HttpStatus.CREATED)
  @ApiOperation({
    summary: 'Create an organization and its first user',
    description:
      'The created user becomes the OWNER of the new organization. Rate limited per client ' +
      'IP, because the response reveals whether an email is already registered.',
  })
  @ApiOkResponse({ type: AuthTokensResponse })
  register(@Body() dto: RegisterDto, @Req() request: Request): Promise<AuthTokens> {
    return this.auth.register(dto, this.contextOf(request));
  }

  @Public()
  @RateLimit('login')
  @Post('login')
  @HttpCode(HttpStatus.OK)
  @ApiOperation({ summary: 'Exchange credentials for an access and refresh token pair' })
  @ApiOkResponse({ type: AuthTokensResponse })
  @ApiUnauthorizedResponse({ description: 'INVALID_CREDENTIALS' })
  @ApiTooManyRequestsResponse({ description: 'RATE_LIMIT_EXCEEDED' })
  login(@Body() dto: LoginDto, @Req() request: Request): Promise<AuthTokens> {
    return this.auth.login(dto, this.contextOf(request));
  }

  @Public()
  @Post('refresh')
  @HttpCode(HttpStatus.OK)
  @ApiOperation({
    summary: 'Rotate a refresh token',
    description:
      'Returns a new token pair and invalidates the presented refresh token. Replaying a ' +
      'token that was already rotated revokes every session in the same chain and returns ' +
      'REFRESH_TOKEN_REUSED.',
  })
  @ApiOkResponse({ type: AuthTokensResponse })
  @ApiUnauthorizedResponse({
    description: 'TOKEN_EXPIRED, SESSION_REVOKED or REFRESH_TOKEN_REUSED',
  })
  refresh(@Body() dto: RefreshDto, @Req() request: Request): Promise<AuthTokens> {
    return this.auth.refresh(dto.refreshToken, this.contextOf(request));
  }

  @Post('logout')
  @HttpCode(HttpStatus.NO_CONTENT)
  @ApiBearerAuth()
  @ApiBody({ type: RefreshDto })
  @ApiOperation({
    summary: 'Revoke the session chain the refresh token belongs to',
    description:
      'Only revokes a chain owned by the authenticated user. Idempotent: logging out ' +
      'twice, or with a malformed, expired or foreign token, returns 204 and changes nothing.',
  })
  logout(@Body() dto: RefreshDto, @CurrentUser() user: UserPrincipal): Promise<void> {
    return this.auth.logout(dto.refreshToken, user.organizationId, user.userId);
  }

  @Post('logout-all')
  @HttpCode(HttpStatus.NO_CONTENT)
  @ApiBearerAuth()
  @ApiOperation({
    summary: 'Revoke every session for the current user',
    description:
      'Also invalidates access tokens already in circulation, so the effect is immediate ' +
      'rather than delayed by the remaining access-token lifetime.',
  })
  async logoutEverywhere(@CurrentUser() user: UserPrincipal): Promise<void> {
    await this.sessions.revokeAllForUser(user.userId, 'user_logout_all');
  }

  @Get('sessions')
  @ApiBearerAuth()
  @ApiOperation({ summary: 'List the active sessions for the current user' })
  listSessions(@CurrentUser() user: UserPrincipal) {
    return this.sessions.listActiveSessions(user.userId);
  }

  @Get('me')
  @ApiBearerAuth()
  @ApiOperation({ summary: 'Describe the authenticated principal and its permissions' })
  me(@CurrentUser() user: UserPrincipal) {
    return {
      userId: user.userId,
      email: user.email,
      name: user.name,
      organizationId: user.organizationId,
      role: user.role,
      permissions: [...user.permissions].sort(),
    };
  }

  @Public()
  @RateLimit('passwordReset')
  @Post('password-reset/request')
  @HttpCode(HttpStatus.ACCEPTED)
  @ApiOperation({
    summary: 'Request a password reset email',
    description:
      'Always returns 202, whether or not the address is registered. Revealing which ' +
      'addresses exist would turn this endpoint into an account enumeration oracle.',
  })
  async requestPasswordReset(@Body() dto: RequestPasswordResetDto): Promise<{ status: string }> {
    await this.auth.requestPasswordReset(dto);
    return { status: 'accepted' };
  }

  @Public()
  @RateLimit('passwordReset')
  @Post('password-reset/confirm')
  @HttpCode(HttpStatus.NO_CONTENT)
  @ApiOperation({
    summary: 'Set a new password using a reset token',
    description: 'Consumes the token and revokes every existing session for the account.',
  })
  resetPassword(@Body() dto: ResetPasswordDto): Promise<void> {
    return this.auth.resetPassword(dto);
  }

  @Public()
  @RateLimit('passwordReset')
  @Post('verify-email')
  @HttpCode(HttpStatus.NO_CONTENT)
  @ApiOperation({ summary: 'Confirm an email address with a verification token' })
  verifyEmail(@Body() dto: VerifyEmailDto): Promise<void> {
    return this.auth.verifyEmail(dto.token);
  }

  private contextOf(request: Request): SessionContext {
    return {
      ipAddress: request.ip,
      userAgent: request.headers['user-agent'],
    };
  }
}
