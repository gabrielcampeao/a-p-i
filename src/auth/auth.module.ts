import { Global, Module } from '@nestjs/common';
import { JwtModule } from '@nestjs/jwt';
import { ApiKeysModule } from '../api-keys/api-keys.module';
import { AuditModule } from '../audit/audit.module';
import { PasswordService } from '../common/crypto/password.service';
import { AuthController } from './auth.controller';
import { AuthService } from './auth.service';
import { AuthenticationGuard } from './guards/authentication.guard';
import { PermissionsGuard } from './guards/permissions.guard';
import { SessionService } from './session.service';
import { TokenService } from './token.service';

/**
 * Global because the guards are registered application-wide: every module needs the
 * providers they depend on without importing AuthModule itself.
 */
@Global()
@Module({
  // Secrets are passed per sign/verify call in TokenService rather than registered here,
  // which is what lets access and refresh tokens use different keys.
  imports: [JwtModule.register({}), ApiKeysModule, AuditModule],
  controllers: [AuthController],
  providers: [
    AuthService,
    TokenService,
    SessionService,
    PasswordService,
    AuthenticationGuard,
    PermissionsGuard,
  ],
  exports: [
    AuthService,
    TokenService,
    SessionService,
    PasswordService,
    AuthenticationGuard,
    PermissionsGuard,
  ],
})
export class AuthModule {}
