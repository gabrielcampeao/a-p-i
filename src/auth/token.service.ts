import { Injectable } from '@nestjs/common';
import { JwtService, type JwtSignOptions } from '@nestjs/jwt';
import type { Role } from '@prisma/client';
import { AppConfigService } from '../config/app-config.service';
import { ErrorCode, UnauthorizedError } from '../common/errors/app-error';
import { sha256 } from '../common/crypto/crypto.util';

export interface AccessTokenClaims {
  sub: string;
  org: string;
  role: Role;
  sid: string;
  typ: 'access';
  iat: number;
  exp: number;
}

export interface RefreshTokenClaims {
  sub: string;
  sid: string;
  fam: string;
  typ: 'refresh';
  iat: number;
  exp: number;
}

/**
 * jsonwebtoken types expiresIn as a template-literal union ("15m", "30d", ...). The
 * configured value is validated against exactly that grammar by the Zod schema at boot,
 * so this cast asserts something already proven rather than papering over an unknown.
 */
type TokenLifetime = JwtSignOptions['expiresIn'];

const ISSUER = 'sentinelops';
const AUDIENCE = 'sentinelops-api';

/**
 * Mints and verifies both token types.
 *
 * Access and refresh tokens are signed with different keys, and each carries a `typ`
 * claim that is checked on verification. Either measure alone would stop a refresh
 * token being replayed as an access token ("token confusion"); having both means a
 * mistake in one does not become a vulnerability.
 */
@Injectable()
export class TokenService {
  constructor(
    private readonly jwt: JwtService,
    private readonly config: AppConfigService,
  ) {}

  signAccessToken(input: {
    userId: string;
    organizationId: string;
    role: Role;
    sessionId: string;
  }): string {
    return this.jwt.sign(
      { org: input.organizationId, role: input.role, sid: input.sessionId, typ: 'access' },
      {
        subject: input.userId,
        secret: this.config.jwtSecret,
        expiresIn: this.config.accessTokenTtl as TokenLifetime,
        issuer: ISSUER,
        audience: AUDIENCE,
        algorithm: 'HS256',
      },
    );
  }

  signRefreshToken(input: { userId: string; sessionId: string; family: string }): string {
    return this.jwt.sign(
      { sid: input.sessionId, fam: input.family, typ: 'refresh' },
      {
        subject: input.userId,
        secret: this.config.jwtRefreshSecret,
        expiresIn: this.config.refreshTokenTtl as TokenLifetime,
        issuer: ISSUER,
        audience: AUDIENCE,
        algorithm: 'HS256',
      },
    );
  }

  verifyAccessToken(token: string): AccessTokenClaims {
    const claims = this.verify<AccessTokenClaims>(token, this.config.jwtSecret);
    if (claims.typ !== 'access') {
      throw new UnauthorizedError(ErrorCode.TOKEN_INVALID, 'Token is not an access token');
    }
    return claims;
  }

  verifyRefreshToken(token: string): RefreshTokenClaims {
    const claims = this.verify<RefreshTokenClaims>(token, this.config.jwtRefreshSecret);
    if (claims.typ !== 'refresh') {
      throw new UnauthorizedError(ErrorCode.TOKEN_INVALID, 'Token is not a refresh token');
    }
    return claims;
  }

  private verify<T extends object>(token: string, secret: string): T {
    try {
      return this.jwt.verify<T>(token, {
        secret,
        issuer: ISSUER,
        audience: AUDIENCE,
        // Pinning the algorithm is what closes the "alg: none" and RS256-to-HS256
        // confusion families; without it the library trusts the token's own header.
        algorithms: ['HS256'],
      });
    } catch (error) {
      const expired = error instanceof Error && error.name === 'TokenExpiredError';
      throw new UnauthorizedError(
        expired ? ErrorCode.TOKEN_EXPIRED : ErrorCode.TOKEN_INVALID,
        expired ? 'Token has expired' : 'Token is invalid',
        { cause: error },
      );
    }
  }

  /** What goes in sessions.token_hash. The raw refresh token is never persisted. */
  hashRefreshToken(token: string): string {
    return sha256(token);
  }
}
