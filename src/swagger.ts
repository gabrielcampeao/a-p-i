import type { INestApplication } from '@nestjs/common';
import { DocumentBuilder, SwaggerModule, type OpenAPIObject } from '@nestjs/swagger';
import type { NextFunction, Request, Response } from 'express';
import type { AppConfigService } from './config/app-config.service';
import { safeEqual } from './common/crypto/crypto.util';

const DESCRIPTION = `
Multi-tenant incident response and automation platform.

**Tenancy.** Every request is scoped to exactly one organization, taken from the
authenticated principal. No endpoint accepts an organization id as a parameter, so there
is nothing for a caller to tamper with. An id belonging to another tenant returns 404
rather than 403 - a 403 would confirm that the id exists.

**Authentication.** Two mechanisms:

- \`Authorization: Bearer <access token>\` for humans. Access tokens are short lived;
  refresh tokens rotate on every use and reuse of a rotated token revokes the whole
  session chain.
- \`X-API-Key: <key>\` for machines. Scoped far more narrowly than any human role, and
  only accepted on the endpoints an automation legitimately needs.

**Errors.** Every failure returns the same shape. Branch on \`code\`, never on \`message\`:

\`\`\`json
{
  "statusCode": 422,
  "code": "INCIDENT_INVALID_TRANSITION",
  "message": "Incident cannot transition from RESOLVED to INVESTIGATING",
  "requestId": "01JQ8X2M4N7P9R3T5V6W8Y0Z1A"
}
\`\`\`

**Idempotency.** Send \`Idempotency-Key\` on POST /v1/incidents and POST /v1/alerts.
Repeating a request with the same key returns the original response instead of acting
twice. The same key with a different body is rejected.

**Pagination.** High-volume collections use keyset cursors: pass the \`nextCursor\` from
the previous response as \`?cursor=\`. Cursors are stable under concurrent writes, which
offset pagination is not.

**Rate limits.** Responses carry \`RateLimit-Limit\`, \`RateLimit-Remaining\` and
\`RateLimit-Reset\`; a 429 adds \`Retry-After\`.
`;

/**
 * The document definition, shared by the running application and by the export script so
 * the committed openapi.json cannot drift from what /docs serves.
 */
export function buildOpenApiConfig(): Omit<OpenAPIObject, 'paths'> {
  return new DocumentBuilder()
    .setTitle('SentinelOps API')
    .setDescription(DESCRIPTION)
    .setVersion('1.0.0')
    .addBearerAuth({ type: 'http', scheme: 'bearer', bearerFormat: 'JWT' }, 'bearer')
    .addApiKey({ type: 'apiKey', name: 'X-API-Key', in: 'header' }, 'api-key')
    .addTag('Authentication', 'Registration, login, token rotation and session management')
    .addTag('Organization', 'Organization settings and membership')
    .addTag('Services', 'The catalogue of things that can break')
    .addTag('Teams', 'Groups of responders')
    .addTag('Escalation policies', 'Who gets paged, and how long we wait')
    .addTag('Incidents', 'Incident lifecycle and timeline')
    .addTag('Alerts', 'Machine-facing ingestion with deduplication')
    .addTag('Runbooks', 'Versioned operational procedures')
    .addTag('Postmortems', 'Post-incident reviews')
    .addTag('Webhooks', 'Signed outbound event delivery')
    .addTag('API keys', 'Machine credentials')
    .addTag('Audit', 'Append-only security trail')
    .addTag('Jobs', 'Dead-letter queue and queue depth')
    .build();
}

export function setupSwagger(app: INestApplication, config: AppConfigService): void {
  const token = config.docsToken;

  // Fail closed. Configuration validation already refuses to boot a production process
  // with Swagger enabled and no DOCS_TOKEN; throwing here as well means a future change
  // to that validation cannot quietly publish the schema. Crashing at startup is the
  // correct outcome - a silently public API map is worse than a failed deploy.
  if (config.isProduction && !token) {
    throw new Error(
      'Refusing to serve API documentation in production without DOCS_TOKEN. ' +
        'Set DOCS_TOKEN, or disable documentation with SWAGGER_ENABLED=false.',
    );
  }

  // Registered whenever a token is configured, in any environment, so the protected path
  // is the one exercised in development too rather than a production-only code path that
  // nobody ever runs before it matters.
  if (token) {
    app.use('/docs', (req: Request, res: Response, next: NextFunction) => {
      const presented = String(req.headers.authorization ?? '').replace(/^Bearer\s+/i, '');
      if (!safeEqual(presented, token)) {
        res
          .status(401)
          .set('WWW-Authenticate', 'Bearer realm="SentinelOps docs"')
          .json({ statusCode: 401, code: 'UNAUTHENTICATED', message: 'Unauthorized' });
        return;
      }
      next();
    });
  }

  const document = SwaggerModule.createDocument(app, buildOpenApiConfig());

  SwaggerModule.setup('docs', app, document, {
    jsonDocumentUrl: 'docs/openapi.json',
    swaggerOptions: {
      persistAuthorization: true,
      tagsSorter: 'alpha',
      operationsSorter: 'alpha',
    },
  });
}
