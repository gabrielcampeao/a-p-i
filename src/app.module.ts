import {
  type MiddlewareConsumer,
  Module,
  type NestModule,
  type DynamicModule,
} from '@nestjs/common';
import { APP_FILTER, APP_GUARD, APP_INTERCEPTOR, APP_PIPE } from '@nestjs/core';
import { LoggerModule } from 'nestjs-pino';
import { AppConfigModule } from './config/config.module';
import { AppConfigService } from './config/app-config.service';
import { appRoleFromEnv } from './config/app-role';
import { DatabaseModule } from './database/database.module';
import { MetricsModule } from './metrics/metrics.module';
import { HttpMetricsMiddleware } from './metrics/http-metrics.middleware';
import { CommonModule } from './common/common.module';
import { buildLoggerParams } from './common/logging/logger.config';
import { RequestContextMiddleware } from './common/middleware/request-context.middleware';
import { AllExceptionsFilter } from './common/filters/all-exceptions.filter';
import { IdempotencyInterceptor } from './common/idempotency/idempotency.interceptor';
import { RateLimitGuard } from './common/rate-limit/rate-limit.guard';
import { buildValidationPipe } from './common/validation/validation.pipe';
import { AuthModule } from './auth/auth.module';
import { AuthenticationGuard } from './auth/guards/authentication.guard';
import { PermissionsGuard } from './auth/guards/permissions.guard';
import { ApiKeysModule } from './api-keys/api-keys.module';
import { AuditModule } from './audit/audit.module';
import { OrganizationsModule } from './organizations/organizations.module';
import { ServicesModule } from './services/services.module';
import { TeamsModule } from './teams/teams.module';
import { EscalationModule } from './escalation/escalation.module';
import { IncidentsModule } from './incidents/incidents.module';
import { AlertsModule } from './alerts/alerts.module';
import { RunbooksModule } from './runbooks/runbooks.module';
import { PostmortemsModule } from './postmortems/postmortems.module';
import { WebhooksModule } from './webhooks/webhooks.module';
import { JobsModule } from './jobs/jobs.module';
import { WorkersModule } from './jobs/workers/workers.module';
import { HealthModule } from './health/health.module';

/**
 * A modular monolith: one deployable, but modules that only talk to each other through
 * exported services, never by reaching into each other's tables. If any of these ever
 * needs to become its own service, the seam is already where it would have to be cut.
 *
 * Cross-cutting concerns are registered once here rather than decorated onto every
 * controller, which is what makes them impossible to forget: authentication, permissions
 * and rate limiting are on by default and have to be opted out of explicitly.
 */
function workerModules(): DynamicModule[] | never[] {
  // Read at module-definition time rather than injected, because module imports are
  // resolved before any provider exists. This is what makes APP_ROLE a real topology
  // switch instead of a flag that changes nothing.
  return appRoleFromEnv() === 'api' ? [] : [WorkersModule as unknown as DynamicModule];
}

@Module({
  imports: [
    AppConfigModule,
    LoggerModule.forRootAsync({
      inject: [AppConfigService],
      useFactory: (config: AppConfigService) => buildLoggerParams(config),
    }),
    DatabaseModule,
    MetricsModule,
    CommonModule,
    JobsModule,
    AuditModule,
    ApiKeysModule,
    AuthModule,
    OrganizationsModule,
    ServicesModule,
    TeamsModule,
    EscalationModule,
    IncidentsModule,
    AlertsModule,
    RunbooksModule,
    PostmortemsModule,
    WebhooksModule,
    HealthModule,
    ...workerModules(),
  ],
  providers: [
    { provide: APP_PIPE, useFactory: buildValidationPipe },
    { provide: APP_FILTER, useClass: AllExceptionsFilter },
    // Guard order is the execution order. Authentication first, so the rate limiter can
    // bucket by principal rather than by IP; permissions last, once we know who the
    // caller is and that they are within their budget.
    { provide: APP_GUARD, useClass: AuthenticationGuard },
    { provide: APP_GUARD, useClass: RateLimitGuard },
    { provide: APP_GUARD, useClass: PermissionsGuard },
    { provide: APP_INTERCEPTOR, useClass: IdempotencyInterceptor },
  ],
})
export class AppModule implements NestModule {
  configure(consumer: MiddlewareConsumer): void {
    // Both run before the guards. That ordering is what gives an authentication failure a
    // request id, and what makes 401s and 404s visible in the request metrics at all -
    // neither ever reaches an interceptor.
    consumer.apply(RequestContextMiddleware, HttpMetricsMiddleware).forRoutes('*path');
  }
}
