import { Module } from '@nestjs/common';
import { AuditModule } from '../audit/audit.module';
import { JobsModule } from '../jobs/jobs.module';
import { PinnedHttpClient } from '../common/http/pinned-http-client';
import { WebhookDispatcher } from './webhook-dispatcher.service';
import { WebhooksController } from './webhooks.controller';
import { WebhooksService } from './webhooks.service';

@Module({
  imports: [AuditModule, JobsModule],
  controllers: [WebhooksController],
  providers: [WebhooksService, WebhookDispatcher, PinnedHttpClient],
  exports: [WebhooksService, WebhookDispatcher],
})
export class WebhooksModule {}
