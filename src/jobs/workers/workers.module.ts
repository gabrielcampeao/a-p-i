import { Logger, Module, type OnApplicationBootstrap } from '@nestjs/common';
import { AlertsModule } from '../../alerts/alerts.module';
import { EscalationModule } from '../../escalation/escalation.module';
import { IncidentsModule } from '../../incidents/incidents.module';
import { PostmortemsModule } from '../../postmortems/postmortems.module';
import { WebhooksModule } from '../../webhooks/webhooks.module';
import { OutboxService } from '../../common/events/outbox.service';
import { NotificationTransport } from '../notification-transport';
import { QueueService } from '../queue.service';
import { EscalationWorker } from './escalation.worker';
import { MaintenanceWorker } from './maintenance.worker';
import { NotificationWorker } from './notification.worker';
import { OutboxRelayWorker } from './outbox-relay.worker';
import { WebhookDeliveryWorker } from './webhook-delivery.worker';

/**
 * The consumer half of the queue system.
 *
 * Imported only when APP_ROLE is `worker` or `all`. That is the whole mechanism behind
 * running the API and the workers as separate deployments: they are the same image and
 * the same code, and the role decides which half comes up.
 */
@Module({
  imports: [EscalationModule, WebhooksModule, PostmortemsModule, AlertsModule, IncidentsModule],
  providers: [
    OutboxService,
    NotificationTransport,
    EscalationWorker,
    WebhookDeliveryWorker,
    NotificationWorker,
    OutboxRelayWorker,
    MaintenanceWorker,
  ],
})
export class WorkersModule implements OnApplicationBootstrap {
  private readonly logger = new Logger(WorkersModule.name);

  constructor(private readonly queues: QueueService) {}

  async onApplicationBootstrap(): Promise<void> {
    // Registered from the worker side so an API-only deployment does not install
    // schedules for consumers that are not running.
    await this.queues.registerRepeatableJobs();
    this.logger.log('Background workers are running');
  }
}
