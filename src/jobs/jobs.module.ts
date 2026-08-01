import { Global, Module } from '@nestjs/common';
import { AuditModule } from '../audit/audit.module';
import { DeadLetterService } from './dead-letter.service';
import { JobsController } from './jobs.controller';
import { QueueService } from './queue.service';

/**
 * Producer side only: queues, the dead-letter store and the operational API.
 *
 * Consumers live in WorkersModule, which is imported only when APP_ROLE allows this
 * process to run them. Keeping the split here is what lets an API instance enqueue work
 * without also picking it up.
 *
 * Global because almost every domain module enqueues something, and threading this
 * import through all of them adds noise without adding clarity.
 */
@Global()
@Module({
  imports: [AuditModule],
  controllers: [JobsController],
  providers: [QueueService, DeadLetterService],
  exports: [QueueService, DeadLetterService],
})
export class JobsModule {}
