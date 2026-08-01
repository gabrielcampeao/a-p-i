import { Module } from '@nestjs/common';
import { AuditModule } from '../audit/audit.module';
import { RunbooksController } from './runbooks.controller';
import { RunbooksService } from './runbooks.service';

@Module({
  imports: [AuditModule],
  controllers: [RunbooksController],
  providers: [RunbooksService],
  exports: [RunbooksService],
})
export class RunbooksModule {}
