import { Module } from '@nestjs/common';
import { AuditModule } from '../audit/audit.module';
import { PostmortemsController } from './postmortems.controller';
import { PostmortemsService } from './postmortems.service';

@Module({
  imports: [AuditModule],
  controllers: [PostmortemsController],
  providers: [PostmortemsService],
  exports: [PostmortemsService],
})
export class PostmortemsModule {}
