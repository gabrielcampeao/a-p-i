import { Module } from '@nestjs/common';
import { AuditModule } from '../audit/audit.module';
import { PasswordService } from '../common/crypto/password.service';
import { OrganizationsController } from './organizations.controller';
import { OrganizationsService } from './organizations.service';

@Module({
  imports: [AuditModule],
  controllers: [OrganizationsController],
  providers: [OrganizationsService, PasswordService],
  exports: [OrganizationsService],
})
export class OrganizationsModule {}
