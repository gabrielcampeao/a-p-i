import { Module } from '@nestjs/common';
import { AuditModule } from '../audit/audit.module';
import { PasswordService } from '../common/crypto/password.service';
import { InvitationsController } from './invitations.controller';
import { OrganizationsController } from './organizations.controller';
import { OrganizationsService } from './organizations.service';

@Module({
  imports: [AuditModule],
  controllers: [OrganizationsController, InvitationsController],
  providers: [OrganizationsService, PasswordService],
  exports: [OrganizationsService],
})
export class OrganizationsModule {}
