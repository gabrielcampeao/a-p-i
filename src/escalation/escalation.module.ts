import { Module } from '@nestjs/common';
import { AuditModule } from '../audit/audit.module';
import { TeamsModule } from '../teams/teams.module';
import { EscalationPoliciesController } from './escalation-policies.controller';
import { EscalationPoliciesService } from './escalation-policies.service';
import { EscalationService } from './escalation.service';

@Module({
  imports: [AuditModule, TeamsModule],
  controllers: [EscalationPoliciesController],
  providers: [EscalationPoliciesService, EscalationService],
  exports: [EscalationPoliciesService, EscalationService],
})
export class EscalationModule {}
