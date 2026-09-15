import { Injectable, Logger } from '@nestjs/common';
import { EscalationTargetType, type Incident, IncidentSeverity } from '@prisma/client';
import { PrismaService } from '../database/prisma.service';
import { QueueService } from '../jobs/queue.service';
import { ESCALATION_JOB_OPTIONS, JobName, QueueName } from '../jobs/queue-names';
import { jobId } from '../jobs/job-id';

export interface EscalateJobData {
  incidentId: string;
  organizationId: string;
  /** Rung being fired, 1-based. */
  level: number;
  /** Which pass over the ladder, for policies with repeatCount > 0. */
  round: number;
}

/**
 * Scheduling side of escalation. The work itself happens in EscalationProcessor; this
 * class decides when the next page is due and keeps the job ids predictable.
 */
@Injectable()
export class EscalationService {
  private readonly logger = new Logger(EscalationService.name);

  constructor(
    private readonly prisma: PrismaService,
    private readonly queues: QueueService,
  ) {}

  /**
   * Arms the first rung for a newly opened incident.
   *
   * SEV1 skips the configured wait on the first level. A policy that says "wait 5
   * minutes" is written with routine pages in mind; when the whole payment path is down,
   * five minutes of silence is the wrong default, so the highest severity starts the
   * ladder immediately and then follows the configured delays from level two onward.
   */
  async scheduleFirstEscalation(
    incident: Pick<
      Incident,
      'id' | 'organizationId' | 'severity' | 'escalationPolicyId' | 'triggeredAt'
    >,
  ): Promise<void> {
    if (!incident.escalationPolicyId) return;

    const firstLevel = await this.prisma.escalationLevel.findFirst({
      where: { policyId: incident.escalationPolicyId, position: 1 },
      select: { delayMinutes: true },
    });
    if (!firstLevel) return;

    // Measured from when the incident was triggered, not from now, so re-arming a lost
    // job later does not push the page back by a whole extra delay.
    const configuredMs =
      incident.severity === IncidentSeverity.SEV1 ? 0 : firstLevel.delayMinutes * 60_000;
    const delayMs = configuredMs - (Date.now() - incident.triggeredAt.getTime());

    await this.schedule(
      {
        incidentId: incident.id,
        organizationId: incident.organizationId,
        level: 1,
        round: 0,
      },
      delayMs,
    );
  }

  /**
   * Enqueues one escalation step.
   *
   * The job id is derived from (incident, round, level), which makes the enqueue
   * idempotent: a retry of the scheduling code, or two workers racing to arm the same
   * rung, still produce one job. This is the producer half of "an escalation job that
   * runs twice must not page twice" - the consumer half is a conditional update in the
   * processor.
   */
  async schedule(data: EscalateJobData, delayMs: number): Promise<void> {
    await this.queues.enqueue(QueueName.Escalation, JobName.EscalateIncident, data, {
      ...ESCALATION_JOB_OPTIONS,
      delay: Math.max(0, delayMs),
      jobId: this.jobId(data),
    });
  }

  /**
   * Cancels any pending escalation for an incident.
   *
   * Best-effort by design: the processor re-reads the incident and stops on its own if
   * the incident is acknowledged or closed, so a job that slips through here is still
   * harmless. Removing it just saves the wake-up.
   */
  async cancelFor(incidentId: string): Promise<void> {
    try {
      const queue = this.queues.queue(QueueName.Escalation);
      const delayed = await queue.getDelayed(0, 500);

      await Promise.all(
        delayed
          .filter((job) => (job.data as EscalateJobData).incidentId === incidentId)
          .map((job) => job.remove()),
      );
    } catch (error) {
      this.logger.warn(
        `Could not cancel escalation jobs for incident ${incidentId}: ${(error as Error).message}`,
      );
    }
  }

  /**
   * Expands a ladder rung into the users who should be notified. Team targets are
   * flattened to their members, and the result is deduplicated - somebody who is both
   * named directly and a member of a targeted team gets paged once.
   */
  async resolveTargets(policyId: string, level: number): Promise<string[]> {
    const rung = await this.prisma.escalationLevel.findFirst({
      where: { policyId, position: level },
      include: { targets: true },
    });
    if (!rung) return [];

    const userIds = new Set<string>();
    const teamIds: string[] = [];

    for (const target of rung.targets) {
      if (target.type === EscalationTargetType.USER && target.userId) userIds.add(target.userId);
      if (target.type === EscalationTargetType.TEAM && target.teamId) teamIds.push(target.teamId);
    }

    if (teamIds.length > 0) {
      const members = await this.prisma.teamMember.findMany({
        where: { teamId: { in: teamIds } },
        select: { userId: true },
        distinct: ['userId'],
      });
      for (const member of members) userIds.add(member.userId);
    }

    return [...userIds];
  }

  /**
   * Works out what comes after the rung that just fired: the next level, a repeat of the
   * ladder from the top, or nothing.
   */
  async nextStep(
    policyId: string,
    level: number,
    round: number,
  ): Promise<{ level: number; round: number; delayMs: number } | null> {
    const policy = await this.prisma.escalationPolicy.findUnique({
      where: { id: policyId },
      include: { levels: { orderBy: { position: 'asc' } } },
    });
    if (!policy) return null;

    const next = policy.levels.find((rung) => rung.position === level + 1);
    if (next) {
      return { level: next.position, round, delayMs: next.delayMinutes * 60_000 };
    }

    if (round < policy.repeatCount) {
      const first = policy.levels[0];
      if (!first) return null;
      return { level: first.position, round: round + 1, delayMs: first.delayMinutes * 60_000 };
    }

    return null;
  }

  private jobId(data: EscalateJobData): string {
    return jobId('escalate', data.incidentId, data.round, data.level);
  }
}
