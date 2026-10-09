import type { JobsOptions } from 'bullmq';
import { jobId } from './job-id';
import { JobName, QueueName, type JobNameValue, type QueueNameValue } from './queue-names';

export type NotificationReason = 'escalation' | 'postmortem_reminder' | 'stale_incident';

export interface NotificationJobData {
  organizationId: string;
  userId: string;
  incidentId: string;
  reason: NotificationReason;
  level?: number;
  /**
   * Identity of the logical notification. The worker claims it in Postgres before
   * sending, so the same page is not sent twice however many times the job runs.
   */
  dedupeKey: string;
}

/**
 * Builds a notification job. The dedupe key and the BullMQ job id are the same string:
 * the job id stops a duplicate enqueue while BullMQ still remembers the job, and the
 * durable claim in notification_deliveries covers everything after that.
 */
export function notificationJob(
  data: Omit<NotificationJobData, 'dedupeKey'>,
  scope: Array<string | number>,
): [QueueNameValue, JobNameValue, NotificationJobData, JobsOptions] {
  const dedupeKey = jobId(data.reason, data.incidentId, data.userId, ...scope);
  return [
    QueueName.Notifications,
    JobName.DeliverNotification,
    { ...data, dedupeKey },
    { jobId: dedupeKey },
  ];
}
