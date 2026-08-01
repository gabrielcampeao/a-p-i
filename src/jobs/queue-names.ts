import type { JobsOptions } from 'bullmq';

/**
 * Queues are split by failure domain, not by feature.
 *
 * A webhook endpoint that has been down for an hour must not delay an escalation page,
 * and a slow maintenance sweep must not starve either. Separate queues mean separate
 * concurrency budgets and separate backlogs.
 */
export const QueueName = {
  Escalation: 'escalation',
  Notifications: 'notifications',
  WebhookDelivery: 'webhook-delivery',
  OutboxRelay: 'outbox-relay',
  Maintenance: 'maintenance',
} as const;

export type QueueNameValue = (typeof QueueName)[keyof typeof QueueName];

export const ALL_QUEUES: QueueNameValue[] = Object.values(QueueName);

export const JobName = {
  EscalateIncident: 'escalate-incident',
  DeliverNotification: 'deliver-notification',
  DeliverWebhook: 'deliver-webhook',
  RelayOutbox: 'relay-outbox',
  DetectStaleIncidents: 'detect-stale-incidents',
  RemindPostmortem: 'remind-postmortem',
  PurgeExpiredRecords: 'purge-expired-records',
} as const;

export type JobNameValue = (typeof JobName)[keyof typeof JobName];

/**
 * Retry policy.
 *
 * Exponential backoff with a 2s base: 2s, 4s, 8s, 16s, 32s. Fixed-delay retries against a
 * dependency that is already struggling are how a partial outage becomes a full one, and
 * a jittered exponential curve gives the dependency room to recover.
 *
 * Completed jobs are trimmed aggressively and failed jobs kept far longer, because a
 * failed job is evidence and a completed one is not.
 */
export const DEFAULT_JOB_OPTIONS: JobsOptions = {
  attempts: 5,
  backoff: { type: 'exponential', delay: 2_000 },
  removeOnComplete: { count: 1_000, age: 3_600 },
  removeOnFail: { count: 5_000, age: 7 * 24 * 3_600 },
};

/**
 * Escalation is time-critical and the work is cheap, so it gets more attempts over a
 * shorter curve: a transient database blip must not mean nobody is paged.
 */
export const ESCALATION_JOB_OPTIONS: JobsOptions = {
  ...DEFAULT_JOB_OPTIONS,
  attempts: 8,
  backoff: { type: 'exponential', delay: 1_000 },
};
