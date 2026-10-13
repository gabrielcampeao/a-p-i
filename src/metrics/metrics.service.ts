import { Injectable } from '@nestjs/common';
import { Counter, Gauge, Histogram, Registry, collectDefaultMetrics } from 'prom-client';

/**
 * Owns the Prometheus registry. A private registry rather than the global default keeps
 * tests isolated - two application instances in one Jest process would otherwise fight
 * over metric names.
 *
 * Label discipline: every label here has a small, bounded set of values, and the bound is
 * enforced rather than assumed. Route templates are used instead of raw paths, because a
 * label whose value contains an incident id creates one time series per incident and
 * eventually takes the scrape down. User-supplied values are normalised before they reach
 * a label - see toAlertSourceLabel for the alert `source` dimension.
 */
@Injectable()
export class MetricsService {
  readonly registry = new Registry();

  readonly httpRequests = new Counter({
    name: 'sentinelops_http_requests_total',
    help: 'HTTP requests handled, by route template and status class.',
    labelNames: ['method', 'route', 'status'] as const,
    registers: [this.registry],
  });

  readonly httpDuration = new Histogram({
    name: 'sentinelops_http_request_duration_seconds',
    help: 'HTTP request latency.',
    labelNames: ['method', 'route', 'status'] as const,
    // Tuned for an API where anything past a second is already pathological.
    buckets: [0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5],
    registers: [this.registry],
  });

  readonly httpErrors = new Counter({
    name: 'sentinelops_http_errors_total',
    help: 'Responses with a 4xx or 5xx status, by error code.',
    labelNames: ['route', 'status', 'code'] as const,
    registers: [this.registry],
  });

  readonly activeIncidents = new Gauge({
    name: 'sentinelops_incidents_active',
    help: 'Incidents not yet resolved, by severity.',
    labelNames: ['severity'] as const,
    registers: [this.registry],
  });

  readonly incidentsCreated = new Counter({
    name: 'sentinelops_incidents_created_total',
    help: 'Incidents opened, by severity and origin.',
    labelNames: ['severity', 'origin'] as const,
    registers: [this.registry],
  });

  readonly incidentTransitions = new Counter({
    name: 'sentinelops_incident_transitions_total',
    help: 'Incident status transitions, by source and target state.',
    labelNames: ['from', 'to'] as const,
    registers: [this.registry],
  });

  readonly alertsIngested = new Counter({
    name: 'sentinelops_alerts_ingested_total',
    help:
      'Alerts accepted at the ingestion endpoint, by source and deduplication outcome. ' +
      'The source label is normalised to a bounded set; see src/alerts/alert-source.ts.',
    labelNames: ['source', 'outcome'] as const,
    registers: [this.registry],
  });

  readonly escalations = new Counter({
    name: 'sentinelops_escalations_total',
    help: 'Escalation levels fired.',
    labelNames: ['level'] as const,
    registers: [this.registry],
  });

  readonly queueDepth = new Gauge({
    name: 'sentinelops_queue_depth',
    help: 'Jobs in a queue, by state.',
    labelNames: ['queue', 'state'] as const,
    registers: [this.registry],
  });

  readonly jobsProcessed = new Counter({
    name: 'sentinelops_jobs_processed_total',
    help: 'Job executions, by queue, job name and outcome.',
    labelNames: ['queue', 'job', 'outcome'] as const,
    registers: [this.registry],
  });

  readonly jobDuration = new Histogram({
    name: 'sentinelops_job_duration_seconds',
    help: 'Job execution time.',
    labelNames: ['queue', 'job'] as const,
    buckets: [0.01, 0.05, 0.1, 0.5, 1, 5, 15, 60],
    registers: [this.registry],
  });

  readonly deadLetterJobs = new Counter({
    name: 'sentinelops_dead_letter_jobs_total',
    help: 'Jobs that exhausted their retries and were written to the dead-letter store.',
    labelNames: ['queue', 'job'] as const,
    registers: [this.registry],
  });

  readonly notifications = new Counter({
    name: 'sentinelops_notifications_total',
    help: 'Notification attempts, by reason and outcome (sent, duplicate, failed).',
    labelNames: ['reason', 'outcome'] as const,
    registers: [this.registry],
  });

  readonly webhookDeliveries = new Counter({
    name: 'sentinelops_webhook_deliveries_total',
    help: 'Outbound webhook attempts, by outcome.',
    labelNames: ['outcome'] as const,
    registers: [this.registry],
  });

  readonly webhookDuration = new Histogram({
    name: 'sentinelops_webhook_duration_seconds',
    help: 'Outbound webhook round-trip time.',
    buckets: [0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10],
    registers: [this.registry],
  });

  readonly databaseDuration = new Histogram({
    name: 'sentinelops_database_query_duration_seconds',
    help: 'Latency of the readiness probes (operation: database_ping, redis_ping).',
    labelNames: ['operation'] as const,
    buckets: [0.001, 0.005, 0.01, 0.05, 0.1, 0.5, 1],
    registers: [this.registry],
  });

  readonly dependencyUp = new Gauge({
    name: 'sentinelops_dependency_up',
    help: 'Last observed health of an external dependency (1 healthy, 0 unhealthy).',
    labelNames: ['dependency'] as const,
    registers: [this.registry],
  });

  readonly rateLimiterFailOpen = new Counter({
    name: 'sentinelops_rate_limiter_fail_open_total',
    help: 'Requests allowed without a rate-limit check because Redis was unavailable.',
    registers: [this.registry],
  });

  readonly rateLimited = new Counter({
    name: 'sentinelops_rate_limited_total',
    help: 'Requests rejected by the rate limiter, by policy.',
    labelNames: ['policy'] as const,
    registers: [this.registry],
  });

  readonly escalationScheduleFailures = new Counter({
    name: 'sentinelops_escalation_schedule_failures_total',
    help: 'Incidents committed without an escalation job; the maintenance sweep re-arms them.',
    registers: [this.registry],
  });

  readonly authFailures = new Counter({
    name: 'sentinelops_auth_failures_total',
    help: 'Authentication failures, by reason. A spike in refresh_reuse is a live incident.',
    labelNames: ['reason'] as const,
    registers: [this.registry],
  });

  constructor() {
    collectDefaultMetrics({ register: this.registry, prefix: 'sentinelops_' });
  }

  render(): Promise<string> {
    return this.registry.metrics();
  }

  get contentType(): string {
    return this.registry.contentType;
  }
}
