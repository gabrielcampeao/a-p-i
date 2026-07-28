/**
 * The event vocabulary shared by the outbox, the webhook dispatcher and the audit log.
 *
 * These names are part of the public contract - customers subscribe to them - so they
 * are versioned by addition only: new events may appear, existing ones never change
 * shape without a new name.
 */
export const DomainEvent = {
  IncidentCreated: 'incident.created',
  IncidentUpdated: 'incident.updated',
  IncidentAcknowledged: 'incident.acknowledged',
  IncidentEscalated: 'incident.escalated',
  IncidentResolved: 'incident.resolved',
  IncidentClosed: 'incident.closed',
  AlertCreated: 'alert.created',
  PostmortemPublished: 'postmortem.published',
} as const;

export type DomainEventType = (typeof DomainEvent)[keyof typeof DomainEvent];

export const ALL_DOMAIN_EVENTS: DomainEventType[] = Object.values(DomainEvent);

export function isDomainEvent(value: string): value is DomainEventType {
  return (ALL_DOMAIN_EVENTS as string[]).includes(value);
}

/**
 * What a subscriber receives. `id` is stable across retries so a receiver can deduplicate,
 * and it is the same id we sign - which is what makes replay detection possible on their
 * side as well as ours.
 */
export interface WebhookEnvelope {
  id: string;
  type: DomainEventType;
  createdAt: string;
  organizationId: string;
  data: Record<string, unknown>;
}
