import { IncidentStatus } from '@prisma/client';
import { ErrorCode, UnprocessableError } from '../../common/errors/app-error';

/**
 * The incident lifecycle, as data.
 *
 * Every allowed move is in this table and nowhere else. Encoding it as a graph rather
 * than as conditionals in the update handler means the rules are testable in isolation,
 * and that a second write path - the escalation worker, the alert ingester - cannot
 * accidentally permit a move the HTTP handler forbids.
 *
 *      TRIGGERED --> INVESTIGATING --> IDENTIFIED --> MITIGATING --> RESOLVED --> CLOSED
 *                         ^                |              |             |
 *                         +----------------+              |             |
 *                                          +--------------+             |
 *                         (any active state may resolve directly) ------+
 *
 * Backward moves within the active phase are deliberate: mitigation that fails genuinely
 * returns the incident to IDENTIFIED, and pretending otherwise makes responders lie to
 * the tool. Reopening after RESOLVED is not allowed - a resolved incident that recurs is
 * a new incident, which keeps MTTR honest and keeps the postmortem attached to a
 * finished timeline.
 */
const TRANSITIONS: Readonly<Record<IncidentStatus, readonly IncidentStatus[]>> = {
  [IncidentStatus.TRIGGERED]: [IncidentStatus.INVESTIGATING, IncidentStatus.RESOLVED],
  [IncidentStatus.INVESTIGATING]: [
    IncidentStatus.IDENTIFIED,
    IncidentStatus.MITIGATING,
    IncidentStatus.RESOLVED,
  ],
  [IncidentStatus.IDENTIFIED]: [
    IncidentStatus.MITIGATING,
    IncidentStatus.INVESTIGATING,
    IncidentStatus.RESOLVED,
  ],
  [IncidentStatus.MITIGATING]: [IncidentStatus.IDENTIFIED, IncidentStatus.RESOLVED],
  [IncidentStatus.RESOLVED]: [IncidentStatus.CLOSED],
  [IncidentStatus.CLOSED]: [],
};

/** States in which responders are still working the incident. */
export const ACTIVE_STATUSES: readonly IncidentStatus[] = [
  IncidentStatus.TRIGGERED,
  IncidentStatus.INVESTIGATING,
  IncidentStatus.IDENTIFIED,
  IncidentStatus.MITIGATING,
];

export function isActive(status: IncidentStatus): boolean {
  return ACTIVE_STATUSES.includes(status);
}

export function isTerminal(status: IncidentStatus): boolean {
  return TRANSITIONS[status].length === 0;
}

export function allowedTransitions(from: IncidentStatus): readonly IncidentStatus[] {
  return TRANSITIONS[from];
}

export function canTransition(from: IncidentStatus, to: IncidentStatus): boolean {
  return TRANSITIONS[from].includes(to);
}

/**
 * Throws unless the move is legal. The error names both states and lists what would have
 * been allowed, because "invalid transition" alone forces the caller to go and read our
 * source to find out what to do instead.
 */
export function assertTransition(from: IncidentStatus, to: IncidentStatus): void {
  if (from === to) {
    throw new UnprocessableError(
      ErrorCode.INCIDENT_INVALID_TRANSITION,
      `Incident is already ${from}`,
      { details: { from, to } },
    );
  }

  if (!canTransition(from, to)) {
    throw new UnprocessableError(
      ErrorCode.INCIDENT_INVALID_TRANSITION,
      `Incident cannot transition from ${from} to ${to}`,
      { details: { from, to, allowed: allowedTransitions(from) } },
    );
  }
}

/**
 * The timestamp side-effects of a transition, as a patch to apply to the row.
 *
 * A patch rather than a full object on purpose: CLOSED must set closed_at while leaving
 * resolved_at alone, and a function returning both fields would invite a caller to write
 * resolved_at = null, which the incidents_resolved_matches_status CHECK constraint
 * rejects outright.
 */
export interface LifecycleTimestampPatch {
  resolvedAt?: Date;
  closedAt?: Date;
  acknowledgedAt?: Date;
}

export function timestampsForTransition(
  to: IncidentStatus,
  at: Date,
): LifecycleTimestampPatch {
  switch (to) {
    case IncidentStatus.RESOLVED:
      return { resolvedAt: at };
    case IncidentStatus.CLOSED:
      return { closedAt: at };
    default:
      return {};
  }
}
