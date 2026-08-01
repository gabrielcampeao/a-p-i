import { IncidentStatus } from '@prisma/client';
import {
  ACTIVE_STATUSES,
  allowedTransitions,
  assertTransition,
  canTransition,
  isActive,
  isTerminal,
  timestampsForTransition,
} from '../../src/incidents/domain/incident-state-machine';
import { type AppError, ErrorCode } from '../../src/common/errors/app-error';

const ALL_STATUSES = Object.values(IncidentStatus);

describe('incident state machine', () => {
  describe('the documented happy path', () => {
    const chain: Array<[IncidentStatus, IncidentStatus]> = [
      [IncidentStatus.TRIGGERED, IncidentStatus.INVESTIGATING],
      [IncidentStatus.INVESTIGATING, IncidentStatus.IDENTIFIED],
      [IncidentStatus.IDENTIFIED, IncidentStatus.MITIGATING],
      [IncidentStatus.MITIGATING, IncidentStatus.RESOLVED],
      [IncidentStatus.RESOLVED, IncidentStatus.CLOSED],
    ];

    it.each(chain)('allows %s -> %s', (from, to) => {
      expect(canTransition(from, to)).toBe(true);
      expect(() => assertTransition(from, to)).not.toThrow();
    });
  });

  describe('transitions that must be rejected', () => {
    it('refuses to reopen a resolved incident', () => {
      // A recurrence is a new incident. Reopening would silently corrupt MTTR and leave
      // the postmortem attached to a timeline that keeps growing.
      expect(canTransition(IncidentStatus.RESOLVED, IncidentStatus.INVESTIGATING)).toBe(false);

      expect(() => assertTransition(IncidentStatus.RESOLVED, IncidentStatus.INVESTIGATING)).toThrow(
        /cannot transition from RESOLVED to INVESTIGATING/,
      );
    });

    it('treats CLOSED as terminal', () => {
      expect(isTerminal(IncidentStatus.CLOSED)).toBe(true);
      expect(allowedTransitions(IncidentStatus.CLOSED)).toHaveLength(0);

      for (const target of ALL_STATUSES) {
        expect(canTransition(IncidentStatus.CLOSED, target)).toBe(false);
      }
    });

    it('rejects skipping straight from TRIGGERED to CLOSED', () => {
      expect(canTransition(IncidentStatus.TRIGGERED, IncidentStatus.CLOSED)).toBe(false);
    });

    it('rejects a no-op transition with a distinct message', () => {
      expect(() =>
        assertTransition(IncidentStatus.INVESTIGATING, IncidentStatus.INVESTIGATING),
      ).toThrow(/already INVESTIGATING/);
    });

    it('reports a machine-readable code and the allowed alternatives', () => {
      expect.assertions(3);
      try {
        assertTransition(IncidentStatus.RESOLVED, IncidentStatus.TRIGGERED);
      } catch (error) {
        const appError = error as AppError;
        expect(appError.code).toBe(ErrorCode.INCIDENT_INVALID_TRANSITION);
        expect(appError.getStatus()).toBe(422);
        expect(appError.details).toMatchObject({
          from: IncidentStatus.RESOLVED,
          to: IncidentStatus.TRIGGERED,
          allowed: [IncidentStatus.CLOSED],
        });
      }
    });
  });

  describe('recovery paths within the active phase', () => {
    it('lets a failed mitigation fall back to IDENTIFIED', () => {
      expect(canTransition(IncidentStatus.MITIGATING, IncidentStatus.IDENTIFIED)).toBe(true);
    });

    it('lets a wrong diagnosis return to INVESTIGATING', () => {
      expect(canTransition(IncidentStatus.IDENTIFIED, IncidentStatus.INVESTIGATING)).toBe(true);
    });

    it('allows resolving directly from any active state', () => {
      for (const status of ACTIVE_STATUSES) {
        expect(canTransition(status, IncidentStatus.RESOLVED)).toBe(true);
      }
    });
  });

  describe('graph invariants', () => {
    it('classifies exactly the non-terminal working states as active', () => {
      expect(ACTIVE_STATUSES).toEqual([
        IncidentStatus.TRIGGERED,
        IncidentStatus.INVESTIGATING,
        IncidentStatus.IDENTIFIED,
        IncidentStatus.MITIGATING,
      ]);
      expect(isActive(IncidentStatus.RESOLVED)).toBe(false);
      expect(isActive(IncidentStatus.CLOSED)).toBe(false);
    });

    it('never lists a state as a transition to itself', () => {
      for (const status of ALL_STATUSES) {
        expect(allowedTransitions(status)).not.toContain(status);
      }
    });

    it('can reach every state from TRIGGERED', () => {
      // Guards against a future edit orphaning a status - one that exists in the enum
      // but that no incident can ever actually enter.
      const reached = new Set<IncidentStatus>([IncidentStatus.TRIGGERED]);
      const queue: IncidentStatus[] = [IncidentStatus.TRIGGERED];

      while (queue.length > 0) {
        const current = queue.shift() as IncidentStatus;
        for (const next of allowedTransitions(current)) {
          if (!reached.has(next)) {
            reached.add(next);
            queue.push(next);
          }
        }
      }

      expect([...reached].sort()).toEqual([...ALL_STATUSES].sort());
    });
  });

  describe('lifecycle timestamps', () => {
    const at = new Date('2026-03-01T12:00:00.000Z');

    it('stamps resolvedAt on RESOLVED and nothing else', () => {
      expect(timestampsForTransition(IncidentStatus.RESOLVED, at)).toEqual({ resolvedAt: at });
    });

    it('stamps only closedAt on CLOSED, leaving resolvedAt untouched', () => {
      // Returning resolvedAt: null here would violate incidents_resolved_matches_status.
      const patch = timestampsForTransition(IncidentStatus.CLOSED, at);
      expect(patch).toEqual({ closedAt: at });
      expect('resolvedAt' in patch).toBe(false);
    });

    it('stamps nothing for transitions within the active phase', () => {
      for (const status of ACTIVE_STATUSES) {
        expect(timestampsForTransition(status, at)).toEqual({});
      }
    });
  });
});
