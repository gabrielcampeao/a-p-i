import { Prisma } from '@prisma/client';

/**
 * Prisma reports constraint violations as generic errors with a code and a target list.
 * Callers that care about a specific constraint - "this fingerprint already has an open
 * incident", "this idempotency key is taken" - need to distinguish those from a real
 * failure, and doing it by string-matching the message in each service is how subtle
 * bugs get in.
 */

export const PrismaErrorCode = {
  UniqueViolation: 'P2002',
  ForeignKeyViolation: 'P2003',
  RecordNotFound: 'P2025',
  /** Raised by our own CHECK constraints and the audit-log trigger. */
  RawQueryFailed: 'P2010',
} as const;

function knownRequestError(error: unknown): Prisma.PrismaClientKnownRequestError | null {
  return error instanceof Prisma.PrismaClientKnownRequestError ? error : null;
}

export function isUniqueViolation(error: unknown, constraint?: string): boolean {
  const known = knownRequestError(error);
  if (!known || known.code !== PrismaErrorCode.UniqueViolation) return false;
  if (!constraint) return true;

  const target = known.meta?.['target'];
  if (typeof target === 'string') return target.includes(constraint);
  if (Array.isArray(target)) return target.some((field) => String(field).includes(constraint));
  return false;
}

export function isForeignKeyViolation(error: unknown): boolean {
  return knownRequestError(error)?.code === PrismaErrorCode.ForeignKeyViolation;
}

export function isRecordNotFound(error: unknown): boolean {
  return knownRequestError(error)?.code === PrismaErrorCode.RecordNotFound;
}
