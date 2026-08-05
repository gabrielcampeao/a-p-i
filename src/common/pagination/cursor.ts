import { BadRequestError, ErrorCode } from '../errors/app-error';

export interface CursorPosition {
  createdAt: Date;
  id: string;
}

/**
 * Keyset pagination over (created_at, id).
 *
 * Offset pagination is wrong for incident and audit feeds for two reasons: OFFSET makes
 * Postgres walk and discard every skipped row, so page 500 costs 500 pages of work; and
 * rows inserted while a client pages cause items to be shown twice or skipped entirely.
 * A keyset cursor is O(1) per page against the (organization_id, created_at, id) index
 * and is stable under concurrent writes.
 *
 * created_at alone is not unique, so id breaks ties - otherwise two incidents created in
 * the same millisecond would make one of them unreachable.
 */

export function encodeCursor(position: CursorPosition): string {
  return Buffer.from(`${position.createdAt.toISOString()}|${position.id}`, 'utf8').toString(
    'base64url',
  );
}

export function decodeCursor(cursor: string): CursorPosition {
  const invalid = () =>
    new BadRequestError(ErrorCode.VALIDATION_FAILED, 'Cursor is not valid', {
      details: { parameter: 'cursor' },
    });

  // Buffer.from never throws for base64url - it ignores characters outside the alphabet -
  // so a malformed cursor is caught by the structural checks below rather than by a
  // try/catch that could never fire.
  const decoded = Buffer.from(cursor, 'base64url').toString('utf8');

  const separator = decoded.indexOf('|');
  if (separator === -1) throw invalid();

  const timestamp = new Date(decoded.slice(0, separator));
  const id = decoded.slice(separator + 1);

  if (Number.isNaN(timestamp.getTime()) || !id) throw invalid();
  return { createdAt: timestamp, id };
}

export type SortDirection = 'asc' | 'desc';

/**
 * Builds the keyset predicate. For descending order (newest first, the default for every
 * feed in this API) the next page is everything strictly "older" than the cursor.
 */
export function cursorFilter(
  position: CursorPosition,
  direction: SortDirection,
): Record<string, unknown> {
  const comparator = direction === 'desc' ? 'lt' : 'gt';

  return {
    OR: [
      { createdAt: { [comparator]: position.createdAt } },
      { createdAt: position.createdAt, id: { [comparator]: position.id } },
    ],
  };
}

export interface Page<T> {
  data: T[];
  nextCursor: string | null;
  hasMore: boolean;
}

/**
 * Turns an over-fetched result set (limit + 1 rows) into a page. Fetching one extra row
 * is how we answer "is there more?" without a second COUNT query, which on a large
 * partitioned feed costs more than the page itself.
 */
export function toPage<T extends CursorPosition>(rows: T[], limit: number): Page<T> {
  const hasMore = rows.length > limit;
  const data = hasMore ? rows.slice(0, limit) : rows;
  const last = data[data.length - 1];

  return {
    data,
    hasMore,
    nextCursor: hasMore && last ? encodeCursor(last) : null,
  };
}
