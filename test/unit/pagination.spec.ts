import {
  cursorFilter,
  decodeCursor,
  encodeCursor,
  toPage,
} from '../../src/common/pagination/cursor';
import { type AppError, ErrorCode } from '../../src/common/errors/app-error';

describe('keyset pagination', () => {
  const position = { createdAt: new Date('2026-03-01T12:00:00.000Z'), id: 'a1b2c3' };

  describe('cursor encoding', () => {
    it('round-trips a position exactly', () => {
      const decoded = decodeCursor(encodeCursor(position));
      expect(decoded.id).toBe(position.id);
      expect(decoded.createdAt.toISOString()).toBe(position.createdAt.toISOString());
    });

    it('preserves millisecond precision', () => {
      // Losing milliseconds would make two rows created in the same second ambiguous, and
      // one of them unreachable.
      const precise = { createdAt: new Date('2026-03-01T12:00:00.123Z'), id: 'x' };
      expect(decodeCursor(encodeCursor(precise)).createdAt.toISOString()).toBe(
        '2026-03-01T12:00:00.123Z',
      );
    });

    it('is opaque and URL-safe', () => {
      // Clients must not be tempted to construct one by hand; the format is ours to change.
      expect(encodeCursor(position)).toMatch(/^[A-Za-z0-9_-]+$/);
    });

    it('handles ids containing the separator character', () => {
      const awkward = { createdAt: position.createdAt, id: 'a|b|c' };
      expect(decodeCursor(encodeCursor(awkward)).id).toBe('a|b|c');
    });

    it.each([['not-base64!!'], [''], ['aGVsbG8']])(
      'rejects the malformed cursor %p with a client error',
      (candidate) => {
        expect.assertions(2);
        try {
          decodeCursor(candidate);
        } catch (error) {
          expect((error as AppError).code).toBe(ErrorCode.VALIDATION_FAILED);
          expect((error as AppError).getStatus()).toBe(400);
        }
      },
    );

    it('rejects a cursor carrying an unparseable timestamp', () => {
      const forged = Buffer.from('not-a-date|some-id', 'utf8').toString('base64url');
      expect(() => decodeCursor(forged)).toThrow(/Cursor is not valid/);
    });
  });

  describe('cursorFilter', () => {
    it('selects strictly older rows when paging newest-first', () => {
      const filter = cursorFilter(position, 'desc') as { OR: Array<Record<string, unknown>> };

      expect(filter.OR).toHaveLength(2);
      expect(filter.OR[0]).toEqual({ createdAt: { lt: position.createdAt } });
      // The tie-breaker. Without it, rows sharing a timestamp would be returned twice or
      // skipped entirely.
      expect(filter.OR[1]).toEqual({ createdAt: position.createdAt, id: { lt: position.id } });
    });

    it('selects strictly newer rows when paging oldest-first', () => {
      const filter = cursorFilter(position, 'asc') as { OR: Array<Record<string, unknown>> };
      expect(filter.OR[0]).toEqual({ createdAt: { gt: position.createdAt } });
      expect(filter.OR[1]).toEqual({ createdAt: position.createdAt, id: { gt: position.id } });
    });
  });

  describe('toPage', () => {
    const row = (id: string, minute: number) => ({
      id,
      createdAt: new Date(`2026-03-01T12:${String(minute).padStart(2, '0')}:00.000Z`),
    });

    it('returns the page and a cursor when the over-fetched row is present', () => {
      // The repository asks for limit + 1; the extra row is the "is there more?" answer,
      // which avoids a second COUNT query over a large feed.
      const page = toPage([row('a', 3), row('b', 2), row('c', 1)], 2);

      expect(page.data.map((r) => r.id)).toEqual(['a', 'b']);
      expect(page.hasMore).toBe(true);
      expect(decodeCursor(page.nextCursor as string).id).toBe('b');
    });

    it('reports the end of the feed when fewer rows come back than the limit', () => {
      const page = toPage([row('a', 2), row('b', 1)], 5);
      expect(page.data).toHaveLength(2);
      expect(page.hasMore).toBe(false);
      expect(page.nextCursor).toBeNull();
    });

    it('treats exactly limit rows as the last page', () => {
      // Boundary worth pinning: exactly `limit` rows means the over-fetch found nothing
      // extra, so there is no next page.
      const page = toPage([row('a', 2), row('b', 1)], 2);
      expect(page.hasMore).toBe(false);
      expect(page.nextCursor).toBeNull();
    });

    it('handles an empty result', () => {
      expect(toPage([], 10)).toEqual({ data: [], hasMore: false, nextCursor: null });
    });

    it('produces a cursor that points at the last returned row', () => {
      const page = toPage([row('a', 3), row('b', 2), row('c', 1)], 2);
      const cursor = decodeCursor(page.nextCursor as string);

      const last = page.data[page.data.length - 1];
      expect(cursor.id).toBe(last?.id);
      expect(cursor.createdAt.toISOString()).toBe(last?.createdAt.toISOString());
    });
  });

  it('pages a synthetic feed exhaustively with no gaps or repeats', () => {
    // The property that matters end to end: walking the cursor chain visits every row
    // exactly once.
    const all = Array.from({ length: 47 }, (_, index) => ({
      id: `row-${String(index).padStart(3, '0')}`,
      createdAt: new Date(Date.UTC(2026, 2, 1, 0, 0, index)),
    })).sort((a, b) => b.createdAt.getTime() - a.createdAt.getTime());

    const seen: string[] = [];
    let cursor: string | null = null;
    const limit = 10;

    for (let guard = 0; guard < 20; guard += 1) {
      const after: string | null = cursor;
      const start: number =
        after === null ? 0 : all.findIndex((row) => row.id === decodeCursor(after).id) + 1;

      const page = toPage(all.slice(start, start + limit + 1), limit);

      seen.push(...page.data.map((row) => row.id));
      cursor = page.nextCursor;
      if (cursor === null) break;
    }

    expect(seen).toHaveLength(all.length);
    expect(new Set(seen).size).toBe(all.length);
    expect(seen).toEqual(all.map((r) => r.id));
  });
});
