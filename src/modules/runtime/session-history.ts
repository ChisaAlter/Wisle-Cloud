import { and, asc, desc, eq, gt, gte, lt, lte, ne, type SQL } from 'drizzle-orm';
import type { SqliteDb } from '../../db/index.js';
import { spaceSessionEvents as log } from '../../db/schema.js';
import { isAppendOperation } from './event-links.js';
import type { SpaceSessionEventView } from './session-service.js';

export interface HistoryWindow {
  afterSeq?: number;
  beforeSeq?: number;
  throughSeq?: number;
  maxMessages?: number;
  turnWindow?: { minMessages: number; minTurns: number };
}

export interface HistoryPage {
  events: SpaceSessionEventView[];
  hasMore: boolean;
}

// Match session/page. Count appended messages, not tool records or replacements.
// Seek on (session_id, seq) and read only metadata until the first record outside
// the page. A source group can reach further back than its displayed message.
function pageStart(db: SqliteDb, range: SQL, request: HistoryWindow): number | undefined {
  if (request.maxMessages === undefined) return;
  const { turnWindow } = request;
  let messages = 0;
  let turns = 0;
  let before: number | undefined;
  let cut: number | undefined;
  const batchSize = 128;
  for (;;) {
    const rows = db.select({
      seq: log.seq, type: log.type, operation: log.surfaceOpJson, sources: log.sourceEventSeqsJson,
    }).from(log).where(and(range, before === undefined ? undefined : lt(log.seq, before)))
      .orderBy(desc(log.seq)).limit(batchSize).all();
    for (const row of rows) {
      if (cut !== undefined) {
        if (row.seq < cut) return cut;
        continue;
      }
      if (turnWindow && row.type === 'turn/start') {
        turns++;
        if (messages >= turnWindow.minMessages && turns >= turnWindow.minTurns) cut = row.seq;
      }
      if (row.type !== 'user/message' && row.type !== 'assistant/message') continue;
      // Older journals can omit the implicit append operation.
      if (row.operation && !isAppendOperation(JSON.parse(row.operation))) continue;
      if (++messages === request.maxMessages) {
        cut = row.seq;
        if (row.sources) {
          for (const source of JSON.parse(row.sources) as number[]) cut = Math.min(cut, source);
        }
      }
    }
    // No visible record precedes the cut. This page owns the start of the log.
    if (rows.length < batchSize) return;
    before = rows[rows.length - 1]!.seq;
  }
}

/** Read only after the Session service has checked membership and placement. */
export function readSessionHistory(db: SqliteDb, sessionId: string, request: HistoryWindow): HistoryPage {
  const range = and(
    eq(log.sessionId, sessionId),
    ne(log.type, 'assistant/chunk'),
    request.afterSeq === undefined ? undefined : gt(log.seq, request.afterSeq),
    request.beforeSeq === undefined ? undefined : lt(log.seq, request.beforeSeq),
    request.throughSeq === undefined ? undefined : lte(log.seq, request.throughSeq),
  )!;
  const cut = pageStart(db, range, request);
  const rows = db.select().from(log).where(and(range, cut === undefined ? undefined : gte(log.seq, cut)))
    .orderBy(asc(log.seq)).all();
  return {
    hasMore: cut !== undefined,
    events: rows.map((r) => ({
      id: r.id,
      sessionId: r.sessionId,
      seq: r.seq,
      type: r.type,
      data: JSON.parse(r.dataJson) as unknown,
      ...(r.surfaceOpJson ? { surfaceOp: JSON.parse(r.surfaceOpJson) as unknown } : {}),
      ...(r.sourceEventSeqsJson ? { sourceEventSeqs: JSON.parse(r.sourceEventSeqsJson) as number[] } : {}),
      ignorable: r.ignorable,
      createdAtMs: r.createdAtMs,
    })),
  };
}
