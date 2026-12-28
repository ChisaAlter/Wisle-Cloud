import { AppError } from '../../shared/errors.js';

export const surfaceEventTypes = new Set([
  'system/message', 'developer/message', 'user/message', 'assistant/message', 'tool/result',
]);

type Event = { type: string; seq: number; sourceEventSeqs?: unknown; surfaceOp?: unknown };
type Links = { sourceEventSeqs?: number[]; surfaceOp?: unknown };

function invalid(seq: number): never {
  throw new AppError({
    code: 'VALIDATION_ERROR', status: 400, message: `Invalid event references at sequence ${seq}`,
  });
}

// The first edition of the portable format used {kind: 'append'}.
export function isAppendOperation(operation: unknown): boolean {
  return operation === 'append' || (operation !== null && typeof operation === 'object' &&
    'kind' in operation && operation.kind === 'append' && Object.keys(operation).length === 1);
}

// Exports may omit transient chunks. Renumber citations and replacement
// boundaries together. Never silently point a citation to a different turn.
export function eventLinks(event: Event, positions?: ReadonlyMap<number, number>): Links {
  const { type, seq, sourceEventSeqs: raw, surfaceOp } = event;
  const links: Links = {};
  function earlier(value: unknown): number {
    if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < 0 || value >= seq) invalid(seq);
    const next = positions ? positions.get(value) : value;
    if (next === undefined) invalid(seq);
    return next;
  }
  if (raw !== undefined) {
    if (!surfaceEventTypes.has(type) || type === 'assistant/message' || !Array.isArray(raw) ||
        !raw.length || new Set(raw).size !== raw.length) invalid(seq);
    links.sourceEventSeqs = raw.map(earlier);
  }
  if (surfaceOp !== undefined) {
    if (!surfaceEventTypes.has(type)) invalid(seq);
    if (isAppendOperation(surfaceOp)) links.surfaceOp = 'append';
    else {
      const op = surfaceOp as Record<string, unknown>;
      if (op?.op !== 'replace') invalid(seq);
      const startSeq = earlier(op.startSeq);
      const endSeq = earlier(op.endSeq);
      if (!links.sourceEventSeqs?.includes(startSeq) || !links.sourceEventSeqs.includes(endSeq)) invalid(seq);
      links.surfaceOp = { op: 'replace', startSeq, endSeq };
    }
  }
  return links;
}

// Replacement endpoints are positions on the current surface, not a numeric
// interval in the underlying append-only log.
export function validateReplacements(events: readonly Event[]): void {
  const visible: number[] = [];
  for (const event of events) {
    if (!surfaceEventTypes.has(event.type)) continue;
    if (!event.surfaceOp || event.surfaceOp === 'append') {
      visible.push(event.seq);
      continue;
    }
    const op = event.surfaceOp as { startSeq: number; endSeq: number };
    const first = visible.indexOf(op.startSeq);
    const last = visible.indexOf(op.endSeq);
    const refs = new Set(event.sourceEventSeqs as number[] | undefined);
    if (first < 0 || last < first || visible.slice(first, last + 1).some(id => !refs.has(id))) invalid(event.seq);
    visible.splice(first, last - first + 1, event.seq);
  }
}
