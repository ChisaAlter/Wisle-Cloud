import { randomUUID } from 'node:crypto';
import { projectModel } from './session-projection.mjs';
import { appendRunnerEvents, assertSessionWritable, openRunnerJournal } from './index.mjs';

export function requestOf(payload) {
  const args = payload?.args ?? payload ?? {};
  return args.request ?? args._request ?? args;
}

export function sessionIdOf(payload) {
  const request = requestOf(payload);
  return request?.address?.sessionId ?? request?.sessionId ?? '';
}

function project(record, events) {
  record.events = events;
  record.asOfSeq = events.at(-1)?.seq ?? -1;
  record.updatedAt = events.at(-1)?.time ?? record.createdAt;
  record.modelSelection = projectModel(events);
  record.blank = !events.some(({ type }) => type === 'user/message' || type === 'assistant/message');
  const title = events.findLast((e) => ['session/title', 'session/presentation'].includes(e.type) && e.data?.title);
  if (title) record.title = title.data.title;
}

export function hydrateRecord(home, record, options) {
  const { header, events } = openRunnerJournal(home, record, options);
  record.isSeeded = Boolean(header.isSeeded);
  record.delegationDepth = header.delegationDepth ?? 0;
  record.cwd = header.cwd;
  record.createdAt = header.createdAt;
  record.agentPreset = header.agentPreset;
  project(record, events);
}

export function projections(record) {
  return { asOfSeq: record.asOfSeq, values: {
    title: record.title,
    sessionListMetadata: { blank: record.blank },
    modelSelection: record.modelSelection,
    ...(record.agentPreset ? { agentPreset: record.agentPreset } : {}),
  } };
}

export function snapshot(record, payload) {
  return {
    type: 'snapshot',
    header: { version: 4, id: record.sessionId, createdAt: record.createdAt, cwd: record.cwd,
      isSeeded: Boolean(record.isSeeded), delegationDepth: record.delegationDepth ?? 0,
      ...(record.agentPreset ? { agentPreset: record.agentPreset } : {}) },
    projections: projections(record),
    cursor: record.asOfSeq,
    // Earlier clients sent the address directly and read raw journal rows.
    // Typert requests carry named arguments and expect SessionEventEntry.
    records: payload?.args ? record.events.map((event) => ({ type: 'event', event })) : record.events,
    hasMore: false, assistantStream: { revision: 0 },
  };
}

// Build the same read model as session/follow, strictly from an existing
// journal. A preview never creates a blank session or a transfer fence.
export function readStoppedSnapshot(dshHome, sessionId) {
  const record = { sessionId };
  hydrateRecord(dshHome, record, { existingOnly: true });
  return snapshot(record, { args: {} });
}

export function snapshotFromHistory(meta, rows) {
  const record = {
    sessionId: meta.sessionId, createdAt: meta.createdAtMs, cwd: meta.targetCwd || '', title: meta.title,
  };
  project(record, rows.map(({ createdAtMs, id, sessionId, ...event }) => ({ ...event, time: createdAtMs })));
  return snapshot(record, { args: {} });
}

export function ensureBlank({ request, home, workspaces, sessions, create, summarize }) {
  const { workspaceId, preferredSessionId, operationId, agentPreset, cwd, noDirectory } = request;
  if ([workspaceId, cwd, noDirectory].filter(Boolean).length > 1) {
    return { handled: true, error: { code: 'gateway/bad-request', message: 'Choose a single workspace', details: {} } };
  }
  const workspace = workspaces.find((row) => row.workspaceId === workspaceId);
  if (workspaceId && !workspace) {
    return { handled: true, error: { code: 'workspace/not-found', message: 'Unknown workspace', details: {} } };
  }
  const location = workspace?.path || cwd || home;
  const matches = (row) => row.blank && row.cwd === location && row.agentPreset === agentPreset &&
    row.workspaceId === workspaceId;
  const existing = sessions.find((row) =>
    matches(row) && ((operationId && row.blankOperation === operationId) || row.sessionId === preferredSessionId));
  if (existing) assertSessionWritable(home, existing.sessionId);
  const record = existing ?? create({
    cwd: location, workspaceId, agentPreset, blankOperation: operationId,
  }).record;
  const { header, cursor, projections: values, records, assistantStream } = snapshot(record, { args: {} });
  const blocks = records.map(({ event }) => ({
    seq: event.seq, type: event.type, time: event.time, bytes: Buffer.byteLength(JSON.stringify(event)),
  }));
  return {
    handled: true, value: {
      sessionId: record.sessionId, session: summarize(record), reused: Boolean(existing),
      ...(record.agentPreset ? { agentPreset: record.agentPreset } : {}),
      baseline: {
        type: 'baseline', header, cursor, durableCursor: cursor, projections: values, assistantStream,
        version: { generation: 1, revision: `${record.sessionId}-${cursor}` },
        essential: { blank: true, running: false, title: record.title, hasPendingInteraction: false, composerPolicy: 'editable' },
        page: { records, blocks, totalBytes: blocks.reduce((sum, row) => sum + row.bytes, 0), hasMore: false, truncated: false },
        readModelSource: 'live',
      },
    },
  };
}

function mutation(method, request, record, catalog, uploads) {
  if (method === 'session/selectModel') {
    const { provider, model, reasoningEffort } = request;
    const group = catalog.groups?.find((candidate) => candidate.id === provider);
    if (!group?.models.some((candidate) => candidate.id === model)) return null;
    const selected = { provider, model, ...(reasoningEffort ? { reasoningEffort } : {}) };
    return { type: 'model/selection', data: selected, value: { selected } };
  }
  if (method === 'session/rename') {
    if (typeof request.title !== 'string' || !request.title.trim()) return null;
    const title = request.title.trim();
    return { type: 'session/title', data: { title, messageSeqs: [], source: { kind: 'user' } },
      value: { title, seq: record.asOfSeq + 1 } };
  }
  if (method === 'session/prompt') {
    if (!request.requestId || request.editMessageSeq != null || !Array.isArray(request.content) ||
        !request.content.length) return null;
    const content = request.content.map((part) => {
      if (part?.type === 'text' && typeof part.text === 'string') return { type: 'text', text: part.text };
      const staged = part?.type === 'file' && uploads.get(part.receiptId);
      return staged?.sessionId === record.sessionId ? staged.content : null;
    });
    if (content.some((part) => !part)) return null;
    return { type: 'user/message', surfaceOp: 'append',
      data: { content, role: 'user', id: randomUUID(), source: { kind: 'user', rpcId: request.requestId } },
      value: { accepted: true } };
  }
  return null;
}

function rejected(code, message) {
  return { handled: true, error: { code, message, details: {} } };
}

// Session-list metadata and the paged transcript are derived from native
// turn boundaries. Keep the whole input in one journal write, including a
// system head that a resumed Host can replace on its next model step.
function journalBatch(record, event) {
  const rows = [];
  if (event.type === 'user/message') {
    const previous = record.events.findLast(e => e.type === 'turn/start');
    const turn = (previous?.data.turn ?? 0) + 1;
    const step = 1;
    rows.push({ type: 'turn/start', data: { turn } }, { type: 'step/start', data: { turn, step } });
    if (!record.events.some(e => e.surfaceOp)) {
      const message = { id: randomUUID(), role: 'system', content: [], source: { kind: 'system-prompt' } };
      rows.push({ type: 'system/message', data: { turn, step, message }, surfaceOp: 'append' });
    }
    rows.push(event, { type: 'step/end', data: { turn, step } },
      { type: 'turn/end', data: { turn, reason: { kind: 'completed' } } });
  } else rows.push(event);
  const time = Date.now();
  return rows.map((row, index) => ({ ...row, seq: record.asOfSeq + 1 + index, time }));
}

// Mutations are synchronous up to their durable append, including the freeze
// check. Replaying a prompt after a lost acknowledgement cannot enqueue it twice.
export function applyRequest({ home, record, method, request, catalog, uploads, publish }) {
  if (!record) return rejected('session/not-found', 'Unknown session');
  try {
    assertSessionWritable(home, record.sessionId);
    if (method === 'session/prompt' && request.requestId) {
      const prior = record.events.find((e) => e.type === 'user/message' && e.data?.source?.rpcId === request.requestId);
      if (prior) return { handled: true, value: { accepted: true } };
    }
    const spec = mutation(method, request, record, catalog, uploads);
    if (!spec) return rejected('gateway/arguments-invalid', 'Invalid session mutation');
    const { value, ...fields } = spec;
    const batch = journalBatch(record, fields);
    const events = appendRunnerEvents(home, record, batch);
    project(record, events);
    if (method === 'session/prompt') for (const part of request.content) uploads.delete(part?.receiptId);
    publish(record, batch);
    return { handled: true, value };
  } catch (error) {
    return rejected(error.code === 'session/writer-held' ? error.code : 'gateway/internal', 'Session write failed');
  }
}
