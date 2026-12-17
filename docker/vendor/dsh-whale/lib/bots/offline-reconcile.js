/**
 * Phase 3 (G3) Whale Offline Draft Mode & Per-Type Three-Way Reconcile Engine.
 *
 * Enforces the `single_authoritative_history` invariant:
 * - Mutual exclusion between `autoFailoverEnabled` and `allowOfflineAuthoritativeExecution`.
 * - Long-connection channel takeover gate (managed gateway or provider-exclusive confirmation).
 * - Local offline draft & file-branch capture with authoritative write gate closed.
 * - Per-type three-way reconciliation with zero silent overwrites and zero automatic replay
 *   of external side effects:
 *   1. `messages_draft`: idempotent `clientMessageId` draft ordering + side-by-side comparison
 *      for legacy dual-active turns (never blindly splicing JSONL).
 *   2. `soul_notes_three_way`: Markdown 3-way fact/deletion/`## Never` reconcile.
 *   3. `journal_tsv_work_items`: stable event-ID dedup (preserving raw unkeyed records with
 *      source), baseVersion-guarded Work Item commands, and archive-only stale-epoch run results.
 *   4. `im_inbox_outbox`: separates `sent` vs `pending_reconcile` (pausing automatic replay
 *      and producing a manual reconciliation checklist).
 */
import crypto from 'node:crypto';
import { sha256Hex } from './fs-home.js';
import { canonicalJson } from './whale-domain-helpers.js';
import { STALE_LEASE_EPOCH } from './fencing-guard.js';
import { normalizeFactKey, reconcileMarkdownThreeWay } from './offline-reconcile-markdown.js';

export const FAILOVER_POLICY_CONFLICT = 'FAILOVER_POLICY_CONFLICT';
export const CHANNEL_NOT_TAKEOVER_ELIGIBLE = 'CHANNEL_NOT_TAKEOVER_ELIGIBLE';
export const OUTBOUND_PENDING_RECONCILE = 'OUTBOUND_PENDING_RECONCILE';
export const OFFLINE_MODE_INVARIANT = 'single_authoritative_history';

const LONG_CONNECTION_MODES = new Set([
  'long-connection',
  'long_connection',
  'long-poll',
  'long_poll',
  'websocket',
  'ws',
  'gateway-socket',
  'socket',
  'persistent',
]);

export class OfflineReconcileError extends Error {
  /**
   * @param {string} code
   * @param {string} message
   * @param {number} [status]
   * @param {Record<string, any>} [data]
   */
  constructor(code, message, status = 409, data = undefined) {
    super(message);
    this.name = 'OfflineReconcileError';
    this.code = code;
    this.status = status;
    if (data !== undefined) this.data = data;
  }
}

/** @param {unknown} value */
function cleanStr(value) {
  return typeof value === 'string' && value.trim() ? value.trim() : '';
}

/** @param {any} ch */
function isLongConnectionChannel(ch) {
  if (!ch || typeof ch !== 'object') return false;
  if (ch.longConnection === true || ch.isLongConnection === true) return true;
  const rawMode = cleanStr(ch.connectionMode || ch.mode || ch.transport || ch.kind).toLowerCase();
  return LONG_CONNECTION_MODES.has(rawMode);
}

/** @param {any} ch */
function isChannelTakeoverEligible(ch) {
  if (!ch || typeof ch !== 'object') return false;
  return Boolean(
    ch.managedGateway === true
    || ch.viaManagedGateway === true
    || ch.gatewayManaged === true
    || ch.providerExclusiveConfirmed === true
    || ch.hasProviderExclusiveConsumer === true
    || ch.exclusiveConsumerConfirmed === true,
  );
}

/** @param {Array<Record<string, any>>} channels */
function collectIneligibleChannels(channels) {
  /** @type {Array<Record<string, any>>} */
  const ineligible = [];
  for (const ch of channels) {
    if (!ch || ch.enabled === false) continue;
    if (isLongConnectionChannel(ch) && !isChannelTakeoverEligible(ch)) {
      ineligible.push({
        channel: cleanStr(ch.channel || ch.id || ch.name) || 'unknown',
        connectionMode: cleanStr(ch.connectionMode || ch.mode || ch.transport) || 'long-connection',
      });
    }
  }
  return ineligible;
}

/** @param {any} src */
function assertNotConflictingOfflineFlags(src) {
  if (src.autoFailoverEnabled === true && src.allowOfflineAuthoritativeExecution === true) {
    throw new OfflineReconcileError(
      FAILOVER_POLICY_CONFLICT,
      'autoFailoverEnabled and allowOfflineAuthoritativeExecution cannot both be enabled',
      409,
      { invariant: OFFLINE_MODE_INVARIANT, autoFailoverEnabled: true, allowOfflineAuthoritativeExecution: true },
    );
  }
}

/**
 * Enforce Phase 3 auto-failover policy mutual exclusion and long-connection channel eligibility.
 *
 * @param {{
 *   autoFailoverEnabled?: boolean,
 *   allowOfflineAuthoritativeExecution?: boolean,
 *   channels?: Array<Record<string, any>>,
 * }} policy
 */
export function assertAutoFailoverPolicy(policy = {}) {
  const src = policy && typeof policy === 'object' ? policy : {};
  const autoFailoverEnabled = src.autoFailoverEnabled === true;
  const allowOfflineAuthoritativeExecution = src.allowOfflineAuthoritativeExecution === true;
  assertNotConflictingOfflineFlags(src);
  if (autoFailoverEnabled && Array.isArray(src.channels)) {
    const ineligible = collectIneligibleChannels(src.channels);
    if (ineligible.length > 0) {
      throw new OfflineReconcileError(
        CHANNEL_NOT_TAKEOVER_ELIGIBLE,
        `Long-connection channels lack managed gateway or provider-exclusive confirmation: ${ineligible.map((c) => c.channel).join(', ')}`,
        409,
        { ineligibleChannels: ineligible },
      );
    }
  }
  const mode = autoFailoverEnabled
    ? 'auto_failover_draft_offline'
    : (allowOfflineAuthoritativeExecution ? 'local_offline_authoritative' : 'manual_switch');
  return { ok: true, invariant: OFFLINE_MODE_INVARIANT, mode, offlineWriteGateClosed: autoFailoverEnabled };
}

/**
 * Create a local pending offline draft message while the authoritative write gate is closed.
 *
 * @param {{
 *   botId: string,
 *   logicalChatId?: string,
 *   clientMessageId?: string,
 *   baseRootDigest: string,
 *   localSeq: number,
 *   text?: string,
 *   content?: unknown,
 *   author?: string,
 *   createdAt?: number,
 *   autoFailoverEnabled?: boolean,
 *   allowOfflineAuthoritativeExecution?: boolean,
 * }} input
 */
export function createOfflineDraftEntry(input) {
  const src = input && typeof input === 'object' ? input : /** @type {any} */ ({});
  assertNotConflictingOfflineFlags(src);
  const botId = cleanStr(src.botId);
  const baseRootDigest = cleanStr(src.baseRootDigest);
  const localSeq = Number(src.localSeq);
  if (!botId || !baseRootDigest || !Number.isInteger(localSeq) || localSeq < 1) {
    throw new OfflineReconcileError(
      'invalid_argument',
      'botId, baseRootDigest, and positive integer localSeq are required for offline draft',
      400,
    );
  }
  const text = typeof src.text === 'string' ? src.text : '';
  const content = src.content !== undefined ? src.content : text;
  const createdAt = Number.isFinite(src.createdAt) ? Number(src.createdAt) : Date.now();
  return {
    kind: 'offline_draft_message',
    dataType: 'messages_draft',
    authoritativeWriteGateClosed: true,
    botId,
    logicalChatId: cleanStr(src.logicalChatId) || `home:${botId}`,
    clientMessageId: cleanStr(src.clientMessageId) || `draft_${crypto.randomUUID()}`,
    baseRootDigest,
    localSeq,
    author: cleanStr(src.author) || 'user',
    text,
    content,
    contentDigest: sha256Hex(canonicalJson({ text, content })),
    status: 'pending_sync',
    createdAt,
  };
}

/**
 * Capture an offline Markdown file branch (`SOUL.md` / `NOTES.md`) with authoritative write gate closed.
 *
 * @param {{
 *   botId: string,
 *   fileName: string,
 *   baseRootDigest: string,
 *   baseText: string,
 *   localText: string,
 *   localSeq?: number,
 *   branchId?: string,
 *   createdAt?: number,
 *   autoFailoverEnabled?: boolean,
 *   allowOfflineAuthoritativeExecution?: boolean,
 * }} input
 */
export function captureOfflineFileBranch(input) {
  const src = input && typeof input === 'object' ? input : /** @type {any} */ ({});
  assertNotConflictingOfflineFlags(src);
  const botId = cleanStr(src.botId);
  const fileName = cleanStr(src.fileName);
  const baseRootDigest = cleanStr(src.baseRootDigest);
  if (!botId || !fileName || !baseRootDigest) {
    throw new OfflineReconcileError('invalid_argument', 'botId, fileName, and baseRootDigest are required', 400);
  }
  const baseText = String(src.baseText ?? '');
  const localText = String(src.localText ?? '');
  const baseDigest = sha256Hex(baseText);
  const localDigest = sha256Hex(localText);
  const rawSeq = Number(src.localSeq);
  return {
    kind: 'offline_file_branch',
    dataType: 'soul_notes_three_way',
    authoritativeWriteGateClosed: true,
    botId,
    branchId: cleanStr(src.branchId) || `branch_${crypto.randomUUID().slice(0, 12)}`,
    fileName,
    baseRootDigest,
    localSeq: Number.isInteger(rawSeq) && rawSeq >= 1 ? rawSeq : 1,
    baseText,
    localText,
    baseDigest,
    localDigest,
    changed: baseDigest !== localDigest,
    status: 'pending_reconcile',
    createdAt: Number.isFinite(src.createdAt) ? Number(src.createdAt) : Date.now(),
  };
}

/** @param {any} msg */
function extractClientMessageId(msg) {
  return cleanStr(msg?.clientMessageId || msg?.idempotencyKey || msg?.metadata?.clientMessageId);
}

/** @param {any} a @param {any} b */
function compareDraftOrder(a, b) {
  const seqDiff = Number(a?.localSeq ?? 0) - Number(b?.localSeq ?? 0);
  if (seqDiff !== 0) return seqDiff;
  const timeDiff = Number(a?.createdAt ?? 0) - Number(b?.createdAt ?? 0);
  if (timeDiff !== 0) return timeDiff;
  return extractClientMessageId(a).localeCompare(extractClientMessageId(b));
}

/** @param {any} turn */
function extractLegacyTurnList(turn) {
  if (Array.isArray(turn.turns)) return turn.turns;
  if (Array.isArray(turn.messages)) return turn.messages;
  return [turn];
}

/** @param {any} turn */
function extractLegacySideEffects(turn) {
  if (Array.isArray(turn.sideEffects)) return turn.sideEffects;
  if (Array.isArray(turn.toolCalls)) return turn.toolCalls;
  return [];
}

/** @param {any} turn @param {Array<Record<string, any>>} authoritativeMessages */
function buildLegacyBranchComparison(turn, authoritativeMessages) {
  const src = turn && typeof turn === 'object' ? turn : {};
  const branchId = cleanStr(src.branchId || src.turnId || src.id) || `legacy_${crypto.randomUUID().slice(0, 10)}`;
  const rawEpoch = Number(src.leaseEpoch);
  return {
    conflictId: `dual_${branchId}`,
    dataType: 'messages_draft',
    kind: 'legacy_dual_active_branch',
    branchId,
    sourceHost: cleanStr(src.sourceHost || src.hostId) || 'local',
    leaseEpoch: Number.isInteger(rawEpoch) ? rawEpoch : null,
    baseRootDigest: cleanStr(src.baseRootDigest) || null,
    localTurns: extractLegacyTurnList(src),
    authoritativeReference: authoritativeMessages,
    sideEffects: extractLegacySideEffects(src),
    autoReplayForbidden: true,
    neverSplicedIntoJsonl: true,
    requiresManualResolution: true,
  };
}

/**
 * Reconcile pending offline draft messages (idempotent by `clientMessageId`) and
 * preserve legacy dual-active turns as side-by-side comparison material without splicing JSONL.
 *
 * @param {{
 *   authoritativeMessages?: Array<Record<string, any>>,
 *   offlineDrafts?: Array<Record<string, any>>,
 *   legacyDualActiveTurns?: Array<Record<string, any>>,
 * }} input
 */
export function reconcileOfflineDraftMessages(input = {}) {
  const authoritativeMessages = Array.isArray(input?.authoritativeMessages)
    ? input.authoritativeMessages.map((m) => ({ ...m }))
    : [];
  const rawDrafts = Array.isArray(input?.offlineDrafts) ? [...input.offlineDrafts] : [];
  const legacyTurns = Array.isArray(input?.legacyDualActiveTurns) ? input.legacyDualActiveTurns : [];

  /** @type {Set<string>} */
  const seenClientIds = new Set();
  for (const msg of authoritativeMessages) {
    const cid = extractClientMessageId(msg);
    if (cid) seenClientIds.add(cid);
  }

  rawDrafts.sort(compareDraftOrder);
  /** @type {Array<Record<string, any>>} */
  const queuedDrafts = [];
  /** @type {Array<Record<string, any>>} */
  const deduplicatedDrafts = [];

  for (const draft of rawDrafts) {
    const cid = extractClientMessageId(draft);
    if (cid && seenClientIds.has(cid)) {
      deduplicatedDrafts.push({ ...draft, clientMessageId: cid, deduplicated: true });
      continue;
    }
    if (cid) seenClientIds.add(cid);
    queuedDrafts.push({
      ...draft,
      clientMessageId: cid || `draft_${crypto.randomUUID()}`,
      queuedForAuthoritativeAppend: true,
    });
  }

  const legacyBranchComparisons = legacyTurns.map((turn) => buildLegacyBranchComparison(turn, authoritativeMessages));
  const mergedSequence = [
    ...authoritativeMessages.map((msg) => ({ ...msg, origin: 'authoritative' })),
    ...queuedDrafts.map((draft) => ({ ...draft, origin: 'offline_draft' })),
  ];

  return {
    dataType: 'messages_draft',
    authoritativeMessages,
    queuedDrafts,
    deduplicatedDrafts,
    mergedSequence,
    legacyBranchComparisons,
    conflicts: legacyBranchComparisons,
    hasConflicts: legacyBranchComparisons.length > 0,
    autoReplayForbidden: true,
  };
}

/** @param {any} input */
function normalizeSourceTaggedList(input) {
  if (Array.isArray(input)) {
    return input.map((item, idx) => ({
      source: cleanStr(item?.source) || 'unknown',
      raw: item,
      originalIndex: idx,
    }));
  }
  if (input && typeof input === 'object') {
    /** @type {any[]} */
    const remote = Array.isArray(input.remote) ? input.remote : [];
    /** @type {any[]} */
    const local = Array.isArray(input.local) ? input.local : [];
    return [
      ...remote.map((item, idx) => ({ source: cleanStr(item?.source) || 'remote', raw: item, originalIndex: idx })),
      ...local.map((item, idx) => ({ source: cleanStr(item?.source) || 'local', raw: item, originalIndex: remote.length + idx })),
    ];
  }
  return [];
}

/** @param {any} record */
function extractStableEventId(record) {
  return cleanStr(record?.eventId || record?.id || record?.decisionId || record?.rowId);
}

/** @param {any} item */
function causalSortKey(item) {
  const raw = item?.raw ?? {};
  const seq = Number(raw.seq ?? raw.causalSeq ?? raw.order);
  const ts = Number(raw.timestamp ?? raw.createdAt ?? raw.at ?? 0);
  const sourceRank = item.source === 'remote' || item.source === 'authoritative' ? 0 : 1;
  return {
    hasSeq: Number.isFinite(seq),
    seq: Number.isFinite(seq) ? seq : 0,
    ts: Number.isFinite(ts) ? ts : 0,
    sourceRank,
    originalIndex: Number(item.originalIndex ?? 0),
  };
}

/** @param {any} a @param {any} b */
function compareCausalItems(a, b) {
  const ka = causalSortKey(a);
  const kb = causalSortKey(b);
  if (ka.hasSeq && kb.hasSeq && ka.seq !== kb.seq) return ka.seq - kb.seq;
  if (ka.ts !== kb.ts) return ka.ts - kb.ts;
  if (ka.sourceRank !== kb.sourceRank) return ka.sourceRank - kb.sourceRank;
  return ka.originalIndex - kb.originalIndex;
}

/** @param {any} input @param {string} kind */
function reconcileEventStream(input, kind) {
  const items = normalizeSourceTaggedList(input);
  items.sort(compareCausalItems);
  /** @type {Map<string, { digest: string, entry: any }>} */
  const seenById = new Map();
  /** @type {Array<Record<string, any>>} */
  const entries = [];
  /** @type {Array<Record<string, any>>} */
  const unkeyedRecords = [];
  /** @type {Array<Record<string, any>>} */
  const conflicts = [];
  let deduplicatedCount = 0;

  for (const item of items) {
    const id = extractStableEventId(item.raw);
    if (!id) {
      const preserved = {
        source: item.source,
        missingEventId: true,
        preservedRaw: true,
        raw: item.raw,
      };
      unkeyedRecords.push(preserved);
      entries.push(preserved);
      continue;
    }
    const digest = sha256Hex(canonicalJson(item.raw));
    const prev = seenById.get(id);
    if (prev) {
      deduplicatedCount += 1;
      if (prev.digest !== digest) {
        conflicts.push({
          conflictId: `${kind}_${id}`,
          dataType: 'journal_tsv_work_items',
          kind: `${kind}_id_content_mismatch`,
          eventId: id,
          authoritativeRecord: prev.entry,
          divergentRecord: { source: item.source, raw: item.raw },
          requiresManualResolution: true,
        });
      }
      continue;
    }
    const accepted = { ...item.raw, eventId: id, source: item.source };
    seenById.set(id, { digest, entry: accepted });
    entries.push(accepted);
  }

  return { entries, deduplicatedCount, unkeyedRecords, conflicts };
}

/** @param {any} state @param {any} cmd */
function applyWorkItemDomainCommand(state, cmd) {
  const next = { ...state };
  if (cmd.patch && typeof cmd.patch === 'object') Object.assign(next, cmd.patch);
  if (cmd.payload && typeof cmd.payload === 'object') {
    if (cmd.payload.status !== undefined) next.status = cmd.payload.status;
    if (cmd.payload.title !== undefined) next.title = cmd.payload.title;
    if (cmd.payload.notes !== undefined) next.notes = cmd.payload.notes;
    if (cmd.payload.fields && typeof cmd.payload.fields === 'object') Object.assign(next, cmd.payload.fields);
  }
  if (cmd.nextStatus !== undefined) next.status = cmd.nextStatus;
  next.version = Number(state.version ?? 0) + 1;
  return next;
}

/**
 * Evaluate and apply version-guarded Work Item commands; reject missing/mismatched versions or stale epochs.
 * @param {Record<string, any>} initialState
 * @param {number} defaultBaseVersion
 * @param {Array<Record<string, any>>} pendingCommands
 */
function reconcileWorkItemCommands(initialState, defaultBaseVersion, pendingCommands) {
  /** @type {Record<string, any>} */
  let state = {
    ...(initialState && typeof initialState === 'object' ? initialState : {}),
    version: Number.isInteger(Number(initialState?.version)) ? Number(initialState.version) : defaultBaseVersion,
  };
  const authoritativeEpoch = Number.isInteger(Number(state.authoritativeEpoch))
    ? Number(state.authoritativeEpoch)
    : null;
  /** @type {Array<Record<string, any>>} */
  const appliedCommands = [];
  /** @type {Array<Record<string, any>>} */
  const rejectedCommands = [];
  /** @type {Array<Record<string, any>>} */
  const conflicts = [];

  for (const cmd of pendingCommands) {
    const commandId = cleanStr(cmd?.commandId || cmd?.id) || `cmd_${crypto.randomUUID().slice(0, 10)}`;
    if (authoritativeEpoch !== null && cmd?.leaseEpoch !== undefined && Number(cmd.leaseEpoch) < authoritativeEpoch) {
      rejectedCommands.push({ commandId, reason: 'stale_lease_epoch', code: STALE_LEASE_EPOCH, command: cmd });
      continue;
    }
    const cmdBaseVersion = cmd?.baseVersion;
    if (!Number.isInteger(Number(cmdBaseVersion))) {
      rejectedCommands.push({ commandId, reason: 'missing_base_version', command: cmd });
      continue;
    }
    if (Number(cmdBaseVersion) !== state.version) {
      const conflict = {
        conflictId: `wi_${commandId}`,
        dataType: 'journal_tsv_work_items',
        kind: 'work_item_base_version_mismatch',
        commandId,
        expectedVersion: state.version,
        providedBaseVersion: Number(cmdBaseVersion),
        command: cmd,
        requiresManualResolution: true,
      };
      rejectedCommands.push({ commandId, reason: 'base_version_mismatch', expectedVersion: state.version, command: cmd });
      conflicts.push(conflict);
      continue;
    }
    state = applyWorkItemDomainCommand(state, cmd);
    appliedCommands.push({ commandId, newVersion: state.version, command: cmd });
  }

  return { state, appliedCommands, rejectedCommands, conflicts };
}

/**
 * Reconcile Journal entries, TSV decision rows, Work Item commands, and stale-epoch run results.
 *
 * @param {{
 *   journalEntries?: any,
 *   tsvRows?: any,
 *   workItemState?: Record<string, any>,
 *   baseVersion?: number,
 *   pendingCommands?: Array<Record<string, any>>,
 *   staleEpochRunResults?: Array<Record<string, any>>,
 * }} input
 */
export function reconcileWorkItemsAndJournal(input = {}) {
  const journal = reconcileEventStream(input?.journalEntries ?? [], 'journal');
  const tsv = reconcileEventStream(input?.tsvRows ?? [], 'tsv');
  const defaultBaseVersion = Number.isInteger(Number(input?.baseVersion)) ? Number(input.baseVersion) : 0;
  const commands = Array.isArray(input?.pendingCommands) ? input.pendingCommands : [];
  const staleRuns = Array.isArray(input?.staleEpochRunResults) ? input.staleEpochRunResults : [];

  const wi = reconcileWorkItemCommands(input?.workItemState ?? {}, defaultBaseVersion, commands);
  const archivedStaleRunResults = staleRuns.map((record, idx) => ({
    archiveId: cleanStr(record?.runId || record?.dispatchId || record?.id) || `stale_run_${idx + 1}`,
    archivedOnly: true,
    advancedStateMachine: false,
    reason: 'stale_lease_epoch',
    code: STALE_LEASE_EPOCH,
    record,
  }));

  const conflicts = [...journal.conflicts, ...tsv.conflicts, ...wi.conflicts];
  return {
    dataType: 'journal_tsv_work_items',
    journal: {
      entries: journal.entries,
      deduplicatedCount: journal.deduplicatedCount,
      unkeyedRecords: journal.unkeyedRecords,
    },
    tsv: {
      rows: tsv.entries,
      deduplicatedCount: tsv.deduplicatedCount,
      unkeyedRecords: tsv.unkeyedRecords,
    },
    workItems: {
      state: wi.state,
      appliedCommands: wi.appliedCommands,
      rejectedCommands: wi.rejectedCommands,
      archivedStaleRunResults,
      staleResultsAdvancedStateMachine: false,
    },
    conflicts,
    hasConflicts: conflicts.length > 0,
  };
}

/** @param {any} receipt */
function classifyOutboundStatus(receipt) {
  const status = cleanStr(receipt?.status).toLowerCase();
  const outcome = cleanStr(receipt?.providerOutcome || receipt?.outcome).toLowerCase();
  if (status === 'pending_reconcile' || status === 'unknown' || outcome === 'unknown') {
    return 'pending_reconcile';
  }
  if (status === 'sent' || status === 'delivered' || status === 'reconciled') {
    return 'sent';
  }
  if (status === 'failed') return 'failed';
  return 'pending_reconcile';
}

/**
 * Separate outbound IM receipts into `sent`, `pending_reconcile`, and `failed`.
 * Unknown/pending receipts are NEVER automatically replayed; they are paused and emitted
 * in `manualReconciliationChecklist`.
 *
 * @param {Array<Record<string, any>>} receipts
 */
export function reconcileOutboundReceipts(receipts = []) {
  const list = Array.isArray(receipts) ? receipts : [];
  /** @type {Map<string, { bucket: string, receipt: Record<string, any> }>} */
  const byKey = new Map();

  for (const raw of list) {
    if (!raw || typeof raw !== 'object') continue;
    const channel = cleanStr(raw.channel) || 'unknown';
    const businessKey = cleanStr(raw.businessKey || raw.idempotencyKey || raw.receiptId || raw.id)
      || `receipt_${crypto.randomUUID().slice(0, 10)}`;
    const dedupKey = `${channel}::${businessKey}`;
    const bucket = classifyOutboundStatus(raw);
    const prev = byKey.get(dedupKey);
    // Fail-closed: if any record for the same businessKey is pending_reconcile, keep it paused.
    if (!prev || bucket === 'pending_reconcile') {
      byKey.set(dedupKey, { bucket, receipt: { ...raw, channel, businessKey, status: bucket } });
    }
  }

  /** @type {Array<Record<string, any>>} */
  const sent = [];
  /** @type {Array<Record<string, any>>} */
  const pendingReconcile = [];
  /** @type {Array<Record<string, any>>} */
  const failed = [];

  for (const { bucket, receipt } of byKey.values()) {
    if (bucket === 'sent') sent.push(receipt);
    else if (bucket === 'failed') failed.push(receipt);
    else pendingReconcile.push(receipt);
  }

  const manualReconciliationChecklist = pendingReconcile.map((receipt) => ({
    receiptId: cleanStr(receipt.receiptId || receipt.id) || receipt.businessKey,
    botId: cleanStr(receipt.botId) || null,
    channel: receipt.channel,
    businessKey: receipt.businessKey,
    payloadDigest: cleanStr(receipt.payloadDigest) || null,
    leaseEpoch: Number.isInteger(Number(receipt.leaseEpoch)) ? Number(receipt.leaseEpoch) : null,
    status: 'pending_reconcile',
    errorCode: OUTBOUND_PENDING_RECONCILE,
    autoReplayPaused: true,
    autoReplayAllowed: false,
    reason: cleanStr(receipt.errorMessage || receipt.reason) || 'Provider receipt outcome unknown; manual verification required before any resend',
  }));

  return {
    dataType: 'im_inbox_outbox',
    sent,
    pendingReconcile,
    failed,
    autoReplayQueue: [],
    manualReconciliationChecklist,
    pausedCount: pendingReconcile.length,
    hasPendingReconcile: pendingReconcile.length > 0,
  };
}

/**
 * Construct the runtime-bound Phase 3 offline reconcile toolkit (`runtime.offlineReconcile`).
 */
export function createOfflineReconcileToolkit() {
  return {
    invariant: OFFLINE_MODE_INVARIANT,
    assertAutoFailoverPolicy,
    createOfflineDraftEntry,
    captureOfflineFileBranch,
    reconcileOfflineDraftMessages,
    normalizeFactKey,
    reconcileMarkdownThreeWay,
    reconcileWorkItemsAndJournal,
    reconcileOutboundReceipts,
  };
}

export { normalizeFactKey, reconcileMarkdownThreeWay };
