/**
 * Host-authoritative fixed-deadline (1500ms) three-state brief settlement aggregator.
 *
 * Consumes unified SubagentBriefEnvelope facts:
 *   `{ rootRunId, runId, generation, seq, state: 'working'|'final'|'needs_you', summary, decisionId?, revision?, outcome?, disposition?, artifacts? }`
 *
 * Invariants:
 * 1. Fixed non-sliding deadline window: the first mergeable `working` fact for a `rootRunId`
 *    locks `deadline = firstAcceptedAt + windowMs` (default 1500ms). Subsequent `working`
 *    facts merge into the active batch without ever pushing `deadline` forward (zero 3000ms lag).
 * 2. `needs_you` and `final` bypass the timer and flush immediately.
 * 3. `final` is an absorbing terminal state per `(runId, generation)`: late/out-of-order
 *    `working`, duplicate `final`, or late `needs_you` for the same `(runId, generation)`
 *    are dropped, while a higher `generation` or new `runId` is accepted normally.
 * 4. Mandatory `needs_you` guard: while any unresolved mandatory `needs_you` decision exists
 *    for `(runId, generation)`, submitting a successful `final` (`outcome === 'succeeded'`)
 *    is hard-rejected with `{ accepted: false, code: 'unresolved_mandatory_decision' }`.
 * 5. Parent runs read raw settled facts directly (`getRawSettledFacts` / sync callbacks),
 *    with no second debounce layer in desktop, IM, or transport layers.
 */

export const DEFAULT_WINDOW_MS = 1500;
export const BRIEF_STATES = Object.freeze(/** @type {const} */ (['working', 'final', 'needs_you']));

const VALID_STATE_SET = new Set(BRIEF_STATES);
const NON_SUCCESS_OUTCOMES = new Set([
  'failed', 'error', 'cancelled', 'canceled', 'aborted', 'timed_out', 'timeout', 'incomplete', 'rejected',
]);

/**
 * @typedef {'working' | 'final' | 'needs_you'} BriefState
 * @typedef {{
 *   rootRunId: string,
 *   runId: string,
 *   generation: number,
 *   seq: number,
 *   state: BriefState,
 *   summary: string,
 *   decisionId?: string,
 *   revision?: number,
 *   outcome?: string,
 *   disposition?: string,
 *   artifacts?: unknown[],
 *   acceptedAt: number,
 * }} SettledBriefFact
 * @typedef {{
 *   batchId: number,
 *   rootRunId: string,
 *   reason: 'deadline' | 'needs_you' | 'final' | 'manual',
 *   firstAcceptedAt: number,
 *   deadline: number,
 *   flushedAt: number,
 *   windowMs: number,
 *   facts: SettledBriefFact[],
 * }} SettledBriefBatch
 * @typedef {{
 *   rootRunId: string,
 *   runId: string,
 *   generation: number,
 *   decisionId: string,
 *   revision: number,
 *   summary: string,
 *   openedAt: number,
 *   resolved: boolean,
 *   resolvedAt: number | null,
 *   resolution: unknown,
 *   presented: boolean,
 *   presentedAt: number | null,
 * }} MandatoryDecisionRecord
 */

/** @param {string} runId @param {number} generation */
function makeRunGenKey(runId, generation) {
  return `${runId}\0${generation}`;
}

/** @param {SettledBriefFact} fact @returns {SettledBriefFact} */
function cloneFact(fact) {
  return {
    ...fact,
    ...(Array.isArray(fact.artifacts) ? { artifacts: [...fact.artifacts] } : {}),
  };
}

/** @param {MandatoryDecisionRecord} rec @returns {MandatoryDecisionRecord} */
function cloneDecision(rec) {
  return { ...rec };
}

/** @param {SettledBriefBatch} batch @returns {SettledBriefBatch} */
function cloneBatch(batch) {
  return {
    ...batch,
    facts: batch.facts.map(cloneFact),
  };
}

/** @param {unknown} value @param {number} fallback */
function parseOptionalNonNegInt(value, fallback) {
  if (value === undefined || value === null) return { ok: true, value: fallback, explicit: false };
  if (typeof value !== 'number' || !Number.isInteger(value) || value < 0) {
    return { ok: false, value: fallback, explicit: true };
  }
  return { ok: true, value, explicit: true };
}

/** @param {unknown} value */
function optionalTrimmedString(value) {
  if (typeof value !== 'string') return undefined;
  const trimmed = value.trim();
  return trimmed || undefined;
}

/** @param {any} raw @param {{ explicit: boolean, value: number }} rev */
function buildOptionalFactFields(raw, rev) {
  const decisionId = optionalTrimmedString(raw.decisionId);
  const outcome = optionalTrimmedString(raw.outcome);
  const disposition = optionalTrimmedString(raw.disposition);
  return {
    ...(decisionId !== undefined ? { decisionId } : {}),
    ...(rev.explicit ? { revision: rev.value } : {}),
    ...(outcome !== undefined ? { outcome } : {}),
    ...(disposition !== undefined ? { disposition } : {}),
    ...(Array.isArray(raw.artifacts) ? { artifacts: [...raw.artifacts] } : {}),
  };
}

/**
 * Validate and normalize an incoming brief envelope.
 * @param {any} raw
 * @param {number} acceptedAt
 */
function normalizeEnvelope(raw, acceptedAt) {
  if (!raw || typeof raw !== 'object') {
    return { ok: false, reason: 'envelope must be an object' };
  }
  const rootRunId = optionalTrimmedString(raw.rootRunId) ?? '';
  const runId = optionalTrimmedString(raw.runId) ?? '';
  const state = optionalTrimmedString(raw.state) ?? '';
  if (!rootRunId || !runId || !VALID_STATE_SET.has(/** @type {any} */ (state))) {
    return { ok: false, reason: 'rootRunId, runId, and valid state (working|final|needs_you) are required' };
  }
  const gen = parseOptionalNonNegInt(raw.generation, 0);
  const seq = parseOptionalNonNegInt(raw.seq, 0);
  const rev = parseOptionalNonNegInt(raw.revision, 1);
  if (!gen.ok || !seq.ok || !rev.ok) {
    return { ok: false, reason: 'generation, seq, and revision must be non-negative integers' };
  }
  /** @type {SettledBriefFact} */
  const fact = {
    rootRunId,
    runId,
    generation: gen.value,
    seq: seq.value,
    state: /** @type {BriefState} */ (state),
    summary: typeof raw.summary === 'string' ? raw.summary : String(raw.summary ?? ''),
    ...buildOptionalFactFields(raw, rev),
    acceptedAt,
  };
  return { ok: true, fact, hasExplicitSeq: seq.explicit };
}

/** @param {SettledBriefFact} fact */
function isSuccessFinalOutcome(fact) {
  if (fact.outcome !== undefined) {
    const normalized = fact.outcome.toLowerCase();
    return normalized === 'succeeded' || normalized === 'completed' || normalized === 'ok';
  }
  if (fact.disposition !== undefined) {
    return !NON_SUCCESS_OUTCOMES.has(fact.disposition.toLowerCase());
  }
  return true;
}

/** @param {number | undefined} value @param {number} fallback */
function resolveWindowMs(value, fallback) {
  if (value === undefined) return fallback;
  if (typeof value !== 'number' || !Number.isFinite(value) || value < 0) {
    throw new Error(`Invalid brief aggregator windowMs: ${String(value)}`);
  }
  return value;
}

/** @param {() => void} fn @param {number} ms */
function defaultSetTimer(fn, ms) {
  const handle = setTimeout(fn, ms);
  if (handle && typeof handle.unref === 'function') handle.unref();
  return handle;
}

/**
 * Create the host's single 1500ms fixed-deadline three-state brief aggregator.
 * @param {{
 *   windowMs?: number,
 *   now?: () => number,
 *   setTimer?: (fn: () => void, ms: number) => any,
 *   clearTimer?: (handle: any) => void,
 *   onFlush?: (batch: SettledBriefBatch) => void,
 *   maxSettledHistoryPerRoot?: number,
 * }} [options]
 */
export function createBriefAggregator(options = {}) {
  const windowMs = resolveWindowMs(options.windowMs, DEFAULT_WINDOW_MS);
  const now = typeof options.now === 'function' ? options.now : () => Date.now();
  const setTimer = typeof options.setTimer === 'function' ? options.setTimer : defaultSetTimer;
  const clearTimer = typeof options.clearTimer === 'function' ? options.clearTimer : (/** @type {any} */ h) => clearTimeout(h);
  const maxSettledHistory = Number.isInteger(options.maxSettledHistoryPerRoot) && Number(options.maxSettledHistoryPerRoot) > 0
    ? Number(options.maxSettledHistoryPerRoot)
    : 500;

  let nextBatchId = 1;
  let closed = false;
  /** @type {Set<(batch: SettledBriefBatch) => void>} */
  const listeners = new Set();
  if (typeof options.onFlush === 'function') listeners.add(options.onFlush);

  /** @type {Map<string, { rootRunId: string, firstAcceptedAt: number, deadline: number, timer: any, facts: SettledBriefFact[] }>} */
  const pendingByRoot = new Map();
  /** @type {Map<string, SettledBriefFact[]>} */
  const settledFactsByRoot = new Map();
  /** @type {Map<string, SettledBriefBatch[]>} */
  const settledBatchesByRoot = new Map();
  /** @type {Map<string, { settledAt: number, outcome: string | null, disposition: string | null }>} */
  const finalizedRunGens = new Map();
  /** @type {Map<string, number>} */
  const lastWorkingSeq = new Map();
  /** @type {Map<string, MandatoryDecisionRecord>} */
  const decisionsById = new Map();
  /** @type {Map<string, Set<string>>} */
  const openDecisionIdsByRunGen = new Map();

  /** @param {string} runGenKey */
  function listOpenDecisionIds(runGenKey) {
    const set = openDecisionIdsByRunGen.get(runGenKey);
    return set && set.size > 0 ? [...set] : [];
  }

  /** @param {SettledBriefFact} fact */
  function recordMandatoryDecision(fact) {
    const runGenKey = makeRunGenKey(fact.runId, fact.generation);
    const decisionId = fact.decisionId || `${fact.runId}:${fact.generation}:needs_you:${fact.seq}`;
    const prev = decisionsById.get(decisionId);
    /** @type {MandatoryDecisionRecord} */
    const next = {
      rootRunId: fact.rootRunId,
      runId: fact.runId,
      generation: fact.generation,
      decisionId,
      revision: fact.revision ?? (prev ? prev.revision : 1),
      summary: fact.summary,
      openedAt: prev ? prev.openedAt : fact.acceptedAt,
      resolved: false,
      resolvedAt: null,
      resolution: null,
      presented: false,
      presentedAt: null,
    };
    decisionsById.set(decisionId, next);
    let openSet = openDecisionIdsByRunGen.get(runGenKey);
    if (!openSet) {
      openSet = new Set();
      openDecisionIdsByRunGen.set(runGenKey, openSet);
    }
    openSet.add(decisionId);
    return decisionId;
  }

  /** @param {string} rootRunId @param {SettledBriefBatch} batch */
  function persistSettledBatch(rootRunId, batch) {
    let rawList = settledFactsByRoot.get(rootRunId);
    if (!rawList) {
      rawList = [];
      settledFactsByRoot.set(rootRunId, rawList);
    }
    rawList.push(...batch.facts);
    if (rawList.length > maxSettledHistory) {
      rawList.splice(0, rawList.length - maxSettledHistory);
    }
    let batchList = settledBatchesByRoot.get(rootRunId);
    if (!batchList) {
      batchList = [];
      settledBatchesByRoot.set(rootRunId, batchList);
    }
    batchList.push(batch);
    if (batchList.length > maxSettledHistory) {
      batchList.splice(0, batchList.length - maxSettledHistory);
    }
  }

  /** @param {SettledBriefBatch} batch */
  function notifyListeners(batch) {
    for (const listener of [...listeners]) {
      listener(cloneBatch(batch));
    }
  }

  /**
   * Flush pending facts for `rootRunId` synchronously and cancel any pending timer.
   * @param {string} rootRunId
   * @param {'deadline' | 'needs_you' | 'final' | 'manual'} [reason]
   * @returns {SettledBriefBatch | null}
   */
  function flush(rootRunId, reason = 'manual') {
    const pending = pendingByRoot.get(rootRunId);
    if (!pending || pending.facts.length === 0) {
      if (pending?.timer != null) clearTimer(pending.timer);
      pendingByRoot.delete(rootRunId);
      return null;
    }
    if (pending.timer != null) {
      clearTimer(pending.timer);
      pending.timer = null;
    }
    pendingByRoot.delete(rootRunId);
    /** @type {SettledBriefBatch} */
    const batch = {
      batchId: nextBatchId++,
      rootRunId,
      reason,
      firstAcceptedAt: pending.firstAcceptedAt,
      deadline: pending.deadline,
      flushedAt: now(),
      windowMs,
      facts: pending.facts,
    };
    persistSettledBatch(rootRunId, batch);
    notifyListeners(batch);
    return cloneBatch(batch);
  }

  /**
   * Append an urgent fact (`needs_you` or `final`) and immediately flush its root batch.
   * @param {SettledBriefFact} fact
   * @param {'needs_you' | 'final'} reason
   */
  function enqueueAndFlushImmediately(fact, reason) {
    const pending = pendingByRoot.get(fact.rootRunId);
    if (pending) {
      pending.facts.push(fact);
    } else {
      pendingByRoot.set(fact.rootRunId, {
        rootRunId: fact.rootRunId,
        firstAcceptedAt: fact.acceptedAt,
        deadline: fact.acceptedAt,
        timer: null,
        facts: [fact],
      });
    }
    return flush(fact.rootRunId, reason);
  }

  /**
   * Ingest one `working` fact under the root's fixed (non-sliding) deadline window.
   * @param {SettledBriefFact} fact
   */
  function ingestWorking(fact) {
    const existing = pendingByRoot.get(fact.rootRunId);
    if (!existing) {
      const deadline = fact.acceptedAt + windowMs;
      const entry = {
        rootRunId: fact.rootRunId,
        firstAcceptedAt: fact.acceptedAt,
        deadline,
        timer: null,
        facts: [fact],
      };
      pendingByRoot.set(fact.rootRunId, entry);
      if (windowMs === 0) {
        const batch = flush(fact.rootRunId, 'deadline');
        return { accepted: true, flushed: true, deadline, windowMs, batch };
      }
      entry.timer = setTimer(() => {
        if (!closed) flush(fact.rootRunId, 'deadline');
      }, windowMs);
      return { accepted: true, flushed: false, deadline, windowMs };
    }
    existing.facts.push(fact);
    // Fixed deadline invariant: never slide existing.deadline or reschedule existing.timer.
    if (fact.acceptedAt >= existing.deadline) {
      const batch = flush(fact.rootRunId, 'deadline');
      return { accepted: true, flushed: true, deadline: existing.deadline, windowMs, batch };
    }
    return { accepted: true, flushed: false, deadline: existing.deadline, windowMs };
  }

  /**
   * Ingest a three-state brief envelope.
   * @param {Record<string, any>} envelope
   */
  function ingest(envelope) {
    if (closed) {
      return { accepted: false, code: 'aggregator_closed' };
    }
    const acceptedAt = now();
    const parsed = normalizeEnvelope(envelope, acceptedAt);
    if (!parsed.ok || !parsed.fact) {
      return { accepted: false, code: 'invalid_envelope', reason: parsed.reason };
    }
    const { fact, hasExplicitSeq } = parsed;
    const runGenKey = makeRunGenKey(fact.runId, fact.generation);
    if (finalizedRunGens.has(runGenKey)) {
      return {
        accepted: false,
        code: 'final_absorbed',
        rootRunId: fact.rootRunId,
        runId: fact.runId,
        generation: fact.generation,
        state: fact.state,
      };
    }

    if (fact.state === 'needs_you') {
      const decisionId = recordMandatoryDecision(fact);
      const batch = enqueueAndFlushImmediately(fact, 'needs_you');
      return { accepted: true, flushed: true, decisionId, deadline: batch?.deadline ?? acceptedAt, batch };
    }

    if (fact.state === 'final') {
      const openDecisionIds = listOpenDecisionIds(runGenKey);
      if (openDecisionIds.length > 0 && isSuccessFinalOutcome(fact)) {
        return {
          accepted: false,
          code: 'unresolved_mandatory_decision',
          rootRunId: fact.rootRunId,
          runId: fact.runId,
          generation: fact.generation,
          openDecisionIds,
        };
      }
      finalizedRunGens.set(runGenKey, {
        settledAt: acceptedAt,
        outcome: fact.outcome ?? null,
        disposition: fact.disposition ?? null,
      });
      const batch = enqueueAndFlushImmediately(fact, 'final');
      return { accepted: true, flushed: true, deadline: batch?.deadline ?? acceptedAt, batch };
    }

    if (hasExplicitSeq) {
      const prevSeq = lastWorkingSeq.get(runGenKey);
      if (prevSeq !== undefined && fact.seq < prevSeq) {
        return {
          accepted: false,
          code: 'stale_seq',
          rootRunId: fact.rootRunId,
          runId: fact.runId,
          generation: fact.generation,
          seq: fact.seq,
        };
      }
      lastWorkingSeq.set(runGenKey, fact.seq);
    }
    return ingestWorking(fact);
  }

  /**
   * Mark a mandatory `needs_you` decision as resolved, unblocking a subsequent successful `final`.
   * @param {string} decisionId
   * @param {unknown} [resolution]
   */
  function resolveDecision(decisionId, resolution = null) {
    const cleanId = typeof decisionId === 'string' ? decisionId.trim() : '';
    const rec = cleanId ? decisionsById.get(cleanId) : null;
    if (!rec) return { resolved: false, code: 'decision_not_found' };
    rec.resolved = true;
    rec.resolvedAt = now();
    rec.resolution = resolution;
    rec.presented = true;
    if (rec.presentedAt === null) rec.presentedAt = rec.resolvedAt;
    const runGenKey = makeRunGenKey(rec.runId, rec.generation);
    openDecisionIdsByRunGen.get(runGenKey)?.delete(cleanId);
    return { resolved: true, decision: cloneDecision(rec) };
  }

  /**
   * Mark a mandatory `needs_you` decision as presented to the user without resolving it.
   * Satisfies parent turn-stopping presentation obligations while keeping child success `final` blocked.
   * @param {string} decisionId
   */
  function markDecisionPresented(decisionId) {
    const cleanId = typeof decisionId === 'string' ? decisionId.trim() : '';
    const rec = cleanId ? decisionsById.get(cleanId) : null;
    if (!rec) return { updated: false, code: 'decision_not_found' };
    rec.presented = true;
    rec.presentedAt = now();
    return { updated: true, decision: cloneDecision(rec) };
  }

  /** @param {string | null} [rootRunId] */
  function getOpenDecisions(rootRunId = null) {
    const filterRoot = typeof rootRunId === 'string' && rootRunId.trim() ? rootRunId.trim() : null;
    /** @type {MandatoryDecisionRecord[]} */
    const list = [];
    for (const rec of decisionsById.values()) {
      if (rec.resolved) continue;
      if (filterRoot && rec.rootRunId !== filterRoot && rec.runId !== filterRoot) continue;
      list.push(cloneDecision(rec));
    }
    return list;
  }

  /** @param {string | null} [rootRunId] */
  function getUnpresentedDecisions(rootRunId = null) {
    return getOpenDecisions(rootRunId).filter((rec) => !rec.presented);
  }

  /** @param {string} rootRunId */
  function getRawSettledFacts(rootRunId) {
    const list = settledFactsByRoot.get(String(rootRunId ?? '').trim());
    return list ? list.map(cloneFact) : [];
  }

  /** @param {string} rootRunId */
  function getSettledBatches(rootRunId) {
    const list = settledBatchesByRoot.get(String(rootRunId ?? '').trim());
    return list ? list.map(cloneBatch) : [];
  }

  /** @param {string} rootRunId */
  function getPendingBatch(rootRunId) {
    const pending = pendingByRoot.get(String(rootRunId ?? '').trim());
    if (!pending) return null;
    return {
      rootRunId: pending.rootRunId,
      firstAcceptedAt: pending.firstAcceptedAt,
      deadline: pending.deadline,
      facts: pending.facts.map(cloneFact),
    };
  }

  /** @param {string} runId @param {number} [generation] */
  function isFinalized(runId, generation = 0) {
    return finalizedRunGens.has(makeRunGenKey(String(runId ?? '').trim(), generation));
  }

  /** @param {'deadline' | 'needs_you' | 'final' | 'manual'} [reason] */
  function flushAll(reason = 'manual') {
    /** @type {SettledBriefBatch[]} */
    const flushed = [];
    for (const rootRunId of [...pendingByRoot.keys()]) {
      const batch = flush(rootRunId, reason);
      if (batch) flushed.push(batch);
    }
    return flushed;
  }

  /** @param {(batch: SettledBriefBatch) => void} listener */
  function subscribe(listener) {
    if (typeof listener !== 'function') return () => {};
    listeners.add(listener);
    return () => { listeners.delete(listener); };
  }

  function close() {
    if (closed) return;
    closed = true;
    for (const pending of pendingByRoot.values()) {
      if (pending.timer != null) clearTimer(pending.timer);
    }
    pendingByRoot.clear();
    listeners.clear();
  }

  return {
    windowMs,
    ingest,
    flush,
    flushAll,
    resolveDecision,
    markDecisionPresented,
    getOpenDecisions,
    getUnpresentedDecisions,
    getRawSettledFacts,
    getSettledBatches,
    getPendingBatch,
    isFinalized,
    subscribe,
    close,
  };
}
