/**
 * Structured `agent/turn-stopping` obligation gate for Whale Bots.
 *
 * Inspects strictly structured, synchronous obligations before a turn closes:
 * - Unresolved post-compaction `NOTES.md` first-read obligation;
 * - Unpresented mandatory `needs_you` blocking decisions.
 *
 * Guarantees:
 * - Never calls unbounded waits or polling loops.
 * - Submits only structured obligation facts (`{ obligationIds, phase, reason, guidance }`).
 * - Monotonically converges under a hard cap of 3 intercepts per turn plus a wall-clock deadline;
 *   the first intercept freezes the mandatory obligation ID set so new/unrelated work never
 *   resets the intercept budget.
 * - Supports both the Wave 4 `turnEnds.requestIntercept` contract and legacy host callbacks.
 */

export const MAX_TURN_STOPPING_INTERCEPTS = 3;
export const DEFAULT_TURN_STOPPING_DEADLINE_MS = 15_000;
const MAX_TRACKED_TURNS = 256;

/**
 * @typedef {{
 *   id: string,
 *   kind: 'compaction-notes-read' | 'needs-you-decision',
 *   phase: string,
 *   reason: string,
 *   guidance: string,
 * }} StructuredObligation
 * @typedef {{
 *   obligationIds: string[],
 *   phase: string,
 *   reason: string,
 *   guidance: string,
 * }} StructuredInterceptFact
 */

/** @param {any} runtime @param {any} resolved @param {string} sessionId @param {any} payload */
function collectUnpresentedNeedsYou(runtime, resolved, sessionId, payload) {
  /** @type {Array<{ decisionId: string, summary?: string }>} */
  const raw = [];
  const fromAggregator = runtime?.briefAggregator?.getUnpresentedDecisions?.(sessionId);
  if (Array.isArray(fromAggregator)) raw.push(...fromAggregator);
  const fromRuntime = runtime?.getUnpresentedNeedsYouDecisions?.({
    botId: resolved?.bot?.id ?? '',
    sessionId,
    payload,
  });
  if (Array.isArray(fromRuntime)) raw.push(...fromRuntime);
  if (Array.isArray(payload?.unpresentedDecisions)) raw.push(...payload.unpresentedDecisions);
  return raw;
}

/** @param {Map<string, StructuredObligation>} obligations @param {any} runtime @param {string} botId @param {string} sid */
function addCompactionObligation(obligations, runtime, botId, sid) {
  const compaction = runtime?.memoryService?.getCompactionReadObligation?.({ botId, sessionId: sid });
  if (compaction?.required !== true) return;
  const gen = Number(compaction.compactionGeneration ?? 1);
  const id = `compaction:notes-read:${botId}:${sid}:gen-${gen}`;
  obligations.set(id, {
    id,
    kind: 'compaction-notes-read',
    phase: 'compaction-recovery',
    reason: 'unmet_compaction_notes_read',
    guidance: `Context compaction (generation ${gen}) occurred. Read NOTES.md before concluding this turn.`,
  });
}

/** @param {Map<string, StructuredObligation>} obligations @param {any} runtime @param {any} resolved @param {string} sid @param {any} payload */
function addNeedsYouObligations(obligations, runtime, resolved, sid, payload) {
  for (const decision of collectUnpresentedNeedsYou(runtime, resolved, sid, payload)) {
    const decisionId = String(decision?.decisionId ?? '').trim();
    if (!decisionId) continue;
    const id = `needs-you:decision:${decisionId}`;
    if (obligations.has(id)) continue;
    const rawSummary = typeof decision?.summary === 'string' ? decision.summary.trim() : '';
    const summary = rawSummary || 'Present this blocking decision clearly to the user before concluding.';
    obligations.set(id, {
      id,
      kind: 'needs-you-decision',
      phase: 'needs-you-presentation',
      reason: 'unpresented_mandatory_needs_you',
      guidance: `Unpresented mandatory needs_you decision (${decisionId}): ${summary}`,
    });
  }
}

/**
 * Collect all currently unsatisfied structured obligations synchronously.
 * Never performs polling or unbounded waits.
 * @param {{ runtime?: any, resolved?: any, sessionId?: string, payload?: any }} params
 * @returns {StructuredObligation[]}
 */
export function collectTurnStoppingObligations({ runtime, resolved, sessionId, payload }) {
  const sid = String(sessionId ?? resolved?.sessionId ?? '').trim();
  const botId = String(resolved?.bot?.id ?? '').trim();
  if (!sid || !botId) return [];
  /** @type {Map<string, StructuredObligation>} */
  const obligations = new Map();
  addCompactionObligation(obligations, runtime, botId, sid);
  addNeedsYouObligations(obligations, runtime, resolved, sid, payload);
  return [...obligations.values()];
}

/** @param {StructuredObligation[]} obligations */
function resolveGatePhase(obligations) {
  const phases = [...new Set(obligations.map((o) => o.phase))];
  if (phases.length === 1) return phases[0];
  return 'compaction-and-needs-you';
}

/** @param {any} payload */
function resolveHostInterceptCount(payload) {
  if (Number.isInteger(payload?.turnEnds?.interceptCount)) return Number(payload.turnEnds.interceptCount);
  if (Number.isInteger(payload?.interceptCount)) return Number(payload.interceptCount);
  return 0;
}

/** @param {StructuredObligation[]} remaining @returns {StructuredInterceptFact} */
function buildStructuredFact(remaining) {
  return {
    obligationIds: remaining.map((o) => o.id),
    phase: resolveGatePhase(remaining),
    reason: [...new Set(remaining.map((o) => o.reason))].join(','),
    guidance: remaining.map((o) => o.guidance).join(' '),
  };
}

/** @param {any} payload @param {number} configuredMax */
function resolveEffectiveMaxIntercepts(payload, configuredMax) {
  const hostMax = payload?.turnEnds?.maxIntercepts ?? payload?.maxIntercepts;
  const boundedHost = Number.isInteger(hostMax) && Number(hostMax) >= 0 ? Number(hostMax) : MAX_TURN_STOPPING_INTERCEPTS;
  return Math.max(0, Math.min(MAX_TURN_STOPPING_INTERCEPTS, configuredMax, boundedHost));
}

/** @param {any} payload @param {number} nowMs @param {number} defaultDeadlineMs @param {number | null} existingDeadline */
function resolveEffectiveDeadline(payload, nowMs, defaultDeadlineMs, existingDeadline) {
  const hostBudgetMs = payload?.turnEnds?.deadlineBudgetMs ?? payload?.deadlineBudgetMs;
  const hostDeadlineAt = payload?.turnEnds?.deadlineAt ?? payload?.deadlineAt;
  const hostDeadlineMs = payload?.turnEnds?.deadlineMs ?? payload?.deadlineMs;
  let deadline = existingDeadline;
  if (deadline === null) {
    const budget = Number.isFinite(hostBudgetMs) && Number(hostBudgetMs) >= 0
      ? Math.min(defaultDeadlineMs, Number(hostBudgetMs))
      : defaultDeadlineMs;
    deadline = nowMs + budget;
  }
  // Wave 4 ReactLoopAgent locks `turnEnds.deadlineMs` as an absolute wall-clock timestamp.
  if (Number.isFinite(hostDeadlineMs)) {
    deadline = Math.min(deadline, Number(hostDeadlineMs));
  }
  if (Number.isFinite(hostDeadlineAt)) {
    deadline = Math.min(deadline, Number(hostDeadlineAt));
  }
  return deadline;
}

/** @param {any} payload */
function hasStructuredCollector(payload) {
  return typeof payload?.turnEnds?.requestIntercept === 'function'
    || typeof payload?.requestIntercept === 'function';
}

/**
 * Freeze obligations on first check and return only the remaining frozen obligations.
 * @param {{ frozenObligationIds: Set<string> | null }} state
 * @param {StructuredObligation[]} obligations
 */
function selectRemainingFrozenObligations(state, obligations) {
  if (obligations.length === 0) {
    const emptyReason = state.frozenObligationIds !== null ? 'frozen_obligations_satisfied' : 'no_obligations';
    return { remaining: /** @type {StructuredObligation[]} */ ([]), emptyReason };
  }
  if (state.frozenObligationIds === null) {
    state.frozenObligationIds = new Set(obligations.map((o) => o.id));
  }
  const remaining = obligations.filter((o) => state.frozenObligationIds?.has(o.id));
  return { remaining, emptyReason: remaining.length === 0 ? 'frozen_obligations_satisfied' : null };
}

/**
 * Submit a structured obligation fact to either the Wave 4 `turnEnds` collector
 * or a legacy host callback / steer channel.
 * @param {any} payload
 * @param {StructuredInterceptFact} fact
 * @param {{ onIntercept?: ((fact: StructuredInterceptFact, payload: any) => unknown) | null, allowLegacySteer?: boolean, turnKey: string, interceptCount: number }} opts
 */
function submitStructuredIntercept(payload, fact, opts) {
  if (typeof payload?.turnEnds?.requestIntercept === 'function') {
    const result = payload.turnEnds.requestIntercept(fact);
    return { submitted: true, mode: 'turnEnds.requestIntercept', result };
  }
  if (typeof payload?.requestIntercept === 'function') {
    const result = payload.requestIntercept(fact);
    return { submitted: true, mode: 'payload.requestIntercept', result };
  }
  if (Array.isArray(payload?.turnEnds?.obligations)) {
    payload.turnEnds.obligations.push(fact);
    return { submitted: true, mode: 'turnEnds.obligations', result: fact };
  }
  if (typeof payload?.onIntercept === 'function') {
    const result = payload.onIntercept(fact, payload);
    return { submitted: true, mode: 'payload.onIntercept', result };
  }
  if (typeof opts.onIntercept === 'function') {
    const result = opts.onIntercept(fact, payload);
    return { submitted: true, mode: 'options.onIntercept', result };
  }
  if (opts.allowLegacySteer !== false && !payload?.turnEnds && typeof payload?.agent?.steer === 'function') {
    const message = {
      id: `turn-stopping-gate:${opts.turnKey}:${opts.interceptCount}`,
      role: 'user',
      content: [{ type: 'text', text: fact.guidance }],
      source: {
        kind: 'dsh-bots:turn-stopping-gate',
        obligationIds: fact.obligationIds,
        phase: fact.phase,
        reason: fact.reason,
      },
    };
    payload.agent.steer(message);
    return { submitted: true, mode: 'legacy.agent.steer', result: message };
  }
  return { submitted: false, mode: 'none', result: null };
}

/**
 * Create a monotonic turn-stopping obligation gate controller.
 * @param {{
 *   now?: () => number,
 *   maxIntercepts?: number,
 *   defaultDeadlineMs?: number,
 *   onIntercept?: ((fact: StructuredInterceptFact, payload: any) => unknown) | null,
 *   allowLegacySteer?: boolean,
 * }} [options]
 */
export function createTurnStoppingGate(options = {}) {
  const now = typeof options.now === 'function' ? options.now : () => Date.now();
  const configuredMax = Number.isInteger(options.maxIntercepts) && Number(options.maxIntercepts) >= 0
    ? Math.min(MAX_TURN_STOPPING_INTERCEPTS, Number(options.maxIntercepts))
    : MAX_TURN_STOPPING_INTERCEPTS;
  const defaultDeadlineMs = Number.isFinite(options.defaultDeadlineMs) && Number(options.defaultDeadlineMs) >= 0
    ? Number(options.defaultDeadlineMs)
    : DEFAULT_TURN_STOPPING_DEADLINE_MS;
  const onIntercept = typeof options.onIntercept === 'function' ? options.onIntercept : null;
  const allowLegacySteer = options.allowLegacySteer !== false;

  /** @type {Map<string, { interceptCount: number, deadlineAt: number | null, frozenObligationIds: Set<string> | null }>} */
  const turnStates = new Map();

  /** @param {string} key */
  function getOrCreateState(key) {
    let state = turnStates.get(key);
    if (!state) {
      if (turnStates.size >= MAX_TRACKED_TURNS) {
        const oldest = turnStates.keys().next().value;
        if (oldest !== undefined) turnStates.delete(oldest);
      }
      state = { interceptCount: 0, deadlineAt: null, frozenObligationIds: null };
      turnStates.set(key, state);
    }
    return state;
  }

  /** @param {string} sessionId @param {number | string} [turn] */
  function clearTurn(sessionId, turn = undefined) {
    const prefix = `${String(sessionId ?? '').trim()}\0`;
    if (turn !== undefined) {
      turnStates.delete(`${prefix}${String(turn)}`);
      return;
    }
    for (const key of [...turnStates.keys()]) {
      if (key.startsWith(prefix)) turnStates.delete(key);
    }
  }

  /**
   * Report remaining unmet obligations when budget or deadline is exhausted so the Wave 4
   * host gate commits `incomplete` instead of falsely allowing `completed`, while halting
   * legacy `agent.steer` retries.
   * @param {any} payload
   * @param {StructuredInterceptFact} fact
   * @param {{ reason: 'max_intercepts_reached' | 'deadline_exceeded', currentCount: number, maxIntercepts: number, deadlineAt: number, turnKey: string }} meta
   */
  function concludeExhausted(payload, fact, meta) {
    if (hasStructuredCollector(payload)) {
      const submission = submitStructuredIntercept(payload, fact, {
        onIntercept: null,
        allowLegacySteer: false,
        turnKey: meta.turnKey,
        interceptCount: meta.currentCount,
      });
      return {
        intercepted: false,
        reportedForIncomplete: submission.submitted,
        reason: meta.reason,
        incomplete: true,
        fact,
        interceptCount: meta.currentCount,
        maxIntercepts: meta.maxIntercepts,
        deadlineAt: meta.deadlineAt,
        submission,
      };
    }
    return {
      intercepted: false,
      reportedForIncomplete: false,
      reason: meta.reason,
      incomplete: true,
      interceptCount: meta.currentCount,
      maxIntercepts: meta.maxIntercepts,
      deadlineAt: meta.deadlineAt,
    };
  }

  /**
   * Evaluate one `agent/turn-stopping` checkpoint synchronously.
   * @param {any} payload
   * @param {{ runtime?: any, resolved?: any, sessionId?: string }} context
   */
  function evaluate(payload, context) {
    if (payload?.signal?.aborted) return { intercepted: false, reason: 'aborted', incomplete: false };
    const sid = String(context?.sessionId ?? context?.resolved?.sessionId ?? '').trim();
    if (!sid) return { intercepted: false, reason: 'no_session', incomplete: false };

    const turnKey = `${sid}\0${String(payload?.turn ?? 'current')}`;
    const state = getOrCreateState(turnKey);
    const maxIntercepts = resolveEffectiveMaxIntercepts(payload, configuredMax);
    const currentCount = Math.max(state.interceptCount, resolveHostInterceptCount(payload));
    const obligations = collectTurnStoppingObligations({ runtime: context?.runtime, resolved: context?.resolved, sessionId: sid, payload });
    const { remaining, emptyReason } = selectRemainingFrozenObligations(state, obligations);
    if (remaining.length === 0) {
      return { intercepted: false, reason: emptyReason, incomplete: false, interceptCount: currentCount };
    }

    const nowMs = now();
    const deadlineAt = resolveEffectiveDeadline(payload, nowMs, defaultDeadlineMs, state.deadlineAt);
    state.deadlineAt = deadlineAt;
    const fact = buildStructuredFact(remaining);

    if (currentCount >= maxIntercepts) {
      return concludeExhausted(payload, fact, { reason: 'max_intercepts_reached', currentCount, maxIntercepts, deadlineAt, turnKey });
    }
    if (nowMs >= deadlineAt) {
      return concludeExhausted(payload, fact, { reason: 'deadline_exceeded', currentCount, maxIntercepts, deadlineAt, turnKey });
    }

    state.interceptCount = currentCount + 1;
    const submission = submitStructuredIntercept(payload, fact, {
      onIntercept, allowLegacySteer, turnKey, interceptCount: state.interceptCount,
    });
    return { intercepted: true, incomplete: false, fact, interceptCount: state.interceptCount, maxIntercepts, deadlineAt, submission };
  }

  return {
    evaluate,
    clearTurn,
    clearAll: () => turnStates.clear(),
  };
}

/**
 * Install the `agent/turn-stopping` structured obligation gate onto a host `ctx`.
 * Designed for ultra-thin wiring from `prompt-engine.js`.
 * @param {any} ctx
 * @param {{
 *   getRuntimeForSession: (sessionOrCtx: any) => any,
 *   resolveBotForSession: (runtime: any, sessionOrCtx: any, hostCtx?: any) => any,
 *   isV2BodyResolved: (runtime: any, resolved: any, sessionOrCtx: any) => boolean,
 *   gateOptions?: Parameters<typeof createTurnStoppingGate>[0],
 * }} hooks
 * @returns {() => void}
 */
export function installTurnStoppingGate(ctx, hooks) {
  if (typeof ctx?.on !== 'function') return () => {};
  const gate = createTurnStoppingGate(hooks?.gateOptions);
  const off = ctx.on('agent/turn-stopping', (/** @type {any} */ payload) => {
    try {
      const target = payload?.agent ? { agent: payload.agent } : (payload?.session ? { session: payload.session } : payload);
      const runtime = hooks.getRuntimeForSession(target);
      const resolved = runtime ? hooks.resolveBotForSession(runtime, target, ctx) : null;
      if (!resolved?.sessionId || !hooks.isV2BodyResolved(runtime, resolved, target)) return;
      gate.evaluate(payload, { runtime, resolved, sessionId: resolved.sessionId });
    } catch {
      // Never block or crash unrelated turns on hook errors.
    }
  }, { global: true });

  return () => {
    gate.clearAll();
    try { off?.(); } catch { /* Ignore. */ }
  };
}
