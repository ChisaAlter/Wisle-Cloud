/**
 * Real-time SSE hub for Big Fish Workbench (`/dsh-whale/events`).
 * Eliminates 3s polling in `WhaleTodosView`, projects authoritative Host
 * `rootTurn` / `pendingInput` state, and supports full snapshot reconciliation
 * after any disconnect/reconnect (never treating SSE close as task termination).
 */
import { isBusyCard, needsUserAttention } from './task-card-schema.js';

const HEARTBEAT_MS = 20_000;
const TAIL_COALESCE_MS = 500;
const RELEVANT_SESSION_EVENTS = new Set([
  'turn/start',
  'turn/end',
  'tool/call',
  'approval/asked',
  'approval/decided',
  'user-questions/asked',
  'user-questions/answered',
  'deliverables/presented',
]);

function readRootTurn(ctx, session) {
  const projections = ctx?.get?.('sessionProjections');
  if (typeof projections?.stateOf !== 'function' || !session) return null;
  try {
    const tb = projections.stateOf(session, 'turnBoundary');
    if (!tb) return null;
    return {
      open: tb.openTurnStartSeq !== null && tb.openTurnStartSeq !== undefined,
      turn: tb.lastTurn ?? null,
      stepSeq: tb.lastStepStartSeq ?? null,
    };
  } catch {
    return null;
  }
}

function gatewayEventKind(eventName) {
  if (eventName === 'approval/request') return 'approval';
  if (eventName === 'user-questions/request') return 'question';
  return 'other';
}

/**
 * Read `typertGateway.getPendingRemoteEvents()` once and index pending input
 * kinds by `agentId` so snapshot builds avoid O(cards * events) rescans.
 * @param {any} ctx
 * @returns {Map<string, Set<string>>}
 */
function indexGatewayPendingInputs(ctx) {
  /** @type {Map<string, Set<string>>} */
  const byAgent = new Map();
  const gateway = ctx?.get?.('typertGateway');
  if (typeof gateway?.getPendingRemoteEvents !== 'function') return byAgent;
  try {
    for (const entry of gateway.getPendingRemoteEvents() ?? []) {
      const sid = String(entry?.agentId ?? '');
      if (!sid) continue;
      let kinds = byAgent.get(sid);
      if (!kinds) {
        kinds = new Set();
        byAgent.set(sid, kinds);
      }
      kinds.add(gatewayEventKind(entry?.event));
    }
  } catch { /* Optional gateway inspection. */ }
  return byAgent;
}

/**
 * @param {any} ctx
 * @param {string} sid
 * @param {Set<string>} pending
 * @param {Map<string, Set<string>>} [gatewayPendingByAgent]
 */
function collectGatewayPendingInputs(ctx, sid, pending, gatewayPendingByAgent) {
  if (!sid) return;
  if (gatewayPendingByAgent instanceof Map) {
    const kinds = gatewayPendingByAgent.get(sid);
    if (kinds) {
      for (const kind of kinds) pending.add(kind);
    }
    return;
  }
  const gateway = ctx?.get?.('typertGateway');
  if (typeof gateway?.getPendingRemoteEvents !== 'function') return;
  try {
    for (const entry of gateway.getPendingRemoteEvents() ?? []) {
      if (String(entry?.agentId ?? '') === sid) pending.add(gatewayEventKind(entry?.event));
    }
  } catch { /* Optional gateway inspection. */ }
}

/**
 * @param {any} ctx
 * @param {any} session
 * @param {string} [sessionId]
 * @param {Map<string, Set<string>>} [gatewayPendingByAgent]
 */
function readLivePendingInputs(ctx, session, sessionId = '', gatewayPendingByAgent = undefined) {
  const pending = new Set();
  if (session) {
    for (const [serviceName, kind] of [['approval', 'approval'], ['userQuestions', 'question']]) {
      const svc = ctx?.get?.(serviceName);
      if (typeof svc?.pending !== 'function') continue;
      try {
        const rows = svc.pending(session);
        if (Array.isArray(rows) && rows.length > 0) pending.add(kind);
      } catch { /* Optional service inspection. */ }
    }
  }
  collectGatewayPendingInputs(ctx, String(session?.id ?? sessionId ?? ''), pending, gatewayPendingByAgent);
  return [...pending];
}

/**
 * Inspect authoritative live status (`running`, `rootTurn`, `pendingInput`)
 * for a single session from Host services without mutating or hydrating it.
 * @param {any} ctx
 * @param {string} sessionId
 * @param {{ gatewayPendingByAgent?: Map<string, Set<string>> }} [options]
 */
export function readAuthoritativeSessionState(ctx, sessionId, options = {}) {
  if (!sessionId) return { active: false, running: false, rootTurn: null, pendingInput: [] };
  const gatewayPendingByAgent = options?.gatewayPendingByAgent;
  const agentsSvc = ctx?.get?.('agents') ?? ctx?.agents;
  const agent = agentsSvc?.get?.(sessionId);
  if (!agent) {
    const gatewayPending = readLivePendingInputs(ctx, null, sessionId, gatewayPendingByAgent);
    return { active: false, running: false, rootTurn: null, pendingInput: gatewayPending };
  }
  const rootTurn = readRootTurn(ctx, agent.session);
  const pendingInput = readLivePendingInputs(ctx, agent.session, sessionId, gatewayPendingByAgent);
  return {
    active: true,
    running: agent.status === 'running' || rootTurn?.open === true,
    rootTurn,
    pendingInput,
  };
}

/**
 * @param {any} ctx
 * @param {any} card
 * @param {{ residentSessionId?: string, delegated?: boolean, gatewayPendingByAgent?: Map<string, Set<string>> }} [options]
 */
function projectCardLiveState(ctx, card, { residentSessionId = '', delegated = false, gatewayPendingByAgent } = {}) {
  if (!card.sessionId || !isBusyCard(card)) return card;
  const live = readAuthoritativeSessionState(ctx, card.sessionId, { gatewayPendingByAgent });
  const mergedPending = [...new Set([...(card.pendingInput ?? []), ...live.pendingInput])];
  let projectedState = card.state;
  if (card.state !== 'stopping') {
    if (mergedPending.includes('approval')) projectedState = 'waiting_approval';
    else if (mergedPending.includes('question')) projectedState = 'waiting_input';
  }
  const delegatedApproval = Boolean(delegated && residentSessionId);
  const actionSessionId = projectedState === 'waiting_approval' && delegatedApproval
    ? residentSessionId
    : card.sessionId;
  return {
    ...card,
    state: projectedState,
    pendingInput: mergedPending,
    rootTurn: live.rootTurn,
    delegatedApproval,
    actionSessionId,
  };
}

function collectNeedsYouEntries(settings, residentSessionId, resident, cards) {
  const needsYou = [];
  const hasDelegatedCardApproval = cards.some(
    (card) => card.state === 'waiting_approval' && card.delegatedApproval && card.actionSessionId === residentSessionId,
  );
  const residentOwnPending = hasDelegatedCardApproval
    ? resident.pendingInput.filter((kind) => kind !== 'approval')
    : resident.pendingInput;
  if (residentOwnPending.length > 0 && residentSessionId) {
    const waitingApproval = residentOwnPending.includes('approval');
    needsYou.push({
      kind: 'resident',
      cardId: '',
      title: String(settings.name || '鲸鱼娘'),
      sessionId: residentSessionId,
      actionSessionId: residentSessionId,
      state: waitingApproval ? 'waiting_approval' : 'waiting_input',
      pendingInput: residentOwnPending,
      phase: waitingApproval ? '主对话等待审批' : '主对话等待回答',
    });
  }
  for (const card of cards) {
    if (!needsUserAttention(card)) continue;
    needsYou.push({
      kind: 'card',
      cardId: card.id,
      title: card.title,
      sessionId: card.sessionId,
      actionSessionId: card.actionSessionId || card.sessionId,
      delegatedApproval: Boolean(card.delegatedApproval),
      state: card.state,
      pendingInput: card.pendingInput ?? [],
      phase: card.phase || (card.state === 'waiting_approval' ? '等待审批' : '等待回答'),
    });
  }
  return needsYou;
}

/**
 * Build the authoritative Big Fish workbench snapshot: unified task cards,
 * auto-advance setting, resident session live status, and unified `needsYou`
 * badge list across both the resident session and all managed task cards.
 * @param {any} ctx
 * @param {any} scope
 */
export function buildWorkbenchSnapshot(ctx, scope) {
  const settings = scope?.get?.() ?? {};
  const residentSessionId = String(settings.sessionId ?? '').trim();
  const todos = ctx?.get?.('whaleTodos');
  const rawCards = todos?.available && typeof todos.list === 'function' ? todos.list() : [];
  const gatewayPendingByAgent = indexGatewayPendingInputs(ctx);
  const cards = rawCards.map((card) => projectCardLiveState(ctx, card, {
    residentSessionId,
    delegated: Boolean(todos?.delegationDisposers?.has?.(card.id)),
    gatewayPendingByAgent,
  }));
  const resident = readAuthoritativeSessionState(ctx, residentSessionId, { gatewayPendingByAgent });
  const needsYou = collectNeedsYouEntries(settings, residentSessionId, resident, cards);
  return {
    at: Date.now(),
    available: Boolean(todos?.available),
    autoAdvance: todos?.available && typeof todos.autoAdvanceEnabled === 'function'
      ? todos.autoAdvanceEnabled()
      : settings.autoAdvance === true,
    residentSessionId,
    resident,
    cards,
    needsYou,
    activeCount: cards.filter((card) => isBusyCard(card)).length,
  };
}

/**
 * Create an SSE hub bound to a whale host context and settings scope.
 * @param {any} ctx
 * @param {any} scope
 * @param {{ coalesceMs?: number }} [options]
 */
export function createWhaleSseHub(ctx, scope, options = {}) {
  /** @type {Set<any>} */
  const clients = new Set();
  const rawCoalesceMs = options?.coalesceMs;
  const tailWindowMs = typeof rawCoalesceMs === 'number' && Number.isFinite(rawCoalesceMs) && rawCoalesceMs >= 0
    ? rawCoalesceMs
    : TAIL_COALESCE_MS;
  let seq = 0;
  let closed = false;
  /** @type {string | null} */
  let pendingReason = null;
  /** @type {ReturnType<typeof setTimeout> | null} */
  let flushTimer = null;
  /** @type {ReturnType<typeof setTimeout> | null} */
  let cooldownTimer = null;
  let unsubTodos = null;
  let boundTodoService = null;

  function clearPendingTimers() {
    if (flushTimer) {
      clearTimeout(flushTimer);
      flushTimer = null;
    }
    if (cooldownTimer) {
      clearTimeout(cooldownTimer);
      cooldownTimer = null;
    }
    pendingReason = null;
  }

  function formatFrame(eventName, data) {
    seq += 1;
    return `id: ${seq}\nevent: ${eventName}\ndata: ${JSON.stringify(data)}\n\n`;
  }

  function broadcast(eventName, payload) {
    if (closed || clients.size === 0) return;
    const frame = formatFrame(eventName, payload);
    for (const res of [...clients]) {
      try {
        if (res.writableEnded || res.destroyed) {
          clients.delete(res);
          continue;
        }
        res.write(frame);
      } catch {
        clients.delete(res);
      }
    }
    if (clients.size === 0) {
      clearPendingTimers();
      stopHeartbeat();
    }
  }

  function startCooldown() {
    if (closed || cooldownTimer) return;
    cooldownTimer = setTimeout(() => {
      cooldownTimer = null;
      if (closed || clients.size === 0 || pendingReason === null) {
        pendingReason = null;
        return;
      }
      flushSnapshot();
    }, tailWindowMs);
    cooldownTimer.unref?.();
  }

  function flushSnapshot() {
    if (closed || clients.size === 0 || pendingReason === null) {
      pendingReason = null;
      return;
    }
    const reason = pendingReason;
    pendingReason = null;
    const snap = buildWorkbenchSnapshot(ctx, scope);
    broadcast('snapshot', { ...snap, reason });
    if (!closed && clients.size > 0) {
      startCooldown();
    }
  }

  function pushSnapshot(reason = 'update') {
    if (closed || clients.size === 0) return;
    pendingReason = String(reason || 'update');
    if (flushTimer || cooldownTimer) return;
    flushTimer = setTimeout(() => {
      flushTimer = null;
      flushSnapshot();
    }, 0);
    flushTimer.unref?.();
  }

  function attachTodoSubscription() {
    const todos = ctx?.get?.('whaleTodos');
    if (todos === boundTodoService) return;
    try { unsubTodos?.(); } catch { /* Ignore. */ }
    unsubTodos = null;
    boundTodoService = todos;
    if (todos && typeof todos.subscribe === 'function') {
      unsubTodos = todos.subscribe((change) => {
        pushSnapshot(change?.kind || 'todo-change');
      });
    }
  }

  const offService = typeof ctx?.on === 'function'
    ? ctx.on('internal/service', (serviceName) => {
        if (serviceName === 'whaleTodos') {
          attachTodoSubscription();
          pushSnapshot('service-ready');
        }
      })
    : null;

  const offSession = typeof ctx?.on === 'function'
    ? ctx.on('session/event', (session, event) => {
        if (closed || clients.size === 0 || !RELEVANT_SESSION_EVENTS.has(event?.type)) return;
        const sid = String(session?.id ?? '');
        const residentId = String(scope?.get?.()?.sessionId ?? '');
        const todos = ctx?.get?.('whaleTodos');
        if (sid === residentId || todos?.activeBySession?.has?.(sid)) {
          pushSnapshot(`session:${event.type}`);
        }
      }, { global: true })
    : null;

  /** @type {ReturnType<typeof setInterval> | null} */
  let heartbeat = null;

  function stopHeartbeat() {
    if (heartbeat) {
      clearInterval(heartbeat);
      heartbeat = null;
    }
  }

  function ensureHeartbeat() {
    if (closed || heartbeat || clients.size === 0) return;
    heartbeat = setInterval(() => {
      for (const res of [...clients]) {
        try {
          if (res.writableEnded || res.destroyed) clients.delete(res);
          else res.write(`: ping ${Date.now()}\n\n`);
        } catch {
          clients.delete(res);
        }
      }
      if (clients.size === 0) {
        clearPendingTimers();
        stopHeartbeat();
      }
    }, HEARTBEAT_MS);
    heartbeat.unref?.();
  }

  function handleStream(req, res) {
    if (closed) {
      res.writeHead?.(503);
      res.end?.();
      return;
    }
    attachTodoSubscription();
    res.writeHead(200, {
      'content-type': 'text/event-stream; charset=utf-8',
      'cache-control': 'no-cache, no-transform',
      connection: 'keep-alive',
      'x-accel-buffering': 'no',
    });
    res.flushHeaders?.();
    clients.add(res);
    ensureHeartbeat();
    try {
      const snap = buildWorkbenchSnapshot(ctx, scope);
      res.write(formatFrame('snapshot', { ...snap, reason: 'connect' }));
    } catch {
      clients.delete(res);
      if (clients.size === 0) {
        clearPendingTimers();
        stopHeartbeat();
      }
      res.end();
      return;
    }
    const cleanup = () => {
      clients.delete(res);
      if (clients.size === 0) {
        clearPendingTimers();
        stopHeartbeat();
      }
    };
    req.on?.('close', cleanup);
    res.on?.('close', cleanup);
  }

  function close() {
    closed = true;
    clearPendingTimers();
    stopHeartbeat();
    try { unsubTodos?.(); } catch { /* Ignore. */ }
    try { offService?.(); } catch { /* Ignore. */ }
    try { offSession?.(); } catch { /* Ignore. */ }
    for (const res of [...clients]) {
      try { res.end(); } catch { /* Ignore. */ }
    }
    clients.clear();
  }

  return { handleStream, pushSnapshot, close, clientCount: () => clients.size };
}
