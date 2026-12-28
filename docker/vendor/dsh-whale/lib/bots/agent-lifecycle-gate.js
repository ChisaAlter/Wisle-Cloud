/**
 * Unified `agent/created` lifecycle gate (`BotAgentLifecycleGate`) for Wisle Bots.
 *
 * Consolidates the 3 separate `agent/created` listeners across `host-mount.js`,
 * `permission-sync.js`, and `session-work.js` into a SINGLE per-`ctx` listener
 * guarded by an in-memory `knownBotSessionIds: Set<string>` O(1) short-circuit.
 * Non-Bot sessions incur 0 `fs.existsSync` calls and 0 SQLite / store table scans.
 */
import { BOT_PRESET_ID, BOT_WORKER_PRESET_ID } from '../preset.js';

/** @type {WeakMap<object, BotAgentLifecycleGate>} */
const gateByCtx = new WeakMap();

/** @param {unknown} preset */
export function isBotPresetId(preset) {
  return preset === BOT_PRESET_ID || preset === BOT_WORKER_PRESET_ID;
}

/** @param {any} payload */
export function extractAgentLifecycleInfo(payload) {
  const agent = payload && payload.agent ? payload.agent : payload;
  const session = agent ? (agent.session ?? null) : null;
  const sid = String((agent && agent.id) || (session && session.id) || '').trim();
  const header = session ? (session.header ?? null) : null;
  const isBotPreset = isBotPresetId(header?.agentPreset);
  return { agent, session, sid, header, isBotPreset };
}

export class BotAgentLifecycleGate {
  /** @param {any} ctx */
  constructor(ctx) {
    this.ctx = ctx;
    /** @type {Set<string>} */
    this.knownBotSessionIds = new Set();
    /** @type {Map<string, (info: ReturnType<typeof extractAgentLifecycleInfo>, payload: any) => void>} */
    this.handlers = new Map();
    /** @type {(() => void) | null} */
    this.offCreated = null;
    /** @type {WeakSet<object>} */
    this.boundStores = new WeakSet();
    /** @type {WeakSet<object>} */
    this.boundEventBuses = new WeakSet();
    /** @type {Array<() => void>} */
    this.busUnsubs = [];
    this.hasBoundStore = false;
    this.disposed = false;
    this.hydrationEpoch = 0;
    this.runtimeHooksPending = false;
    /** @type {(() => any) | null} */
    this.pendingStoreHydrator = null;
    /** @type {Promise<void> | null} */
    this.pendingHydration = null;
    /** @type {Array<{ info: ReturnType<typeof extractAgentLifecycleInfo>, payload: any }>} */
    this.pendingHydrationQueue = [];
    /** @type {Array<{ info: ReturnType<typeof extractAgentLifecycleInfo>, payload: any, executedHandlers: Set<Function> }>} */
    this.pendingRuntimeQueue = [];
    this.handleAgentCreated = this.handleAgentCreated.bind(this);
  }

  /** @param {unknown} sessionId */
  trackSessionId(sessionId) {
    const sid = typeof sessionId === 'string' ? sessionId.trim() : '';
    if (sid) this.knownBotSessionIds.add(sid);
  }

  /** @param {unknown} sessionId */
  untrackSessionId(sessionId) {
    const sid = typeof sessionId === 'string' ? sessionId.trim() : '';
    if (sid) this.knownBotSessionIds.delete(sid);
  }

  /** @param {unknown} sessionId */
  isKnownBotSession(sessionId) {
    const sid = typeof sessionId === 'string' ? sessionId.trim() : '';
    return Boolean(sid && this.knownBotSessionIds.has(sid));
  }

  /** @param {any} botsStore */
  syncFromBotsStore(botsStore) {
    if (!botsStore || typeof botsStore.listBots !== 'function') return;
    try {
      const bots = botsStore.listBots() ?? [];
      for (const bot of bots) {
        if (!bot) continue;
        this.trackSessionId(bot.chatSessionId);
        this.trackSessionId(bot.homeSessionId);
        if (typeof botsStore.listChats === 'function' && bot.id) {
          const chats = botsStore.listChats(bot.id, { includeClosed: true }) ?? [];
          for (const chat of chats) {
            this.trackSessionId(chat?.sessionId);
            this.trackSessionId(chat?.chatId);
          }
        }
      }
    } catch {
      /* Ignore transient store sync errors; preset check still guards new bot sessions. */
    }
  }

  /**
   * Register a one-shot lazy store hydrator to run when a non-preset `agent/created`
   * event arrives before any `botsStore` has been bound.
   * Cleared automatically once a store is bound or the hydrator runs.
   * @param {(() => any) | null} hydrator
   */
  setPendingStoreHydrator(hydrator) {
    if (this.hasBoundStore) {
      this.pendingStoreHydrator = null;
      return;
    }
    this.pendingStoreHydrator = typeof hydrator === 'function' ? hydrator : null;
    if (!this.pendingStoreHydrator) {
      this.hydrationEpoch += 1;
      this.pendingHydrationQueue.length = 0;
    }
  }

  /**
   * Mark whether lazy host runtime hooks (such as `permission-sync`) are still pending
   * initial attachment so cold-started Bot events are replayed once hooks attach.
   * @param {boolean} pending
   */
  setRuntimeHooksPending(pending) {
    this.runtimeHooksPending = Boolean(pending);
    if (!this.runtimeHooksPending) {
      this.pendingRuntimeQueue.length = 0;
    }
  }

  /**
   * Mark lazy host runtime hooks as ready and replay queued cold-start Bot events
   * only to newly added handlers that have not yet run for each event.
   */
  markRuntimeHooksReady() {
    this.runtimeHooksPending = false;
    if (this.disposed || this.handlers.size === 0 || this.pendingRuntimeQueue.length === 0) {
      this.pendingRuntimeQueue.length = 0;
      return;
    }
    const queued = this.pendingRuntimeQueue.splice(0);
    for (const entry of queued) {
      if (this.disposed) break;
      this.runMissingHandlers(entry.info, entry.payload, entry.executedHandlers);
    }
  }

  /**
   * Bind a host `botsStore` (and optional `eventBus`) so `knownBotSessionIds` stays
   * synchronized in memory without scanning SQLite on `agent/created`.
   * @param {any} botsStore
   * @param {any} [eventBus]
   */
  bindBotsStore(botsStore, eventBus = null) {
    if (!botsStore || typeof botsStore !== 'object') return;
    this.hasBoundStore = true;
    this.pendingStoreHydrator = null;
    if (!this.boundStores.has(botsStore)) {
      this.boundStores.add(botsStore);
      this.syncFromBotsStore(botsStore);
      this.wrapStoreMutator(botsStore, 'upsertChat', (args, res) => {
        this.trackSessionId(args[0]?.sessionId);
        this.trackSessionId(args[0]?.chatId);
        this.trackSessionId(res?.sessionId);
      });
      this.wrapStoreMutator(botsStore, 'insertBot', (args, res) => {
        this.trackSessionId(args[0]?.chatSessionId);
        this.trackSessionId(res?.chatSessionId);
      });
      this.wrapStoreMutator(botsStore, 'updateBot', (args, res) => {
        this.trackSessionId(args[1]?.chatSessionId);
        this.trackSessionId(res?.chatSessionId);
      });
    }
    if (eventBus && typeof eventBus === 'object' && typeof eventBus.subscribe === 'function' && !this.boundEventBuses.has(eventBus)) {
      this.boundEventBuses.add(eventBus);
      const off = eventBus.subscribe((/** @type {any} */ notice) => {
        const kinds = notice?.kinds;
        if (!Array.isArray(kinds) || kinds.includes('bots') || kinds.includes('chats')) {
          this.syncFromBotsStore(botsStore);
        }
      });
      if (typeof off === 'function') this.busUnsubs.push(off);
    }
  }

  /**
   * @param {any} store
   * @param {string} method
   * @param {(args: any[], res: any) => void} after
   */
  wrapStoreMutator(store, method, after) {
    const desc = Object.getOwnPropertyDescriptor(store, method);
    if (!desc || !desc.writable || typeof desc.value !== 'function') return;
    const orig = desc.value;
    /** @param {...unknown} args */
    store[method] = (...args) => {
      const res = orig.apply(store, args);
      try { after(args, res); } catch { /* Best-effort session tracking. */ }
      return res;
    };
  }

  ensureListener() {
    if (this.offCreated || typeof this.ctx?.on !== 'function') return;
    const off = this.ctx.on('agent/created', this.handleAgentCreated, { global: true });
    this.offCreated = typeof off === 'function' ? off : () => {};
  }

  releaseListenerIfIdle() {
    if (this.handlers.size > 0) return;
    this.disposed = true;
    this.hydrationEpoch += 1;
    this.runtimeHooksPending = false;
    this.pendingRuntimeQueue.length = 0;
    const off = this.offCreated;
    this.offCreated = null;
    this.pendingStoreHydrator = null;
    this.pendingHydrationQueue.length = 0;
    try { off?.(); } catch { /* Best-effort listener teardown. */ }
    while (this.busUnsubs.length > 0) {
      const unsub = this.busUnsubs.pop();
      try { unsub?.(); } catch { /* Best-effort bus teardown. */ }
    }
    if (this.ctx && typeof this.ctx === 'object') {
      gateByCtx.delete(this.ctx);
    }
  }

  /**
   * Register a Bot-only `agent/created` handler behind the O(1) gate.
   * @param {string} key
   * @param {(info: ReturnType<typeof extractAgentLifecycleInfo>, payload: any) => void} handler
   * @returns {() => void}
   */
  registerHandler(key, handler) {
    if (typeof this.ctx?.on !== 'function' || typeof handler !== 'function') {
      return () => {};
    }
    this.disposed = false;
    this.handlers.set(key, handler);
    this.ensureListener();
    let disposed = false;
    return () => {
      if (disposed) return;
      disposed = true;
      if (this.handlers.get(key) === handler) {
        this.handlers.delete(key);
      }
      this.releaseListenerIfIdle();
    };
  }

  /** @param {any} result */
  applyHydrationResult(result) {
    if (!result || typeof result !== 'object') return;
    if (typeof result.listBots === 'function') {
      this.bindBotsStore(result, null);
      return;
    }
    if (result.botsStore && typeof result.botsStore === 'object') {
      this.bindBotsStore(result.botsStore, result.eventBus ?? null);
    }
  }

  /**
   * @param {ReturnType<typeof extractAgentLifecycleInfo>} info
   * @param {any} payload
   * @param {Set<Function>} executedHandlers
   */
  runMissingHandlers(info, payload, executedHandlers) {
    let progressed = true;
    while (progressed && !this.disposed) {
      progressed = false;
      for (const handler of [...this.handlers.values()]) {
        if (executedHandlers.has(handler)) continue;
        executedHandlers.add(handler);
        progressed = true;
        try {
          handler(info, payload);
        } catch {
          /* Isolate individual Bot lifecycle handlers. */
        }
      }
    }
  }

  /** @param {ReturnType<typeof extractAgentLifecycleInfo>} info @param {any} payload */
  dispatchHandlers(info, payload) {
    if (info.sid) {
      this.knownBotSessionIds.add(info.sid);
    }
    /** @type {Set<Function>} */
    const executedHandlers = new Set();
    for (const handler of [...this.handlers.values()]) {
      executedHandlers.add(handler);
      try {
        handler(info, payload);
      } catch {
        /* Isolate individual Bot lifecycle handlers. */
      }
    }
    if (this.runtimeHooksPending && !this.disposed && this.pendingRuntimeQueue.length < 256) {
      this.pendingRuntimeQueue.push({ info, payload, executedHandlers });
    }
  }

  /**
   * Run the one-shot pending store hydrator at most once when a non-preset session
   * activates before any `botsStore` has been bound.
   * @param {ReturnType<typeof extractAgentLifecycleInfo>} info
   * @param {any} payload
   * @returns {'none' | 'done' | 'pending'}
   */
  ensureStoreBoundOnce(info, payload) {
    if (this.pendingHydration) {
      if (this.pendingHydrationQueue.length < 256) {
        this.pendingHydrationQueue.push({ info, payload });
      }
      return 'pending';
    }
    const hydrator = this.pendingStoreHydrator;
    if (!hydrator || this.hasBoundStore) return 'none';
    this.pendingStoreHydrator = null;
    const epoch = this.hydrationEpoch;
    let result;
    try {
      result = hydrator();
    } catch {
      return 'done';
    }
    if (!this.hasBoundStore && result && typeof result.then === 'function') {
      this.pendingHydrationQueue.push({ info, payload });
      this.pendingHydration = Promise.resolve(result)
        .then((resolved) => {
          if (this.disposed || this.handlers.size === 0 || epoch !== this.hydrationEpoch) return;
          this.applyHydrationResult(resolved);
          if (this.disposed || this.handlers.size === 0) return;
          const queued = this.pendingHydrationQueue.splice(0);
          for (const entry of queued) {
            if (entry.info.sid && this.knownBotSessionIds.has(entry.info.sid)) {
              this.dispatchHandlers(entry.info, entry.payload);
            }
          }
        })
        .catch(() => {
          /* Best-effort lazy store hydration. */
        })
        .finally(() => {
          this.pendingHydration = null;
          this.pendingHydrationQueue.length = 0;
        });
      return 'pending';
    }
    this.applyHydrationResult(result);
    return 'done';
  }

  /** @param {any} payload */
  handleAgentCreated(payload) {
    const info = extractAgentLifecycleInfo(payload);
    if (!info.isBotPreset && (!info.sid || !this.knownBotSessionIds.has(info.sid))) {
      if (!info.sid || this.hasBoundStore || (!this.pendingStoreHydrator && !this.pendingHydration)) {
        return;
      }
      if (this.ensureStoreBoundOnce(info, payload) === 'pending') {
        return;
      }
      if (!this.knownBotSessionIds.has(info.sid)) {
        return;
      }
    }
    this.dispatchHandlers(info, payload);
  }
}

/**
 * Retrieve or create the single `BotAgentLifecycleGate` bound to `ctx`.
 * @param {any} ctx
 * @returns {BotAgentLifecycleGate | null}
 */
export function getOrCreateBotAgentLifecycleGate(ctx) {
  if (!ctx || typeof ctx !== 'object') return null;
  let gate = gateByCtx.get(ctx);
  if (!gate) {
    gate = new BotAgentLifecycleGate(ctx);
    gateByCtx.set(ctx, gate);
  }
  return gate;
}

/**
 * Bind a host `botsStore` / `eventBus` to the context's lifecycle gate (no-op when `ctx` is null).
 * @param {any} ctx
 * @param {any} botsStore
 * @param {any} [eventBus]
 */
export function bindBotAgentLifecycleStore(ctx, botsStore, eventBus = null) {
  const gate = getOrCreateBotAgentLifecycleGate(ctx);
  if (gate) gate.bindBotsStore(botsStore, eventBus);
}
