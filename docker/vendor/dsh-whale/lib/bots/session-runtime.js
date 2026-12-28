/**
 * Harness session bridge, live dot-state tracker, chat tree, and activity
 * projector for WhaleIsle Bots.
 */
import crypto from 'node:crypto';
import path from 'node:path';
import {
  isBotCreatedKickoff,
  resolveBotRowActivityLine,
  rollUpBotStatus,
  soulDescription,
} from '../../src/shared/index.js';
import { isTaintingEvent } from '../call-origin.js';
import {
  controllerFrom,
  eventText,
  sessionIdFromRow,
  sessionRowsFrom,
} from '../shared.js';
import { botsRootDir, readSoul } from './fs-home.js';
import { assertBotLeaseActive, defaultFence, getBotPlacementFence } from './fencing-guard.js';
import { resolveBotLaunchRoute } from './launch-route.js';
import { applySessionPermissionPreset, installAgentPermissionSync, resolveHarnessPermissionPreset, syncBotSessionsPermissionMode, syncHomeChatPresentation } from './permission-sync.js';
import { BOT_PRESET_ID } from './prompt-engine.js';
import { formatTakeOverPrompt, validateLocalWorkspaceCwd } from './service-projects.js';
import { createKickoffService } from './session-kickoff.js';
import { createOwedMailDrainer } from './session-mail.js';
import {
  createResetHomeChatHelper,
  installLiveSessionLifecycleGuards,
  liveUpdatedAtForState,
  nextLiveStateFromEvent,
  settleActiveLiveSession,
} from './session-handover.js';
import {
  buildSideChatSpec,
  createSessionWorkOps,
  executeControllerTurn,
  installStaleInboxMailPruner,
  pruneClosedItemInbox,
  resolveTurnSource,
} from './session-work.js';

export const BOT_OWNER_HOME = 'dsh-bots:home';
export const BOT_OWNER_CHAT = 'dsh-bots:chat';
export const BOT_OWNER_GROUP_MEMBER = 'dsh-bots:group-member';
export const BOT_OWNER_WORK = 'dsh-bots:work';
export const BOT_OWNER_AUTOMATION = 'dsh-bots:automation';

/** @param {unknown} raw @param {number} fallback */
function positiveIntOr(raw, fallback) {
  const n = Number(raw);
  return Number.isInteger(n) && n >= 1 ? n : fallback;
}

/** @param {any} db @param {any} bot */
function resolveBotPlacementFields(db, bot) {
  const fence = db ? getBotPlacementFence(db, bot.id) : null;
  const base = fence ?? defaultFence(bot.id);
  const src = !fence && bot.placement && typeof bot.placement === 'object' ? { ...base, ...bot.placement } : base;
  const placement = {
    activeHostKind: src.activeHostKind,
    activeHostId: src.activeHostId,
    targetInstanceId: src.targetInstanceId ?? null,
    leaseEpoch: positiveIntOr(src.leaseEpoch ?? src.placementEpoch, base.leaseEpoch),
    currentRootDigest: src.currentRootDigest ?? null,
    hostState: src.hostState,
    snapshotRevision: positiveIntOr(src.snapshotRevision, base.snapshotRevision),
  };
  return {
    placement,
    hostId: placement.activeHostId,
    placementEpoch: placement.leaseEpoch,
    snapshotRevision: placement.snapshotRevision,
    activeHostKind: placement.activeHostKind,
    activeHostId: placement.activeHostId,
    hostState: placement.hostState,
    currentRootDigest: placement.currentRootDigest,
  };
}

const TURN_TIMEOUT_DEFAULT_MS = 120_000;
const freshSignal = () => new AbortController().signal;

const INTERNAL_RPC_PREFIXES = ['bot-kickoff-', 'bot-item-mail-', 'bot-turn-', 'bot-takeover-', 'whale-pulse-'];

/** @param {any} res */
function extractSessionOpenFailure(res) {
  return {
    error: res && 'error' in res && res.error ? res.error : 'session-controller-unavailable',
    refusal: res && 'refusal' in res && res.refusal ? res.refusal : undefined,
  };
}

/** @param {string} action */
export function buildControllerUnavailableRefusal(action = 'start-session') {
  return {
    code: 'session-controller-unavailable',
    reason: 'Harness session controller is unavailable or still starting. Wait for the desktop host to become ready and try again.',
    recoverable: true,
    action,
  };
}

/** @param {string} action */
function makeControllerUnavailableError(action) {
  const refusal = buildControllerUnavailableRefusal(action);
  return Object.assign(new Error(`${refusal.code}: ${refusal.reason}`), {
    code: refusal.code,
    refusal,
  });
}

/** @param {any} event @param {any} chat */
function isRealOwnerMessageEvent(event, chat) {
  if (!event || event.type !== 'user/message') return false;
  if (chat?.kind === 'look-around' || chat?.kind === 'worker' || chat?.kind === 'automation') return false;
  if (isTaintingEvent(event)) return false;
  const source = event.data?.source ?? {};
  const kind = String(source.kind ?? '');
  if (kind && kind !== 'user' && kind !== 'owner' && kind !== 'dsh-im:inbound') return false;
  const rpcId = String(source.rpcId ?? '');
  if (INTERNAL_RPC_PREFIXES.some((prefix) => rpcId.startsWith(prefix))) return false;
  const text = eventText(event);
  if (isBotCreatedKickoff(text)) return false;
  return true;
}

/** @param {any} launch */
export function parseLaunchModel(launch) {
  return resolveBotLaunchRoute(launch, null);
}

/** @param {any} catalog */
function normalizeModelCatalog(catalog) {
  return (catalog?.groups ?? []).map((g) => ({
    id: String(g.id ?? ''),
    name: String(g.name ?? g.id ?? ''),
    models: (g.models ?? []).map((m) => ({
      id: String(m.id ?? ''),
      name: String(m.name ?? m.id ?? ''),
      efforts: (m.reasoning?.efforts ?? []).map((e) => ({
        id: String(e.id ?? ''),
        name: String(e.name ?? e.id ?? ''),
      })),
      defaultEffort: String(m.reasoning?.defaultEffort ?? ''),
    })),
  })).filter((g) => g.id && g.models.length > 0);
}

/** @param {any} ctrl @param {any} launch @param {boolean} fallbackDefault @param {boolean} strictRequire */
async function resolveRouteToApply(ctrl, launch, fallbackDefault, strictRequire) {
  const direct = resolveBotLaunchRoute(launch, null);
  if (direct || !fallbackDefault) return direct;
  const def = (await ctrl?.modelCatalog?.())?.default ?? null;
  const resolved = resolveBotLaunchRoute(launch, def);
  if (!resolved) {
    if (strictRequire) throw new Error('default-model-unavailable');
    return null;
  }
  return resolved;
}

/**
 * Create the Harness session runtime for Bots.
 * @param {{
 *   ctx: any,
 *   db?: any,
 *   dshHome: string,
 *   botsStore: any,
 *   itemsStore: any,
 *   workStore: any,
 *   eventBus: any,
 *   getController?: () => any,
 *   budgetService?: any,
 *   getBudgetService?: () => any,
 *   getLookAroundUpNext?: (botId: string) => any[],
 *   getAutomations?: (botId: string) => any[],
 *   onFirstOwnerChat?: (botId: string) => any, installAgentPermissionSync?: boolean,
 * }} deps
 */
export function createSessionRuntime(deps) {
  const { ctx, db = null, dshHome, botsStore, itemsStore, workStore, eventBus } = deps;
  const controllerOf = () => (typeof deps.getController === 'function' ? deps.getController() : controllerFrom(ctx));
  const budgetOf = () => (typeof deps.getBudgetService === 'function' ? deps.getBudgetService() : (deps.budgetService ?? null));

  /** @param {string} botId @param {{ isBackground?: boolean }} [opts] */
  function checkBudgetGate(botId, { isBackground = false } = {}) {
    if (!botId) return { allowed: true };
    const svc = budgetOf();
    if (!svc || typeof svc.checkExecutionAllowed !== 'function') return { allowed: true };
    return svc.checkExecutionAllowed(botId, { isBackground });
  }

  /** @type {Map<string, { state: string, updatedAt: number, preview: string | null, lastBotId: string | null }>} */
  const liveBySession = new Map();
  const kickoffService = createKickoffService({ controllerOf, botsStore, eventBus, requireBot });
  /** @type {Set<string>} */
  const startingSessions = new Set();
  /** @type {Map<string, Set<{ abort: () => void }>>} */
  const inFlightTurns = new Map();

  /** @param {any} bot */
  function homeDirFor(bot) {
    return path.join(botsRootDir(dshHome), bot.folder);
  }

  /** @param {string} botId */
  function requireBot(botId) {
    const bot = botsStore.getBot(botId);
    if (!bot) throw Object.assign(new Error(`Bot not found: ${botId}`), { code: 'bot_not_found' });
    return bot;
  }

  /** @param {any} controller @param {string} sessionId @param {any} launch @param {any} [options] */
  async function applyLaunchModel(controller, sessionId, launch, options = {}) {
    const { strict = false, fallbackDefault = false, requireController = false } = options;
    const ctrl = controller ?? controllerOf();
    const route = await resolveRouteToApply(ctrl, launch, fallbackDefault, strict && requireController);
    if (!route) return false;
    if (typeof ctrl?.selectModel !== 'function') {
      if (strict && requireController) throw makeControllerUnavailableError('select-model');
      return false;
    }
    if (strict) {
      await ctrl.selectModel({ sessionId, ...route, saveAsDefault: false }, freshSignal());
      return true;
    }
    try {
      await ctrl.selectModel({ sessionId, ...route, saveAsDefault: false }, freshSignal());
      return true;
    } catch {
      return false;
    }
  }

  async function ensureControllerSession({
    sessionId,
    cwd,
    title,
    owner,
    preset = BOT_PRESET_ID,
    launch = null,
    permissionMode = null,
    botId = null,
    isBackground = false,
    checkBudget = false,
  }) {
    if (checkBudget && botId) {
      const gate = checkBudgetGate(botId, { isBackground });
      if (!gate.allowed) {
        return {
          ok: false,
          sessionId,
          created: false,
          blocked: true,
          code: gate.reason,
          deferUntilMs: gate.deferUntilMs ?? null,
          error: gate.reason,
        };
      }
    }
    const controller = controllerOf();
    if (!controller || typeof controller.create !== 'function') {
      return {
        ok: false,
        sessionId,
        created: false,
        error: 'session-controller-unavailable',
        refusal: buildControllerUnavailableRefusal('ensure-session'),
      };
    }
    let existing = false;
    if (typeof controller.list === 'function') {
      const rows = sessionRowsFrom(await controller.list({}, freshSignal()));
      existing = rows.some((row) => sessionIdFromRow(row) === sessionId);
    }
    const harnessPerm = resolveHarnessPermissionPreset(permissionMode, ctx);
    if (!existing) {
      startingSessions.add(sessionId);
      let createdResult = null;
      try {
        createdResult = await controller.create({
          sessionId,
          cwd,
          agentPreset: preset,
          ...(harnessPerm ? { permissionMode: harnessPerm } : {}),
          presentation: { owner, title, rightbar: 'none' },
        }, freshSignal());
      } finally {
        startingSessions.delete(sessionId);
      }
      const actualSessionId = sessionIdFromRow(createdResult)
        || sessionIdFromRow(createdResult?.session)
        || sessionId;
      applySessionPermissionPreset({ ctx, sessionId: actualSessionId, mode: permissionMode });
      await applyLaunchModel(controller, actualSessionId, launch);
      return { ok: true, sessionId: actualSessionId, created: true };
    }
    if (typeof controller.setPresentation === 'function') {
      await controller.setPresentation({ sessionId, presentation: { owner, title, rightbar: 'none' } }, freshSignal()).catch(() => null);
    }
    applySessionPermissionPreset({ ctx, sessionId, mode: permissionMode });
    return { ok: true, sessionId, created: false };
  }

  async function openHomeChat(botId, { createIfMissing = true, leaseEpoch = undefined } = {}) {
    const bot = requireBot(botId);
    if (db) assertBotLeaseActive(db, bot.id, leaseEpoch);
    const existingId = String(bot.chatSessionId ?? '').trim();
    if (!existingId && !createIfMissing) {
      return { ok: false, botId: bot.id, sessionId: null };
    }
    const requestedSessionId = existingId || `bot-home-${bot.id.slice(0, 8)}-${crypto.randomUUID().slice(0, 8)}`;
    const ensured = await ensureControllerSession({
      sessionId: requestedSessionId,
      cwd: homeDirFor(bot),
      title: bot.name,
      owner: BOT_OWNER_HOME,
      launch: bot.launch,
      permissionMode: bot.permissionMode,
      botId: bot.id,
    });
    if (!ensured.ok) {
      return {
        ok: false,
        botId: bot.id,
        sessionId: null,
        error: ensured.error,
        ...(ensured.refusal ? { refusal: ensured.refusal } : {}),
        ...(ensured.blocked ? { blocked: true, code: ensured.code, deferUntilMs: ensured.deferUntilMs ?? null } : {}),
      };
    }
    const sessionId = ensured.sessionId || requestedSessionId;
    const now = Date.now();
    botsStore.upsertChat({
      sessionId,
      botId: bot.id,
      kind: 'home',
      origin: 'home',
      title: '主会话',
      logicalChatId: `home:${bot.id}`,
      hostRawSessionId: sessionId,
      createdAt: now,
      updatedAt: now,
    }, now);
    if (bot.chatSessionId !== sessionId) {
      botsStore.updateBot(bot.id, { chatSessionId: sessionId }, now);
    }
    eventBus.emit({ botIds: [bot.id], kinds: ['chats', 'bot'] });
    return { ok: true, botId: bot.id, sessionId, created: ensured.created };
  }

  /**
   * Dedicated recovery entry for cross-host hydration: binds the target host's raw
   * `rawSessionId` + `logicalChatId`, preserves initialized state (`firstRun: false`),
   * clears any pending kickoff state, and NEVER triggers a duplicate kickoff turn.
   *
   * @param {string} botId
   * @param {{ rawSessionId: string, logicalChatId?: string | null, leaseEpoch?: number, now?: number }} params
   */
  function restoreHomeChatSession(botId, { rawSessionId, logicalChatId = null, leaseEpoch = undefined, now = Date.now() }) {
    const bot = requireBot(botId);
    if (db) assertBotLeaseActive(db, bot.id, leaseEpoch);
    const sessionId = String(rawSessionId ?? '').trim();
    if (!sessionId) {
      throw Object.assign(new Error('rawSessionId is required for restoreHomeChatSession'), { code: 'invalid_argument' });
    }
    const resolvedLogicalId = typeof logicalChatId === 'string' && logicalChatId.trim()
      ? logicalChatId.trim()
      : `home:${bot.id}`;
    botsStore.upsertChat({
      sessionId,
      botId: bot.id,
      kind: 'home',
      origin: 'home',
      title: '主会话',
      logicalChatId: resolvedLogicalId,
      hostRawSessionId: sessionId,
      closedAt: null,
      createdAt: bot.createdAt ?? now,
      updatedAt: now,
    }, now);
    botsStore.updateBot(bot.id, { chatSessionId: sessionId, firstRun: false }, now);
    kickoffService.clear(bot.id);
    eventBus.emit({ botIds: [bot.id], kinds: ['chats', 'bot'] });
    return {
      ok: true,
      botId: bot.id,
      sessionId,
      logicalChatId: resolvedLogicalId,
      firstRun: false,
      kickoffTriggered: false,
    };
  }

  /** @param {string} botId @param {Record<string, any>} [options] */
  async function startSideChat(botId, options = {}) {
    const bot = requireBot(botId);
    if (db) assertBotLeaseActive(db, bot.id, options.leaseEpoch);
    // Explicit `isBackground: false` marks a user-initiated foreground action (e.g. manual
    // schedule run), which takes precedence over automation ownership; otherwise automation
    // owners and background ticks are governed by the budget pause gate.
    const isBackground = options.isBackground === false
      ? false
      : (options.isBackground === true || options.owner === BOT_OWNER_AUTOMATION);
    const gate = checkBudgetGate(bot.id, { isBackground });
    if (!gate.allowed) {
      return {
        ok: false, botId: bot.id, sessionId: null, blocked: true,
        code: gate.reason, deferUntilMs: gate.deferUntilMs ?? null, error: gate.reason,
      };
    }
    const now = Date.now();
    const spec = buildSideChatSpec(bot, homeDirFor, options, now, {
      ownerChat: BOT_OWNER_CHAT,
      defaultPreset: BOT_PRESET_ID,
    });
    const ensured = await ensureControllerSession(spec.ensureInput);
    if (!ensured.ok) {
      return {
        ok: false,
        botId: bot.id,
        sessionId: null,
        error: ensured.error,
        ...(ensured.refusal ? { refusal: ensured.refusal } : {}),
        ...(ensured.blocked ? { blocked: true, code: ensured.code, deferUntilMs: ensured.deferUntilMs ?? null } : {}),
      };
    }
    const sessionId = ensured.sessionId || spec.sessionId;
    const chat = botsStore.upsertChat({ ...spec.chatRecord, sessionId }, now);
    eventBus.emit({ botIds: [bot.id], kinds: ['chats'] });
    return { ok: true, botId: bot.id, sessionId, chat };
  }

  async function takeOverWorkspace(botId, { cwd, title = null, chat = 'home', prompt = null, leaseEpoch = undefined }) {
    const bot = requireBot(botId);
    if (db) assertBotLeaseActive(db, bot.id, leaseEpoch);
    if (!cwd || typeof cwd !== 'string') {
      throw Object.assign(new Error('cwd is required for takeOver'), { code: 'invalid_argument' });
    }
    const checked = validateLocalWorkspaceCwd(cwd, { dshHome });
    if (!checked.ok) {
      throw Object.assign(new Error(checked.error), { code: checked.code || 'workspace_boundary_denied' });
    }
    const now = Date.now();
    const handed = Array.isArray(bot.handedPairedWorkspaces) ? [...bot.handedPairedWorkspaces] : [];
    const entry = { environmentId: 'local', worktreeId: checked.canonicalPath, at: now };
    const filtered = handed.filter((h) => h.worktreeId !== entry.worktreeId).slice(-49);
    filtered.push(entry);
    botsStore.updateBot(bot.id, { handedPairedWorkspaces: filtered }, now);

    const target = chat === 'new'
      ? await startSideChat(bot.id, { title: title || path.basename(checked.canonicalPath), cwd: entry.worktreeId })
      : await openHomeChat(bot.id);
    if (!target || target.ok === false || !target.sessionId) {
      const failure = extractSessionOpenFailure(target);
      return {
        ok: false,
        botId: bot.id,
        sessionId: null,
        cwd: entry.worktreeId,
        error: failure.error,
        ...(failure.refusal ? { refusal: failure.refusal } : {}),
      };
    }
    const text = formatTakeOverPrompt(entry.worktreeId, prompt);
    const controller = controllerOf();
    if (typeof controller?.prompt === 'function') {
      await controller.prompt({
        requestId: `bot-takeover-${crypto.randomUUID()}`,
        sessionId: target.sessionId,
        mode: 'queue',
        content: [{ type: 'text', text }],
      }, freshSignal()).catch(() => null);
    }
    eventBus.emit({ botIds: [bot.id], kinds: ['bot', 'chats', 'workers'] });
    return { ok: true, botId: bot.id, sessionId: target.sessionId, cwd: entry.worktreeId };
  }

  /** @param {string} sessionId @param {{ abort: () => void }} entry */
  function registerInFlight(sessionId, entry) {
    const key = String(sessionId);
    let set = inFlightTurns.get(key);
    if (!set) {
      set = new Set();
      inFlightTurns.set(key, set);
    }
    set.add(entry);
    return () => {
      const current = inFlightTurns.get(key);
      if (!current) return;
      current.delete(entry);
      if (current.size === 0) inFlightTurns.delete(key);
    };
  }

  /** @param {string} sessionId */
  async function cancelSession(sessionId) {
    const sid = String(sessionId ?? '').trim();
    if (!sid) return { ok: false, sessionId: '', cancelled: false };
    let cancelled = false;
    const entries = inFlightTurns.get(sid);
    if (entries && entries.size > 0) {
      for (const entry of [...entries]) {
        try {
          entry.abort();
          cancelled = true;
        } catch {
          // Best-effort abort.
        }
      }
      inFlightTurns.delete(sid);
    }

    const controller = controllerOf();
    const cancelMethod = typeof controller?.cancel === 'function'
      ? () => controller.cancel({ sessionId: sid }, freshSignal())
      : (typeof controller?.abort === 'function'
        ? () => controller.abort({ sessionId: sid }, freshSignal())
        : (typeof controller?.interrupt === 'function'
          ? () => controller.interrupt({ sessionId: sid }, freshSignal())
          : null));
    if (cancelMethod) {
      try {
        await cancelMethod();
        cancelled = true;
      } catch {
        // Best-effort underlying controller abort.
      }
    }

    settleActiveLiveSession({ liveBySession, botsStore, eventBus, sessionId: sid, nextState: 'interrupted' });
    return { ok: true, sessionId: sid, cancelled };
  }

  /**
   * @param {string} sessionId
   * @param {string} promptText
   * @param {{ timeoutMs?: number, botId?: string | null, isBackground?: boolean, images?: any[], sourceKind?: string | null, source?: Record<string, any> | null, leaseEpoch?: number }} [opts]
   */
  function runSingleTurn(sessionId, promptText, { timeoutMs = TURN_TIMEOUT_DEFAULT_MS, botId = null, isBackground = false, images = undefined, sourceKind = null, source = null, leaseEpoch = undefined } = {}) {
    const resolvedBotId = botId || botsStore.getChat(String(sessionId))?.botId || null;
    if (resolvedBotId) {
      if (db) assertBotLeaseActive(db, resolvedBotId, leaseEpoch);
      const gate = checkBudgetGate(resolvedBotId, { isBackground });
      if (!gate.allowed) {
        return Promise.resolve({
          ok: false, blocked: true, code: gate.reason,
          deferUntilMs: gate.deferUntilMs ?? null, error: gate.reason, reply: '',
        });
      }
    }
    const controller = controllerOf();
    const canDispatch = controller && (typeof controller.prompt === 'function' || typeof controller.runTurnForTest === 'function' || typeof controller.resolveAgent === 'function');
    if (!canDispatch) {
      return Promise.resolve({
        ok: false, error: 'session-controller-unavailable',
        refusal: buildControllerUnavailableRefusal('run-turn'), reply: '',
      });
    }
    const requestId = `bot-turn-${crypto.randomUUID()}`;
    const effectiveSource = resolveTurnSource(source, sourceKind, requestId);
    return executeControllerTurn({
      ctx, controller, sessionId, promptText, images, timeoutMs, requestId, effectiveSource, registerInFlight, eventText,
    }).then((result) => {
      if (result && !result.ok) {
        settleActiveLiveSession({
          liveBySession,
          botsStore,
          eventBus,
          sessionId: String(sessionId),
          nextState: result.reason === 'aborted' ? 'interrupted' : 'failed',
        });
      }
      return result;
    });
  }

  const mailDrainer = createOwedMailDrainer({ ctx, db, itemsStore, botsStore, controllerOf, openHomeChat, buildControllerUnavailableRefusal });
  /** @type {(() => Promise<any>) | null} */
  let customMailReconciler = null;
  /** @param {(() => Promise<any>) | null} fn */
  const registerCustomMailReconciler = (fn) => { customMailReconciler = typeof fn === 'function' ? fn : null; };
  const deliverOwedMail = (opts = {}) => mailDrainer.deliverOwedMail(opts);
  const sendOwedMail = () => mailDrainer.deliverOwedMail({ itemsStore, botsStore });
  const triggerOwedMail = () => (customMailReconciler ? customMailReconciler() : sendOwedMail());
  const offItemClosed = typeof itemsStore?.onItemClosed === 'function'
    ? itemsStore.onItemClosed((/** @type {any} */ item) => {
      void pruneClosedItemInbox({ ctx, controller: controllerOf(), botsStore, item }).catch(() => {
        /* Best-effort closed-item inbox cleanup. */
      });
    })
    : null;

  const staleInboxPruner = installStaleInboxMailPruner({ ctx, botsStore, itemsStore, eventBus });
  const pruneStaleInboxMail = () => staleInboxPruner.pruneAll();

  const {
    deleteChat,
    handOverBotChatToHome,
    sweepQuietChats,
    setOpenTabSessionIds,
    getOpenTabSessionIds,
    stopWork,
    listChats,
    searchChats,
    markSeen,
    markUnseen,
    buildChatTree,
    buildActivity,
  } = createSessionWorkOps({
    ctx,
    db: deps.db ?? null,
    botsStore,
    itemsStore,
    workStore,
    eventBus,
    liveBySession,
    startingSessions,
    inFlightTurns,
    controllerOf,
    requireBot,
    cancelSession,
    openHomeChat,
    getAutomations: deps.getAutomations,
    getLookAroundUpNext: deps.getLookAroundUpNext,
  });

  const rawResetHomeChat = createResetHomeChatHelper({
    botsStore,
    workStore,
    eventBus,
    liveBySession,
    requireBot,
    ensureControllerSession,
    homeDirFor,
    stopWork,
    cancelSession,
    startSideChat,
    handOverBotChatToHome,
    botOwnerHome: BOT_OWNER_HOME,
  });

  /** @param {string} botId @param {Record<string, any>} [opts] */
  async function resetHomeChat(botId, opts = {}) {
    if (db) assertBotLeaseActive(db, botId, opts?.leaseEpoch);
    return rawResetHomeChat(botId, opts);
  }

  async function listModels() {
    const controller = controllerOf();
    if (typeof controller?.modelCatalog !== 'function') return { default: null, groups: [] };
    try {
      const catalog = await controller.modelCatalog();
      return { default: catalog?.default ?? null, groups: normalizeModelCatalog(catalog) };
    } catch {
      return { default: null, groups: [] };
    }
  }

  function computeBotSummary(bot, { needsYouCount = 0, upNextCount = 0, waits = [], chats: preloadedChats = null } = {}) {
    const homePath = homeDirFor(bot);
    const soul = readSoul(homePath);
    const description = soulDescription(soul.text);
    const chats = Array.isArray(preloadedChats) ? preloadedChats : listChats(bot.id, { includeClosed: false });
    const homeChat = chats.find((c) => c.isHome) ?? null;
    const rows = chats.map((c) => ({
      sessionId: c.sessionId,
      paneKey: c.sessionId,
      state: c.dotState,
      updatedAt: c.lastActiveAt,
      statusText: c.preview,
      needsYou: c.live === 'needs-you',
      live: c.live === 'replying',
    }));
    const sideChats = chats.filter((c) => !c.isHome).map((c) => ({ paneKey: c.sessionId, title: c.title }));
    const activityLine = resolveBotRowActivityLine({
      paused: Boolean(bot.paused),
      chatSessionId: bot.chatSessionId,
      rows,
      chats: sideChats,
      itemsNeedingYou: needsYouCount,
      startingSessionIds: startingSessions,
      waits,
      description,
    });
    const ownDot = homeChat?.dotState ?? 'idle';
    const otherDots = chats.filter((c) => !c.isHome).map((c) => c.dotState);
    const chatDotState = rollUpBotStatus(ownDot, otherDots);
    const dotState = needsYouCount > 0 ? 'permission' : chatDotState;
    const unread = chats.some((c) => c.unread);
    const lastActiveAt = Math.max(bot.updatedAt ?? 0, ...chats.map((c) => c.lastActiveAt ?? 0));
    const kickoff = kickoffService.view(bot);
    return {
      ...bot,
      ...resolveBotPlacementFields(db, bot),
      writableDirs: Array.isArray(bot.writableDirs) ? [...bot.writableDirs] : [],
      homePath,
      description,
      activityLine,
      dotState,
      chatDotState,
      unread,
      needsYouCount,
      upNextCount,
      lastActiveAt,
      ...(kickoff ? { kickoff } : {}),
    };
  }

  const offEvents = typeof ctx?.on === 'function'
    ? ctx.on('session/event', (session, event) => {
      const sid = String(session?.id ?? session ?? '');
      const chat = sid ? botsStore.getChat(sid) : null;
      if (!chat?.botId) return;
      kickoffService.observe(chat.botId, sid, event);
      if (isRealOwnerMessageEvent(event, chat)) {
        try { deps.onFirstOwnerChat?.(chat.botId); } catch { /* Best-effort look-around arming. */ }
      }
      const now = Date.now();
      const prev = liveBySession.get(sid) ?? { state: 'idle', updatedAt: now, preview: null, lastBotId: chat.botId };
      const delta = nextLiveStateFromEvent(event, prev);
      if (!delta) return;
      const updatedAt = liveUpdatedAtForState(delta.state, chat, now);
      liveBySession.set(sid, { ...delta, updatedAt, lastBotId: chat.botId });
      eventBus.emit({ botIds: [chat.botId], kinds: ['status', 'chats'] });
    }, { global: true })
    : null;

  const offLifecycleGuards = installLiveSessionLifecycleGuards({ ctx, botsStore, eventBus, liveBySession });

  const offAgentPermissionSync = deps.installAgentPermissionSync === false
    ? () => {}
    : installAgentPermissionSync({ ctx, botsStore, dshHome });

  function close() {
    try { offEvents?.(); } catch { /* Ignore cleanup error. */ }
    offLifecycleGuards();
    offAgentPermissionSync();
    staleInboxPruner.dispose();
    try { offItemClosed?.(); } catch { /* Ignore item close listener cleanup error. */ }
    customMailReconciler = null;
    for (const entries of inFlightTurns.values()) {
      for (const entry of entries) {
        try { entry.abort(); } catch { /* Ignore abort error on close. */ }
      }
    }
    inFlightTurns.clear();
    mailDrainer.reset();
    liveBySession.clear();
    startingSessions.clear();
  }

  return {
    controllerOf,
    homeDirFor,
    openHomeChat,
    restoreHomeChatSession,
    resetHomeChat,
    startSideChat,
    sendKickoff: kickoffService.sendKickoff,
    retryKickoff: kickoffService.retryKickoff,
    dismissKickoff: kickoffService.dismissKickoff,
    clearKickoff: kickoffService.clear,
    takeOverWorkspace,
    runSingleTurn,
    cancelSession,
    deliverOwedMail,
    sendOwedMail,
    triggerOwedMail,
    pruneStaleInboxMail,
    registerCustomMailReconciler,
    deleteChat,
    handOverBotChatToHome,
    sweepQuietChats,
    setOpenTabSessionIds,
    getOpenTabSessionIds,
    stopWork,
    applyLaunchModel,
    applyPermissionMode: (/** @type {string} */ sessionId, /** @type {unknown} */ mode, opts = {}) => applySessionPermissionPreset({ ctx, sessionId, mode, ...opts }),
    syncBotPermissionMode: (/** @type {string} */ botId, /** @type {unknown} */ mode) => syncBotSessionsPermissionMode({ ctx, botsStore, botId, mode }),
    syncHomeChatTitle: (/** @type {string} */ sessionId, /** @type {string} */ title) => syncHomeChatPresentation({ controller: controllerOf(), sessionId, owner: BOT_OWNER_HOME, title, signal: freshSignal() }),
    listChats,
    searchChats,
    markSeen,
    markUnseen,
    buildChatTree,
    buildActivity,
    listModels,
    computeBotSummary,
    close,
  };
}
