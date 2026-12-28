/**
 * Top-level Bots Runtime assembly (`createBotsRuntime`): SQLite stores, FTS5 memory,
 * Tool WAL, worktrees, MCP, budgets, mail, IM bridges, sessions, Look Around, groups,
 * automations, connectors, share/import, legacy compat, and `/dsh-bots` HTTP router.
 */
import fs from 'node:fs';
import path from 'node:path';
import { botsDbPath, openBotsDatabase } from './db.js';
import { createItemsStore } from './items-store.js';
import { createGroupsStore } from './groups-store.js';
import { createWorkStore } from './work-store.js';
import { botMetaDir, botsRootDir } from './fs-home.js';
import { createMemoryService } from './memory-service.js'; import { sweepBotsNotesHygiene } from './memory-hygiene.js';
import { migrateLegacyWhaleIfNeeded } from './legacy-migration.js';
import { createBotsEventBus } from './event-bus.js';
import { createSessionRuntime } from './session-runtime.js';
import { createBotsService } from './service.js';
import { createLookAroundService } from './look-around-service.js';
import { createGroupsService } from './groups-service.js';
import { createAutomationsService } from './automations-service.js';
import { createConnectorsService } from './connectors-service.js';
import { createShareImportService } from './share-import-service.js';
import { createLegacyCompat } from './legacy-compat.js';
import { createToolWalManager } from './tool-wal.js';
import { createWorktreeRunner } from './worktree-runner.js';
import { createExecutionEngine } from './execution-engine.js';
import { createMcpManager } from './mcp-manager.js';
import { createBudgetService } from './budget-service.js';
import { createMailReconciler } from './mail-reconciler.js';
import { createBotsHttpHandler } from './rpc-router.js';
import { installBotPromptAndTurnHooks } from './prompt-engine.js';
import { createBriefAggregator } from './brief-aggregator.js';
import { createBotRoundBudgetController } from './bot-round-budget.js';
import { deliverExecutionWake, ensureBuiltinEndTurnTool, installBriefAggregatorWakeSubscription, installSubagentBriefListener } from './runtime-live-wiring.js';
import { evaluateBotToolGuard, installBotToolGuard, setActiveBotsRuntime } from './bot-tools-registry.js';
import { createBotSkillsProvider, installBotSkillsProvider } from './bot-skills-provider.js';
import { installAgentPermissionSync } from './permission-sync.js';
import { bindBotAgentLifecycleStore } from './agent-lifecycle-gate.js';
import {
  ConnectionRevocationRegistry, activateBotPlacement, assertBotLeaseActive, claimFencedCronSlot,
  exportWakeScheduleIndex, freezeBotForSwitch, getBotPlacementFence, getBotPlacementMeta,
  listFencedBotIds, retireBotAfterSwitch, unfreezeBotIfAborted, verifyExecutionAuthorization,
} from './fencing-guard.js';
import { createWhaleDomainCodec } from './whale-domain-codec.js';
import { createOfflineReconcileToolkit } from './offline-reconcile.js';

export { evaluateBotToolGuard, createBotSkillsProvider, setActiveBotsRuntime };
import { botPresetDefinition, botWorkerPresetDefinition } from '../preset.js';
import { installHarnessApprovalConfirmationProvider } from '../confirmation-provider.js';
import { bindImNeedsYouActionHandler } from './im-needs-you.js';
import { bindRuntimeImBridges, createLazyImOutboundBridge } from './im-group-bridge.js';
import { installScheduleBeforeDeliverHook } from './schedules-bridge.js';
import { installSchedulesAndTaskDeck } from './task-deck-service.js';

const SKILL_RECORDER_SYMBOL = Symbol.for('whaleisle.desktop.skill-recorder');
const PET_VOICE_BRIDGE_SYMBOL = Symbol.for('whaleisle.desktop.pet-voice');
const PERIODIC_SWEEP_INTERVAL_MS = 15 * 60_000;
const installConfirmIfCtx = (/** @type {any} */ ctx, /** @type {string} */ dshHome) => (ctx ? installHarnessApprovalConfirmationProvider({ ctx, dshHome }) : null);

/**
 * Create safe desktop bridge methods (`recordSkillDraft`, `voiceState`, `voiceToggle`)
 * that gracefully degrade to `capture_unavailable` / `voice_unavailable` in headless
 * or hardware-absent environments.
 * @param {{ ctx?: any, options?: any }} params
 */
function createDesktopCapabilityBridges({ ctx = null, options = {} }) {
  async function recordSkillDraft(params = {}) {
    const provider = options.recordSkillDraft ?? ctx?.get?.('desktopSkillRecorder') ?? /** @type {Record<symbol, any>} */ (globalThis)[SKILL_RECORDER_SYMBOL] ?? null;
    const fn = typeof provider === 'function' ? provider : (typeof provider?.recordSkillDraft === 'function' ? provider.recordSkillDraft.bind(provider) : null);
    if (!fn) return { ok: false, reason: 'capture_unavailable', message: 'Desktop screen capture is unavailable in this environment.' };
    try {
      const res = await fn(params ?? {});
      return res && typeof res === 'object' ? res : { ok: false, reason: 'capture_unavailable', message: 'Empty skill recording draft response.' };
    } catch (error) {
      const err = /** @type {any} */ (error);
      return { ok: false, reason: String(err?.code || 'capture_unavailable'), message: String(err?.message ?? err) };
    }
  }

  const resolveVoiceBridge = () => options.voiceBridge ?? ctx?.get?.('petVoiceBridge') ?? /** @type {Record<symbol, any>} */ (globalThis)[PET_VOICE_BRIDGE_SYMBOL] ?? null;
  const voiceUnavailable = (message = 'Desktop pet voice is unavailable in this environment.') => ({
    ok: false, available: false, enabled: false, state: 'unavailable', reason: 'voice_unavailable', message,
  });

  async function voiceState() {
    const bridge = resolveVoiceBridge();
    const fn = typeof bridge?.getVoiceState === 'function' ? bridge.getVoiceState.bind(bridge) : (typeof bridge?.getState === 'function' ? bridge.getState.bind(bridge) : null);
    if (!fn) return voiceUnavailable();
    try {
      const raw = await fn();
      if (!raw || typeof raw !== 'object') return voiceUnavailable();
      const available = raw.available !== false && raw.reason !== 'voice_unavailable';
      return { ok: available, available, enabled: Boolean(raw.enabled), state: available ? (raw.state ?? 'idle') : 'unavailable', ...(!available ? { reason: raw.reason ?? 'voice_unavailable' } : {}), ...raw };
    } catch (error) {
      return voiceUnavailable(String(/** @type {any} */ (error)?.message ?? error));
    }
  }

  /** @param {boolean} enabled */
  async function voiceToggle(enabled) {
    const bridge = resolveVoiceBridge();
    const fn = typeof bridge?.toggleVoice === 'function' ? bridge.toggleVoice.bind(bridge) : (typeof bridge?.toggle === 'function' ? bridge.toggle.bind(bridge) : null);
    if (!fn) return voiceUnavailable();
    try {
      const raw = await fn(Boolean(enabled));
      if (!raw || typeof raw !== 'object') return voiceUnavailable();
      if (raw.ok === false || raw.reason === 'voice_unavailable' || raw.available === false) {
        return { ...voiceUnavailable(raw.message), ...raw, ok: false, available: false, reason: raw.reason ?? 'voice_unavailable' };
      }
      return { ok: true, available: true, enabled: raw.enabled !== undefined ? Boolean(raw.enabled) : Boolean(enabled), state: raw.state ?? (enabled ? 'listening' : 'idle'), ...raw };
    } catch (error) {
      return voiceUnavailable(String(/** @type {any} */ (error)?.message ?? error));
    }
  }

  return { recordSkillDraft, voiceState, voiceToggle };
}

/** @param {any} runtime @param {{ db: any, botsStore: any, dshHome: string }} deps @param {number} now */
function drainRuntimeJournalOutbox(runtime, { db, botsStore, dshHome }, now) {
  const fn = runtime.memoryService?.drainPendingJournalEvents;
  if (typeof fn !== 'function') return { ok: true, scanned: 0, appended: 0, duplicates: 0, skipped: 0, files: [] };
  return fn({
    db,
    resolveBotHome: (/** @type {string} */ botId) => {
      const bot = botsStore.getBot(botId);
      return bot ? path.join(botsRootDir(dshHome), bot.folder) : null;
    },
    at: now,
  });
}

/** @param {any} runtime @param {number} now */
async function drainExecutionQueues(runtime, now) {
  const engine = runtime.executionEngine;
  if (!engine) return { wakeOutbox: undefined, expiredParked: undefined };
  const expiredParked = engine.reapExpiredParkedExecutions ? await engine.reapExpiredParkedExecutions({ now }) : undefined;
  const wakeOutbox = engine.drainWakeOutbox ? await engine.drainWakeOutbox() : undefined;
  return { wakeOutbox, expiredParked };
}

/** @param {any} runtime @param {any} deps @param {any} sweepOpts */
async function executePeriodicSweeps(runtime, { db, botsStore, workStore, itemsStore, dshHome, notifyWaitingCheckBackMail, sweepGovernanceRecords }, sweepOpts) {
  const now = Number.isFinite(sweepOpts?.now) ? Number(sweepOpts.now) : Date.now();
  const quiet = await runtime.sessionRuntime?.sweepQuietChats?.({ now, ...(sweepOpts?.quiet ?? {}) });
  const waiting = runtime.itemsStore?.sweepWaitingCheckBacks?.({ now, ...(sweepOpts?.waiting ?? {}) }) ?? null;
  notifyWaitingCheckBackMail(waiting);
  const worktrees = await runtime.worktreeRunner?.sweepSettledWorktrees?.({ now, db, botsStore, workStore, itemsStore, botsRoot: botsRootDir(dshHome) });
  const pendingCleanups = await runtime.worktreeRunner?.retryPendingCleanups?.();
  const { wakeOutbox, expiredParked } = await drainExecutionQueues(runtime, now);
  const journalOutbox = drainRuntimeJournalOutbox(runtime, { db, botsStore, dshHome }, now);
  return { ok: true, quiet, waiting, worktrees, pendingCleanups, wakeOutbox, expiredParked, journalOutbox, notesHygiene: sweepBotsNotesHygiene(runtime, { botsStore, dshHome, now }), governance: sweepGovernanceRecords(sweepOpts?.governance, now) };
}

/** @param {any} runtime @param {any} workStore */
function collectRuntimeTaskControlWork(runtime, workStore) {
  const seen = new Set();
  /** @type {any[]} */
  const active = [];
  for (const ex of runtime.executionEngine?.inspectActiveExecutions?.() ?? []) {
    const id = String(ex.dispatchId || ex.executionId || '');
    if (id) seen.add(id);
    active.push({ kind: 'bot-execution', id, executionId: ex.executionId, dispatchId: ex.dispatchId, botId: ex.botId, detail: ex.state, label: ex.label || id });
  }
  for (const w of workStore.listWork?.({ status: 'open', limit: 200 }) ?? []) {
    const id = String(w.dispatchId || '');
    if (!id || seen.has(id)) continue;
    seen.add(id);
    active.push({ kind: 'bot-worker', id, botId: w.botId, detail: w.status, label: w.label || id });
  }
  for (const g of runtime.groupsService?.inspectActiveWork?.() ?? []) active.push(g);
  return active;
}

/** @param {any} options */
function resolveImOwnerAuthOptions(options) {
  return {
    verifyImOwner: typeof options.verifyImOwner === 'function' ? options.verifyImOwner : null,
    singleOwnerGate: options.singleOwnerGate ?? null,
    authorizedMemberLookup: options.authorizedMemberLookup ?? null,
  };
}

/** @param {Record<string, any>} options */
function resolveMultimachineOptions(options) {
  return {
    controlBridge: options.controlBridge ?? null,
    spaceId: options.spaceId ?? null,
  };
}

/** @param {Record<string, any>} options */
function resolveWebhookRateOptions(options) {
  return {
    ...(options.webhookRateLimitPerMin !== undefined ? { webhookRateLimitPerMin: options.webhookRateLimitPerMin } : {}),
    ...(options.webhookIpRateLimitPerMin !== undefined ? { webhookIpRateLimitPerMin: options.webhookIpRateLimitPerMin } : {}),
  };
}

/**
 * Boot the complete Bots runtime for a given `$DSH_HOME`.
 * @param {{
 *   ctx?: any,
 *   dshHome: string,
 *   userHomeDir?: string,
 *   allowLegacyMigration?: boolean,
 *   enableSchedulers?: boolean,
 *   enableFolderWatcher?: boolean,
 *   reconcileMailOnStart?: boolean,
 *   autoRecovery?: boolean,
 *   imService?: any,
 *   imSender?: any,
 *   getController?: () => any,
 *   imOutboundBridge?: any,
 *   probeMcpServer?: any,
 *   wakeBot?: any,
 *   recordSkillDraft?: any,
 *   voiceBridge?: any,
 *   onError?: (error: unknown, context?: Record<string, any>) => void,
 *   verifyImOwner?: (params: Record<string, any>) => boolean | { ok?: boolean, authorized?: boolean, role?: string, reason?: string },
 *   singleOwnerGate?: any,
 *   authorizedMemberLookup?: any,
 *   _skipImActionBinding?: boolean,
 *   installAgentPermissionSync?: boolean,
 *   runLookAroundSweep?: (bot: any, prompt: string) => Promise<{ ok: boolean, summary?: string }>,
 *   sweepIntervalMs?: number,
 *   webhookRateLimitPerMin?: number, webhookIpRateLimitPerMin?: number, briefAggregator?: any, roundBudget?: any, wakeCaptain?: any,
 * }} options
 */
export function createBotsRuntime(options) {
  const { ctx = null, dshHome } = options;
  if (!dshHome) throw new Error('createBotsRuntime requires dshHome');

  let closed = false;
  /** @param {string} phase @param {unknown} error */
  const reportRuntimeError = (phase, error) => {
    if (typeof options.onError === 'function') {
      options.onError(error, { phase });
      return;
    }
    console.error(`[dsh-bots:runtime:${phase}]`, error instanceof Error ? error.message : String(error ?? 'unknown_error'));
  };

  const metaRoot = botMetaDir(dshHome);
  const dbHandle = openBotsDatabase({ dshHome });
  const { db, bots: botsStore } = dbHandle;
  const itemsStore = createItemsStore(db, { dshHome, botsStore });
  const groupsStore = createGroupsStore(db);
  const workStore = createWorkStore(db);
  const memoryService = createMemoryService({ metaRoot, db, ctx });

  // Zero-LLM monthly journal hook: drain transactional `bot_journal_outbox` on item close
  if (typeof itemsStore.onItemClosed === 'function') {
    itemsStore.onItemClosed((/** @type {any} */ item) => {
      const bot = botsStore.getBot(item?.ownerBotId);
      if (!bot) return;
      const homeDir = path.join(botsRootDir(dshHome), bot.folder);
      if (!fs.existsSync(homeDir)) return;
      memoryService.drainPendingJournalEvents({ db, botHome: homeDir, botId: bot.id });
    });
  }

  const migration = migrateLegacyWhaleIfNeeded({ dshHome, db, botsStore, allowMigration: options.allowLegacyMigration !== false });
  const eventBus = createBotsEventBus({ botsStore, workStore, getNeedsYou: () => itemsStore.needsYouCounts(botsStore.listBots(), Date.now()) });
  bindBotAgentLifecycleStore(ctx, botsStore, eventBus);
  const toolWal = createToolWalManager({ workStore });
  const toolWalRecovery = toolWal.recoverStaleIntents();
  const worktreeRunner = createWorktreeRunner({ metaRoot, workStore });
  const mcpManager = createMcpManager({ dshHome, botsStore, probeServer: options.probeMcpServer });
  const budgetService = createBudgetService({ workStore, botsStore, itemsStore, eventBus });
  const imOutboundBridge = createLazyImOutboundBridge({ explicitBridge: options.imOutboundBridge, ctx, db });
  const briefAggregator = createBriefAggregator(options.briefAggregator);
  const roundBudget = createBotRoundBudgetController(options.roundBudget);
  const desktopBridges = createDesktopCapabilityBridges({ ctx, options });

  const connectionRevocations = new ConnectionRevocationRegistry();
  /** @type {any} */
  const runtime = {
    ctx, dshHome, dbHandle, db, botsStore, itemsStore, groupsStore, workStore, memoryService, eventBus,
    migration, toolWal, worktreeRunner, mcpManager, budgetService, imOutboundBridge, briefAggregator, roundBudget,
    whaleDomainCodec: createWhaleDomainCodec({ dshHome, db }),
    offlineReconcile: createOfflineReconcileToolkit(),
    connectionRevocations,
    fencing: {
      getBotPlacementFence: (/** @type {string} */ botId) => getBotPlacementFence(db, botId),
      getBotPlacementMeta: (/** @type {string | null} */ botId = null) => getBotPlacementMeta(db, botId),
      listFencedBotIds: () => listFencedBotIds(db),
      assertBotLeaseActive: (/** @type {string} */ botId, /** @type {number | null | undefined} */ expectedEpoch) => assertBotLeaseActive(db, botId, expectedEpoch),
      freezeBotForSwitch: (/** @type {string} */ botId, /** @type {string} */ opId, /** @type {number} */ epoch, /** @type {number} */ now) => freezeBotForSwitch(db, botId, opId, epoch, now),
      retireBotAfterSwitch: (/** @type {string} */ botId, /** @type {string} */ opId, /** @type {number} */ nextEpoch, /** @type {number} */ now) => retireBotAfterSwitch(db, botId, opId, nextEpoch, now),
      unfreezeBotIfAborted: (/** @type {string} */ botId, /** @type {string} */ opId, /** @type {number} */ epoch, /** @type {number} */ now) => unfreezeBotIfAborted(db, botId, opId, epoch, now),
      activateBotPlacement: (/** @type {string} */ botId, /** @type {any} */ placement, /** @type {number} */ now) => activateBotPlacement(db, botId, placement, now),
      claimFencedCronSlot: (/** @type {any} */ input) => claimFencedCronSlot(db, input),
      exportWakeScheduleIndex: (/** @type {string | null} */ botId = null) => exportWakeScheduleIndex(db, botId),
      verifyExecutionAuthorization: (/** @type {any} */ params) => verifyExecutionAuthorization({ db, ...(params ?? {}) }),
      connectionRevocations,
    },
    ...resolveMultimachineOptions(options),
    imService: options.imService ?? options.imSender ?? null,
    hadImService: Boolean(options.imService ?? options.imSender),
    hasCustomWakeBot: typeof options.wakeBot === 'function',
    startupRecovery: { toolWal: toolWalRecovery },
    onError: options.onError ?? null,
    ...resolveImOwnerAuthOptions(options),
    isClosed: () => closed,
    recordSkillDraft: desktopBridges.recordSkillDraft,
    voiceState: desktopBridges.voiceState,
    voiceToggle: desktopBridges.voiceToggle,
  };

  runtime.sessionRuntime = createSessionRuntime({
    ctx,
    db,
    dshHome,
    botsStore,
    itemsStore,
    workStore,
    eventBus,
    budgetService,
    installAgentPermissionSync: options.installAgentPermissionSync,
    getController: options.getController,
    getLookAroundUpNext: (botId) => runtime.lookAroundService?.listUpNext(botId) ?? [],
    getAutomations: (botId) => runtime.automationsService?.list({ botId }) ?? [],
    onFirstOwnerChat: (botId) => runtime.lookAroundService?.markFirstOwnerChat?.(botId),
  });

  runtime.executionEngine = createExecutionEngine({
    runtime, worktreeRunner, controlBridge: runtime.controlBridge, autoReconnect: options.enableSchedulers !== false,
    deliverWake: (/** @type {any} */ entry) => deliverExecutionWake(runtime, options, entry),
    onError: reportRuntimeError,
  });
  const disposeInlineDelivery = ctx?.on?.('session/event', runtime.executionEngine.onSessionEvent, { global: true });
  const disposeBriefWake = installBriefAggregatorWakeSubscription(runtime, { getController: options.getController, wakeCaptain: options.wakeCaptain, onError: options.onError });
  const disposeBriefListener = installSubagentBriefListener(ctx, () => runtime);
  const disposeConfirmProvider = installConfirmIfCtx(ctx, dshHome);

  runtime.botsService = createBotsService({
    ctx, executionEngine: runtime.executionEngine, worktreeRunner,
    dshHome,
    db,
    botsStore,
    itemsStore,
    groupsStore,
    workStore,
    memoryService,
    mcpManager,
    sessionRuntime: runtime.sessionRuntime,
    eventBus,
    getLookAroundUpNextCount: (botId) => runtime.lookAroundService?.countUnseenUpNext(botId) ?? 0,
    getLookAroundService: () => runtime.lookAroundService,
    getAutomationsService: () => runtime.automationsService,
    getConnectorsService: () => runtime.connectorsService,
    getGroupsService: () => runtime.groupsService,
    getGroupsList: () => runtime.groupsService?.list() ?? [],
    onBotResumed: (/** @type {string} */ botId) => {
      void runtime.executionEngine.drainWakeOutbox({ botId }).catch((/** @type {unknown} */ err) => reportRuntimeError('worker_unpause', err));
    },
    onPetBotChanged: (bot) => { runtime.legacyCompat?.syncLegacySettingsProjection(bot); },
    onToolsChanged: (/** @type {string} */ botId) => mcpManager.syncBotMcps(botId),
  });

  runtime.legacyCompat = createLegacyCompat({
    dshHome,
    botsStore,
    botsService: runtime.botsService,
    sessionRuntime: runtime.sessionRuntime,
    eventBus,
  });

  runtime.lookAroundService = createLookAroundService({
    dshHome,
    db,
    botsStore,
    sessionRuntime: runtime.sessionRuntime,
    eventBus,
    budgetService,
    onError: options.onError,
    runSweep: options.runLookAroundSweep,
    enableScheduler: options.enableSchedulers !== false,
  });

  runtime.groupsService = createGroupsService({
    ctx, db, dshHome, botsStore, groupsStore, workStore, memoryService,
    sessionRuntime: runtime.sessionRuntime, executionEngine: runtime.executionEngine, eventBus,
    getConnectorsService: () => runtime.connectorsService,
    getAutomationsService: () => runtime.automationsService,
  });

  runtime.automationsService = createAutomationsService({
    db,
    botsStore,
    workStore,
    sessionRuntime: runtime.sessionRuntime,
    eventBus,
    itemsStore,
    imOutboundBridge,
    legacyCompat: runtime.legacyCompat,
    getGroupsService: () => runtime.groupsService,
    budgetGuard: (/** @type {{ botId: string, triggerKind: string, now: number }} */ { botId, triggerKind, now }) => budgetService.checkExecutionAllowed(botId, {
      isBackground: triggerKind !== 'manual',
      at: now,
    }),
    enableScheduler: options.enableSchedulers !== false,
    enableFolderWatcher: options.enableFolderWatcher !== false,
    onError: options.onError,
  });
  const schedulesDeck = installSchedulesAndTaskDeck(runtime, options);

  runtime.connectorsService = createConnectorsService({
    dshHome, botsStore, groupsStore, workStore, eventBus,
    ...resolveWebhookRateOptions(options),
    onBotUpdated: (/** @type {any} */ bot) => {
      if (botsStore.getGlobalConfig().petBotId === bot?.id || bot?.imDefault !== undefined) {
        runtime.legacyCompat?.syncLegacySettingsProjection(bot);
      }
    },
  });

  runtime.shareImportService = createShareImportService({
    dshHome,
    userHomeDir: options.userHomeDir,
    botsStore,
    workStore,
    botsService: runtime.botsService,
    memoryService,
  });

  /** @type {Promise<any>} */
  let owedMailChain = Promise.resolve();
  /** @template T @param {() => Promise<T>} fn @returns {Promise<T>} */
  function serializeOwedMail(fn) {
    const run = owedMailChain.then(fn, fn);
    owedMailChain = run.catch(() => null);
    return run;
  }

  const rawMailReconciler = createMailReconciler({
    db,
    itemsStore,
    botsStore,
    sessionRuntime: runtime.sessionRuntime,
    eventBus,
    wakeBot: options.wakeBot,
  });
  runtime.mailReconciler = {
    reconcileOwedMail: (/** @type {any} */ opts) => serializeOwedMail(() => rawMailReconciler.reconcileOwedMail(opts)),
  };
  const rawSendOwedMail = runtime.sessionRuntime.sendOwedMail.bind(runtime.sessionRuntime);
  const rawDeliverOwedMail = runtime.sessionRuntime.deliverOwedMail.bind(runtime.sessionRuntime);
  runtime.sessionRuntime.sendOwedMail = () => serializeOwedMail(() => rawSendOwedMail());
  runtime.sessionRuntime.deliverOwedMail = (/** @type {any} */ opts) => serializeOwedMail(() => rawDeliverOwedMail(opts));

  runtime.http = createBotsHttpHandler(runtime);

  const imBridges = bindRuntimeImBridges({
    skip: options._skipImActionBinding === true,
    ctx,
    explicitOutboundBridge: options.imOutboundBridge ?? null,
    getRuntime: () => runtime,
    bindActionHandler: bindImNeedsYouActionHandler,
  });
  runtime.imGroupBridge = imBridges.groupBridge;

  if (options.autoRecovery === false && options.reconcileMailOnStart !== false && typeof options.wakeBot === 'function' && itemsStore.owedMail().length > 0) {
    void Promise.resolve()
      .then(() => (closed ? null : runtime.mailReconciler.reconcileOwedMail()))
      .catch((error) => { reportRuntimeError('mail_reconciler_startup', error); });
  }

  /** @type {Promise<any>} */
  let recoveryChain = Promise.resolve();

  /**
   * Serial startup recovery:
   * 1. Recover orphaned executions after host restart
   * 2. Drain owed Work Item mail
   * 3. Resume pending multi-bot group deliveries & sweep orphaned dead turns
   * 4. Drain execution wake outbox
   * 5. Migrate legacy `MEMORY.md -> NOTES.md` (two-phase atomic) & drain `bot_journal_outbox`
   * @param {{ waitForReplies?: boolean }} [recoveryOptions]
   */
  runtime.startRecovery = (recoveryOptions = {}) => {
    const run = recoveryChain.then(async () => {
      if (closed) {
        return { ok: false, closed: true };
      }
      /** @type {any} */
      let orphanedExecutions = { ok: true, recoveredCount: 0, recoveredDispatchIds: [], skippedInFlight: 0 };
      /** @type {any} */
      let mail = { ok: true, deliveredGroups: 0, deliveredEvents: 0, skippedGroups: 0, details: [] };
      /** @type {any} */
      let groups = { resumedCount: 0, cleanedDeadCount: 0, discardedCount: 0, operations: [] };
      /** @type {any} */
      let wakeOutbox = { ok: true, delivered: 0, failed: 0 };
      const memoryMigrations = { bots: 0, migrated: 0, conflicts: 0 };
      const journal = { bots: 0, scanned: 0, appended: 0, duplicates: 0, skipped: 0 };
      /** @type {any} */
      let scheduleMigration = { ok: true, skipped: true, migrated: 0, alreadyMigrated: 0, skippedRows: 0, migratedIds: [], errors: [] };
      const fencedBotIds = listFencedBotIds(db);

      if (!dbHandle.isReadOnly) {
        scheduleMigration = await schedulesDeck.migrateLegacy().catch((/** @type {any} */ err) => ({ ok: false, migrated: 0, alreadyMigrated: 0, skippedRows: 0, migratedIds: [], errors: [String(err?.message ?? err)] }));
        orphanedExecutions = await runtime.executionEngine.recoverOrphanedExecutions().catch((/** @type {any} */ err) => ({
          ok: false, recoveredCount: 0, recoveredDispatchIds: [], skippedInFlight: 0, error: String(err?.message ?? err),
        }));
        if (typeof options.wakeBot === 'function') {
          if (options.reconcileMailOnStart !== false) {
            const rec = await runtime.mailReconciler.reconcileOwedMail().catch((/** @type {any} */ err) => ({
              ok: false,
              error: String(err?.message ?? err),
              reconciledGroups: 0,
              markedEvents: 0,
              skippedGroups: 0,
            }));
            mail = {
              ok: rec.ok !== false,
              ...(rec.error ? { error: rec.error } : {}),
              deliveredGroups: rec.reconciledGroups ?? 0,
              deliveredEvents: rec.markedEvents ?? 0,
              skippedGroups: rec.skippedGroups ?? 0,
              details: [],
            };
          }
        } else {
          mail = await runtime.sessionRuntime.sendOwedMail().catch((/** @type {any} */ err) => ({
            ok: false,
            error: String(err?.message ?? err),
            deliveredGroups: 0,
            deliveredEvents: 0,
            skippedGroups: 0,
            details: [],
          }));
        }

        groups = await runtime.groupsService.resumePending({
          waitForReplies: recoveryOptions.waitForReplies === true,
        }).catch((/** @type {any} */ err) => ({
          resumedCount: 0,
          cleanedDeadCount: 0,
          discardedCount: 0,
          operations: [],
          error: String(err?.message ?? err),
        }));

        wakeOutbox = await runtime.executionEngine.drainWakeOutbox().catch((/** @type {any} */ err) => ({
          ok: false, delivered: 0, failed: 0, error: String(err?.message ?? err),
        }));
        const allBots = botsStore.listBots();
        for (const bot of allBots) {
          // Skip fenced (frozen / retired) old-epoch bots during startup recovery.
          if (fencedBotIds.has(bot.id)) continue;
          const homeDir = path.join(botsRootDir(dshHome), bot.folder);
          if (!fs.existsSync(homeDir)) continue;
          const migRes = memoryService.migrateLegacyMemory({ botId: bot.id, homeDir });
          memoryMigrations.bots += 1;
          if (migRes?.migrated) memoryMigrations.migrated += 1;
          if (migRes?.conflict) memoryMigrations.conflicts += 1;

          const res = memoryService.drainPendingJournalEvents({ db, botHome: homeDir, botId: bot.id });
          journal.bots += 1;
          journal.scanned += res.scanned;
          journal.appended += res.appended;
          journal.duplicates += res.duplicates;
          journal.skipped += res.skipped;
        }
      }

      return { ok: true, orphanedExecutions, mail, groups, wakeOutbox, memoryMigrations, journal, scheduleMigration, skippedFencedBotIds: [...fencedBotIds] };
    });
    recoveryChain = run.catch(() => null);
    return run;
  };

  /** @param {any} waiting */
  function notifyWaitingCheckBackMail(waiting) {
    if (!waiting?.checkedCount) return;
    const affectedBots = [...new Set(waiting.items.map((/** @type {any} */ it) => it.ownerBotId).filter(Boolean))];
    if (affectedBots.length > 0) eventBus.emit({ botIds: affectedBots, kinds: ['items'] });
    const wakePromise = options.wakeBot
      ? runtime.mailReconciler.reconcileOwedMail()
      : runtime.sessionRuntime?.triggerOwedMail?.();
    if (wakePromise && typeof wakePromise.catch === 'function') {
      void wakePromise.catch((/** @type {unknown} */ err) => reportRuntimeError('waiting_check_back_mail', err));
    }
  }

  /** @param {any} govOpts @param {number} now */
  function sweepGovernanceRecords(govOpts, now) {
    return {
      webhookEventsPruned: workStore.pruneWebhookEvents?.(govOpts?.webhookEventsOlderThanMs, now) ?? 0,
      automationClaimsPruned: workStore.pruneAutomationClaims?.(govOpts?.automationClaimsOlderThanMs, now) ?? 0,
      toolWalPruned: workStore.pruneToolWal?.(govOpts?.toolWalOlderThanMs, now) ?? 0,
    };
  }

  /** @param {{ now?: number, quiet?: any, waiting?: any, governance?: any }} [sweepOpts] */
  runtime.runPeriodicSweeps = (sweepOpts = {}) => (closed || dbHandle.isReadOnly
    ? Promise.resolve({ ok: false, skipped: true })
    : executePeriodicSweeps(runtime, { db, botsStore, workStore, itemsStore, dshHome, notifyWaitingCheckBackMail, sweepGovernanceRecords }, sweepOpts));

  runtime.inspectTaskControlWork = () => (closed ? [] : collectRuntimeTaskControlWork(runtime, workStore));

  /** @type {ReturnType<typeof setInterval> | null} */
  let sweepTimer = null;
  if (options.enableSchedulers !== false) {
    const intervalMs = Number.isFinite(options.sweepIntervalMs) && Number(options.sweepIntervalMs) > 0
      ? Number(options.sweepIntervalMs)
      : PERIODIC_SWEEP_INTERVAL_MS;
    sweepTimer = setInterval(() => {
      if (closed) return;
      void runtime.runPeriodicSweeps().catch((/** @type {unknown} */ error) => {
        reportRuntimeError('periodic_sweep', error);
      });
    }, intervalMs);
    sweepTimer.unref?.();
  }

  if (options.autoRecovery !== false) {
    runtime.recoveryPromise = runtime.startRecovery().catch(() => null);
  }

  runtime.close = () => {
    if (closed) return;
    closed = true;
    if (sweepTimer) { clearInterval(sweepTimer); sweepTimer = null; }
    runtime.executionEngine.detach();
    disposeBriefListener(); disposeBriefWake(); disposeInlineDelivery?.(); disposeConfirmProvider?.();
    imBridges.dispose(); schedulesDeck.dispose();
    runtime.briefAggregator.close(); runtime.automationsService.close(); runtime.lookAroundService.close();
    runtime.mcpManager.close(); runtime.sessionRuntime.close(); runtime.eventBus.close();
    dbHandle.close();
  };

  return runtime;
}

/**
 * Attach prompt, permission-sync, confirmation, and IM callback hooks once for a host `ctx`.
 * @param {any} ctx
 * @param {{ getRuntimeIfReady: (hint?: any) => any, ensureRuntime: () => any, dshHome?: string }} hooks
 * @returns {() => void}
 */
export function attachBotsHostHooks(ctx, { getRuntimeIfReady, ensureRuntime, dshHome = '' }) {
  setActiveBotsRuntime(ensureRuntime);
  const disposeConfirm = installConfirmIfCtx(ctx, dshHome);
  const disposePrompt = installBotPromptAndTurnHooks(ctx, getRuntimeIfReady);
  const disposePermissionSync = installAgentPermissionSync({ ctx, getRuntime: getRuntimeIfReady });
  const disposeImActionBinding = bindImNeedsYouActionHandler({ ctx, getRuntime: ensureRuntime });
  const disposeScheduleGate = installScheduleBeforeDeliverHook(ctx, ensureRuntime);
  return () => {
    for (const off of [disposeScheduleGate, disposeImActionBinding, disposePermissionSync, disposePrompt, disposeConfirm]) {
      try { off?.(); } catch { /* Best-effort host hook teardown. */ }
    }
    setActiveBotsRuntime(null);
  };
}

/**
 * Mount the full Bots runtime into a Harness plugin `ctx` LAZILY so `bots.db`
 * is never opened or locked on disk until `/dsh-bots/*`, a `bot_*` tool, a
 * `dsh-bot` session, or an already-persisted `bots.db` is actually accessed.
 * On first open, `migrateLegacyWhaleIfNeeded` runs automatically.
 * @param {any} ctx
 * @param {{ home: string, allowLegacyMigration?: boolean }} options
 */
export function mountBotsIntoHost(ctx, { home, allowLegacyMigration = true }) {
  if (!home) return null;
  /** @type {any} */
  let instance = null;
  let disposed = false;
  const dbFile = botsDbPath(home);

  const ensureRuntime = () => {
    if (disposed) return null;
    if (!instance) {
      instance = createBotsRuntime({
        ctx,
        dshHome: home,
        allowLegacyMigration,
        _skipImActionBinding: true,
        installAgentPermissionSync: false,
      });
    }
    return instance;
  };

  /** @param {{ forceForBotPreset?: boolean } | null} [hint] */
  const getRuntimeIfReady = (hint = null) => {
    if (disposed) return null;
    if (instance) return instance;
    if (hint?.forceForBotPreset === true || fs.existsSync(dbFile)) {
      return ensureRuntime();
    }
    return null;
  };

  const disposeHooks = attachBotsHostHooks(ctx, { getRuntimeIfReady, ensureRuntime, dshHome: home });

  const disposeAll = () => {
    disposed = true;
    disposeHooks();
    if (instance) {
      const target = instance;
      instance = null;
      target.close();
    }
  };

  ctx.effect?.(() => disposeAll, 'dsh-bots:runtime');

  ctx.effect?.(() => ctx.webServer.register({
    kind: 'prefix',
    path: '/dsh-bots',
    /** @param {any} request */
    auth: (request) => {
      const pathname = request?.url?.pathname ?? '';
      if (pathname.startsWith('/dsh-bots/webhooks/') || pathname.startsWith('/dsh-bots/assets/mascots/')) {
        return 'anonymous';
      }
      return 'required';
    },
    /** @param {any} req @param {any} res @param {any} [peer] */
    async handler(req, res, peer) {
      const rt = ensureRuntime();
      if (!rt) {
        res.writeHead(503);
        res.end('bots runtime unavailable');
        return;
      }
      await rt.http.handler(req, res, peer);
    },
  }), 'dsh-bots:http');

  ctx.inject?.(['tools'], (/** @type {any} */ host) => {
    const install = () => {
      const offGuard = installBotToolGuard(host, () => getRuntimeIfReady(), { presetScoped: false });
      const offEndTurn = ensureBuiltinEndTurnTool(host);
      return () => { offEndTurn(); offGuard(); };
    };
    return typeof host.effect === 'function' ? host.effect(install, 'dsh-bots:tool-guard') : install();
  });

  ctx.inject?.(['skills'], (/** @type {any} */ host) => {
    const install = () => installBotSkillsProvider(host, (hint) => getRuntimeIfReady(hint), { home });
    return typeof host.effect === 'function' ? host.effect(install, 'dsh-bots:skills-provider') : install();
  });

  ctx.inject?.(['agentPresets'], (host) => host.effect(async () => {
    const disposeBot = await host.agentPresets.register(botPresetDefinition(home));
    const disposeWorker = await host.agentPresets.register(botWorkerPresetDefinition(home));
    return () => {
      try { disposeWorker?.(); } catch { /* Best-effort worker preset teardown. */ }
      try { disposeBot?.(); } catch { /* Best-effort bot preset teardown. */ }
    };
  }));

  ctx.provide?.('botsTaskControl', {
    get available() { return !disposed; },
    async inspect() {
      if (disposed) return { available: false, reason: 'disposed' };
      if (!instance && !fs.existsSync(dbFile)) return { available: true, activeWork: [], details: [] };
      try {
        const rt = ensureRuntime();
        if (!rt) return { available: false, reason: 'bots_runtime_unavailable' };
        const activeWork = rt.inspectTaskControlWork?.() ?? [];
        return { available: true, activeWork, details: activeWork };
      } catch (err) { return { available: false, reason: String(/** @type {any} */ (err)?.message ?? err) }; }
    },
    async resumeAfterUnlock() {
      if (disposed || (!instance && !fs.existsSync(dbFile))) return { ok: true, resumed: false };
      const rt = ensureRuntime();
      if (!rt) return { ok: false, resumed: false };
      await rt.groupsService?.resumePending?.();
      await rt.executionEngine?.drainWakeOutbox?.();
      await rt.worktreeRunner?.retryPendingCleanups?.();
      return { ok: true, resumed: true };
    },
  });
  return { ensureRuntime, getRuntimeIfReady, close: disposeAll, get instance() { return instance; } };
}

/**
 * Delegate compatible `/dsh-whale/*` endpoints to the bound `petBotId` bot
 * when the Bots runtime is active (or `bots.db` already exists on disk);
 * returns `undefined` to fall through cleanly to legacy `scope`.
 * @param {any} botsRuntime
 * @param {string} endpoint
 * @param {any} input
 */
export async function delegateLegacyWhaleEndpoint(botsRuntime, endpoint, input) {
  const rt = typeof botsRuntime?.getRuntimeIfReady === 'function'
    ? botsRuntime.getRuntimeIfReady()
    : botsRuntime;
  const compat = rt?.legacyCompat;
  if (!compat || !compat.resolvePetBot()) return undefined;
  if (endpoint === 'assistant/ensure') return compat.ensurePetSession();
  if (endpoint === 'settings/get') return compat.getLegacySettings();
  if (endpoint === 'settings/update') return compat.updateLegacySettings(input);
  return undefined;
}
