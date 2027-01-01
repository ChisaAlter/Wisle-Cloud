/**
 * Schedule convergence bridge onto Harness `@deepseek-ai/dsh-schedule`.
 *
 * - Scopes every bot schedule via `metadata: { botId, kind: 'bot-automation', ... }`
 *   so personal and cross-bot schedules never leak across teammates.
 * - Registers the Cordis `schedule/before-deliver` waterfall hook enforcing bot
 *   pause, resident placement fencing, budget/off-peak governance, and clean
 *   `bot_chats` session routing (zero orphan sessions).
 * - Provides an idempotent one-shot migration helper (`migrateLegacyBotAutomationsToSchedule`)
 *   converting time-based `bot_automations` rows without mutating `SCHEMA_V1..V8`.
 */
import crypto from 'node:crypto';
import path from 'node:path';
import { botsRootDir } from './fs-home.js';
import { readCordisService } from './cordis-service.js';
import { assertBotLeaseActive, isBotPlacementWritable } from './fencing-guard.js';
import { BOT_PRESET_ID } from './prompt-engine.js';
import { BOT_OWNER_AUTOMATION } from './session-runtime.js';
import { resolveGroupDestination } from './automations-schedule.js';
import {
  MAX_SCHEDULE_TITLE_LEN,
  firstTrimmed,
  isMigratedToDshSchedule,
  isTimeBasedAutomation,
  makeTaggedError,
  normalizeTimingForDshSchedule,
  resolveIanaTimeZone,
  trimmedStr,
} from './schedules-timing.js';

export {
  isMigratedToDshSchedule,
  isTimeBasedAutomation,
  normalizeTimingForDshSchedule,
  resolveIanaTimeZone,
};

export const SCHEDULE_KIND_BOT_AUTOMATION = 'bot-automation';

/**
 * Per-`ctx` registry preventing duplicate `schedule/before-deliver` hook registrations
 * across lazy host hooks and eager runtime creation.
 * @type {WeakMap<object, { getRuntime: () => any, off: () => void, refs: number }>}
 */
const installedBeforeDeliverByCtx = new WeakMap();

/**
 * Safely resolve the Harness `ScheduleService` from a Cordis `ctx`.
 * @param {any} ctx
 */
export function resolveScheduleService(ctx) {
  const svc = readCordisService(ctx, 'schedule');
  if (!svc || typeof svc.list !== 'function' || typeof svc.create !== 'function') return null;
  return svc;
}

/** @param {any} runtime @param {any} bot */
function resolveBotHomeDir(runtime, bot) {
  if (!runtime?.dshHome || !bot?.folder) return undefined;
  return path.join(botsRootDir(runtime.dshHome), bot.folder);
}

/** @param {any} runtime @param {any} bot @param {string} sessionId @param {'home' | 'automation'} kind @param {string} title */
function ensureBotChatRegistered(runtime, bot, sessionId, kind, title) {
  if (runtime.dbHandle?.isReadOnly) return;
  const store = runtime.botsStore;
  if (!store || typeof store.upsertChat !== 'function') return;
  if (kind === 'home' && store.getChat?.(sessionId)) return;
  store.upsertChat({
    sessionId,
    botId: bot.id,
    kind,
    origin: kind,
    title,
    ...(kind === 'home' ? { logicalChatId: `home:${bot.id}`, hostRawSessionId: sessionId } : {}),
  });
}

/**
 * @param {any} runtime
 * @param {any} bot
 * @param {any} task
 * @param {boolean} isBackground
 * @returns {Promise<{ action: 'allow', targetSessionIdOverride?: string, promptOverride?: string } | { action: 'skip', reason: string }>}
 */
async function resolveNewRunSessionOverride(runtime, bot, task, isBackground) {
  const title = firstTrimmed(task?.record?.title, 'Scheduled task');
  const startSideChat = runtime.sessionRuntime?.startSideChat;
  if (typeof startSideChat === 'function') {
    const started = await startSideChat(bot.id, {
      title,
      kind: 'automation',
      origin: 'automation',
      owner: BOT_OWNER_AUTOMATION,
      isBackground,
    });
    const sid = trimmedStr(started?.sessionId);
    if (started?.ok && sid) return { action: 'allow', targetSessionIdOverride: sid };
    if (started?.blocked) {
      return { action: 'skip', reason: firstTrimmed(started.code, started.error, 'budget_exceeded') };
    }
    return { action: 'skip', reason: firstTrimmed(started?.error, 'session_unavailable') };
  }
  const fallbackId = firstTrimmed(
    task?.pendingDelivery?.targetSessionId,
    `bot-auto-${String(bot.id).slice(0, 8)}-${crypto.randomUUID().slice(0, 8)}`,
  );
  ensureBotChatRegistered(runtime, bot, fallbackId, 'automation', title);
  return { action: 'allow', targetSessionIdOverride: fallbackId };
}

/**
 * @param {any} runtime
 * @param {any} bot
 * @param {any} task
 * @returns {Promise<{ action: 'allow', targetSessionIdOverride?: string, promptOverride?: string } | { action: 'skip', reason: string }>}
 */
async function resolveHomeSessionOverride(runtime, bot, task) {
  const homeId = trimmedStr(bot.chatSessionId);
  if (homeId) {
    ensureBotChatRegistered(runtime, bot, homeId, 'home', 'Home Chat');
    return { action: 'allow', targetSessionIdOverride: homeId };
  }
  const openHomeChat = runtime.sessionRuntime?.openHomeChat;
  if (typeof openHomeChat === 'function') {
    const opened = await openHomeChat(bot.id);
    const openedId = trimmedStr(opened?.sessionId);
    if (opened?.ok && openedId) return { action: 'allow', targetSessionIdOverride: openedId };
  }
  const existingTargetId = task?.target?.kind === 'session' ? trimmedStr(task.target.sessionId) : '';
  if (existingTargetId) {
    ensureBotChatRegistered(runtime, bot, existingTargetId, 'home', 'Home Chat');
    return { action: 'allow', targetSessionIdOverride: existingTargetId };
  }
  return { action: 'skip', reason: 'home_session_unavailable' };
}

/**
 * @param {any} runtime
 * @param {any} bot
 * @param {any} deliveryContext
 * @returns {{ action: 'skip', reason: string } | null}
 */
function checkBotDeliveryGates(runtime, bot, deliveryContext) {
  if (bot.paused) return { action: 'skip', reason: 'bot_paused' };
  if (runtime.db) {
    const lease = isBotPlacementWritable(runtime.db, bot.id);
    if (!lease.allowed) return { action: 'skip', reason: String(lease.reason || 'bot_fenced') };
  }
  const checkBudget = runtime.budgetService?.checkExecutionAllowed;
  if (typeof checkBudget === 'function') {
    const isBackground = deliveryContext?.kind !== 'manual';
    const occMs = Date.parse(String(deliveryContext?.occurrenceAt ?? ''));
    const at = Number.isFinite(occMs) ? occMs : Date.now();
    const gate = checkBudget(bot.id, { isBackground, at });
    if (!gate.allowed) return { action: 'skip', reason: String(gate.reason || 'budget_exceeded') };
  }
  return null;
}

/**
 * Evaluate all Bot safety and routing gates for a `schedule/before-deliver` event.
 * Returns `null` when `task.metadata?.botId` is absent (non-bot personal schedule passthrough).
 * @param {any} runtime
 * @param {any} task
 * @param {any} [deliveryContext]
 * @returns {Promise<{ action: 'allow', targetSessionIdOverride?: string, promptOverride?: string } | { action: 'skip', reason: string } | null>}
 */
export async function evaluateScheduleBeforeDeliver(runtime, task, deliveryContext = {}) {
  const botId = trimmedStr(task?.metadata?.botId);
  if (!botId) return null;

  const bot = runtime?.botsStore?.getBot?.(botId);
  if (!bot) return { action: 'skip', reason: 'bot_not_found' };

  const blocked = checkBotDeliveryGates(runtime, bot, deliveryContext);
  if (blocked) return blocked;

  const isBackground = deliveryContext?.kind !== 'manual';
  const wantsNewChat = task?.target?.kind === 'new' || task?.metadata?.runsIn === 'new';
  return wantsNewChat
    ? resolveNewRunSessionOverride(runtime, bot, task, isBackground)
    : resolveHomeSessionOverride(runtime, bot, task);
}

/** @param {any} ctx @param {{ getRuntime: () => any, off: () => void, refs: number }} entry */
function createHookReleaser(ctx, entry) {
  let released = false;
  return () => {
    if (released) return;
    released = true;
    entry.refs -= 1;
    if (entry.refs <= 0) {
      installedBeforeDeliverByCtx.delete(ctx);
      try { entry.off(); } catch { /* Best-effort before-deliver unsubscribe. */ }
    }
  };
}

/**
 * Idempotently register the Cordis `schedule/before-deliver` waterfall hook on `ctx`.
 * Personal schedules (absent `metadata.botId`) pass through without opening `bots.db`.
 * @param {any} ctx
 * @param {() => any} getRuntime
 * @returns {() => void}
 */
export function installScheduleBeforeDeliverHook(ctx, getRuntime) {
  if (!ctx || typeof ctx.on !== 'function') return () => {};
  const existing = installedBeforeDeliverByCtx.get(ctx);
  if (existing) {
    existing.getRuntime = getRuntime;
    existing.refs += 1;
    return createHookReleaser(ctx, existing);
  }

  const entry = { getRuntime, off: () => {}, refs: 1 };
  entry.off = ctx.on('schedule/before-deliver', async (/** @type {any} */ task, /** @type {any} */ deliveryContext, /** @type {any} */ next) => {
    if (!trimmedStr(task?.metadata?.botId)) {
      return typeof next === 'function' ? next() : { action: 'allow' };
    }
    const rt = entry.getRuntime?.();
    if (!rt || rt.isClosed?.()) return { action: 'skip', reason: 'bots_runtime_unavailable' };
    const decision = await evaluateScheduleBeforeDeliver(rt, task, deliveryContext);
    return decision ?? (typeof next === 'function' ? next() : { action: 'allow' });
  }, { global: true }) ?? (() => {});

  installedBeforeDeliverByCtx.set(ctx, entry);
  return createHookReleaser(ctx, entry);
}

/** @param {any} schedule @param {Record<string, any>} metadataFilter */
async function listAllSchedulesByMetadata(schedule, metadataFilter) {
  /** @type {any[]} */
  const all = [];
  let offset = 0;
  for (let i = 0; i < 20; i += 1) {
    const page = await schedule.list({ metadata: metadataFilter, limit: 500, offset });
    const items = Array.isArray(page?.items) ? page.items : (Array.isArray(page) ? page : []);
    all.push(...items);
    const total = Number.isFinite(page?.total) ? Number(page.total) : items.length;
    offset += items.length;
    if (items.length === 0 || offset >= total) break;
  }
  return all;
}

/** @param {any} runtime @param {any} bot @param {any} spec */
function buildTargetForBotSchedule(runtime, bot, spec) {
  if (spec?.target && typeof spec.target === 'object') return spec.target;
  const botHome = resolveBotHomeDir(runtime, bot);
  const create = { ...(botHome ? { cwd: botHome } : {}), agentPreset: BOT_PRESET_ID };
  if (spec?.runsIn === 'new') return { kind: 'new', create };
  const homeId = trimmedStr(bot?.chatSessionId);
  return homeId ? { kind: 'session', sessionId: homeId } : { kind: 'new_once', create };
}

/** @param {any} schedule @param {any} request @param {any} fallbackCreate */
async function createWithTargetFallback(schedule, request, fallbackCreate) {
  try {
    return await schedule.create(request);
  } catch (err) {
    const code = /** @type {any} */ (err)?.code;
    if (request.target?.kind === 'session' && (code === 'invalid_rule' || code === 'schedule/input-invalid')) {
      return schedule.create({ ...request, target: { kind: 'new_once', create: fallbackCreate } });
    }
    throw err;
  }
}

/** @param {any} schedule @param {any} entry */
async function pauseCreatedScheduleIfDisabled(schedule, entry) {
  if (typeof schedule.edit !== 'function') return entry;
  const paused = await schedule.edit({
    id: entry.id,
    action: 'update',
    patch: { active: false },
    ...(entry.updatedAt !== undefined ? { expectedUpdatedAt: entry.updatedAt } : {}),
  });
  return paused && !('code' in paused) ? paused : entry;
}

/** @param {any} auto @param {any} bot @param {number} now @param {any} runtime */
function buildLegacyMigrationRequest(auto, bot, now, runtime) {
  const groupDest = resolveGroupDestination(auto);
  const workspaceId = trimmedStr(auto.workspaceId);
  return {
    title: firstTrimmed(auto.name, 'Scheduled task').slice(0, MAX_SCHEDULE_TITLE_LEN),
    prompt: trimmedStr(auto.prompt),
    timing: normalizeTimingForDshSchedule(auto, now),
    target: buildTargetForBotSchedule(runtime, bot, auto),
    metadata: {
      botId: String(auto.botId),
      kind: SCHEDULE_KIND_BOT_AUTOMATION,
      legacyAutomationId: String(auto.id),
      ...(workspaceId ? { workspaceId } : {}),
      ...(auto.runsIn === 'new' ? { runsIn: 'new' } : {}),
      ...(groupDest ? { groupId: groupDest.groupId, ...(groupDest.threadId ? { threadId: groupDest.threadId } : {}) } : {}),
    },
  };
}

/** @param {any} workStore @param {any} auto @param {string} scheduleId @param {number} now */
function markLegacyAutomationMigrated(workStore, auto, scheduleId, now) {
  if (isMigratedToDshSchedule(auto) && auto.migratedToScheduleId === scheduleId) return;
  workStore.upsertAutomation({
    ...auto,
    migratedToDshSchedule: true,
    migratedToScheduleId: scheduleId,
    migratedAt: auto.migratedAt ?? now,
  }, now);
}

/** @param {any} auto @param {any} bot @param {number} now */
function isMigratableLegacyRow(auto, bot, now) {
  if (!bot || !trimmedStr(auto.prompt)) return false;
  if (!auto.once) return true;
  const by = Number(auto.once.by);
  return Number.isFinite(by) && by > now;
}

/** @param {any} runtime @param {any} schedule @param {any} auto @param {Map<string, any>} existingByLegacyId @param {number} now */
async function migrateSingleLegacyRow(runtime, schedule, auto, existingByLegacyId, now) {
  if (!isTimeBasedAutomation(auto)) return { status: 'skipped' };
  const existing = existingByLegacyId.get(String(auto.id));
  if (existing) {
    markLegacyAutomationMigrated(runtime.workStore, auto, String(existing.id), now);
    return { status: 'already' };
  }
  if (isMigratedToDshSchedule(auto)) return { status: 'already' };
  const bot = runtime.botsStore?.getBot?.(auto.botId);
  if (!isMigratableLegacyRow(auto, bot, now)) return { status: 'skipped' };
  const req = buildLegacyMigrationRequest(auto, bot, now, runtime);
  const botHome = resolveBotHomeDir(runtime, bot);
  let created = await createWithTargetFallback(schedule, req, {
    ...(botHome ? { cwd: botHome } : {}),
    agentPreset: BOT_PRESET_ID,
  });
  if (auto.enabled === false) created = await pauseCreatedScheduleIfDisabled(schedule, created);
  markLegacyAutomationMigrated(runtime.workStore, auto, String(created.id), now);
  existingByLegacyId.set(String(auto.id), created);
  return { status: 'migrated', scheduleId: String(created.id), botId: String(auto.botId) };
}

/** @param {string} reason */
function skippedMigrationResult(reason) {
  return { ok: false, skipped: true, reason, migrated: 0, alreadyMigrated: 0, skippedRows: 0, migratedIds: [], errors: [] };
}

/** @param {any} schedule @param {string | null} filterBotId */
async function loadExistingLegacyScheduleMap(schedule, filterBotId) {
  const filter = filterBotId
    ? { botId: filterBotId, kind: SCHEDULE_KIND_BOT_AUTOMATION }
    : { kind: SCHEDULE_KIND_BOT_AUTOMATION };
  const entries = await listAllSchedulesByMetadata(schedule, filter);
  /** @type {Map<string, any>} */
  const byLegacyId = new Map();
  for (const entry of entries) {
    const legId = trimmedStr(entry?.metadata?.legacyAutomationId);
    if (legId) byLegacyId.set(legId, entry);
  }
  return byLegacyId;
}

/** @param {any} stats @param {any} outcome */
function recordMigrationOutcome(stats, outcome) {
  if (outcome.status === 'migrated' && outcome.scheduleId) {
    stats.migrated += 1;
    stats.migratedIds.push(outcome.scheduleId);
    if (outcome.botId) stats.affectedBots.add(outcome.botId);
    return;
  }
  if (outcome.status === 'already') stats.alreadyMigrated += 1;
  else stats.skippedRows += 1;
}

/**
 * Idempotent one-shot migration helper: migrates time-based `bot_automations` rows
 * (cron / rrule / intervalMinutes / future once) into `ctx.schedule` with
 * `metadata: { botId, kind: 'bot-automation', legacyAutomationId }` without
 * duplicating existing entries or mutating `SCHEMA_V1..V8`.
 * @param {any} runtime
 * @param {{ botId?: string | null, now?: number }} [options]
 */
export async function migrateLegacyBotAutomationsToSchedule(runtime, options = {}) {
  const schedule = resolveScheduleService(runtime?.ctx);
  if (!schedule) return skippedMigrationResult('schedule_service_unavailable');
  if (runtime?.dbHandle?.isReadOnly) return skippedMigrationResult('db_read_only');
  if (typeof runtime?.workStore?.listAutomations !== 'function') return skippedMigrationResult('work_store_unavailable');

  const now = Number.isFinite(options.now) ? Number(options.now) : Date.now();
  const filterBotId = trimmedStr(options.botId) || null;
  const existingByLegacyId = await loadExistingLegacyScheduleMap(schedule, filterBotId);
  const stats = {
    migrated: 0,
    alreadyMigrated: 0,
    skippedRows: 0,
    /** @type {string[]} */ migratedIds: [],
    /** @type {Array<{ automationId: string, botId: string, error: string }>} */ errors: [],
    /** @type {Set<string>} */ affectedBots: new Set(),
  };

  for (const auto of runtime.workStore.listAutomations(filterBotId ? { botId: filterBotId } : {})) {
    try {
      const outcome = await migrateSingleLegacyRow(runtime, schedule, auto, existingByLegacyId, now);
      recordMigrationOutcome(stats, outcome);
    } catch (error) {
      stats.errors.push({
        automationId: String(auto.id),
        botId: String(auto.botId),
        error: error instanceof Error ? error.message : String(error),
      });
    }
  }
  if (stats.affectedBots.size > 0) runtime.eventBus?.emit?.({ botIds: [...stats.affectedBots], kinds: ['automations'] });
  return {
    ok: stats.errors.length === 0,
    migrated: stats.migrated,
    alreadyMigrated: stats.alreadyMigrated,
    skippedRows: stats.skippedRows,
    migratedIds: stats.migratedIds,
    errors: stats.errors,
  };
}

/** @param {any} res @param {string} scheduleId */
function unwrapScheduleMutationResult(res, scheduleId) {
  if (!res || typeof res !== 'object') {
    throw makeTaggedError(`Schedule operation failed for ${scheduleId}`, 'internal_error');
  }
  if (res.code === 'schedule_not_found') throw makeTaggedError(`Schedule not found: ${scheduleId}`, 'not_found', res);
  if (res.code === 'schedule_conflict') throw makeTaggedError(`Schedule modified concurrently: ${scheduleId}`, 'schedule_conflict', res);
  return res;
}

/** @param {string} botId @param {Record<string, any>} spec */
function buildBotScheduleMetadata(botId, spec) {
  const extra = spec.metadata && typeof spec.metadata === 'object' && !Array.isArray(spec.metadata) ? spec.metadata : {};
  const legacyId = trimmedStr(spec.legacyAutomationId);
  const workspaceId = trimmedStr(spec.workspaceId);
  return {
    ...extra,
    botId,
    kind: firstTrimmed(spec.kind, SCHEDULE_KIND_BOT_AUTOMATION),
    ...(legacyId ? { legacyAutomationId: legacyId } : {}),
    ...(workspaceId ? { workspaceId } : {}),
    ...(spec.runsIn === 'new' ? { runsIn: 'new' } : {}),
  };
}

/**
 * Create the Bot-scoped `dsh-schedule` bridge attached to `runtime.schedulesBridge`.
 * @param {any} runtime
 */
export function createSchedulesBridge(runtime) {
  /** @type {(() => void) | null} */ let disposeBeforeDeliver = null;
  /** @type {(() => void) | null} */ let disposeChanged = null;

  const getScheduleService = () => resolveScheduleService(runtime?.ctx);
  const isAvailable = () => getScheduleService() !== null;

  /** @param {string} botId */
  function requireBot(botId) {
    const clean = trimmedStr(botId);
    const bot = clean ? runtime.botsStore?.getBot?.(clean) : null;
    if (!bot) throw makeTaggedError(`Bot not found: ${clean || botId}`, 'bot_not_found');
    return bot;
  }

  function requireScheduleService() {
    const svc = getScheduleService();
    if (!svc) throw makeTaggedError('Harness schedule service is unavailable', 'schedule_service_unavailable');
    return svc;
  }

  /** @param {string} botId @param {{ active?: boolean, limit?: number, offset?: number }} [opts] */
  async function listForBot(botId, opts = {}) {
    const cleanBotId = trimmedStr(botId);
    if (!cleanBotId) throw makeTaggedError('botId is required');
    const svc = getScheduleService();
    if (!svc) return [];
    const res = await svc.list({
      metadata: { botId: cleanBotId },
      ...(opts.active !== undefined ? { active: Boolean(opts.active) } : {}),
      limit: Number.isInteger(opts.limit) ? opts.limit : 500,
      ...(Number.isInteger(opts.offset) ? { offset: opts.offset } : {}),
    });
    const items = Array.isArray(res?.items) ? res.items : (Array.isArray(res) ? res : []);
    return items.filter((/** @type {any} */ entry) => entry?.metadata?.botId === cleanBotId);
  }

  /** @param {string} botId @param {string} scheduleId */
  async function getForBot(botId, scheduleId) {
    const cleanBotId = trimmedStr(botId);
    const cleanId = trimmedStr(scheduleId);
    if (!cleanBotId || !cleanId) return null;
    const svc = getScheduleService();
    if (!svc || typeof svc.view !== 'function') return null;
    const viewed = await svc.view({ id: cleanId });
    if (!viewed || 'code' in viewed || viewed.metadata?.botId !== cleanBotId) return null;
    return viewed;
  }

  /** @param {string} botId @param {string} scheduleId @param {{ limit?: number, before?: string }} [opts] */
  async function historyForBot(botId, scheduleId, opts = {}) {
    const owned = await getForBot(botId, scheduleId);
    if (!owned) throw makeTaggedError(`Schedule not found: ${scheduleId}`, 'not_found');
    const svc = requireScheduleService();
    const empty = { id: owned.id, records: [], earlierRecordsUnavailable: false, earlierRecordsPruned: false };
    if (typeof svc.history !== 'function') return empty;
    const limit = Math.min(100, Math.max(1, Math.trunc(Number(opts.limit) || 10)));
    const before = trimmedStr(opts.before);
    const page = await svc.history({ id: owned.id, limit, ...(before ? { before } : {}) });
    return !page || 'code' in page ? empty : page;
  }

  /** @param {string} botId @param {Record<string, any>} spec */
  async function createForBot(botId, spec = {}) {
    const bot = requireBot(botId);
    if (runtime.db) assertBotLeaseActive(runtime.db, bot.id, spec?.leaseEpoch);
    const svc = requireScheduleService();
    const prompt = trimmedStr(spec.prompt);
    if (!prompt) throw makeTaggedError('Schedule prompt is required');
    const title = firstTrimmed(spec.title, spec.name, 'Scheduled task').slice(0, MAX_SCHEDULE_TITLE_LEN);
    const botHome = resolveBotHomeDir(runtime, bot);
    const req = {
      title,
      prompt,
      timing: normalizeTimingForDshSchedule(spec),
      target: buildTargetForBotSchedule(runtime, bot, spec),
      metadata: buildBotScheduleMetadata(bot.id, spec),
    };
    let created = await createWithTargetFallback(svc, req, {
      ...(botHome ? { cwd: botHome } : {}),
      agentPreset: BOT_PRESET_ID,
    });
    if (spec.enabled === false) created = await pauseCreatedScheduleIfDisabled(svc, created);
    runtime.eventBus?.emit?.({ botIds: [bot.id], kinds: ['automations'] });
    return created;
  }

  /** @param {string} botId @param {string} scheduleId @param {Record<string, any>} patch @param {string | null} [expectedUpdatedAt] */
  async function editForBot(botId, scheduleId, patch = {}, expectedUpdatedAt = undefined) {
    const bot = requireBot(botId);
    if (runtime.db) assertBotLeaseActive(runtime.db, bot.id);
    const owned = await getForBot(bot.id, scheduleId);
    if (!owned) throw makeTaggedError(`Schedule not found: ${scheduleId}`, 'not_found');
    const svc = requireScheduleService();
    /** @type {Record<string, any>} */
    const safePatch = { ...patch };
    if (safePatch.metadata !== undefined) {
      const baseMeta = safePatch.metadata && typeof safePatch.metadata === 'object' ? safePatch.metadata : {};
      safePatch.metadata = {
        ...baseMeta,
        botId: bot.id,
        kind: firstTrimmed(baseMeta.kind, owned.metadata?.kind, SCHEDULE_KIND_BOT_AUTOMATION),
      };
    }
    const res = await svc.edit({
      id: owned.id,
      action: 'update',
      patch: safePatch,
      ...(expectedUpdatedAt !== undefined ? { expectedUpdatedAt } : {}),
    });
    const updated = unwrapScheduleMutationResult(res, owned.id);
    runtime.eventBus?.emit?.({ botIds: [bot.id], kinds: ['automations'] });
    return updated;
  }

  /** @param {string} botId @param {string} scheduleId @param {boolean} enabled @param {string | null} [expectedUpdatedAt] */
  const toggleForBot = (botId, scheduleId, enabled, expectedUpdatedAt = undefined) => (
    editForBot(botId, scheduleId, { active: Boolean(enabled) }, expectedUpdatedAt)
  );

  /** @param {string} botId @param {string} scheduleId @param {string | null} [expectedUpdatedAt] */
  async function deleteForBot(botId, scheduleId, expectedUpdatedAt = undefined) {
    const bot = requireBot(botId);
    if (runtime.db) assertBotLeaseActive(runtime.db, bot.id);
    const owned = await getForBot(bot.id, scheduleId);
    if (!owned) throw makeTaggedError(`Schedule not found: ${scheduleId}`, 'not_found');
    const res = await requireScheduleService().edit({
      id: owned.id,
      action: 'delete',
      ...(expectedUpdatedAt !== undefined ? { expectedUpdatedAt } : {}),
    });
    const deleted = unwrapScheduleMutationResult(res, owned.id);
    runtime.eventBus?.emit?.({ botIds: [bot.id], kinds: ['automations'] });
    return deleted;
  }

  /** @param {string} botId @param {string} scheduleId */
  async function runNowForBot(botId, scheduleId) {
    const bot = requireBot(botId);
    if (runtime.db) assertBotLeaseActive(runtime.db, bot.id);
    const owned = await getForBot(bot.id, scheduleId);
    if (!owned) throw makeTaggedError(`Schedule not found: ${scheduleId}`, 'not_found');
    const res = await requireScheduleService().run({ id: owned.id });
    if (res?.code === 'schedule_not_found') throw makeTaggedError(`Schedule not found: ${scheduleId}`, 'not_found', res);
    runtime.eventBus?.emit?.({ botIds: [bot.id], kinds: ['automations'] });
    return res;
  }

  function installHooks() {
    if (!runtime?.ctx || typeof runtime.ctx.on !== 'function') return () => {};
    if (!disposeBeforeDeliver) disposeBeforeDeliver = installScheduleBeforeDeliverHook(runtime.ctx, () => runtime);
    if (!disposeChanged) {
      disposeChanged = runtime.ctx.on('schedule/changed', () => {
        if (!runtime.isClosed?.()) runtime.eventBus?.emit?.({ botIds: [], kinds: ['automations'] });
      }, { global: true }) ?? (() => {});
    }
    return dispose;
  }

  function dispose() {
    const offBefore = disposeBeforeDeliver;
    const offChanged = disposeChanged;
    disposeBeforeDeliver = null;
    disposeChanged = null;
    try { offBefore?.(); } catch { /* Best-effort before-deliver teardown. */ }
    try { offChanged?.(); } catch { /* Best-effort schedule/changed teardown. */ }
  }

  return {
    isAvailable,
    getScheduleService,
    isMigratedToDshSchedule,
    listForBot,
    getForBot,
    historyForBot,
    createForBot,
    editForBot,
    toggleForBot,
    deleteForBot,
    runNowForBot,
    migrateLegacyAutomations: (/** @type {any} */ opts = undefined) => migrateLegacyBotAutomationsToSchedule(runtime, opts),
    installHooks,
    dispose,
  };
}
