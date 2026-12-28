/**
 * Unified Task Deck backend projection, detail aggregator, and subagent worktree
 * CAS diff/merge/discard bridge for the Floating Right Task Deck and `BotTaskDetailModal`.
 */
import path from 'node:path';
import { createGitWorktreeManager } from 'dsh-shared/git-worktree';
import {
  DEFAULT_LOOK_AROUND_FOCUS_EN,
  DEFAULT_LOOK_AROUND_SUMMARY_EN,
  LOOK_AROUND_EVERY_LABELS,
  botLookAround,
  lookAroundSchedule,
} from '../../src/shared/index.js';
import { UNATTENDED_REFUSAL_TEXT } from '../call-origin.js';
import { assertBotLeaseActive } from './fencing-guard.js';
import { botMetaDir } from './fs-home.js';
import { createSchedulesBridge } from './schedules-bridge.js';
import {
  extractScheduleCadence,
  firstTrimmed,
  formatCronCadenceLabel,
  formatIntervalSeconds,
  formatScheduleCadenceLabel,
  isMigratedToDshSchedule,
  isTimeBasedAutomation,
  makeTaggedError,
  trimmedStr,
} from './schedules-timing.js';
import {
  createTaskDetailAndWorktreeBridge,
  resolveBotWorkspaceInfo,
} from './task-deck-worktree.js';

export { formatScheduleCadenceLabel };

const STANDING_PREFIX_SCHEDULE = 'schedule:';
const STANDING_PREFIX_LOOK_AROUND = 'look-around:';
const STANDING_PREFIX_AUTOMATION = 'automation:';

/** @param {unknown} text @param {number} [max] */
function previewPrompt(text, max = 140) {
  const collapsed = String(text ?? '').replace(/\s+/gu, ' ').trim();
  if (collapsed.length <= max) return collapsed;
  return `${collapsed.slice(0, Math.max(1, max - 1)).trimEnd()}…`;
}

/** @param {unknown} isoOrMs */
function toEpochMs(isoOrMs) {
  if (typeof isoOrMs === 'number' && Number.isFinite(isoOrMs)) return isoOrMs;
  if (typeof isoOrMs === 'string' && isoOrMs.trim()) {
    const parsed = Date.parse(isoOrMs);
    return Number.isFinite(parsed) ? parsed : null;
  }
  return null;
}

/** @param {any} lastDelivery */
function projectScheduleLastRun(lastDelivery) {
  if (!lastDelivery || typeof lastDelivery !== 'object') return null;
  return {
    at: toEpochMs(lastDelivery.deliveredAt),
    deliveredAt: lastDelivery.deliveredAt ?? null,
    scheduledAt: lastDelivery.scheduledAt ?? null,
    targetSessionId: lastDelivery.targetSessionId ?? null,
    messageId: lastDelivery.messageId ?? null,
    status: 'delivered',
  };
}

/** @param {string} botId @param {any} entry */
function projectScheduleCard(botId, entry) {
  const status = entry.status === 'paused' || entry.status === 'ended' ? entry.status : 'active';
  const targetSessionId = entry.target?.kind !== 'new' ? (entry.target?.sessionId ?? null) : null;
  const isOneShot = entry.kind === 'at' || entry.kind === 'after';
  return {
    id: `${STANDING_PREFIX_SCHEDULE}${entry.id}`,
    botId,
    kind: /** @type {const} */ ('schedule'),
    source: /** @type {const} */ ('dsh-schedule'),
    sourceId: String(entry.id),
    title: firstTrimmed(entry.title, 'Scheduled task'),
    cadenceLabel: formatScheduleCadenceLabel(entry),
    cadence: extractScheduleCadence(entry),
    enabled: status === 'active',
    status,
    runningNow: entry.executionActive === true,
    nextRunAt: status === 'active' ? toEpochMs(entry.scheduledAt) : null,
    scheduledAt: entry.scheduledAt ?? null,
    expectedUpdatedAt: entry.updatedAt ?? null,
    lastRun: projectScheduleLastRun(entry.lastDelivery),
    promptPreview: previewPrompt(entry.prompt),
    canRunNow: true,
    canToggle: status !== 'ended' || !isOneShot,
    canDelete: true,
    metadata: {
      ...(entry.metadata ?? {}),
      targetKind: entry.target?.kind ?? null,
      targetSessionId,
    },
  };
}

/** @param {any} cfg @param {any} laState */
function resolveLookAroundStatus(cfg, laState) {
  if (laState?.trippedReason) return 'tripped';
  if (!cfg.on) return 'paused';
  return laState?.armed ? 'active' : 'unarmed';
}

/** @param {any} laState */
function projectLookAroundLastRun(laState) {
  const runs = Array.isArray(laState?.runs) ? laState.runs : [];
  const last = runs.length > 0 ? runs[runs.length - 1] : null;
  if (!last) return null;
  return {
    at: last.at ?? null,
    runId: last.id ?? null,
    ok: Boolean(last.ok),
    status: last.ok ? 'completed' : 'failed',
    summary: String(last.summary ?? ''),
  };
}

/** @param {string} botId @param {any} laState */
function projectLookAroundCard(botId, laState) {
  const cfg = laState?.config ?? botLookAround(null);
  const everyLabels = /** @type {Record<string, string>} */ (LOOK_AROUND_EVERY_LABELS);
  const baseLabel = everyLabels[String(cfg.every)] ?? LOOK_AROUND_EVERY_LABELS['every-4h'];
  const nextRunAt = laState?.nextRunAt ?? null;
  const customFocus = trimmedStr(cfg.focus);
  const focusText = customFocus || DEFAULT_LOOK_AROUND_SUMMARY_EN;
  const openCount = Array.isArray(laState?.openSuggestions) ? laState.openSuggestions.length : 0;
  return {
    id: `${STANDING_PREFIX_LOOK_AROUND}${botId}`,
    botId,
    kind: /** @type {const} */ ('look-around'),
    source: /** @type {const} */ ('look-around'),
    sourceId: 'look-around',
    title: 'Look Around',
    cadenceLabel: cfg.weekdaysOnly ? `${baseLabel} (weekdays)` : baseLabel,
    cadence: { kind: 'look-around', every: cfg.every, weekdaysOnly: Boolean(cfg.weekdaysOnly), cron: lookAroundSchedule(cfg) },
    enabled: Boolean(cfg.on),
    status: resolveLookAroundStatus(cfg, laState),
    runningNow: Boolean(laState?.running),
    nextRunAt,
    scheduledAt: nextRunAt ? new Date(nextRunAt).toISOString() : null,
    expectedUpdatedAt: null,
    lastRun: projectLookAroundLastRun(laState),
    promptPreview: previewPrompt(focusText),
    canRunNow: true,
    canToggle: true,
    canDelete: false,
    metadata: {
      armed: Boolean(laState?.armed),
      consecutiveFailures: Number(laState?.consecutiveFailures ?? 0),
      trippedReason: laState?.trippedReason ?? null,
      openSuggestionsCount: openCount,
      hasCustomFocus: Boolean(customFocus),
      focus: customFocus,
    },
  };
}

/** @param {any} auto */
function classifyAutomationCardKind(auto) {
  const triggers = Array.isArray(auto?.triggers) ? auto.triggers : [];
  if (triggers.some((/** @type {any} */ t) => t?.kind === 'webhook')) return 'webhook';
  if (triggers.some((/** @type {any} */ t) => t?.kind === 'folder')) return 'folder-watch';
  return 'schedule';
}

/** @param {any} auto @param {'webhook' | 'folder-watch' | 'schedule'} kind */
function formatAutomationCadenceLabel(auto, kind) {
  const triggers = Array.isArray(auto?.triggers) ? auto.triggers : [];
  if (kind === 'webhook') {
    const wh = triggers.find((/** @type {any} */ t) => t?.kind === 'webhook');
    return wh?.webhookId ? `Webhook (${wh.webhookId})` : 'Webhook trigger';
  }
  if (kind === 'folder-watch') {
    const folder = triggers.find((/** @type {any} */ t) => t?.kind === 'folder');
    const rawPath = firstTrimmed(folder?.path, folder?.dir);
    return rawPath ? `Folder watch: ${path.basename(rawPath) || rawPath}` : 'Folder watch';
  }
  if (trimmedStr(auto.schedule)) return formatCronCadenceLabel(auto.schedule, trimmedStr(auto.timezone) || null);
  if (Number.isFinite(auto.intervalMinutes) && auto.intervalMinutes > 0) {
    return formatIntervalSeconds(Math.round(auto.intervalMinutes * 60));
  }
  if (auto.once?.by) return `Once at ${new Date(auto.once.by).toISOString().slice(0, 16).replace('T', ' ')} UTC`;
  return 'Scheduled';
}

/** @param {'webhook' | 'folder-watch' | 'schedule'} kind */
function defaultTitleForAutomationKind(kind) {
  if (kind === 'webhook') return 'Webhook trigger';
  if (kind === 'folder-watch') return 'Folder watch';
  return 'Scheduled task';
}

/** @param {string} botId @param {any} auto @param {Set<string>} activeAutoIds */
function projectAutomationCard(botId, auto, activeAutoIds) {
  const kind = classifyAutomationCardKind(auto);
  const enabled = Boolean(auto.enabled);
  const nextRunAt = kind === 'schedule' && enabled ? (auto.nextRunAt ?? null) : null;
  return {
    id: `${STANDING_PREFIX_AUTOMATION}${auto.id}`,
    botId,
    kind,
    source: /** @type {const} */ ('bot-automation'),
    sourceId: String(auto.id),
    title: firstTrimmed(auto.name, defaultTitleForAutomationKind(kind)),
    cadenceLabel: formatAutomationCadenceLabel(auto, kind),
    cadence: {
      kind,
      triggers: Array.isArray(auto.triggers) ? auto.triggers : [],
      ...(trimmedStr(auto.schedule) ? { expression: trimmedStr(auto.schedule) } : {}),
      ...(auto.timezone ? { timeZone: auto.timezone } : {}),
      ...(Number.isFinite(auto.intervalMinutes) ? { intervalMinutes: auto.intervalMinutes } : {}),
    },
    enabled,
    status: enabled ? 'active' : 'paused',
    runningNow: activeAutoIds.has(String(auto.id)),
    nextRunAt,
    scheduledAt: nextRunAt ? new Date(nextRunAt).toISOString() : null,
    expectedUpdatedAt: null,
    lastRun: auto.lastRunAt ? { at: auto.lastRunAt, status: auto.lastStatus ?? 'unknown', error: auto.lastError ?? null } : null,
    promptPreview: previewPrompt(auto.prompt),
    canRunNow: true,
    canToggle: true,
    canDelete: true,
    metadata: { triggers: Array.isArray(auto.triggers) ? auto.triggers : [], runsIn: auto.runsIn ?? 'chat' },
  };
}

/** @param {any} a @param {any} b */
function compareStandingCards(a, b) {
  const runDiff = Number(Boolean(b.runningNow)) - Number(Boolean(a.runningNow));
  if (runDiff !== 0) return runDiff;
  const enDiff = Number(Boolean(b.enabled)) - Number(Boolean(a.enabled));
  if (enDiff !== 0) return enDiff;
  const aNext = typeof a.nextRunAt === 'number' ? a.nextRunAt : Number.MAX_SAFE_INTEGER;
  const bNext = typeof b.nextRunAt === 'number' ? b.nextRunAt : Number.MAX_SAFE_INTEGER;
  if (aNext !== bNext) return aNext - bNext;
  return String(a.title ?? '').localeCompare(String(b.title ?? ''));
}

/** @param {string} kind */
function buildSafetyPolicyInfo(kind) {
  if (kind === 'look-around') {
    return {
      mode: 'read-only',
      approval: 'never',
      originKind: 'pulse',
      label: '只读巡视 · 无需审批提示',
      description: `${UNATTENDED_REFUSAL_TEXT} 定期巡视仅可只读查看现有上下文，并提交「下一步」建议。`,
    };
  }
  return {
    mode: 'read-only',
    approval: 'never',
    originKind: 'pulse',
    label: '自动巡检 · 仅只读操作',
    description: UNATTENDED_REFUSAL_TEXT,
  };
}

/** @param {string} botId @param {string} rawCardId */
function parseStandingCardId(botId, rawCardId) {
  const clean = trimmedStr(rawCardId);
  if (!clean) throw makeTaggedError('cardId is required');
  if (clean === 'look-around' || clean === `${STANDING_PREFIX_LOOK_AROUND}${botId}`) {
    return { kind: 'look-around', rawId: 'look-around' };
  }
  if (clean.startsWith(STANDING_PREFIX_LOOK_AROUND)) {
    throw makeTaggedError(`Look Around card does not belong to bot ${botId}`, 'not_found');
  }
  if (clean.startsWith(STANDING_PREFIX_SCHEDULE)) {
    return { kind: 'schedule', rawId: clean.slice(STANDING_PREFIX_SCHEDULE.length) };
  }
  if (clean.startsWith(STANDING_PREFIX_AUTOMATION)) {
    return { kind: 'automation', rawId: clean.slice(STANDING_PREFIX_AUTOMATION.length) };
  }
  return { kind: 'auto', rawId: clean };
}

/** @param {Record<string, any>} spec */
function shouldCreateAsEventAutomation(spec) {
  if (spec.kind === 'webhook' || spec.kind === 'folder-watch') return true;
  if (!Array.isArray(spec.triggers) || spec.triggers.length === 0) return false;
  const hasTime = Boolean(
    spec.timing || firstTrimmed(spec.schedule, spec.rrule, spec.cron) || spec.cron || spec.daily || spec.weekly || spec.once
    || spec.at !== undefined || spec.afterSeconds !== undefined || spec.after_seconds !== undefined
    || spec.everySeconds !== undefined || spec.every_seconds !== undefined || spec.intervalMinutes !== undefined,
  );
  return !hasTime;
}

/**
 * Create the unified Task Deck service attached to `runtime.taskDeckService`.
 * @param {any} runtime
 * @param {{ gitManager?: ReturnType<typeof createGitWorktreeManager> }} [options]
 */
export function createTaskDeckService(runtime, options = {}) {
  const gitManager = options.gitManager ?? runtime.gitManager ?? createGitWorktreeManager();
  const metaRoot = runtime?.dshHome ? botMetaDir(runtime.dshHome) : null;

  const getSchedulesBridge = () => {
    if (!runtime.schedulesBridge) runtime.schedulesBridge = createSchedulesBridge(runtime);
    return runtime.schedulesBridge;
  };

  /** @param {string} botId */
  function requireBot(botId) {
    const clean = trimmedStr(botId);
    const bot = clean ? runtime.botsStore?.getBot?.(clean) : null;
    if (!bot) throw makeTaggedError(`Bot not found: ${clean || botId}`, 'bot_not_found');
    return bot;
  }

  /** @param {string} botId */
  function collectActiveAutomationIds(botId) {
    const claims = runtime.workStore?.listAutomationClaims?.({ botId, limit: 50 }) ?? [];
    /** @type {Set<string>} */
    const active = new Set();
    for (const c of claims) {
      if (c && (c.status === 'claimed' || c.status === 'running') && c.automationId) active.add(String(c.automationId));
    }
    return active;
  }

  /** @param {string} botId */
  async function listStandingTasks(botId) {
    const bot = requireBot(botId);
    const scheduleEntries = await getSchedulesBridge().listForBot(bot.id);
    /** @type {Set<string>} */ const migratedLegacyIds = new Set();
    /** @type {any[]} */ const items = [];

    for (const entry of scheduleEntries) {
      items.push(projectScheduleCard(bot.id, entry));
      const legacyId = trimmedStr(entry?.metadata?.legacyAutomationId);
      if (legacyId) migratedLegacyIds.add(legacyId);
    }
    if (typeof runtime.lookAroundService?.getState === 'function') {
      items.push(projectLookAroundCard(bot.id, runtime.lookAroundService.getState(bot.id)));
    }
    const activeAutoIds = collectActiveAutomationIds(bot.id);
    for (const auto of runtime.workStore?.listAutomations?.({ botId: bot.id }) ?? []) {
      const kind = classifyAutomationCardKind(auto);
      if (kind === 'webhook' || kind === 'folder-watch') {
        items.push(projectAutomationCard(bot.id, auto, activeAutoIds));
      } else if (!isMigratedToDshSchedule(auto) && !migratedLegacyIds.has(String(auto.id)) && isTimeBasedAutomation(auto)) {
        items.push(projectAutomationCard(bot.id, auto, activeAutoIds));
      }
    }
    items.sort(compareStandingCards);
    return {
      botId: bot.id,
      items,
      counts: {
        total: items.length,
        active: items.filter((i) => i.enabled).length,
        running: items.filter((i) => i.runningNow).length,
        schedule: items.filter((i) => i.kind === 'schedule').length,
        lookAround: items.filter((i) => i.kind === 'look-around').length,
        event: items.filter((i) => i.kind === 'webhook' || i.kind === 'folder-watch').length,
      },
    };
  }

  /** @param {string} botId @param {string} cardId */
  async function resolveStandingTarget(botId, cardId) {
    const parsed = parseStandingCardId(botId, cardId);
    if (parsed.kind === 'look-around') return { kind: 'look-around', rawId: 'look-around' };
    const bridge = getSchedulesBridge();
    if (parsed.kind === 'schedule') {
      const entry = await bridge.getForBot(botId, parsed.rawId);
      if (!entry) throw makeTaggedError(`Standing task not found: ${cardId}`, 'not_found');
      return { kind: 'schedule', rawId: entry.id, entry };
    }
    if (parsed.kind === 'automation') {
      const auto = runtime.workStore?.getAutomation?.(parsed.rawId);
      if (!auto || auto.botId !== botId) throw makeTaggedError(`Standing task not found: ${cardId}`, 'not_found');
      return { kind: 'automation', rawId: auto.id, auto };
    }
    const scheduleHit = await bridge.getForBot(botId, parsed.rawId);
    if (scheduleHit) return { kind: 'schedule', rawId: scheduleHit.id, entry: scheduleHit };
    const autoHit = runtime.workStore?.getAutomation?.(parsed.rawId);
    if (autoHit && autoHit.botId === botId) return { kind: 'automation', rawId: autoHit.id, auto: autoHit };
    throw makeTaggedError(`Standing task not found: ${cardId}`, 'not_found');
  }

  /** @param {any} bot @param {any} entry */
  async function buildScheduleStandingDetail(bot, entry) {
    const card = projectScheduleCard(bot.id, entry);
    const historyPage = await getSchedulesBridge().historyForBot(bot.id, entry.id, { limit: 10 });
    const records = Array.isArray(historyPage?.records) ? historyPage.records : [];
    const targetSessionId = entry.lastDelivery?.targetSessionId ?? card.metadata.targetSessionId;
    const deliveredAtMs = toEpochMs(entry.lastDelivery?.deliveredAt);
    const matchedRunning = entry.executionActive === true && targetSessionId
      ? (runtime.workStore?.listExecutions?.({ botId: bot.id, activeOnly: true, limit: 20 }) ?? [])
        .filter((/** @type {any} */ ex) => ex.parentSessionId === targetSessionId && (!deliveredAtMs || ex.createdAt >= deliveredAtMs))
        .map((/** @type {any} */ ex) => ex.workerSessionId || ex.dispatchId)
      : [];
    return {
      ...card,
      card,
      prompt: String(entry.prompt ?? ''),
      workspace: resolveBotWorkspaceInfo(bot, runtime.ctx),
      safetyPolicy: buildSafetyPolicyInfo('schedule'),
      liveExecution: { active: entry.executionActive === true, targetSessionId, startedAt: deliveredAtMs, matchedRunningSessionIds: matchedRunning },
      history: records.map((/** @type {any} */ r) => ({
        scheduledAt: r.scheduledAt ?? null,
        deliveredAt: r.deliveredAt ?? null,
        at: toEpochMs(r.deliveredAt ?? r.scheduledAt),
        targetSessionId: r.targetSessionId ?? null,
        messageId: r.messageId ?? null,
        prompt: r.prompt ?? entry.prompt ?? '',
        status: 'delivered',
      })),
      historyMeta: {
        earlierRecordsUnavailable: Boolean(historyPage?.earlierRecordsUnavailable),
        earlierRecordsPruned: Boolean(historyPage?.earlierRecordsPruned),
        nextBefore: historyPage?.nextBefore ?? null,
      },
    };
  }

  /** @param {any} bot */
  function buildLookAroundStandingDetail(bot) {
    if (!runtime.lookAroundService) throw makeTaggedError('Look Around service is unavailable', 'not_found');
    const la = runtime.lookAroundService.getState(bot.id);
    const card = projectLookAroundCard(bot.id, la);
    const focus = firstTrimmed(la.config?.focus, DEFAULT_LOOK_AROUND_FOCUS_EN);
    const runs = (Array.isArray(la.runs) ? la.runs : []).slice(-10).reverse();
    return {
      ...card,
      card,
      prompt: `Read-only Look Around sweep (${card.cadenceLabel}).\nFocus: ${focus}`,
      workspace: resolveBotWorkspaceInfo(bot, runtime.ctx),
      safetyPolicy: buildSafetyPolicyInfo('look-around'),
      liveExecution: { active: Boolean(la.running), targetSessionId: null, startedAt: null, matchedRunningSessionIds: [] },
      lookAround: {
        config: la.config,
        armed: la.armed,
        consecutiveFailures: la.consecutiveFailures,
        trippedReason: la.trippedReason,
        openSuggestions: la.openSuggestions ?? [],
      },
      history: runs.map((/** @type {any} */ r) => ({
        runId: r.id ?? null,
        at: r.at ?? null,
        ok: Boolean(r.ok),
        status: r.ok ? 'completed' : 'failed',
        summary: String(r.summary ?? ''),
      })),
    };
  }

  /** @param {any} bot @param {any} auto */
  function buildAutomationStandingDetail(bot, auto) {
    const card = projectAutomationCard(bot.id, auto, collectActiveAutomationIds(bot.id));
    const claims = runtime.workStore?.listAutomationClaims?.({ automationId: auto.id, limit: 10 }) ?? [];
    const activeClaim = claims.find((/** @type {any} */ c) => c.status === 'running');
    return {
      ...card,
      card,
      prompt: String(auto.prompt ?? ''),
      workspace: resolveBotWorkspaceInfo(bot, runtime.ctx),
      safetyPolicy: buildSafetyPolicyInfo(card.kind),
      liveExecution: {
        active: card.runningNow,
        targetSessionId: activeClaim?.sessionId ?? null,
        startedAt: activeClaim?.claimedAt ?? null,
        matchedRunningSessionIds: [],
      },
      history: claims.map((/** @type {any} */ c) => ({
        claimId: c.claimId,
        runId: c.runId ?? null,
        triggerKind: c.triggerKind,
        status: c.status,
        slotAt: c.slotAt ?? null,
        at: c.claimedAt ?? c.slotAt ?? null,
        finishedAt: c.finishedAt ?? null,
        sessionId: c.sessionId ?? null,
        error: c.error ?? null,
        coalescedCount: c.coalescedCount ?? 1,
      })),
    };
  }

  /** @param {string} botId @param {string} cardId */
  async function getStandingTaskDetail(botId, cardId) {
    const bot = requireBot(botId);
    const target = await resolveStandingTarget(bot.id, cardId);
    if (target.kind === 'look-around') return buildLookAroundStandingDetail(bot);
    if (target.kind === 'schedule') return buildScheduleStandingDetail(bot, target.entry);
    return buildAutomationStandingDetail(bot, target.auto);
  }

  /** @param {string} botId @param {string} cardId @param {boolean} enabled @param {string | null} [expectedUpdatedAt] */
  async function toggleStandingTask(botId, cardId, enabled, expectedUpdatedAt = undefined) {
    const bot = requireBot(botId);
    if (runtime.db) assertBotLeaseActive(runtime.db, bot.id);
    const target = await resolveStandingTarget(bot.id, cardId);
    if (target.kind === 'look-around') {
      const lookAround = runtime.lookAroundService.setConfig(bot.id, { on: Boolean(enabled) });
      return { ok: true, card: projectLookAroundCard(bot.id, runtime.lookAroundService.getState(bot.id)), lookAround };
    }
    if (target.kind === 'schedule') {
      const schedule = await getSchedulesBridge().toggleForBot(bot.id, target.rawId, Boolean(enabled), expectedUpdatedAt);
      return { ok: true, card: projectScheduleCard(bot.id, schedule), schedule };
    }
    const automation = runtime.automationsService.update(target.rawId, { enabled: Boolean(enabled) });
    return { ok: true, card: projectAutomationCard(bot.id, automation, collectActiveAutomationIds(bot.id)), automation };
  }

  /** @param {string} botId @param {string} cardId @param {{ background?: boolean }} [opts] */
  async function runStandingTaskNow(botId, cardId, opts = {}) {
    const bot = requireBot(botId);
    if (runtime.db) assertBotLeaseActive(runtime.db, bot.id);
    const target = await resolveStandingTarget(bot.id, cardId);
    if (target.kind === 'look-around') {
      const result = await runtime.lookAroundService.lookNow(bot.id, Date.now(), { background: opts.background === true });
      return { ok: result?.ok !== false, admitted: !result?.skipped, card: projectLookAroundCard(bot.id, runtime.lookAroundService.getState(bot.id)), result };
    }
    if (target.kind === 'schedule') {
      const result = await getSchedulesBridge().runNowForBot(bot.id, target.rawId);
      const admitted = result?.code !== 'schedule_execution_pending';
      const fresh = admitted ? result : ((await getSchedulesBridge().getForBot(bot.id, target.rawId)) ?? target.entry);
      return { ok: true, admitted, card: projectScheduleCard(bot.id, fresh), result };
    }
    const result = await runtime.automationsService.runNow(target.rawId, { triggerKind: 'manual', background: opts.background === true });
    const latestAuto = runtime.workStore?.getAutomation?.(target.rawId) ?? target.auto;
    return {
      ok: result?.ok !== false,
      admitted: !result?.alreadyRunning && !result?.skipped,
      card: projectAutomationCard(bot.id, latestAuto, collectActiveAutomationIds(bot.id)),
      result,
    };
  }

  /** @param {string} botId @param {Record<string, any>} spec */
  async function createStandingTask(botId, spec = {}) {
    const bot = requireBot(botId);
    if (runtime.db) assertBotLeaseActive(runtime.db, bot.id, spec?.leaseEpoch);
    const s = spec && typeof spec === 'object' ? spec : {};
    const bridge = getSchedulesBridge();
    if (!shouldCreateAsEventAutomation(s) && bridge.isAvailable()) {
      const schedule = await bridge.createForBot(bot.id, s);
      return { ok: true, card: projectScheduleCard(bot.id, schedule), schedule };
    }
    const automation = runtime.automationsService.create({ ...s, botId: bot.id });
    return { ok: true, card: projectAutomationCard(bot.id, automation, collectActiveAutomationIds(bot.id)), automation };
  }

  /** @param {string} botId @param {string} cardId @param {string | null} [expectedUpdatedAt] */
  async function deleteStandingTask(botId, cardId, expectedUpdatedAt = undefined) {
    const bot = requireBot(botId);
    if (runtime.db) assertBotLeaseActive(runtime.db, bot.id);
    const target = await resolveStandingTarget(bot.id, cardId);
    if (target.kind === 'look-around') {
      throw makeTaggedError('Built-in Look Around cannot be deleted; disable it instead.', 'invalid_argument');
    }
    if (target.kind === 'schedule') {
      const res = await getSchedulesBridge().deleteForBot(bot.id, target.rawId, expectedUpdatedAt);
      return { ok: true, deleted: Boolean(res?.deleted), id: cardId };
    }
    const res = runtime.automationsService.delete(target.rawId);
    return { ok: true, deleted: Boolean(res?.deleted), id: cardId };
  }

  const worktreeBridge = createTaskDetailAndWorktreeBridge(runtime, { gitManager, metaRoot, requireBot });

  return {
    listStandingTasks,
    getStandingTaskDetail,
    toggleStandingTask,
    runStandingTaskNow,
    createStandingTask,
    deleteStandingTask,
    ...worktreeBridge,
  };
}

/**
 * Attach `schedulesBridge` and `taskDeckService` onto `runtime` and wire
 * `schedule/before-deliver` + `schedule/changed` hooks with a single disposer.
 * Kept out of `runtime.js` to respect its 800-line ESLint ceiling.
 * @param {any} runtime
 * @param {Record<string, any>} [options]
 */
export function installSchedulesAndTaskDeck(runtime, options = {}) {
  const schedulesBridge = createSchedulesBridge(runtime);
  runtime.schedulesBridge = schedulesBridge;
  runtime.taskDeckService = createTaskDeckService(runtime, options);
  const dispose = schedulesBridge.installHooks();
  return {
    schedulesBridge,
    taskDeckService: runtime.taskDeckService,
    migrateLegacy: () => schedulesBridge.migrateLegacyAutomations(),
    dispose,
  };
}
