/**
 * Bot-scoped schedule tools (`schedule_create`, `schedule_list`, `schedule_view`,
 * `schedule_edit`) for Wisle Bots (`dsh-bot`) backed by `runtime.schedulesBridge`.
 *
 * Replaces raw host-wide `@deepseek-ai/dsh-tool-schedule` on `dsh-bot` so:
 * - `schedule_create` auto-stamps `metadata: { botId, kind: 'bot-automation' }`,
 *   ensuring Task Deck visibility and `schedule/before-deliver` governance gates.
 * - `schedule_list`, `schedule_view`, and `schedule_edit` stay strictly scoped
 *   to `caller.bot.id` without leaking personal or cross-bot schedules.
 * - Non-owner IM, tainted-session, unattended pulse, and delegated subagent
 *   restrictions are enforced fail-closed inside every tool entrypoint.
 */
import path from 'node:path';
import {
  UNATTENDED_REFUSAL_TEXT,
  isUnattendedPulseTurn,
} from '../call-origin.js';
import { BOT_PRESET_ID } from '../preset.js';
import { checkSensitiveTurnRefusal } from './bot-tools-workspaces.js';
import { botsRootDir } from './fs-home.js';
import { createSchedulesBridge } from './schedules-bridge.js';
import {
  MAX_SCHEDULE_TITLE_LEN,
  firstTrimmed,
  normalizeTimingForDshSchedule,
  trimmedStr,
} from './schedules-timing.js';

const TARGET_CHOICES = Object.freeze(['this_session', 'new_once', 'new']);
const EDIT_PATCH_KEYS = Object.freeze([
  'title', 'prompt', 'rrule', 'target', 'active',
  'timing', 'cron', 'schedule', 'timezone', 'timeZone',
  'everySeconds', 'every_seconds', 'afterSeconds', 'after_seconds',
  'intervalMinutes', 'at', 'daily', 'weekly', 'once',
]);
const TIMING_INPUT_KEYS = Object.freeze([
  'timing', 'rrule', 'cron', 'schedule',
  'everySeconds', 'every_seconds', 'afterSeconds', 'after_seconds',
  'intervalMinutes', 'at', 'daily', 'weekly', 'once',
]);

/** @param {string} detail */
const okOut = (detail) => ({ ok: true, detail });
/** @param {string} detail */
const errOut = (detail) => ({ ok: false, detail });

/** @param {string} code @param {string} message @param {Record<string, any>} [extra] */
function codedErr(code, message, extra = {}) {
  return errOut(JSON.stringify({ ok: false, code, message, ...extra }));
}

/** @param {any} caller @param {any} exec */
function isDelegatedSubagentCaller(caller, exec) {
  if (caller?.kind === 'worker' || caller?.chat?.kind === 'worker' || caller?.chat?.origin === 'work') {
    return true;
  }
  const header = exec?.agent?.session?.header ?? exec?.session?.header ?? null;
  if (!header || typeof header !== 'object') return false;
  return header.origin === 'subagent'
    || Boolean(firstTrimmed(header.parentSession, header.parentSessionId));
}

/** @param {any} args @param {string} botId */
function checkCrossBotArgScope(args, botId) {
  const input = args && typeof args === 'object' ? args : {};
  const explicitBotId = firstTrimmed(input.botId, input.metadata?.botId);
  if (explicitBotId && explicitBotId !== botId) {
    return codedErr(
      'BOT_SCHEDULE_SCOPE_BLOCKED',
      `Scheduled task tools cannot access another bot (${explicitBotId}).`,
    );
  }
  return null;
}

/** @param {any} runtime */
function resolveSchedulesBridge(runtime) {
  if (runtime?.schedulesBridge) return runtime.schedulesBridge;
  if (!runtime?.ctx) return null;
  const bridge = createSchedulesBridge(runtime);
  return bridge.isAvailable() ? bridge : null;
}

/** @param {any} runtime @param {any} bot */
function resolveBotHomeDir(runtime, bot) {
  if (!runtime?.dshHome || !bot?.folder) return undefined;
  return path.join(botsRootDir(runtime.dshHome), bot.folder);
}

/** @param {any} runtime @param {any} caller @param {string} rawTarget */
function buildTargetSpec(runtime, caller, rawTarget) {
  const target = trimmedStr(rawTarget) || 'this_session';
  if (!TARGET_CHOICES.includes(/** @type {any} */ (target))) {
    throw Object.assign(
      new Error(`Invalid target "${target}". Expected one of: ${TARGET_CHOICES.join(', ')}.`),
      { code: 'invalid_rule' },
    );
  }
  const botHome = resolveBotHomeDir(runtime, caller.bot);
  const create = { ...(botHome ? { cwd: botHome } : {}), agentPreset: BOT_PRESET_ID };
  if (target === 'new') {
    return { target: { kind: 'new', create }, runsIn: 'new' };
  }
  if (target === 'new_once') {
    return { target: { kind: 'new_once', create }, runsIn: 'chat' };
  }
  const homeId = trimmedStr(caller.bot?.chatSessionId);
  const sessionId = homeId || trimmedStr(caller.sessionId);
  return {
    target: sessionId ? { kind: 'session', sessionId } : { kind: 'new_once', create },
    runsIn: 'chat',
  };
}

/** @param {any} entry */
function projectToolSchedule(entry) {
  if (!entry || typeof entry !== 'object') return entry;
  const out = { ...entry };
  delete out.involvedSessionIds;
  delete out.executionActive;
  delete out.deliveryFloorEndsAt;
  return out;
}

/** @param {unknown} err @param {string} [id] */
function formatBridgeError(err, id = '') {
  const e = /** @type {any} */ (err);
  const rawCode = trimmedStr(e?.code);
  const code = rawCode === 'not_found' ? 'schedule_not_found' : (rawCode || 'internal_error');
  const message = e instanceof Error ? e.message : String(err ?? 'The schedule operation failed.');
  return codedErr(code, message, id ? { id } : {});
}

/** @param {any} args */
function hasTimingFields(args) {
  if (!args || typeof args !== 'object') return false;
  return TIMING_INPUT_KEYS.some((key) => args[key] !== undefined && args[key] !== null && args[key] !== '');
}

/**
 * Common fail-closed gate for all 4 bot-scoped schedule tools.
 * @param {() => any} getRuntime
 * @param {(runtime: any, exec: any) => any} resolveCallerBot
 * @param {any} args
 * @param {any} exec
 * @param {{ isWrite: boolean }} opts
 */
function prepareScheduleCall(getRuntime, resolveCallerBot, args, exec, { isWrite }) {
  const sensitiveRefusal = checkSensitiveTurnRefusal(exec);
  if (sensitiveRefusal) return { ok: /** @type {const} */ (false), out: sensitiveRefusal };
  if (isWrite && isUnattendedPulseTurn(exec)) {
    return { ok: /** @type {const} */ (false), out: codedErr('BOT_PULSE_BLOCKED', UNATTENDED_REFUSAL_TEXT) };
  }
  const runtime = getRuntime();
  if (!runtime) return { ok: /** @type {const} */ (false), out: codedErr('internal_error', 'Bots runtime unavailable.') };
  const caller = resolveCallerBot(runtime, exec);
  if (!caller?.bot) return { ok: /** @type {const} */ (false), out: codedErr('internal_error', 'Caller bot context unavailable.') };
  if (isDelegatedSubagentCaller(caller, exec)) {
    return { ok: /** @type {const} */ (false), out: codedErr('subagent_session', 'A delegated subagent cannot use scheduled tasks.') };
  }
  const scopeErr = checkCrossBotArgScope(args, caller.bot.id);
  if (scopeErr) return { ok: /** @type {const} */ (false), out: scopeErr };
  const bridge = resolveSchedulesBridge(runtime);
  if (!bridge || !bridge.isAvailable()) {
    return { ok: /** @type {const} */ (false), out: codedErr('schedule_service_unavailable', 'Harness schedule service is unavailable.') };
  }
  return { ok: /** @type {const} */ (true), runtime, caller, bridge };
}

/** @param {any} runtime @param {any} caller @param {any} bridge @param {any} args */
async function executeScheduleCreate(runtime, caller, bridge, args) {
  const input = args && typeof args === 'object' ? args : {};
  const title = trimmedStr(input.title).slice(0, MAX_SCHEDULE_TITLE_LEN);
  if (!title) return codedErr('invalid_rule', 'title is required.');
  const prompt = trimmedStr(input.prompt);
  if (!prompt) return codedErr('invalid_prompt', 'prompt is required.');
  try {
    const targetInfo = buildTargetSpec(runtime, caller, input.target);
    const created = await bridge.createForBot(caller.bot.id, {
      ...input,
      title,
      prompt,
      target: targetInfo.target,
      runsIn: targetInfo.runsIn,
      metadata: {
        ...(input.metadata && typeof input.metadata === 'object' && !Array.isArray(input.metadata) ? input.metadata : {}),
        botId: caller.bot.id,
      },
    });
    return okOut(JSON.stringify(projectToolSchedule(created)));
  } catch (err) {
    return formatBridgeError(err);
  }
}

/** @param {any} caller @param {any} bridge @param {any} args */
async function executeScheduleList(caller, bridge, args) {
  const input = args && typeof args === 'object' ? args : {};
  const rawLimit = input.limit === undefined ? 50 : Number(input.limit);
  const rawOffset = input.offset === undefined ? 0 : Number(input.offset);
  if (!Number.isInteger(rawLimit) || rawLimit < 1 || rawLimit > 500) {
    return codedErr('invalid_rule', 'limit must be an integer between 1 and 500.');
  }
  if (!Number.isInteger(rawOffset) || rawOffset < 0) {
    return codedErr('invalid_rule', 'offset must be a non-negative integer.');
  }
  try {
    const all = await bridge.listForBot(caller.bot.id, {
      ...(input.active !== undefined ? { active: Boolean(input.active) } : {}),
    });
    const slice = all.slice(rawOffset, rawOffset + rawLimit).map(projectToolSchedule);
    return okOut(JSON.stringify({
      items: slice,
      shown: slice.length,
      total: all.length,
      limit: rawLimit,
      offset: rawOffset,
    }));
  } catch (err) {
    return formatBridgeError(err);
  }
}

/** @param {any} caller @param {any} bridge @param {any} args */
async function executeScheduleView(caller, bridge, args) {
  const id = trimmedStr(args?.id);
  if (!id) return codedErr('invalid_selector', 'id is required.');
  try {
    const entry = await bridge.getForBot(caller.bot.id, id);
    if (!entry) return codedErr('schedule_not_found', `Schedule not found: ${id}`, { id });
    return okOut(JSON.stringify(projectToolSchedule(entry)));
  } catch (err) {
    return formatBridgeError(err, id);
  }
}

/** @param {any} runtime @param {any} caller @param {any} owned @param {Record<string, any>} input */
function buildScheduleUpdatePatch(runtime, caller, owned, input) {
  /** @type {Record<string, any>} */
  const patch = {};
  if (input.title !== undefined) patch.title = trimmedStr(input.title).slice(0, MAX_SCHEDULE_TITLE_LEN);
  if (input.prompt !== undefined) patch.prompt = trimmedStr(input.prompt);
  if (hasTimingFields(input)) patch.timing = normalizeTimingForDshSchedule(input);
  if (input.target !== undefined) {
    const targetInfo = buildTargetSpec(runtime, caller, input.target);
    patch.target = targetInfo.target;
    const nextMeta = { ...(owned?.metadata ?? {}) };
    if (targetInfo.runsIn === 'new') nextMeta.runsIn = 'new';
    else delete nextMeta.runsIn;
    patch.metadata = nextMeta;
  }
  if (input.active !== undefined) patch.active = Boolean(input.active);
  return patch;
}

/** @param {any} runtime @param {any} caller @param {any} bridge @param {any} args */
async function executeScheduleEdit(runtime, caller, bridge, args) {
  const input = args && typeof args === 'object' ? args : {};
  const id = trimmedStr(input.id);
  if (!id) return codedErr('invalid_selector', 'id is required.');
  const action = trimmedStr(input.action);
  const expectedUpdatedAt = input.expectedUpdatedAt !== undefined ? String(input.expectedUpdatedAt) : undefined;
  try {
    if (action === 'delete') {
      if (EDIT_PATCH_KEYS.some((field) => input[field] !== undefined)) {
        return codedErr('invalid_selector', 'delete accepts only id, action, and expectedUpdatedAt.', { id });
      }
      const deleted = await bridge.deleteForBot(caller.bot.id, id, expectedUpdatedAt);
      return okOut(JSON.stringify(deleted));
    }
    if (action !== 'update') {
      return codedErr('invalid_selector', 'action must be "update" or "delete".', { id });
    }
    const owned = await bridge.getForBot(caller.bot.id, id);
    if (!owned) return codedErr('schedule_not_found', `Schedule not found: ${id}`, { id });
    const patch = buildScheduleUpdatePatch(runtime, caller, owned, input);
    if (Object.keys(patch).length === 0) {
      return codedErr('invalid_selector', 'update requires at least one of title, prompt, rrule, target, or active.', { id });
    }
    const updated = await bridge.editForBot(caller.bot.id, id, patch, expectedUpdatedAt);
    return okOut(JSON.stringify(projectToolSchedule(updated)));
  } catch (err) {
    return formatBridgeError(err, id);
  }
}

/**
 * Build bot-scoped `schedule_create`, `schedule_list`, `schedule_view`, and `schedule_edit`
 * tool definitions backed by `runtime.schedulesBridge`.
 * @param {() => any} getRuntime
 * @param {{ resolveCallerBot: (runtime: any, exec: any) => any, makeTool: Function }} deps
 */
export function buildBotScheduleTools(getRuntime, { resolveCallerBot, makeTool }) {
  return [
    makeTool(
      'schedule_create',
      'Create a bot-scoped scheduled task backed by Harness schedules (auto-tagged with this botId so it appears in Task Deck and obeys pause/budget/lease gates). Only create scheduled tasks at the user\'s explicit request.',
      {
        title: { type: 'string', required: true, description: `Task name (max ${MAX_SCHEDULE_TITLE_LEN} chars).` },
        prompt: { type: 'string', required: true, description: 'Instruction delivered at each occurrence.' },
        rrule: { type: 'string', description: 'RFC 5545 DTSTART + RRULE string (e.g. "DTSTART;TZID=UTC:20260901T080000\\nRRULE:FREQ=DAILY").' },
        target: { type: 'string', description: 'this_session | new_once | new (defaults to this_session).' },
        cron: { type: 'string', description: 'Optional 5-field cron expression when rrule is omitted.' },
        timezone: { type: 'string', description: 'Optional IANA timezone (e.g. Asia/Shanghai).' },
        everySeconds: { type: 'integer', description: 'Optional recurring interval in seconds (>= 60).' },
        afterSeconds: { type: 'integer', description: 'Optional one-shot delay in seconds.' },
        at: { type: 'string', description: 'Optional one-shot ISO timestamp.' },
        workspaceId: { type: 'string', description: 'Optional workspace id metadata.' },
      },
      async (/** @type {any} */ args, /** @type {any} */ exec) => {
        const prep = prepareScheduleCall(getRuntime, resolveCallerBot, args, exec, { isWrite: true });
        if (!prep.ok) return prep.out;
        return executeScheduleCreate(prep.runtime, prep.caller, prep.bridge, args);
      },
    ),

    makeTool(
      'schedule_list',
      'List scheduled tasks belonging strictly to this bot (never exposes personal or other bots\' schedules).',
      {
        active: { type: 'boolean', description: 'true for active tasks only; false for paused/ended only; omitted for all.' },
        limit: { type: 'integer', description: 'Page size (1..500, default 50).' },
        offset: { type: 'integer', description: 'Offset into task list (default 0).' },
      },
      async (/** @type {any} */ args, /** @type {any} */ exec) => {
        const prep = prepareScheduleCall(getRuntime, resolveCallerBot, args, exec, { isWrite: false });
        if (!prep.ok) return prep.out;
        return executeScheduleList(prep.caller, prep.bridge, args);
      },
    ),

    makeTool(
      'schedule_view',
      'View one scheduled task belonging to this bot by id.',
      {
        id: { type: 'string', required: true, description: 'Task id.' },
      },
      async (/** @type {any} */ args, /** @type {any} */ exec) => {
        const prep = prepareScheduleCall(getRuntime, resolveCallerBot, args, exec, { isWrite: false });
        if (!prep.ok) return prep.out;
        return executeScheduleView(prep.caller, prep.bridge, args);
      },
    ),

    makeTool(
      'schedule_edit',
      'Update, pause, resume, or delete one scheduled task belonging to this bot by id. Only modify scheduled tasks at the user\'s explicit request.',
      {
        id: { type: 'string', required: true, description: 'Task id.' },
        action: { type: 'string', required: true, description: 'update | delete.' },
        title: { type: 'string', description: `Updated task name (max ${MAX_SCHEDULE_TITLE_LEN} chars).` },
        prompt: { type: 'string', description: 'Updated instruction delivered at each occurrence.' },
        rrule: { type: 'string', description: 'Updated RFC 5545 DTSTART + RRULE string.' },
        target: { type: 'string', description: 'Updated destination: this_session | new_once | new.' },
        active: { type: 'boolean', description: 'false pauses the task; true resumes it.' },
        expectedUpdatedAt: { type: 'string', description: 'Optimistic concurrency token from the latest result.' },
        cron: { type: 'string', description: 'Optional updated cron expression.' },
        timezone: { type: 'string', description: 'Optional IANA timezone.' },
        everySeconds: { type: 'integer', description: 'Optional updated interval in seconds.' },
      },
      async (/** @type {any} */ args, /** @type {any} */ exec) => {
        const prep = prepareScheduleCall(getRuntime, resolveCallerBot, args, exec, { isWrite: true });
        if (!prep.ok) return prep.out;
        return executeScheduleEdit(prep.runtime, prep.caller, prep.bridge, args);
      },
    ),
  ];
}
