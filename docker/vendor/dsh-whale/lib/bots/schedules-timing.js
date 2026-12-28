/**
 * Pure schedule timing conversion, cadence label formatting, and migration
 * predicates shared by `schedules-bridge.js` and `task-deck-service.js`.
 */

import {
  formatLocalizedCronCadence,
  formatLocalizedIntervalSeconds,
} from '../../src/shared/standing-labels.js';

export const MAX_SCHEDULE_TITLE_LEN = 120;
export const MIN_EVERY_SECONDS = 60;

const WEEKDAY_NAMES = Object.freeze(['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun']);
const WEEKDAY_NAMES_ZH = Object.freeze(['周日', '周一', '周二', '周三', '周四', '周五', '周六', '周日']);

/** @type {Readonly<Record<string, string>>} */
const CRON_MACRO_MAP = Object.freeze({
  '@yearly': '0 0 1 1 *',
  '@annually': '0 0 1 1 *',
  '@monthly': '0 0 1 * *',
  '@weekly': '0 0 * * 0',
  '@daily': '0 0 * * *',
  '@midnight': '0 0 * * *',
  '@hourly': '0 * * * *',
});

/** @param {unknown} value */
export function trimmedStr(value) {
  return typeof value === 'string' && value.trim() ? value.trim() : '';
}

/** @param {...unknown} values */
export function firstTrimmed(...values) {
  for (const val of values) {
    if (typeof val === 'string' && val.trim()) return val.trim();
  }
  return '';
}

/** @param {string} message @param {string} [code] @param {any} [data] */
export function makeTaggedError(message, code = 'invalid_argument', data = undefined) {
  return Object.assign(new Error(message), { code, ...(data !== undefined ? { data } : {}) });
}

/**
 * Return true when a legacy `bot_automations` row has already been migrated
 * to Harness `@deepseek-ai/dsh-schedule`.
 * @param {any} auto
 */
export function isMigratedToDshSchedule(auto) {
  if (!auto || typeof auto !== 'object') return false;
  return auto.migratedToDshSchedule === true || Boolean(trimmedStr(auto.migratedToScheduleId));
}

/**
 * Return true when a legacy `bot_automations` row carries time-based scheduling
 * (`schedule`/`rrule`, `intervalMinutes`, or `once.by`).
 * Pure webhook/folder-watch rows return false and stay in thin event adapters.
 * @param {any} auto
 */
export function isTimeBasedAutomation(auto) {
  if (!auto || typeof auto !== 'object') return false;
  if (firstTrimmed(auto.schedule, auto.rrule)) return true;
  if (typeof auto.intervalMinutes === 'number' && Number.isFinite(auto.intervalMinutes) && auto.intervalMinutes > 0) {
    return true;
  }
  return Boolean(auto.once && Number.isFinite(Number(auto.once.by)));
}

/** @param {unknown} rawTz */
export function resolveIanaTimeZone(rawTz) {
  const explicit = trimmedStr(rawTz);
  if (explicit) return explicit;
  try {
    const local = Intl.DateTimeFormat().resolvedOptions().timeZone;
    if (local && typeof local === 'string') return local;
  } catch {
    // Fall back to UTC when runtime locale cannot provide a zone name.
  }
  return 'UTC';
}

/** @param {string} rawTime */
function normalizeClockTime(rawTime) {
  const clean = trimmedStr(rawTime);
  return /^(?:[01]\d|2[0-3]):[0-5]\d$/u.test(clean) ? `${clean}:00` : clean;
}

/** @param {number} n */
function pad2(n) {
  return String(Math.trunc(n)).padStart(2, '0');
}

/** @param {number} anchorMs @param {string} timeZone */
function formatRRuleDtStart(anchorMs, timeZone) {
  const d = new Date(Number.isFinite(anchorMs) ? anchorMs : Date.now());
  if (!timeZone || timeZone.toUpperCase() === 'UTC') {
    const y = String(d.getUTCFullYear()).padStart(4, '0');
    const datePart = `${y}${pad2(d.getUTCMonth() + 1)}${pad2(d.getUTCDate())}`;
    const timePart = `${pad2(d.getUTCHours())}${pad2(d.getUTCMinutes())}${pad2(d.getUTCSeconds())}`;
    return `DTSTART:${datePart}T${timePart}Z`;
  }
  const fmt = new Intl.DateTimeFormat('en-US', {
    timeZone,
    year: 'numeric',
    month: '2-digit',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    hourCycle: 'h23',
  });
  /** @type {Record<string, string>} */
  const parts = {};
  for (const p of fmt.formatToParts(d)) {
    if (p.type !== 'literal') parts[p.type] = p.value;
  }
  const hour = parts.hour === '24' ? '00' : (parts.hour || '00');
  return `DTSTART;TZID=${timeZone}:${parts.year}${parts.month}${parts.day}T${hour}${parts.minute}${parts.second}`;
}

/** @param {string} rawExpr @param {string} timeZone @param {number} anchorMs */
function normalizeRRuleForDshSchedule(rawExpr, timeZone, anchorMs) {
  const lines = rawExpr.split(/\r?\n/u).map((l) => l.trim()).filter(Boolean);
  if (lines.length >= 2 && lines.some((l) => /^DTSTART(?:[:;])/iu.test(l))) {
    return lines.join('\n');
  }
  const body = lines.join(';').replace(/^RRULE:/iu, '').trim();
  return `${formatRRuleDtStart(anchorMs, timeZone)}\nRRULE:${body}`;
}

/** @param {unknown} rawAt */
function normalizeAtValue(rawAt) {
  if (typeof rawAt === 'number' && Number.isFinite(rawAt)) {
    return new Date(rawAt).toISOString();
  }
  return rawAt;
}

/** @param {any} spec @param {string} fallbackTz */
function normalizeDailySelector(spec, fallbackTz) {
  const d = spec && typeof spec === 'object' ? spec : {};
  return {
    kind: 'daily',
    daily: {
      time: normalizeClockTime(d.time),
      time_zone: resolveIanaTimeZone(firstTrimmed(d.time_zone, d.timeZone, fallbackTz)),
    },
  };
}

/** @param {any} spec @param {string} fallbackTz */
function normalizeWeeklySelector(spec, fallbackTz) {
  const w = spec && typeof spec === 'object' ? spec : {};
  return {
    kind: 'weekly',
    weekly: {
      time: normalizeClockTime(w.time),
      time_zone: resolveIanaTimeZone(firstTrimmed(w.time_zone, w.timeZone, fallbackTz)),
      weekdays: Array.isArray(w.weekdays) ? w.weekdays : [],
    },
  };
}

/** @param {any} spec @param {string} fallbackTz */
function normalizeCronSelector(spec, fallbackTz) {
  const c = typeof spec === 'string' ? { expression: spec } : (spec && typeof spec === 'object' ? spec : {});
  const raw = trimmedStr(c.expression);
  const expr = CRON_MACRO_MAP[raw.toLowerCase()] ?? raw;
  return {
    kind: 'cron',
    cron: {
      expression: expr,
      time_zone: resolveIanaTimeZone(firstTrimmed(c.time_zone, c.timeZone, fallbackTz)),
    },
  };
}

/** @param {Record<string, any>} timing @param {string} fallbackTz @param {number} now */
function normalizeExplicitScheduleTiming(timing, fallbackTz, now) {
  const kind = trimmedStr(timing.kind);
  switch (kind) {
    case 'after':
      return { kind: 'after', after_seconds: Math.max(1, Math.trunc(Number(timing.after_seconds ?? timing.afterSeconds))) };
    case 'at':
      return { kind: 'at', at: normalizeAtValue(timing.at) };
    case 'every':
      return { kind: 'every', every_seconds: Math.max(MIN_EVERY_SECONDS, Math.trunc(Number(timing.every_seconds ?? timing.everySeconds))) };
    case 'daily':
      return normalizeDailySelector(timing.daily, fallbackTz);
    case 'weekly':
      return normalizeWeeklySelector(timing.weekly, fallbackTz);
    case 'cron':
      return normalizeCronSelector(timing.cron, fallbackTz);
    case 'rrule':
      return { kind: 'rrule', rrule: normalizeRRuleForDshSchedule(String(timing.rrule ?? ''), fallbackTz, now) };
    default:
      throw makeTaggedError(`Unsupported schedule timing kind: "${kind}"`);
  }
}

/** @param {string} rawExpr @param {string} tz @param {Record<string, any>} spec @param {number} now */
function normalizeExpressionTiming(rawExpr, tz, spec, now) {
  const expanded = CRON_MACRO_MAP[rawExpr.toLowerCase()] ?? rawExpr;
  if (/^DTSTART(?:[:;])/iu.test(expanded) || /^RRULE:/iu.test(expanded) || /(?:^|;)\s*FREQ\s*=/iu.test(expanded)) {
    const anchor = Number.isFinite(Number(spec.anchorAt))
      ? Number(spec.anchorAt)
      : (Number.isFinite(Number(spec.createdAt)) ? Number(spec.createdAt) : now);
    return { kind: 'rrule', rrule: normalizeRRuleForDshSchedule(expanded, tz, anchor) };
  }
  return { kind: 'cron', cron: { expression: expanded, time_zone: tz } };
}

/** @param {Record<string, any>} s */
function resolveNumericIntervalTiming(s) {
  const rawAfter = s.afterSeconds ?? s.after_seconds;
  if (rawAfter !== undefined && rawAfter !== null && Number.isFinite(Number(rawAfter))) {
    return { kind: 'after', after_seconds: Math.max(1, Math.trunc(Number(rawAfter))) };
  }
  const rawEvery = s.everySeconds ?? s.every_seconds;
  if (rawEvery !== undefined && rawEvery !== null && Number.isFinite(Number(rawEvery)) && Number(rawEvery) > 0) {
    return { kind: 'every', every_seconds: Math.max(MIN_EVERY_SECONDS, Math.round(Number(rawEvery))) };
  }
  if (s.intervalMinutes !== undefined && s.intervalMinutes !== null && Number.isFinite(Number(s.intervalMinutes)) && Number(s.intervalMinutes) > 0) {
    return { kind: 'every', every_seconds: Math.max(MIN_EVERY_SECONDS, Math.round(Number(s.intervalMinutes) * 60)) };
  }
  return null;
}

/**
 * Convert either a structured `ScheduleTiming` or a legacy `bot_automations` spec
 * into a canonical `@deepseek-ai/dsh-schedule` `ScheduleTiming` object.
 * @param {Record<string, any>} spec
 * @param {number} [now]
 */
export function normalizeTimingForDshSchedule(spec, now = Date.now()) {
  const s = spec && typeof spec === 'object' ? spec : {};
  const tz = resolveIanaTimeZone(firstTrimmed(s.timezone, s.timeZone, s.time_zone));
  if (s.timing && typeof s.timing === 'object') return normalizeExplicitScheduleTiming(s.timing, tz, now);
  if (s.once && Number.isFinite(Number(s.once.by))) return { kind: 'at', at: new Date(Number(s.once.by)).toISOString() };
  if (s.at !== undefined && s.at !== null) return { kind: 'at', at: normalizeAtValue(s.at) };
  if (s.daily && typeof s.daily === 'object') return normalizeDailySelector(s.daily, tz);
  if (s.weekly && typeof s.weekly === 'object') return normalizeWeeklySelector(s.weekly, tz);
  if (s.cron && typeof s.cron === 'object') return normalizeCronSelector(s.cron, tz);
  const expr = firstTrimmed(s.schedule, s.rrule, s.cron);
  if (expr) return normalizeExpressionTiming(expr, tz, s, now);
  const intervalTiming = resolveNumericIntervalTiming(s);
  if (intervalTiming) return intervalTiming;
  throw makeTaggedError('Schedule timing (timing, schedule/cron/rrule, intervalMinutes, everySeconds, or once.by) is required');
}

/** @param {string} rawTime */
function shortClockTime(rawTime) {
  const m = /^(\d{2}:\d{2})/u.exec(String(rawTime ?? '').trim());
  return m ? m[1] : String(rawTime ?? '').trim();
}

/** @param {number} seconds @param {string} [locale] */
export function formatIntervalSeconds(seconds, locale = 'en-US') {
  return formatLocalizedIntervalSeconds(seconds, String(locale).toLowerCase().startsWith('zh'));
}

/** @param {string} expression @param {string | null} timeZone @param {string} [locale] */
export function formatCronCadenceLabel(expression, timeZone, locale = 'en-US') {
  return formatLocalizedCronCadence(expression, timeZone, String(locale).toLowerCase().startsWith('zh'));
}

/** @param {any} entry @param {string} tzSuffix @param {boolean} zh */
function formatWeeklyCadenceLabel(entry, tzSuffix, zh) {
  const names = zh ? WEEKDAY_NAMES_ZH : WEEKDAY_NAMES;
  const days = Array.isArray(entry.weekdays)
    ? entry.weekdays.map((/** @type {number} */ d) => names[d] || String(d))
    : [];
  const clock = shortClockTime(entry.time);
  if (zh) {
    const prefix = days.length === 1 ? `每${days[0]}` : (days.join('、') || '每周');
    return `${prefix} ${clock}${tzSuffix}`;
  }
  return `${days.join(', ') || 'Weekly'} at ${clock}${tzSuffix}`;
}

/** @param {unknown} rawRrule @param {boolean} zh */
function formatRruleCadenceLabel(rawRrule, zh) {
  const ruleLine = String(rawRrule ?? '').split(/\r?\n/u).find((l) => /^RRULE:/iu.test(l)) ?? String(rawRrule ?? '');
  return ruleLine.replace(/^RRULE:/iu, '').trim() || (zh ? '重复规则' : 'Recurrence rule');
}

/** @param {unknown} scheduledAt @param {boolean} zh */
function formatOnceCadenceLabel(scheduledAt, zh) {
  if (!scheduledAt) return zh ? '单次任务' : 'One-shot';
  const stamp = String(scheduledAt).slice(0, 16).replace('T', ' ');
  return zh ? `单次 · ${stamp} UTC` : `Once at ${stamp} UTC`;
}

/** @param {any} entry @param {string} [locale] */
export function formatScheduleCadenceLabel(entry, locale = 'en-US') {
  const zh = String(locale).toLowerCase().startsWith('zh');
  if (!entry || typeof entry !== 'object') return zh ? '定时任务' : 'Scheduled';
  const tz = trimmedStr(entry.timeZone);
  const tzSuffix = tz ? ` (${tz})` : '';
  switch (entry.kind) {
    case 'every':
      return formatIntervalSeconds(entry.everySeconds, locale);
    case 'daily':
      return zh ? `每天 ${shortClockTime(entry.time)}${tzSuffix}` : `Daily at ${shortClockTime(entry.time)}${tzSuffix}`;
    case 'weekly':
      return formatWeeklyCadenceLabel(entry, tzSuffix, zh);
    case 'cron':
      return formatCronCadenceLabel(String(entry.expression ?? ''), tz || null, locale);
    case 'rrule':
      return formatRruleCadenceLabel(entry.rrule, zh);
    case 'at':
    case 'after':
      return formatOnceCadenceLabel(entry.scheduledAt, zh);
    default:
      return zh ? '定时任务' : 'Scheduled';
  }
}

/** @param {any} entry */
export function extractScheduleCadence(entry) {
  return {
    kind: entry.kind,
    ...(entry.expression !== undefined ? { expression: entry.expression } : {}),
    ...(entry.time !== undefined ? { time: entry.time } : {}),
    ...(Array.isArray(entry.weekdays) ? { weekdays: [...entry.weekdays] } : {}),
    ...(entry.everySeconds !== undefined ? { everySeconds: entry.everySeconds } : {}),
    ...(entry.afterSeconds !== undefined ? { afterSeconds: entry.afterSeconds } : {}),
    ...(entry.rrule !== undefined ? { rrule: entry.rrule } : {}),
    ...(entry.timeZone !== undefined ? { timeZone: entry.timeZone } : {}),
    scheduledAt: entry.scheduledAt ?? null,
  };
}
