// Shared zh-CN / en-US localization helpers for Standing Task cards, cadence labels,
// Look Around defaults, and unattended safety policy banners.
// Zero Node/DOM dependencies; safe in both daemon/backend and client bundle.

import { normalizeLocale } from './locales.js';

export const DEFAULT_LOOK_AROUND_SUMMARY_EN = 'Look around';
export const DEFAULT_LOOK_AROUND_SUMMARY_ZH = '主动巡视';
export const DEFAULT_LOOK_AROUND_INFO_EN =
  'A read-only background sweep that watches open items, pending reviews, and workspace updates, filing suggestions when needed without editing code or interrupting you.';
export const DEFAULT_LOOK_AROUND_INFO_ZH =
  '后台只读巡视任务，自动关注待处理事项、待审阅改动与工作区动态，并在有需要时生成巡视建议；不会修改代码或弹窗打扰。';
const LEGACY_LOOK_AROUND_SUMMARY_EN = 'Read-only proactive sweep for open items, pending reviews, and workspace updates.';
const LEGACY_LOOK_AROUND_SUMMARY_ZH = '只读主动巡检，关注待处理事项、待审阅改动与工作区动态。';
export const DEFAULT_LOOK_AROUND_FOCUS_EN =
  'Tracks open items, pending work, unreviewed workspaces, and actionable updates.';
export const DEFAULT_LOOK_AROUND_FOCUS_ZH =
  '关注待处理事项、进行中任务、待审阅工作区改动与可处理的更新。';

const WEEKDAY_EN = Object.freeze(['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun']);
const WEEKDAY_ZH = Object.freeze(['周日', '周一', '周二', '周三', '周四', '周五', '周六', '周日']);
/** @type {Readonly<Record<string, number>>} */
const WEEKDAY_EN_TO_NUM = Object.freeze({
  sun: 0, mon: 1, tue: 2, wed: 3, thu: 4, fri: 5, sat: 6,
});

/** @type {Readonly<Record<string, string>>} */
const LOOK_AROUND_EVERY_ZH = Object.freeze({
  'every-4h': '每 4 小时（08:00–20:00）',
  'every-2h': '每 2 小时（08:00–20:00）',
  'twice-daily': '每天两次（08:00、13:00）',
  mornings: '每天 08:00',
});

/** @type {Readonly<Record<string, string>>} */
const LOOK_AROUND_EVERY_EN = Object.freeze({
  'every-4h': 'Every 4 hours, 8 AM to 8 PM',
  'every-2h': 'Every 2 hours, 8 AM to 8 PM',
  'twice-daily': 'Twice a day, 8 AM and 1 PM',
  mornings: 'Each morning at 8 AM',
});

/** @param {unknown} value */
function cleanStr(value) {
  return typeof value === 'string' && value.trim() ? value.trim() : '';
}

/** @param {string} rawTime */
function shortClock(rawTime) {
  const m = /^(\d{1,2}):(\d{2})/u.exec(cleanStr(rawTime));
  return m ? `${m[1].padStart(2, '0')}:${m[2]}` : cleanStr(rawTime);
}

/** @param {number} seconds @param {boolean} zh */
export function formatLocalizedIntervalSeconds(seconds, zh) {
  const s = Math.max(1, Math.round(Number(seconds) || 60));
  if (s % 86400 === 0) {
    const d = s / 86400;
    return zh ? (d === 1 ? '每天' : `每 ${d} 天`) : (d === 1 ? 'Every day' : `Every ${d} days`);
  }
  if (s % 3600 === 0) {
    const h = s / 3600;
    return zh ? (h === 1 ? '每小时' : `每 ${h} 小时`) : (h === 1 ? 'Every hour' : `Every ${h} hours`);
  }
  if (s % 60 === 0) {
    const m = s / 60;
    return zh ? (m === 1 ? '每分钟' : `每 ${m} 分钟`) : (m === 1 ? 'Every minute' : `Every ${m} min`);
  }
  return zh ? `每 ${s} 秒` : `Every ${s}s`;
}

/** @param {number[]} days @param {boolean} zh */
function formatWeekdayList(days, zh) {
  const valid = days.filter((d) => Number.isInteger(d) && d >= 0 && d <= 7);
  if (valid.length === 0) return zh ? '每周' : 'Weekly';
  if (valid.length === 5 && [1, 2, 3, 4, 5].every((d) => valid.includes(d))) {
    return zh ? '工作日' : 'Weekdays';
  }
  if (zh) {
    return valid.length === 1
      ? `每${WEEKDAY_ZH[valid[0]]}`
      : valid.map((d) => WEEKDAY_ZH[d]).join('、');
  }
  return valid.map((d) => WEEKDAY_EN[d]).join(', ');
}

/** @param {string} dow */
function parseCronWeekdays(dow) {
  if (dow === '1-5') return [1, 2, 3, 4, 5];
  if (/^[0-7]$/u.test(dow)) return [Number(dow)];
  if (/^[0-7](?:,[0-7])+$/u.test(dow)) return dow.split(',').map(Number);
  return null;
}

/** @param {string} expression @param {string | null} timeZone @param {boolean} zh */
export function formatLocalizedCronCadence(expression, timeZone, zh) {
  const expr = cleanStr(expression);
  const parts = expr.split(/\s+/u);
  const tz = cleanStr(timeZone);
  const tzSuffix = tz ? ` (${tz})` : '';
  if (parts.length !== 5) return `Cron: ${expr}${tzSuffix}`;
  const [min, hour, dom, mon, dow] = parts;
  if (dom !== '*' || mon !== '*') return `Cron: ${expr}${tzSuffix}`;

  if (min === '0' && hour === '*' && dow === '*') {
    return formatLocalizedIntervalSeconds(3600, zh);
  }
  const hourStep = /^\*\/(\d+)$/u.exec(hour);
  if (min === '0' && hourStep && dow === '*') {
    return formatLocalizedIntervalSeconds(Number(hourStep[1]) * 3600, zh);
  }
  const minStep = /^\*\/(\d+)$/u.exec(min);
  if (minStep && hour === '*' && dow === '*') {
    return formatLocalizedIntervalSeconds(Number(minStep[1]) * 60, zh);
  }
  if (/^\d+$/u.test(min) && /^\d+$/u.test(hour)) {
    const hhmm = `${hour.padStart(2, '0')}:${min.padStart(2, '0')}`;
    if (dow === '*') return zh ? `每天 ${hhmm}${tzSuffix}` : `Daily at ${hhmm}${tzSuffix}`;
    const weekdays = parseCronWeekdays(dow);
    if (weekdays) {
      const prefix = formatWeekdayList(weekdays, zh);
      return zh ? `${prefix} ${hhmm}${tzSuffix}` : `${prefix} at ${hhmm}${tzSuffix}`;
    }
  }
  return `Cron: ${expr}${tzSuffix}`;
}

/** @param {Record<string, any>} cadence @param {boolean} zh */
function formatLookAroundCadence(cadence, zh) {
  const key = cleanStr(cadence.every) || 'every-4h';
  if (zh) {
    const base = LOOK_AROUND_EVERY_ZH[key] ?? LOOK_AROUND_EVERY_ZH['every-4h'];
    if (!cadence.weekdaysOnly) return base;
    return base.endsWith('）') ? `${base.slice(0, -1)}，工作日）` : `${base}（工作日）`;
  }
  const base = LOOK_AROUND_EVERY_EN[key] ?? LOOK_AROUND_EVERY_EN['every-4h'];
  return cadence.weekdaysOnly ? `${base} (weekdays)` : base;
}

/** @param {Record<string, any>} cadence @param {string} fallbackLabel @param {boolean} zh */
function formatStructuredCadence(cadence, fallbackLabel, zh) {
  const kind = cleanStr(cadence.kind);
  const tz = cleanStr(cadence.timeZone);
  const tzSuffix = tz ? ` (${tz})` : '';

  if (kind === 'look-around') return formatLookAroundCadence(cadence, zh);
  if (kind === 'every' && Number.isFinite(Number(cadence.everySeconds))) {
    return formatLocalizedIntervalSeconds(Number(cadence.everySeconds), zh);
  }
  if (kind === 'daily' && cleanStr(cadence.time)) {
    const hhmm = shortClock(cadence.time);
    return zh ? `每天 ${hhmm}${tzSuffix}` : `Daily at ${hhmm}${tzSuffix}`;
  }
  if (kind === 'weekly' && cleanStr(cadence.time)) {
    const hhmm = shortClock(cadence.time);
    const days = Array.isArray(cadence.weekdays) ? cadence.weekdays.map(Number) : [];
    const prefix = formatWeekdayList(days, zh);
    return zh ? `${prefix} ${hhmm}${tzSuffix}` : `${prefix} at ${hhmm}${tzSuffix}`;
  }
  if ((kind === 'cron' || kind === 'schedule') && cleanStr(cadence.expression)) {
    return formatLocalizedCronCadence(cadence.expression, tz || null, zh);
  }
  if (kind === 'schedule' && Number.isFinite(Number(cadence.intervalMinutes)) && Number(cadence.intervalMinutes) > 0) {
    return formatLocalizedIntervalSeconds(Math.round(Number(cadence.intervalMinutes) * 60), zh);
  }
  if (kind === 'at' || kind === 'after') {
    const stamp = cleanStr(cadence.scheduledAt);
    if (stamp) {
      const formatted = stamp.slice(0, 16).replace('T', ' ');
      return zh ? `单次 · ${formatted} UTC` : `Once at ${formatted} UTC`;
    }
    return zh ? '单次任务' : 'One-shot';
  }
  if (kind === 'webhook') {
    const triggers = Array.isArray(cadence.triggers) ? cadence.triggers : [];
    const wh = triggers.find((t) => t?.kind === 'webhook');
    if (wh?.webhookId) return `Webhook (${wh.webhookId})`;
    return zh ? 'Webhook 触发' : 'Webhook trigger';
  }
  if (kind === 'folder-watch') {
    const triggers = Array.isArray(cadence.triggers) ? cadence.triggers : [];
    const folder = triggers.find((t) => t?.kind === 'folder');
    const rawPath = cleanStr(folder?.path) || cleanStr(folder?.dir);
    if (rawPath) {
      const parts = rawPath.replace(/[/\\]+$/u, '').split(/[/\\]/u);
      const base = parts[parts.length - 1] || rawPath;
      return zh ? `文件夹监听：${base}` : `Folder watch: ${base}`;
    }
    return zh ? '文件夹监听' : 'Folder watch';
  }
  return fallbackLabel;
}

/** @param {string} raw @param {boolean} zh */
function translateCadenceLabelFallback(raw, zh) {
  if (!raw || !zh) return raw;
  const cronMatch = /^Cron:\s*([^(]+?)(?:\s*\(([^)]+)\))?$/iu.exec(raw);
  if (cronMatch) {
    return formatLocalizedCronCadence(cronMatch[1].trim(), cronMatch[2]?.trim() || null, true);
  }
  if (/^Every hour$/iu.test(raw)) return '每小时';
  if (/^Every minute$/iu.test(raw)) return '每分钟';
  if (/^Every day$/iu.test(raw)) return '每天';
  const everyMatch = /^Every\s+(\d+)\s+(hours?|days?|min(?:utes?)?|s)$/iu.exec(raw);
  if (everyMatch) {
    const n = Number(everyMatch[1]);
    const u = everyMatch[2].toLowerCase();
    if (u.startsWith('hour')) return `每 ${n} 小时`;
    if (u.startsWith('day')) return `每 ${n} 天`;
    if (u.startsWith('min')) return `每 ${n} 分钟`;
    return `每 ${n} 秒`;
  }
  const laHourMatch = /^Every\s+(\d+)\s+hours,\s*8 AM to 8 PM(\s*\(weekdays\))?$/iu.exec(raw);
  if (laHourMatch) {
    return laHourMatch[2]
      ? `每 ${laHourMatch[1]} 小时（08:00–20:00，工作日）`
      : `每 ${laHourMatch[1]} 小时（08:00–20:00）`;
  }
  if (/^Twice a day,\s*8 AM and 1 PM(\s*\(weekdays\))?$/iu.test(raw)) {
    return /\(weekdays\)/iu.test(raw) ? '每天两次（08:00、13:00，工作日）' : '每天两次（08:00、13:00）';
  }
  if (/^Each morning at 8 AM(\s*\(weekdays\))?$/iu.test(raw)) {
    return /\(weekdays\)/iu.test(raw) ? '每天 08:00（工作日）' : '每天 08:00';
  }
  const dailyMatch = /^Daily at\s+(\d{1,2}:\d{2})(?:\s*(\([^)]+\)))?$/iu.exec(raw);
  if (dailyMatch) return `每天 ${shortClock(dailyMatch[1])}${dailyMatch[2] ? ` ${dailyMatch[2]}` : ''}`;
  const weekdaysMatch = /^Weekdays at\s+(\d{1,2}:\d{2})(?:\s*(\([^)]+\)))?$/iu.exec(raw);
  if (weekdaysMatch) return `工作日 ${shortClock(weekdaysMatch[1])}${weekdaysMatch[2] ? ` ${weekdaysMatch[2]}` : ''}`;
  const weeklyMatch = /^((?:Mon|Tue|Wed|Thu|Fri|Sat|Sun)(?:,\s*(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun))*)\s+at\s+(\d{1,2}:\d{2})(?:\s*(\([^)]+\)))?$/iu.exec(raw);
  if (weeklyMatch) {
    const nums = weeklyMatch[1].split(',').map((s) => WEEKDAY_EN_TO_NUM[s.trim().toLowerCase()]).filter((n) => n !== undefined);
    return `${formatWeekdayList(nums, true)} ${shortClock(weeklyMatch[2])}${weeklyMatch[3] ? ` ${weeklyMatch[3]}` : ''}`;
  }
  const onceMatch = /^Once at\s+(.+)$/iu.exec(raw);
  if (onceMatch) return `单次 · ${onceMatch[1]}`;
  if (/^One-shot$/iu.test(raw)) return '单次任务';
  if (/^Scheduled$/iu.test(raw)) return '定时任务';
  if (/^Webhook trigger$/iu.test(raw)) return 'Webhook 触发';
  const folderMatch = /^Folder watch:\s*(.+)$/iu.exec(raw);
  if (folderMatch) return `文件夹监听：${folderMatch[1]}`;
  if (/^Folder watch$/iu.test(raw)) return '文件夹监听';
  return raw;
}

/**
 * Resolve a localized cadence label for any StandingTaskCard in `zh-CN` or `en-US`.
 * @param {any} card
 * @param {string} [locale]
 */
export function formatLocalizedStandingCadence(card, locale = 'zh-CN') {
  const zh = normalizeLocale(locale) === 'zh-CN';
  const rawLabel = cleanStr(card?.cadenceLabel);
  if (card?.cadence && typeof card.cadence === 'object') {
    const formatted = formatStructuredCadence(card.cadence, '', zh);
    if (formatted) return formatted;
  }
  if (!zh && rawLabel) {
    const cronMatch = /^Cron:\s*([^(]+?)(?:\s*\(([^)]+)\))?$/iu.exec(rawLabel);
    if (cronMatch) {
      return formatLocalizedCronCadence(cronMatch[1].trim(), cronMatch[2]?.trim() || null, false);
    }
    return rawLabel;
  }
  return translateCadenceLabelFallback(rawLabel, zh) || (zh ? '定时任务' : 'Scheduled');
}

/**
 * Resolve a localized display title for a StandingTaskCard (preserving user-authored titles).
 * @param {any} card
 * @param {string} [locale]
 */
export function formatLocalizedStandingTitle(card, locale = 'zh-CN') {
  const zh = normalizeLocale(locale) === 'zh-CN';
  const rawTitle = cleanStr(card?.title);
  if (card?.kind === 'look-around') {
    if (!rawTitle || rawTitle === 'Look Around' || rawTitle === '主动巡检' || rawTitle === '主动巡视') {
      return zh ? '主动巡视' : 'Look around';
    }
    return rawTitle;
  }
  if (zh) {
    if (rawTitle === 'Scheduled task') return '定时任务';
    if (rawTitle === 'Webhook trigger') return 'Webhook 触发';
    if (rawTitle === 'Folder watch') return '文件夹监听';
  }
  return rawTitle || (zh ? '常驻任务' : 'Standing task');
}

/**
 * Resolve a localized card summary (`promptPreview`), localizing built-in Look Around defaults
 * while preserving user-authored focus/prompts verbatim.
 * @param {any} card
 * @param {string} raw
 */
function isDefaultLookAroundSummary(card, raw) {
  return !cleanStr(card?.metadata?.focus) && (
    !raw
    || card?.metadata?.hasCustomFocus === false
    || raw === DEFAULT_LOOK_AROUND_SUMMARY_EN
    || raw === DEFAULT_LOOK_AROUND_SUMMARY_ZH
    || raw === LEGACY_LOOK_AROUND_SUMMARY_EN
    || raw === LEGACY_LOOK_AROUND_SUMMARY_ZH
  );
}

/** @param {any} card @param {string} [locale] */
export function formatLocalizedStandingSummary(card, locale = 'zh-CN') {
  const zh = normalizeLocale(locale) === 'zh-CN';
  const raw = cleanStr(card?.promptPreview);
  if (card?.kind === 'look-around') {
    const customFocus = cleanStr(card?.metadata?.focus);
    if (customFocus) return raw || customFocus;
    if (isDefaultLookAroundSummary(card, raw)) {
      return zh ? DEFAULT_LOOK_AROUND_SUMMARY_ZH : DEFAULT_LOOK_AROUND_SUMMARY_EN;
    }
  }
  return raw;
}

/**
 * Detailed info popover copy for the built-in Look Around summary when no user-authored focus exists.
 * @param {any} card
 * @param {string} [locale]
 */
export function formatLocalizedStandingSummaryInfo(card, locale = 'zh-CN') {
  const zh = normalizeLocale(locale) === 'zh-CN';
  if (card?.kind !== 'look-around') return '';
  const raw = cleanStr(card?.promptPreview);
  if (!isDefaultLookAroundSummary(card, raw)) return '';
  return zh ? DEFAULT_LOOK_AROUND_INFO_ZH : DEFAULT_LOOK_AROUND_INFO_EN;
}

/**
 * Resolve localized standing detail prompt (localizing built-in Look Around wrapper text).
 * @param {any} detail
 * @param {any} card
 * @param {string} [locale]
 */
export function formatLocalizedStandingPrompt(detail, card, locale = 'zh-CN') {
  const zh = normalizeLocale(locale) === 'zh-CN';
  if (card?.kind === 'look-around') {
    const cadenceText = formatLocalizedStandingCadence(card, locale);
    const customFocus = cleanStr(detail?.lookAround?.config?.focus) || cleanStr(card?.metadata?.focus);
    const focus = customFocus || (zh ? DEFAULT_LOOK_AROUND_FOCUS_ZH : DEFAULT_LOOK_AROUND_FOCUS_EN);
    return zh
      ? `只读主动巡视（${cadenceText}）。\n关注重点：${focus}`
      : `Read-only Look Around sweep (${cadenceText}).\nFocus: ${focus}`;
  }
  return cleanStr(detail?.prompt) || formatLocalizedStandingSummary(card, locale);
}

/**
 * Resolve localized unattended safety policy banner heading + description.
 * @param {any} policy
 * @param {string} [kind]
 * @param {string} [locale]
 */
export function formatLocalizedSafetyPolicy(policy, kind = 'schedule', locale = 'zh-CN') {
  if (!policy || typeof policy !== 'object') return null;
  const zh = normalizeLocale(locale) === 'zh-CN';
  if (kind === 'look-around') {
    return {
      label: zh ? '只读免打扰模式' : 'Read-only quiet mode',
      description: zh
        ? '主动巡视在后台无人值守运行时默认开启只读保护：\n• 不会修改代码、调用外部写入操作或执行破坏性动作。\n• 不会弹出审批窗口打扰你。\n• 仅检查当前状态并生成巡视建议，供你有空时决定是否执行。'
        : 'Read-only protection is active when Look Around runs in the background:\n• Cannot edit code, run external write actions, or perform destructive operations.\n• Does not interrupt you with approval prompts.\n• Only checks current status and creates suggestions for you to review later.',
    };
  }
  return {
    label: zh ? '无人值守保护' : 'Unattended protection',
    description: zh
      ? '定时任务在无人值守时运行，默认开启保护：\n• 需要你确认的操作（例如修改代码、写入外部服务或破坏性操作）不会自动执行，你事先授权过的除外。\n• 遇到这类操作时，会提醒你或转到待处理，由你决定。'
      : 'Protection is on by default when scheduled tasks run unattended:\n• Actions that need your confirmation, such as editing code, writing to external services, or destructive operations, don’t run automatically unless you authorized them in advance.\n• When one comes up, you’re notified or it moves to Needs You for your decision.',
  };
}
