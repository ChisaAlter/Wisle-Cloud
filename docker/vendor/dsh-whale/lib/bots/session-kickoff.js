import crypto from 'node:crypto';
import { redactText } from 'dsh-shared/secret-redactor';
import { BOT_CREATED_KICKOFF, botTemplateKickoff } from '../../src/shared/index.js';
import { eventText } from '../shared.js';
import { resolveBotLaunchRoute } from './launch-route.js';

const MODEL_ERRORS = new Set([
  'MISSING_CREDENTIAL', 'INVALID_CREDENTIAL', 'NO_CREDENTIAL_STORE', 'AUTH',
  'ACCOUNT_SIGN_IN_REQUIRED', 'ACCOUNT_TOKEN_INVALID', 'NO_ADAPTER', 'MODEL_UNSUPPORTED',
  'UNKNOWN_MODEL', 'UNSUPPORTED_REASONING_EFFORT', 'session/model-unavailable',
  'session/provider-credentials-unavailable', 'default-model-unavailable',
  'CLIENT_UPGRADE_REQUIRED', 'INVALID_CONFIG', 'INVALID_MODEL_INFO',
  'INVALID_MODEL_REASONING', 'UNSUPPORTED_OPTION', 'UNSUPPORTED_CONTENT',
]);
const QUOTA_ERRORS = new Set([
  'RATE_LIMIT', 'QUOTA', 'ACCOUNT_QUOTA', 'HTTP_429',
]);
const BUSY_REASONS = new Set(['EDIT_STALE', 'EDIT_RUNNING', 'EDIT_COMPACTED']);
const QUOTA_TEXT_RE = /\b(?:429|weekly_credit_limit|rate_limit_error|rate[_\s-]?limit|insufficient[_\s-]?(?:quota|balance|credits?)|quota[_\s-]?(?:exceeded|exhausted|reached)|usage[_\s-]?limit|too\s+many\s+requests)\b/iu;
const STEPS = Object.freeze(['create', 'start', 'first-message', 'done']);
const MAX_ERROR_MESSAGE_CHARS = 240;
const MAX_ERROR_DETAIL_CHARS = 1200;

/** @param {string} text @param {number} max */
function redactAndTruncate(text, max) {
  const cleaned = String(text ?? '').trim();
  if (!cleaned) return null;
  const redacted = redactText(cleaned, { profile: 'audit' }).text.trim();
  if (!redacted) return null;
  return redacted.length > max ? `${redacted.slice(0, max - 1)}…` : redacted;
}

/** @param {string} rawMessage */
function parseEmbeddedJson(rawMessage) {
  const start = rawMessage.indexOf('{');
  const end = rawMessage.lastIndexOf('}');
  if (start < 0 || end <= start) return null;
  try {
    const parsed = JSON.parse(rawMessage.slice(start, end + 1));
    return parsed && typeof parsed === 'object' ? parsed : null;
  } catch {
    return null;
  }
}

/** @param {unknown} value */
function positiveMs(value) {
  return typeof value === 'number' && Number.isFinite(value) && value > 0 ? value : null;
}

/** @param {any} raw @param {any} inner @param {any} parsed */
function extractRetryAfterMs(raw, inner, parsed) {
  const direct = positiveMs(inner?.providerRetryAfterMs)
    ?? positiveMs(inner?.retryAfterMs)
    ?? positiveMs(raw?.providerRetryAfterMs)
    ?? positiveMs(raw?.retryAfterMs)
    ?? positiveMs(parsed?.providerRetryAfterMs)
    ?? positiveMs(parsed?.retryAfterMs)
    ?? positiveMs(parsed?.retry_after_ms);
  if (direct !== null) return direct;
  const sec = positiveMs(parsed?.retry_after);
  return sec !== null ? Math.round(sec * 1000) : null;
}

/** @param {any} raw @param {any} inner @param {any} parsed */
function extractHttpStatus(raw, inner, parsed) {
  for (const candidate of [inner?.status, inner?.statusCode, raw?.status, raw?.statusCode, parsed?.status]) {
    if (Number.isInteger(candidate) && candidate >= 100 && candidate <= 599) return candidate;
  }
  return null;
}

/** @param {any} inner */
function extractSubReason(inner) {
  for (const candidate of [inner?.data?.reason, inner?.details?.reason, inner?.reason]) {
    if (typeof candidate === 'string' && candidate.trim()) return candidate.trim();
  }
  return '';
}

/** @param {unknown} value */
function nonEmptyString(value) {
  return typeof value === 'string' && value.trim() ? value.trim() : '';
}

/** @param {any} raw */
function unwrapErrorObject(raw) {
  return raw && typeof raw === 'object' && raw.error && typeof raw.error === 'object' ? raw.error : raw;
}

/** @param {any} parsed */
function extractJsonErrorFields(parsed) {
  const err = parsed?.error && typeof parsed.error === 'object' ? parsed.error : parsed;
  return {
    code: nonEmptyString(err?.code),
    type: nonEmptyString(err?.type),
    message: nonEmptyString(err?.message),
  };
}

/** @param {{ rawCode: string, jsonCode: string, jsonType: string, rawMessage: string, subReason: string, status: number | null, fallbackKind: 'request' | 'interrupted' | 'service' | 'model' | 'busy' | 'quota' }} input */
function classifyFailureKind({ rawCode, jsonCode, jsonType, rawMessage, subReason, status, fallbackKind }) {
  if (MODEL_ERRORS.has(rawCode) || MODEL_ERRORS.has(jsonCode)) return 'model';
  const combined = `${rawCode} ${jsonCode} ${jsonType} ${rawMessage}`;
  if (QUOTA_ERRORS.has(rawCode) || QUOTA_ERRORS.has(jsonCode) || status === 429 || QUOTA_TEXT_RE.test(combined)) {
    return 'quota';
  }
  if (rawCode === 'session/agent-busy' || BUSY_REASONS.has(subReason)) return 'busy';
  if (rawCode === 'session-controller-unavailable') return 'service';
  return fallbackKind;
}

/**
 * @param {any} raw
 * @param {'request' | 'interrupted' | 'service' | 'model' | 'busy' | 'quota'} [fallbackKind]
 */
function extractFailureInfo(raw, fallbackKind = 'request') {
  const inner = unwrapErrorObject(raw);
  const rawCode = nonEmptyString(inner?.code) || nonEmptyString(raw?.code) || nonEmptyString(raw);
  const subReason = extractSubReason(inner);
  const rawMessage = nonEmptyString(inner?.message) || nonEmptyString(raw?.message);
  const parsed = rawMessage ? parseEmbeddedJson(rawMessage) : null;
  const json = extractJsonErrorFields(parsed);
  const status = extractHttpStatus(raw, inner, parsed);
  const retryAfterMs = extractRetryAfterMs(raw, inner, parsed);
  const failure = classifyFailureKind({
    rawCode,
    jsonCode: json.code,
    jsonType: json.type,
    rawMessage,
    subReason,
    status,
    fallbackKind,
  });
  const errorCode = (rawCode === 'session/agent-busy' && subReason ? subReason : (rawCode || json.code)) || null;
  const summarySource = (json.message || rawMessage).replace(/\s+/gu, ' ').trim();
  return {
    failure,
    errorCode,
    errorMessage: redactAndTruncate(summarySource, MAX_ERROR_MESSAGE_CHARS),
    errorDetail: redactAndTruncate(rawMessage, MAX_ERROR_DETAIL_CHARS),
    retryAfterMs,
  };
}

/** @param {any} reason */
function extractTurnEndInterrupt(reason) {
  const kind = typeof reason?.kind === 'string' ? reason.kind.trim() : '';
  const nested = typeof reason?.reason === 'string'
    ? reason.reason.trim()
    : (typeof reason?.reason?.kind === 'string' ? reason.reason.kind.trim() : '');
  const code = kind === 'aborted' ? 'ABORTED' : (kind === 'blocked' ? 'BLOCKED' : (kind ? kind.toUpperCase() : null));
  const detail = nested ? `${kind || 'interrupted'}: ${nested}` : '';
  return {
    failure: /** @type {const} */ ('interrupted'),
    errorCode: code,
    errorMessage: redactAndTruncate(nested, MAX_ERROR_MESSAGE_CHARS),
    errorDetail: redactAndTruncate(detail, MAX_ERROR_DETAIL_CHARS),
    retryAfterMs: null,
  };
}

/** @param {any} entry */
function buildView(entry) {
  const failure = entry.failure ?? null;
  return {
    status: entry.status,
    step: entry.step,
    steps: STEPS,
    startedAt: entry.startedAt,
    updatedAt: entry.updatedAt,
    attemptId: entry.attemptId,
    sessionId: entry.sessionId ?? null,
    failure,
    error: failure,
    errorCode: entry.errorCode ?? null,
    errorMessage: entry.errorMessage ?? null,
    errorDetail: entry.errorDetail ?? null,
    retryAfterMs: positiveMs(entry.retryAfterMs),
    prompt: typeof entry.prompt === 'string' && entry.prompt.trim() ? entry.prompt : null,
  };
}

/** @param {string} id */
const pendingKey = id => `pendingKickoff:${id}`;

/** @param {any} event @param {string} attemptId */
function isForeignUserMessage(event, attemptId) {
  if (event.type !== 'user/message') return false;
  const source = event.data?.source;
  if (source?.kind === 'runtime-context') return false;
  return source?.rpcId !== attemptId;
}

/** @param {any} entry @param {any} data */
function isPreAdmitTurnFailure(entry, data) {
  if (!entry.promptDispatched || entry.postDispatchTurn === undefined) return false;
  if (data.turn != null && entry.postDispatchTurn !== data.turn) return false;
  if (entry.foreignTurn === entry.postDispatchTurn) return false;
  const kind = data.reason?.kind;
  return kind === 'error' || kind === 'aborted' || kind === 'blocked';
}

/** The first turn belongs to the provisioned home chat, never to a freshly opened one.
 * @param {{ botsStore: any, eventBus: any, controllerOf: () => any, requireBot: (id: string) => any }} deps
 */
export function createKickoffService({ botsStore, eventBus, controllerOf, requireBot }) {
  /** @type {Map<string, any>} */
  const attempts = new Map();

  /** @param {string} botId */
  function clear(botId) {
    attempts.delete(botId);
    botsStore.deleteSetting(pendingKey(botId));
  }

  /** @param {string} botId */
  function clearIfPresent(botId) {
    const hadMem = attempts.delete(botId);
    let hadDb = false;
    try {
      if (botsStore.getSetting(pendingKey(botId))) {
        botsStore.deleteSetting(pendingKey(botId));
        hadDb = true;
      }
    } catch {
      // Read-only stores skip persistent cleanup without crashing read views.
    }
    return hadMem || hadDb;
  }

  /** @param {any} bot */
  function current(bot) {
    if (!bot || bot.firstRun === false) return null;
    const entry = attempts.get(bot.id) ?? (bot.firstRun && botsStore.getSetting(pendingKey(bot.id)));
    return entry && (!entry.sessionId || entry.sessionId === bot.chatSessionId) ? entry : null;
  }

  /** @param {any} bot */
  function view(bot) {
    if (bot?.firstRun === false) {
      clearIfPresent(bot.id);
      return null;
    }
    const entry = current(bot);
    return entry ? buildView(entry) : undefined;
  }

  /** @param {string} botId @param {any} entry @param {ReturnType<typeof extractFailureInfo> | null} info */
  function finish(botId, entry, info) {
    if (attempts.get(botId) !== entry || entry.status !== 'running') return;
    entry.status = info ? 'failed' : 'ready';
    entry.step = info ? entry.step : 'done';
    entry.failure = info ? info.failure : null;
    entry.errorCode = info ? info.errorCode : null;
    entry.errorMessage = info ? info.errorMessage : null;
    entry.errorDetail = info ? info.errorDetail : null;
    entry.retryAfterMs = info ? info.retryAfterMs : null;
    entry.updatedAt = Date.now();
    if (info) botsStore.setSetting(pendingKey(botId), entry);
    else botsStore.deleteSetting(pendingKey(botId));
    eventBus.emit({ botIds: [botId], kinds: ['bot', 'status'] });
  }

  /** @param {string} botId @param {any} entry @param {string | undefined} sessionId @param {ReturnType<typeof extractFailureInfo>} info */
  function failAndRespond(botId, entry, sessionId, info) {
    finish(botId, entry, info);
    return {
      ok: false,
      sessionId,
      queued: false,
      error: info.failure,
      errorCode: info.errorCode,
      errorMessage: info.errorMessage,
      errorDetail: info.errorDetail,
      retryAfterMs: info.retryAfterMs,
      kickoff: buildView(entry),
    };
  }

  /** @param {string} botId @param {any} entry @param {string} sessionId */
  function abandonChanged(botId, entry, sessionId) {
    if (attempts.get(botId) === entry) attempts.delete(botId);
    const saved = botsStore.getSetting(pendingKey(botId));
    if (saved && saved.sessionId === sessionId) {
      try { botsStore.deleteSetting(pendingKey(botId)); } catch { /* Best-effort cleanup. */ }
    }
    return { ok: false, error: 'kickoff_changed', errorCode: 'kickoff_changed', errorMessage: null, kickoff: null };
  }

  /** @param {any} controller @param {string} sessionId @param {any} model */
  async function applyRetryModel(controller, sessionId, model) {
    if (!model) return;
    const route = resolveBotLaunchRoute(model);
    if (!route || !controller.selectModel) {
      throw Object.assign(new Error('Model unavailable'), { code: 'session/model-unavailable' });
    }
    await controller.selectModel({ sessionId, ...route, saveAsDefault: false }, new AbortController().signal);
  }

  /** @param {any} bot @param {string} prompt @param {any} [previous] @param {any} [model] */
  async function submit(bot, prompt, previous, model) {
    const sessionId = bot.chatSessionId;
    const attemptId = `bot-kickoff-${crypto.randomUUID()}`;
    const entry = {
      step: previous?.step === 'first-message' ? 'first-message' : 'start',
      status: 'running',
      prompt,
      sessionId,
      attemptId,
      messageSeq: previous?.messageSeq,
      startedAt: previous?.startedAt ?? Date.now(),
      updatedAt: Date.now(),
      promptDispatched: false,
      admitted: false,
      hasAssistantOutput: false,
    };
    attempts.set(bot.id, entry);
    const controller = controllerOf();
    if (!sessionId || typeof controller?.prompt !== 'function') {
      return failAndRespond(bot.id, entry, sessionId, extractFailureInfo({ code: 'session-controller-unavailable' }, 'service'));
    }
    try {
      await applyRetryModel(controller, sessionId, model);
      if (attempts.get(bot.id) !== entry || requireBot(bot.id).chatSessionId !== sessionId) {
        return abandonChanged(bot.id, entry, sessionId);
      }
      entry.step = 'first-message';
      entry.promptDispatched = true;
      eventBus.emit({ botIds: [bot.id], kinds: ['bot', 'status'] });
      // Model setup failures are not eligible for DSH's empty continuation. Replace only
      // the failed opening message; DSH refuses the edit if another user turn intervened.
      const answer = await controller.prompt({
        requestId: attemptId, sessionId, mode: 'queue', content: [{ type: 'text', text: prompt }],
        ...(Number.isSafeInteger(entry.messageSeq) ? { editMessageSeq: entry.messageSeq } : {}),
      }, new AbortController().signal);
      if (answer?.ok === false) {
        return failAndRespond(bot.id, entry, sessionId, extractFailureInfo(answer.error ?? answer, 'request'));
      }
      return { ok: true, sessionId, queued: true, kickoff: buildView(entry) };
    } catch (error) {
      if (/** @type {any} */ (error)?.code === 'bot_not_found') {
        return abandonChanged(bot.id, entry, sessionId);
      }
      return failAndRespond(bot.id, entry, sessionId, extractFailureInfo(error, 'request'));
    }
  }

  /** @param {any} bot @param {{template?: any, note?: string | null, locale?: string}} [options] */
  function sendKickoff(bot, { template, note, locale } = {}) {
    const prompt = template ? botTemplateKickoff(template, locale)
      : (note ? `${BOT_CREATED_KICKOFF} ${note}` : BOT_CREATED_KICKOFF);
    return submit(bot, prompt);
  }

  /** @param {string} botId @param {{sessionId?: string, attemptId?: string, model?: any}} [options] */
  async function retryKickoff(botId, { sessionId, attemptId, model } = {}) {
    const bot = requireBot(botId);
    const entry = current(bot);
    if (!entry || !bot.firstRun || (sessionId && sessionId !== bot.chatSessionId)) {
      return { ok: false, error: 'kickoff_changed', errorCode: 'kickoff_changed', errorMessage: null, kickoff: null };
    }
    if (entry.status !== 'failed' || (attemptId && entry.attemptId !== attemptId)) {
      return { ok: true, sessionId: bot.chatSessionId, queued: false, deduplicated: true, kickoff: buildView(entry) };
    }
    return submit(bot, entry.prompt, entry, model);
  }

  /** @param {string} botId @param {{ attemptId?: string }} [options] */
  function dismissKickoff(botId, { attemptId } = {}) {
    const bot = requireBot(botId);
    const entry = current(bot);
    if (!entry) {
      clearIfPresent(bot.id);
      return { ok: true, dismissed: false };
    }
    if (attemptId && entry.attemptId && entry.attemptId !== attemptId) {
      return { ok: true, dismissed: false };
    }
    clear(bot.id);
    eventBus.emit({ botIds: [bot.id], kinds: ['bot', 'status'] });
    return { ok: true, dismissed: true };
  }

  /** @param {string} botId @param {string} sid */
  function clearFailedOnHomeCompletion(botId, sid) {
    const mem = attempts.get(botId);
    const persisted = !mem ? botsStore.getSetting(pendingKey(botId)) : null;
    const candidate = mem ?? persisted;
    if (!candidate || candidate.status !== 'failed') return;
    const bot = typeof botsStore.getBot === 'function' ? botsStore.getBot(botId) : null;
    if (bot && bot.chatSessionId && bot.chatSessionId !== sid) return;
    if (candidate.sessionId && candidate.sessionId !== sid) return;
    clear(botId);
    eventBus.emit({ botIds: [botId], kinds: ['bot', 'status'] });
  }

  /** @param {string} botId @param {any} entry @param {any} reason */
  function settleTurnEnd(botId, entry, reason) {
    if (reason?.kind === 'completed') {
      finish(botId, entry, null);
    } else if ((reason?.kind === 'max-tokens' || reason?.kind === 'incomplete') && entry.hasAssistantOutput) {
      finish(botId, entry, null);
    } else if (reason?.kind === 'error') {
      finish(botId, entry, extractFailureInfo(reason.error ?? reason, 'request'));
    } else {
      finish(botId, entry, extractTurnEndInterrupt(reason));
    }
  }

  /** @param {any} entry @param {any} event @param {any} data */
  function recordTurnProgress(entry, event, data) {
    if (event.type === 'turn/start') {
      entry.turn = data.turn;
      if (entry.promptDispatched && !entry.admitted) entry.postDispatchTurn = data.turn;
      return;
    }
    if (event.type === 'user/message') {
      if (data.source?.rpcId === entry.attemptId) {
        entry.messageSeq = event.seq;
        entry.admitted = true;
        entry.admittedTurn = entry.turn;
      } else if (!entry.admitted && isForeignUserMessage(event, entry.attemptId)) {
        entry.foreignTurn = entry.turn;
      }
      return;
    }
    const sameAdmittedTurn = data.turn == null || entry.admittedTurn == null || entry.admittedTurn === data.turn;
    if (event.type === 'assistant/message' && entry.admitted && sameAdmittedTurn && eventText(event).trim().length > 0) {
      entry.hasAssistantOutput = true;
    }
  }

  /** @param {string} botId @param {string} sid @param {any} event */
  function observe(botId, sid, event) {
    const data = event?.data ?? {};
    const entry = attempts.get(botId);
    if (!entry || entry.status !== 'running' || entry.sessionId !== sid) {
      if (event?.type === 'turn/end' && data.reason?.kind === 'completed') {
        clearFailedOnHomeCompletion(botId, sid);
      }
      return;
    }
    recordTurnProgress(entry, event, data);
    if (event.type !== 'turn/end') return;
    if (entry.admitted) {
      if (data.turn == null || entry.admittedTurn === data.turn) settleTurnEnd(botId, entry, data.reason);
      return;
    }
    if (isPreAdmitTurnFailure(entry, data)) {
      const reason = data.reason;
      const info = reason?.kind === 'error'
        ? extractFailureInfo(reason.error ?? reason, 'request')
        : extractTurnEndInterrupt(reason);
      finish(botId, entry, info);
    }
  }

  return { sendKickoff, retryKickoff, dismissKickoff, observe, view, clear };
}
