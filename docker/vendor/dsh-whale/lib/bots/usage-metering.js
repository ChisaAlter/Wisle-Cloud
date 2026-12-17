/**
 * Bot usage metering helpers for `prompt-engine.js` (`assistant/message` events)
 * and `look-around-service.js` sweeps.
 *
 * Generates replay-stable `usageEventId` values, normalizes disjoint token
 * buckets, resolves model pricing via `dsh-shared/model-pricing`, and delegates
 * idempotent persistence to `budgetService.recordUsage(...)`.
 */
import crypto from 'node:crypto';
import { calculateModelUsageCost } from 'dsh-shared/model-pricing';

/** @param {unknown} raw */
function toTokenCount(raw) {
  const n = typeof raw === 'number' ? raw : Number(raw);
  if (!Number.isFinite(n) || n < 0) return 0;
  return Math.trunc(n);
}

/** @param {unknown} raw */
function hasAnyTokenField(raw) {
  if (!raw || typeof raw !== 'object') return false;
  const obj = /** @type {Record<string, unknown>} */ (raw);
  const keys = [
    'inputTokens', 'input_tokens', 'prompt_tokens', 'input',
    'cacheReadTokens', 'cache_read_tokens', 'cache_read_input_tokens', 'cacheRead',
    'cacheWriteTokens', 'cache_write_tokens', 'cache_creation_input_tokens', 'cacheWrite',
    'outputTokens', 'output_tokens', 'completion_tokens', 'output',
  ];
  return keys.some((k) => obj[k] !== undefined && obj[k] !== null && Number.isFinite(Number(obj[k])));
}

/**
 * Normalize raw token usage payloads across Harness / OpenAI / Anthropic shapes.
 * @param {any} raw
 * @returns {{ inputTokens: number, cacheReadTokens: number, cacheWriteTokens: number, outputTokens: number } | null}
 */
export function normalizeUsageTokens(raw) {
  if (!hasAnyTokenField(raw)) return null;
  return {
    inputTokens: toTokenCount(raw.inputTokens ?? raw.input_tokens ?? raw.prompt_tokens ?? raw.input ?? 0),
    cacheReadTokens: toTokenCount(raw.cacheReadTokens ?? raw.cache_read_tokens ?? raw.cache_read_input_tokens ?? raw.cacheRead ?? 0),
    cacheWriteTokens: toTokenCount(raw.cacheWriteTokens ?? raw.cache_write_tokens ?? raw.cache_creation_input_tokens ?? raw.cacheWrite ?? 0),
    outputTokens: toTokenCount(raw.outputTokens ?? raw.output_tokens ?? raw.completion_tokens ?? raw.output ?? 0),
  };
}

/** @param {unknown} value @param {number} fallback */
export function parseEventEpochMs(value, fallback) {
  if (typeof value === 'number' && Number.isFinite(value) && value > 0) return Math.trunc(value);
  if (typeof value === 'string' && value.trim()) {
    const num = Number(value);
    if (Number.isFinite(num) && num > 0) return Math.trunc(num);
    const parsed = Date.parse(value);
    if (Number.isFinite(parsed) && parsed > 0) return Math.trunc(parsed);
  }
  return fallback;
}

/** @param {unknown[]} values */
function firstTrimmedString(values) {
  for (const v of values) {
    if (typeof v === 'string' && v.trim()) return v.trim();
  }
  return null;
}

/** @param {any} event @param {any} session @param {any} bot */
export function extractModelId(event, session = null, bot = null) {
  const data = event && typeof event === 'object' ? event.data : null;
  const usage = data && typeof data === 'object' ? data.usage : null;
  const header = session && typeof session === 'object' ? session.header : null;
  return firstTrimmedString([
    data?.modelId, data?.model, usage?.modelId, usage?.model,
    event?.modelId, event?.model, header?.model, header?.modelId, bot?.model,
  ]);
}

/** @param {any} event */
function extractExplicitEventId(event) {
  const data = event && typeof event === 'object' ? event.data : null;
  const usage = data && typeof data === 'object' ? data.usage : null;
  return firstTrimmedString([
    data?.usageEventId, usage?.usageEventId, usage?.eventId,
    event?.id, event?.eventId, data?.id, data?.messageId,
  ]);
}

/** @param {any} event */
function extractNumericSeq(event) {
  const data = event && typeof event === 'object' ? event.data : null;
  for (const val of [event?.seq, event?.sequence, event?.index, data?.seq, data?.sequence]) {
    if (typeof val === 'number' && Number.isFinite(val)) return Math.trunc(val);
  }
  return null;
}

/**
 * Derive a deterministic, replay-stable `usageEventId` for a session `assistant/message` event.
 * @param {{ sessionId: string, botId: string, event: any, tokens: Record<string, number>, occurredAt: number, modelId: string | null }} params
 */
export function buildSessionUsageEventId({ sessionId, botId, event, tokens, occurredAt, modelId }) {
  const explicit = extractExplicitEventId(event);
  if (explicit) return `usage:session:${sessionId}:${explicit}`;
  const seq = extractNumericSeq(event);
  if (seq !== null) return `usage:session:${sessionId}:seq:${seq}`;
  const hash = crypto.createHash('sha256')
    .update(JSON.stringify({ sessionId, botId, occurredAt, modelId, tokens }))
    .digest('hex')
    .slice(0, 24);
  return `usage:session:${sessionId}:h:${hash}`;
}

/**
 * Derive a replay-stable `usageEventId` for a Look Around sweep outcome.
 * Shares the session key space when `sessionId + messageId/eventId` are present so
 * session-level and sweep-level metering automatically deduplicate.
 * @param {{ botId: string, runId: string, outcome: any }} params
 */
export function buildLookAroundUsageEventId({ botId, runId, outcome }) {
  const explicit = typeof outcome?.usageEventId === 'string' ? outcome.usageEventId.trim() : '';
  if (explicit) return explicit;
  const sessionId = typeof outcome?.sessionId === 'string' ? outcome.sessionId.trim() : '';
  const msgId = typeof outcome?.messageId === 'string'
    ? outcome.messageId.trim()
    : (typeof outcome?.eventId === 'string' ? outcome.eventId.trim() : '');
  if (sessionId && msgId) return `usage:session:${sessionId}:${msgId}`;
  return `usage:look-around:${botId}:${runId}`;
}

/**
 * Extract optional usage/model metadata returned by a Look Around sweep turn.
 * @param {any} res
 * @param {string} [sessionId]
 */
export function extractSweepUsageFields(res, sessionId = '') {
  if (!res || typeof res !== 'object') return sessionId ? { sessionId } : {};
  const modelId = typeof res.modelId === 'string'
    ? res.modelId
    : (typeof res.model === 'string' ? res.model : undefined);
  return {
    ...(sessionId ? { sessionId } : {}),
    ...(res.usage ? { usage: res.usage } : {}),
    ...(modelId ? { modelId } : {}),
    ...(typeof res.usageEventId === 'string' ? { usageEventId: res.usageEventId } : {}),
    ...(typeof res.messageId === 'string' ? { messageId: res.messageId } : {}),
    ...(typeof res.eventId === 'string' ? { eventId: res.eventId } : {}),
    ...(Number.isFinite(res.occurredAt) ? { occurredAt: res.occurredAt } : {}),
  };
}

/** @param {any} event @param {number} fallback */
function extractSessionEventEpochMs(event, fallback) {
  const data = event && typeof event === 'object' ? event.data : null;
  for (const candidate of [event?.timestamp, event?.ts, event?.createdAt, data?.occurredAt, data?.timestamp, data?.createdAt]) {
    const parsed = parseEventEpochMs(candidate, 0);
    if (parsed > 0) return parsed;
  }
  return fallback;
}

/** @param {any} resolved */
function resolveSessionSourceKind(resolved) {
  if (resolved.isWorker) return 'bot_worker';
  if (resolved.chat?.kind === 'look-around') return 'look_around';
  return 'bot_chats';
}

/**
 * Record usage from a Harness `assistant/message` session event carrying `event.data.usage`.
 * @param {any} runtime
 * @param {any} resolved
 * @param {any} event
 * @param {any} [session]
 */
export function recordSessionAssistantUsage(runtime, resolved, event, session = null) {
  const budgetService = runtime?.budgetService;
  if (!budgetService || typeof budgetService.recordUsage !== 'function') return null;
  const tokens = normalizeUsageTokens(event?.data?.usage);
  if (!tokens) return null;

  const botId = String(resolved?.bot?.id ?? '').trim();
  const sessionId = String(resolved?.sessionId ?? '').trim();
  if (!botId || !sessionId) return null;

  const occurredAt = extractSessionEventEpochMs(event, Date.now());
  const modelId = extractModelId(event, session, resolved?.bot);
  const pricing = calculateModelUsageCost(tokens, modelId, { at: occurredAt });
  const usageEventId = buildSessionUsageEventId({ sessionId, botId, event, tokens, occurredAt, modelId });

  return budgetService.recordUsage({
    usageEventId, botId, sourceKind: resolveSessionSourceKind(resolved),
    modelId, matchedModel: pricing.matchedModel, occurredAt,
    ...tokens, costUsd: pricing.costUsd, costKnown: pricing.costKnown,
  }, occurredAt);
}

/**
 * Record usage from a Look Around sweep outcome carrying `outcome.usage`.
 * @param {any} budgetService
 * @param {any} bot
 * @param {string} runId
 * @param {any} outcome
 * @param {number} [now]
 */
export function recordLookAroundUsage(budgetService, bot, runId, outcome, now = Date.now()) {
  if (!budgetService || typeof budgetService.recordUsage !== 'function') return null;
  const tokens = normalizeUsageTokens(outcome?.usage);
  if (!tokens) return null;

  const botId = String(bot?.id ?? '').trim();
  if (!botId) return null;

  const occurredAt = parseEventEpochMs(
    outcome?.occurredAt ?? outcome?.timestamp ?? outcome?.usage?.occurredAt,
    now,
  );
  const modelId = extractModelId({ data: outcome }, null, bot);
  const pricing = calculateModelUsageCost(tokens, modelId, { at: occurredAt });
  const usageEventId = buildLookAroundUsageEventId({ botId, runId, outcome });

  return budgetService.recordUsage({
    usageEventId,
    botId,
    sourceKind: 'look_around',
    modelId,
    matchedModel: pricing.matchedModel,
    occurredAt,
    ...tokens,
    costUsd: pricing.costUsd,
    costKnown: pricing.costKnown,
  }, occurredAt);
}
