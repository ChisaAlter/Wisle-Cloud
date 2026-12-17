/**
 * Pure JS model pricing table and usage cost calculator shared across first-party
 * vendored plugins.
 *
 * Mirrors the official DeepSeek published pricing table and billing-bucket rules
 * from `vendor/dsh-usage-panel/src/shared/{cost,pricing}.ts` (read-only reference):
 * - Disjoint token buckets: `input` (uncached input), `cacheWrite`, `cacheRead`, `output`.
 * - Billing buckets: `missInput = input + cacheWrite` (at `inputCacheMiss`),
 *   `cacheRead` (at `inputCacheHit`), `output` (at `output`).
 * - Official Beijing peak billing windows (UTC+8, DST-free): Mon–Fri 09:00–12:00 & 14:00–18:00.
 * - Unknown models ALWAYS return `{ costUsd: null, costKnown: false, matchedModel: null }`
 *   (never fabricate a zero cost).
 */

export const OFFICIAL_PRICES_AS_OF = '2026-08-17';
export const OFFICIAL_PRICES_SOURCE = 'https://api-docs.deepseek.com/zh-cn/quick_start/pricing';
export const DEFAULT_CNY_PER_USD = 7.2;

const BEIJING_UTC_OFFSET_MS = 8 * 60 * 60 * 1000;
const WEEKDAY_MAX = 5;
const TOKENS_PER_MILLION = 1_000_000;
const MICRO_SCALE = 1_000_000;

const PEAK_WINDOWS = Object.freeze([
  Object.freeze({ open: 9 * 60, close: 12 * 60 }),
  Object.freeze({ open: 14 * 60, close: 18 * 60 }),
]);

/**
 * Official published model pricing table (CNY per million tokens, plus published USD rates
 * where applicable; CNY-only official columns convert via `cnyPerUsd` with default 7.2).
 */
export const MODEL_PRICING_TABLE = Object.freeze([
  Object.freeze({
    model: 'deepseek-v4-flash',
    currency: 'CNY',
    peak: Object.freeze({ inputCacheHit: 0.1, inputCacheMiss: 3, output: 9 }),
    idle: Object.freeze({ inputCacheHit: 0.05, inputCacheMiss: 1.5, output: 4.5 }),
  }),
  Object.freeze({
    model: 'deepseek-v4-pro',
    currency: 'CNY',
    peak: Object.freeze({ inputCacheHit: 0.3, inputCacheMiss: 9, output: 27 }),
    idle: Object.freeze({ inputCacheHit: 0.15, inputCacheMiss: 4.5, output: 13.5 }),
  }),
  Object.freeze({
    model: 'deepseek-v4-flash-vision-exp',
    currency: 'CNY',
    peak: Object.freeze({ inputCacheHit: 0.1, inputCacheMiss: 3, output: 9 }),
    idle: Object.freeze({ inputCacheHit: 0.05, inputCacheMiss: 1.5, output: 4.5 }),
  }),
  Object.freeze({
    model: 'deepseek-chat',
    currency: 'USD',
    peak: Object.freeze({ inputCacheHit: 0.07, inputCacheMiss: 0.27, output: 1.1 }),
    idle: Object.freeze({ inputCacheHit: 0.035, inputCacheMiss: 0.135, output: 0.55 }),
  }),
  Object.freeze({
    model: 'deepseek-reasoner',
    currency: 'USD',
    peak: Object.freeze({ inputCacheHit: 0.14, inputCacheMiss: 0.55, output: 2.19 }),
    idle: Object.freeze({ inputCacheHit: 0.035, inputCacheMiss: 0.1375, output: 0.5475 }),
  }),
]);

/**
 * Whether `epochMs` falls inside an official Beijing peak billing window
 * (Mon–Fri 09:00–12:00 or 14:00–18:00 UTC+8).
 * @param {number} [epochMs]
 * @returns {boolean}
 */
export function isPeakBillingTime(epochMs = Date.now()) {
  const ts = typeof epochMs === 'number' && Number.isFinite(epochMs) ? epochMs : Date.now();
  const wall = new Date(ts + BEIJING_UTC_OFFSET_MS);
  const day = wall.getUTCDay();
  if (day < 1 || day > WEEKDAY_MAX) return false;
  const minuteOfDay = wall.getUTCHours() * 60 + wall.getUTCMinutes();
  return PEAK_WINDOWS.some((win) => minuteOfDay >= win.open && minuteOfDay < win.close);
}

/** @param {unknown} raw */
function sanitizeTokenCount(raw) {
  if (typeof raw !== 'number' || !Number.isFinite(raw) || raw <= 0) return 0;
  return raw;
}

/** @param {unknown} value */
function isValidRate(value) {
  return typeof value === 'number' && Number.isFinite(value) && value >= 0;
}

/**
 * Normalize a custom price record into `{ currency, peak, idle }`.
 * Accepts either `{ inputCacheHit, inputCacheMiss, output, idle?, flat?, currency? }`
 * or `{ inputCacheHitUsd, inputCacheMissUsd, outputUsd }`.
 * @param {any} raw
 * @returns {{ currency: 'CNY' | 'USD', peak: { inputCacheHit: number, inputCacheMiss: number, output: number }, idle: { inputCacheHit: number, inputCacheMiss: number, output: number } } | null}
 */
function normalizeCustomEntry(raw) {
  if (!raw || typeof raw !== 'object') return null;
  const hasUsdFields = isValidRate(raw.inputCacheHitUsd)
    && isValidRate(raw.inputCacheMissUsd)
    && isValidRate(raw.outputUsd);
  const peak = hasUsdFields
    ? { inputCacheHit: Number(raw.inputCacheHitUsd), inputCacheMiss: Number(raw.inputCacheMissUsd), output: Number(raw.outputUsd) }
    : (isValidRate(raw.inputCacheHit) && isValidRate(raw.inputCacheMiss) && isValidRate(raw.output)
        ? { inputCacheHit: Number(raw.inputCacheHit), inputCacheMiss: Number(raw.inputCacheMiss), output: Number(raw.output) }
        : null);
  if (!peak) return null;
  /** @type {'CNY' | 'USD'} */
  const currency = hasUsdFields || raw.currency === 'USD' ? 'USD' : 'CNY';
  if (raw.flat === true) {
    return { currency, peak, idle: peak };
  }
  if (raw.idle && isValidRate(raw.idle.inputCacheHit) && isValidRate(raw.idle.inputCacheMiss) && isValidRate(raw.idle.output)) {
    return {
      currency,
      peak,
      idle: {
        inputCacheHit: Number(raw.idle.inputCacheHit),
        inputCacheMiss: Number(raw.idle.inputCacheMiss),
        output: Number(raw.idle.output),
      },
    };
  }
  return {
    currency,
    peak,
    idle: {
      inputCacheHit: peak.inputCacheHit / 2,
      inputCacheMiss: peak.inputCacheMiss / 2,
      output: peak.output / 2,
    },
  };
}

/**
 * Resolve pricing entry for `modelId` (exact match first, then bare model id after
 * `provider/` prefix). Never guesses or fuzzy-matches unknown models.
 * @param {unknown} modelId
 * @param {{ customPrices?: Record<string, any> }} [options]
 * @returns {{ matchedModel: string, currency: 'CNY' | 'USD', peak: { inputCacheHit: number, inputCacheMiss: number, output: number }, idle: { inputCacheHit: number, inputCacheMiss: number, output: number }, source: 'custom' | 'official' } | null}
 */
export function resolveModelPricing(modelId, options = {}) {
  if (typeof modelId !== 'string') return null;
  const trimmed = modelId.trim();
  if (!trimmed) return null;
  const slashIdx = trimmed.indexOf('/');
  const bare = slashIdx >= 0 ? trimmed.slice(slashIdx + 1).trim() : trimmed;
  if (!bare) return null;

  const customPrices = options?.customPrices;
  if (customPrices && typeof customPrices === 'object') {
    for (const candidate of [trimmed, bare]) {
      const customKey = Object.keys(customPrices).find((k) => k.toLowerCase() === candidate.toLowerCase());
      if (customKey) {
        const parsed = normalizeCustomEntry(customPrices[customKey]);
        if (parsed) {
          return { matchedModel: customKey, ...parsed, source: 'custom' };
        }
      }
    }
  }

  const needle = bare.toLowerCase();
  const official = MODEL_PRICING_TABLE.find((entry) => entry.model.toLowerCase() === needle);
  if (!official) return null;
  return {
    matchedModel: official.model,
    currency: /** @type {'CNY' | 'USD'} */ (official.currency),
    peak: official.peak,
    idle: official.idle,
    source: 'official',
  };
}

/**
 * Extract the 4 disjoint token buckets from either camelCase (`inputTokens`) or
 * short (`input`) usage payloads.
 * @param {any} usage
 */
function extractUsageBuckets(usage) {
  if (!usage || typeof usage !== 'object') {
    return { input: 0, cacheWrite: 0, cacheRead: 0, output: 0 };
  }
  return {
    input: sanitizeTokenCount(usage.inputTokens ?? usage.input),
    cacheWrite: sanitizeTokenCount(usage.cacheWriteTokens ?? usage.cacheWrite),
    cacheRead: sanitizeTokenCount(usage.cacheReadTokens ?? usage.cacheRead),
    output: sanitizeTokenCount(usage.outputTokens ?? usage.output),
  };
}

/**
 * Calculate model usage cost in USD.
 * Unknown models strictly return `{ costUsd: null, costKnown: false, matchedModel: null }`
 * without fabricating a zero cost.
 *
 * @param {{
 *   inputTokens?: number,
 *   cacheReadTokens?: number,
 *   cacheWriteTokens?: number,
 *   outputTokens?: number,
 *   input?: number,
 *   cacheRead?: number,
 *   cacheWrite?: number,
 *   output?: number,
 * } | null | undefined} usage
 * @param {string | null | undefined} modelId
 * @param {{
 *   isPeak?: boolean,
 *   at?: number,
 *   peakValley?: boolean,
 *   customPrices?: Record<string, any>,
 *   cnyPerUsd?: number,
 * }} [options]
 * @returns {{ costUsd: number | null, costKnown: boolean, matchedModel: string | null }}
 */
export function calculateModelUsageCost(usage, modelId, options = {}) {
  const resolved = resolveModelPricing(modelId, options);
  if (!resolved) {
    return { costUsd: null, costKnown: false, matchedModel: null };
  }

  const peakValley = options?.peakValley !== false;
  const usePeak = !peakValley
    ? true
    : (typeof options?.isPeak === 'boolean'
        ? options.isPeak
        : (typeof options?.at === 'number' ? isPeakBillingTime(options.at) : true));
  const rates = usePeak ? resolved.peak : resolved.idle;

  const buckets = extractUsageBuckets(usage);
  const missTokens = buckets.input + buckets.cacheWrite;
  const hitTokens = buckets.cacheRead;
  const outTokens = buckets.output;

  const hitMicro = Math.round(rates.inputCacheHit * MICRO_SCALE);
  const missMicro = Math.round(rates.inputCacheMiss * MICRO_SCALE);
  const outMicro = Math.round(rates.output * MICRO_SCALE);

  // Products are in 1e-12 currency units (tokens * 1e-6 per million * 1e-6 micro scale).
  const totalNative = (missTokens * missMicro + hitTokens * hitMicro + outTokens * outMicro)
    / (TOKENS_PER_MILLION * MICRO_SCALE);

  const cnyPerUsd = isValidRate(options?.cnyPerUsd) && Number(options.cnyPerUsd) > 0
    ? Number(options.cnyPerUsd)
    : DEFAULT_CNY_PER_USD;
  const rawUsd = resolved.currency === 'CNY' ? totalNative / cnyPerUsd : totalNative;
  const costUsd = Number(Math.max(0, rawUsd).toFixed(8));

  return {
    costUsd,
    costKnown: true,
    matchedModel: resolved.matchedModel,
  };
}
