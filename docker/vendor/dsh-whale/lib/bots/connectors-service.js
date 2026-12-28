/**
 * Bot Connectors (all 9 `dsh-im` channels + multi-bot IM routing + HMAC-SHA256
 * signed Webhooks) and Who-Can-Ask Access Approval service.
 */
import crypto from 'node:crypto';
import {
  BOT_IM_CHANNELS,
  BOT_LIMITS,
  BOT_WEBHOOK_MAX_SKEW_SEC,
  BOT_WEBHOOK_RATE_LIMIT_PER_MIN,
} from '../../src/shared/index.js';
import {
  botMetaDir,
  readImRoutes,
  readWebhookCredentials,
  writeImRoutes,
  writeWebhookCredentials,
} from './fs-home.js';
import {
  IM_CHANNEL_CARD_CAPABILITIES,
  IM_ROUTES_SCHEMA_VERSION,
  buildPersistedRouteEntry,
  buildRouteKey,
  formatConnectorChannelView,
  hydrateRouteEntry,
  inspectLocalImChannels,
  resolveTasksEnabled,
} from './im-routes.js';

export { IM_CHANNEL_CARD_CAPABILITIES, inspectLocalImChannels };

const RATE_WINDOW_MS = 60_000;
const MAX_IP_RATE_BUCKETS = 4096;
const MAX_WEBHOOK_RATE_BUCKETS = 2048;
const HEX_SIG_RE = /^(?:(?:sha256|v1)=)?([0-9a-f]{64})$/iu;

/**
 * Bounded LRU/TTL sliding-window rate limiter preventing unbounded memory growth.
 * @param {{ maxPerWindow: number, windowMs?: number, maxKeys?: number }} options
 */
export function createBoundedRateLimiter({ maxPerWindow, windowMs = RATE_WINDOW_MS, maxKeys = MAX_WEBHOOK_RATE_BUCKETS }) {
  /** @type {Map<string, number[]>} */
  const buckets = new Map();
  const limit = Math.max(1, Math.trunc(maxPerWindow));
  const cap = Math.max(1, Math.trunc(maxKeys));

  /** @param {number} now */
  function evictIfNeeded(now) {
    const cutoff = now - windowMs;
    for (const [key, stamps] of buckets) {
      if (buckets.size < cap) break;
      if ((stamps[stamps.length - 1] ?? 0) <= cutoff) buckets.delete(key);
      else break;
    }
    while (buckets.size >= cap) {
      const oldest = buckets.keys().next().value;
      if (oldest === undefined) break;
      buckets.delete(oldest);
    }
  }

  return {
    /** @param {string} key @param {number} [now] */
    check(key, now = Date.now()) {
      const k = cleanStr(key) || 'unknown';
      const cutoff = now - windowMs;
      const existing = buckets.get(k);
      const active = existing ? existing.filter((ts) => ts > cutoff) : [];
      if (existing) buckets.delete(k);
      else if (buckets.size >= cap) evictIfNeeded(now);
      if (active.length >= limit) {
        buckets.set(k, active);
        return { allowed: false, retryAfterSec: Math.ceil(Math.max(1000, active[0] + windowMs - now) / 1000) };
      }
      active.push(now);
      buckets.set(k, active);
      return { allowed: true, retryAfterSec: 0 };
    },
    /** @param {string} key */
    delete(key) { buckets.delete(cleanStr(key)); },
    size() { return buckets.size; },
  };
}

/** @param {unknown} value */
const cleanStr = (value) => (typeof value === 'string' && value.trim() ? value.trim() : '');

/** @param {any} raw */
export function normalizeWebhookContains(raw) {
  if (raw === null || raw === undefined) return null;
  if (typeof raw === 'string') {
    return raw.trim() ? raw : null;
  }
  if (Array.isArray(raw)) {
    /** @type {string[]} */
    const out = [];
    const seen = new Set();
    for (const item of raw) {
      if (typeof item !== 'string' || !item.trim() || seen.has(item)) continue;
      seen.add(item);
      out.push(item);
    }
    return out.length > 0 ? out : null;
  }
  return null;
}

/** @param {any} value @param {string[]} out @param {number} [depth] */
function collectJsonSearchTexts(value, out, depth = 0) {
  if (depth > 20 || value === null || value === undefined) return;
  if (typeof value === 'string') { out.push(value); return; }
  if (typeof value === 'number' || typeof value === 'boolean') { out.push(String(value)); return; }
  if (Array.isArray(value)) {
    for (const item of value) collectJsonSearchTexts(item, out, depth + 1);
    return;
  }
  if (typeof value === 'object') {
    for (const [k, v] of Object.entries(value)) { out.push(k); collectJsonSearchTexts(v, out, depth + 1); }
  }
}

/** @param {string | Buffer | null} rawBody @param {any} payload @param {string[]} candidates */
function appendRawBodyCandidates(rawBody, payload, candidates) {
  const rawText = Buffer.isBuffer(rawBody)
    ? rawBody.toString('utf8')
    : (typeof rawBody === 'string' ? rawBody : (typeof payload === 'string' ? payload : ''));
  if (!rawText) return;
  candidates.push(rawText);
  const trimmed = rawText.trim();
  if (trimmed.startsWith('{') || trimmed.startsWith('[') || trimmed.startsWith('"')) {
    try { collectJsonSearchTexts(JSON.parse(trimmed), candidates); } catch { /* Non-JSON payload uses raw text matching only. */ }
  }
}

/** @param {any} payload @param {string | Buffer | null} rawBody @param {string[]} candidates */
function appendPayloadCandidates(payload, rawBody, candidates) {
  if (payload === null || payload === undefined) return;
  if (typeof payload !== 'string') {
    collectJsonSearchTexts(payload, candidates);
    try { candidates.push(JSON.stringify(payload)); } catch { /* Ignore unstringifiable objects. */ }
    return;
  }
  if (!rawBody && payload.trim().startsWith('"')) {
    try { collectJsonSearchTexts(JSON.parse(payload), candidates); } catch { /* Ignore non-JSON scalar string. */ }
  }
}

/**
 * Evaluate optional webhook `contains` filter (string or array of substrings)
 * against both the raw serialized payload AND JSON-parsed unescaped text.
 * @param {{ contains?: string | string[] | null, rawBody?: string | Buffer | null, payload?: any }} params
 * @returns {boolean}
 */
export function matchesWebhookContains({ contains = null, rawBody = null, payload = null } = {}) {
  const normalized = normalizeWebhookContains(contains);
  if (!normalized) return true;
  const filters = Array.isArray(normalized) ? normalized : [normalized];
  if (filters.length === 0) return true;

  /** @type {string[]} */
  const candidates = [];
  appendRawBodyCandidates(rawBody, payload, candidates);
  appendPayloadCandidates(payload, rawBody, candidates);
  return filters.some((needle) => candidates.some((text) => text.includes(needle)));
}

/** @param {any} webhooks */
function sanitizeWebhooksForView(webhooks) {
  return (Array.isArray(webhooks) ? webhooks : []).map((w) => ({
    id: String(w.id ?? ''),
    name: String(w.name ?? 'Webhook'),
    enabled: w.enabled !== false,
    path: `/dsh-bots/webhooks/${encodeURIComponent(String(w.id ?? ''))}`,
    hasSecret: Boolean(w.secretHash || w.secret),
    automationId: w.automationId ?? null,
    contains: normalizeWebhookContains(w.contains),
    createdAt: w.createdAt ?? null,
  }));
}

/** @param {string | Buffer | Uint8Array | null | undefined} rawBody */
function toRawBodyBuffer(rawBody) {
  if (Buffer.isBuffer(rawBody)) return rawBody;
  if (rawBody instanceof Uint8Array) return Buffer.from(rawBody.buffer, rawBody.byteOffset, rawBody.byteLength);
  return Buffer.from(String(rawBody ?? ''), 'utf8');
}

/**
 * Compute canonical `HMAC-SHA256(secret, `${timestamp}.${rawBody}`)` hex signature without UTF-8 loss.
 * @param {{ secret: string, timestamp: string | number, rawBody: string | Buffer | Uint8Array }} input
 */
export function signWebhookPayload({ secret, timestamp, rawBody }) {
  const tsStr = String(timestamp ?? '').trim();
  const bodyBuf = toRawBodyBuffer(rawBody);
  return crypto.createHmac('sha256', String(secret)).update(`${tsStr}.`, 'utf8').update(bodyBuf).digest('hex');
}

/** @param {string} expectedHex @param {string} providedHeader */
function verifyHmacSignature(expectedHex, providedHeader) {
  const match = HEX_SIG_RE.exec(cleanStr(providedHeader));
  if (!match) return false;
  const expectedBuf = Buffer.from(expectedHex, 'hex');
  const providedBuf = Buffer.from(match[1].toLowerCase(), 'hex');
  if (expectedBuf.length !== providedBuf.length) return false;
  return crypto.timingSafeEqual(providedBuf, expectedBuf);
}

/** @param {string | number} rawTimestamp */
function parseTimestampSeconds(rawTimestamp) {
  const raw = String(rawTimestamp ?? '').trim();
  if (!raw || !/^\d+(?:\.\d+)?$/u.test(raw)) return null;
  const num = Number(raw);
  if (!Number.isFinite(num) || num <= 0) return null;
  const seconds = num > 1e12 ? Math.floor(num / 1000) : Math.trunc(num);
  return { raw, seconds };
}

/**
 * @param {any} rawInput
 * @returns {{ ok: true, webhookId: string, eventId: string, signature: string, rawBody: any } | { ok: false, rejection: Record<string, any> }}
 */
function validateWebhookEnvelope(rawInput) {
  const webhookId = cleanStr(rawInput?.webhookId);
  const eventId = cleanStr(rawInput?.eventId);
  const signature = cleanStr(rawInput?.signature);
  const rawBody = rawInput?.rawBody;
  if (!webhookId || !eventId || !signature || rawBody === undefined || rawBody === null) {
    return {
      ok: false,
      rejection: { ok: false, status: 400, code: 'invalid_webhook_headers', error: 'Missing required webhook headers or body' },
    };
  }
  return { ok: true, webhookId, eventId, signature, rawBody };
}

/**
 * Create the Bot Connectors, IM Multi-Bot Routing, Signed Webhook, and Access Request service.
 * @param {{
 *   dshHome: string,
 *   botsStore: any,
 *   workStore: any,
 *   eventBus: any,
 *   groupsStore?: any,
 *   onBotUpdated?: (bot: any) => void,
 *   webhookMaxSkewSec?: number,
 *   webhookRateLimitPerMin?: number,
 *   webhookIpRateLimitPerMin?: number,
 *   webhookIpRateMaxKeys?: number,
 *   webhookRateMaxKeys?: number,
 * }} deps
 */
export function createConnectorsService(deps) {
  const { dshHome, botsStore, workStore, eventBus, groupsStore = null } = deps;
  const metaRoot = botMetaDir(dshHome);
  const maxSkewSec = typeof deps.webhookMaxSkewSec === 'number' && Number.isFinite(deps.webhookMaxSkewSec)
    ? deps.webhookMaxSkewSec
    : BOT_WEBHOOK_MAX_SKEW_SEC;
  const rateLimitPerMin = typeof deps.webhookRateLimitPerMin === 'number' && Number.isFinite(deps.webhookRateLimitPerMin)
    ? deps.webhookRateLimitPerMin
    : BOT_WEBHOOK_RATE_LIMIT_PER_MIN;
  const ipRateLimitPerMin = typeof deps.webhookIpRateLimitPerMin === 'number' && Number.isFinite(deps.webhookIpRateLimitPerMin)
    ? deps.webhookIpRateLimitPerMin
    : Math.max(rateLimitPerMin * 4, 120);
  const ipRateBuckets = createBoundedRateLimiter({
    maxPerWindow: ipRateLimitPerMin,
    windowMs: RATE_WINDOW_MS,
    maxKeys: deps.webhookIpRateMaxKeys ?? MAX_IP_RATE_BUCKETS,
  });
  const webhookRateBuckets = createBoundedRateLimiter({
    maxPerWindow: rateLimitPerMin,
    windowMs: RATE_WINDOW_MS,
    maxKeys: deps.webhookRateMaxKeys ?? MAX_WEBHOOK_RATE_BUCKETS,
  });

  /** @param {string} botId @param {string} webhookId @param {Record<string, any>} creds */
  function assertWebhookIdAvailable(botId, webhookId, creds) {
    if (creds[webhookId] && creds[webhookId].botId && creds[webhookId].botId !== botId) {
      throw Object.assign(new Error(`Webhook id already owned by another bot: ${webhookId}`), { code: 'already_exists' });
    }
    for (const other of botsStore.listBots?.() ?? []) {
      if (!other || other.id === botId) continue;
      if (Array.isArray(other.connectors?.webhooks) && other.connectors.webhooks.some((/** @type {any} */ w) => w.id === webhookId)) {
        throw Object.assign(new Error(`Webhook id already owned by another bot: ${webhookId}`), { code: 'already_exists' });
      }
    }
  }

  /** @param {string} botId @param {string | null} automationId */
  function assertWebhookAutomationOwnership(botId, automationId) {
    if (!automationId || typeof workStore?.getAutomation !== 'function') return;
    const targetAuto = workStore.getAutomation(automationId);
    if (targetAuto && targetAuto.botId && targetAuto.botId !== botId) {
      throw Object.assign(new Error(`Automation ${automationId} belongs to a different bot`), { code: 'bot_mismatch' });
    }
  }

  /** @param {string} botId */
  function requireBot(botId) {
    const bot = botsStore.getBot(botId);
    if (!bot) throw Object.assign(new Error(`Bot not found: ${botId}`), { code: 'bot_not_found' });
    return bot;
  }

  /** @param {string} groupId */
  function requireGroup(groupId) {
    if (!groupsStore || typeof groupsStore.getGroup !== 'function') {
      return { id: groupId, name: groupId };
    }
    const group = groupsStore.getGroup(groupId);
    if (!group) throw Object.assign(new Error(`Group not found: ${groupId}`), { code: 'group_not_found' });
    return group;
  }

  function listChannelBotRoutes() {
    const doc = readImRoutes(metaRoot);
    const rawRoutes = doc.routes && typeof doc.routes === 'object' ? doc.routes : {};
    const channelSettings = doc.channelSettings && typeof doc.channelSettings === 'object' ? doc.channelSettings : {};
    const fallbackTs = doc.updatedAt ?? 0;
    /** @type {Record<string, any>} */
    const hydrated = {};
    /** @type {Array<any>} */
    const items = [];
    for (const [routeKey, entry] of Object.entries(rawRoutes)) {
      if (!entry || typeof entry !== 'object') continue;
      const resolved = hydrateRouteEntry(routeKey, entry, botsStore, groupsStore, fallbackTs, channelSettings);
      hydrated[routeKey] = resolved;
      items.push(resolved);
    }
    return { version: doc.version ?? 1, updatedAt: fallbackTs, routes: hydrated, items, channelSettings };
  }

  /** @param {string} routeKey @param {Record<string, any>} channelSettings @param {boolean | undefined} tasksEnabled @param {number} now */
  function applyTaskSetting(routeKey, channelSettings, tasksEnabled, now) {
    if (typeof tasksEnabled !== 'boolean') return;
    const prevSetting = channelSettings[routeKey] && typeof channelSettings[routeKey] === 'object' ? channelSettings[routeKey] : {};
    channelSettings[routeKey] = { ...prevSetting, tasksEnabled, updatedAt: now };
  }

  /** @param {{ routeKey: string, channel: string, accountId: string | null, targetKind: 'bot' | 'group', routes: Record<string, any>, channelSettings: Record<string, any>, prev: any, now: number }} ctx */
  function clearChannelRoute({ routeKey, channel, accountId, targetKind, routes, channelSettings, prev, now }) {
    delete routes[routeKey];
    writeImRoutes(metaRoot, { version: IM_ROUTES_SCHEMA_VERSION, routes, channelSettings, updatedAt: now });
    eventBus.emit({ ...(prev?.botId ? { botIds: [prev.botId] } : {}), kinds: ['bot', 'threads', 'groups'] });
    return {
      routeKey,
      channel,
      accountId,
      targetKind,
      botId: null,
      groupId: null,
      removed: Boolean(prev),
      routes,
    };
  }

  /**
   * @param {{
   *   channel?: string,
   *   accountId?: string | null,
   *   targetKind?: 'bot' | 'group' | null,
   *   botId?: string | null,
   *   groupId?: string | null,
   *   threadId?: string | null,
   *   tasksEnabled?: boolean,
   * }} [params]
   * @param {number} [now]
   */
  function setChannelBotRoute(params = {}, now = Date.now()) {
    const { channel: normChannel, accountId: normAccount, routeKey } = buildRouteKey(params.channel ?? '', params.accountId ?? null);
    const doc = readImRoutes(metaRoot);
    const routes = doc.routes && typeof doc.routes === 'object' ? { ...doc.routes } : {};
    const channelSettings = doc.channelSettings && typeof doc.channelSettings === 'object' ? { ...doc.channelSettings } : {};
    const cleanBotId = cleanStr(params.botId);
    const cleanGroupId = cleanStr(params.groupId);
    const prev = routes[routeKey] ?? null;

    applyTaskSetting(routeKey, channelSettings, params.tasksEnabled, now);
    const effectiveTasksEnabled = resolveTasksEnabled({
      explicit: params.tasksEnabled,
      entryTasksEnabled: prev?.tasksEnabled,
      settingTasksEnabled: channelSettings[routeKey]?.tasksEnabled,
    });
    const resolvedKind = params.targetKind === 'group' || (!cleanBotId && Boolean(cleanGroupId)) ? 'group' : 'bot';
    const targetId = resolvedKind === 'group' ? cleanGroupId : cleanBotId;

    if (!targetId) {
      return clearChannelRoute({
        routeKey,
        channel: normChannel,
        accountId: normAccount,
        targetKind: resolvedKind,
        routes,
        channelSettings,
        prev,
        now,
      });
    }

    const bot = resolvedKind === 'bot' ? requireBot(targetId) : null;
    const group = resolvedKind === 'group' ? requireGroup(targetId) : null;
    const entry = buildPersistedRouteEntry({
      channel: normChannel,
      accountId: normAccount,
      targetKind: resolvedKind,
      bot,
      group,
      threadId: cleanStr(params.threadId),
      tasksEnabled: effectiveTasksEnabled,
      now,
    });
    routes[routeKey] = entry;
    writeImRoutes(metaRoot, { version: IM_ROUTES_SCHEMA_VERSION, routes, channelSettings, updatedAt: now });
    eventBus.emit(bot ? { botIds: [bot.id], kinds: ['bot', 'threads'] } : { kinds: ['bot', 'threads', 'groups'] });
    return { routeKey, route: entry, routes };
  }

  /** @param {{ channel?: string, accountId?: string | null, enabled?: boolean }} [params] @param {number} [now] */
  function setChannelTaskEnabled(params = {}, now = Date.now()) {
    const { channel = '', accountId = null, enabled = true } = params;
    const { channel: normChannel, accountId: normAccount, routeKey } = buildRouteKey(channel, accountId);
    const doc = readImRoutes(metaRoot);
    const routes = doc.routes && typeof doc.routes === 'object' ? { ...doc.routes } : {};
    const channelSettings = doc.channelSettings && typeof doc.channelSettings === 'object' ? { ...doc.channelSettings } : {};
    const tasksEnabled = enabled !== false;
    channelSettings[routeKey] = {
      ...(channelSettings[routeKey] && typeof channelSettings[routeKey] === 'object' ? channelSettings[routeKey] : {}),
      tasksEnabled,
      updatedAt: now,
    };
    if (routes[routeKey] && typeof routes[routeKey] === 'object') {
      routes[routeKey] = { ...routes[routeKey], tasksEnabled, updatedAt: now };
    }
    writeImRoutes(metaRoot, { version: IM_ROUTES_SCHEMA_VERSION, routes, channelSettings, updatedAt: now });
    eventBus.emit({ kinds: ['bot', 'threads'] });
    return { routeKey, channel: normChannel, accountId: normAccount, tasksEnabled };
  }

  /** @param {any} bot @param {number} [now] */
  function syncBotImRoutes(bot, now = Date.now()) {
    if (!bot?.id) return false;
    const doc = readImRoutes(metaRoot);
    const routes = doc.routes && typeof doc.routes === 'object' ? { ...doc.routes } : {};
    const channelSettings = doc.channelSettings && typeof doc.channelSettings === 'object' ? doc.channelSettings : {};
    let changed = false;
    for (const [key, entry] of Object.entries(routes)) {
      if (!entry || entry.targetKind === 'group' || entry.botId !== bot.id) continue;
      const nextSession = bot.chatSessionId ?? '';
      const nextEnabled = !bot.paused;
      if (entry.sessionId !== nextSession || entry.enabled !== nextEnabled || entry.botName !== bot.name) {
        routes[key] = { ...entry, targetKind: 'bot', botName: bot.name, sessionId: nextSession, enabled: nextEnabled, updatedAt: now };
        changed = true;
      }
    }
    if (!changed) return false;
    writeImRoutes(metaRoot, { version: doc.version ?? IM_ROUTES_SCHEMA_VERSION, routes, channelSettings, updatedAt: now });
    return true;
  }

  /** @param {string} botId */
  function listConnectors(botId) {
    const bot = requireBot(botId);
    const imChannels = inspectLocalImChannels(dshHome);
    const bound = bot.connectors && typeof bot.connectors === 'object' ? bot.connectors : {};
    const allRouteDoc = listChannelBotRoutes();
    const botRoutes = allRouteDoc.items.filter((r) => r.targetKind !== 'group' && r.botId === bot.id);
    return {
      botId: bot.id,
      imDefault: bot.imDefault === true,
      imChannels: imChannels.map((ch) => formatConnectorChannelView({ ch, bot, bound, botRoutes, allRouteDoc })),
      imRoutes: botRoutes,
      allRoutes: allRouteDoc.routes,
      webhooks: sanitizeWebhooksForView(bound.webhooks),
    };
  }

  /** @param {string} botId */
  function listWebhooks(botId) {
    const bot = requireBot(botId);
    const bound = bot.connectors && typeof bot.connectors === 'object' ? bot.connectors : {};
    return sanitizeWebhooksForView(bound.webhooks);
  }

  /** @param {string} botId @param {Record<string, any>} [params] @param {number} [now] */
  function createWebhook(botId, params = {}, now = Date.now()) {
    const bot = requireBot(botId);
    const prev = bot.connectors && typeof bot.connectors === 'object' ? bot.connectors : {};
    const existing = Array.isArray(prev.webhooks) ? [...prev.webhooks] : [];
    if (existing.length >= 16) {
      throw Object.assign(new Error('Maximum 16 webhooks per bot exceeded'), { code: 'invalid_argument' });
    }
    const id = cleanStr(params.id) || `wh_${crypto.randomBytes(6).toString('hex')}`;
    if (existing.some((w) => w.id === id)) {
      throw Object.assign(new Error(`Webhook already exists: ${id}`), { code: 'already_exists' });
    }
    const creds = readWebhookCredentials(metaRoot);
    assertWebhookIdAvailable(bot.id, id, creds);
    const automationId = cleanStr(params.automationId) || null;
    assertWebhookAutomationOwnership(bot.id, automationId);
    const secret = cleanStr(params.secret) || crypto.randomBytes(32).toString('hex');
    creds[id] = { botId: bot.id, secret, createdAt: now, updatedAt: now };
    writeWebhookCredentials(metaRoot, creds);

    const normalizedContains = normalizeWebhookContains(params.contains);
    const record = {
      id,
      name: String(params.name || 'Webhook').trim().slice(0, 80) || 'Webhook',
      enabled: params.enabled !== false,
      secretHash: crypto.createHash('sha256').update(secret).digest('hex'),
      automationId,
      ...(normalizedContains !== null ? { contains: normalizedContains } : {}),
      createdAt: now,
    };
    const updated = botsStore.updateBot(bot.id, { connectors: { ...prev, webhooks: [...existing, record] } });
    deps.onBotUpdated?.(updated);
    eventBus.emit({ botIds: [bot.id], kinds: ['bot', 'threads'] });
    return { webhook: sanitizeWebhooksForView([record])[0], secret };
  }

  /** @param {string} botId @param {string} webhookId */
  function deleteWebhook(botId, webhookId) {
    const bot = requireBot(botId);
    const cleanId = cleanStr(webhookId);
    if (!cleanId) throw Object.assign(new Error('webhookId is required'), { code: 'invalid_argument' });
    const prev = bot.connectors && typeof bot.connectors === 'object' ? bot.connectors : {};
    const existing = Array.isArray(prev.webhooks) ? prev.webhooks : [];
    const nextWebhooks = existing.filter((/** @type {any} */ w) => w.id !== cleanId);
    const deleted = nextWebhooks.length !== existing.length;

    const creds = readWebhookCredentials(metaRoot);
    if (creds[cleanId] && creds[cleanId].botId === bot.id) {
      delete creds[cleanId];
      writeWebhookCredentials(metaRoot, creds);
      webhookRateBuckets.delete(cleanId);
    }
    if (deleted) {
      const updated = botsStore.updateBot(bot.id, { connectors: { ...prev, webhooks: nextWebhooks } });
      deps.onBotUpdated?.(updated);
      eventBus.emit({ botIds: [bot.id], kinds: ['bot', 'threads'] });
    }
    return { deleted, webhookId: cleanId };
  }

  /** @param {string} botId @param {Array<any>} rawWebhooks */
  function syncWebhooksPatch(botId, rawWebhooks) {
    const creds = readWebhookCredentials(metaRoot);
    const keepIds = new Set();
    const prepared = rawWebhooks.slice(0, 16).map((/** @type {any} */ w) => {
      const id = cleanStr(w.id) || `wh_${crypto.randomBytes(6).toString('hex')}`;
      if (keepIds.has(id)) {
        throw Object.assign(new Error(`Duplicate webhook id in patch: ${id}`), { code: 'webhook_conflict' });
      }
      keepIds.add(id);
      assertWebhookIdAvailable(botId, id, creds);
      const automationId = cleanStr(w.automationId) || null;
      assertWebhookAutomationOwnership(botId, automationId);
      return { w, id, automationId };
    });
    let credsDirty = false;
    const sanitized = prepared.map(({ w, id, automationId }) => {
      let secretHash = w.secretHash ?? null;
      const rawSecret = cleanStr(w.secret);
      if (rawSecret) {
        creds[id] = { botId, secret: rawSecret, createdAt: w.createdAt ?? Date.now(), updatedAt: Date.now() };
        secretHash = crypto.createHash('sha256').update(rawSecret).digest('hex');
        credsDirty = true;
      }
      const normalizedContains = normalizeWebhookContains(w.contains);
      return {
        id,
        name: String(w.name || 'Webhook').trim().slice(0, 80) || 'Webhook',
        enabled: w.enabled !== false,
        secretHash,
        automationId,
        ...(normalizedContains !== null ? { contains: normalizedContains } : {}),
        createdAt: w.createdAt ?? Date.now(),
      };
    });
    for (const [credId, entry] of Object.entries(creds)) {
      if (entry?.botId === botId && !keepIds.has(credId)) {
        delete creds[credId];
        webhookRateBuckets.delete(credId);
        credsDirty = true;
      }
    }
    if (credsDirty) writeWebhookCredentials(metaRoot, creds);
    return sanitized;
  }

  /** @param {string} botId @param {Record<string, any>} [patch] */
  function updateConnectors(botId, patch = {}) {
    const bot = requireBot(botId);
    const prev = bot.connectors && typeof bot.connectors === 'object' ? bot.connectors : {};
    const nextConnectors = {
      ...prev,
      ...(patch.im && typeof patch.im === 'object' ? { im: { ...(prev.im ?? {}), ...patch.im } } : {}),
    };
    if (Array.isArray(patch.webhooks)) {
      nextConnectors.webhooks = syncWebhooksPatch(bot.id, patch.webhooks);
    }
    /** @type {Record<string, any>} */
    const botPatch = { connectors: nextConnectors };
    if (typeof patch.imDefault === 'boolean') botPatch.imDefault = patch.imDefault;
    const updated = botsStore.updateBot(bot.id, botPatch);
    deps.onBotUpdated?.(updated);
    eventBus.emit({ botIds: [bot.id], kinds: ['bot', 'threads'] });
    return listConnectors(bot.id);
  }

  /** @param {string} sourceIp @param {number} [now] */
  function checkWebhookIpRateLimit(sourceIp, now = Date.now()) {
    return ipRateBuckets.check(sourceIp, now);
  }

  /** @param {string} webhookId @param {number} now */
  function checkWebhookRateLimit(webhookId, now) {
    return webhookRateBuckets.check(webhookId, now);
  }

  /** @param {string} webhookId */
  function resolveWebhookConfig(webhookId) {
    const cred = readWebhookCredentials(metaRoot)[webhookId];
    if (!cred || typeof cred !== 'object' || !cleanStr(cred.secret) || !cleanStr(cred.botId)) return null;
    const bot = botsStore.getBot(cred.botId);
    if (!bot) return null;
    const hooks = Array.isArray(bot.connectors?.webhooks) ? bot.connectors.webhooks : [];
    return { bot, cred, meta: hooks.find((/** @type {any} */ w) => w.id === webhookId) ?? null };
  }

  /**
   * @param {any} timestamp
   * @param {number} now
   * @returns {{ ok: true, parsedTs: { raw: string, seconds: number } } | { ok: false, rejection: Record<string, any> }}
   */
  function checkWebhookTimestamp(timestamp, now) {
    const parsedTs = parseTimestampSeconds(timestamp);
    if (!parsedTs) {
      return { ok: false, rejection: { ok: false, status: 401, code: 'invalid_timestamp', error: 'Invalid x-whale-timestamp header' } };
    }
    const skewSec = Math.abs(Math.floor(now / 1000) - parsedTs.seconds);
    if (skewSec > maxSkewSec) {
      return {
        ok: false,
        rejection: { ok: false, status: 401, code: 'timestamp_out_of_window', skewSec, error: `Webhook timestamp skew (${skewSec}s) exceeds ±${maxSkewSec}s` },
      };
    }
    return { ok: true, parsedTs };
  }

  /** @param {Record<string, any>} [input] */
  function verifyInboundWebhook(input = {}) {
    const now = typeof input?.now === 'number' && Number.isFinite(input.now) ? input.now : Date.now();
    if (input?.sourceIp && input?.ipRateChecked !== true) {
      const ipRate = checkWebhookIpRateLimit(input.sourceIp, now);
      if (!ipRate.allowed) {
        return { ok: false, status: 429, code: 'rate_limited', retryAfterSec: ipRate.retryAfterSec, error: `Webhook IP rate limit exceeded (${ipRateLimitPerMin} req/min)` };
      }
    }
    const env = validateWebhookEnvelope(input);
    if (!env.ok) return env.rejection;
    const tsCheck = checkWebhookTimestamp(input.timestamp, now);
    if (!tsCheck.ok) return tsCheck.rejection;
    const resolved = resolveWebhookConfig(env.webhookId);
    if (!resolved) return { ok: false, status: 404, code: 'webhook_not_found', error: `Unknown webhook: ${env.webhookId}` };
    if (resolved.meta?.enabled === false) {
      return { ok: false, status: 403, code: 'webhook_disabled', error: `Webhook is disabled: ${env.webhookId}` };
    }
    const rawBodyBuf = toRawBodyBuffer(env.rawBody);
    const expectedHex = signWebhookPayload({ secret: resolved.cred.secret, timestamp: tsCheck.parsedTs.raw, rawBody: rawBodyBuf });
    if (!verifyHmacSignature(expectedHex, env.signature)) {
      return { ok: false, status: 401, code: 'invalid_signature', error: 'Invalid webhook HMAC-SHA256 signature' };
    }
    const rate = checkWebhookRateLimit(env.webhookId, now);
    if (!rate.allowed) {
      return { ok: false, status: 429, code: 'rate_limited', retryAfterSec: rate.retryAfterSec, error: `Webhook rate limit exceeded (${rateLimitPerMin} req/min)` };
    }
    const payloadSha256 = crypto.createHash('sha256').update(rawBodyBuf).digest('hex');
    const configuredContains = normalizeWebhookContains(resolved.meta?.contains);
    const containsMatched = matchesWebhookContains({ contains: configuredContains, rawBody: rawBodyBuf });
    return {
      ok: true, status: 200, botId: resolved.bot.id, webhookId: env.webhookId, eventId: env.eventId,
      signatureTs: tsCheck.parsedTs.seconds, automationId: resolved.meta?.automationId ?? null,
      contains: configuredContains, containsMatched, filtered: !containsMatched, payloadSha256,
    };
  }

  function listAccessRequests({ botId = null, status = null } = {}) {
    return workStore.listAccessRequests({ botId, status });
  }

  /** @param {string} botId @param {any} req */
  function grantMemberToBot(botId, req) {
    const bot = botsStore.getBot(botId);
    if (!bot) return;
    const members = Array.isArray(bot.members) ? [...bot.members] : [];
    const exists = members.some((m) => m.id === req.requesterId && (m.source ?? null) === (req.source ?? null));
    if (exists || members.length >= BOT_LIMITS.maxMembers) return;
    members.push({
      id: req.requesterId,
      name: req.requesterName || req.requesterId,
      source: req.source,
      ...(req.workspaceId ? { workspaceId: req.workspaceId } : {}),
    });
    const updated = botsStore.updateBot(bot.id, { members });
    deps.onBotUpdated?.(updated);
  }

  /** @param {{ id: string, decision: string, decidedBy?: string }} params */
  function decideAccessRequest({ id, decision, decidedBy = 'owner' }) {
    const decided = workStore.decideAccessRequest(id, { decision, decidedBy });
    if (decided.status === 'granted') grantMemberToBot(decided.botId, decided);
    eventBus.emit({ botIds: [decided.botId], kinds: ['access', 'bot'] });
    return decided;
  }

  /** @param {{ token: string, decision?: string, decidedBy?: string }} params */
  function redeemAccessToken({ token, decision = 'granted', decidedBy = 'owner' }) {
    const decided = workStore.redeemAccessToken(token, { decision, decidedBy });
    if (decided.status === 'granted') grantMemberToBot(decided.botId, decided);
    eventBus.emit({ botIds: [decided.botId], kinds: ['access', 'bot'] });
    return decided;
  }

  /**
   * Remove all webhook credentials, rate-limit buckets, and direct IM routes owned by `botId`.
   * @param {string} botId
   * @param {number} [now]
   */
  function cleanupBotResources(botId, now = Date.now()) {
    const cleanBotId = cleanStr(botId);
    if (!cleanBotId) return { webhooksRemoved: 0, routesRemoved: 0 };
    let webhooksRemoved = 0;
    const creds = readWebhookCredentials(metaRoot);
    for (const [webhookId, entry] of Object.entries(creds)) {
      if (entry?.botId === cleanBotId) {
        delete creds[webhookId];
        webhookRateBuckets.delete(webhookId);
        webhooksRemoved += 1;
      }
    }
    if (webhooksRemoved > 0) writeWebhookCredentials(metaRoot, creds);

    let routesRemoved = 0;
    const doc = readImRoutes(metaRoot);
    const routes = doc.routes && typeof doc.routes === 'object' ? { ...doc.routes } : {};
    const channelSettings = doc.channelSettings && typeof doc.channelSettings === 'object' ? doc.channelSettings : {};
    for (const [routeKey, entry] of Object.entries(routes)) {
      if (entry && entry.targetKind !== 'group' && entry.botId === cleanBotId) {
        delete routes[routeKey];
        routesRemoved += 1;
      }
    }
    if (routesRemoved > 0) {
      writeImRoutes(metaRoot, {
        version: doc.version ?? IM_ROUTES_SCHEMA_VERSION,
        routes,
        channelSettings,
        updatedAt: now,
      });
    }
    return { webhooksRemoved, routesRemoved };
  }

  /**
   * Remove IM routes targeting a deleted multi-bot group.
   * @param {string} groupId
   * @param {number} [now]
   */
  function cleanupGroupResources(groupId, now = Date.now()) {
    const cleanGroupId = cleanStr(groupId);
    if (!cleanGroupId) return { routesRemoved: 0 };
    let routesRemoved = 0;
    const doc = readImRoutes(metaRoot);
    const routes = doc.routes && typeof doc.routes === 'object' ? { ...doc.routes } : {};
    for (const [routeKey, entry] of Object.entries(routes)) {
      if (entry && entry.targetKind === 'group' && entry.groupId === cleanGroupId) {
        delete routes[routeKey];
        routesRemoved += 1;
      }
    }
    if (routesRemoved > 0) {
      writeImRoutes(metaRoot, {
        version: doc.version ?? IM_ROUTES_SCHEMA_VERSION,
        routes,
        channelSettings: doc.channelSettings && typeof doc.channelSettings === 'object' ? doc.channelSettings : {},
        updatedAt: now,
      });
    }
    return { routesRemoved };
  }

  return {
    listConnectors, updateConnectors, setChannelBotRoute, setChannelTaskEnabled, listChannelBotRoutes, syncBotImRoutes,
    listWebhooks, createWebhook, deleteWebhook, checkWebhookIpRateLimit, verifyInboundWebhook, cleanupBotResources, cleanupGroupResources,
    getRateLimiterStats: () => ({ ipBucketCount: ipRateBuckets.size(), webhookBucketCount: webhookRateBuckets.size() }),
    listAccessRequests, decideAccessRequest, redeemAccessToken,
  };
}
