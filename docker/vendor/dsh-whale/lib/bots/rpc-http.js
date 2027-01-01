/**
 * `/dsh-bots` HTTP transport layer: mascot asset serving, HMAC-SHA256 webhooks,
 * SSE stream routing, and bounded JSON RPC dispatch.
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { BotsDisabledError } from '../../src/shared/index.js';
import { STALE_LEASE_EPOCH, assertBotLeaseActive, getBotPlacementMeta } from './fencing-guard.js';
import { readCordisService } from './cordis-service.js';

const MAX_RPC_BODY_BYTES = 4 * 1024 * 1024;
const MAX_WEBHOOK_BODY_BYTES = 1 * 1024 * 1024;
const MASCOT_FILE_RE = /^(?:[A-Z][0-9](?:-rim)?\.(?:svg|webp)|manifest\.json)$/;
const ASSETS_MASCOTS_DIR = fileURLToPath(new URL('../../assets/mascots/', import.meta.url));
const WEBHOOKS_PREFIX = '/dsh-bots/webhooks/';

const ALLOWED_WHEN_DISABLED = new Set([
  'bots.list',
  'bots.settings.get',
  'bots.settings.set',
  'bots.settings.update',
  'bots.models',
  'bots.agentChoices',
  'bots.workerAgents',
  'bots.roster',
  'bots.voice.state',
]);

export const READ_ONLY_RPC_METHODS = new Set([
  'bots.list',
  'bots.get',
  'bots.writableDirs.validate',
  'bots.settings.get',
  'bots.roster',
  'bots.models',
  'bots.agentChoices',
  'bots.workerAgents',
  'bots.templates.suggest',
  'bots.templates.list',
  'bots.projects.list',
  'bots.projects.history',
  'bots.permissions.resolved',
  'bots.avatar.read',
  'bots.chats',
  'bots.chats.own',
  'bots.chats.search',
  'bots.chatTree',
  'bots.activity',
  'bots.request.outcome',
  'bots.soul.read',
  'bots.files.list',
  'bots.files.read',
  'bots.prompt.inspect',
  'bots.prompt.diff',
  'bots.budget.get',
  'bots.budget.usage',
  'bots.crew.list',
  'bots.crew.candidates',
  'bots.decisions.read',
  'bots.memory.list',
  'bots.memory.read',
  'bots.memory.search',
  'bots.memory.teamRead',
  'bots.memory.team.read',
  'bots.tools.list',
  'bots.tools.details',
  'bots.tools.problems',
  'bots.skillProjects.scan',
  'bots.items.list',
  'bots.items.show',
  'bots.items.owner.list',
  'bots.items.owner.show',
  'bots.items.detail',
  'bots.work.list',
  'bots.work.diff',
  'bots.taskDeck.standing.list',
  'bots.taskDeck.standing.detail',
  'bots.taskDeck.task.detail',
  'bots.taskDeck.work.diff',
  'bots.upNext.list',
  'bots.groups.list',
  'bots.groups.read',
  'bots.groups.messages',
  'bots.groups.items',
  'bots.automations.list',
  'bots.automations.claims',
  'bots.connectors',
  'bots.connectors.list',
  'bots.connectors.routes',
  'bots.connectors.webhooks.list',
  'bots.access.list',
  'bots.voice.state',
  'bots.share.prepare',
  'bots.share.export',
  'bots.share.review',
  'bots.import.sources',
]);

const NON_BOT_ID_PREFIXES = ['bots.groups.', 'bots.automations.', 'bots.items.', 'bots.suggestions.', 'bots.connectors.webhooks.'];

/** @param {unknown} v */
function trimmedId(v) {
  return typeof v === 'string' && v.trim() ? v.trim() : '';
}

/** @param {any} runtime @param {unknown} rawUid @param {Set<string>} botIds */
function addItemOwnerByUid(runtime, rawUid, botIds) {
  const uid = trimmedId(rawUid);
  if (!uid) return;
  const owner = trimmedId(runtime.itemsStore?.get?.(uid)?.ownerBotId);
  if (owner) botIds.add(owner);
}

/** @param {any} runtime @param {Record<string, any>} p @param {Set<string>} botIds */
function collectItemOrWorkOwnerBotIds(runtime, p, botIds) {
  addItemOwnerByUid(runtime, p.uid || p.itemUid || p.id, botIds);
  if (Array.isArray(p.uids)) {
    for (const rawUid of p.uids) addItemOwnerByUid(runtime, rawUid, botIds);
  }
  if (Array.isArray(p.items)) {
    for (const entry of p.items) addItemOwnerByUid(runtime, entry?.uid ?? entry?.id, botIds);
  }
  if (botIds.size === 0) {
    const workRef = trimmedId(p.workId) || trimmedId(p.dispatchId);
    if (workRef) {
      const work = runtime.workStore?.getWorkById?.(workRef) ?? runtime.workStore?.getWorkByDispatch?.(workRef);
      const owner = trimmedId(work?.botId);
      if (owner) botIds.add(owner);
    }
  }
}

/** @param {any} runtime @param {Record<string, any>} p @param {Set<string>} botIds */
function collectGroupMemberBotIds(runtime, p, botIds) {
  if (Array.isArray(p.botIds)) {
    for (const rawId of p.botIds) {
      const id = trimmedId(rawId);
      if (id) botIds.add(id);
    }
  }
  const groupId = trimmedId(p.groupId) || trimmedId(p.id);
  if (groupId) {
    const group = runtime.groupsStore?.getGroup?.(groupId);
    for (const rawId of group?.botIds ?? []) {
      const id = trimmedId(rawId);
      if (id) botIds.add(id);
    }
  }
}

/** @param {any} runtime @param {string} method @param {Record<string, any>} p */
function resolveResourceOwnerBotIds(runtime, method, p) {
  /** @type {Set<string>} */
  const botIds = new Set();
  if (method.startsWith('bots.groups.')) {
    collectGroupMemberBotIds(runtime, p, botIds);
    return [...botIds];
  }
  if (method.startsWith('bots.automations.') || method === 'bots.sendRunAgain') {
    const autoId = trimmedId(p.automationId) || trimmedId(p.id);
    const owner = autoId ? trimmedId(runtime.workStore?.getAutomation?.(autoId)?.botId) : '';
    if (owner) botIds.add(owner);
    return [...botIds];
  }
  if (method.startsWith('bots.items.') || method.startsWith('bots.work.')) {
    collectItemOrWorkOwnerBotIds(runtime, p, botIds);
    return [...botIds];
  }
  return [];
}

/** @param {any} runtime @param {string} method @param {any} params */
function resolveTargetBotIdsForRpc(runtime, method, params) {
  const p = params && typeof params === 'object' ? params : {};
  /** @type {Set<string>} */
  const out = new Set();
  const direct = trimmedId(p.botId) || trimmedId(p.ownerBotId);
  if (direct) out.add(direct);
  for (const owner of resolveResourceOwnerBotIds(runtime, method, p)) {
    out.add(owner);
  }
  if (out.size > 0) return [...out];
  const sid = trimmedId(p.sessionId) || trimmedId(p.chatId);
  const fromChat = sid ? trimmedId(runtime.botsStore?.getChat?.(sid)?.botId) : '';
  if (fromChat) return [fromChat];
  const candidateId = trimmedId(p.id);
  if (candidateId && !NON_BOT_ID_PREFIXES.some((prefix) => method.startsWith(prefix)) && runtime.botsStore?.getBot?.(candidateId)) {
    return [candidateId];
  }
  return [];
}

/** @param {any} runtime @param {string} method @param {any} params */
function resolveTargetBotIdForRpc(runtime, method, params) {
  const ids = resolveTargetBotIdsForRpc(runtime, method, params);
  return ids.length === 1 ? ids[0] : (ids[0] ?? null);
}

/** @param {any} req @param {any} params */
function parseExpectedPlacementEpoch(req, params) {
  const headerRaw = req?.headers?.['x-wisle-placement-epoch'];
  const raw = headerRaw !== undefined && headerRaw !== null && String(headerRaw).trim() !== ''
    ? headerRaw
    : (params?.placementEpoch ?? params?.leaseEpoch);
  if (raw === undefined || raw === null || raw === '') return undefined;
  const n = Number(raw);
  return Number.isFinite(n) ? n : raw;
}

/** @param {Record<string, any>} data @param {any} placement */
function deriveStaleHostState(data, placement) {
  if (data.hostState !== undefined) return data.hostState;
  if (placement?.hostState !== undefined) return placement.hostState;
  if (data.retired === true) return 'retired';
  return data.frozenOperationId ? 'frozen' : undefined;
}

/** @param {any} rawData */
function normalizeStaleLeaseErrorData(rawData) {
  const data = rawData && typeof rawData === 'object' ? { ...rawData } : {};
  const placement = data.placement && typeof data.placement === 'object' ? data.placement : null;
  const authoritativeEpoch = data.authoritativeEpoch ?? data.currentEpoch ?? placement?.leaseEpoch;
  const activeHostKind = data.activeHostKind ?? placement?.activeHostKind;
  const activeHostId = data.activeHostId ?? placement?.activeHostId;
  const hostState = deriveStaleHostState(data, placement);
  if (authoritativeEpoch !== undefined) {
    data.authoritativeEpoch = authoritativeEpoch;
    data.currentEpoch ??= authoritativeEpoch;
  }
  if (activeHostKind !== undefined) data.activeHostKind = activeHostKind;
  if (activeHostId !== undefined) data.activeHostId = activeHostId;
  if (hostState !== undefined) data.hostState = hostState;
  return data;
}

/** @param {string} filename */
function mascotContentType(filename) {
  if (filename.endsWith('.svg')) return 'image/svg+xml; charset=utf-8';
  if (filename.endsWith('.webp')) return 'image/webp';
  return 'application/json; charset=utf-8';
}

/** @param {any} req @param {number} maxBytes */
async function readBoundedBuffer(req, maxBytes) {
  const declared = req.headers?.['content-length'];
  if (declared !== undefined && Number(declared) > maxBytes) {
    throw Object.assign(new Error('payload too large'), { status: 413, code: 'payload_too_large' });
  }
  const chunks = [];
  let total = 0;
  for await (const chunk of req) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    total += buf.byteLength;
    if (total > maxBytes) {
      req.destroy?.();
      throw Object.assign(new Error('payload too large'), { status: 413, code: 'payload_too_large' });
    }
    chunks.push(buf);
  }
  return Buffer.concat(chunks);
}

/** @param {any} req @param {number} maxBytes */
async function readBoundedJson(req, maxBytes) {
  const raw = await readBoundedBuffer(req, maxBytes);
  try {
    return JSON.parse(raw.toString('utf8'));
  } catch {
    throw Object.assign(new Error('body is not valid JSON'), { status: 400, code: 'invalid_json' });
  }
}

/** @param {any} res @param {number} status @param {any} payload @param {Record<string, string>} [extraHeaders] */
function sendJson(res, status, payload, extraHeaders = {}) {
  res.writeHead(status, { 'content-type': 'application/json; charset=utf-8', ...extraHeaders });
  res.end(JSON.stringify(payload));
}

/** @param {Buffer} rawBody */
function parseWebhookPayload(rawBody) {
  const text = rawBody.toString('utf8');
  if (!text.trim()) return {};
  try {
    return JSON.parse(text);
  } catch {
    return text;
  }
}

/**
 * @param {string} rawSegment
 * @returns {{ ok: true, webhookId: string } | { ok: false, status: number, code: string, message: string }}
 */
function parseInboundWebhookId(rawSegment) {
  try {
    const id = decodeURIComponent(rawSegment).trim();
    if (!id || id.includes('/')) return { ok: false, status: 404, code: 'webhook_not_found', message: 'Webhook not found' };
    return { ok: true, webhookId: id };
  } catch {
    return { ok: false, status: 400, code: 'invalid_webhook_id', message: 'Malformed webhook id' };
  }
}

/** @param {any} req */
function extractClientIp(req) {
  const raw = typeof req?.socket?.remoteAddress === 'string' ? req.socket.remoteAddress.trim() : '';
  if (!raw) return 'unknown';
  return raw.startsWith('::ffff:') ? raw.slice(7) : raw;
}

/** @param {any} res @param {any} ver */
function sendWebhookVerificationRejection(res, ver) {
  /** @type {Record<string, string>} */
  const extraHeaders = ver.retryAfterSec ? { 'retry-after': String(ver.retryAfterSec) } : {};
  sendJson(res, ver.status ?? 401, {
    ok: false,
    error: { code: ver.code ?? 'unauthorized', message: ver.error ?? 'Webhook verification failed' },
  }, extraHeaders);
}

/** @param {any} runtime @param {any} ver @param {Buffer} rawBody @param {any} res */
async function dispatchVerifiedWebhook(runtime, ver, rawBody, res) {
  try {
    const ingestRes = await runtime.automationsService.ingestWebhook({
      automationId: ver.automationId,
      botId: ver.botId,
      webhookId: ver.webhookId,
      eventId: ver.eventId,
      signatureTs: ver.signatureTs,
      payloadSha256: ver.payloadSha256,
      contains: ver.contains,
      rawBody,
      payload: parseWebhookPayload(rawBody),
    });
    if (ingestRes?.conflict === true || ingestRes?.status === 409) {
      sendJson(res, 409, {
        ok: false,
        conflict: true,
        webhookId: ver.webhookId,
        eventId: ver.eventId,
        error: {
          code: ingestRes.code ?? 'payload_conflict',
          message: ingestRes.error ?? 'Webhook eventId already ingested with a different payload digest',
          expectedPayloadSha256: ingestRes.expectedPayloadSha256 ?? null,
          receivedPayloadSha256: ingestRes.receivedPayloadSha256 ?? null,
        },
      });
      return;
    }
    if (ingestRes?.duplicate === true) {
      sendJson(res, 200, {
        ok: true,
        duplicate: true,
        deduplicated: true,
        webhookId: ver.webhookId,
        eventId: ver.eventId,
        event: ingestRes.event ?? null,
      });
      return;
    }
    sendJson(res, 200, {
      ok: true,
      duplicate: false,
      webhookId: ver.webhookId,
      eventId: ver.eventId,
      botId: ver.botId,
      matched: ingestRes.matched,
      dispatches: ingestRes.dispatches,
      ...(ingestRes.partialFailure ? { partialFailure: true } : {}),
      ...(ingestRes.filtered ? { filtered: true, reason: ingestRes.reason } : {}),
    });
  } catch (error) {
    const err = /** @type {any} */ (error);
    sendJson(res, 500, {
      ok: false,
      error: { code: err?.code || 'webhook_dispatch_failed', message: String(err?.message ?? err) },
    });
  }
}

/** @param {any} runtime @param {string} rawSegment @param {any} req @param {any} res */
async function handleInboundWebhookPost(runtime, rawSegment, req, res) {
  const parsedId = parseInboundWebhookId(rawSegment);
  if (!parsedId.ok) {
    sendJson(res, parsedId.status, { ok: false, error: { code: parsedId.code, message: parsedId.message } });
    return;
  }
  if (!runtime.botsService.getGlobalSettings().botsEnabled) {
    sendJson(res, 503, { ok: false, error: { code: 'bots_disabled', message: 'Bots are disabled' } });
    return;
  }

  const sourceIp = extractClientIp(req);
  if (typeof runtime.connectorsService?.checkWebhookIpRateLimit === 'function') {
    const ipRate = runtime.connectorsService.checkWebhookIpRateLimit(sourceIp);
    if (!ipRate.allowed) {
      sendWebhookVerificationRejection(res, {
        status: 429,
        code: 'rate_limited',
        retryAfterSec: ipRate.retryAfterSec,
        error: 'Webhook IP rate limit exceeded',
      });
      return;
    }
  }

  let rawBody;
  try {
    rawBody = await readBoundedBuffer(req, MAX_WEBHOOK_BODY_BYTES);
  } catch (error) {
    const err = /** @type {any} */ (error);
    sendJson(res, err?.status ?? 400, {
      ok: false,
      error: { code: err?.code ?? 'bad_request', message: String(err?.message ?? err) },
    });
    return;
  }

  const ver = runtime.connectorsService.verifyInboundWebhook({
    webhookId: parsedId.webhookId,
    timestamp: req.headers?.['x-whale-timestamp'],
    signature: req.headers?.['x-whale-signature'],
    eventId: req.headers?.['x-whale-event-id'],
    rawBody,
    sourceIp,
    ipRateChecked: true,
  });

  if (!ver.ok) {
    sendWebhookVerificationRejection(res, ver);
    return;
  }
  await dispatchVerifiedWebhook(runtime, ver, rawBody, res);
}

/**
 * Create the `/dsh-bots` HTTP request handler (usable both in Harness `webServer`
 * and directly in Node HTTP integration tests).
 * @param {any} runtime
 * @param {Record<string, (p: any) => any>} table
 * @param {{ mascotsDir?: string, requestRejection?: (req: any, peer?: any) => number | undefined }} [options]
 */
export function buildBotsHttpHandler(runtime, table, options = {}) {
  const mascotsDir = path.resolve(options.mascotsDir || ASSETS_MASCOTS_DIR);
  /** @param {any} req @param {any} [peer] */
  const checkAuth = (req, peer) => {
    if (typeof options.requestRejection === 'function') {
      return options.requestRejection(req, peer);
    }
    let admittedPeer = peer;
    if (admittedPeer === undefined) {
      const connection = readCordisService(runtime.ctx, 'connection');
      if (connection && typeof connection.admit === 'function') {
        const admission = connection.admit(req);
        if (admission && typeof admission === 'object' && 'rejection' in admission) {
          return admission.rejection;
        }
        admittedPeer = admission?.peer;
      }
    }
    if (!admittedPeer) return 401;
    if (admittedPeer.principal?.kind !== 'owner') return 403;
    return undefined;
  };

  /** @param {any} method @param {any} params @param {{ placementEpoch?: any }} [requestMeta] */
  async function invokeRpc(method, params, requestMeta = undefined) {
    if (typeof method !== 'string' || !Object.prototype.hasOwnProperty.call(table, method)) {
      throw Object.assign(new Error(`Unknown RPC method: ${String(method)}`), { code: 'unknown_method' });
    }
    const enabled = runtime.botsService.getGlobalSettings().botsEnabled;
    if (!enabled && !ALLOWED_WHEN_DISABLED.has(method)) {
      throw new BotsDisabledError();
    }
    const safeParams = params ?? {};
    if (runtime.db && !READ_ONLY_RPC_METHODS.has(method)) {
      const targetBotIds = resolveTargetBotIdsForRpc(runtime, method, safeParams);
      if (targetBotIds.length > 0) {
        const expectedEpoch = requestMeta?.placementEpoch !== undefined
          ? requestMeta.placementEpoch
          : (safeParams.placementEpoch ?? safeParams.leaseEpoch);
        for (const targetBotId of targetBotIds) {
          assertBotLeaseActive(runtime.db, targetBotId, expectedEpoch);
        }
      }
    }
    return table[method](safeParams);
  }

  /** @param {string} filename @param {any} res @param {string} [method] */
  function serveMascotAsset(filename, res, method = 'GET') {
    if (!MASCOT_FILE_RE.test(filename)) {
      res.writeHead(404);
      res.end('not found');
      return;
    }
    const target = path.resolve(mascotsDir, filename);
    if (!target.startsWith(mascotsDir + path.sep) || !fs.existsSync(target)) {
      res.writeHead(404);
      res.end('not found');
      return;
    }
    const data = fs.readFileSync(target);
    res.writeHead(200, {
      'content-type': mascotContentType(filename),
      'cache-control': 'public, max-age=86400, immutable',
      'content-length': data.byteLength,
    });
    res.end(method === 'HEAD' ? undefined : data);
  }

  /** @param {any} res @param {any} method @param {any} params @param {any} result */
  function sendRpcSuccess(res, method, params, result) {
    if (runtime.db && typeof method === 'string' && READ_ONLY_RPC_METHODS.has(method)) {
      const meta = getBotPlacementMeta(runtime.db, resolveTargetBotIdForRpc(runtime, method, params));
      sendJson(res, 200, {
        ok: true,
        result,
        placementEpoch: meta.placementEpoch,
        snapshotRevision: meta.snapshotRevision,
      }, {
        'x-wisle-placement-epoch': String(meta.placementEpoch),
        'x-wisle-snapshot-revision': String(meta.snapshotRevision),
      });
      return;
    }
    sendJson(res, 200, { ok: true, result });
  }

  /** @param {any} res @param {unknown} error */
  function sendRpcError(res, error) {
    const err = /** @type {any} */ (error);
    const code = String(err?.code ?? 'internal_error');
    const isStaleLease = code === STALE_LEASE_EPOCH;
    const status = isStaleLease ? 409 : 200;
    const normalizedData = isStaleLease
      ? normalizeStaleLeaseErrorData(err?.data ?? err?.details)
      : err?.data;
    /** @type {Record<string, string>} */
    const extraHeaders = {};
    const authoritativeEpoch = normalizedData?.authoritativeEpoch ?? normalizedData?.currentEpoch;
    if (isStaleLease && authoritativeEpoch !== undefined) {
      extraHeaders['x-wisle-placement-epoch'] = String(authoritativeEpoch);
    }
    sendJson(res, status, {
      ok: false,
      error: {
        code,
        message: String(err?.message ?? error),
        ...(normalizedData !== undefined ? { data: normalizedData } : {}),
        ...(isStaleLease
          ? { details: normalizedData }
          : (err?.details !== undefined ? { details: err.details } : {})),
      },
    }, extraHeaders);
  }

  /** @param {any} req @param {any} res */
  async function handleRpcPost(req, res) {
    const contentType = String(req.headers?.['content-type'] ?? '').split(';', 1)[0].trim().toLowerCase();
    if (contentType !== 'application/json') {
      sendJson(res, 415, { ok: false, error: { code: 'unsupported_media_type', message: 'content type must be application/json' } });
      return;
    }
    let body;
    try {
      body = await readBoundedJson(req, MAX_RPC_BODY_BYTES);
    } catch (error) {
      const err = /** @type {any} */ (error);
      sendJson(res, err?.status ?? 400, {
        ok: false,
        error: { code: err?.code ?? 'bad_request', message: String(err?.message ?? err) },
      });
      return;
    }
    try {
      const expectedEpoch = parseExpectedPlacementEpoch(req, body?.params);
      const result = await invokeRpc(body?.method, body?.params, { placementEpoch: expectedEpoch });
      sendRpcSuccess(res, body?.method, body?.params, result);
    } catch (error) {
      sendRpcError(res, error);
    }
  }

  /** @param {any} req @param {any} res @param {any} [peer] */
  async function handler(req, res, peer) {
    const pathname = new URL(req.url ?? '/', 'http://dsh.internal').pathname;
    if ((req.method === 'GET' || req.method === 'HEAD') && pathname.startsWith('/dsh-bots/assets/mascots/')) {
      serveMascotAsset(pathname.slice('/dsh-bots/assets/mascots/'.length), res, req.method);
      return;
    }
    if (req.method === 'POST' && pathname.startsWith(WEBHOOKS_PREFIX)) {
      await handleInboundWebhookPost(runtime, pathname.slice(WEBHOOKS_PREFIX.length), req, res);
      return;
    }
    const rejection = checkAuth(req, peer);
    if (rejection !== undefined) {
      res.writeHead(rejection);
      res.end(rejection === 401 ? 'unauthorized' : 'forbidden');
      return;
    }
    if (req.method === 'GET' && pathname === '/dsh-bots/events') {
      runtime.eventBus.handleStream(req, res);
      return;
    }
    if (req.method !== 'POST' || pathname !== '/dsh-bots/rpc') {
      res.writeHead(404);
      res.end('not found');
      return;
    }
    await handleRpcPost(req, res);
  }

  return { handler, invokeRpc };
}
