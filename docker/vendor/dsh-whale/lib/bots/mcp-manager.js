/**
 * Per-Bot MCP Tool Server Manager & Health Diagnostics.
 *
 * Isolates each bot's `.whale/bot-tools.json` and `_meta/bot-credentials/<botId>.json`,
 * validates server configuration & credential references, runs optional live probes
 * via `syncBotMcps`, and surfaces real diagnostics to `bots.tools.problems`.
 */
import fs from 'node:fs';
import path from 'node:path';
import { isSensitiveHeaderName } from '../../src/shared/index.js';
import {
  botMetaDir,
  botsRootDir,
  readBotToolCredentials,
} from './fs-home.js';
import { readCordisService } from './cordis-service.js';

const ALLOWED_TRANSPORTS = new Set(['http', 'sse', 'streamable-http', 'stdio']);

/** @param {string} homeDir */
function readRawBotToolsFile(homeDir) {
  const file = path.join(homeDir, '.whale', 'bot-tools.json');
  if (!fs.existsSync(file)) {
    return { exists: false, servers: [], parseError: null };
  }
  try {
    const parsed = JSON.parse(fs.readFileSync(file, 'utf8'));
    if (!parsed || typeof parsed !== 'object' || (parsed.servers !== undefined && !Array.isArray(parsed.servers))) {
      return { exists: true, servers: [], parseError: 'bot-tools.json must contain a "servers" array' };
    }
    return { exists: true, servers: Array.isArray(parsed.servers) ? parsed.servers : [], parseError: null };
  } catch (error) {
    return { exists: true, servers: [], parseError: String(/** @type {any} */ (error)?.message ?? error) };
  }
}

/** @param {string} rawUrl */
function isValidHttpUrl(rawUrl) {
  if (typeof rawUrl !== 'string' || !rawUrl.trim()) return false;
  try {
    const parsed = new URL(rawUrl.trim());
    return parsed.protocol === 'http:' || parsed.protocol === 'https:';
  } catch {
    return false;
  }
}

/** @param {any} server */
function detectInlineSensitiveHeaders(server) {
  if (!server?.headers || typeof server.headers !== 'object') return [];
  return Object.keys(server.headers).filter((k) => isSensitiveHeaderName(k) && String(server.headers[k] ?? '').trim() !== '');
}

/** @param {any} server */
function detectInlineEnvKeys(server) {
  if (!server?.env || typeof server.env !== 'object' || Array.isArray(server.env)) return [];
  return Object.keys(server.env).filter((k) => String(server.env[k] ?? '').trim() !== '');
}

/** @param {string} botId @param {string | null} server @param {string} code @param {string} severity @param {string} message @param {number} checkedAt @param {Record<string, any>} [extra] */
function makeProblem(botId, server, code, severity, message, checkedAt, extra = undefined) {
  return { botId, server, code, severity, message, checkedAt, ...(extra ?? {}) };
}

/** @param {string} botId @param {string} name @param {string} transport @param {any} server @param {number} checkedAt */
function validateServerTransport(botId, name, transport, server, checkedAt) {
  const problems = [];
  if (!ALLOWED_TRANSPORTS.has(transport)) {
    problems.push(makeProblem(botId, name || null, 'invalid_transport', 'error', `Unsupported MCP transport: ${transport}`, checkedAt));
  } else if (transport === 'stdio') {
    if (typeof server.command !== 'string' || !server.command.trim()) {
      problems.push(makeProblem(botId, name || null, 'missing_command', 'error', `Stdio MCP server "${name || 'unnamed'}" is missing command`, checkedAt));
    }
  } else if (!isValidHttpUrl(server.url)) {
    problems.push(makeProblem(botId, name || null, 'invalid_url', 'error', `MCP server "${name || 'unnamed'}" requires a valid http(s) URL`, checkedAt));
  }
  return problems;
}

/** @param {string} botId @param {string} name @param {any} server @param {Record<string, any>} creds @param {number} checkedAt */
function validateServerCredentials(botId, name, server, creds, checkedAt) {
  const problems = [];
  const leakedHeaders = detectInlineSensitiveHeaders(server);
  if (leakedHeaders.length > 0) {
    problems.push(makeProblem(
      botId,
      name || null,
      'inline_credentials_detected',
      'error',
      `Inline sensitive headers (${leakedHeaders.join(', ')}) found in bot-tools.json; store credentials in _meta/bot-credentials`,
      checkedAt,
    ));
  }
  const leakedEnv = detectInlineEnvKeys(server);
  if (leakedEnv.length > 0) {
    problems.push(makeProblem(
      botId,
      name || null,
      'inline_credentials_detected',
      'error',
      `Inline stdio env (${leakedEnv.join(', ')}) found in bot-tools.json; store credentials in _meta/bot-credentials`,
      checkedAt,
    ));
  }

  let resolvedCreds = null;
  const credId = typeof server.credential === 'string' ? server.credential.trim() : '';
  if (credId) {
    if (creds && Object.prototype.hasOwnProperty.call(creds, credId) && creds[credId]) {
      resolvedCreds = creds[credId];
    } else {
      problems.push(makeProblem(
        botId,
        name || null,
        'missing_credential',
        'error',
        `Referenced credential "${credId}" is missing from _meta/bot-credentials`,
        checkedAt,
      ));
    }
  }
  return { credId: credId || null, resolvedCreds, problems };
}

/** @param {unknown} rawTransport @param {any} entry */
function normalizeMcpTransport(rawTransport, entry = null) {
  const clean = typeof rawTransport === 'string' && rawTransport.trim()
    ? rawTransport.trim().toLowerCase()
    : (entry?.command ? 'stdio' : 'http');
  return clean;
}

/** @param {string} transport */
function canonicalTransportFamily(transport) {
  if (transport === 'streamable-http' || transport === 'http') return 'http';
  return transport;
}

/** @param {string} transport @param {any} entry */
function normalizeMcpEndpoint(transport, entry) {
  if (transport === 'stdio') {
    const cmd = typeof entry?.command === 'string' ? entry.command.trim() : '';
    const args = Array.isArray(entry?.args) ? entry.args.map((/** @type {any} */ a) => String(a)) : null;
    return args && args.length > 0 ? `${cmd}\u0000${args.join('\u0000')}` : cmd;
  }
  const rawUrl = typeof entry?.url === 'string' ? entry.url.trim() : '';
  if (!rawUrl) return '';
  try {
    const parsed = new URL(rawUrl);
    const pathname = parsed.pathname.replace(/\/+$/u, '') || '/';
    return `${parsed.protocol}//${parsed.host.toLowerCase()}${pathname}${parsed.search}`;
  } catch {
    return rawUrl.replace(/\/+$/u, '').toLowerCase();
  }
}

/** @param {any} rawList @param {string} defaultSource @param {Map<string, any>} out */
function collectHostEntries(rawList, defaultSource, out) {
  const entries = Array.isArray(rawList)
    ? rawList
    : (rawList && typeof rawList === 'object'
      ? Object.entries(rawList).map(([key, val]) => (
        val && typeof val === 'object' ? { serverName: key, name: key, ...val } : null
      ))
      : []);
  for (const item of entries) {
    if (!item || typeof item !== 'object') continue;
    if (item.enabled === false) continue;
    const rawName = item.serverName ?? item.name ?? item.id;
    const name = typeof rawName === 'string' ? rawName.trim() : '';
    if (!name) continue;
    const transport = normalizeMcpTransport(item.transport ?? item.type, item);
    const endpoint = normalizeMcpEndpoint(transport, item);
    out.set(name.toLowerCase(), {
      name,
      transport,
      transportFamily: canonicalTransportFamily(transport),
      endpoint,
      url: typeof item.url === 'string' ? item.url : undefined,
      command: typeof item.command === 'string' ? item.command : undefined,
      args: Array.isArray(item.args) ? [...item.args] : undefined,
      source: typeof item.source === 'string' && item.source.trim() ? item.source.trim() : defaultSource,
    });
  }
}

/** @param {any} ctx @param {Map<string, any>} hostMap */
function collectCtxHostMcpEntries(ctx, hostMap) {
  if (!ctx || typeof ctx !== 'object') return;
  try {
    const managedSvc = readCordisService(ctx, 'mcpServersFile');
    if (typeof managedSvc?.listManaged === 'function') {
      collectHostEntries(managedSvc.listManaged(), 'host:mcpServersFile', hostMap);
    }
    const ctxHostList = readCordisService(ctx, 'hostMcpServers');
    if (ctxHostList !== null && ctxHostList !== undefined) {
      collectHostEntries(typeof ctxHostList === 'function' ? ctxHostList() : ctxHostList, 'host:ctx', hostMap);
    }
    const listHostMcpServers = readCordisService(ctx, 'listHostMcpServers');
    if (typeof listHostMcpServers === 'function') {
      collectHostEntries(listHostMcpServers.call(ctx), 'host:ctx', hostMap);
    }
  } catch {
    /* Best-effort host MCP inspection; fall through to remaining sources. */
  }
}

/** @param {any} deps @param {Record<string, any>} [options] */
function resolveHostMcpMap(deps, options = {}) {
  /** @type {Map<string, any>} */
  const hostMap = new Map();
  collectCtxHostMcpEntries(deps?.ctx, hostMap);
  collectCtxHostMcpEntries(options?.ctx, hostMap);
  for (const src of [
    { val: deps?.hostMcpServers, source: 'host:config' },
    { val: options?.hostMcpServers, source: 'host:options' },
  ]) {
    if (src.val === undefined) continue;
    try {
      const resolved = typeof src.val === 'function' ? src.val() : src.val;
      collectHostEntries(resolved, src.source, hostMap);
    } catch {
      /* Ignore faulty host provider callback. */
    }
  }
  return hostMap;
}

/**
 * Detect whether a per-bot MCP entry conflicts with a host MCP entry of the same name.
 * @param {string} botId
 * @param {string} name
 * @param {string} transport
 * @param {any} server
 * @param {Map<string, any>} hostMap
 * @param {number} checkedAt
 */
function detectHostMcpConflict(botId, name, transport, server, hostMap, checkedAt) {
  if (!name || server.enabled === false || hostMap.size === 0) {
    return { conflict: null, problem: null };
  }
  const hostEntry = hostMap.get(name.toLowerCase()) ?? null;
  if (!hostEntry) return { conflict: null, problem: null };

  const botFamily = canonicalTransportFamily(transport);
  const botEndpoint = normalizeMcpEndpoint(transport, server);
  const transportDiffers = botFamily !== hostEntry.transportFamily;
  const endpointDiffers = Boolean(botEndpoint || hostEntry.endpoint) && botEndpoint !== hostEntry.endpoint;
  if (!transportDiffers && !endpointDiffers) {
    return { conflict: null, problem: null };
  }

  const reason = transportDiffers && endpointDiffers
    ? 'transport_and_endpoint_mismatch'
    : (transportDiffers ? 'transport_mismatch' : 'endpoint_mismatch');
  const conflict = {
    serverName: name,
    source: hostEntry.source,
    reason,
    hostTransport: hostEntry.transport,
    botTransport: transport,
    hostEndpoint: hostEntry.url ?? hostEntry.command ?? hostEntry.endpoint,
    botEndpoint: typeof server.url === 'string'
      ? server.url
      : (typeof server.command === 'string' ? server.command : botEndpoint),
  };
  const problem = makeProblem(
    botId,
    name,
    'host_mcp_conflict',
    'warn',
    `Skipped "${name}": conflicts with host MCP server (${hostEntry.source}, ${reason}: bot=${transport}/${conflict.botEndpoint || '-'} vs host=${hostEntry.transport}/${conflict.hostEndpoint || '-'}).`,
    checkedAt,
    { source: hostEntry.source, conflict },
  );
  return { conflict, problem };
}

/**
 * Validate a single MCP server entry against its bot's credential map.
 * @param {string} botId
 * @param {any} server
 * @param {Record<string, any>} creds
 * @param {Set<string>} seenNames
 * @param {number} checkedAt
 * @param {Map<string, any>} [hostMap]
 */
function validateServerConfig(botId, server, creds, seenNames, checkedAt, hostMap = new Map()) {
  if (!server || typeof server !== 'object') {
    return {
      name: '',
      transport: 'http',
      enabled: false,
      hasCredential: false,
      resolvedCreds: null,
      conflict: null,
      problems: [makeProblem(botId, null, 'invalid_server_entry', 'error', 'Server entry must be an object', checkedAt)],
    };
  }

  const problems = [];
  const name = typeof server.name === 'string' ? server.name.trim() : '';
  const transport = normalizeMcpTransport(server.transport, server);

  if (!name) {
    problems.push(makeProblem(botId, null, 'missing_server_name', 'error', 'MCP server is missing a non-empty name', checkedAt));
  } else if (seenNames.has(name.toLowerCase())) {
    problems.push(makeProblem(botId, name, 'duplicate_server_name', 'error', `Duplicate MCP server name: ${name}`, checkedAt));
  } else {
    seenNames.add(name.toLowerCase());
  }

  problems.push(...validateServerTransport(botId, name, transport, server, checkedAt));
  const credRes = validateServerCredentials(botId, name, server, creds, checkedAt);
  problems.push(...credRes.problems);

  const conflictRes = detectHostMcpConflict(botId, name, transport, server, hostMap, checkedAt);
  if (conflictRes.problem) problems.push(conflictRes.problem);

  return {
    name,
    transport,
    enabled: server.enabled !== false,
    url: typeof server.url === 'string' ? server.url : undefined,
    command: typeof server.command === 'string' ? server.command : undefined,
    credential: credRes.credId,
    hasCredential: Boolean(credRes.resolvedCreds),
    resolvedCreds: credRes.resolvedCreds,
    conflict: conflictRes.conflict,
    problems,
  };
}

/**
 * Create the Per-Bot MCP Manager.
 * @param {{
 *   dshHome: string,
 *   botsStore: any,
 *   ctx?: any,
 *   hostMcpServers?: any[] | (() => any[]),
 *   probeServer?: (server: any, creds: any, context: { botId: string }) => Promise<{ ok: boolean, code?: string, severity?: string, message?: string }>,
 *   now?: () => number,
 * }} deps
 */
export function createMcpManager(deps) {
  const { dshHome, botsStore, probeServer = null } = deps;
  const nowFn = deps.now ?? (() => Date.now());
  if (!dshHome || !botsStore) {
    throw new Error('createMcpManager requires dshHome and botsStore');
  }

  const botsRoot = botsRootDir(dshHome);
  const metaRoot = botMetaDir(dshHome);
  /** @type {Map<string, { syncedAt: number, runtimeProblems: Map<string, any[]> }>} */
  const runtimeState = new Map();

  /** @param {string} botId */
  function requireBot(botId) {
    const bot = botsStore.getBot(String(botId));
    if (!bot) throw Object.assign(new Error(`Bot not found: ${botId}`), { code: 'bot_not_found' });
    return bot;
  }

  /** @param {any} bot @param {any} entry @param {Record<string, any>} creds @param {Set<string>} seenNames @param {Map<string, any>} hostMap @param {number} checkedAt @param {any} cached */
  function buildInspectedServerRecord(bot, entry, creds, seenNames, hostMap, checkedAt, cached) {
    const validated = validateServerConfig(bot.id, entry, creds, seenNames, checkedAt, hostMap);
    const probeProblems = !validated.conflict && validated.name
      ? (cached?.runtimeProblems.get(validated.name) ?? [])
      : [];
    const combinedProblems = [...validated.problems, ...probeProblems];
    const skipped = Boolean(validated.conflict);
    let status = 'ready';
    if (!validated.enabled) status = 'disabled';
    else if (skipped) status = 'skipped';
    else if (combinedProblems.some((p) => p.severity === 'error')) status = 'error';

    return {
      name: validated.name,
      transport: validated.transport,
      enabled: validated.enabled,
      skipped,
      injected: validated.enabled && !skipped && status !== 'error',
      ...(validated.conflict ? { skipReason: 'host_mcp_conflict', conflict: validated.conflict } : {}),
      ...(validated.url !== undefined ? { url: validated.url } : {}),
      ...(validated.command !== undefined ? { command: validated.command } : {}),
      credential: validated.credential,
      hasCredential: validated.hasCredential,
      status,
      problems: combinedProblems,
      lastSyncedAt: cached?.syncedAt ?? null,
      _raw: entry,
      _resolvedCreds: validated.resolvedCreds,
      _staticProblems: validated.problems,
    };
  }

  /** @param {any} bot @param {number} checkedAt @param {Record<string, any>} [options] */
  function inspectBot(bot, checkedAt, options = {}) {
    const homeDir = path.join(botsRoot, bot.folder);
    const raw = readRawBotToolsFile(homeDir);
    const creds = readBotToolCredentials(metaRoot, bot.id);
    const hostMap = resolveHostMcpMap(deps, options);
    const cached = runtimeState.get(bot.id) ?? null;

    if (raw.parseError) {
      const problem = makeProblem(bot.id, null, 'invalid_config', 'error', raw.parseError, checkedAt);
      return {
        botId: bot.id,
        servers: [],
        injectedServers: [],
        problems: [problem],
        healthyCount: 0,
        errorCount: 1,
        skippedCount: 0,
        checkedAt,
        lastSyncedAt: cached?.syncedAt ?? null,
      };
    }

    const seenNames = new Set();
    const allProblems = [];
    const servers = [];
    const injectedServers = [];

    for (const entry of raw.servers) {
      const record = buildInspectedServerRecord(bot, entry, creds, seenNames, hostMap, checkedAt, cached);
      allProblems.push(...record.problems);
      servers.push(record);
      if (record.injected) injectedServers.push(record);
    }

    return {
      botId: bot.id,
      servers,
      injectedServers,
      problems: allProblems,
      healthyCount: servers.filter((s) => s.status === 'ready').length,
      errorCount: servers.filter((s) => s.status === 'error').length,
      skippedCount: servers.filter((s) => s.skipped).length,
      checkedAt,
      lastSyncedAt: cached?.syncedAt ?? null,
    };
  }

  /** @param {any} snapshot */
  function stripInternalFields(snapshot) {
    /** @param {any} item */
    const pub = ({ _raw, _resolvedCreds, _staticProblems, ...rest }) => rest;
    return {
      ...snapshot,
      servers: snapshot.servers.map(pub),
      ...(Array.isArray(snapshot.injectedServers) ? { injectedServers: snapshot.injectedServers.map(pub) } : {}),
    };
  }

  /** @param {string} botId @param {Record<string, any>} [options] */
  function getBotMcpStatus(botId, options = {}) {
    const bot = requireBot(botId);
    return stripInternalFields(inspectBot(bot, nowFn(), options));
  }

  /** @param {string | null} [botId] @param {Record<string, any>} [options] */
  function listBotToolsProblems(botId = null, options = {}) {
    const checkedAt = nowFn();
    if (botId) {
      const bot = requireBot(botId);
      const snap = inspectBot(bot, checkedAt, options);
      return { botId: bot.id, problems: snap.problems, checkedAt };
    }
    const problems = [];
    for (const bot of botsStore.listBots()) {
      const snap = inspectBot(bot, checkedAt, options);
      problems.push(...snap.problems);
    }
    return { botId: null, problems, checkedAt };
  }

  /** @param {string} botId @param {Record<string, any>} [options] */
  async function syncBotMcps(botId, options = {}) {
    const bot = requireBot(botId);
    const checkedAt = nowFn();
    const initial = inspectBot(bot, checkedAt, options);
    /** @type {Map<string, any[]>} */
    const runtimeProblems = new Map();

    if (typeof probeServer === 'function') {
      for (const srv of initial.servers) {
        if (!srv.enabled || srv.skipped || !srv.name || srv._staticProblems.some((/** @type {any} */ p) => p.severity === 'error')) continue;
        try {
          const res = await probeServer(srv._raw, srv._resolvedCreds, { botId: bot.id });
          if (res && res.ok === false) {
            runtimeProblems.set(srv.name, [
              makeProblem(
                bot.id,
                srv.name,
                res.code || 'connection_failed',
                res.severity || 'error',
                res.message || `MCP server "${srv.name}" health check failed`,
                checkedAt,
              ),
            ]);
          }
        } catch (error) {
          const err = /** @type {any} */ (error);
          runtimeProblems.set(srv.name, [
            makeProblem(
              bot.id,
              srv.name,
              err?.code || 'connection_failed',
              'error',
              String(err?.message ?? err),
              checkedAt,
            ),
          ]);
        }
      }
    }

    runtimeState.set(bot.id, { syncedAt: checkedAt, runtimeProblems });
    return stripInternalFields(inspectBot(bot, checkedAt, options));
  }

  /** @param {string} botId */
  function clearBotState(botId) {
    return runtimeState.delete(String(botId ?? '').trim());
  }

  function close() {
    runtimeState.clear();
  }

  return {
    listBotToolsProblems,
    getBotMcpStatus,
    syncBotMcps,
    clearBotState,
    close,
  };
}
