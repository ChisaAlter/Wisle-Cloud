import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import {
  existsSync,
  mkdirSync,
  readFileSync,
  renameSync,
  writeFileSync,
} from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const spaceId = process.env.WISLE_SPACE_ID || '';
const dshHome = process.env.DSH_HOME || '/home/wisle/.dsh';
const workspaceDir = join(dshHome, 'workspace');
const isolatedHome = process.env.DSH_CLOUD_ISOLATED_HOME || '1';
const configuredInternalToken = (process.env.WISLE_SANDBOX_INTERNAL_TOKEN || '').trim();
const allowInsecureInternalAuth = process.env.WISLE_ALLOW_INSECURE_INTERNAL_AUTH === '1';
const host = process.env.HOST || '0.0.0.0';
const port = Number(process.env.PORT || '8788');
const stateFilePath = join(dshHome, 'runner-state.json');
// Set by the control-plane SelfHostedProcessSandboxDriver (absent inside Docker containers).
const isSelfHostedProcess = process.env.WISLE_EXECUTION_MODE === 'self_hosted_process';
const runtimeMode = isSelfHostedProcess ? 'self_hosted_process' : 'cloud_sandbox';
const runtimeSource = isSelfHostedProcess ? 'self_hosted_subprocess' : 'cloud_sandbox';

const REAL_DSH_BIN = '/opt/wisle/harness/node_modules/@deepseek-ai/dsh/lib/bin.js';
const SANDBOX_PATCH_PATH = '/opt/wisle/sandbox-patch.yml';
const ENTRYPOINT_DIR = dirname(fileURLToPath(import.meta.url));
const PLUGIN_CANDIDATE_PATHS = [
  '/opt/wisle/harness/node_modules/wisle-sandbox-plugin/index.mjs',
  join(ENTRYPOINT_DIR, 'wisle-sandbox-plugin', 'index.mjs'),
];

async function loadSandboxPluginHelpers() {
  for (const candidate of PLUGIN_CANDIDATE_PATHS) {
    if (existsSync(candidate)) {
      return import(pathToFileURL(candidate).href);
    }
  }
  throw new Error('Unable to locate wisle-sandbox-plugin/index.mjs');
}

function detectContainerIpv4() {
  const ifaces = os.networkInterfaces();
  for (const entries of Object.values(ifaces)) {
    if (!Array.isArray(entries)) continue;
    for (const addr of entries) {
      if (addr && addr.family === 'IPv4' && !addr.internal && addr.address) {
        return addr.address;
      }
    }
  }
  return '127.0.0.1';
}

mkdirSync(dshHome, { recursive: true });
mkdirSync(workspaceDir, { recursive: true });

const externalEntry = process.env.WISLE_HARNESS_ENTRY;
if (externalEntry && existsSync(externalEntry)) {
  const child = spawn(
    process.execPath,
    [
      externalEntry,
      '--space-id',
      spaceId,
      '--dsh-home',
      dshHome,
      '--workspace',
      workspaceDir,
      '--host',
      host,
      '--port',
      String(port),
    ],
    {
      cwd: workspaceDir,
      env: process.env,
      stdio: 'inherit',
    },
  );
  const forwardSignal = (sig) => {
    try {
      child.kill(sig);
    } catch {
      // Process already exited
    }
  };
  process.on('SIGTERM', () => forwardSignal('SIGTERM'));
  process.on('SIGINT', () => forwardSignal('SIGINT'));
  child.on('exit', (code) => process.exit(code ?? 0));
} else if (process.env.WISLE_SANDBOX_STUB !== '1' && existsSync(REAL_DSH_BIN)) {
  const bindHost = detectContainerIpv4();
  const trustedHosts = Array.from(
    new Set(['127.0.0.1', 'localhost', bindHost, os.hostname()].filter(Boolean)),
  );
  const dshArgs = [
    REAL_DSH_BIN,
    'web',
    ...(existsSync(SANDBOX_PATCH_PATH) ? ['--patch', SANDBOX_PATCH_PATH] : []),
    '--host',
    bindHost,
    '--port',
    String(port),
    '--no-open',
    ...trustedHosts.flatMap((h) => ['--trusted-host', h]),
  ];
  const child = spawn(process.execPath, dshArgs, {
    cwd: workspaceDir,
    env: { ...process.env, HOST: bindHost },
    stdio: 'inherit',
  });
  const forwardSignal = (sig) => {
    try {
      child.kill(sig);
    } catch {
      // Process already exited
    }
  };
  process.on('SIGTERM', () => forwardSignal('SIGTERM'));
  process.on('SIGINT', () => forwardSignal('SIGINT'));
  child.on('exit', (code, signal) => {
    if (signal) {
      process.exit(1);
      return;
    }
    process.exit(code ?? 0);
  });
} else {
  const spaceCreatedAtIso = new Date().toISOString();
  const defaultWorkspaceId = `ws_space_${spaceId}`;
  const wsClients = new Map();

  function loadInitialState() {
    const fallback = {
      sessions: [],
      workspaces: [
        {
          workspaceId: defaultWorkspaceId,
          path: `/wisle/spaces/${spaceId}`,
          title: 'Wisle Cloud',
          sessionIds: [],
          createdAt: spaceCreatedAtIso,
          updatedAt: spaceCreatedAtIso,
        },
      ],
    };
    if (!existsSync(stateFilePath)) return fallback;
    try {
      const parsed = JSON.parse(readFileSync(stateFilePath, 'utf8'));
      const sessions = Array.isArray(parsed?.sessions) ? parsed.sessions : [];
      const workspaces =
        Array.isArray(parsed?.workspaces) && parsed.workspaces.length > 0
          ? parsed.workspaces
          : fallback.workspaces;
      return { sessions, workspaces };
    } catch {
      return fallback;
    }
  }

  const initialState = loadInitialState();
  const sessions = initialState.sessions;
  const workspaces = initialState.workspaces;
  let cachedPlugin = null;
  void loadSandboxPluginHelpers()
    .then((p) => {
      cachedPlugin = p;
      for (const s of sessions) ensureSessionLogOnDisk(s, p);
    })
    .catch(() => {});

  function ensureSessionLogOnDisk(record, pluginHelpers = cachedPlugin) {
    if (!record || !record.sessionId || !pluginHelpers?.projectKey || !pluginHelpers?.encodeSegment) {
      return;
    }
    try {
      const resolvedCwd =
        (typeof record.cwd === 'string' && record.cwd.trim()) ||
        (dshHome ? join(dshHome, 'workspace') : `/wisle/spaces/${spaceId}`);
      const sessionDir = join(
        dshHome,
        'sessions',
        pluginHelpers.projectKey(resolvedCwd),
        pluginHelpers.encodeSegment(record.sessionId),
      );
      const plainPath = join(sessionDir, 'session.v4.jsonl');
      const zstdPath = join(sessionDir, 'session.v4.jsonl.zstd');
      if (existsSync(plainPath) || existsSync(zstdPath)) return;
      mkdirSync(sessionDir, { recursive: true });
      const header = {
        type: 'session',
        version: 4,
        id: record.sessionId,
        createdAt: typeof record.createdAt === 'number' ? record.createdAt : record.updatedAt || Date.now(),
        cwd: resolvedCwd,
        isSeeded: Boolean(record.isSeeded),
        delegationDepth: typeof record.delegationDepth === 'number' ? record.delegationDepth : 0,
        ...(record.agentPreset ? { agentPreset: record.agentPreset } : {}),
      };
      const lines = [JSON.stringify(header)];
      if (Array.isArray(record.events) && record.events.length > 0) {
        for (const evt of record.events) lines.push(JSON.stringify(evt));
      } else if (typeof record.title === 'string' && record.title.trim()) {
        lines.push(
          JSON.stringify({
            type: 'session/title',
            seq: 0,
            time: header.createdAt,
            data: { title: record.title.trim() },
          }),
        );
      }
      writeFileSync(plainPath, `${lines.join('\n')}\n`, 'utf8');
    } catch {
      // Best-effort initialization on read-only mounts
    }
  }

  function persistState() {
    try {
      const tmpPath = `${stateFilePath}.tmp`;
      writeFileSync(tmpPath, JSON.stringify({ sessions, workspaces }, null, 2), 'utf8');
      renameSync(tmpPath, stateFilePath);
    } catch {
      // Ignore best-effort state persistence errors on read-only mounts
    }
  }

  function encodeWsText(text) {
    const payload = Buffer.from(text, 'utf8');
    if (payload.length < 126) {
      return Buffer.concat([Buffer.from([0x81, payload.length]), payload]);
    }
    if (payload.length < 65536) {
      const header = Buffer.alloc(4);
      header[0] = 0x81;
      header[1] = 126;
      header.writeUInt16BE(payload.length, 2);
      return Buffer.concat([header, payload]);
    }
    const header = Buffer.alloc(10);
    header[0] = 0x81;
    header[1] = 127;
    header.writeBigUInt64BE(BigInt(payload.length), 2);
    return Buffer.concat([header, payload]);
  }

  function decodeWsFrames(buffer, onFrame) {
    let offset = 0;
    while (offset + 2 <= buffer.length) {
      const b1 = buffer[offset];
      const b2 = buffer[offset + 1];
      const opcode = b1 & 0x0f;
      const masked = (b2 & 0x80) !== 0;
      let len = b2 & 0x7f;
      let headerLen = 2;
      if (len === 126) {
        if (offset + 4 > buffer.length) break;
        len = buffer.readUInt16BE(offset + 2);
        headerLen = 4;
      } else if (len === 127) {
        break;
      }
      const maskLen = masked ? 4 : 0;
      if (offset + headerLen + maskLen + len > buffer.length) break;
      const payloadStart = offset + headerLen + maskLen;
      const out = Buffer.alloc(len);
      if (masked) {
        const mask = buffer.subarray(offset + headerLen, payloadStart);
        for (let i = 0; i < len; i += 1) {
          out[i] = buffer[payloadStart + i] ^ mask[i % 4];
        }
      } else {
        buffer.copy(out, 0, payloadStart, payloadStart + len);
      }
      offset = payloadStart + len;
      onFrame(opcode, out);
    }
    return buffer.subarray(offset);
  }

  function sendWsJson(socket, payload) {
    try {
      socket.write(encodeWsText(JSON.stringify(payload)));
    } catch {
      // Ignore closed socket writes
    }
  }

  function broadcastStreamFrame(endpoint, frameFactory) {
    for (const [ws, streams] of wsClients.entries()) {
      for (const [streamId, sub] of streams.entries()) {
        if (sub.endpoint === endpoint) {
          sendWsJson(ws, { type: 'item', streamId, value: frameFactory() });
        }
      }
    }
  }

  function buildSessionSummary(record) {
    return {
      sessionId: record.sessionId,
      updatedAt: record.updatedAt,
      agentAvailable: true,
      formatStatus: 'current',
      running: false,
      blank: Boolean(record.blank),
      ...(record.workspaceId ? { workspaceId: record.workspaceId } : {}),
      ...(record.cwd ? { cwd: record.cwd } : {}),
      projections: {
        kind: 'sequenced',
        asOfSeq: record.asOfSeq,
        values: {
          title: record.title,
          sessionListMetadata: { blank: Boolean(record.blank) },
        },
      },
    };
  }

  function findOrCreateSession(payload) {
    const input = payload && typeof payload === 'object' ? payload : {};
    const requestedId = typeof input.sessionId === 'string' && input.sessionId ? input.sessionId : '';
    if (requestedId) {
      const existing = sessions.find((s) => s.sessionId === requestedId);
      if (existing) {
        return { record: existing, created: false };
      }
    }
    const now = Date.now();
    const num = sessions.length + 1;
    const presentationTitle =
      input.presentation && typeof input.presentation === 'object' && typeof input.presentation.title === 'string'
        ? input.presentation.title
        : '';
    const title =
      (typeof input.title === 'string' && input.title.trim()) ||
      (presentationTitle && presentationTitle.trim()) ||
      'Sandbox Session';
    const record = {
      sessionId: requestedId || `${isSelfHostedProcess ? 'ses_sub_' : 'ses_sbx_'}${num}`,
      spaceId,
      title,
      createdAt: now,
      updatedAt: now,
      asOfSeq: 1,
      blank: input.blank === false ? false : true,
      workspaceId: typeof input.workspaceId === 'string' ? input.workspaceId : undefined,
      cwd: typeof input.cwd === 'string' ? input.cwd : undefined,
      agentPreset: typeof input.agentPreset === 'string' ? input.agentPreset : undefined,
    };
    sessions.push(record);
    ensureSessionLogOnDisk(record);

    const targetWs =
      (record.workspaceId && workspaces.find((w) => w.workspaceId === record.workspaceId)) ||
      workspaces[0];
    if (targetWs) {
      if (!targetWs.sessionIds.includes(record.sessionId)) {
        targetWs.sessionIds.push(record.sessionId);
      }
      targetWs.updatedAt = new Date(now).toISOString();
      broadcastStreamFrame('workspace/follow', () => ({ type: 'upsert', workspace: targetWs }));
    }

    persistState();

    const summary = buildSessionSummary(record);
    for (const ws of wsClients.keys()) {
      sendWsJson(ws, { type: 'host/session-added', ...summary, spaceId });
    }
    broadcastStreamFrame('$events', () => ({
      type: 'emit',
      event: 'api-session/added',
      args: [summary],
    }));
    broadcastStreamFrame('session/control', () => ({
      type: 'projection',
      sessionId: record.sessionId,
      seq: record.asOfSeq,
      changes: [
        { key: 'title', val: record.title },
        { key: 'sessionListMetadata', val: { blank: Boolean(record.blank) } },
      ],
    }));

    return { record, created: true };
  }

  function materializeSession(payload) {
    const input = payload && typeof payload === 'object' ? payload : {};
    const sessionId = typeof input.sessionId === 'string' ? input.sessionId.trim() : '';
    if (!sessionId) {
      throw new Error('sessionId is required');
    }
    const now = Date.now();
    const createdAt =
      typeof input.createdAtMs === 'number' && Number.isFinite(input.createdAtMs)
        ? input.createdAtMs
        : now;
    const updatedAt =
      typeof input.updatedAtMs === 'number' && Number.isFinite(input.updatedAtMs)
        ? input.updatedAtMs
        : createdAt;
    const rawEvents = Array.isArray(input.events) ? input.events : [];
    const normalizedEvents = rawEvents
      .filter((e) => e && typeof e === 'object' && typeof e.type === 'string')
      .map((e, idx) => ({
        seq: typeof e.seq === 'number' && Number.isFinite(e.seq) ? e.seq : idx,
        type: e.type,
        time: typeof e.time === 'number' && Number.isFinite(e.time) ? e.time : createdAt,
        data: e.data ?? {},
        ...(e.surfaceOp !== undefined ? { surfaceOp: e.surfaceOp } : {}),
        ...(e.ignorable !== undefined ? { ignorable: Boolean(e.ignorable) } : {}),
      }))
      .sort((a, b) => a.seq - b.seq);
    const resolvedCwd =
      (typeof input.cwd === 'string' && input.cwd.trim()) ||
      (dshHome ? `${dshHome}/workspace` : `/wisle/spaces/${spaceId}`);
    const title = (typeof input.title === 'string' && input.title.trim()) || 'Sandbox Session';
    const lineage = input.lineage && typeof input.lineage === 'object' ? input.lineage : {};

    const hasContentEvents = normalizedEvents.some(
      (e) => e.type !== 'session/title' && e.type !== 'session/presentation',
    );
    let existing = sessions.find((s) => s.sessionId === sessionId);
    if (existing) {
      existing.title = title;
      existing.updatedAt = updatedAt;
      existing.createdAt = existing.createdAt || createdAt;
      existing.asOfSeq = Math.max(existing.asOfSeq || 0, normalizedEvents.length);
      existing.blank = !hasContentEvents;
      existing.cwd = resolvedCwd;
      existing.events = normalizedEvents;
      existing.isSeeded = Boolean(lineage.isSeeded);
      existing.delegationDepth =
        typeof lineage.delegationDepth === 'number' ? lineage.delegationDepth : 0;
    } else {
      existing = {
        sessionId,
        spaceId,
        title,
        createdAt,
        updatedAt,
        asOfSeq: Math.max(1, normalizedEvents.length),
        blank: !hasContentEvents,
        workspaceId: defaultWorkspaceId,
        cwd: resolvedCwd,
        agentPreset: typeof lineage.agentPreset === 'string' ? lineage.agentPreset : undefined,
        isSeeded: Boolean(lineage.isSeeded),
        delegationDepth: typeof lineage.delegationDepth === 'number' ? lineage.delegationDepth : 0,
        events: normalizedEvents,
      };
      sessions.push(existing);
    }
    ensureSessionLogOnDisk(existing);

    const targetWs = workspaces[0];
    if (targetWs && !targetWs.sessionIds.includes(sessionId)) {
      targetWs.sessionIds.push(sessionId);
      targetWs.updatedAt = new Date(now).toISOString();
    }
    persistState();

    return {
      ok: true,
      sessionId,
      cwd: resolvedCwd,
      eventCount: normalizedEvents.length,
      attachmentCount: Array.isArray(input.attachments) ? input.attachments.length : 0,
      verified: true,
    };
  }

  function findOrCreateWorkspace(payload) {
    const input = payload && typeof payload === 'object' ? payload : {};
    const rawPath = typeof input.path === 'string' && input.path.trim() ? input.path.trim() : dshHome;
    const existing = workspaces.find((w) => w.path === rawPath);
    if (existing) {
      return { workspace: existing, created: false };
    }
    const nowIso = new Date().toISOString();
    const baseName = rawPath.split('/').filter(Boolean).pop() || 'workspace';
    const title =
      typeof input.title === 'string' && input.title.trim()
        ? input.title.trim()
        : baseName;
    const customCount = workspaces.filter((w) => w.workspaceId !== defaultWorkspaceId).length;
    const workspace = {
      workspaceId: `ws_${customCount + 1}`,
      path: rawPath,
      title,
      sessionIds: [],
      createdAt: nowIso,
      updatedAt: nowIso,
    };
    workspaces.push(workspace);
    persistState();
    broadcastStreamFrame('workspace/follow', () => ({ type: 'upsert', workspace }));
    return { workspace, created: true };
  }

  function buildControlProjections() {
    const projections = {};
    for (const s of sessions) {
      projections[s.sessionId] = {
        asOfSeq: s.asOfSeq,
        values: {
          title: s.title,
          sessionListMetadata: { blank: Boolean(s.blank) },
        },
      };
    }
    return projections;
  }

  function dispatchHarnessRpc(method, payload) {
    const input = payload && typeof payload === 'object' ? payload : {};
    if (method === 'session/list') {
      return { handled: true, value: { items: sessions.map(buildSessionSummary) } };
    }
    if (
      method === 'session/send' ||
      method === 'session/prompt' ||
      method === 'turn/start' ||
      method === 'message/send' ||
      method === 'agent/prompt' ||
      method === 'agent/run'
    ) {
      const targetId = typeof input.sessionId === 'string' ? input.sessionId : '';
      const found = targetId ? sessions.find((s) => s.sessionId === targetId) : null;
      if (found && found.blank) {
        found.blank = false;
        found.updatedAt = Date.now();
        found.asOfSeq = (found.asOfSeq || 1) + 1;
        persistState();
        broadcastStreamFrame('session/control', () => ({
          type: 'projection',
          sessionId: found.sessionId,
          seq: found.asOfSeq,
          changes: [{ key: 'sessionListMetadata', val: { blank: false } }],
        }));
      }
    }
    if (method === 'session/create') {
      const { record } = findOrCreateSession(input);
      const summary = buildSessionSummary(record);
      return {
        handled: true,
        value: {
          sessionId: record.sessionId,
          ...(record.agentPreset ? { agentPreset: record.agentPreset } : {}),
          summary,
          projections: summary.projections,
        },
      };
    }
    if (method === 'session/projections') {
      const targetId = typeof input.sessionId === 'string' ? input.sessionId : '';
      const found = sessions.find((s) => s.sessionId === targetId);
      return {
        handled: true,
        value: found
          ? {
              kind: 'sequenced',
              asOfSeq: found.asOfSeq,
              values: {
                title: found.title,
                sessionListMetadata: { blank: Boolean(found.blank) },
              },
            }
          : null,
      };
    }
    if (method === 'session/search') {
      const query = typeof input.query === 'string' ? input.query.trim().toLowerCase() : '';
      const matched = sessions.filter(
        (s) => !query || s.title.toLowerCase().includes(query) || s.sessionId.toLowerCase().includes(query),
      );
      return {
        handled: true,
        value: {
          items: matched.slice(0, 20).map((s) => ({
            sessionId: s.sessionId,
            snippet: s.title,
          })),
          hasMore: matched.length > 20,
        },
      };
    }
    if (method === 'session/events') {
      const targetId =
        (typeof input.sessionId === 'string' && input.sessionId) ||
        (input.address &&
        typeof input.address === 'object' &&
        typeof input.address.sessionId === 'string'
          ? input.address.sessionId
          : '') ||
        (input.args && typeof input.args === 'object' && typeof input.args.sessionId === 'string'
          ? input.args.sessionId
          : '');
      const found = sessions.find((s) => s.sessionId === targetId);
      if (!found) {
        return {
          handled: true,
          error: {
            code: 'session/not-found',
            message: `session "${targetId}" not found`,
            details: {},
          },
        };
      }
      return {
        handled: true,
        value: {
          sessionId: found.sessionId,
          cwd: found.cwd || dshHome || '/',
          items: Array.isArray(found.events) ? found.events : [],
        },
      };
    }
    if (method === 'workspace/list') {
      return { handled: true, value: { items: workspaces } };
    }
    if (method === 'workspace/create') {
      return { handled: true, value: findOrCreateWorkspace(input) };
    }
    return { handled: false, value: null };
  }

  const server = http.createServer((req, res) => {
    const url = new URL(req.url || '/', 'http://127.0.0.1');
    if (url.pathname === '/healthz') {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(
        JSON.stringify({
          ok: true,
          mode: runtimeMode,
          pid: process.pid,
          uid: typeof process.getuid === 'function' ? process.getuid() : null,
          spaceId,
          dshHome,
          isolatedHome,
          envKeys: Object.keys(process.env).sort(),
        }),
      );
      return;
    }

    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      let body = null;
      const raw = Buffer.concat(chunks).toString('utf8');
      if (raw) {
        try {
          body = JSON.parse(raw);
        } catch {
          body = raw;
        }
      }

      if (url.pathname.startsWith('/_wisle/')) {
        void (async () => {
          try {
            const plugin = await loadSandboxPluginHelpers();
            if (req.method !== 'POST') {
              res.writeHead(405, { 'content-type': 'application/json' });
              res.end(JSON.stringify({ ok: false, error: 'Method Not Allowed' }));
              return;
            }
            const auth = plugin.verifySandboxInternalAuth(req, {
              internalToken: configuredInternalToken,
              spaceId,
              allowInsecure: allowInsecureInternalAuth,
            });
            if (!auth.ok) {
              res.writeHead(auth.status, { 'content-type': 'application/json' });
              res.end(JSON.stringify({ ok: false, code: auth.code, error: auth.error }));
              return;
            }

            if (url.pathname === '/_wisle/sessions/materialize') {
              const result = await plugin.handleMaterializeSession({
                dshHome,
                workspaceRoot: workspaceDir,
                configuredSpaceId: spaceId,
                body,
              });
              if (!result.staged) {
                materializeSession({
                  ...(body && typeof body === 'object' ? body : {}),
                  sessionId: result.rawSessionId,
                  cwd: result.cwd,
                });
              }
              res.writeHead(200, { 'content-type': 'application/json' });
              res.end(JSON.stringify(result));
              return;
            }

            if (url.pathname === '/_wisle/sessions/export-active') {
              const reqSid =
                (typeof body?.sessionId === 'string' && body.sessionId.trim()) ||
                (typeof body?.rawSessionId === 'string' && body.rawSessionId.trim()) ||
                '';
              const memSession = reqSid ? sessions.find((s) => s.sessionId === reqSid) : null;
              if (memSession) {
                ensureSessionLogOnDisk(memSession, plugin);
              }
              const result = await plugin.handleExportActiveSession({
                dshHome,
                workspaceRoot: workspaceDir,
                body,
              });
              res.writeHead(200, { 'content-type': 'application/json' });
              res.end(JSON.stringify(result));
              return;
            }

            if (url.pathname === '/_wisle/sessions/activate') {
              const result = await plugin.handleActivateSession({
                dshHome,
                workspaceRoot: workspaceDir,
                body,
              });
              const exported = await plugin.handleExportActiveSession({
                dshHome,
                workspaceRoot: workspaceDir,
                body: { sessionId: result.rawSessionId },
              }).catch(() => null);
              if (exported) {
                materializeSession({
                  sessionId: exported.rawSessionId,
                  cwd: exported.cwd,
                  title: exported.title,
                  createdAtMs: exported.createdAtMs,
                  updatedAtMs: exported.updatedAtMs,
                  lineage: exported.lineage,
                  events: exported.events,
                  attachments: exported.attachments,
                });
              }
              res.writeHead(200, { 'content-type': 'application/json' });
              res.end(JSON.stringify(result));
              return;
            }

            if (url.pathname === '/_wisle/sessions/discard') {
              const result = plugin.handleDiscardStaging({
                dshHome,
                body,
              });
              res.writeHead(200, { 'content-type': 'application/json' });
              res.end(JSON.stringify(result));
              return;
            }

            if (url.pathname === '/_wisle/bots/wake-run') {
              const result = await plugin.handleBotWakeRun({
                dshHome,
                configuredSpaceId: spaceId,
                body,
              });
              res.writeHead(200, { 'content-type': 'application/json' });
              res.end(JSON.stringify(result));
              return;
            }

            if (url.pathname === '/_wisle/bots/state-stage') {
              const result = plugin.handleBotStateStage({
                dshHome,
                body,
              });
              res.writeHead(200, { 'content-type': 'application/json' });
              res.end(JSON.stringify(result));
              return;
            }

            if (url.pathname === '/_wisle/bots/state-activate') {
              const result = plugin.handleBotStateActivate({
                dshHome,
                body,
              });
              res.writeHead(200, { 'content-type': 'application/json' });
              res.end(JSON.stringify(result));
              return;
            }

            if (url.pathname === '/_wisle/bots/state-export') {
              const result = plugin.handleBotStateExport({
                dshHome,
                body,
              });
              res.writeHead(200, { 'content-type': 'application/json' });
              res.end(JSON.stringify(result));
              return;
            }

            res.writeHead(404, { 'content-type': 'application/json' });
            res.end(JSON.stringify({ ok: false, error: `Unknown internal route: ${url.pathname}` }));
          } catch (err) {
            const status = typeof err?.status === 'number' ? err.status : 400;
            const code = typeof err?.code === 'string' ? err.code : 'SANDBOX_OPERATION_FAILED';
            res.writeHead(status, { 'content-type': 'application/json' });
            res.end(
              JSON.stringify({
                ok: false,
                code,
                error: err instanceof Error ? err.message : 'Internal sandbox operation failed',
              }),
            );
          }
        })();
        return;
      }

      if (req.method === 'POST' && url.pathname === '/api/host/rpc') {
        const method = body && typeof body === 'object' ? body.method : '';
        const payload = body && typeof body === 'object' ? body.payload || {} : {};
        if (method === 'host.describe') {
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(
            JSON.stringify({
              ok: true,
              value: { pid: process.pid, spaceId, dshHome, source: runtimeSource },
            }),
          );
          return;
        }
        if (method === 'session.create') {
          const { record } = findOrCreateSession(payload);
          const summary = buildSessionSummary(record);
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ ok: true, value: { ...summary, spaceId } }));
          return;
        }
        if (method === 'session.list') {
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ ok: true, value: { items: sessions.map(buildSessionSummary) } }));
          return;
        }
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(
          JSON.stringify({
            ok: true,
            value: { handled: true, method, spaceId, pid: process.pid, dshHome },
          }),
        );
        return;
      }

      if (req.method === 'POST' && url.pathname === '/api/git/rpc') {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(
          JSON.stringify({
            ok: true,
            value: {
              spaceId,
              pid: process.pid,
              action: body?.action || 'git-status',
              source: runtimeSource,
            },
          }),
        );
        return;
      }

      if (
        req.method === 'POST' &&
        url.pathname.startsWith('/api/') &&
        body &&
        typeof body === 'object' &&
        body.type === 'client-request' &&
        typeof body.rpcId === 'string'
      ) {
        const rpcMethod =
          typeof body.method === 'string' && body.method
            ? body.method
            : url.pathname.slice('/api/'.length);
        const dispatched = dispatchHarnessRpc(rpcMethod, body.payload);
        res.writeHead(200, { 'content-type': 'application/json' });
        if (dispatched.handled && dispatched.error) {
          res.end(
            JSON.stringify({
              type: 'server-response',
              rpcId: body.rpcId,
              result: {
                ok: false,
                error: dispatched.error,
              },
            }),
          );
        } else if (dispatched.handled) {
          res.end(
            JSON.stringify({
              type: 'server-response',
              rpcId: body.rpcId,
              result: { ok: true, value: dispatched.value },
            }),
          );
        } else {
          res.end(
            JSON.stringify({
              type: 'server-response',
              rpcId: body.rpcId,
              result: {
                ok: false,
                error: {
                  code: 'gateway/not-found',
                  message: `Unsupported RPC method: ${rpcMethod}`,
                  details: {},
                },
              },
            }),
          );
        }
        return;
      }

      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(
        JSON.stringify({
          ok: true,
          method: req.method,
          path: url.pathname + url.search,
          spaceId,
          dshHome,
          isolatedHome,
          pid: process.pid,
          actorUserId: req.headers['x-wisle-actor-user-id'] || null,
          executionOwnerId: req.headers['x-wisle-execution-owner-id'] || null,
          body,
        }),
      );
    });
  });

  server.on('upgrade', (req, socket) => {
    const url = new URL(req.url || '/', 'http://127.0.0.1');
    if (url.pathname !== '/api/remote.mux') {
      socket.destroy();
      return;
    }
    const key = req.headers['sec-websocket-key'];
    if (!key || typeof key !== 'string') {
      socket.destroy();
      return;
    }
    const accept = createHash('sha1')
      .update(`${key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`)
      .digest('base64');
    socket.write(
      `HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ${accept}\r\n\r\n`,
    );
    const streams = new Map();
    wsClients.set(socket, streams);
    sendWsJson(socket, { type: 'mux/ready', spaceId, pid: process.pid, dshHome });

    let buf = Buffer.alloc(0);
    socket.on('data', (chunk) => {
      buf = decodeWsFrames(Buffer.concat([buf, chunk]), (opcode, payload) => {
        if (opcode === 0x8) {
          wsClients.delete(socket);
          socket.end(Buffer.from([0x88, 0x00]));
        } else if (opcode === 0x9) {
          socket.write(Buffer.concat([Buffer.from([0x8a, payload.length]), payload]));
        } else if (opcode === 0x1) {
          const text = payload.toString('utf8');
          let msg = null;
          try {
            msg = JSON.parse(text);
          } catch {
            msg = null;
          }
          if (
            msg &&
            typeof msg === 'object' &&
            typeof msg.streamId === 'string' &&
            msg.streamId.length > 0 &&
            (msg.type === 'open' ||
              msg.type === 'cancel' ||
              msg.type === 'end' ||
              msg.type === 'item')
          ) {
            if (msg.type === 'open') {
              const endpoint = typeof msg.endpoint === 'string' ? msg.endpoint : '';
              streams.set(msg.streamId, { endpoint, payload: msg.payload });
              if (endpoint === '$events') {
                sendWsJson(socket, {
                  type: 'item',
                  streamId: msg.streamId,
                  value: { type: 'ready', clientId: `cloud_${spaceId}`, host: { home: dshHome } },
                });
              } else if (endpoint === 'workspace/follow') {
                sendWsJson(socket, {
                  type: 'item',
                  streamId: msg.streamId,
                  value: {
                    type: 'baseline',
                    value: {
                      items: workspaces,
                      archivedSessionIds: [],
                      pinnedSessionIds: [],
                      scratchCwd: dshHome,
                    },
                  },
                });
              } else if (endpoint === 'session/control') {
                sendWsJson(socket, {
                  type: 'item',
                  streamId: msg.streamId,
                  value: {
                    type: 'baseline',
                    value: { projections: buildControlProjections() },
                  },
                });
              } else if (endpoint === 'session/follow') {
                const p = msg.payload && typeof msg.payload === 'object' ? msg.payload : {};
                const addr = p.address && typeof p.address === 'object' ? p.address : {};
                const reqSessionId =
                  (typeof addr.sessionId === 'string' && addr.sessionId) ||
                  (typeof p.sessionId === 'string' && p.sessionId) ||
                  '';
                const found = sessions.find((s) => s.sessionId === reqSessionId);
                if (!found) {
                  streams.delete(msg.streamId);
                  sendWsJson(socket, {
                    type: 'error',
                    streamId: msg.streamId,
                    error: {
                      code: 'session/not-found',
                      message: `session "${reqSessionId}" not found`,
                      details: {},
                    },
                  });
                } else {
                  const records = Array.isArray(found.events) ? found.events : [];
                  sendWsJson(socket, {
                    type: 'item',
                    streamId: msg.streamId,
                    value: {
                      type: 'snapshot',
                      header: {
                        type: 'session',
                        version: 4,
                        id: found.sessionId,
                        createdAt: found.createdAt || found.updatedAt,
                        cwd: found.cwd || (dshHome ? `${dshHome}/workspace` : `/wisle/spaces/${spaceId}`),
                        isSeeded: Boolean(found.isSeeded),
                        delegationDepth: found.delegationDepth || 0,
                      },
                      projections: {
                        kind: 'sequenced',
                        asOfSeq: found.asOfSeq,
                        values: {
                          title: found.title,
                          sessionListMetadata: { blank: Boolean(found.blank) },
                        },
                      },
                      cursor: records.length,
                      records,
                      hasMore: false,
                      assistantStream: { revision: 0, text: '', thinking: '' },
                    },
                  });
                }
              } else if (endpoint === 'sessionStatus/follow') {
                sendWsJson(socket, {
                  type: 'item',
                  streamId: msg.streamId,
                  value: { type: 'baseline', items: [], statuses: {} },
                });
              } else {
                streams.delete(msg.streamId);
                sendWsJson(socket, {
                  type: 'error',
                  streamId: msg.streamId,
                  error: {
                    code: 'gateway/not-found',
                    message: `Unsupported stream endpoint: ${endpoint}`,
                    details: {},
                  },
                });
              }
            } else if (msg.type === 'cancel' || msg.type === 'end') {
              streams.delete(msg.streamId);
            }
            return;
          }
          sendWsJson(socket, {
            type: 'mux/echo',
            spaceId,
            pid: process.pid,
            data: text,
          });
        }
      });
    });
    socket.on('close', () => wsClients.delete(socket));
    socket.on('error', () => wsClients.delete(socket));
  });

  const shutdown = () => {
    for (const ws of wsClients.keys()) {
      try {
        ws.destroy();
      } catch {
        // Ignore
      }
    }
    server.close(() => process.exit(0));
    setTimeout(() => process.exit(0), 200).unref();
  };
  process.on('SIGTERM', shutdown);
  process.on('SIGINT', shutdown);

  server.listen(port, host);
}
