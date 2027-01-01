import { spawn, type ChildProcess } from 'node:child_process';
import { once } from 'node:events';
import { existsSync, mkdirSync, realpathSync } from 'node:fs';
import { createServer as createNetServer } from 'node:net';
import { probeRuntimeHealth } from './capabilities.js';
import { dirname, join, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { DEFAULT_SANDBOX_HEALTH_TIMEOUT_MS, type WisleCloudConfig } from '../../config.js';
import { AppError } from '../../shared/errors.js';

const SAFE_SPACE_ID_RE = /^[A-Za-z0-9_-]{1,128}$/;

/**
 * Repo-bundled real sandbox entrypoint (loads the real `wisle-sandbox-plugin` internal handlers:
 * staging / activate / export-active / discard / workspaceSnapshot). Used as the default self-hosted
 * runner entry when `WISLE_RUNNER_ENTRY_PATH` is not configured, so a Docker-less self-hosted
 * deployment gets the same `/_wisle/*` surface that `server-info` advertises.
 */
export const BUNDLED_SANDBOX_ENTRYPOINT_PATH = resolve(
  dirname(fileURLToPath(import.meta.url)),
  '..',
  '..',
  '..',
  'docker',
  'sandbox-entrypoint.mjs',
);

const SAFE_ENV_ALLOWLIST = [
  'PATH',
  'Path',
  'PATHEXT',
  'SYSTEMROOT',
  'SystemRoot',
  'COMSPEC',
  'ComSpec',
  'WINDIR',
  'LANG',
  'LC_ALL',
  'TERM',
  'TZ',
  'NODE_EXTRA_CA_CERTS',
] as const;

export interface SelfHostedRunnerLaunchSpec {
  runnerId: string;
  spaceId: string;
  executionOwnerId: string;
  actorUserId: string;
  command: string;
  args: string[];
  cwd: string;
  dshHomeDir: string;
  harnessEntryPath: string;
  port: number;
  env: Record<string, string>;
  isolated: true;
}

export interface RunnerProcessHandle {
  pid?: number;
  cwd?: string;
  port: number;
  upstreamBaseUrl: string;
  onExit(listener: (code: number | null, signal: NodeJS.Signals | null) => void): void;
  kill(signal?: NodeJS.Signals): Promise<void>;
}

export type RunnerSpawnFactory = (
  spec: SelfHostedRunnerLaunchSpec,
) => Promise<RunnerProcessHandle> | RunnerProcessHandle;

export function assertSafeSpaceId(spaceId: string): void {
  if (!SAFE_SPACE_ID_RE.test(spaceId)) {
    throw new AppError({
      code: 'VALIDATION_ERROR',
      status: 400,
      message: `Invalid spaceId for isolated runner: ${spaceId}`,
    });
  }
}

export async function allocateLoopbackPort(): Promise<number> {
  return new Promise((resolvePort, reject) => {
    const server = createNetServer();
    server.unref();
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      if (!addr || typeof addr === 'string') {
        server.close(() => reject(new Error('Failed to allocate loopback port')));
        return;
      }
      const { port } = addr;
      server.close((err) => {
        if (err) reject(err);
        else resolvePort(port);
      });
    });
  });
}

function buildSanitizedEnv(
  dshHomeDir: string,
  port: number,
  input: {
    spaceId: string;
    runnerId?: string;
    executionOwnerId: string;
    actorUserId: string;
  },
  baseEnv: Record<string, string | undefined> = process.env,
): Record<string, string> {
  const env: Record<string, string> = {};
  for (const key of SAFE_ENV_ALLOWLIST) {
    const val = baseEnv[key];
    if (typeof val === 'string' && val.length > 0) {
      env[key] = val;
    }
  }
  env.HOME = dshHomeDir;
  env.USERPROFILE = dshHomeDir;
  env.DSH_HOME = dshHomeDir;
  env.DSH_CLOUD_ISOLATED_HOME = '1';
  env.WISLE_EXECUTION_MODE = 'self_hosted_process';
  env.WISLE_SPACE_ID = input.spaceId;
  if (input.runnerId) {
    env.WISLE_RUNNER_ID = input.runnerId;
  }
  env.WISLE_EXECUTION_OWNER_ID = input.executionOwnerId;
  env.WISLE_ACTOR_USER_ID = input.actorUserId;
  env.WISLE_RUNNER_ISOLATED = '1';
  env.HOST = '127.0.0.1';
  env.PORT = String(port);
  env.WISLE_RUNNER_PORT = String(port);
  env.DSH_PORT = String(port);
  return env;
}

/**
 * Generate an isolated per-Space OS subprocess runner configuration for self-hosted deployments.
 * Control-plane secrets (JWT signing key, credential vault master key) are strictly excluded.
 */
export function buildSelfHostedRunnerConfig(
  config: WisleCloudConfig,
  input: {
    spaceId: string;
    runnerId: string;
    executionOwnerId: string;
    actorUserId: string;
    port?: number;
    nodeExecPath?: string;
    harnessEntryPath?: string;
  },
): SelfHostedRunnerLaunchSpec {
  assertSafeSpaceId(input.spaceId);
  const rootDir = resolve(config.runnerWorkspaceRoot);
  const dshHomeDir = resolve(rootDir, input.spaceId);
  if (!dshHomeDir.startsWith(rootDir + sep)) {
    throw new AppError({
      code: 'VALIDATION_ERROR',
      status: 400,
      message: 'Space runner home directory escapes configured workspace root',
    });
  }

  const workspaceDir = join(dshHomeDir, 'workspace');
  const port = input.port ?? 0;
  const harnessEntryPath =
    input.harnessEntryPath ??
    config.runnerEntryPath ??
    (existsSync(BUNDLED_SANDBOX_ENTRYPOINT_PATH)
      ? BUNDLED_SANDBOX_ENTRYPOINT_PATH
      : join(dshHomeDir, 'runner-entry.mjs'));
  const command = input.nodeExecPath ?? config.runnerCommand ?? process.execPath;

  return {
    runnerId: input.runnerId,
    spaceId: input.spaceId,
    executionOwnerId: input.executionOwnerId,
    actorUserId: input.actorUserId,
    command,
    args: [
      harnessEntryPath,
      '--space-id',
      input.spaceId,
      '--dsh-home',
      dshHomeDir,
      '--workspace',
      workspaceDir,
      '--host',
      '127.0.0.1',
      '--port',
      String(port),
    ],
    cwd: workspaceDir,
    dshHomeDir,
    harnessEntryPath,
    port,
    env: buildSanitizedEnv(dshHomeDir, port, input),
    isolated: true,
  };
}

const BUILT_IN_RUNNER_SCRIPT = `
import { createHash } from 'node:crypto';
import http from 'node:http';

const spaceId = process.env.WISLE_SPACE_ID || '';
const dshHome = process.env.DSH_HOME || '';
const isolatedHome = process.env.DSH_CLOUD_ISOLATED_HOME || '0';
const port = Number(process.env.PORT || '0');
const sessions = [];
const workspaces = [];
const wsClients = new Map();

function buildSessionSummary(sessionRecord) {
  return {
    sessionId: sessionRecord.sessionId,
    updatedAt: sessionRecord.updatedAt,
    agentAvailable: true,
    formatStatus: 'current',
    running: false,
    blank: Boolean(sessionRecord.blank),
    ...(sessionRecord.workspaceId ? { workspaceId: sessionRecord.workspaceId } : {}),
    ...(sessionRecord.cwd ? { cwd: sessionRecord.cwd } : {}),
    projections: {
      kind: 'sequenced',
      asOfSeq: sessionRecord.asOfSeq,
      values: {
        title: sessionRecord.title,
        sessionListMetadata: { blank: Boolean(sessionRecord.blank) },
      },
    },
  };
}

function sendWsJson(socket, payload) {
  try {
    socket.write(encodeWsText(JSON.stringify(payload)));
  } catch {}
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

function findOrCreateRunnerSession(payload) {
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
    'Subprocess Session';
  const record = {
    sessionId: requestedId || 'ses_sub_' + num,
    spaceId,
    title,
    updatedAt: now,
    asOfSeq: 1,
    blank: false,
    workspaceId: typeof input.workspaceId === 'string' ? input.workspaceId : undefined,
    cwd: typeof input.cwd === 'string' && input.cwd ? input.cwd
      : workspaces.find((w) => w.workspaceId === input.workspaceId)?.path || dshHome,
    agentPreset: typeof input.agentPreset === 'string' ? input.agentPreset : undefined,
  };
  sessions.push(record);

  const targetWs =
    record.workspaceId ? workspaces.find((w) => w.workspaceId === record.workspaceId) : undefined;
  if (targetWs) {
    if (!targetWs.sessionIds.includes(record.sessionId)) {
      targetWs.sessionIds.push(record.sessionId);
    }
    targetWs.updatedAt = new Date(now).toISOString();
    broadcastStreamFrame('workspace/follow', () => ({ type: 'upsert', workspace: targetWs }));
  }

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

function materializeRunnerSession(payload) {
  const input = payload && typeof payload === 'object' ? payload : {};
  const sessionId = typeof input.sessionId === 'string' ? input.sessionId.trim() : '';
  if (!sessionId) {
    throw new Error('sessionId is required');
  }
  const now = Date.now();
  const createdAt = typeof input.createdAtMs === 'number' && Number.isFinite(input.createdAtMs) ? input.createdAtMs : now;
  const updatedAt = typeof input.updatedAtMs === 'number' && Number.isFinite(input.updatedAtMs) ? input.updatedAtMs : createdAt;
  const rawEvents = Array.isArray(input.events) ? input.events : [];
  const normalizedEvents = rawEvents
    .filter((e) => e && typeof e === 'object' && typeof e.type === 'string')
    .map((e, idx) => ({
      seq: typeof e.seq === 'number' && Number.isFinite(e.seq) ? e.seq : idx,
      type: e.type,
      time: typeof e.time === 'number' && Number.isFinite(e.time) ? e.time : createdAt,
      data: e.data ?? {},
      ...(e.surfaceOp !== undefined ? { surfaceOp: e.surfaceOp } : {}),
      ...(e.sourceEventSeqs !== undefined ? { sourceEventSeqs: e.sourceEventSeqs } : {}),
      ...(e.ignorable !== undefined ? { ignorable: Boolean(e.ignorable) } : {}),
    }))
    .sort((a, b) => a.seq - b.seq);
  const resolvedCwd =
    (typeof input.cwd === 'string' && input.cwd.trim()) ||
    (dshHome ? dshHome + '/workspace' : '/wisle/spaces/' + spaceId);
  const title = (typeof input.title === 'string' && input.title.trim()) || 'Cloud Session';
  const lineage = input.lineage && typeof input.lineage === 'object' ? input.lineage : {};

  let existing = sessions.find((s) => s.sessionId === sessionId);
  if (existing) {
    existing.title = title;
    existing.updatedAt = updatedAt;
    existing.createdAt = existing.createdAt || createdAt;
    existing.asOfSeq = Math.max(existing.asOfSeq || 0, normalizedEvents.length);
    existing.cwd = resolvedCwd;
    existing.events = normalizedEvents;
    existing.isSeeded = Boolean(lineage.isSeeded);
    existing.delegationDepth = typeof lineage.delegationDepth === 'number' ? lineage.delegationDepth : 0;
  } else {
    existing = {
      sessionId,
      spaceId,
      title,
      createdAt,
      updatedAt,
      asOfSeq: Math.max(1, normalizedEvents.length),
      blank: false,
      workspaceId: typeof input.workspaceId === 'string' && !input.workspaceId.startsWith('ws_space_') ? input.workspaceId : undefined,
      cwd: resolvedCwd,
      agentPreset: typeof lineage.agentPreset === 'string' ? lineage.agentPreset : undefined,
      isSeeded: Boolean(lineage.isSeeded),
      delegationDepth: typeof lineage.delegationDepth === 'number' ? lineage.delegationDepth : 0,
      events: normalizedEvents,
    };
    sessions.push(existing);
  }

  const targetWs = existing.workspaceId ? workspaces.find((w) => w.workspaceId === existing.workspaceId) : undefined;
  if (targetWs && !targetWs.sessionIds.includes(sessionId)) {
    targetWs.sessionIds.push(sessionId);
    targetWs.updatedAt = new Date(now).toISOString();
  }
  return {
    ok: true,
    sessionId,
    cwd: resolvedCwd,
    eventCount: normalizedEvents.length,
    attachmentCount: Array.isArray(input.attachments) ? input.attachments.length : 0,
    verified: true,
  };
}

function findOrCreateRunnerWorkspace(payload) {
  const input = payload && typeof payload === 'object' ? payload : {};
  const rawPath = typeof input.path === 'string' && input.path.trim() ? input.path.trim() : (dshHome || '/');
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
  const customCount = workspaces.length;
  const workspace = {
    workspaceId: 'ws_' + (customCount + 1),
    path: rawPath,
    title,
    sessionIds: [],
    createdAt: nowIso,
    updatedAt: nowIso,
  };
  workspaces.push(workspace);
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
  if (method === 'models/catalog' && process.env.WISLE_RUNNER_CATALOG) {
    return { handled: true, value: JSON.parse(process.env.WISLE_RUNNER_CATALOG) };
  }
  const input = payload && typeof payload === 'object' ? payload : {};
  if (method === 'session/list') {
    return {
      handled: true,
      value: { items: sessions.map(buildSessionSummary) },
    };
  }
  if (method === 'session/create') {
    const { record } = findOrCreateRunnerSession(input);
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
      (input.address && typeof input.address === 'object' && typeof input.address.sessionId === 'string' ? input.address.sessionId : '') ||
      (input.args && typeof input.args === 'object' && typeof input.args.sessionId === 'string' ? input.args.sessionId : '');
    const found = sessions.find((s) => s.sessionId === targetId);
    if (!found) {
      return {
        handled: true,
        error: {
          code: 'session/not-found',
          message: 'session "' + targetId + '" not found',
          data: {},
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
    return {
      handled: true,
      value: { items: workspaces },
    };
  }
  if (method === 'workspace/create') {
    return {
      handled: true,
      value: findOrCreateRunnerWorkspace(input),
    };
  }
  return { handled: false, value: null };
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

const server = http.createServer((req, res) => {
  const url = new URL(req.url || '/', 'http://127.0.0.1');
  if (req.method === 'GET' && url.pathname === '/api/models/catalog' && process.env.WISLE_RUNNER_CATALOG) {
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(process.env.WISLE_RUNNER_CATALOG);
    return;
  }
  if (url.pathname === '/healthz') {
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({
      ok: true,
      pid: process.pid,
      spaceId,
      dshHome,
      isolatedHome,
      envKeys: Object.keys(process.env).sort(),
    }));
    return;
  }

  const chunks = [];
  req.on('data', (c) => chunks.push(c));
  req.on('end', () => {
    let body = null;
    const raw = Buffer.concat(chunks).toString('utf8');
    if (raw) {
      try { body = JSON.parse(raw); } catch { body = raw; }
    }

    if (req.method === 'POST' && url.pathname === '/_wisle/sessions/materialize') {
      try {
        const result = materializeRunnerSession(body);
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify(result));
      } catch (err) {
        res.writeHead(400, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ ok: false, error: err instanceof Error ? err.message : 'Materialization failed' }));
      }
      return;
    }

    if (req.method === 'POST' && url.pathname === '/api/host/rpc') {
      const method = body && typeof body === 'object' ? body.method : '';
      const payload = body && typeof body === 'object' ? (body.payload || {}) : {};
      if (method === 'host.describe') {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ ok: true, value: { pid: process.pid, spaceId, dshHome, source: 'self_hosted_subprocess' } }));
        return;
      }
      if (method === 'session.create') {
        const { record } = findOrCreateRunnerSession(payload);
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
      res.end(JSON.stringify({ ok: true, value: { handled: true, method, spaceId, pid: process.pid, dshHome } }));
      return;
    }

    if (req.method === 'POST' && url.pathname === '/api/git/rpc') {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ ok: true, value: { spaceId, pid: process.pid, action: body?.action || 'git-status', source: 'self_hosted_subprocess' } }));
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
      const rpcMethod = typeof body.method === 'string' && body.method ? body.method : url.pathname.slice('/api/'.length);
      const dispatched = dispatchHarnessRpc(rpcMethod, body.payload);
      res.writeHead(200, { 'content-type': 'application/json' });
      if (dispatched.handled && dispatched.error) {
        res.end(JSON.stringify({
          type: 'server-response',
          rpcId: body.rpcId,
          result: {
            ok: false,
            error: dispatched.error,
          },
        }));
      } else if (dispatched.handled) {
        res.end(JSON.stringify({
          type: 'server-response',
          rpcId: body.rpcId,
          result: { ok: true, value: dispatched.value },
        }));
      } else {
        res.end(JSON.stringify({
          type: 'server-response',
          rpcId: body.rpcId,
          result: {
            ok: false,
            error: {
              code: 'gateway/not-found',
              message: 'Unsupported RPC method: ' + rpcMethod,
              data: {},
            },
          },
        }));
      }
      return;
    }

    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({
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
    }));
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
  const accept = createHash('sha1').update(key + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11').digest('base64');
  socket.write(
    'HTTP/1.1 101 Switching Protocols\\r\\n' +
    'Upgrade: websocket\\r\\n' +
    'Connection: Upgrade\\r\\n' +
    'Sec-WebSocket-Accept: ' + accept + '\\r\\n\\r\\n'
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
        try { msg = JSON.parse(text); } catch { msg = null; }
        if (
          msg &&
          typeof msg === 'object' &&
          typeof msg.streamId === 'string' &&
          msg.streamId.length > 0 &&
          (msg.type === 'open' || msg.type === 'cancel' || msg.type === 'end' || msg.type === 'item')
        ) {
          if (msg.type === 'open') {
            const endpoint = typeof msg.endpoint === 'string' ? msg.endpoint : '';
            streams.set(msg.streamId, { endpoint, payload: msg.payload });
            if (endpoint === '$events') {
              sendWsJson(socket, {
                type: 'item',
                streamId: msg.streamId,
                value: { type: 'ready', clientId: 'cloud_' + spaceId, host: { home: dshHome } },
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
                    message: 'session "' + reqSessionId + '" not found',
                    data: {},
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
                      cwd: found.cwd || (dshHome ? dshHome + '/workspace' : '/wisle/spaces/' + spaceId),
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
                  message: 'Unsupported stream endpoint: ' + endpoint,
                  data: {},
                },
              });
            }
          } else if (msg.type === 'cancel' || msg.type === 'end') {
            streams.delete(msg.streamId);
          }
          return;
        }
        sendWsJson(socket, { type: 'mux/echo', spaceId, pid: process.pid, data: text });
      }
    });
  });
  socket.on('close', () => wsClients.delete(socket));
  socket.on('error', () => wsClients.delete(socket));
});

const shutdown = () => {
  for (const ws of wsClients.keys()) {
    try { ws.destroy(); } catch {}
  }
  server.close(() => process.exit(0));
  setTimeout(() => process.exit(0), 200).unref();
};
process.on('SIGTERM', shutdown);
process.on('SIGINT', shutdown);

server.listen(port, '127.0.0.1');
`;

async function waitForRunnerReady(
  port: number,
  spaceId: string,
  child: ChildProcess,
  getStderr: () => string,
  timeoutMs: number,
  intervalMs: number,
): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  let exited = false;
  let exitCode: number | null = null;

  const onExit = (code: number | null) => {
    exited = true;
    exitCode = code;
  };
  child.once('exit', onExit);

  try {
    while (Date.now() < deadline) {
      if (exited) {
        throw new Error(
          `Space runner exited prematurely (code=${exitCode}): ${getStderr() || 'no stderr'}`,
        );
      }
      const remaining = Math.max(1, deadline - Date.now());
      const signal = AbortSignal.timeout(Math.min(1000, remaining));
      if (await probeRuntimeHealth(`http://127.0.0.1:${port}`, fetch, signal, spaceId) && !exited) return;
      await new Promise((r) => setTimeout(r, Math.min(intervalMs, Math.max(0, deadline - Date.now()))));
    }
    throw new Error(`Timed out waiting for Space runner on 127.0.0.1:${port}`);
  } finally {
    child.off('exit', onExit);
  }
}

export function createDefaultRunnerSpawnFactory(startupTimeoutMs = DEFAULT_SANDBOX_HEALTH_TIMEOUT_MS, intervalMs = 100): RunnerSpawnFactory {
  return async (spec) => {
    mkdirSync(spec.dshHomeDir, { recursive: true });
    mkdirSync(spec.cwd, { recursive: true });
    const cwd = realpathSync.native(spec.cwd);

    const port = spec.port > 0 ? spec.port : await allocateLoopbackPort();
    const env: Record<string, string> = {
      ...spec.env,
      PORT: String(port),
      WISLE_RUNNER_PORT: String(port),
      DSH_PORT: String(port),
    };

    const hasExternalEntry = existsSync(spec.harnessEntryPath);
    const command = hasExternalEntry ? spec.command : process.execPath;
    const args = hasExternalEntry
      ? spec.args.map((arg, idx) =>
          idx > 0 && spec.args[idx - 1] === '--port' ? String(port) : arg,
        )
      : ['--input-type=module', '-e', BUILT_IN_RUNNER_SCRIPT];

    const child = spawn(command, args, {
      cwd,
      env,
      // The runtime can write continuously. An unread stdout pipe blocks it.
      stdio: ['ignore', 'ignore', 'pipe'],
      windowsHide: true,
    });

    // A missing executable emits error without exit. Never wait for an exit
    // from a child that the OS could not start.
    await once(child, 'spawn');
    let stderrBuf = '';
    child.stderr?.on('data', (chunk: Buffer) => {
      if (stderrBuf.length < 8192) {
        stderrBuf += chunk.toString('utf8');
      }
    });

    let exited = false;
    const exitListeners = new Set<(code: number | null, signal: NodeJS.Signals | null) => void>();
    const exitPromise = new Promise<void>((resolveExit) => {
      child.once('exit', (code, signal) => {
        exited = true;
        for (const cb of exitListeners) {
          try {
            cb(code, signal);
          } catch {
            // Ignore listener failure
          }
        }
        resolveExit();
      });
    });

    try {
      await waitForRunnerReady(port, spec.spaceId, child, () => stderrBuf, startupTimeoutMs, intervalMs);
    } catch (err) {
      if (!exited) {
        try {
          child.kill('SIGKILL');
        } catch {
          // Ignore kill error
        }
        await exitPromise;
      }
      throw err;
    }

    return {
      pid: child.pid,
      cwd,
      port,
      upstreamBaseUrl: `http://127.0.0.1:${port}`,
      onExit(listener) {
        if (exited) {
          listener(child.exitCode, null);
          return;
        }
        exitListeners.add(listener);
      },
      async kill(signal = 'SIGTERM') {
        if (exited) {
          await exitPromise;
          return;
        }
        try {
          child.kill(signal);
        } catch {
          // Process already gone
        }
        const forceTimer = setTimeout(() => {
          if (!exited) {
            try {
              child.kill('SIGKILL');
            } catch {
              // Ignore
            }
          }
        }, 1500);
        forceTimer.unref();
        await exitPromise;
        clearTimeout(forceTimer);
      },
    };
  };
}
