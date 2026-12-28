import { spawn } from 'node:child_process';
import { createHash, randomUUID } from 'node:crypto';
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
    } catch (cause) {
      throw new Error('Cannot open the saved workspace index', { cause });
    }
  }

  const initialState = loadInitialState();
  const sessions = initialState.sessions;
  const workspaces = initialState.workspaces;
  const pluginFile = PLUGIN_CANDIDATE_PATHS.find((candidate) => existsSync(candidate));
  const { hydrateRecord, requestOf, sessionIdOf, snapshot, projections, applyRequest, ensureBlank } =
    await import(pathToFileURL(join(dirname(pluginFile), 'runner-sessions.mjs')).href);
  const { storeRunnerUpload, verifySandboxInternalAuth, publishedProject } = await loadSandboxPluginHelpers();
  let whale;
  async function serveWhale(req, res) {
    const auth = verifySandboxInternalAuth(req, {
      internalToken: configuredInternalToken, spaceId, allowInsecure: allowInsecureInternalAuth,
    });
    if (!auth.ok) {
      res.writeHead(auth.status, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ ok: false, code: auth.code }));
      return;
    }
    const moduleUrl = pathToFileURL(join(dirname(pluginFile), 'bot-domain.mjs')).href;
    whale ??= import(moduleUrl).then((module) => module.openEmbeddedWhale(dshHome));
    const rt = await whale;
    await rt.http.handler(req, res, { principal: { kind: 'owner' } });
  }
  const catalog = JSON.parse(process.env.WISLE_RUNNER_CATALOG || '{}');
  const uploads = new Map();
  // Upgrade old indices that filed imported projects in the synthetic space.
  let reindexed = false;
  for (const record of sessions) {
    hydrateRecord(dshHome, record, { existingOnly: record.journalVersion === 4 });
    if (indexProject(record).length) reindexed = true;
  }
  if (reindexed) persistState();

  function persistState() {
    for (const record of sessions) record.journalVersion = 4;
    const tmpPath = `${stateFilePath}.tmp`;
    writeFileSync(tmpPath, JSON.stringify({ sessions, workspaces }), { mode: 0o600, flush: true });
    renameSync(tmpPath, stateFilePath);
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

  function broadcastStreamFrame(endpoint, frameFactory, sessionId) {
    for (const [ws, streams] of wsClients.entries()) {
      for (const [streamId, sub] of streams.entries()) {
        if (sub.endpoint === endpoint && (!sessionId || sessionIdOf(sub.payload) === sessionId)) {
          sendWsJson(ws, { type: 'item', streamId, value: frameFactory() });
        }
      }
    }
  }

  function publish(record, batch) {
    persistState();
    for (const event of batch) {
      broadcastStreamFrame('session/follow', () => ({ type: 'event', event }), record.sessionId);
    }
    broadcastStreamFrame('session/control', () => ({
      type: 'projection', sessionId: record.sessionId, seq: record.asOfSeq,
      changes: Object.entries(projections(record).values).map(([key, val]) => ({ key, val })),
    }));
  }

  function buildSessionSummary(record) {
    return {
      sessionId: record.sessionId,
      updatedAt: record.updatedAt,
      agentAvailable: true,
      formatStatus: 'current',
      running: false,
      blank: Boolean(record.blank),
      ...((!record.workspaceId || record.workspaceId === defaultWorkspaceId) &&
        (record.cwd === dshHome || record.cwd === workspaceDir) ? { isScratch: true } : {}),
      ...(record.workspaceId && record.workspaceId !== defaultWorkspaceId ? { workspaceId: record.workspaceId } : {}),
      ...(record.cwd ? { cwd: record.cwd } : {}),
      projections: { kind: 'sequenced', ...projections(record) },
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
    const num = randomUUID();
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
      events: [
        { type: 'session/title', seq: 0, time: now, data: { title, messageSeqs: [], source: { kind: 'user' } } },
        ...(catalog.default ? [{ type: 'model/selection', seq: 1, time: now, data: catalog.default }] : []),
      ],
      blank: input.blank === false ? false : true,
      ...(typeof input.blankOperation === 'string' ? { blankOperation: input.blankOperation } : {}),
      workspaceId: typeof input.workspaceId === 'string' ? input.workspaceId : undefined,
      // No project selected means the runner's scratch directory. Keep this
      // identical to ensureBlank and the workspace/follow baseline.
      cwd: typeof input.cwd === 'string' && input.cwd ? input.cwd
        : workspaces.find((w) => w.workspaceId === input.workspaceId)?.path || dshHome,
      agentPreset: typeof input.agentPreset === 'string' ? input.agentPreset : undefined,
    };
    hydrateRecord(dshHome, record);
    sessions.push(record);

    const targetWs = record.workspaceId
      ? workspaces.find((w) => w.workspaceId === record.workspaceId)
      : record.cwd === dshHome ? undefined : workspaces.find((w) => w.path === record.cwd);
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

  function indexProject(record) {
    const project = publishedProject(dshHome, record.cwd);
    const changed = [];
    const target = project
      ? workspaceFor(project).workspace
      : workspaces.find(ws => ws.workspaceId === record.workspaceId);
    if (!target) return changed;
    for (const row of workspaces) {
      const included = row.sessionIds.includes(record.sessionId);
      if (row === target) {
        if (included && record.workspaceId === row.workspaceId) continue;
        record.workspaceId = row.workspaceId;
        if (!included) row.sessionIds.push(record.sessionId);
      } else if (included) {
        row.sessionIds = row.sessionIds.filter(id => id !== record.sessionId);
      } else continue;
      row.updatedAt = new Date().toISOString();
      changed.push(row);
    }
    return changed;
  }

  // Publish the session and its verified membership in one durable index.
  function indexActivatedSession(result) {
    const { rawSessionId: sessionId, cwd } = result;
    const previous = sessions.find(s => s.sessionId === sessionId);
    const record = {
      title: 'Sandbox Session', spaceId, sessionId, workspaceId: defaultWorkspaceId,
      ...previous, cwd,
    };
    hydrateRecord(dshHome, record, { existingOnly: true });
    if (result.workspaceSynced && !publishedProject(dshHome, record.cwd)) {
      throw new Error('The activated workspace is missing');
    }
    const changed = indexProject(record);
    if (previous) Object.assign(previous, record);
    else sessions.push(record);
    persistState();
    for (const workspace of changed) {
      broadcastStreamFrame('workspace/follow', () => ({ type: 'upsert', workspace }));
    }
    broadcastStreamFrame('$events', () => ({
      type: 'emit', event: 'api-session/added', args: [buildSessionSummary(record)],
    }));
    return result.workspaceSynced ? { ...result, workspaceId: record.workspaceId } : result;
  }

  function workspaceFor(payload) {
    const input = payload && typeof payload === 'object' ? payload : {};
    const requested = typeof input.path === 'string' && input.path.trim() ? input.path.trim() : dshHome;
    // Project metadata is scoped to this home. Use the same canonical path
    // for activation, lookup and creation even when the home has an alias.
    const rawPath = publishedProject(dshHome, requested)?.path ?? requested;
    const existing = workspaces.find(w => w.path === rawPath ||
      publishedProject(dshHome, w.path)?.path === rawPath);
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
    return { workspace, created: true };
  }

  function findOrCreateWorkspace(payload) {
    const result = workspaceFor(payload);
    if (result.created) {
      persistState();
      broadcastStreamFrame('workspace/follow', () => ({ type: 'upsert', workspace: result.workspace }));
    }
    return result;
  }

  function buildControlProjections() {
    return Object.fromEntries(sessions.map((record) => [record.sessionId, projections(record)]));
  }

  function dispatchHarnessRpc(method, payload) {
    const input = requestOf(payload);
    if (method === 'models/catalog' && catalog.groups) return { handled: true, value: catalog };
    if (method === 'session/list') {
      return { handled: true, value: { items: sessions.map(buildSessionSummary) } };
    }
    if (['session/selectModel', 'session/prompt', 'session/rename'].includes(method)) {
      const record = sessions.find((s) => s.sessionId === sessionIdOf(payload));
      return applyRequest({ home: dshHome, record, method, request: input, catalog, uploads, publish });
    }
    if (method === 'session/ensureBlank') {
      return ensureBlank({ request: input, home: dshHome, workspaces, sessions, create: findOrCreateSession, summarize: buildSessionSummary });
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
      const found = sessions.find((s) => s.sessionId === sessionIdOf(payload));
      return { handled: true, value: found ? { kind: 'sequenced', ...projections(found) } : null };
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
    if (req.method === 'GET' && url.pathname === '/api/models/catalog' && process.env.WISLE_RUNNER_CATALOG) {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(process.env.WISLE_RUNNER_CATALOG);
      return;
    }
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

    if (url.pathname === '/dsh-bots/rpc' || url.pathname === '/dsh-bots/events') {
      void serveWhale(req, res).catch(() => {
        if (!res.headersSent) res.writeHead(503, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ ok: false, error: { code: 'bots_runtime_unavailable' } }));
      });
      return;
    }
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      if (req.method === 'POST' && url.pathname === '/api/session/uploadFileBinary') {
        const sessionId = url.searchParams.get('sessionId');
        res.writeHead(200, { 'content-type': 'application/json' });
        try {
          if (!sessions.some((row) => row.sessionId === sessionId)) throw new Error('Unknown session');
          const value = storeRunnerUpload(dshHome, sessionId, Buffer.concat(chunks),
            url.searchParams.get('name'), url.searchParams.get('mediaType'));
          uploads.set(value.receiptId, { sessionId, content: value.image
            ? { type: 'image', attachment: value.image } : { type: 'file', attachment: value.file } });
          res.end(JSON.stringify({ ok: true, value }));
        } catch {
          res.end(JSON.stringify({ ok: false, error: { code: 'file-upload/rejected', message: 'File rejected', details: {} } }));
        }
        return;
      }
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

            if (url.pathname === '/_wisle/runtime/prepare-stop') {
              // This runner acknowledges prompts only after synchronous append.
              res.writeHead(200, { 'content-type': 'application/json' });
              res.end(JSON.stringify({ ok: true }));
              return;
            }
            if (url.pathname === '/_wisle/sessions/materialize') {
              const result = await plugin.handleMaterializeSession({
                dshHome,
                workspaceRoot: workspaceDir,
                configuredSpaceId: spaceId,
                body,
              });
              const published = result.staged ? result : indexActivatedSession(result);
              res.writeHead(200, { 'content-type': 'application/json' });
              res.end(JSON.stringify(published));
              return;
            }

            if (url.pathname === '/_wisle/sessions/export-active') {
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
              const published = indexActivatedSession(result);
              res.writeHead(200, { 'content-type': 'application/json' });
              res.end(JSON.stringify(published));
              return;
            }

            if (url.pathname === '/_wisle/sessions/discard') {
              const result = await plugin.discardTransfer({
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
              const result = await plugin.stageBotTransfer({
                dshHome,
                body,
              });
              res.writeHead(200, { 'content-type': 'application/json' });
              res.end(JSON.stringify(result));
              return;
            }

            if (url.pathname === '/_wisle/bots/state-activate') {
              const result = await plugin.handleBotStateActivate({
                dshHome,
                body,
              });
              res.writeHead(200, { 'content-type': 'application/json' });
              res.end(JSON.stringify(result));
              return;
            }

            if (url.pathname === '/_wisle/bots/state-export') {
              const result = await plugin.exportBotTransfer({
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
        let dispatched;
        try {
          dispatched = dispatchHarnessRpc(rpcMethod, body.payload);
        } catch {
          dispatched = { handled: true, error: { code: 'gateway/internal', message: 'Session request failed', details: {} } };
        }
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
                const reqSessionId = sessionIdOf(msg.payload);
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
                  sendWsJson(socket, { type: 'item', streamId: msg.streamId, value: snapshot(found, msg.payload) });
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
    void whale?.then((rt) => rt.close()).catch(() => {});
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
