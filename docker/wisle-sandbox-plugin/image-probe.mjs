// In-image sandbox RPC probe. Runs inside a built sandbox container without any
// model credentials or external network access and verifies:
// - /healthz readiness, non-root runtime identity, and sessionRpc matching the
//   on-disk rpc-manifest.json (same rule as desktop runtime-probe.mjs).
// - Required RPC methods exist with contract.wire signatures and core RPCs work
//   over real HTTP unary calls and WebSocket /api/remote.mux streams.
// - Optional capability claims match the installed controllers (never claiming
//   unimplemented ensureBlank/readOpen), and unadvertised ensureBlank falls back
//   to session/create without duplicate workspace membership.
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { mkdirSync, readFileSync, realpathSync, rmSync, mkdtempSync } from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { verifyRpcManifestAgainstContract } from './rpc-manifest.mjs';
import { controllerMethods, verifySandboxRuntime } from './verify-runtime.mjs';

function candidateBases(port) {
  const hosts = ['127.0.0.1'];
  for (const entries of Object.values(os.networkInterfaces())) {
    if (!Array.isArray(entries)) continue;
    for (const entry of entries) {
      if (entry && entry.family === 'IPv4' && !entry.internal && entry.address && !hosts.includes(entry.address)) {
        hosts.push(entry.address);
      }
    }
  }
  return hosts.map((host) => `http://${host}:${port}`);
}

async function waitForHealthy(port, timeoutMs, child) {
  const bases = candidateBases(port);
  const deadline = Date.now() + timeoutMs;
  let lastError = null;
  while (Date.now() < deadline) {
    if (child && child.exitCode !== null) {
      throw new Error(`Sandbox entrypoint exited early with code ${child.exitCode}`);
    }
    for (const base of bases) {
      try {
        const res = await fetch(base + '/healthz', { signal: AbortSignal.timeout(3000) });
        if (!res.ok) continue;
        const health = await res.json();
        if (health?.ok && health?.ready) return { base, health };
      } catch (err) {
        lastError = err;
      }
    }
    await delay(250);
  }
  throw new Error(`Timed out waiting for sandbox /healthz on ${bases.join(', ')}: ${String(lastError || '')}`);
}

async function rpcCall(base, endpoint, argsObject, timeoutMs = 20000) {
  const rpcId = randomUUID();
  const res = await fetch(`${base}/api/${endpoint}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
    body: JSON.stringify({ type: 'client-request', rpcId, method: endpoint, payload: { args: argsObject } }),
    signal: AbortSignal.timeout(timeoutMs),
  });
  const text = await res.text();
  if (res.status === 404 && text === 'not found') {
    return { missingHttp: true, status: 404 };
  }
  let body;
  try {
    body = JSON.parse(text);
  } catch {
    throw new Error(`${endpoint} returned non-JSON HTTP ${res.status}: ${text.slice(0, 300)}`);
  }
  assert.equal(body?.type, 'server-response', `${endpoint} response envelope`);
  assert.equal(body?.rpcId, rpcId, `${endpoint} rpcId echo`);
  assert.equal(typeof body?.result?.ok, 'boolean', `${endpoint} result envelope`);
  return body.result;
}

async function firstStreamItem(base, endpoint, argsObject, timeoutMs = 20000) {
  const wsUrl = base.replace(/^http:/, 'ws:') + '/api/remote.mux';
  const streamId = randomUUID();
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(wsUrl);
    let settled = false;
    const timer = setTimeout(() => {
      finish(() => reject(new Error(`Timed out opening stream ${endpoint}`)));
    }, timeoutMs);
    const cleanup = () => {
      try {
        if (ws.readyState === WebSocket.OPEN) ws.send(JSON.stringify({ type: 'cancel', streamId }));
      } catch {}
      try { ws.close(); } catch {}
    };
    function finish(fn) {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      cleanup();
      fn();
    }
    ws.addEventListener('open', () => {
      if (!settled) ws.send(JSON.stringify({ type: 'open', streamId, endpoint, payload: { args: argsObject } }));
    });
    ws.addEventListener('message', (event) => {
      let msg;
      try { msg = JSON.parse(String(event.data)); } catch { return; }
      if (msg?.streamId !== streamId) return;
      if (msg.type === 'item') {
        finish(() => resolve(msg.value));
      } else if (msg.type === 'error') {
        finish(() => reject(new Error(`${endpoint} stream error: ${msg.error?.code} ${msg.error?.message}`)));
      }
    });
    ws.addEventListener('error', () => {
      finish(() => reject(new Error(`${endpoint} WebSocket transport failed`)));
    });
    ws.addEventListener('close', () => {
      finish(() => reject(new Error(`${endpoint} WebSocket closed before first frame`)));
    });
  });
}

export async function probeRunningSandbox({
  port = Number(process.env.PORT || 8788),
  timeoutMs = 90000,
  child,
  manifestPath: explicitManifestPath,
} = {}) {
  const { base, health } = await waitForHealthy(port, timeoutMs, child);
  const manifestPath = explicitManifestPath || process.env.WISLE_RPC_MANIFEST_PATH ||
    fileURLToPath(new URL('../../rpc-manifest.json', import.meta.url));
  const manifest = JSON.parse(readFileSync(manifestPath, 'utf8'));

  assert.equal(health.engine, 'deepseek-harness', 'Refusing a stub image');
  assert.equal(health.mode, 'cloud_sandbox');
  assert.notEqual(health.uid, 0, 'Sandbox must run as non-root');
  if (process.env.WISLE_SPACE_ID) assert.equal(health.spaceId, process.env.WISLE_SPACE_ID);

  const contract = JSON.parse(readFileSync(new URL('./rpc-contract.json', import.meta.url), 'utf8'));
  const expectedSessionRpc = verifyRpcManifestAgainstContract(manifest, contract);
  assert.deepEqual(health.sessionRpc, expectedSessionRpc, '/healthz sessionRpc must match manifest');

  // Re-verify controller signatures inside the live runtime and check optional honesty.
  await verifySandboxRuntime(controllerMethods, contract);
  const sessionMethods = await controllerMethods('session');
  if (manifest.capabilities.ensureBlank === false && !manifest.adapters.includes('session/ensureBlank')) {
    assert.equal(sessionMethods && Object.hasOwn(sessionMethods, 'ensureBlank'), false,
      'Manifest must not deny ensureBlank when controller provides it');
  }

  const checks = [];
  const catalog = await rpcCall(base, 'models/catalog', {});
  assert.ok(catalog.ok, `models/catalog failed: ${catalog.error?.code}`);
  assert.ok(Array.isArray(catalog.value?.groups), 'models/catalog groups missing');
  checks.push('models/catalog');

  assert.ok(process.env.DSH_HOME, 'DSH_HOME is required');
  const dshHome = realpathSync(process.env.DSH_HOME);
  const dir = join(dshHome, 'workspace', randomUUID());
  mkdirSync(dir, { recursive: true });
  const createdWs = await rpcCall(base, 'workspace/create', { request: { path: dir } });
  assert.ok(createdWs.ok, `workspace/create failed: ${createdWs.error?.code}`);
  const workspaceId = createdWs.value.workspace.workspaceId;
  checks.push('workspace/create');

  // Legacy client mode: only session/create is available.
  const legacyCreate = await rpcCall(base, 'session/create', { request: { workspaceId } });
  assert.ok(legacyCreate.ok, `legacy session/create failed: ${legacyCreate.error?.code}`);
  const legacySessionId = legacyCreate.value.sessionId;
  assert.ok(legacySessionId, 'legacy session/create returned no sessionId');
  checks.push('legacy-create');

  // Current/unadvertised client fallback when ensureBlank is not supported.
  let ensuredSessionId = legacySessionId;
  let usedEnsureFallback = false;
  if (!health.sessionRpc.ensureBlank) {
    const sent = [];
    sent.push('/api/session/ensureBlank');
    const ensureAttempt = await rpcCall(base, 'session/ensureBlank', { request: { workspaceId, operationId: randomUUID() } });
    const methodUnavailable = ensureAttempt.missingHttp === true ||
      (ensureAttempt.ok === false && ['gateway/method-unavailable', 'gateway/not-found'].includes(ensureAttempt.error?.code));
    assert.ok(methodUnavailable, `ensureBlank=false must not silently succeed: ${JSON.stringify(ensureAttempt).slice(0, 300)}`);
    if (!methodUnavailable) {
      assert.equal(ensureAttempt.ok, false);
    }
    sent.push('/api/session/create');
    const fallbackCreate = await rpcCall(base, 'session/create', { request: { workspaceId } });
    assert.ok(fallbackCreate.ok, `fallback session/create failed: ${fallbackCreate.error?.code}`);
    ensuredSessionId = fallbackCreate.value.sessionId;
    assert.ok(ensuredSessionId);
    assert.notEqual(ensuredSessionId, legacySessionId);
    assert.deepEqual(sent, ['/api/session/ensureBlank', '/api/session/create']);
    usedEnsureFallback = true;
  } else {
    const ensured = await rpcCall(base, 'session/ensureBlank', { request: { workspaceId, operationId: randomUUID() } });
    assert.ok(ensured.ok, `ensureBlank failed despite advertised support: ${ensured.error?.code}`);
    ensuredSessionId = ensured.value.sessionId;
  }
  checks.push(usedEnsureFallback ? 'unadvertised-fallback' : 'ensureBlank-supported');

  const list = await rpcCall(base, 'session/list', { _request: {} });
  assert.ok(list.ok && Array.isArray(list.value?.items), 'session/list failed');
  for (const id of [legacySessionId, ensuredSessionId]) {
    assert.equal(list.value.items.filter((row) => row.sessionId === id).length, 1, 'session/list must contain each session once');
  }
  checks.push('session/list');

  const page = await rpcCall(base, 'session/page', { request: { address: { kind: 'session', sessionId: legacySessionId } } });
  assert.ok(page.ok, `session/page failed: ${page.error?.code}`);
  assert.ok(Array.isArray(page.value?.records), 'session/page records missing');
  checks.push('session/page');

  const follow = await firstStreamItem(base, 'session/follow', { request: { address: { kind: 'session', sessionId: legacySessionId } } });
  assert.equal(follow?.header?.id, legacySessionId, 'session/follow snapshot header.id');
  assert.equal(follow?.header?.cwd, dir, 'session/follow snapshot header.cwd');
  checks.push('session/follow-snapshot');

  const wsFollow = await firstStreamItem(base, 'workspace/follow', {});
  const items = Array.isArray(wsFollow?.value?.items) ? wsFollow.value.items : wsFollow?.items;
  assert.ok(Array.isArray(items), 'workspace/follow baseline items missing');
  const wsRow = items.find((row) => row.workspaceId === workspaceId);
  assert.ok(wsRow, 'created workspace present in workspace/follow');
  for (const id of [legacySessionId, ensuredSessionId]) {
    assert.equal(wsRow.sessionIds.filter((sid) => sid === id).length, 1, 'project sessionIds membership unique');
  }
  checks.push('workspace/follow-membership');

  return {
    ok: true,
    base,
    uid: health.uid,
    revision: manifest.revision,
    methodCount: manifest.methods.length,
    sessionRpc: health.sessionRpc,
    checks,
  };
}

async function pickFreePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.once('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      const addr = srv.address();
      srv.close(() => resolve(typeof addr === 'object' && addr ? addr.port : 0));
    });
  });
}

export async function runBuildSelfCheck() {
  const tempHome = mkdtempSync('/tmp/wisle-sandbox-selfcheck-');
  const port = await pickFreePort();
  const spaceId = 'build-selfcheck-' + randomUUID().slice(0, 8);
  const env = {
    ...process.env,
    DSH_HOME: join(tempHome, 'dsh'),
    WISLE_SPACE_ID: spaceId,
    WISLE_SANDBOX_INTERNAL_TOKEN: randomUUID(),
    DEEPSEEK_API_KEY: 'loopback-only',
    DEEPSEEK_BASE_URL: 'http://127.0.0.1:1',
    WISLE_SANDBOX_STUB: '0',
    WISLE_HARNESS_ENTRY: '',
    PORT: String(port),
  };
  delete env.WISLE_EXECUTION_MODE;
  const child = spawn(process.execPath, ['/opt/wisle/sandbox-entrypoint.mjs'], {
    cwd: tempHome,
    env,
    stdio: ['ignore', 'pipe', 'pipe'],
    detached: true,
  });
  let logs = '';
  const appendLog = (chunk) => { logs = (logs + chunk.toString('utf8')).slice(-12000); };
  child.stdout?.on('data', appendLog);
  child.stderr?.on('data', appendLog);

  const prevSpaceId = process.env.WISLE_SPACE_ID;
  const prevDshHome = process.env.DSH_HOME;
  process.env.WISLE_SPACE_ID = spaceId;
  process.env.DSH_HOME = env.DSH_HOME;
  try {
    const result = await probeRunningSandbox({
      port,
      timeoutMs: 90000,
      child,
      manifestPath: fileURLToPath(new URL('../../rpc-manifest.json', import.meta.url)),
    });
    console.log(JSON.stringify({ selfCheck: 'passed', ...result }));
    return result;
  } catch (err) {
    console.error('Sandbox build self-check failed. Recent server output:\n' + logs);
    throw err;
  } finally {
    try { process.kill(-child.pid, 'SIGKILL'); } catch {}
    try { child.kill('SIGKILL'); } catch {}
    await new Promise((resolve) => {
      if (child.exitCode !== null || child.signalCode !== null) return resolve();
      const done = () => {
        clearTimeout(timer);
        resolve();
      };
      const timer = setTimeout(done, 3000);
      child.once('exit', done);
    });
    rmSync(tempHome, { recursive: true, force: true });
    if (prevSpaceId === undefined) delete process.env.WISLE_SPACE_ID;
    else process.env.WISLE_SPACE_ID = prevSpaceId;
    if (prevDshHome === undefined) delete process.env.DSH_HOME;
    else process.env.DSH_HOME = prevDshHome;
  }
}

const isMain = typeof process.argv[1] === 'string' && import.meta.url === pathToFileURL(process.argv[1]).href;

if (isMain) {
  const run = process.argv.includes('--self-check') ? runBuildSelfCheck() : probeRunningSandbox().then((r) => console.log(JSON.stringify(r)));
  run.catch((err) => {
    console.error(err);
    process.exitCode = 1;
  });
}
