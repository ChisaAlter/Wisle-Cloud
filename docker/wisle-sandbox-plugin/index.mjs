import { execFile } from 'node:child_process';
import { existsSync, mkdirSync, realpathSync } from 'node:fs';
import { createRequire } from 'node:module';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { promisify } from 'node:util';

const execFileAsync = promisify(execFile);
const MAX_BODY_BYTES = 256 * 1024;

function readVendorModule(vendorDir, relPath) {
  return pathToFileURL(join(vendorDir, relPath)).href;
}

function sendJson(res, status, body) {
  const payload = JSON.stringify(body);
  res.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'cache-control': 'no-store',
  });
  res.end(payload);
}

async function readNodeRequestJson(req, maxBytes = MAX_BODY_BYTES) {
  const chunks = [];
  let total = 0;
  for await (const chunk of req) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    total += buf.length;
    if (total > maxBytes) {
      throw new Error('Request body too large');
    }
    chunks.push(buf);
  }
  const text = Buffer.concat(chunks).toString('utf8').trim();
  return text ? JSON.parse(text) : {};
}

function containWorkspaceCwd(workspaceRoot, rawCwd) {
  mkdirSync(workspaceRoot, { recursive: true });
  const rootReal = realpathSync(workspaceRoot);
  const candidate = typeof rawCwd === 'string' && rawCwd.trim()
    ? resolve(rootReal, rawCwd.trim())
    : rootReal;
  const targetPath = existsSync(candidate) ? realpathSync(candidate) : candidate;
  const prefix = rootReal.endsWith('/') ? rootReal : `${rootReal}/`;
  if (targetPath !== rootReal && !targetPath.startsWith(prefix)) {
    throw new Error('Git cwd escapes Space workspace');
  }
  return targetPath;
}

async function runGit(cwd, args) {
  const res = await execFileAsync('git', args, {
    cwd,
    encoding: 'utf8',
    timeout: 15_000,
    windowsHide: true,
  });
  return res.stdout ?? '';
}

async function executeWorkspaceGitAction(workspaceRoot, body) {
  const action = String(body?.action || '');
  const cwd = containWorkspaceCwd(workspaceRoot, body?.cwd);
  const payload = body?.payload && typeof body.payload === 'object' ? body.payload : {};

  if (!existsSync(join(cwd, '.git')) && action !== 'git-init') {
    if (action === 'git-status' || action === 'git-fetch-status' || action === 'git-status-entries') {
      return { isRepo: false, branch: null, dirty: false, entries: [] };
    }
    if (action === 'git-branch-list') {
      return { isRepo: false, current: null, branches: [] };
    }
    if (action === 'git-diff') {
      return { isRepo: false, diff: '' };
    }
  }

  switch (action) {
    case 'git-init': {
      await runGit(cwd, ['init']);
      return { ok: true, cwd };
    }
    case 'git-status':
    case 'git-fetch-status':
    case 'git-status-entries': {
      const out = await runGit(cwd, ['status', '--porcelain=v1', '-b']);
      const lines = out.split(/\r?\n/).filter(Boolean);
      const header = lines[0]?.startsWith('## ') ? lines[0].slice(3) : '';
      const branch = header.split('...')[0]?.trim() || 'HEAD';
      const entries = lines
        .slice(header ? 1 : 0)
        .map((line) => ({ code: line.slice(0, 2), path: line.slice(3).trim() }));
      return { isRepo: true, branch, dirty: entries.length > 0, entries };
    }
    case 'git-diff': {
      const args = ['diff'];
      if (payload.staged) args.push('--cached');
      if (typeof payload.path === 'string' && payload.path) args.push('--', payload.path);
      const diff = await runGit(cwd, args);
      return { isRepo: true, diff };
    }
    case 'git-branch-list': {
      const out = await runGit(cwd, ['branch', '--format=%(HEAD)|%(refname:short)']);
      const rows = out.split(/\r?\n/).filter(Boolean);
      const branches = rows.map((line) => {
        const [head, ...rest] = line.split('|');
        const name = rest.join('|');
        return { name, current: head.trim() === '*' };
      });
      const current = branches.find((b) => b.current)?.name ?? null;
      return { isRepo: true, current, branches };
    }
    case 'git-switch-branch': {
      const branch = String(payload.branch || '').trim();
      if (!branch) throw new Error('branch is required');
      await runGit(cwd, ['checkout', branch]);
      return { ok: true, branch };
    }
    case 'git-create-branch': {
      const branch = String(payload.branch || '').trim();
      if (!branch) throw new Error('branch is required');
      await runGit(cwd, ['checkout', '-b', branch]);
      return { ok: true, branch };
    }
    case 'git-stage-patch': {
      const targetPath = typeof payload.path === 'string' && payload.path ? payload.path : '.';
      await runGit(cwd, ['add', '--', targetPath]);
      return { ok: true };
    }
    case 'git-unstage-patch': {
      const targetPath = typeof payload.path === 'string' && payload.path ? payload.path : '.';
      await runGit(cwd, ['reset', 'HEAD', '--', targetPath]);
      return { ok: true };
    }
    case 'git-commit': {
      const message = String(payload.message || '').trim();
      if (!message) throw new Error('commit message is required');
      await runGit(cwd, ['commit', '-m', message]);
      return { ok: true };
    }
    default:
      throw new Error(`Unsupported git action: ${action}`);
  }
}

export const name = 'wisle-sandbox-plugin';
export const inject = ['webServer', 'connection', 'connection.authentication'];

export async function apply(ctx) {
  const vendorDir = process.env.WISLE_VENDOR_DIR || '/opt/wisle/vendor';
  const dshHome = process.env.DSH_HOME || '/home/wisle/.dsh';
  const workspaceRoot = join(dshHome, 'workspace');
  const configuredSpaceId = (process.env.WISLE_SPACE_ID || '').trim();

  const [credMod, toolsMod, secretMod] = await Promise.all([
    import(readVendorModule(vendorDir, 'dsh-cloud/lib/cloud-credential-decorator.js')),
    import(readVendorModule(vendorDir, 'dsh-cloud/lib/remote-device-tools.js')),
    import(readVendorModule(vendorDir, 'dsh-shared/lib/internal-secret.mjs')),
  ]);

  let resolvedDefineTool = null;
  try {
    const req = createRequire(import.meta.url);
    const dshToolsMod = req('@deepseek-ai/dsh-tools');
    if (typeof dshToolsMod?.defineTool === 'function') {
      resolvedDefineTool = dshToolsMod.defineTool;
    }
  } catch {
    // Fallback to remote-device-tools resolver
  }

  const bootstrapState = {
    bootstrappedAt: null,
    controlUrl: (process.env.WISLE_CLOUD_CONTROL_URL || '').trim(),
    spaceId: configuredSpaceId,
    credActive: false,
    toolsActive: false,
    toolNames: [],
  };

  let credHandle = null;
  let toolsHandle = null;

  const ownerPeer = ctx.connection.createPeer({ principal: { kind: 'owner' } });
  const unregisterAuth = ctx.connection.authentication.register({
    authenticate() {
      return ownerPeer;
    },
  });

  function readLiveWisleToolNames() {
    const toolsSvc = ctx.get('tools');
    if (!toolsSvc) {
      return bootstrapState.toolNames;
    }
    try {
      let allNames = null;
      if (typeof toolsSvc.visible === 'function') {
        const visibleMap = toolsSvc.visible();
        if (visibleMap && typeof visibleMap.keys === 'function') {
          allNames = [...visibleMap.keys()].map((entry) => String(entry || ''));
        }
      }
      if (!allNames && typeof toolsSvc.names === 'function') {
        const result = toolsSvc.names();
        const known = result?.known ?? result;
        if (known && typeof known[Symbol.iterator] === 'function') {
          allNames = [...known].map((entry) => String(entry || ''));
        }
      }
      if (!allNames && typeof toolsSvc.definitions === 'function') {
        allNames = toolsSvc.definitions().map((def) => String(def?.name || ''));
      }
      if (!allNames) {
        return bootstrapState.toolNames;
      }
      return allNames.filter((toolName) => toolName.startsWith('wisle_')).sort();
    } catch {
      return bootstrapState.toolNames;
    }
  }

  function readCoreServicesReady() {
    const keys = [
      'tools',
      'credentials',
      'sessionController',
      'workspaceController',
      'credentialsController',
      'typertGateway',
    ];
    const readyServices = {};
    for (const key of keys) {
      readyServices[key] = Boolean(ctx.get(key));
    }
    return readyServices;
  }

  const unregisterHealthz = ctx.webServer.register({
    kind: 'exact',
    path: '/healthz',
    auth: 'anonymous',
    handler(_req, res) {
      const readyServices = readCoreServicesReady();
      const ready = Object.values(readyServices).every(Boolean);
      const liveToolNames = readLiveWisleToolNames();
      sendJson(res, ready ? 200 : 503, {
        ok: ready,
        ready,
        readyServices,
        mode: 'cloud_sandbox',
        engine: 'deepseek-harness',
        spaceId: bootstrapState.spaceId || configuredSpaceId,
        dshHome,
        uid: typeof process.getuid === 'function' ? process.getuid() : null,
        bootstrapped: Boolean(bootstrapState.bootstrappedAt),
        bootstrappedAt: bootstrapState.bootstrappedAt,
        credActive: bootstrapState.credActive,
        toolsActive: bootstrapState.toolsActive,
        toolCount: liveToolNames.length,
        toolNames: liveToolNames,
      });
    },
  });

  const unregisterBootstrap = ctx.webServer.register({
    kind: 'exact',
    path: '/_wisle/bootstrap',
    auth: 'anonymous',
    async handler(req, res) {
      if ((req.method || 'GET').toUpperCase() !== 'POST') {
        sendJson(res, 405, { ok: false, error: 'Method Not Allowed' });
        return;
      }

      const headerSpaceId = String(req.headers['x-wisle-space-id'] || '').trim();
      if (configuredSpaceId && headerSpaceId && headerSpaceId !== configuredSpaceId) {
        sendJson(res, 403, { ok: false, error: 'Space ID mismatch' });
        return;
      }

      let body;
      try {
        body = await readNodeRequestJson(req);
      } catch (err) {
        sendJson(res, 400, { ok: false, error: err instanceof Error ? err.message : 'Invalid JSON' });
        return;
      }

      const controlToken = typeof body?.controlToken === 'string' ? body.controlToken.trim() : '';
      const rawControlUrl = typeof body?.controlUrl === 'string' ? body.controlUrl.trim() : '';
      const controlUrl = rawControlUrl.replace(/\/+$/, '');
      const targetSpaceId =
        (typeof body?.spaceId === 'string' && body.spaceId.trim()) ||
        configuredSpaceId ||
        headerSpaceId;

      if (!controlToken) {
        sendJson(res, 400, { ok: false, error: 'controlToken is required' });
        return;
      }
      if (!controlUrl || !/^https?:\/\//i.test(controlUrl)) {
        sendJson(res, 400, { ok: false, error: 'Valid http(s) controlUrl is required' });
        return;
      }
      if (configuredSpaceId && targetSpaceId !== configuredSpaceId) {
        sendJson(res, 403, { ok: false, error: 'Body spaceId does not match container WISLE_SPACE_ID' });
        return;
      }

      credHandle?.dispose?.();
      toolsHandle?.dispose?.();
      credHandle = null;
      toolsHandle = null;

      secretMod.storeInternalSecrets([
        ['DSH_DESKTOP_INSTALL_TOKEN', controlToken],
        ['WISLE_CLOUD_CONTROL_TOKEN', controlToken],
      ]);

      credHandle = credMod.registerCloudCredentialDecorator(ctx, {
        token: controlToken,
        env: {
          ...process.env,
          DSH_DESKTOP_INSTALL_URL: `${controlUrl}/api/v1/runner`,
        },
      });

      toolsHandle = toolsMod.registerRemoteDeviceTools(ctx, {
        token: controlToken,
        env: {
          ...process.env,
          WISLE_RUNNER_ISOLATED: '1',
          WISLE_CLOUD_CONTROL_URL: controlUrl,
          WISLE_SPACE_ID: targetSpaceId,
          DSH_HARNESS_ROOT: process.env.DSH_HARNESS_ROOT || '/opt/wisle/harness',
          NODE_PATH: process.env.NODE_PATH || '/opt/wisle/harness/node_modules',
        },
        ...(resolvedDefineTool ? { defineTool: resolvedDefineTool } : {}),
      });

      const toolsReady = await Promise.race([
        toolsHandle.ready.catch(() => false),
        new Promise((resolveTimeout) => {
          setTimeout(() => resolveTimeout(false), 5000).unref();
        }),
      ]);
      const liveToolNames = readLiveWisleToolNames();

      bootstrapState.bootstrappedAt = Date.now();
      bootstrapState.controlUrl = controlUrl;
      bootstrapState.spaceId = targetSpaceId;
      bootstrapState.credActive = Boolean(credHandle?.active);
      bootstrapState.toolsActive = Boolean(toolsReady && toolsHandle?.active);
      bootstrapState.toolNames = liveToolNames;

      sendJson(res, 200, {
        ok: true,
        bootstrapped: true,
        credActive: bootstrapState.credActive,
        toolsActive: bootstrapState.toolsActive,
        toolCount: liveToolNames.length,
        toolNames: liveToolNames,
      });
    },
  });

  const unregisterGitRpc = ctx.connection.fetch.register({
    path: '/api/git/rpc',
    methods: ['POST'],
    requestBody: 'buffered',
    async fetch(request) {
      try {
        const body = await request.json();
        const value = await executeWorkspaceGitAction(workspaceRoot, body);
        return new Response(JSON.stringify({ ok: true, value }), {
          status: 200,
          headers: { 'content-type': 'application/json; charset=utf-8' },
        });
      } catch (err) {
        return new Response(
          JSON.stringify({
            ok: false,
            error: err instanceof Error ? err.message : 'Git RPC failed',
          }),
          {
            status: 400,
            headers: { 'content-type': 'application/json; charset=utf-8' },
          },
        );
      }
    },
  });

  const unregisterWorkspaceList = ctx.connection.fetch.register({
    path: '/api/workspace/list',
    methods: ['POST'],
    requestBody: 'buffered',
    async fetch(request) {
      let body = {};
      try {
        body = await request.json();
      } catch {
        body = {};
      }
      const rpcId = typeof body?.rpcId === 'string' && body.rpcId ? body.rpcId : 'ws_list_1';
      const registry = ctx.get('workspaceRegistry');
      const rawList = registry && typeof registry.list === 'function' ? registry.list() : [];
      const items = Array.isArray(rawList)
        ? rawList.map((ws) => ({
            workspaceId: ws.id,
            path: ws.path,
            title: ws.title,
            sessionIds: Array.isArray(ws.sessionIds) ? [...ws.sessionIds] : [],
            createdAt: ws.createdAt,
            updatedAt: ws.updatedAt,
          }))
        : [];
      return new Response(
        JSON.stringify({
          type: 'server-response',
          rpcId,
          result: { ok: true, value: { items } },
        }),
        {
          status: 200,
          headers: { 'content-type': 'application/json; charset=utf-8' },
        },
      );
    },
  });

  ctx.effect(() => async () => {
    credHandle?.dispose?.();
    toolsHandle?.dispose?.();
    credHandle = null;
    toolsHandle = null;
    secretMod.storeInternalSecrets([]);
    await Promise.allSettled([
      Promise.resolve(unregisterWorkspaceList()),
      Promise.resolve(unregisterGitRpc()),
      Promise.resolve(unregisterBootstrap()),
      Promise.resolve(unregisterHealthz()),
      Promise.resolve(unregisterAuth()),
      Promise.resolve(ownerPeer.dispose()),
    ]);
  }, 'wisle-sandbox-plugin: lifecycle');
}
