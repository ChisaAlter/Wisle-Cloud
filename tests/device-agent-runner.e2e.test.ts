import { execFile } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { createServer, type IncomingMessage, type Server as HttpServer, type ServerResponse } from 'node:http';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import type { AddressInfo } from 'node:net';
import { promisify } from 'node:util';
import { pathToFileURL } from 'node:url';
import { afterEach, describe, expect, it } from 'vitest';
import WebSocket from 'ws';
import { apiJson, nextWsJson, waitForWsOpen, withTempCloudServer, type TestHarness } from './helpers.js';
import { DeviceAgentService } from '../src/modules/devices/device-agent-service.js';

const execFileAsync = promisify(execFile);

type Server = TestHarness['server'];

const REPO_ROOT = process.cwd();
const AGENT_TOOLS_PATH = pathToFileURL(join(REPO_ROOT, 'docker/vendor/dsh-cloud/lib/device-agent-tools.js')).href;
const PLUGIN_PATH = pathToFileURL(join(REPO_ROOT, 'docker/wisle-sandbox-plugin/index.mjs')).href;
const INTERNAL_TOKEN = 'test_sandbox_internal_token_0123456789abcdef';

async function eventually(predicate: () => boolean | Promise<boolean>, timeoutMs = 5_000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (await predicate()) return;
    await new Promise((r) => setTimeout(r, 40));
  }
  throw new Error('Timed out waiting for condition');
}

interface SimSession {
  sessionId: string;
  cwd?: string;
  events: Array<{ type: string; data: Record<string, unknown> }>;
  nextSeq: number;
  selectedModel: { provider: string; model: string } | null;
  prompts: Array<{ text: string; clientRequestId: string }>;
  completedMarkers: string[];
}

class SimulatedSourceDevice {
  readonly deviceId: string;
  readonly machineId: string;
  readonly platform: string;
  readonly name: string;
  readonly cwd: string;
  readonly socket: WebSocket;
  readonly sessions = new Map<string, SimSession>();
  readonly rpcMethods: string[] = [];
  readonly promptsSeen: Array<{ sessionId: string; text: string; clientRequestId: string }> = [];
  modelProvider: string;
  shareEnabled: boolean;
  promptDelayMs: number;

  private constructor(opts: {
    deviceId: string;
    machineId: string;
    platform: string;
    name: string;
    cwd: string;
    socket: WebSocket;
    modelProvider: string;
    shareEnabled: boolean;
  }) {
    this.deviceId = opts.deviceId;
    this.machineId = opts.machineId;
    this.platform = opts.platform;
    this.name = opts.name;
    this.cwd = opts.cwd;
    this.socket = opts.socket;
    this.modelProvider = opts.modelProvider;
    this.shareEnabled = opts.shareEnabled;
    this.promptDelayMs = 80;
    this.socket.on('message', (raw) => {
      const frame = JSON.parse(raw.toString('utf8'));
      if (frame.type === 'device.ping') {
        this.socket.send(JSON.stringify({ type: 'device.pong', seq: frame.seq, tsMs: Date.now() }));
        return;
      }
      if (frame.type === 'rpc.request') void this.handleRpc(frame);
    });
  }

  static async start(
    server: Server,
    userToken: string,
    hubSpaceId: string,
    opts: { ownerUserId: string; platform: string; name: string; modelProvider: string; modelId: string; shareEnabled?: boolean },
  ): Promise<SimulatedSourceDevice> {
    const machineId = `mch_${randomBytes(16).toString('hex')}`;
    const shareEnabled = opts.shareEnabled !== false;
    const reg = await apiJson(server.baseUrl, '/api/v1/devices/register', {
      method: 'POST',
      token: userToken,
      body: {
        spaceId: hubSpaceId,
        name: opts.name,
        platform: opts.platform,
        arch: 'x64',
        clientVersion: '0.4.0',
        protocolVersion: '1.0',
        machineId,
        hostname: opts.name,
      },
    });
    expect(reg.status).toBe(201);
    const { deviceId, deviceSecret } = reg.json.data as any;
    const socket = new WebSocket(`${server.wsBaseUrl}/api/v1/devices/tunnel`);
    await waitForWsOpen(socket);
    const ack = nextWsJson(socket, (m) => m.type === 'device.hello_ack');
    socket.send(
      JSON.stringify({
        type: 'device.hello',
        deviceId,
        deviceSecret,
        clientVersion: '0.4.0',
        protocolVersion: '1.0',
        machineId,
        hostname: opts.name,
      }),
    );
    await ack;

    const tempCwd = join(server.ctx.config.runnerWorkspaceRoot || '/tmp', `sim-${deviceId}`);
    mkdirSync(tempCwd, { recursive: true });
    writeFileSync(join(tempCwd, 'README.md'), `project for ${opts.name}\n`);
    const sim = new SimulatedSourceDevice({
      deviceId,
      machineId,
      platform: opts.platform,
      name: opts.name,
      cwd: tempCwd,
      socket,
      modelProvider: opts.modelProvider,
      shareEnabled,
    });
    (sim as any).modelId = opts.modelId;

    if (shareEnabled) {
      socket.send(JSON.stringify({ type: 'device.cloud_share', enabled: true, machineId, shareCapabilities: ['session'] }));
      socket.send(
        JSON.stringify({
          type: 'share.catalog_sync',
          machineId,
          hostName: opts.name,
          platform: opts.platform,
          workspaces: [{ workspaceId: `ws_${deviceId.slice(-6)}`, title: `${opts.name} workspace`, path: tempCwd }],
          sessions: [],
          bots: [],
        }),
      );
      await eventually(() => {
        const rows = server.ctx.services.devices.listDevices(opts.ownerUserId, hubSpaceId);
        return Boolean(rows.find((r) => r.machineId === machineId)?.cloudShareEnabled);
      });
    }
    return sim;
  }

  private appendEvent(s: SimSession, type: string, data: Record<string, unknown>): void {
    s.events.push({ type: 'event', event: { seq: s.nextSeq, type, time: Date.now(), data } } as any);
    s.nextSeq += 1;
  }

  private sendRpcResult(rpcId: string, result: unknown): void {
    if (this.socket.readyState !== WebSocket.OPEN) return;
    this.socket.send(JSON.stringify({ type: 'rpc.response', rpcId, ok: true, result }));
  }

  private sendRpcError(rpcId: string, code: string, message: string): void {
    if (this.socket.readyState !== WebSocket.OPEN) return;
    this.socket.send(JSON.stringify({ type: 'rpc.response', rpcId, ok: false, error: { code, message } }));
  }

  private async handleRpc(frame: any): Promise<void> {
    const rpcId = String(frame.rpcId);
    const method = String(frame.method);
    this.rpcMethods.push(method);
    expect(frame.spaceId).toBeTruthy();

    if (method === 'host.session.rename') {
      this.sendRpcResult(rpcId, { ok: true });
      return;
    }

    if (method === 'host.session.catalog') {
      this.sendRpcResult(rpcId, {
        models: {
          groups: [
            {
              id: this.modelProvider,
              name: `${this.platform} provider`,
              models: [{ id: (this as any).modelId, name: `${this.platform} build model` }],
            },
          ],
          default: { provider: this.modelProvider, model: (this as any).modelId },
        },
        permissionPresets: { presets: [{ id: 'workspace-write' }] },
        remotePermissionPresetCap: 'workspace-write',
      });
      return;
    }

    if (method === 'host.session.create') {
      const req = frame.params?.request ?? frame.params ?? {};
      const sessionId = `sess_${randomBytes(6).toString('hex')}`;
      const s: SimSession = {
        sessionId,
        cwd: req.cwd,
        events: [],
        nextSeq: 1,
        selectedModel: null,
        prompts: [],
        completedMarkers: [],
      };
      this.sessions.set(sessionId, s);
      this.sendRpcResult(rpcId, { sessionId, agentPreset: 'default' });
      return;
    }

    if (method === 'host.session.page') {
      const inner = frame.params?.args?.request ?? frame.params?.request ?? frame.params ?? {};
      const sid = String(inner.address?.sessionId || inner.sessionId || '');
      expect(sid.startsWith('peer~')).toBe(false);
      const s = this.sessions.get(sid);
      if (!s) {
        this.sendRpcError(rpcId, 'SESSION_NOT_FOUND', `Unknown session ${sid}`);
        return;
      }
      const limit = Number(inner.maxMessages) || 50;
      const events = s.events.slice(-limit);
      const cursor = s.nextSeq - 1;
      this.sendRpcResult(rpcId, { cursor, records: events, hasMore: s.events.length > limit });
      return;
    }

    if (method === 'host.session.selectModel') {
      const req = frame.params?.request ?? frame.params ?? {};
      const sid = String(req.sessionId || '');
      expect(sid.startsWith('peer~')).toBe(false);
      const s = this.sessions.get(sid);
      if (!s) {
        this.sendRpcError(rpcId, 'SESSION_NOT_FOUND', 'Session missing');
        return;
      }
      expect(req.saveAsDefault).toBe(false);
      s.selectedModel = { provider: req.provider, model: req.model };
      this.sendRpcResult(rpcId, { selected: s.selectedModel });
      return;
    }

    if (method === 'host.session.prompt') {
      const req = frame.params?.request ?? frame.params ?? {};
      const sid = String(req.sessionId || frame.params?.sessionId || '');
      expect(sid.startsWith('peer~')).toBe(false);
      const s = this.sessions.get(sid);
      if (!s) {
        this.sendRpcError(rpcId, 'SESSION_NOT_FOUND', 'Session missing');
        return;
      }
      const text = (req.content || []).map((b: any) => b?.text || '').join('\n');
      const clientRequestId = String(frame.params?.clientRequestId || req.requestId || '');
      if (!clientRequestId) {
        this.sendRpcError(rpcId, 'VALIDATION_ERROR', 'clientRequestId required');
        return;
      }
      s.prompts.push({ text, clientRequestId });
      this.promptsSeen.push({ sessionId: sid, text, clientRequestId });
      this.sendRpcResult(rpcId, { accepted: true, sessionId: sid, clientRequestId });
      setTimeout(() => void this.runLocalTurn(s), this.promptDelayMs);
      return;
    }

    if (method === 'host.session.cancel') {
      const sid = String(frame.params?.request?.sessionId || frame.params?.sessionId || '');
      const s = this.sessions.get(sid);
      if (s) this.appendEvent(s, 'turn/end', { turn: 99, reason: { kind: 'aborted' } });
      this.sendRpcResult(rpcId, { ok: true });
      return;
    }

    this.sendRpcError(rpcId, 'DEVICE_TRUST_DENIED', `Unexpected method ${method}`);
  }

  private async runLocalTurn(s: SimSession): Promise<void> {
    this.appendEvent(s, 'turn/start', { turn: s.prompts.length });
    const script = [
      'const fs = require("node:fs");',
      'const path = require("node:path");',
      'const dir = process.argv[1], marker = process.argv[2];',
      'fs.writeFileSync(path.join(dir, "build-output.txt"), marker);',
      'const back = fs.readFileSync(path.join(dir, "build-output.txt"), "utf8");',
      'process.stdout.write("EXIT0:" + back);',
    ].join('\n');
    const marker = `${this.platform.toUpperCase()}_LOCAL_BUILD_${s.prompts.length}_${randomBytes(3).toString('hex')}`;
    const { stdout } = await execFileAsync(process.execPath, ['-e', script, this.cwd, marker], { cwd: this.cwd });
    this.appendEvent(s, 'tool/call', {
      turn: s.prompts.length,
      callId: `call_${s.prompts.length}`,
      name: 'bash',
      arguments: JSON.stringify({ command: `node build-check (${this.platform})` }),
    });
    this.appendEvent(s, 'tool/result', {
      turn: s.prompts.length,
      message: { content: [{ type: 'text', text: String(stdout) }], isError: false },
    });
    const summary = `${marker} 编译与测试通过（本地执行于 ${this.platform} 目录 ${this.cwd}），stdout=${stdout}`;
    s.completedMarkers.push(marker);
    this.appendEvent(s, 'assistant/message', { message: { content: [{ type: 'text', text: summary }] } });
    this.appendEvent(s, 'turn/end', { turn: s.prompts.length, reason: { kind: 'completed' } });
  }

  close(): void {
    try { this.socket.close(); } catch { /* ignore */ }
  }
}



async function mountSandboxPlugin(opts: {
  userId: string;
  spaceId: string;
  controlUrl: string;
  runnerToken: string;
  tools: any;
}) {
  const pluginMod = await import(PLUGIN_PATH);
  const routes = new Map<string, (req: IncomingMessage, res: ServerResponse) => Promise<void>>();
  const toolMap = new Map<string, any>();
  const toolsService = {
    register(tool: any) {
      toolMap.set(tool.name, tool);
      return () => toolMap.delete(tool.name);
    },
    names() {
      return { known: [...toolMap.keys()] };
    },
  };
  const credentialsStub = { describe: () => [] };
  const ctx: any = {
    webServer: {
      register(entry: { path: string; handler: any }) {
        routes.set(entry.path, entry.handler);
        return () => routes.delete(entry.path);
      },
    },
    connection: {
      createPeer: () => ({ dispose() {} }),
      authentication: { register: () => () => {} },
      fetch: { register: () => () => {} },
    },
    get(key: string) {
      if (key === 'tools') return toolsService;
      if (key === 'credentials') return credentialsStub;
      if (key === 'appReady') return { onReady: (fn: () => void) => { fn(); return () => {}; } };
      return undefined;
    },
    inject: (deps: string[], fn: (c: any) => void) => {
      if (deps.includes('tools')) fn({ tools: toolsService });
      else fn({ credentials: credentialsStub });
    },
    effect: () => {},
  };

  const prevEnv: Record<string, string | undefined> = {
    WISLE_VENDOR_DIR: process.env.WISLE_VENDOR_DIR,
    DSH_HOME: process.env.DSH_HOME,
    WISLE_SPACE_ID: process.env.WISLE_SPACE_ID,
    WISLE_SANDBOX_INTERNAL_TOKEN: process.env.WISLE_SANDBOX_INTERNAL_TOKEN,
  };
  process.env.WISLE_VENDOR_DIR = join(REPO_ROOT, 'docker/vendor');
  process.env.DSH_HOME = join('/tmp', `wisle-plugin-dsh-${Date.now()}`);
  process.env.WISLE_SPACE_ID = opts.spaceId;
  process.env.WISLE_SANDBOX_INTERNAL_TOKEN = INTERNAL_TOKEN;

  await pluginMod.apply(ctx, { importLlmModule: async () => ({ LlmError: class FakeLlmError extends Error {} }), defineTool: (d: any) => d });

  const srv: HttpServer = createServer((req, res) => {
    const handler = routes.get(new URL(req.url || '/', 'http://127.0.0.1').pathname);
    if (!handler) { res.writeHead(404); res.end(); return; }
    void handler(req, res);
  });
  await new Promise<void>((r) => srv.listen(0, '127.0.0.1', () => r()));
  const pluginUrl = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`;

  const bs = await fetch(`${pluginUrl}/_wisle/bootstrap`, {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      'x-wisle-internal-token': INTERNAL_TOKEN,
      'x-wisle-space-id': opts.spaceId,
    },
    body: JSON.stringify({ controlToken: opts.runnerToken, controlUrl: opts.controlUrl, spaceId: opts.spaceId }),
  });
  const bsJson: any = await bs.json();

  for (const [k, v] of Object.entries(prevEnv)) {
    if (v === undefined) delete process.env[k];
    else process.env[k] = v;
  }

  return {
    bsJson,
    toolMap,
    async close() {
      await new Promise<void>((r) => srv.close(() => r()));
    },
  };
}

describe('runner device-agent tools and bridge end-to-end', () => {
  const cleanups: Array<() => Promise<void>> = [];
  afterEach(async () => {
    while (cleanups.length) await cleanups.pop()!();
  });

  it('mounts tools in sandbox plugin, dispatches real local tasks to win32 and darwin devices, aggregates results, and handles offline cleanly', async () => {
    await withTempCloudServer({}, async ({ server }) => {
      const reg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
        method: 'POST',
        body: { username: 'owner_a', email: 'owner_a@example.com', password: 'password123' },
      });
      const userToken = reg.json.data.accessToken as string;
      const userId = reg.json.data.user.id as string;
      const hubSpaceId = (reg.json.data.accountHubSpaceId || reg.json.data.defaultSpace.id) as string;
      const runnerMint = await server.ctx.services.auth.mintRunnerAccessToken({ userId, spaceId: hubSpaceId });

      const win = await SimulatedSourceDevice.start(server, userToken, hubSpaceId, {
        ownerUserId: userId, platform: 'win32', name: 'Build-Win', modelProvider: 'win-local', modelId: 'win-coder',
      });
      const mac = await SimulatedSourceDevice.start(server, userToken, hubSpaceId, {
        ownerUserId: userId, platform: 'darwin', name: 'Build-Mac', modelProvider: 'mac-local', modelId: 'mac-coder',
      });
      const shareOff = await SimulatedSourceDevice.start(server, userToken, hubSpaceId, {
        ownerUserId: userId, platform: 'win32', name: 'ShareOff-Win', modelProvider: 'x', modelId: 'm', shareEnabled: false,
      });
      cleanups.push(async () => { win.close(); mac.close(); shareOff.close(); });

      const plugin = await mountSandboxPlugin({
        userId, spaceId: hubSpaceId, controlUrl: server.baseUrl, runnerToken: runnerMint.token, tools: null,
      });
      cleanups.push(plugin.close);

      expect(plugin.bsJson.status ?? 200).toBe(200);
      expect(plugin.bsJson.ok).toBe(true);
      expect(plugin.bsJson.toolsActive).toBe(true);
      for (const name of [
        'wisle_device_agent_list',
        'wisle_device_agent_dispatch',
        'wisle_device_agent_status',
        'wisle_device_agent_cancel',
      ]) {
        expect(plugin.bsJson.toolNames).toContain(name);
        expect(plugin.toolMap.has(name)).toBe(true);
      }

      const listTool = plugin.toolMap.get('wisle_device_agent_list');
      const dispatchTool = plugin.toolMap.get('wisle_device_agent_dispatch');
      const statusTool = plugin.toolMap.get('wisle_device_agent_status');

      const listRes = await listTool.execute({}, {});
      expect(listRes.ok).toBe(true);
      expect(listRes.readyCount).toBe(2);
      expect(listRes.devices).toHaveLength(3);
      const winRow = listRes.devices.find((d: any) => d.deviceId === win.deviceId);
      const macRow = listRes.devices.find((d: any) => d.deviceId === mac.deviceId);
      const offShareRow = listRes.devices.find((d: any) => d.deviceId === shareOff.deviceId);
      expect(winRow).toMatchObject({ platform: 'win32', online: true, ready: true });
      expect(macRow).toMatchObject({ platform: 'darwin', online: true, ready: true });
      expect(offShareRow).toMatchObject({ online: true, ready: false, cloudShareEnabled: false });
      expect(winRow.models).toEqual(expect.arrayContaining([{ provider: 'win-local', model: 'win-coder', label: 'win32 build model' }]));
      expect(winRow.workspaces[0].path).toBe(win.cwd);
      expect(macRow.workspaces[0].path).toBe(mac.cwd);

      // Parallel synchronous dispatches to both Windows and Mac.
      const [winResult, macResult] = await Promise.all([
        dispatchTool.execute(
          { deviceId: win.deviceId, cwd: win.cwd, task: '执行 npm run build 并汇报结果', model: 'win-local/win-coder', waitTimeoutMs: 10_000 },
          {},
        ),
        dispatchTool.execute(
          { deviceId: mac.deviceId, cwd: mac.cwd, task: '执行测试套件并汇报结果', model: 'mac-coder', provider: 'mac-local', waitTimeoutMs: 10_000 },
          {},
        ),
      ]);
      expect(winResult.ok).toBe(true);
      expect(winResult.status).toBe('completed');
      expect(winResult.sourceDevice).toMatchObject({ deviceId: win.deviceId, platform: 'win32' });
      expect(winResult.resultText).toContain('WIN32_LOCAL_BUILD_');
      expect(winResult.logs.length).toBeGreaterThan(0);
      expect(macResult.status).toBe('completed');
      expect(macResult.sourceDevice).toMatchObject({ deviceId: mac.deviceId, platform: 'darwin' });
      expect(macResult.resultText).toContain('DARWIN_LOCAL_BUILD_');
      expect(JSON.stringify(winResult)).not.toContain('INTERNAL_ERROR');

      // Main bot aggregates both device results.
      const mainBotSummary = {
        windows: { device: winResult.sourceDevice.name, passed: winResult.status === 'completed', summary: winResult.summary },
        mac: { device: macResult.sourceDevice.name, passed: macResult.status === 'completed', summary: macResult.summary },
      };
      expect(mainBotSummary.windows.passed && mainBotSummary.mac.passed).toBe(true);

      // Source devices actually executed locally in their own cwd and selected model session-locally.
      expect(readFileSync(join(win.cwd, 'build-output.txt'), 'utf8')).toMatch(/^WIN32_LOCAL_BUILD_/);
      expect(readFileSync(join(mac.cwd, 'build-output.txt'), 'utf8')).toMatch(/^DARWIN_LOCAL_BUILD_/);
      const winSession = [...win.sessions.values()][0]!;
      expect(winSession.cwd).toBe(win.cwd);
      expect(winSession.selectedModel).toEqual({ provider: 'win-local', model: 'win-coder' });

      // Follow-up prompt in same session via sessionId must not settle early on the previous turn's turn/end.
      const follow = await dispatchTool.execute(
        { deviceId: mac.deviceId, sessionId: macResult.sessionId, task: '再跑一次完整测试', waitTimeoutMs: 10_000 },
        {},
      );
      expect(follow.status).toBe('completed');
      expect(follow.taskId).not.toBe(macResult.taskId);
      expect(follow.sessionId).toBe(macResult.sessionId);
      expect(mac.sessions.get(macResult.sessionId)?.prompts.length).toBe(2);
      expect(follow.resultText).toContain('DARWIN_LOCAL_BUILD_2_');

      // Async dispatch + async status poll returns running first, then completed via status wait.
      win.promptDelayMs = 500;
      const asyncDisp = await dispatchTool.execute(
        { deviceId: win.deviceId, cwd: win.cwd, task: '异步构建验证' },
        {},
      );
      expect(asyncDisp.ok).toBe(true);
      expect(['running', 'queued']).toContain(asyncDisp.status);
      const polled = await statusTool.execute({ taskId: asyncDisp.taskId, waitTimeoutMs: 8_000 }, {});
      expect(polled.status).toBe('completed');
      expect(polled.timedOutWaiting).toBe(false);

      // Share-disabled device returns explicit error, never INTERNAL_ERROR.
      const shareDisabledRes = await dispatchTool.execute(
        { deviceId: shareOff.deviceId, cwd: shareOff.cwd, task: 'build' },
        {},
      );
      expect(shareDisabledRes.ok).toBe(false);
      expect(shareDisabledRes.code).toBe('CLOUD_SHARE_DISABLED');
      expect(shareDisabledRes.message).toContain('未开启云端共享');
      expect(JSON.stringify(shareDisabledRes)).not.toContain('INTERNAL_ERROR');

      // Offline device returns explicit offline message, never INTERNAL_ERROR.
      const offlineDev = await SimulatedSourceDevice.start(server, userToken, hubSpaceId, {
        ownerUserId: userId, platform: 'win32', name: 'Offline-Win', modelProvider: 'x', modelId: 'm',
      });
      const offlineDeviceId = offlineDev.deviceId;
      offlineDev.close();
      await eventually(async () => {
        const l = await listTool.execute({}, {});
        const row = l.devices.find((d: any) => d.deviceId === offlineDeviceId);
        return row && row.online === false;
      });
      const offlineRes = await dispatchTool.execute({ deviceId: offlineDeviceId, task: 'build' }, {});
      expect(offlineRes.ok).toBe(false);
      expect(offlineRes.code).toBe('DEVICE_OFFLINE');
      expect(offlineRes.message).toContain('Windows 设备');
      expect(offlineRes.message).toContain('离线');
      expect(JSON.stringify(offlineRes)).not.toContain('INTERNAL_ERROR');

      // Mid-task disconnect is reported as offline on status without INTERNAL_ERROR.
      win.promptDelayMs = 4_000;
      const midDisp = await dispatchTool.execute({ deviceId: win.deviceId, cwd: win.cwd, task: '长任务' }, {});
      win.close();
      await eventually(async () => {
        const l = await listTool.execute({}, {});
        return l.devices.find((d: any) => d.deviceId === win.deviceId)?.online === false;
      });
      const midStatus = await statusTool.execute({ taskId: midDisp.taskId }, {});
      expect(midStatus.ok).toBe(false);
      expect(midStatus.status).toBe('offline');
      expect(JSON.stringify(midStatus)).not.toContain('INTERNAL_ERROR');
    });
  });

  it('enforces runner-only auth, same-user same-space device ownership, and cross-user isolation', async () => {
    await withTempCloudServer({}, async ({ server }) => {
      const regA = await apiJson(server.baseUrl, '/api/v1/auth/register', {
        method: 'POST', body: { username: 'alice_sec', email: 'alice_sec@example.com', password: 'password123' },
      });
      const regB = await apiJson(server.baseUrl, '/api/v1/auth/register', {
        method: 'POST', body: { username: 'bob_sec', email: 'bob_sec@example.com', password: 'password123' },
      });
      const aliceToken = regA.json.data.accessToken as string;
      const aliceUser = regA.json.data.user.id as string;
      const aliceSpace = (regA.json.data.accountHubSpaceId || regA.json.data.defaultSpace.id) as string;
      const bobToken = regB.json.data.accessToken as string;
      const bobUser = regB.json.data.user.id as string;
      const bobSpace = (regB.json.data.accountHubSpaceId || regB.json.data.defaultSpace.id) as string;

      const aliceDev = await SimulatedSourceDevice.start(server, aliceToken, aliceSpace, {
        ownerUserId: aliceUser, platform: 'win32', name: 'Alice-Win', modelProvider: 'p', modelId: 'm',
      });
      cleanups.push(async () => aliceDev.close());
      const bobDev = await SimulatedSourceDevice.start(server, bobToken, bobSpace, {
        ownerUserId: bobUser, platform: 'darwin', name: 'Bob-Mac', modelProvider: 'p', modelId: 'm',
      });
      cleanups.push(async () => bobDev.close());

      const aliceRunner = await server.ctx.services.auth.mintRunnerAccessToken({ userId: aliceUser, spaceId: aliceSpace });
      const bobRunner = await server.ctx.services.auth.mintRunnerAccessToken({ userId: bobUser, spaceId: bobSpace });

      const mod = await import(AGENT_TOOLS_PATH);
      const defineTool = (d: any) => d;
      const makeTools = (token: string) =>
        mod.buildDeviceAgentTools({
          defineTool,
          fetchImpl: fetch,
          token,
          config: { controlUrl: server.baseUrl, spaceId: aliceSpace, token, actorUserId: '', executionOwnerId: '' },
        });
      const aliceTools = makeTools(aliceRunner.token);
      const bobTools = makeTools(bobRunner.token);

      // 1. Regular user session tokens cannot call runner device-agent routes.
      const userHttp = await apiJson(server.baseUrl, '/api/v1/runner/device-agent/devices', { token: aliceToken });
      expect(userHttp.status).toBe(403);

      // 2. Cross-user dispatch to Alice's deviceId using Bob's runner token -> DEVICE_NOT_FOUND, no RPC reaches Alice's device.
      const beforeRpcCount = aliceDev.rpcMethods.length;
      const crossRes = await bobTools[1].execute({ deviceId: aliceDev.deviceId, cwd: aliceDev.cwd, task: 'steal' }, {});
      expect(crossRes.ok).toBe(false);
      expect(crossRes.code).toBe('DEVICE_NOT_FOUND');
      expect(aliceDev.rpcMethods.length).toBe(beforeRpcCount);
      expect(JSON.stringify(crossRes)).not.toContain('INTERNAL_ERROR');

      // 3. Cross-user status/taskId lookup cannot read Alice's task.
      const aliceTask = await aliceTools[1].execute({ deviceId: aliceDev.deviceId, cwd: aliceDev.cwd, task: 'build' }, {});
      expect(aliceTask.status === 'completed' || aliceTask.status === 'running' || aliceTask.status === 'queued').toBe(true);
      const crossStatus = await bobTools[2].execute({ taskId: aliceTask.taskId }, {});
      expect(crossStatus.ok).toBe(false);
      expect(crossStatus.code).toBe('DEVICE_AGENT_TASK_NOT_FOUND');

      // 4. Header space override cannot redirect runner token outside its bound space.
      const headerOverride = await apiJson(server.baseUrl, '/api/v1/runner/device-agent/devices', {
        token: bobRunner.token,
        headers: { 'x-wisle-space-id': aliceSpace },
      });
      expect(headerOverride.status).toBe(200);
      expect(headerOverride.json.data.spaceId).toBe(bobSpace);
      const listedIds = (headerOverride.json.data.devices as any[]).map((d) => d.deviceId);
      expect(listedIds).toContain(bobDev.deviceId);
      expect(listedIds).not.toContain(aliceDev.deviceId);

      // 5. Strict body schema rejects caller-supplied spaceId / actorUserId override.
      const spoofBody = await apiJson(server.baseUrl, '/api/v1/runner/device-agent/dispatch', {
        method: 'POST',
        token: bobRunner.token,
        body: { deviceId: aliceDev.deviceId, task: 'x', spaceId: aliceSpace },
      });
      expect(spoofBody.status).toBe(400);
    });
  });

  it('pairs follow-up completion by turn number/start and supports bare model lookup beyond 30 models', async () => {
    const machineId = 'mch_' + 'a'.repeat(32);
    const device = {
      id: 'dev_unit_1', deviceId: 'dev_unit_1', machineId, spaceId: 'sp_unit', ownerUserId: 'u_unit',
      name: 'Unit-Win', hostname: 'Unit-Win', alias: null, platform: 'win32', arch: 'x64',
      status: 'online_idle', online: true, cloudShareEnabled: true, revoked: false,
    };
    let inspectMode = 'old-turn-only';
    let pageCalls = 0;
    const selectedModels: any[] = [];

    const pageResult = () => {
      pageCalls += 1;
      if (inspectMode === 'old-turn-only') {
        // Only the previous busy turn's tail after baselineSeq (its turn/start was seq 10 before baseline 25).
        return {
          cursor: 40,
          records: [
            { type: 'event', event: { seq: 38, type: 'assistant/message', time: 1, data: { message: { content: [{ type: 'text', text: 'OLD_TURN_1_TEXT' }] } } } },
            { type: 'event', event: { seq: 40, type: 'turn/end', time: 2, data: { turn: 1, reason: { kind: 'completed' } } } },
          ],
        };
      }
      return {
        cursor: 45,
        records: [
          { type: 'event', event: { seq: 38, type: 'assistant/message', time: 1, data: { message: { content: [{ type: 'text', text: 'OLD_TURN_1_TEXT' }] } } } },
          { type: 'event', event: { seq: 40, type: 'turn/end', time: 2, data: { turn: 1, reason: { kind: 'completed' } } } },
          { type: 'event', event: { seq: 41, type: 'turn/start', time: 3, data: { turn: 2 } } },
          { type: 'event', event: { seq: 42, type: 'assistant/message', time: 4, data: { message: { content: [{ type: 'text', text: 'OUR_TURN_2_TEXT' }] } } } },
          { type: 'event', event: { seq: 43, type: 'turn/end', time: 5, data: { turn: 2, reason: { kind: 'completed' } } } },
          { type: 'event', event: { seq: 44, type: 'turn/start', time: 6, data: { turn: 3 } } },
        ],
      };
    };

    const liveShareStub: any = {
      listAggregatedWorkspaces: () => [],
      routePeerRpc: async (req: any) => {
        if (req.method === 'host.session.catalog') {
          return {
            ok: true,
            value: {
              models: {
                groups: [{ id: 'prov35', name: 'P35', models: Array.from({ length: 35 }, (_, i) => ({ id: `m${i}`, name: `m${i}` })) }],
              },
            },
          };
        }
        if (req.method === 'host.session.selectModel') {
          selectedModels.push(req.params.request);
          return { ok: true, value: { selected: req.params.request } };
        }
        if (req.method === 'host.session.page') {
          if (Number(req.params.maxMessages) === 1) return { ok: true, value: { cursor: 25, records: [], hasMore: false } };
          return { ok: true, value: pageResult() };
        }
        if (req.method === 'host.session.prompt') return { ok: true, value: { accepted: true } };
        return { ok: false, error: { code: 'VALIDATION_ERROR', message: `unexpected ${req.method}` } };
      },
    };
    const devicesStub: any = { listDevices: () => [device] };
    const svc = new DeviceAgentService({ devicesService: devicesStub, liveShare: liveShareStub });
    const ctx = { actorUserId: 'u_unit', spaceId: 'sp_unit' };

    const d = await svc.dispatch(ctx, { deviceId: device.deviceId, sessionId: 'sess_busy', task: '追加编译任务', model: 'm34' });
    expect(selectedModels[0]).toMatchObject({ provider: 'prov35', model: 'm34' });
    expect(d.status).toBe('running');
    expect(d.phase).toBe('queued');
    expect(d.resultText).toBe('');

    inspectMode = 'our-turn-done';
    const done = await svc.status(ctx, { taskId: String(d.taskId) });
    expect(done.status).toBe('completed');
    expect(done.resultText).toBe('OUR_TURN_2_TEXT');
    expect(done.resultText).not.toContain('OLD_TURN_1_TEXT');

    // Conflicting deviceId + machineId selectors must not silently OR-match.
    await expect(svc.dispatch(ctx, { deviceId: device.deviceId, machineId: 'mch_' + 'b'.repeat(32), task: 'x' }))
      .rejects.toMatchObject({ code: 'DEVICE_NOT_FOUND' });
    expect(pageCalls).toBeGreaterThan(0);
  });
});
