import { createHash, randomBytes } from 'node:crypto';
import {
  appendFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { createServer as createHttpServer, type IncomingMessage, type ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { gunzipSync, gzipSync } from 'node:zlib';
import { describe, expect, it } from 'vitest';
import { createConfig } from '../src/config.js';
import { computeBundleSha256, type BundleManifestV1 } from '../src/modules/runtime/bundle-service.js';
import { apiJson, withTempCloudServer } from './helpers.js';
import {
  buildDockerRunSpec,
  deriveSandboxInternalToken,
  DockerSandboxDriver,
  SANDBOX_INTERNAL_TOKEN_ENV,
  SANDBOX_INTERNAL_TOKEN_HEADER,
  SANDBOX_SPACE_ID_HEADER,
  type DockerCommandExecutor,
} from '../src/modules/runtime/docker-sandbox-driver.js';

const THIS_DIR = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(THIS_DIR, '..');
const PLUGIN_URL = pathToFileURL(join(REPO_ROOT, 'docker', 'wisle-sandbox-plugin', 'index.mjs')).href;
const BUILD_SCRIPT_URL = pathToFileURL(join(REPO_ROOT, 'scripts', 'build-sandbox-image.mjs')).href;
const VOLUME_SNAPSHOT_URL = pathToFileURL(join(REPO_ROOT, 'docker', 'sandbox-volume-snapshot.mjs')).href;

function sha256Hex(data: Buffer | string): string {
  return createHash('sha256').update(data).digest('hex');
}

interface MountedPluginServer {
  baseUrl: string;
  dshHome: string;
  observedSessionIds: string[];
  projects: Map<string, { sessionIds: string[] }>;
  assertWritable: (id: string) => void;
  close: () => Promise<void>;
}

async function startRealSandboxPluginServer(options: {
  spaceId: string;
  internalToken?: string;
  allowInsecure?: boolean;
  onReady?: (listener: () => void) => () => void;
  flush?: () => Promise<void>;
  observeSessionImpl?: (sessionId: string) => Promise<{ dispose?: () => void } | null>;
}): Promise<MountedPluginServer> {
  const tempRoot = mkdtempSync(join(tmpdir(), 'wisle-sandbox-plugin-e2e-'));
  const dshHome = join(tempRoot, 'dsh-home');
  mkdirSync(dshHome, { recursive: true });

  const envBackup: Record<string, string | undefined> = {
    WISLE_VENDOR_DIR: process.env.WISLE_VENDOR_DIR,
    DSH_HOME: process.env.DSH_HOME,
    WISLE_SPACE_ID: process.env.WISLE_SPACE_ID,
    WISLE_SANDBOX_INTERNAL_TOKEN: process.env.WISLE_SANDBOX_INTERNAL_TOKEN,
    WISLE_ALLOW_INSECURE_INTERNAL_AUTH: process.env.WISLE_ALLOW_INSECURE_INTERNAL_AUTH,
    WISLE_RUNNER_ID: process.env.WISLE_RUNNER_ID,
  };

  process.env.WISLE_VENDOR_DIR = join(REPO_ROOT, 'docker', 'vendor');
  process.env.DSH_HOME = dshHome;
  process.env.WISLE_SPACE_ID = options.spaceId;
  process.env.WISLE_RUNNER_ID = `sbx_${options.spaceId}`;
  if (options.internalToken !== undefined) {
    process.env.WISLE_SANDBOX_INTERNAL_TOKEN = options.internalToken;
  } else {
    delete process.env.WISLE_SANDBOX_INTERNAL_TOKEN;
  }
  if (options.allowInsecure) {
    process.env.WISLE_ALLOW_INSECURE_INTERNAL_AUTH = '1';
  } else {
    delete process.env.WISLE_ALLOW_INSECURE_INTERNAL_AUTH;
  }

  const routes = new Map<string, (req: IncomingMessage, res: ServerResponse) => void | Promise<void>>();
  const observedSessionIds: string[] = [];
  const disposeCallbacks: Array<() => void | Promise<void>> = [];

  const projects = new Map<string, { id: string; sessionIds: string[] }>();
  const services = new Map<string, unknown>([
    ['workspaceRegistry', {
      resolveByPath(path: string) { return projects.get(path); },
      create(path: string) {
        const project = {
          id: 'native-project-' + (projects.size + 1),
          sessionIds: [] as string[],
          attachSession(id: string) { this.sessionIds.push(id); },
        };
        projects.set(path, project);
        return project;
      },
    }],
    ['sessionPersistence', { flush: options.flush ?? (async () => {}) }],
    ['tools', { visible: () => new Map<string, unknown>() }],
    ['credentials', {}],
    ['sessionController', {}],
    ['workspaceController', {}],
    ['credentialsController', {}],
    ['typertGateway', {}],
    ['appReady', options.onReady ? { onReady: options.onReady } : undefined],
    [
      'sessionQuery',
      {
        async observeSession(sessionId: string) {
          observedSessionIds.push(sessionId);
          if (options.observeSessionImpl) {
            return options.observeSessionImpl(sessionId);
          }
          return {
            sessionId,
            dispose() {
              // noop
            },
          };
        },
      },
    ],
  ]);

  const fakeCtx = {
    webServer: {
      register(entry: { path: string; handler: (req: IncomingMessage, res: ServerResponse) => void | Promise<void> }) {
        routes.set(entry.path, entry.handler);
        return () => {
          routes.delete(entry.path);
        };
      },
    },
    connection: {
      createPeer(info: unknown) {
        return { info, dispose() {} };
      },
      authentication: {
        register() {
          return () => {};
        },
      },
      fetch: {
        register() {
          return () => {};
        },
      },
    },
    provide(key: string, service: unknown) { services.set(key, service); },
    get(key: string) {
      return services.get(key);
    },
    effect(fn: () => () => void | Promise<void>) {
      const cleanup = fn();
      if (typeof cleanup === 'function') {
        disposeCallbacks.push(cleanup);
      }
    },
  };

  const pluginMod = await import(PLUGIN_URL);
  try {
    await pluginMod.apply(fakeCtx);
  } finally {
    for (const [key, val] of Object.entries(envBackup)) {
      if (val === undefined) delete process.env[key];
      else process.env[key] = val;
    }
  }

  const server = createHttpServer((req, res) => {
    const url = new URL(req.url || '/', 'http://127.0.0.1');
    const handler = routes.get(url.pathname);
    if (!handler) {
      res.writeHead(404, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ ok: false, error: 'Not Found' }));
      return;
    }
    void Promise.resolve(handler(req, res)).catch((err) => {
      if (!res.headersSent) {
        res.writeHead(500, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ ok: false, error: err instanceof Error ? err.message : String(err) }));
      }
    });
  });

  await new Promise<void>((resolveListen) => {
    server.listen(0, '127.0.0.1', () => resolveListen());
  });
  const addr = server.address() as AddressInfo;

  return {
    baseUrl: `http://127.0.0.1:${addr.port}`,
    dshHome,
    observedSessionIds, projects,
    assertWritable(id) {
      const guard = services.get('entityPlacement') as {
        assertWritable(request: { entityKind: string; entityId: string }): void;
      };
      guard.assertWritable({ entityKind: 'session', entityId: id });
    },
    async close() {
      for (const cb of disposeCallbacks) {
        await Promise.resolve(cb()).catch(() => {});
      }
      await new Promise<void>((resolveClose) => server.close(() => resolveClose()));
      rmSync(tempRoot, { recursive: true, force: true });
    },
  };
}

async function postJson(
  baseUrl: string,
  path: string,
  body: unknown,
  headers: Record<string, string> = {},
): Promise<{ status: number; json: any }> {
  const res = await fetch(`${baseUrl}${path}`, {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      ...headers,
    },
    body: JSON.stringify(body),
  });
  const text = await res.text();
  return {
    status: res.status,
    json: text ? JSON.parse(text) : null,
  };
}

describe('Real Sandbox Plugin Switch Endpoints, Auth Hardening, Driver & Volume Snapshot', () => {
  it('keeps the runner unavailable until the launcher has installed the mux upgrade route', async () => {
    let activate!: () => void;
    let disposed = false;
    const sandbox = await startRealSandboxPluginServer({
      spaceId: 'spc_launch',
      onReady(callback) {
        activate = callback;
        return () => { disposed = true; };
      },
    });
    try {
      const request = () => fetch(sandbox.baseUrl + '/healthz');
      const starting = await request();
      expect(starting.status).toBe(503);
      expect(await starting.json()).toMatchObject({
        ready: false, readyServices: { gatewayReady: false, typertGateway: true, sessionController: true },
      });
      activate();
      const ready = await request();
      expect(ready.status).toBe(200);
      expect(await ready.json()).toMatchObject({ ready: true, readyServices: { gatewayReady: true } });
    } finally {
      await sandbox.close();
    }
    expect(disposed).toBe(true);
  });

  it('enforces fail-closed internal token + spaceId auth across all /_wisle/* routes', async () => {
    const spaceId = 'spc_auth_guard_01';
    const validToken = 'a'.repeat(64);

    // 1. Fail closed when WISLE_SANDBOX_INTERNAL_TOKEN is not configured
    const unconfigured = await startRealSandboxPluginServer({ spaceId });
    try {
      const noCfg = await postJson(
        unconfigured.baseUrl,
        '/_wisle/sessions/materialize',
        { sessionId: 'ses_fail_closed', events: [] },
        { [SANDBOX_SPACE_ID_HEADER]: spaceId },
      );
      expect(noCfg.status).toBe(401);
      expect(noCfg.json.code).toBe('INTERNAL_AUTH_REQUIRED');
    } finally {
      await unconfigured.close();
    }

    // 2. Reject missing/wrong token (401) and missing/wrong spaceId (403); accept valid headers
    const guarded = await startRealSandboxPluginServer({ spaceId, internalToken: validToken });
    try {
      const endpoints = [
        '/_wisle/sessions/materialize',
        '/_wisle/sessions/export-active',
        '/_wisle/sessions/activate',
        '/_wisle/sessions/discard',
        '/_wisle/bootstrap',
      ];
      for (const ep of endpoints) {
        const missingTok = await postJson(guarded.baseUrl, ep, {}, { [SANDBOX_SPACE_ID_HEADER]: spaceId });
        expect(missingTok.status).toBe(401);
        expect(missingTok.json.code).toBe('INTERNAL_AUTH_REQUIRED');

        const wrongTok = await postJson(
          guarded.baseUrl,
          ep,
          {},
          {
            [SANDBOX_INTERNAL_TOKEN_HEADER]: 'b'.repeat(64),
            [SANDBOX_SPACE_ID_HEADER]: spaceId,
          },
        );
        expect(wrongTok.status).toBe(401);
        expect(wrongTok.json.code).toBe('INTERNAL_AUTH_REQUIRED');

        const missingSpace = await postJson(
          guarded.baseUrl,
          ep,
          {},
          { [SANDBOX_INTERNAL_TOKEN_HEADER]: validToken },
        );
        expect(missingSpace.status).toBe(403);

        const wrongSpace = await postJson(
          guarded.baseUrl,
          ep,
          {},
          {
            [SANDBOX_INTERNAL_TOKEN_HEADER]: validToken,
            [SANDBOX_SPACE_ID_HEADER]: 'spc_other_space',
          },
        );
        expect(wrongSpace.status).toBe(403);
      }

      // Valid token + spaceId passes auth gate
      const okMat = await postJson(
        guarded.baseUrl,
        '/_wisle/sessions/materialize',
        {
          sessionId: 'ses_auth_ok',
          staging: true,
          operationId: 'sw_auth_ok_1',
          targetInstanceId: 'sbx_auth_1',
          events: [{ seq: 0, type: 'message/user', time: 1700000001000, data: { text: 'hello' } }],
        },
        {
          [SANDBOX_INTERNAL_TOKEN_HEADER]: validToken,
          [SANDBOX_SPACE_ID_HEADER]: spaceId,
        },
      );
      expect(okMat.status).toBe(200);
      expect(okMat.json.ok).toBe(true);
      expect(okMat.json.verified).toBe(true);
      expect(okMat.json.staged).toBe(true);
    } finally {
      await guarded.close();
    }
  });

  it('runs full staging -> idempotent replay -> digest conflict -> activate -> live append -> export-active -> freeze -> discard lifecycle', async () => {
    const spaceId = 'spc_switch_loop_01';
    const token = 'c'.repeat(64);
    const authHeaders = {
      [SANDBOX_INTERNAL_TOKEN_HEADER]: token,
      [SANDBOX_SPACE_ID_HEADER]: spaceId,
    };

    const srv = await startRealSandboxPluginServer({ spaceId, internalToken: token });
    try {
      const att1Bytes = Buffer.from('PNG-ATTACHMENT-1-BYTES', 'utf8');
      const att1Sha = sha256Hex(att1Bytes);
      const opId = 'sw_op_switch_001';
      const sessionId = 'ses_live_001';
      const targetInstanceId = 'sbx_spc_switch_loop_01';

      const basePayload = {
        staging: true,
        operationId: opId,
        targetInstanceId,
        targetMode: 'cloud-sandbox',
        leaseEpoch: 1,
        expectedOwnerTag: 'user:usr_1',
        sessionId,
        title: 'Switch E2E Session',
        createdAtMs: 1700000000000,
        updatedAtMs: 1700000002000,
        events: [
          {
            seq: 0,
            type: 'message/user',
            time: 1700000001000,
            data: {
              text: 'Initial message with image',
              attachments: [{ attachmentId: `sha256:${att1Sha}`, kind: 'image', mediaType: 'image/png' }],
            },
          },
          {
            seq: 1,
            type: 'message/assistant',
            time: 1700000002000,
            data: { text: 'Initial reply' },
          },
        ],
        attachments: [{ sha256: att1Sha, kind: 'image' }],
        blobs: { [att1Sha]: att1Bytes.toString('base64') },
      };

      // 1. Materialize into isolated staging: invisible under official sessions/ and attachments/
      const stage1 = await postJson(srv.baseUrl, '/_wisle/sessions/materialize', basePayload, authHeaders);
      expect(stage1.status).toBe(200);
      expect(stage1.json).toMatchObject({
        ok: true,
        verified: true,
        operationId: opId,
        rawSessionId: sessionId,
        sessionId,
        targetMode: 'cloud-sandbox',
        targetInstanceId,
        staged: true,
        attachmentCount: 1,
      });
      expect(stage1.json.rootDigest).toMatch(/^[0-9a-f]{64}$/);
      expect(
        existsSync(join(srv.dshHome, '.wisle-staging', opId, 'session.v4.jsonl.zstd')) ||
          existsSync(join(srv.dshHome, '.wisle-staging', opId, 'session.v4.jsonl')),
      ).toBe(true);
      expect(existsSync(join(srv.dshHome, 'sessions'))).toBe(false);
      expect(existsSync(join(srv.dshHome, 'attachments'))).toBe(false);
      expect(srv.observedSessionIds).toEqual([]); // Must not expose staged session to sessionQuery

      // 2. Idempotent replay with same (operationId, rootDigest, targetInstanceId)
      const replay = await postJson(
        srv.baseUrl,
        '/_wisle/sessions/materialize',
        { ...basePayload, rootDigest: stage1.json.rootDigest },
        authHeaders,
      );
      expect(replay.status).toBe(200);
      expect(replay.json.idempotentReplay).toBe(true);
      expect(replay.json.rootDigest).toBe(stage1.json.rootDigest);

      // 3. Same operationId with different rootDigest returns 409 IDEMPOTENCY_DIGEST_MISMATCH
      const conflict = await postJson(
        srv.baseUrl,
        '/_wisle/sessions/materialize',
        { ...basePayload, rootDigest: 'f'.repeat(64) },
        authHeaders,
      );
      expect(conflict.status).toBe(409);
      expect(conflict.json.code).toBe('IDEMPOTENCY_DIGEST_MISMATCH');

      // 4. Activate promotes staging atomically to official sessions/ + attachments/v1/
      const activate = await postJson(
        srv.baseUrl,
        '/_wisle/sessions/activate',
        {
          operationId: opId,
          rootDigest: stage1.json.rootDigest,
          leaseEpoch: 2,
          targetInstanceId,
        },
        authHeaders,
      );
      expect(activate.status).toBe(200);
      expect(activate.json).toMatchObject({
        ok: true,
        verified: true,
        activated: true,
        operationId: opId,
        rawSessionId: sessionId,
        leaseEpoch: 2,
        rootDigest: stage1.json.rootDigest,
      });
      expect(srv.observedSessionIds).toContain(sessionId);
      expect(existsSync(join(srv.dshHome, '.wisle-staging', opId))).toBe(false);

      // Idempotent replay of activate succeeds
      const activateReplay = await postJson(
        srv.baseUrl,
        '/_wisle/sessions/activate',
        {
          operationId: opId,
          rootDigest: stage1.json.rootDigest,
          leaseEpoch: 2,
          targetInstanceId,
        },
        authHeaders,
      );
      expect(activateReplay.status).toBe(200);
      expect(activateReplay.json.idempotentReplay).toBe(true);

      // 5. Simulate live cloud Harness appending a new Turn + new file attachment to active JSONL
      const pluginMod = await import(PLUGIN_URL);
      const activeFileName =
        pluginMod.resolveSessionCompression() === 'zstd' ? 'session.v4.jsonl.zstd' : 'session.v4.jsonl';
      const activeJsonlPath = join(
        srv.dshHome,
        'sessions',
        pluginMod.projectKey(activate.json.cwd),
        pluginMod.encodeSegment(sessionId),
        activeFileName,
      );
      expect(existsSync(activeJsonlPath)).toBe(true);

      const att2Bytes = Buffer.from('NEW-CLOUD-REPORT-CSV-DATA', 'utf8');
      const att2Sha = sha256Hex(att2Bytes);
      const att2Path = join(srv.dshHome, 'attachments', 'v1', 'file-objects', att2Sha.slice(0, 2), att2Sha);
      mkdirSync(dirname(att2Path), { recursive: true });
      writeFileSync(att2Path, att2Bytes);

      // Existing events had seq 0, 1, and auto-appended title event at seq 2 -> append seq 3 & 4
      const newTurnEvents = [
        {
          seq: 3,
          type: 'message/user',
          time: 1700000010000,
          data: {
            text: 'Follow-up turn executed in cloud sandbox',
            attachments: [
              {
                attachmentId: `sha256:${att2Sha}`,
                kind: 'file',
                mediaType: 'text/csv',
                originalName: 'report.csv',
              },
            ],
          },
        },
        {
          seq: 4,
          type: 'message/assistant',
          time: 1700000011000,
          data: { text: 'Cloud assistant processed report.csv' },
        },
      ];
      const appendedText = `${newTurnEvents.map((e) => JSON.stringify(e)).join('\n')}\n`;
      if (activeFileName.endsWith('.zstd')) {
        appendFileSync(activeJsonlPath, pluginMod.encodeSessionDiskBuffer(Buffer.from(appendedText, 'utf8'), 'zstd'));
      } else {
        appendFileSync(activeJsonlPath, appendedText, 'utf8');
      }

      // 6. Export active session with durable freeze
      const freezeOpId = 'sw_op_export_back_002';
      const exported = await postJson(
        srv.baseUrl,
        '/_wisle/sessions/export-active',
        { sessionId, freezeOperationId: freezeOpId },
        authHeaders,
      );
      expect(exported.status).toBe(200);
      expect(exported.json.ok).toBe(true);
      expect(exported.json.sessionId).toBe(sessionId);
      expect(exported.json.tailSeq).toBe(4);
      expect(exported.json.eventCount).toBe(5);
      expect(exported.json.attachmentCount).toBe(2);
      expect(exported.json.title).toBe('Switch E2E Session');
      expect(exported.json.frozen).toBe(true);
      expect(exported.json.freezeOperationId).toBe(freezeOpId);
      expect(exported.json.rootDigest).toMatch(/^[0-9a-f]{64}$/);
      expect(exported.json.blobs[att1Sha]).toBe(att1Bytes.toString('base64'));
      expect(exported.json.blobs[att2Sha]).toBe(att2Bytes.toString('base64'));
      expect(existsSync(join(srv.dshHome, '.wisle-frozen', `${sessionId}.json`))).toBe(true);

      // Direct non-staging overwrite while frozen must fail with 409 SESSION_FROZEN
      const frozenOverwrite = await postJson(
        srv.baseUrl,
        '/_wisle/sessions/materialize',
        {
          sessionId,
          staging: false,
          operationId: 'sw_intruder_overwrite',
          events: [{ seq: 0, type: 'message/user', time: 1700000020000, data: { text: 'intruder' } }],
        },
        authHeaders,
      );
      expect(frozenOverwrite.status).toBe(409);
      expect(frozenOverwrite.json.code).toBe('SESSION_FROZEN');

      // 7. Create a second aborted staging op and discard it -> removes only staging, preserves active session
      const abortedOpId = 'sw_op_aborted_003';
      const stageAborted = await postJson(
        srv.baseUrl,
        '/_wisle/sessions/materialize',
        {
          staging: true,
          operationId: abortedOpId,
          targetInstanceId,
          sessionId,
          events: [{ seq: 0, type: 'message/user', time: 1700000030000, data: { text: 'aborted draft' } }],
        },
        authHeaders,
      );
      expect(stageAborted.status).toBe(200);
      expect(existsSync(join(srv.dshHome, '.wisle-staging', abortedOpId))).toBe(true);

      // Wrong expectedFreezeOperationId refuses to unfreeze
      const badUnfreeze = await postJson(
        srv.baseUrl,
        '/_wisle/sessions/discard',
        {
          operationId: abortedOpId,
          unfreezeSessionId: sessionId,
          expectedFreezeOperationId: 'sw_wrong_freeze_op',
        },
        authHeaders,
      );
      expect(badUnfreeze.status).toBe(409);
      expect(badUnfreeze.json.code).toBe('FREEZE_OPERATION_MISMATCH');
      expect(existsSync(join(srv.dshHome, '.wisle-frozen', `${sessionId}.json`))).toBe(true);

      // Matching expectedFreezeOperationId removes staging and unfreezes without touching active JSONL
      const discardOk = await postJson(
        srv.baseUrl,
        '/_wisle/sessions/discard',
        {
          operationId: abortedOpId,
          unfreezeSessionId: sessionId,
          expectedFreezeOperationId: freezeOpId,
        },
        authHeaders,
      );
      expect(discardOk.status).toBe(200);
      expect(discardOk.json.discarded).toBe(true);
      expect(discardOk.json.unfrozen).toBe(true);
      expect(existsSync(join(srv.dshHome, '.wisle-staging', abortedOpId))).toBe(false);
      expect(existsSync(join(srv.dshHome, '.wisle-frozen', `${sessionId}.json`))).toBe(false);
      // Active session JSONL remains intact with all 5 events
      const stillOnDisk = pluginMod.decodeSessionDiskText(readFileSync(activeJsonlPath)).trim().split('\n');
      expect(stillOnDisk.length).toBe(6); // 1 header + 5 events
    } finally {
      await srv.close();
    }
  });

  it('retries activation from identical staging after failed observation and fences writes through abort', async () => {
    const spaceId = 'spc_recovery';
    const token = 'c'.repeat(64);
    const sessionId = 'ses_recovery';
    const operationId = 'op_recovery';
    const targetInstanceId = 'sandbox_recovery';
    const headers = { [SANDBOX_SPACE_ID_HEADER]: spaceId, [SANDBOX_INTERNAL_TOKEN_HEADER]: token };
    let observations = 0;
    let resume!: () => void, entered!: () => void;
    const flushing = new Promise<void>(resolve => { entered = resolve; });
    const drain = new Promise<void>(resolve => { resume = resolve; });
    const srv = await startRealSandboxPluginServer({
      spaceId, internalToken: token, flush: () => { entered(); return drain; },
      observeSessionImpl: async () => ++observations === 1 ? null : { dispose() {} },
    });
    const post = (path: string, body: object) => postJson(srv.baseUrl, '/_wisle/sessions/' + path, body, headers);
    try {
      const events = [
        { seq: 0, type: 'user/message', time: 100, data: { text: 'A' }, surfaceOp: 'append' },
        { seq: 1, type: 'user/message', time: 101, data: { text: 'B' }, surfaceOp: 'append' },
        { seq: 2, type: 'developer/message', time: 102, data: { text: 'Summary' },
          surfaceOp: { op: 'replace', startSeq: 0, endSeq: 1 }, sourceEventSeqs: [0, 1] },
      ];
      const stage = { sessionId, operationId, targetInstanceId, staging: true, events, sealedEventCount: 3 };
      const first = await post('materialize', stage);
      expect(first.status).toBe(200);
      const rootDigest = first.json.rootDigest;
      expect((await post('materialize', { ...stage, rootDigest })).json.idempotentReplay).toBe(true);
      expect((await post('materialize', {
        ...stage, rootDigest, events: [{ ...events[0], data: { text: 'changed' } }, ...events.slice(1)],
      })).status).toBe(409);
      const commit = { operationId, rootDigest, targetInstanceId, leaseEpoch: 2 };
      expect((await post('activate', commit)).status).toBeGreaterThanOrEqual(400);
      expect(existsSync(join(srv.dshHome, '.wisle-staging', operationId, 'manifest.json'))).toBe(true);
      const retry = await post('activate', commit);
      expect(retry.status).toBe(200);
      expect(retry.json.activated).toBe(true);
      srv.assertWritable(sessionId);
      const freezeOperationId = 'op_return';
      const snapshot = post('export-active', { sessionId, freezeOperationId });
      await flushing;
      expect(() => srv.assertWritable(sessionId)).toThrow(/frozen/);
      srv.assertWritable('other_session');
      resume();
      const exported = await snapshot;
      expect(exported.json.events).toEqual(events);
      expect(() => srv.assertWritable(sessionId)).toThrow(/frozen/);
      expect((await post('discard', { operationId: 'other', unfreezeSessionId: sessionId })).status).toBe(409);
      expect(() => srv.assertWritable(sessionId)).toThrow(/frozen/);
      const discard = await post('discard', { operationId: freezeOperationId, unfreezeSessionId: sessionId });
      expect(discard.json.unfrozen).toBe(true);
      srv.assertWritable(sessionId);
      rmSync(join(srv.dshHome, 'sessions'), { recursive: true });
      expect((await post('activate', commit)).status).toBeGreaterThanOrEqual(400);
    } finally {
      resume();
      await srv.close();
    }
  });

  it('rejects corrupt JSONL, non-contiguous seq, tampered attachment hashes, and post-staging tampering', async () => {
    const spaceId = 'spc_verify_strict_01';
    const token = 'd'.repeat(64);
    const authHeaders = {
      [SANDBOX_INTERNAL_TOKEN_HEADER]: token,
      [SANDBOX_SPACE_ID_HEADER]: spaceId,
    };

    const srv = await startRealSandboxPluginServer({ spaceId, internalToken: token });
    try {
      // 1. Non-contiguous event sequence rejected
      const gapRes = await postJson(
        srv.baseUrl,
        '/_wisle/sessions/materialize',
        {
          staging: true,
          operationId: 'sw_bad_gap',
          sessionId: 'ses_bad_gap',
          events: [
            { seq: 0, type: 'message/user', time: 1700000001000, data: { text: 'a' } },
            { seq: 2, type: 'message/assistant', time: 1700000002000, data: { text: 'b' } },
          ],
        },
        authHeaders,
      );
      expect(gapRes.status).toBe(422);
      expect(gapRes.json.code).toBe('VERIFICATION_FAILED');
      expect(existsSync(join(srv.dshHome, '.wisle-staging', 'sw_bad_gap'))).toBe(false);

      // 2. Corrupt rawJsonl rejected
      const corruptRes = await postJson(
        srv.baseUrl,
        '/_wisle/sessions/materialize',
        {
          staging: true,
          operationId: 'sw_bad_jsonl',
          sessionId: 'ses_bad_jsonl',
          rawJsonl: '{"type":"session","version":4,"id":"ses_bad_jsonl","cwd":"/tmp"}\n{BROKEN_JSON\n',
        },
        authHeaders,
      );
      expect(corruptRes.status).toBe(422);
      expect(corruptRes.json.code).toBe('VERIFICATION_FAILED');

      // 3. Tampered attachment blob hash rejected
      const realBytes = Buffer.from('REAL-BYTES', 'utf8');
      const claimedSha = sha256Hex(realBytes);
      const tamperedRes = await postJson(
        srv.baseUrl,
        '/_wisle/sessions/materialize',
        {
          staging: true,
          operationId: 'sw_bad_att',
          sessionId: 'ses_bad_att',
          events: [{ seq: 0, type: 'message/user', time: 1700000001000, data: { text: 'hi' } }],
          attachments: [{ sha256: claimedSha, kind: 'image' }],
          blobs: { [claimedSha]: Buffer.from('TAMPERED-BYTES', 'utf8').toString('base64') },
        },
        authHeaders,
      );
      expect(tamperedRes.status).toBe(422);
      expect(tamperedRes.json.code).toBe('VERIFICATION_FAILED');

      // 4. Post-staging on-disk tampering caught during activate
      const goodStage = await postJson(
        srv.baseUrl,
        '/_wisle/sessions/materialize',
        {
          staging: true,
          operationId: 'sw_tamper_after_stage',
          targetInstanceId: 'sbx_t1',
          sessionId: 'ses_tamper_after',
          events: [{ seq: 0, type: 'message/user', time: 1700000001000, data: { text: 'clean' } }],
          attachments: [{ sha256: claimedSha, kind: 'image' }],
          blobs: { [claimedSha]: realBytes.toString('base64') },
        },
        authHeaders,
      );
      expect(goodStage.status).toBe(200);

      // Corrupt staged attachment on disk
      const stagedAttPath = join(
        srv.dshHome,
        '.wisle-staging',
        'sw_tamper_after_stage',
        'attachments',
        'objects',
        claimedSha.slice(0, 2),
        claimedSha,
      );
      writeFileSync(stagedAttPath, Buffer.from('CORRUPTED-ON-DISK', 'utf8'));

      const actRes = await postJson(
        srv.baseUrl,
        '/_wisle/sessions/activate',
        {
          operationId: 'sw_tamper_after_stage',
          rootDigest: goodStage.json.rootDigest,
          leaseEpoch: 1,
          targetInstanceId: 'sbx_t1',
        },
        authHeaders,
      );
      expect(actRes.status).toBe(422);
      expect(actRes.json.code).toBe('VERIFICATION_FAILED');
      expect(existsSync(join(srv.dshHome, 'sessions'))).toBe(false);

      // 5. Reject botHomeRel path escape
      const badBotHome = await postJson(
        srv.baseUrl,
        '/_wisle/sessions/materialize',
        {
          staging: true,
          operationId: 'sw_bad_bothome',
          sessionId: 'ses_bad_bothome',
          botHomeRel: '../../etc',
          events: [],
        },
        authHeaders,
      );
      expect(badBotHome.status).toBe(400);
    } finally {
      await srv.close();
    }
  });

  it('injects derived WISLE_SANDBOX_INTERNAL_TOKEN in docker-sandbox-driver and passes it to /_wisle/bootstrap', async () => {
    const config = createConfig({
      jwtSecret: 'test-jwt-secret-must-never-leak-into-sandbox-env',
      sandboxControlUrl: 'http://127.0.0.1:8787',
      sandboxHealthIntervalMs: 10,
      sandboxWatchIntervalMs: 0,
    });
    const spaceId = 'spc_driver_auth_01';
    const expectedToken = deriveSandboxInternalToken(config, spaceId);
    expect(expectedToken).toMatch(/^[0-9a-f]{64}$/);
    expect(expectedToken).not.toContain(config.jwtSecret);

    const spec = buildDockerRunSpec(config, {
      spaceId,
      runnerId: 'sbx_driver_01',
      executionOwnerId: 'usr_owner',
      actorUserId: 'usr_actor',
      hostPort: 49401,
    });
    expect(spec.internalToken).toBe(expectedToken);
    expect(spec.env[SANDBOX_INTERNAL_TOKEN_ENV]).toBe(expectedToken);
    expect(spec.args).toContain(`${SANDBOX_INTERNAL_TOKEN_ENV}=${expectedToken}`);
    expect(spec.args.join(' ')).not.toContain(config.jwtSecret);

    // Real HTTP bootstrap receiver verifying x-wisle-internal-token header
    const observedHeaders: Array<Record<string, string | string[] | undefined>> = [];
    const srv = createHttpServer((req, res) => {
      const url = new URL(req.url || '/', 'http://127.0.0.1');
      if (url.pathname === '/healthz') {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ ok: true }));
        return;
      }
      if (url.pathname === '/_wisle/bootstrap') {
        observedHeaders.push({ ...req.headers });
        const tok = req.headers[SANDBOX_INTERNAL_TOKEN_HEADER];
        const sid = req.headers[SANDBOX_SPACE_ID_HEADER];
        if (tok !== expectedToken || sid !== spaceId) {
          res.writeHead(401, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ ok: false, code: 'INTERNAL_AUTH_REQUIRED' }));
          return;
        }
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ ok: true, bootstrapped: true }));
        return;
      }
      res.writeHead(404).end();
    });

    await new Promise<void>((resolveListen) => srv.listen(0, '127.0.0.1', () => resolveListen()));
    const port = (srv.address() as AddressInfo).port;

    let running = false;
    const executor: DockerCommandExecutor = async (_bin, args) => {
      const cmd = args[0];
      if (cmd === 'inspect') {
        if (!running) return { stdout: '', stderr: 'No such object', exitCode: 1 };
        return {
          stdout: JSON.stringify([
            {
              Id: 'cid_auth_1',
              State: { Running: true, Status: 'running', ExitCode: 0 },
              NetworkSettings: {
                Ports: { '8788/tcp': [{ HostIp: '127.0.0.1', HostPort: String(port) }] },
              },
            },
          ]),
          stderr: '',
          exitCode: 0,
        };
      }
      if (cmd === 'run') {
        running = true;
        return { stdout: 'cid_auth_1\n', stderr: '', exitCode: 0 };
      }
      if (cmd === 'stop' || cmd === 'rm') {
        running = false;
        return { stdout: '', stderr: '', exitCode: 0 };
      }
      return { stdout: '', stderr: '', exitCode: 0 };
    };

    const driver = new DockerSandboxDriver(config, {
      executor,
      watchIntervalMs: 0,
      billingTickMs: 0,
      portAllocator: async () => port,
      runnerTokenProvider: {
        async mintToken() {
          return { token: 'minted_ctrl_tok_1', sessionId: 'rses_1' };
        },
        isTokenUsable() {
          return true;
        },
        revokeSpaceTokens() {},
      },
    });

    try {
      expect(driver.getInternalToken(spaceId)).toBe(expectedToken);
      const desc = await driver.start({
        spaceId,
        executionOwnerId: 'usr_owner',
        actorUserId: 'usr_actor',
      });
      expect(desc.state).toBe('running');
      expect(observedHeaders.length).toBe(1);
      expect(observedHeaders[0]?.[SANDBOX_INTERNAL_TOKEN_HEADER]).toBe(expectedToken);
      expect(observedHeaders[0]?.[SANDBOX_SPACE_ID_HEADER]).toBe(spaceId);
    } finally {
      await driver.closeAll();
      await new Promise<void>((resolveClose) => srv.close(() => resolveClose()));
    }
  });

  it('validates Dockerfile/Cordis single-mount invariants and quiesced volume snapshot + rollback', async () => {
    const buildMod = await import(BUILD_SCRIPT_URL);
    const plan = buildMod.buildDockerImagePlan(['--dry-run'], REPO_ROOT);
    expect(plan.checks.nodeRuntime).toBe(true);
    expect(plan.securityChecks.cordisPatchSingleMount).toBe(true);
    expect(plan.securityChecks.pluginNoDuplicateWhaleMount).toBe(true);
    expect(plan.securityChecks.pluginInternalAuthGuard).toBe(true);
    expect(plan.securityChecks.pluginSwitchEndpointsPresent).toBe(true);
    expect(plan.securityChecks.noHardcodedInternalToken).toBe(true);
    expect(plan.securityChecks.volumeDeclared).toBe(true);
    expect(plan.securityChecks.volumeSnapshotHelperPresent).toBe(true);

    // Quiesced volume snapshot + rollback roundtrip on real temp disk
    const snapMod = await import(VOLUME_SNAPSHOT_URL);
    const tempRoot = mkdtempSync(join(tmpdir(), 'wisle-vol-snap-test-'));
    const dshHome = join(tempRoot, 'dsh-home');
    const snapRoot = join(tempRoot, 'snapshots');
    try {
      const sessionFile = join(dshHome, 'sessions', '--proj--', 'ses_1', 'session.v4.jsonl');
      const botFile = join(dshHome, 'data', 'bots', 'whale_a', 'SOUL.md');
      mkdirSync(dirname(sessionFile), { recursive: true });
      mkdirSync(dirname(botFile), { recursive: true });
      writeFileSync(sessionFile, '{"type":"session","version":4,"id":"ses_1","cwd":"/home/wisle/.dsh/workspace"}\n', 'utf8');
      writeFileSync(botFile, '# Original Soul\n', 'utf8');

      // Non-empty SQLite WAL must block quiesced snapshot
      const walPath = join(dshHome, 'data', 'bots', 'bots.db-wal');
      writeFileSync(walPath, Buffer.from('uncheckpointed-wal'));
      expect(() =>
        snapMod.createQuiescedVolumeSnapshot({ dshHome, snapshotRoot: snapRoot }),
      ).toThrow(/uncheckpointed non-empty SQLite WAL/i);
      rmSync(walPath, { force: true });

      const created = snapMod.createQuiescedVolumeSnapshot({
        dshHome,
        snapshotRoot: snapRoot,
        label: 'pre-upgrade',
      });
      expect(created.ok).toBe(true);
      expect(created.manifest.fileCount).toBe(2);

      const verified = snapMod.verifyVolumeSnapshot(created.snapshotDir);
      expect(verified.verified).toBe(true);

      // Simulate broken upgrade mutating both bot file and session log
      writeFileSync(botFile, '# Broken Upgrade Soul\n', 'utf8');
      writeFileSync(sessionFile, 'CORRUPTED\n', 'utf8');

      const restored = snapMod.restoreVolumeSnapshot({ snapshotDir: created.snapshotDir, dshHome });
      expect(restored.restored).toBe(true);
      expect(readFileSync(botFile, 'utf8')).toBe('# Original Soul\n');
      expect(readFileSync(sessionFile, 'utf8')).toContain('"version":4');
    } finally {
      rmSync(tempRoot, { recursive: true, force: true });
    }
  });

  it('supports WorkspaceSnapshotV1 staging -> activation -> sandbox code edits -> export-active roundtrip and rejects tampering/traversal', async () => {
    const spaceId = 'spc_ws_sync_1';
    const internalToken = 'tok_ws_sync_secret_001';
    const plugin = await startRealSandboxPluginServer({ spaceId, internalToken });
    const headers = {
      'content-type': 'application/json',
      [SANDBOX_INTERNAL_TOKEN_HEADER]: internalToken,
      [SANDBOX_SPACE_ID_HEADER]: spaceId,
    };

    const excludedRules = [
      '.git',
      'node_modules',
      '.pnpm-store',
      'dist',
      'build',
      'out',
      '.next',
      '.nuxt',
      'target',
      '.venv',
      'venv',
      '__pycache__',
      '.pytest_cache',
      '.mypy_cache',
      '.turbo',
      '.cache',
      'coverage',
      '.DS_Store',
      'Thumbs.db',
    ];

    const buildSnapshot = (
      files: Array<{ relPath: string; content: string; mode?: number }>,
      opts: { projectName?: string; workspaceSlug?: string } = {},
    ) => {
      const entries = files
        .map((f) => {
          const buf = Buffer.from(f.content, 'utf8');
          return {
            relPath: f.relPath,
            sha256: sha256Hex(buf),
            bytes: buf.byteLength,
            mode: f.mode ?? 0o644,
            contentBase64: buf.toString('base64'),
          };
        })
        .sort((a, b) => (a.relPath < b.relPath ? -1 : a.relPath > b.relPath ? 1 : 0));
      const workspaceDigest = sha256Hex(
        Buffer.from(
          JSON.stringify(
            entries.map((e) => ({
              relPath: e.relPath,
              sha256: e.sha256,
              bytes: e.bytes,
              mode: e.mode,
            })),
          ),
          'utf8',
        ),
      );
      const gzipBuf = gzipSync(Buffer.from(JSON.stringify({ entries }), 'utf8'));
      return {
        specVersion: 1 as const,
        projectName: opts.projectName ?? 'demo-app',
        workspaceSlug: opts.workspaceSlug ?? 'demo-app-a1b2c3d4',
        excludedRules,
        fileCount: entries.length,
        totalBytes: entries.reduce((sum, e) => sum + e.bytes, 0),
        workspaceDigest,
        codec: 'gzip' as const,
        archiveSha256: sha256Hex(gzipBuf),
        archiveBase64: gzipBuf.toString('base64'),
      };
    };

    try {
      const initialSnap = buildSnapshot([
        { relPath: 'README.md', content: '# Demo App\n' },
        { relPath: 'package.json', content: '{"name":"demo-app","type":"module"}\n' },
        { relPath: 'src/math.js', content: 'export const add = (a, b) => a + b;\n' },
      ]);
      const opId = 'op_ws_roundtrip_1';
      const sessionId = 'ses_ws_roundtrip_1';
      const rootDigest = sha256Hex('root-ws-roundtrip-1');

      // 1. Stage materialize with workspaceSnapshot (live project dir must NOT exist yet)
      const matRes = await fetch(`${plugin.baseUrl}/_wisle/sessions/materialize`, {
        method: 'POST',
        headers,
        body: JSON.stringify({
          sessionId,
          spaceId,
          title: 'Workspace Sync Session',
          staging: true,
          operationId: opId,
          rootDigest,
          targetInstanceId: `sbx_${spaceId}`,
          targetMode: 'cloud-sandbox',
          leaseEpoch: 2,
          events: [{ seq: 0, type: 'user/message', time: 1700000001000, data: { text: 'init' } }],
          attachments: [],
          blobs: {},
          workspaceSnapshot: initialSnap,
        }),
      });
      expect(matRes.status).toBe(200);
      const matBody = (await matRes.json()) as any;
      expect(matBody.ok).toBe(true);
      expect(matBody.verified).toBe(true);
      expect(matBody.staged).toBe(true);
      expect(matBody.workspaceSynced).toBe(true);
      expect(matBody.workspaceDigest).toBe(initialSnap.workspaceDigest);
      expect(matBody.workspaceFileCount).toBe(3);

      const expectedProjectDir = join(plugin.dshHome, 'workspace', 'projects', initialSnap.workspaceSlug);
      expect(resolve(matBody.cwd)).toBe(resolve(expectedProjectDir));
      expect(existsSync(expectedProjectDir)).toBe(false);
      expect(existsSync(join(plugin.dshHome, '.wisle-staging', opId, 'workspace', 'src', 'math.js'))).toBe(true);

      // 2. Activate: atomically promotes workspace files into <workspaceRoot>/projects/<slug>
      const actRes = await fetch(`${plugin.baseUrl}/_wisle/sessions/activate`, {
        method: 'POST',
        headers,
        body: JSON.stringify({
          operationId: opId,
          rootDigest,
          leaseEpoch: 2,
          targetInstanceId: `sbx_${spaceId}`,
        }),
      });
      expect(actRes.status).toBe(200);
      const actBody = (await actRes.json()) as any;
      expect(actBody.ok).toBe(true);
      expect(actBody.activated).toBe(true);
      expect(actBody.workspaceSynced).toBe(true);
      expect(actBody.workspaceId).toBe('native-project-1');
      expect(actBody.workspaceDigest).toBe(initialSnap.workspaceDigest);
      expect(actBody.workspaceFileCount).toBe(3);
      expect(readFileSync(join(expectedProjectDir, 'src', 'math.js'), 'utf8')).toBe(
        'export const add = (a, b) => a + b;\n',
      );
      expect(existsSync(join(plugin.dshHome, '.wisle-staging', opId))).toBe(false);

      // 3. Simulate cloud agent coding: modify file, add file, delete file, plus drop excluded dirs
      writeFileSync(
        join(expectedProjectDir, 'src', 'math.js'),
        'export const add = (a, b) => a + b;\nexport const mul = (a, b) => a * b;\n',
        'utf8',
      );
      writeFileSync(join(expectedProjectDir, 'src', 'extra.js'), 'export const answer = 42;\n', 'utf8');
      rmSync(join(expectedProjectDir, 'README.md'), { force: true });
      mkdirSync(join(expectedProjectDir, 'node_modules', 'fake-pkg'), { recursive: true });
      writeFileSync(join(expectedProjectDir, 'node_modules', 'fake-pkg', 'index.js'), 'module.exports = 1;\n');
      mkdirSync(join(expectedProjectDir, '.git'), { recursive: true });
      writeFileSync(join(expectedProjectDir, '.git', 'HEAD'), 'ref: refs/heads/main\n');

      // 4. export-active WITHOUT includeWorkspace must NOT return workspaceSnapshot
      const expWithoutWs = await fetch(`${plugin.baseUrl}/_wisle/sessions/export-active`, {
        method: 'POST',
        headers,
        body: JSON.stringify({ sessionId }),
      });
      expect(expWithoutWs.status).toBe(200);
      const expWithoutWsBody = (await expWithoutWs.json()) as any;
      expect(expWithoutWsBody.workspaceSnapshot).toBeUndefined();

      // 5. export-active WITH includeWorkspace: true captures exact cloud changes and excludes .git/node_modules
      const expWithWs = await fetch(`${plugin.baseUrl}/_wisle/sessions/export-active`, {
        method: 'POST',
        headers,
        body: JSON.stringify({ sessionId, includeWorkspace: true, freezeOperationId: 'op_ws_back_1' }),
      });
      expect(expWithWs.status).toBe(200);
      const expWithWsBody = (await expWithWs.json()) as any;
      expect(expWithWsBody.frozen).toBe(true);
      expect(expWithWsBody.workspaceSnapshot).toBeDefined();
      expect(expWithWsBody.workspaceSnapshot.specVersion).toBe(1);
      expect(expWithWsBody.workspaceSnapshot.projectName).toBe('demo-app');
      expect(expWithWsBody.workspaceSnapshot.workspaceSlug).toBe(initialSnap.workspaceSlug);
      expect(expWithWsBody.workspaceSnapshot.fileCount).toBe(3);

      const exportedGzip = Buffer.from(expWithWsBody.workspaceSnapshot.archiveBase64, 'base64');
      expect(sha256Hex(exportedGzip)).toBe(expWithWsBody.workspaceSnapshot.archiveSha256);
      const exportedArchive = JSON.parse(gunzipSync(exportedGzip).toString('utf8')) as {
        entries: Array<{ relPath: string; contentBase64: string }>;
      };
      const exportedMap = new Map(
        exportedArchive.entries.map((e) => [e.relPath, Buffer.from(e.contentBase64, 'base64').toString('utf8')]),
      );
      expect(Array.from(exportedMap.keys())).toEqual(['package.json', 'src/extra.js', 'src/math.js']);
      expect(exportedMap.get('src/math.js')).toContain('export const mul');
      expect(exportedMap.get('src/extra.js')).toBe('export const answer = 42;\n');
      expect(exportedMap.has('README.md')).toBe(false);

      // 6. Security rejections: path traversal, excluded segment, tampered archiveSha256, tampered workspaceDigest, bad slug
      const traversalSnap = buildSnapshot([{ relPath: '../escape.txt', content: 'evil' }]);
      const travRes = await fetch(`${plugin.baseUrl}/_wisle/sessions/materialize`, {
        method: 'POST',
        headers,
        body: JSON.stringify({
          sessionId: 'ses_ws_trav',
          spaceId,
          title: 'Trav',
          staging: true,
          operationId: 'op_ws_trav',
          rootDigest: sha256Hex('trav'),
          events: [],
          attachments: [],
          blobs: {},
          workspaceSnapshot: traversalSnap,
        }),
      });
      expect(travRes.status).toBe(400);

      const excludedSegSnap = buildSnapshot([{ relPath: 'node_modules/evil/index.js', content: 'bad' }]);
      const exclRes = await fetch(`${plugin.baseUrl}/_wisle/sessions/materialize`, {
        method: 'POST',
        headers,
        body: JSON.stringify({
          sessionId: 'ses_ws_excl',
          spaceId,
          title: 'Excl',
          staging: true,
          operationId: 'op_ws_excl',
          rootDigest: sha256Hex('excl'),
          events: [],
          attachments: [],
          blobs: {},
          workspaceSnapshot: excludedSegSnap,
        }),
      });
      expect(exclRes.status).toBe(400);

      const tamperedArchiveSnap = { ...initialSnap, archiveSha256: '0'.repeat(64) };
      const tampArchRes = await fetch(`${plugin.baseUrl}/_wisle/sessions/materialize`, {
        method: 'POST',
        headers,
        body: JSON.stringify({
          sessionId: 'ses_ws_tamp1',
          spaceId,
          title: 'Tamp1',
          staging: true,
          operationId: 'op_ws_tamp1',
          rootDigest: sha256Hex('tamp1'),
          events: [],
          attachments: [],
          blobs: {},
          workspaceSnapshot: tamperedArchiveSnap,
        }),
      });
      expect(tampArchRes.status).toBe(422);

      const tamperedDigestSnap = { ...initialSnap, workspaceDigest: 'f'.repeat(64) };
      const tampDigRes = await fetch(`${plugin.baseUrl}/_wisle/sessions/materialize`, {
        method: 'POST',
        headers,
        body: JSON.stringify({
          sessionId: 'ses_ws_tamp2',
          spaceId,
          title: 'Tamp2',
          staging: true,
          operationId: 'op_ws_tamp2',
          rootDigest: sha256Hex('tamp2'),
          events: [],
          attachments: [],
          blobs: {},
          workspaceSnapshot: tamperedDigestSnap,
        }),
      });
      expect(tampDigRes.status).toBe(422);

      // 7. Discard cleans up staged workspace without touching live projects/
      const discardSlug = 'discard-proj-deadbeef';
      const discardSnap = buildSnapshot([{ relPath: 'a.txt', content: 'temp' }], {
        projectName: 'discard-proj',
        workspaceSlug: discardSlug,
      });
      const discMat = await fetch(`${plugin.baseUrl}/_wisle/sessions/materialize`, {
        method: 'POST',
        headers,
        body: JSON.stringify({
          sessionId: 'ses_ws_disc',
          spaceId,
          title: 'Discard',
          staging: true,
          operationId: 'op_ws_disc',
          rootDigest: sha256Hex('disc'),
          events: [],
          attachments: [],
          blobs: {},
          workspaceSnapshot: discardSnap,
        }),
      });
      expect(discMat.status).toBe(200);
      expect(existsSync(join(plugin.dshHome, '.wisle-staging', 'op_ws_disc', 'workspace', 'a.txt'))).toBe(true);

      const discRes = await fetch(`${plugin.baseUrl}/_wisle/sessions/discard`, {
        method: 'POST',
        headers,
        body: JSON.stringify({ operationId: 'op_ws_disc' }),
      });
      expect(discRes.status).toBe(200);
      expect(existsSync(join(plugin.dshHome, '.wisle-staging', 'op_ws_disc'))).toBe(false);
      expect(existsSync(join(plugin.dshHome, 'workspace', 'projects', discardSlug))).toBe(false);
    } finally {
      await plugin.close();
    }
  });

  it('wires capabilities.workspaceSync, switches/prepare workspaceSnapshot, and export-active includeWorkspace through real control plane + sandbox plugin', async () => {
    const jwtSecret = 'test-jwt-signing-secret-must-be-at-least-32-chars';
    const plugins = new Map<string, MountedPluginServer>();

    await withTempCloudServer(
      {
        config: { jwtSecret },
        customDrivers: {
          cloud_sandbox: {
            mode: 'cloud_sandbox',
            async start(req) {
              let srv = plugins.get(req.spaceId);
              if (!srv) {
                const token = deriveSandboxInternalToken({ jwtSecret }, req.spaceId);
                srv = await startRealSandboxPluginServer({
                  spaceId: req.spaceId,
                  internalToken: token,
                });
                plugins.set(req.spaceId, srv);
              }
              return {
                spaceId: req.spaceId,
                executionMode: 'cloud_sandbox',
                executionOwnerId: req.executionOwnerId,
                actorUserId: req.actorUserId,
                targetDeviceId: req.targetDeviceId ?? null,
                state: 'running',
                runnerId: `sbx_${req.spaceId}`,
                upstreamBaseUrl: srv.baseUrl,
                dshHomeDir: srv.dshHome,
                lastActiveAtMs: Date.now(),
              };
            },
            async stop(spaceId) {
              const srv = plugins.get(spaceId);
              if (srv) {
                await srv.close();
                plugins.delete(spaceId);
              }
              return {
                spaceId,
                executionMode: 'cloud_sandbox',
                executionOwnerId: '',
                actorUserId: '',
                targetDeviceId: null,
                state: 'stopped',
                runnerId: `sbx_${spaceId}`,
                lastActiveAtMs: Date.now(),
              };
            },
            async wake(spaceId, actorUserId) {
              const srv = plugins.get(spaceId);
              return {
                spaceId,
                executionMode: 'cloud_sandbox',
                executionOwnerId: actorUserId,
                actorUserId,
                targetDeviceId: null,
                state: srv ? 'running' : 'stopped',
                runnerId: `sbx_${spaceId}`,
                ...(srv ? { upstreamBaseUrl: srv.baseUrl, dshHomeDir: srv.dshHome } : {}),
                lastActiveAtMs: Date.now(),
              };
            },
            async closeAll() {
              for (const srv of plugins.values()) {
                await srv.close();
              }
              plugins.clear();
            },
          },
        },
      },
      async ({ server }) => {
        // 1. server-info advertises capabilities.workspaceSync === true
        const infoRes = await apiJson<any>(server.baseUrl, '/api/v1/server-info');
        expect(infoRes.status).toBe(200);
        expect(infoRes.json.data.capabilities.workspaceSync).toBe(true);

        // 2. Register user & get default space + start real sandbox runtime
        const reg = await apiJson<any>(server.baseUrl, '/api/v1/auth/register', {
          method: 'POST',
          body: { username: 'wsuser', email: 'wsuser@example.com', password: 'Password123!' },
        });
        expect(reg.status).toBe(201);
        const token = reg.json.data.accessToken as string;
        const spacesRes = await apiJson<any>(server.baseUrl, '/api/v1/spaces', { token });
        expect(spacesRes.status).toBe(200);
        const spaceId = spacesRes.json.data.items[0].id as string;
        const startRt = await apiJson<any>(
          server.baseUrl,
          `/api/v1/spaces/${spaceId}/runtime/start`,
          { method: 'POST', token, body: { mode: 'cloud_sandbox' } },
        );
        expect(startRt.status).toBe(200);

        // 3. Build canonical workspaceSnapshot + valid Portable Session Bundle v1
        const fileBuf = Buffer.from('export const version = 1;\n', 'utf8');
        const wsEntries = [
          {
            relPath: 'index.js',
            sha256: sha256Hex(fileBuf),
            bytes: fileBuf.byteLength,
            mode: 0o644,
            contentBase64: fileBuf.toString('base64'),
          },
        ];
        const wsDigest = sha256Hex(
          Buffer.from(
            JSON.stringify(
              wsEntries.map((e) => ({
                relPath: e.relPath,
                sha256: e.sha256,
                bytes: e.bytes,
                mode: e.mode,
              })),
            ),
            'utf8',
          ),
        );
        const wsGzip = gzipSync(Buffer.from(JSON.stringify({ entries: wsEntries }), 'utf8'));
        const workspaceSnapshot = {
          specVersion: 1 as const,
          projectName: 'ctrl-proj',
          workspaceSlug: 'ctrl-proj-12345678',
          excludedRules: ['.git', 'node_modules'],
          fileCount: 1,
          totalBytes: fileBuf.byteLength,
          workspaceDigest: wsDigest,
          codec: 'gzip' as const,
          archiveSha256: sha256Hex(wsGzip),
          archiveBase64: wsGzip.toString('base64'),
        };

        const evtLine = JSON.stringify({
          type: 'user/message',
          seq: 0,
          time: 1700000000000,
          surfaceOp: 'append',
          data: { text: 'move project to cloud' },
          ignorable: false,
        });
        const uncompressedEvt = Buffer.from(evtLine, 'utf8');
        const compressedEvt = gzipSync(uncompressedEvt);
        const manifest: BundleManifestV1 = {
          bundleVersion: '1.0',
          sessionId: 'lses_ctrl_1',
          spaceId,
          title: 'Ctrl Project Session',
          createdAtMs: 1700000000000,
          exportedAtMs: 1700000001000,
          sourceRuntime: {
            kind: 'desktop',
            os: 'win32',
            arch: 'x64',
            harnessFormatVersion: 4,
            clientVersion: '0.4.0',
          },
          workspaceRef: { mode: 'logical-folder', logicalRepoKey: 'folder:ctrl-proj', relativeSubdir: '.' },
          lineage: {
            origin: 'primary',
            parentSessionId: null,
            isSeeded: false,
            inheritedEventCount: 0,
            delegationDepth: 0,
            agentPreset: null,
          },
          eventsDigest: {
            codec: 'gzip',
            sha256Uncompressed: sha256Hex(uncompressedEvt),
            sha256Compressed: sha256Hex(compressedEvt),
            uncompressedBytes: uncompressedEvt.byteLength,
            compressedBytes: compressedEvt.byteLength,
            eventCount: 1,
            firstSeq: 0,
            lastSeq: 0,
          },
          attachments: [],
        };
        const bundleSha256 = computeBundleSha256(manifest);
        const rootDigest = sha256Hex('ctrl-root-digest-1');
        const opId = 'sw_ctrl_ws_1';

        // 4. Create -> Seal -> Prepare (with bundle + workspaceSnapshot) -> Commit
        const created = await apiJson<any>(server.baseUrl, `/api/v1/spaces/${spaceId}/switches`, {
          method: 'POST',
          token,
          body: {
            operationId: opId,
            resourceKind: 'session',
            resourceId: 'lses_ctrl_1',
            sourceHost: { kind: 'local', hostId: 'dev_1' },
            sourceEpoch: 1,
            targetHost: { kind: 'cloud-sandbox', spaceId },
          },
        });
        expect(created.status).toBe(201);
        const cloudSessionId = created.json.data.switch.preallocatedTargetIds.rawSessionId as string;

        const sealed = await apiJson<any>(
          server.baseUrl,
          `/api/v1/spaces/${spaceId}/switches/${opId}/seal`,
          {
            method: 'POST',
            token,
            body: { rootDigest, tailSeq: 0 },
          },
        );
        expect(sealed.status).toBe(200);

        const prepared = await apiJson<any>(
          server.baseUrl,
          `/api/v1/spaces/${spaceId}/switches/${opId}/prepare`,
          {
            method: 'POST',
            token,
            body: {
              materializeOnSandbox: true,
              staging: true,
              rootDigest,
              bundle: {
                bundleSha256,
                manifest,
                eventsGzipBase64: compressedEvt.toString('base64'),
                blobs: {},
              },
              workspaceSnapshot,
            },
          },
        );
        expect(prepared.status, JSON.stringify(prepared.json)).toBe(200);
        const receipt = prepared.json.data.switch.verifiedReceipt;
        expect(receipt.workspaceSynced).toBe(true);
        expect(receipt.workspaceDigest).toBe(wsDigest);
        expect(receipt.workspaceFileCount).toBe(1);

        const committed = await apiJson<any>(
          server.baseUrl,
          `/api/v1/spaces/${spaceId}/switches/${opId}/commit`,
          { method: 'POST', token },
        );
        expect(committed.status).toBe(200);
        expect(committed.json.data.activation.status).toBe('activated');
        const sessions = await apiJson(server.baseUrl, `/api/v1/spaces/${spaceId}/sessions`, { token });
        expect(sessions.json.data.items).toContainEqual(expect.objectContaining({
          sessionId: cloudSessionId, workspaceId: 'native-project-1',
        }));

        // 5. Edit file inside real sandbox cwd & export-active with includeWorkspace: true
        const sandboxCwd = receipt.cwd as string;
        expect(readFileSync(join(sandboxCwd, 'index.js'), 'utf8')).toBe('export const version = 1;\n');
        writeFileSync(join(sandboxCwd, 'index.js'), 'export const version = 2;\n', 'utf8');

        const exported = await apiJson<any>(
          server.baseUrl,
          `/api/v1/spaces/${spaceId}/sessions/${cloudSessionId}/export-active`,
          {
            method: 'POST',
            token,
            body: { freezeOperationId: 'sw_ctrl_ws_back_1', includeWorkspace: true },
          },
        );
        expect(exported.status).toBe(200);
        const expData = exported.json.data;
        // Original Portable Session Bundle SHA-256 remains intact
        expect(expData.bundleSha256).toBe(computeBundleSha256(expData.manifest));
        // Top-level workspaceSnapshot carries the cloud code edit
        expect(expData.workspaceSnapshot).toBeDefined();
        expect(expData.workspaceSnapshot.workspaceSlug).toBe('ctrl-proj-12345678');
        const outGzip = Buffer.from(expData.workspaceSnapshot.archiveBase64, 'base64');
        const outArchive = JSON.parse(gunzipSync(outGzip).toString('utf8')) as {
          entries: Array<{ relPath: string; contentBase64: string }>;
        };
        expect(outArchive.entries.length).toBe(1);
        expect(Buffer.from(outArchive.entries[0]!.contentBase64, 'base64').toString('utf8')).toBe(
          'export const version = 2;\n',
        );

        // 6. Regression for #49: aborting a cloud-to-local switch keyed by logical resourceId
        //    without passing unfreezeSessionId must release the sandbox freeze lock so retry succeeds.
        const backOpConflict = 'sw_ctrl_ws_back_1';
        const createBack = await apiJson<any>(server.baseUrl, `/api/v1/spaces/${spaceId}/switches`, {
          method: 'POST',
          token,
          body: {
            operationId: backOpConflict,
            resourceKind: 'session',
            resourceId: 'lses_ctrl_1',
            sourceHost: { kind: 'cloud-sandbox', spaceId },
            targetHost: { kind: 'local', hostId: 'dev_1' },
          },
        });
        expect(createBack.status).toBe(201);
        const abortBack = await apiJson<any>(
          server.baseUrl,
          `/api/v1/spaces/${spaceId}/switches/${backOpConflict}/abort`,
          {
            method: 'POST',
            token,
            body: { reason: 'WORKSPACE_LOCAL_CONFLICT', errorCode: 'WORKSPACE_LOCAL_CONFLICT' },
          },
        );
        expect(abortBack.status).toBe(200);

        const retryExport = await apiJson<any>(
          server.baseUrl,
          `/api/v1/spaces/${spaceId}/sessions/${cloudSessionId}/export-active`,
          {
            method: 'POST',
            token,
            body: { freezeOperationId: 'sw_ctrl_ws_back_2_retry', includeWorkspace: true },
          },
        );
        expect(retryExport.status, JSON.stringify(retryExport.json)).toBe(200);
        expect(retryExport.json.data.frozen).toBe(true);
        expect(retryExport.json.data.freezeOperationId).toBe('sw_ctrl_ws_back_2_retry');
      },
    );
  });

  it('BUG-007: excludes the .env secret family (but allows .env.example/.sample/.template/.dist) on pack, stage-reject, and never exports a sandbox .env', async () => {
    const pluginMod = await import(PLUGIN_URL);
    for (const secret of ['.env', '.env.local', '.env.production', '.env.development.local']) {
      expect(pluginMod.isSecretEnvFileName(secret), secret).toBe(true);
    }
    for (const safe of ['.env.example', '.env.sample', '.env.template', '.env.dist', 'env.txt', '.envrc', 'dotenv']) {
      expect(pluginMod.isSecretEnvFileName(safe), safe).toBe(false);
    }
    expect(pluginMod.DEFAULT_WORKSPACE_EXCLUDED_RULES).toContain('.env');

    const spaceId = 'spc_env_excl_1';
    const internalToken = 'tok_env_excl_secret_001';
    const plugin = await startRealSandboxPluginServer({ spaceId, internalToken });
    const headers = {
      'content-type': 'application/json',
      [SANDBOX_INTERNAL_TOKEN_HEADER]: internalToken,
      [SANDBOX_SPACE_ID_HEADER]: spaceId,
    };
    const buildSnapshot = (files: Array<{ relPath: string; content: string }>, slug: string) => {
      const entries = files
        .map((f) => {
          const buf = Buffer.from(f.content, 'utf8');
          return {
            relPath: f.relPath,
            sha256: sha256Hex(buf),
            bytes: buf.byteLength,
            mode: 0o644,
            contentBase64: buf.toString('base64'),
          };
        })
        .sort((a, b) => (a.relPath < b.relPath ? -1 : a.relPath > b.relPath ? 1 : 0));
      const workspaceDigest = sha256Hex(
        Buffer.from(
          JSON.stringify(entries.map((e) => ({ relPath: e.relPath, sha256: e.sha256, bytes: e.bytes, mode: e.mode }))),
          'utf8',
        ),
      );
      const gz = gzipSync(Buffer.from(JSON.stringify({ entries }), 'utf8'));
      return {
        specVersion: 1 as const,
        projectName: 'env-proj',
        workspaceSlug: slug,
        excludedRules: ['.git', 'node_modules', '.env', '.env.*'],
        fileCount: entries.length,
        totalBytes: entries.reduce((s, e) => s + e.bytes, 0),
        workspaceDigest,
        codec: 'gzip' as const,
        archiveSha256: sha256Hex(gz),
        archiveBase64: gz.toString('base64'),
      };
    };
    const stage = async (opId: string, snap: ReturnType<typeof buildSnapshot>) =>
      fetch(`${plugin.baseUrl}/_wisle/sessions/materialize`, {
        method: 'POST',
        headers,
        body: JSON.stringify({
          sessionId: `ses_${opId}`,
          spaceId,
          title: 'Env',
          staging: true,
          operationId: opId,
          targetInstanceId: `sbx_${spaceId}`,
          rootDigest: sha256Hex(opId),
          events: [],
          attachments: [],
          blobs: {},
          workspaceSnapshot: snap,
        }),
      });

    try {
      // 1. Snapshots carrying any secret .env file are rejected fail-closed (400) at every depth.
      for (const [i, relPath] of ['.env', '.env.local', '.env.production', 'apps/web/.env'].entries()) {
        const res = await stage(`op_env_rej_${i}`, buildSnapshot([{ relPath: 'a.txt', content: 'ok' }, { relPath, content: 'SECRET=1' }], 'env-rej-12345678'));
        expect(res.status, relPath).toBe(400);
      }
      // 2. Template files are allowed.
      const okSnap = buildSnapshot(
        [
          { relPath: '.env.example', content: 'SECRET=\n' },
          { relPath: 'src/a.js', content: 'export {};\n' },
        ],
        'env-ok-12345678',
      );
      const okRes = await stage('op_env_ok', okSnap);
      expect(okRes.status).toBe(200);
      const activate = await fetch(`${plugin.baseUrl}/_wisle/sessions/activate`, {
        method: 'POST',
        headers,
        body: JSON.stringify({
          operationId: 'op_env_ok',
          rootDigest: sha256Hex('op_env_ok'),
          leaseEpoch: 1,
          targetInstanceId: `sbx_${spaceId}`,
        }),
      });
      expect(activate.status).toBe(200);
      const projectDir = join(plugin.dshHome, 'workspace', 'projects', 'env-ok-12345678');
      expect(existsSync(join(projectDir, '.env.example'))).toBe(true);
      expect([...plugin.projects.values()].map(project => project.sessionIds)).toEqual([['ses_op_env_ok']]);

      // 3. A secret .env created inside the sandbox (e.g. by the cloud agent) is never exported back or deleted by sync.
      writeFileSync(join(projectDir, '.env'), 'CLOUD_SECRET=1\n');
      writeFileSync(join(projectDir, '.env.local'), 'CLOUD_SECRET=2\n');
      const exp = await fetch(`${plugin.baseUrl}/_wisle/sessions/export-active`, {
        method: 'POST',
        headers,
        body: JSON.stringify({ sessionId: 'ses_op_env_ok', includeWorkspace: true }),
      });
      expect(exp.status).toBe(200);
      const expBody = (await exp.json()) as any;
      const archive = JSON.parse(gunzipSync(Buffer.from(expBody.workspaceSnapshot.archiveBase64, 'base64')).toString('utf8')) as {
        entries: Array<{ relPath: string }>;
      };
      expect(archive.entries.map((e) => e.relPath)).toEqual(['.env.example', 'src/a.js']);
      expect(existsSync(join(projectDir, '.env'))).toBe(true);
    } finally {
      await plugin.close();
    }
  });

  it('BUG-011: strict base64 validation is linear-time (large files > ~3 MiB sync fine; oversize is 413 WORKSPACE_SYNC_TOO_LARGE, not a regex stack overflow 400)', async () => {
    const { isStrictBase64 } = await import('../src/shared/base64.js');
    expect(isStrictBase64('')).toBe(false);
    expect(isStrictBase64('QUJD')).toBe(true);
    expect(isStrictBase64('QUI=')).toBe(true);
    expect(isStrictBase64('QQ==')).toBe(true);
    expect(isStrictBase64('QQ=')).toBe(false);
    expect(isStrictBase64('Q===')).toBe(false);
    expect(isStrictBase64('QU=B')).toBe(false);
    expect(isStrictBase64('QU Q')).toBe(false);
    expect(isStrictBase64('QUJD'.repeat(20_000_000))).toBe(true); // 80M chars, no stack overflow

    const spaceId = 'spc_b64_big_1';
    const internalToken = 'tok_b64_big_secret_001';
    const plugin = await startRealSandboxPluginServer({ spaceId, internalToken });
    const headers = {
      'content-type': 'application/json',
      [SANDBOX_INTERNAL_TOKEN_HEADER]: internalToken,
      [SANDBOX_SPACE_ID_HEADER]: spaceId,
    };
    const buildSnapshot = (content: Buffer, slug: string, claimedBytes?: number) => {
      const entry = {
        relPath: 'big.bin',
        sha256: sha256Hex(content),
        bytes: claimedBytes ?? content.byteLength,
        mode: 0o644,
        contentBase64: content.toString('base64'),
      };
      const workspaceDigest = sha256Hex(
        Buffer.from(JSON.stringify([{ relPath: entry.relPath, sha256: entry.sha256, bytes: entry.bytes, mode: entry.mode }]), 'utf8'),
      );
      const gz = gzipSync(Buffer.from(JSON.stringify({ entries: [entry] }), 'utf8'));
      return {
        specVersion: 1 as const,
        projectName: 'big',
        workspaceSlug: slug,
        excludedRules: ['.git'],
        fileCount: 1,
        totalBytes: entry.bytes,
        workspaceDigest,
        codec: 'gzip' as const,
        archiveSha256: sha256Hex(gz),
        archiveBase64: gz.toString('base64'),
      };
    };
    const stage = (opId: string, snap: ReturnType<typeof buildSnapshot>) =>
      fetch(`${plugin.baseUrl}/_wisle/sessions/materialize`, {
        method: 'POST',
        headers,
        body: JSON.stringify({
          sessionId: `ses_${opId}`,
          spaceId,
          title: 'Big',
          staging: true,
          operationId: opId,
          targetInstanceId: `sbx_${spaceId}`,
          rootDigest: sha256Hex(opId),
          events: [],
          attachments: [],
          blobs: {},
          workspaceSnapshot: snap,
        }),
      });
    try {
      // 6 MiB incompressible file => archiveBase64 ~8.4M chars and contentBase64 ~8.4M chars (both above the old ~4.2M regex limit).
      const six = randomBytes(6 * 1024 * 1024);
      const ok = await stage('op_b64_6mib', buildSnapshot(six, 'big-ok-12345678'));
      expect(ok.status, await ok.clone().text()).toBe(200);
      expect(((await ok.json()) as any).workspaceFileCount).toBe(1);

      // Oversize single file (9 MiB > 8 MiB limit) is a deterministic 413 with the dedicated code.
      const nine = randomBytes(9 * 1024 * 1024);
      const tooBig = await stage('op_b64_9mib', buildSnapshot(nine, 'big-bad-12345678'));
      expect(tooBig.status).toBe(413);
      expect(((await tooBig.json()) as any).code).toBe('WORKSPACE_SYNC_TOO_LARGE');
    } finally {
      await plugin.close();
    }
  }, 60_000);
});
