import { createHash } from 'node:crypto';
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
import { describe, expect, it } from 'vitest';
import { createConfig } from '../src/config.js';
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
  close: () => Promise<void>;
}

async function startRealSandboxPluginServer(options: {
  spaceId: string;
  internalToken?: string;
  allowInsecure?: boolean;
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

  const services = new Map<string, unknown>([
    ['tools', { visible: () => new Map<string, unknown>() }],
    ['credentials', {}],
    ['sessionController', {}],
    ['workspaceController', {}],
    ['credentialsController', {}],
    ['typertGateway', {}],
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
    observedSessionIds,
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
        revokeToken() {},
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
});
