import { createHash } from 'node:crypto';
import http from 'node:http';
import { mkdtempSync } from 'node:fs';
import { rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { gunzipSync, gzipSync } from 'node:zlib';
import Database from 'better-sqlite3';
import { describe, expect, it } from 'vitest';
import WebSocket from 'ws';
import {
  createSqliteDatabase,
  PG_CORE_DDL_STATEMENTS,
  pgSchema,
} from '../src/db/index.js';
import { computeBundleSha256, type BundleManifestV1 } from '../src/modules/runtime/bundle-service.js';
import type { SandboxDriver, SandboxInstanceDescriptor } from '../src/modules/runtime/sandbox-driver.js';
import {
  activateStagedSessionInSandbox,
  deriveSandboxInternalToken,
  materializeSessionIntoUpstream,
  SANDBOX_INTERNAL_TOKEN_HEADER,
  SANDBOX_SPACE_ID_HEADER,
} from '../src/modules/runtime/session-materializer.js';
import { apiJson, waitForWsOpen, withTempCloudServer } from './helpers.js';

function sha256Hex(buf: Buffer | string): string {
  return createHash('sha256').update(buf).digest('hex');
}

function buildSignedBundle(params: {
  spaceId: string;
  sessionId?: string;
  title?: string;
  events: Array<{
    seq: number;
    type: string;
    time: number;
    data: unknown;
    surfaceOp?: unknown;
    ignorable?: boolean;
  }>;
  attachmentBytes?: Buffer;
}): {
  bundleSha256: string;
  manifest: BundleManifestV1;
  eventsGzipBase64: string;
  blobs: Record<string, string>;
  attachmentSha?: string;
} {
  const ndjson = params.events.map((e) => JSON.stringify(e)).join('\n');
  const uncompressed = Buffer.from(ndjson, 'utf8');
  const compressed = gzipSync(uncompressed);
  const blobs: Record<string, string> = {};
  const attachments: BundleManifestV1['attachments'] = [];
  let attachmentSha: string | undefined;

  if (params.attachmentBytes) {
    attachmentSha = sha256Hex(params.attachmentBytes);
    blobs[attachmentSha] = params.attachmentBytes.toString('base64');
    attachments.push({
      attachmentId: `sha256:${attachmentSha}`,
      sha256: attachmentSha,
      kind: 'image',
      mediaType: 'image/png',
      bytes: params.attachmentBytes.byteLength,
      originalName: 'cloud-shot.png',
      storageMode: 'bundled',
    });
  }

  const now = Date.now();
  const manifest: BundleManifestV1 = {
    bundleVersion: '1.0',
    sessionId: params.sessionId ?? 'local_src_ses_1',
    spaceId: params.spaceId,
    title: params.title ?? 'Switch Test Session',
    createdAtMs: now - 5000,
    exportedAtMs: now,
    sourceRuntime: {
      kind: 'desktop',
      os: process.platform,
      arch: process.arch,
      harnessFormatVersion: 4,
      clientVersion: '0.4.0',
    },
    workspaceRef: { mode: 'no-directory' },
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
      sha256Uncompressed: sha256Hex(uncompressed),
      sha256Compressed: sha256Hex(compressed),
      uncompressedBytes: uncompressed.byteLength,
      compressedBytes: compressed.byteLength,
      eventCount: params.events.length,
      firstSeq: params.events.length > 0 ? params.events[0]!.seq : null,
      lastSeq: params.events.length > 0 ? params.events[params.events.length - 1]!.seq : null,
    },
    attachments,
  };

  return {
    bundleSha256: computeBundleSha256(manifest),
    manifest,
    eventsGzipBase64: compressed.toString('base64'),
    blobs,
    attachmentSha,
  };
}

interface MockActiveSession {
  sessionId: string;
  title: string;
  cwd: string;
  createdAtMs: number;
  updatedAtMs: number;
  events: Array<{ seq: number; type: string; time: number; data: unknown; surfaceOp?: unknown }>;
  attachments: Array<{
    attachmentId: string;
    sha256: string;
    kind: 'image' | 'file';
    mediaType: string;
    bytes: number;
    originalName?: string;
  }>;
  blobs: Record<string, string>;
}

interface MockSandboxHarness {
  port: number;
  baseUrl: string;
  driver: SandboxDriver;
  materializeCalls: Array<{
    headers: http.IncomingHttpHeaders;
    body: Record<string, unknown>;
  }>;
  activateCalls: Array<{
    headers: http.IncomingHttpHeaders;
    body: Record<string, unknown>;
  }>;
  discardCalls: Array<{
    headers: http.IncomingHttpHeaders;
    body: Record<string, unknown>;
  }>;
  exportActiveCalls: Array<{
    headers: http.IncomingHttpHeaders;
    body: Record<string, unknown>;
  }>;
  stagedByOp: Map<string, Record<string, unknown>>;
  activeSessions: Map<string, MockActiveSession>;
  /** Inject a fake upstream session/list leak to verify proxy filters hidden staging IDs too. */
  leakSessionIdsInUpstreamList: Set<string>;
  close(): Promise<void>;
}

async function createMockSandboxHarness(jwtSecret: string): Promise<MockSandboxHarness> {
  const materializeCalls: MockSandboxHarness['materializeCalls'] = [];
  const activateCalls: MockSandboxHarness['activateCalls'] = [];
  const discardCalls: MockSandboxHarness['discardCalls'] = [];
  const exportActiveCalls: MockSandboxHarness['exportActiveCalls'] = [];
  const stagedByOp = new Map<string, Record<string, unknown>>();
  const activeSessions = new Map<string, MockActiveSession>();
  const leakSessionIdsInUpstreamList = new Set<string>();

  const checkInternalAuth = (req: http.IncomingMessage, res: http.ServerResponse): boolean => {
    const spaceId = String(req.headers[SANDBOX_SPACE_ID_HEADER] || '').trim();
    const token = String(req.headers[SANDBOX_INTERNAL_TOKEN_HEADER] || '').trim();
    const expected = spaceId ? deriveSandboxInternalToken({ jwtSecret }, spaceId) : '';
    if (!spaceId || !token || token !== expected) {
      res.writeHead(401, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ ok: false, code: 'INTERNAL_AUTH_REQUIRED', error: 'Unauthorized internal request' }));
      return false;
    }
    return true;
  };

  const server = http.createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on('data', (c) => chunks.push(Buffer.isBuffer(c) ? c : Buffer.from(c)));
    req.on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8').trim();
      let body: Record<string, unknown> = {};
      if (raw) {
        try {
          body = JSON.parse(raw) as Record<string, unknown>;
        } catch {
          body = {};
        }
      }
      const urlPath = (req.url || '/').split('?')[0] ?? '/';

      if (urlPath === '/_wisle/sessions/materialize') {
        if (!checkInternalAuth(req, res)) return;
        materializeCalls.push({ headers: req.headers, body });
        const sessionId = String(body.sessionId || '');
        const operationId = typeof body.operationId === 'string' ? body.operationId : undefined;
        const rootDigest = typeof body.rootDigest === 'string' ? body.rootDigest : undefined;
        const targetInstanceId =
          typeof body.targetInstanceId === 'string' ? body.targetInstanceId : 'sbx_mock_1';
        const targetMode =
          typeof body.targetMode === 'string' ? body.targetMode : 'cloud-sandbox';
        const cwd =
          typeof body.cwd === 'string' && body.cwd.trim()
            ? body.cwd.trim()
            : '/home/wisle/.dsh/workspace';
        const staged = body.staging === true;

        const record = {
          sessionId,
          title: String(body.title || 'Migrated'),
          cwd,
          createdAtMs: Number(body.createdAtMs || Date.now()),
          updatedAtMs: Number(body.updatedAtMs || Date.now()),
          events: Array.isArray(body.events) ? body.events : [],
          attachments: Array.isArray(body.attachments) ? body.attachments : [],
          blobs: (body.blobs && typeof body.blobs === 'object' ? body.blobs : {}) as Record<string, string>,
          rootDigest,
          operationId,
          targetInstanceId,
        };
        if (staged && operationId) {
          stagedByOp.set(operationId, record);
        } else {
          activeSessions.set(sessionId, {
            sessionId: record.sessionId,
            title: record.title,
            cwd: record.cwd,
            createdAtMs: record.createdAtMs,
            updatedAtMs: record.updatedAtMs,
            events: record.events as MockActiveSession['events'],
            attachments: record.attachments as MockActiveSession['attachments'],
            blobs: record.blobs,
          });
        }

        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(
          JSON.stringify({
            ok: true,
            verified: true,
            ...(operationId ? { operationId } : {}),
            rawSessionId: sessionId,
            sessionId,
            ...(rootDigest ? { rootDigest } : {}),
            targetMode,
            targetInstanceId,
            cwd,
            eventCount: record.events.length,
            attachmentCount: record.attachments.length,
            staged,
          }),
        );
        return;
      }

      if (urlPath === '/_wisle/sessions/activate') {
        if (!checkInternalAuth(req, res)) return;
        activateCalls.push({ headers: req.headers, body });
        const operationId = String(body.operationId || '');
        const staged = stagedByOp.get(operationId);
        if (!staged) {
          res.writeHead(404, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ ok: false, error: 'Staged operation not found' }));
          return;
        }
        const sessionId = String(staged.sessionId);
        activeSessions.set(sessionId, {
          sessionId,
          title: String(staged.title),
          cwd: String(staged.cwd),
          createdAtMs: Number(staged.createdAtMs),
          updatedAtMs: Number(staged.updatedAtMs),
          events: staged.events as MockActiveSession['events'],
          attachments: staged.attachments as MockActiveSession['attachments'],
          blobs: staged.blobs as Record<string, string>,
        });
        stagedByOp.delete(operationId);
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(
          JSON.stringify({
            ok: true,
            verified: true,
            activated: true,
            operationId,
            rawSessionId: sessionId,
            sessionId,
            cwd: staged.cwd,
            leaseEpoch: Number(body.leaseEpoch || 2),
            rootDigest: String(body.rootDigest || staged.rootDigest || ''),
          }),
        );
        return;
      }

      if (urlPath === '/_wisle/sessions/discard') {
        if (!checkInternalAuth(req, res)) return;
        discardCalls.push({ headers: req.headers, body });
        const operationId = String(body.operationId || '');
        stagedByOp.delete(operationId);
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(
          JSON.stringify({
            ok: true,
            discarded: true,
            operationId,
            unfrozen: Boolean(body.unfreezeSessionId),
          }),
        );
        return;
      }

      if (urlPath === '/_wisle/sessions/export-active') {
        if (!checkInternalAuth(req, res)) return;
        exportActiveCalls.push({ headers: req.headers, body });
        const sessionId = String(body.sessionId || '');
        const found = activeSessions.get(sessionId);
        if (!found) {
          res.writeHead(404, { 'content-type': 'application/json' });
          res.end(
            JSON.stringify({
              ok: false,
              code: 'SESSION_NOT_FOUND',
              error: `Session ${sessionId} not found`,
            }),
          );
          return;
        }
        const upToSeq = typeof body.upToSeq === 'number' ? body.upToSeq : undefined;
        const events =
          upToSeq !== undefined ? found.events.filter((e) => e.seq <= upToSeq) : found.events;
        const tailSeq = events.length > 0 ? events[events.length - 1]!.seq : null;
        const rootDigest = sha256Hex(
          JSON.stringify({ sessionId, tailSeq, events, attachments: found.attachments }),
        );
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(
          JSON.stringify({
            ok: true,
            sessionId,
            rawSessionId: sessionId,
            cwd: found.cwd,
            title: found.title,
            createdAtMs: found.createdAtMs,
            updatedAtMs: found.updatedAtMs,
            lineage: {
              origin: 'primary',
              parentSessionId: null,
              isSeeded: false,
              inheritedEventCount: 0,
              delegationDepth: 0,
              agentPreset: null,
            },
            tailSeq,
            eventCount: events.length,
            attachmentCount: found.attachments.length,
            rootDigest,
            frozen: Boolean(body.freezeOperationId),
            freezeOperationId: body.freezeOperationId ?? null,
            events,
            attachments: found.attachments,
            blobs: found.blobs,
          }),
        );
        return;
      }

      if (urlPath === '/api/session/list') {
        const items = [
          ...Array.from(activeSessions.values()).map((s) => ({
            sessionId: s.sessionId,
            updatedAt: s.updatedAtMs,
            running: false,
            blank: false,
            projections: {
              kind: 'sequenced',
              asOfSeq: s.events.length,
              values: { title: s.title, sessionListMetadata: { blank: false } },
            },
          })),
          ...Array.from(leakSessionIdsInUpstreamList).map((sid) => ({
            sessionId: sid,
            updatedAt: Date.now(),
            running: false,
            blank: false,
            projections: {
              kind: 'sequenced',
              asOfSeq: 1,
              values: { title: 'LEAKED STAGING', sessionListMetadata: { blank: false } },
            },
          })),
        ];
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(
          JSON.stringify({
            type: 'server-response',
            rpcId: body.rpcId || 'rpc_list',
            result: { ok: true, value: { items } },
          }),
        );
        return;
      }

      if (urlPath === '/api/session/search') {
        const items = [
          ...Array.from(activeSessions.values()).map((s) => ({
            sessionId: s.sessionId,
            snippet: s.title,
          })),
          ...Array.from(leakSessionIdsInUpstreamList).map((sid) => ({
            sessionId: sid,
            snippet: 'LEAKED STAGING',
          })),
        ];
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(
          JSON.stringify({
            type: 'server-response',
            rpcId: body.rpcId || 'rpc_search',
            result: { ok: true, value: { items, hasMore: false } },
          }),
        );
        return;
      }

      if (urlPath === '/api/session/projections') {
        const payload = (body.payload as Record<string, unknown> | undefined) ?? {};
        const sid = String(payload.sessionId || '');
        const found = activeSessions.get(sid);
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(
          JSON.stringify({
            type: 'server-response',
            rpcId: body.rpcId || 'rpc_proj',
            result: {
              ok: true,
              value: found
                ? {
                    kind: 'sequenced',
                    asOfSeq: found.events.length,
                    values: { title: found.title, sessionListMetadata: { blank: false } },
                  }
                : null,
            },
          }),
        );
        return;
      }

      if (urlPath === '/api/session/events') {
        const payload = (body.payload as Record<string, unknown> | undefined) ?? {};
        const sid = String(payload.sessionId || '');
        const found = activeSessions.get(sid);
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(
          JSON.stringify({
            type: 'server-response',
            rpcId: body.rpcId || 'rpc_ev',
            result: found
              ? { ok: true, value: { sessionId: sid, cwd: found.cwd, items: found.events } }
              : { ok: false, error: { code: 'session/not-found', message: 'not found', data: {} } },
          }),
        );
        return;
      }

      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ ok: true }));
    });
  });

  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const addr = server.address();
  const port = typeof addr === 'object' && addr ? addr.port : 0;
  const baseUrl = `http://127.0.0.1:${port}`;

  const driver: SandboxDriver = {
    mode: 'self_hosted_process',
    async start(input): Promise<SandboxInstanceDescriptor> {
      return {
        runnerId: 'sbx_mock_1',
        spaceId: input.spaceId,
        executionMode: 'self_hosted_process',
        executionOwnerId: input.executionOwnerId,
        actorUserId: input.actorUserId,
        state: 'running',
        targetDeviceId: null,
        port,
        upstreamBaseUrl: baseUrl,
        lastActiveAtMs: Date.now(),
      };
    },
    async stop(spaceId): Promise<SandboxInstanceDescriptor> {
      return {
        runnerId: 'sbx_mock_1',
        spaceId,
        executionMode: 'self_hosted_process',
        executionOwnerId: '',
        actorUserId: '',
        state: 'stopped',
        targetDeviceId: null,
        lastActiveAtMs: Date.now(),
      };
    },
    async wake(spaceId, actorUserId): Promise<SandboxInstanceDescriptor> {
      return {
        runnerId: 'sbx_mock_1',
        spaceId,
        executionMode: 'self_hosted_process',
        executionOwnerId: actorUserId,
        actorUserId,
        state: 'running',
        targetDeviceId: null,
        port,
        upstreamBaseUrl: baseUrl,
        lastActiveAtMs: Date.now(),
      };
    },
  };

  return {
    port,
    baseUrl,
    driver,
    materializeCalls,
    activateCalls,
    discardCalls,
    exportActiveCalls,
    stagedByOp,
    activeSessions,
    leakSessionIdsInUpstreamList,
    async close() {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    },
  };
}

describe('Execution Switch Wave 1A Control Plane & Strict Verification E2E', () => {
  const TEST_JWT_SECRET = 'test-jwt-signing-secret-must-be-at-least-32-chars';

  it('runs REQUESTED -> SEALED -> PREPARED -> COMMITTED with single-tx CAS, hides staging everywhere, activates sandbox, and rejects post-commit abort', async () => {
    const sandbox = await createMockSandboxHarness(TEST_JWT_SECRET);
    try {
      await withTempCloudServer(
        {
          config: { subscriptionEnforce: false, jwtSecret: TEST_JWT_SECRET },
          customDrivers: { self_hosted_process: sandbox.driver },
        },
        async ({ server }) => {
          const reg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
            method: 'POST',
            body: { username: 'swowner', email: 'swowner@example.com', password: 'password123' },
          });
          expect(reg.status).toBe(201);
          const token = reg.json.data.accessToken as string;
          const spacesRes = await apiJson(server.baseUrl, '/api/v1/spaces', { token });
          const spaceId = spacesRes.json.data.items[0].id as string;

          // Start runtime so upstream sandbox is online
          const rtStart = await apiJson(server.baseUrl, `/api/v1/spaces/${spaceId}/runtime/start`, {
            method: 'POST',
            token,
            body: {},
          });
          expect(rtStart.status).toBe(200);

          // 1. Create switch (REQUESTED) & verify idempotent replay + 409 digest mismatch
          const operationId = 'sw_wave1a_op_001';
          const createBody = {
            operationId,
            resourceKind: 'session',
            resourceId: 'lses_local_01',
            sourceHost: { kind: 'local', hostId: 'dev_desktop_1', instanceId: 'inst_local_1' },
            sourceEpoch: 1,
            targetHost: { kind: 'cloud-sandbox', spaceId, instanceId: 'sbx_mock_1' },
          };
          const created = await apiJson(server.baseUrl, `/api/v1/spaces/${spaceId}/switches`, {
            method: 'POST',
            token,
            body: createBody,
          });
          expect(created.status).toBe(201);
          expect(created.json.data.replayed).toBe(false);
          expect(created.json.data.switch.state).toBe('REQUESTED');
          const preallocatedRawId = created.json.data.switch.preallocatedTargetIds
            .rawSessionId as string;
          expect(preallocatedRawId).toMatch(/^ses_/);

          // Idempotent replay returns exact same record + preallocatedTargetIds
          const replayed = await apiJson(server.baseUrl, `/api/v1/spaces/${spaceId}/switches`, {
            method: 'POST',
            token,
            body: createBody,
          });
          expect(replayed.status).toBe(200);
          expect(replayed.json.data.replayed).toBe(true);
          expect(replayed.json.data.switch.preallocatedTargetIds.rawSessionId).toBe(
            preallocatedRawId,
          );

          // Different payload with same operationId -> 409 IDEMPOTENCY_DIGEST_MISMATCH
          const mismatch = await apiJson(server.baseUrl, `/api/v1/spaces/${spaceId}/switches`, {
            method: 'POST',
            token,
            body: {
              ...createBody,
              targetHost: { kind: 'cloud-sandbox', spaceId, instanceId: 'sbx_other_instance' },
            },
          });
          expect(mismatch.status).toBe(409);
          expect(mismatch.json.error.code).toBe('IDEMPOTENCY_DIGEST_MISMATCH');

          // 2. Seal with immutable rootDigest; detect drift on second seal with mismatched digest
          const bundle = buildSignedBundle({
            spaceId,
            sessionId: 'lses_local_01',
            title: '秘密切换会话',
            events: [
              { seq: 0, type: 'session/title', time: 1700000001000, data: { title: '秘密切换会话' } },
              {
                seq: 1,
                type: 'user/message',
                time: 1700000002000,
                surfaceOp: { kind: 'append' },
                data: { text: '来自本机的消息' },
              },
            ],
            attachmentBytes: Buffer.from('local-attachment-bytes'),
          });
          const rootDigest = bundle.bundleSha256;

          const sealed = await apiJson(
            server.baseUrl,
            `/api/v1/spaces/${spaceId}/switches/${operationId}/seal`,
            {
              method: 'POST',
              token,
              body: {
                rootDigest,
                tailSeq: 1,
                rootManifest: {
                  specVersion: 1,
                  operationId,
                  sourceEpoch: 1,
                  parentRootDigest: null,
                  watermarks: { tailSeq: 1 },
                  sessions: [{ logicalSessionId: 'lses_local_01', tailSeq: 1 }],
                },
                watermarks: { tailSeq: 1 },
              },
            },
          );
          expect(sealed.status).toBe(200);
          expect(sealed.json.data.switch.state).toBe('SEALED');
          expect(sealed.json.data.switch.rootDigest).toBe(rootDigest);
          expect(sealed.json.data.switch.watermarks).toMatchObject({
            tailSeq: 1,
            rootManifest: { specVersion: 1, operationId },
          });

          const sealDrift = await apiJson(
            server.baseUrl,
            `/api/v1/spaces/${spaceId}/switches/${operationId}/seal`,
            {
              method: 'POST',
              token,
              body: { rootDigest: '0'.repeat(64) },
            },
          );
          expect(sealDrift.status).toBe(409);
          expect(sealDrift.json.error.code).toBe('IDEMPOTENCY_DIGEST_MISMATCH');

          // 3. Reject prepare when verifiedReceipt is missing verified:true or required fields
          const badPrepare = await apiJson(
            server.baseUrl,
            `/api/v1/spaces/${spaceId}/switches/${operationId}/prepare`,
            {
              method: 'POST',
              token,
              body: {
                verifiedReceipt: {
                  ok: true,
                  verified: false,
                  operationId,
                  rawSessionId: preallocatedRawId,
                  rootDigest,
                  targetMode: 'cloud-sandbox',
                  targetInstanceId: 'sbx_mock_1',
                  cwd: '/home/wisle/.dsh/workspace',
                },
              },
            },
          );
          expect(badPrepare.status).toBe(422);
          expect(badPrepare.json.error.code).toBe('VERIFICATION_FAILED');

          // 4. Prepare via direct sandbox staging materialization (auto-enabled when bundle is provided without materializeOnSandbox!)
          const prepared = await apiJson(
            server.baseUrl,
            `/api/v1/spaces/${spaceId}/switches/${operationId}/prepare`,
            {
              method: 'POST',
              token,
              body: {
                staging: true,
                rootDigest,
                rootManifest: {
                  specVersion: 1,
                  operationId,
                  sourceEpoch: 1,
                  parentRootDigest: null,
                  watermarks: { tailSeq: 1 },
                  sessions: [{ logicalSessionId: 'lses_local_01', tailSeq: 1 }],
                },
                preallocatedTargetIds: { rawSessionId: preallocatedRawId },
                targetMode: 'cloud-sandbox',
                targetInstanceId: 'sbx_mock_1',
                bundle: {
                  bundleSha256: bundle.bundleSha256,
                  manifest: bundle.manifest,
                  eventsGzipBase64: bundle.eventsGzipBase64,
                  blobs: bundle.blobs,
                },
              },
            },
          );
          expect(prepared.status).toBe(200);
          expect(prepared.json.data.switch.state).toBe('PREPARED');
          expect(prepared.json.data.switch.verifiedReceipt).toMatchObject({
            ok: true,
            verified: true,
            operationId,
            rawSessionId: preallocatedRawId,
            rootDigest,
            targetMode: 'cloud-sandbox',
            targetInstanceId: 'sbx_mock_1',
            staged: true,
          });
          expect(sandbox.materializeCalls.length).toBe(1);
          expect(sandbox.materializeCalls[0]!.headers[SANDBOX_INTERNAL_TOKEN_HEADER]).toBe(
            deriveSandboxInternalToken({ jwtSecret: TEST_JWT_SECRET }, spaceId),
          );
          expect(sandbox.materializeCalls[0]!.body.staging).toBe(true);

          // 5. While PREPARED (staging), session MUST be 100% hidden across list / search / projections / direct!
          sandbox.leakSessionIdsInUpstreamList.add(preallocatedRawId);

          const dbSessionsList = await apiJson(server.baseUrl, `/api/v1/spaces/${spaceId}/sessions`, {
            token,
          });
          expect(dbSessionsList.status).toBe(200);
          expect(
            (dbSessionsList.json.data.items as Array<{ sessionId: string }>).some(
              (s) => s.sessionId === preallocatedRawId,
            ),
          ).toBe(false);

          const proxyList = await apiJson(server.baseUrl, `/spaces/${spaceId}/api/session/list`, {
            method: 'POST',
            token,
            body: { type: 'client-request', rpcId: 'r1', method: 'session/list', payload: {} },
          });
          expect(proxyList.status).toBe(200);
          const proxyItems = (proxyList.json as unknown as {
            result: { value: { items: Array<{ sessionId: string }> } };
          }).result.value.items;
          expect(proxyItems.some((i) => i.sessionId === preallocatedRawId)).toBe(false);

          const proxySearch = await apiJson(
            server.baseUrl,
            `/spaces/${spaceId}/api/session/search`,
            {
              method: 'POST',
              token,
              body: {
                type: 'client-request',
                rpcId: 'r2',
                method: 'session/search',
                payload: { query: '秘密' },
              },
            },
          );
          const searchItems = (proxySearch.json as unknown as {
            result: { value: { items: Array<{ sessionId: string }> } };
          }).result.value.items;
          expect(searchItems.some((i) => i.sessionId === preallocatedRawId)).toBe(false);

          const proxyProj = await apiJson(
            server.baseUrl,
            `/spaces/${spaceId}/api/session/projections`,
            {
              method: 'POST',
              token,
              body: {
                type: 'client-request',
                rpcId: 'r3',
                method: 'session/projections',
                payload: { sessionId: preallocatedRawId },
              },
            },
          );
          expect(
            (proxyProj.json as unknown as { result: { ok: boolean; value: unknown } }).result.value,
          ).toBeNull();

          const proxyDirect = await apiJson(
            server.baseUrl,
            `/spaces/${spaceId}/api/session/events`,
            {
              method: 'POST',
              token,
              body: {
                type: 'client-request',
                rpcId: 'r4',
                method: 'session/events',
                payload: { sessionId: preallocatedRawId },
              },
            },
          );
          expect(
            (proxyDirect.json as unknown as { result: { ok: boolean; error: { code: string } } })
              .result,
          ).toMatchObject({ ok: false, error: { code: 'session/not-found' } });

          // Direct REST history / append also rejects staging session with 404
          const directHistory = await apiJson(
            server.baseUrl,
            `/api/v1/spaces/${spaceId}/sessions/${preallocatedRawId}/events`,
            { token },
          );
          expect(directHistory.status).toBe(404);

          // Ensure preflight did NOT trigger extra materialization for staging session
          expect(sandbox.materializeCalls.length).toBe(1);
          sandbox.leakSessionIdsInUpstreamList.clear();

          // 6. Commit atomically -> state=COMMITTED, epoch 1->2, activates sandbox, immediately visible!
          const committed = await apiJson(
            server.baseUrl,
            `/api/v1/spaces/${spaceId}/switches/${operationId}/commit`,
            { method: 'POST', token },
          );
          expect(committed.status).toBe(200);
          expect(committed.json.data.replayed).toBe(false);
          expect(committed.json.data.leaseEpoch).toBe(2);
          expect(committed.json.data.switch.state).toBe('COMMITTED');
          expect(committed.json.data.activation).toEqual({
            required: true,
            status: 'activated',
          });
          expect(sandbox.activateCalls.length).toBe(1);
          expect(sandbox.activateCalls[0]!.headers[SANDBOX_INTERNAL_TOKEN_HEADER]).toBe(
            deriveSandboxInternalToken({ jwtSecret: TEST_JWT_SECRET }, spaceId),
          );

          // Idempotent commit replay succeeds without double-bumping epoch
          const committedReplay = await apiJson(
            server.baseUrl,
            `/api/v1/spaces/${spaceId}/switches/${operationId}/commit`,
            { method: 'POST', token },
          );
          expect(committedReplay.status).toBe(200);
          expect(committedReplay.json.data.replayed).toBe(true);
          expect(committedReplay.json.data.leaseEpoch).toBe(2);

          // Now visible in list & search immediately!
          const listAfterCommit = await apiJson(
            server.baseUrl,
            `/spaces/${spaceId}/api/session/list`,
            {
              method: 'POST',
              token,
              body: { type: 'client-request', rpcId: 'r5', method: 'session/list', payload: {} },
            },
          );
          const afterItems = (listAfterCommit.json as unknown as {
            result: { value: { items: Array<{ sessionId: string }> } };
          }).result.value.items;
          expect(afterItems.find((i) => i.sessionId === preallocatedRawId)).toMatchObject({ isScratch: true });

          // 7. Abort after COMMITTED MUST return 409 SWITCH_ALREADY_COMMITTED and NEVER roll back!
          const abortCommitted = await apiJson(
            server.baseUrl,
            `/api/v1/spaces/${spaceId}/switches/${operationId}/abort`,
            { method: 'POST', token, body: { reason: 'Late client timeout' } },
          );
          expect(abortCommitted.status).toBe(409);
          expect(abortCommitted.json.error.code).toBe('SWITCH_ALREADY_COMMITTED');
          expect(sandbox.discardCalls.length).toBe(0);

          const getFinal = await apiJson(
            server.baseUrl,
            `/api/v1/spaces/${spaceId}/switches/${operationId}`,
            { token },
          );
          expect(getFinal.json.data.switch.state).toBe('COMMITTED');

          // 8. Stale sourceEpoch CAS rejection on subsequent switch attempt
          const staleOpId = 'sw_wave1a_stale_002';
          await apiJson(server.baseUrl, `/api/v1/spaces/${spaceId}/switches`, {
            method: 'POST',
            token,
            body: {
              operationId: staleOpId,
              resourceKind: 'session',
              resourceId: preallocatedRawId,
              sourceHost: { kind: 'cloud-sandbox', spaceId, instanceId: 'sbx_mock_1' },
              sourceEpoch: 1, // stale! current authoritative leaseEpoch is 2
              targetHost: { kind: 'local', hostId: 'dev_desktop_1', instanceId: 'inst_local_1' },
              preallocatedTargetIds: { rawSessionId: 'ses_local_back_stale' },
            },
          });
          await apiJson(server.baseUrl, `/api/v1/spaces/${spaceId}/switches/${staleOpId}/seal`, {
            method: 'POST',
            token,
            body: { rootDigest },
          });
          await apiJson(
            server.baseUrl,
            `/api/v1/spaces/${spaceId}/switches/${staleOpId}/prepare`,
            {
              method: 'POST',
              token,
              body: {
                verifiedReceipt: {
                  ok: true,
                  verified: true,
                  operationId: staleOpId,
                  rawSessionId: 'ses_local_back_stale',
                  rootDigest,
                  targetMode: 'local',
                  targetInstanceId: 'inst_local_1',
                  cwd: '/Users/demo/project',
                },
              },
            },
          );
          const staleCommit = await apiJson(
            server.baseUrl,
            `/api/v1/spaces/${spaceId}/switches/${staleOpId}/commit`,
            { method: 'POST', token },
          );
          expect(staleCommit.status).toBe(409);
          expect(staleCommit.json.error.code).toBe('STALE_LEASE_EPOCH');

          // Abort non-committed stale switch succeeds and notifies sandbox discard
          const abortStale = await apiJson(
            server.baseUrl,
            `/api/v1/spaces/${spaceId}/switches/${staleOpId}/abort`,
            { method: 'POST', token, body: { reason: 'Stale epoch retry needed' } },
          );
          expect(abortStale.status).toBe(200);
          expect(abortStale.json.data.switch.state).toBe('ABORTED');
          expect(sandbox.discardCalls.length).toBe(1);
        },
      );
    } finally {
      await sandbox.close();
    }
  });

  it('exports latest live cloud turns + attachments from active upstream via /export-active and /export, and never overwrites live logs during self-heal (P0-1)', async () => {
    const sandbox = await createMockSandboxHarness(TEST_JWT_SECRET);
    try {
      await withTempCloudServer(
        {
          config: { subscriptionEnforce: false, jwtSecret: TEST_JWT_SECRET },
          customDrivers: { self_hosted_process: sandbox.driver },
        },
        async ({ server }) => {
          const reg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
            method: 'POST',
            body: { username: 'p01user', email: 'p01user@example.com', password: 'password123' },
          });
          const token = reg.json.data.accessToken as string;
          const spacesRes = await apiJson(server.baseUrl, '/api/v1/spaces', { token });
          const spaceId = spacesRes.json.data.items[0].id as string;

          await apiJson(server.baseUrl, `/api/v1/spaces/${spaceId}/runtime/start`, {
            method: 'POST',
            token,
            body: {},
          });

          // Create an initial session in control-plane DB with only 1 stale event
          const createdSes = await apiJson(server.baseUrl, `/api/v1/spaces/${spaceId}/sessions`, {
            method: 'POST',
            token,
            body: { title: 'Cloud Active Chat' },
          });
          const sessionId = createdSes.json.data.sessionId as string;
          await apiJson(
            server.baseUrl,
            `/api/v1/spaces/${spaceId}/sessions/${sessionId}/events`,
            {
              method: 'POST',
              token,
              body: { type: 'user/message', data: { text: 'old-db-only-turn-0' } },
            },
          );

          // Meanwhile, live sandbox has newer turns + a brand-new attachment created on cloud!
          const cloudAttachmentBytes = Buffer.from('live-cloud-turn-image-png-bytes');
          const cloudAttachmentSha = sha256Hex(cloudAttachmentBytes);
          sandbox.activeSessions.set(sessionId, {
            sessionId,
            title: 'Cloud Active Chat (Updated)',
            cwd: '/home/wisle/.dsh/workspace',
            createdAtMs: 1700000000000,
            updatedAtMs: 1700000050000,
            events: [
              {
                seq: 0,
                type: 'user/message',
                time: 1700000001000,
                surfaceOp: 'append',
                data: { text: 'old-db-only-turn-0' },
              },
              {
                seq: 1,
                type: 'user/message',
                time: 1700000020000,
                surfaceOp: 'append',
                data: {
                  text: 'cloud-new-turn-1-with-image',
                  attachments: [{ attachmentId: `sha256:${cloudAttachmentSha}`, sha256: cloudAttachmentSha }],
                },
              },
              {
                seq: 2,
                type: 'assistant/message',
                time: 1700000030000,
                surfaceOp: 'append',
                data: { text: 'cloud-assistant-reply-2' },
              },
            ],
            attachments: [
              {
                attachmentId: `sha256:${cloudAttachmentSha}`,
                sha256: cloudAttachmentSha,
                kind: 'image',
                mediaType: 'image/png',
                bytes: cloudAttachmentBytes.byteLength,
                originalName: 'diagram.png',
              },
            ],
            blobs: {
              [cloudAttachmentSha]: cloudAttachmentBytes.toString('base64'),
            },
          });

          // 1. Self-heal preflight on /api/session/events MUST NOT overwrite the live sandbox session!
          const beforeMatCount = sandbox.materializeCalls.length;
          const evRes = await apiJson(server.baseUrl, `/spaces/${spaceId}/api/session/events`, {
            method: 'POST',
            token,
            body: {
              type: 'client-request',
              rpcId: 'rpc_live_check',
              method: 'session/events',
              payload: { sessionId },
            },
          });
          expect(evRes.status).toBe(200);
          expect(sandbox.materializeCalls.length).toBe(beforeMatCount);
          const liveItems = (evRes.json as unknown as {
            result: { ok: boolean; value: { items: Array<{ data: { text: string } }> } };
          }).result.value.items;
          expect(liveItems.length).toBe(3);
          expect(liveItems[2]?.data.text).toBe('cloud-assistant-reply-2');

          // 2. POST /export-active returns all 3 live turns + attachment blob
          const exportActive = await apiJson(
            server.baseUrl,
            `/api/v1/spaces/${spaceId}/sessions/${sessionId}/export-active`,
            {
              method: 'POST',
              token,
              body: { freezeOperationId: 'sw_freeze_export_01' },
            },
          );
          expect(exportActive.status).toBe(200);
          expect(exportActive.json.data.source).toBe('active-upstream');
          expect(exportActive.json.data.tailSeq).toBe(2);
          expect(exportActive.json.data.frozen).toBe(true);
          expect(exportActive.json.data.manifest.eventsDigest.eventCount).toBe(3);
          expect(exportActive.json.data.blobs[cloudAttachmentSha]).toBe(
            cloudAttachmentBytes.toString('base64'),
          );

          const decodedNdjson = gunzipSync(
            Buffer.from(exportActive.json.data.eventsGzipBase64 as string, 'base64'),
          )
            .toString('utf8')
            .trim()
            .split('\n')
            .map((line) => JSON.parse(line) as { data: { text: string } });
          expect(decodedNdjson.map((e) => e.data.text)).toEqual([
            'old-db-only-turn-0',
            'cloud-new-turn-1-with-image',
            'cloud-assistant-reply-2',
          ]);

          // 3. Existing POST /export also prefers active upstream over stale DB rows!
          const exportCompat = await apiJson(
            server.baseUrl,
            `/api/v1/spaces/${spaceId}/sessions/${sessionId}/export`,
            { method: 'POST', token, body: {} },
          );
          expect(exportCompat.status).toBe(200);
          expect(exportCompat.json.data.source).toBe('active-upstream');
          expect(exportCompat.json.data.manifest.eventsDigest.eventCount).toBe(3);
          expect(exportCompat.json.data.blobs[cloudAttachmentSha]).toBe(
            cloudAttachmentBytes.toString('base64'),
          );
        },
      );
    } finally {
      await sandbox.close();
    }
  });

  it('enforces single-tx CAS for bot_placements and blocks WS session/follow for staging sessions', async () => {
    await withTempCloudServer(
      { config: { subscriptionEnforce: false, jwtSecret: TEST_JWT_SECRET } },
      async ({ server }) => {
        const reg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
          method: 'POST',
          body: { username: 'botowner', email: 'botowner@example.com', password: 'password123' },
        });
        const token = reg.json.data.accessToken as string;
        const spacesRes = await apiJson(server.baseUrl, '/api/v1/spaces', { token });
        const spaceId = spacesRes.json.data.items[0].id as string;

        // Bot switch: local -> cloud-sandbox (epoch 1 -> 2)
        const op1 = 'sw_bot_001';
        const root1 = sha256Hex('bot-root-manifest-v1');
        const created = await apiJson(server.baseUrl, `/api/v1/spaces/${spaceId}/switches`, {
          method: 'POST',
          token,
          body: {
            operationId: op1,
            resourceKind: 'bot',
            resourceId: 'bot_duojiao',
            sourceHost: { kind: 'local', hostId: 'dev_1' },
            sourceEpoch: 1,
            targetHost: { kind: 'cloud-sandbox', spaceId, instanceId: 'sbx_bot_1' },
            preallocatedTargetIds: { rawSessionId: 'ses_bot_home_1', botFolder: 'duojiao' },
          },
        });
        expect(created.status).toBe(201);

        await apiJson(server.baseUrl, `/api/v1/spaces/${spaceId}/switches/${op1}/seal`, {
          method: 'POST',
          token,
          body: { rootDigest: root1 },
        });
        await apiJson(server.baseUrl, `/api/v1/spaces/${spaceId}/switches/${op1}/prepare`, {
          method: 'POST',
          token,
          body: {
            verifiedReceipt: {
              ok: true,
              verified: true,
              operationId: op1,
              rawSessionId: 'ses_bot_home_1',
              rootDigest: root1,
              targetMode: 'cloud-sandbox',
              targetInstanceId: 'sbx_bot_1',
              cwd: '/home/wisle/.dsh/data/bots/duojiao',
            },
            sessionMetadata: {
              title: '剁椒',
              ownerTag: 'bot:bot_duojiao',
              botId: 'bot_duojiao',
            },
          },
        });

        // Verify WS session/follow rejects the staging bot home session
        const wsUrl = `${server.baseUrl.replace(/^http/, 'ws')}/spaces/${spaceId}/api/remote.mux`;
        const ws = new WebSocket(wsUrl, ['wisle.v1', `bearer.${token}`]);
        try {
          await waitForWsOpen(ws);
          ws.send(
            JSON.stringify({
              type: 'open',
              streamId: 'str_staging_bot_1',
              endpoint: 'session/follow',
              payload: { address: { sessionId: 'ses_bot_home_1' } },
            }),
          );
          const errFrame = await new Promise<Record<string, unknown>>((resolve, reject) => {
            const timer = setTimeout(() => reject(new Error('timeout')), 5000);
            ws.on('message', (data) => {
              const msg = JSON.parse(data.toString()) as Record<string, unknown>;
              if (msg.streamId === 'str_staging_bot_1') {
                clearTimeout(timer);
                resolve(msg);
              }
            });
          });
          expect(errFrame).toMatchObject({
            type: 'error',
            streamId: 'str_staging_bot_1',
            error: { code: 'session/not-found' },
          });
        } finally {
          ws.close();
        }

        // Commit bot switch -> bot_placements persisted at leaseEpoch=2
        const committed = await apiJson(
          server.baseUrl,
          `/api/v1/spaces/${spaceId}/switches/${op1}/commit`,
          { method: 'POST', token },
        );
        expect(committed.status).toBe(200);
        expect(committed.json.data.leaseEpoch).toBe(2);
        expect(committed.json.data.placement).toMatchObject({
          spaceId,
          botId: 'bot_duojiao',
          folder: 'duojiao',
          activeHostKind: 'cloud-sandbox',
          leaseEpoch: 2,
          currentRootDigest: root1,
          activeRawSessionId: 'ses_bot_home_1',
        });
      },
    );
  });

  it('binds project publication to the exact prepared session, lease and workspace', async () => {
    const receipt = {
      ok: true, verified: true, operationId: 'move-1', sessionId: 'native', rawSessionId: 'native',
      targetMode: 'cloud-sandbox', targetInstanceId: 'box', cwd: '/workspace/projects/example',
      rootDigest: 'a'.repeat(64), workspaceSynced: true, workspaceDigest: 'b'.repeat(64),
    } as const;
    const activate = (overrides: Record<string, unknown>) => activateStagedSessionInSandbox({
      upstreamBaseUrl: 'http://127.0.0.1:1', spaceId: 'space', receipt, leaseEpoch: 3,
      fetchImpl: async () => Response.json({
        ...receipt, activated: true, leaseEpoch: 3, workspaceId: 'project', ...overrides,
      }),
    });
    await expect(activate({})).resolves.toMatchObject({ workspaceId: 'project' });
    for (const invalid of [
      { rawSessionId: 'other' }, { sessionId: 'other' }, { leaseEpoch: 2 }, { cwd: '/other' },
      { targetInstanceId: 'other' }, { workspaceId: undefined }, { workspaceId: 'peer~other' },
      { workspaceId: 'ws_space_space' }, { workspaceDigest: 'c'.repeat(64) }, { workspaceSynced: false },
    ]) {
      await expect(activate(invalid)).rejects.toMatchObject({ code: 'VERIFICATION_FAILED' });
    }
  });

  it('strictly rejects empty 200, non-JSON 200, verified:false, missing verified, digest mismatch, and 401 in session-materializer', async () => {
    const basePayload = {
      sessionId: 'ses_strict_1',
      spaceId: 'spc_strict',
      title: 'Strict Verify',
      createdAtMs: 1700000000000,
      updatedAtMs: 1700000001000,
      events: [],
      attachments: [],
      blobs: {},
    };

    // Empty 200 body -> VERIFICATION_FAILED
    await expect(
      materializeSessionIntoUpstream({
        upstreamBaseUrl: 'http://127.0.0.1:1',
        spaceId: 'spc_strict',
        actorUserId: 'usr_1',
        executionOwnerId: 'usr_1',
        payload: basePayload,
        fetchImpl: async () => new Response('', { status: 200 }),
      }),
    ).rejects.toMatchObject({ code: 'VERIFICATION_FAILED', status: 502 });

    // Non-JSON 200 body -> VERIFICATION_FAILED
    await expect(
      materializeSessionIntoUpstream({
        upstreamBaseUrl: 'http://127.0.0.1:1',
        spaceId: 'spc_strict',
        actorUserId: 'usr_1',
        executionOwnerId: 'usr_1',
        payload: basePayload,
        fetchImpl: async () => new Response('OK', { status: 200 }),
      }),
    ).rejects.toMatchObject({ code: 'VERIFICATION_FAILED', status: 502 });

    // Missing verified field -> VERIFICATION_FAILED
    await expect(
      materializeSessionIntoUpstream({
        upstreamBaseUrl: 'http://127.0.0.1:1',
        spaceId: 'spc_strict',
        actorUserId: 'usr_1',
        executionOwnerId: 'usr_1',
        payload: basePayload,
        fetchImpl: async () =>
          new Response(
            JSON.stringify({ ok: true, sessionId: 'ses_strict_1', cwd: '/home/wisle/.dsh/workspace' }),
            { status: 200, headers: { 'content-type': 'application/json' } },
          ),
      }),
    ).rejects.toMatchObject({ code: 'VERIFICATION_FAILED', status: 502 });

    // Mismatched rootDigest -> VERIFICATION_FAILED
    await expect(
      materializeSessionIntoUpstream({
        upstreamBaseUrl: 'http://127.0.0.1:1',
        spaceId: 'spc_strict',
        actorUserId: 'usr_1',
        executionOwnerId: 'usr_1',
        payload: {
          ...basePayload,
          staging: true,
          operationId: 'sw_1',
          rootDigest: 'a'.repeat(64),
          targetInstanceId: 'sbx_1',
          targetMode: 'cloud-sandbox',
        },
        fetchImpl: async () =>
          new Response(
            JSON.stringify({
              ok: true,
              verified: true,
              staged: true,
              operationId: 'sw_1',
              rawSessionId: 'ses_strict_1',
              rootDigest: 'b'.repeat(64),
              targetMode: 'cloud-sandbox',
              targetInstanceId: 'sbx_1',
              cwd: '/home/wisle/.dsh/workspace',
            }),
            { status: 200, headers: { 'content-type': 'application/json' } },
          ),
      }),
    ).rejects.toMatchObject({ code: 'VERIFICATION_FAILED', status: 502 });

    // Upstream 401 -> INTERNAL_AUTH_REQUIRED
    await expect(
      materializeSessionIntoUpstream({
        upstreamBaseUrl: 'http://127.0.0.1:1',
        spaceId: 'spc_strict',
        actorUserId: 'usr_1',
        executionOwnerId: 'usr_1',
        payload: basePayload,
        fetchImpl: async () =>
          new Response(JSON.stringify({ ok: false, code: 'INTERNAL_AUTH_REQUIRED' }), {
            status: 401,
            headers: { 'content-type': 'application/json' },
          }),
      }),
    ).rejects.toMatchObject({ code: 'INTERNAL_AUTH_REQUIRED', status: 502 });
  });

  it('upgrades legacy SQLite space_sessions idempotently and keeps PG schema/migrations in parity', async () => {
    const tmpDir = mkdtempSync(join(tmpdir(), 'wisle-mig-wave1a-'));
    try {
      const dbPath = join(tmpDir, 'legacy.sqlite');
      const legacy = new Database(dbPath);
      legacy.exec(`
        CREATE TABLE users (id TEXT PRIMARY KEY NOT NULL, username TEXT NOT NULL, email TEXT NOT NULL, display_name TEXT NOT NULL, password_hash TEXT, auth_provider TEXT NOT NULL, external_subject TEXT, created_at_ms INTEGER NOT NULL, updated_at_ms INTEGER NOT NULL);
        CREATE TABLE spaces (id TEXT PRIMARY KEY NOT NULL, name TEXT NOT NULL, kind TEXT NOT NULL, owner_user_id TEXT NOT NULL, max_members INTEGER NOT NULL DEFAULT 10, block_server_fallback INTEGER NOT NULL DEFAULT 0, created_at_ms INTEGER NOT NULL, updated_at_ms INTEGER NOT NULL);
        CREATE TABLE space_sessions (id TEXT PRIMARY KEY NOT NULL, space_id TEXT NOT NULL, actor_user_id TEXT NOT NULL, execution_owner_id TEXT NOT NULL, title TEXT NOT NULL, workspace_id TEXT, logical_repo_key TEXT, branch TEXT, archived INTEGER NOT NULL DEFAULT 0, running INTEGER NOT NULL DEFAULT 0, created_at_ms INTEGER NOT NULL, updated_at_ms INTEGER NOT NULL);
      `);
      legacy.close();

      const handle = createSqliteDatabase(dbPath);
      try {
        await handle.migrate();
        const cols = handle.rawSqlite
          .prepare('PRAGMA table_info(space_sessions)')
          .all() as Array<{ name: string }>;
        const colNames = new Set(cols.map((c) => c.name));
        for (const required of [
          'owner_tag',
          'bot_id',
          'logical_chat_id',
          'generation',
          'visibility_state',
          'active_host_kind',
          'active_host_id',
          'target_instance_id',
          'lease_epoch',
          'current_root_digest',
          'target_cwd',
          'is_scratch',
        ]) {
          expect(colNames.has(required)).toBe(true);
        }
        const tables = handle.rawSqlite
          .prepare("SELECT name FROM sqlite_master WHERE type='table'")
          .all() as Array<{ name: string }>;
        const tableNames = new Set(tables.map((t) => t.name));
        expect(tableNames.has('execution_switches')).toBe(true);
        expect(tableNames.has('bot_placements')).toBe(true);
      } finally {
        try {
          handle.rawSqlite.pragma('wal_checkpoint(TRUNCATE)');
        } catch {
          // Ignore checkpoint error
        }
        await handle.close();
      }
    } finally {
      await rm(tmpDir, { recursive: true, force: true, maxRetries: 15, retryDelay: 100 });
    }

    expect(pgSchema.pgExecutionSwitches).toBeDefined();
    expect(pgSchema.pgBotPlacements).toBeDefined();
    expect(
      PG_CORE_DDL_STATEMENTS.some((s) => s.includes('CREATE TABLE IF NOT EXISTS execution_switches')),
    ).toBe(true);
    expect(
      PG_CORE_DDL_STATEMENTS.some((s) => s.includes('CREATE TABLE IF NOT EXISTS bot_placements')),
    ).toBe(true);
  });
});
