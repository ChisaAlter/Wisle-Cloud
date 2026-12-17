import { createHash } from 'node:crypto';
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import http from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { gzipSync } from 'node:zlib';
import { describe, expect, it } from 'vitest';
import WebSocket from 'ws';
import { computeBundleSha256, type BundleManifestV1 } from '../src/modules/runtime/bundle-service.js';
import {
  encodeSegment,
  materializeBundleToDshHome,
  materializeSessionIntoUpstream,
  projectKey,
  resolveCloudExecutionTarget,
} from '../src/modules/runtime/session-materializer.js';
import type { SandboxDriver, SandboxInstanceDescriptor } from '../src/modules/runtime/sandbox-driver.js';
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
  imageBytes?: Buffer;
}): {
  bundleSha256: string;
  manifest: BundleManifestV1;
  eventsGzipBase64: string;
  blobs: Record<string, string>;
  imageSha?: string;
} {
  const ndjson = params.events.map((e) => JSON.stringify(e)).join('\n');
  const uncompressed = Buffer.from(ndjson, 'utf8');
  const compressed = gzipSync(uncompressed);
  const blobs: Record<string, string> = {};
  const attachments: BundleManifestV1['attachments'] = [];
  let imageSha: string | undefined;

  if (params.imageBytes) {
    imageSha = sha256Hex(params.imageBytes);
    blobs[imageSha] = params.imageBytes.toString('base64');
    attachments.push({
      attachmentId: `att_${imageSha.slice(0, 16)}`,
      sha256: imageSha,
      kind: 'image',
      mediaType: 'image/png',
      bytes: params.imageBytes.byteLength,
      originalName: 'capture.png',
      storageMode: 'bundled',
    });
  }

  const now = Date.now();
  const manifest: BundleManifestV1 = {
    bundleVersion: '1.0',
    sessionId: params.sessionId ?? 'local_src_ses_1',
    spaceId: params.spaceId,
    title: params.title ?? 'Migrated Cloud Session',
    createdAtMs: now - 5000,
    exportedAtMs: now,
    sourceRuntime: {
      kind: 'desktop',
      os: process.platform,
      arch: process.arch,
      harnessFormatVersion: 4,
      clientVersion: '0.4.0',
    },
    workspaceRef: {
      mode: 'no-directory',
    },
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
    imageSha,
  };
}

function waitForMatchingWsFrame(
  ws: WebSocket,
  predicate: (msg: Record<string, unknown>) => boolean,
  timeoutMs = 5000,
): Promise<Record<string, unknown>> {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      cleanup();
      reject(new Error('Timed out waiting for matching WS frame'));
    }, timeoutMs);
    const onMessage = (data: WebSocket.RawData) => {
      try {
        const parsed = JSON.parse(data.toString()) as Record<string, unknown>;
        if (predicate(parsed)) {
          cleanup();
          resolve(parsed);
        }
      } catch {
        // Ignore non-JSON frames
      }
    };
    const onError = (err: Error) => {
      cleanup();
      reject(err);
    };
    const cleanup = () => {
      clearTimeout(timer);
      ws.off('message', onMessage);
      ws.off('error', onError);
    };
    ws.on('message', onMessage);
    ws.on('error', onError);
  });
}

describe('Cloud Switch Session Materialization & Target Metadata E2E', () => {
  it('materializes imported session into upstream runtime so session/follow succeeds and attaches target metadata everywhere', async () => {
    await withTempCloudServer(
      {
        config: {
          subscriptionEnforce: false,
        },
      },
      async ({ server }) => {
        const reg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
          method: 'POST',
          body: { username: 'matowner', email: 'matowner@example.com', password: 'password123' },
        });
        expect(reg.status).toBe(201);
        const token = reg.json.data.accessToken as string;
        const spacesRes = await apiJson(server.baseUrl, '/api/v1/spaces', { token });
        const spaceId = (spacesRes.json.data.items[0]?.id ?? '') as string;
        expect(spaceId).toBeTruthy();

        const bundle = buildSignedBundle({
          spaceId,
          title: '摸糖保证异形苹果桃子',
          events: [
            { seq: 0, type: 'session/title', time: 1700000001000, data: { title: '摸糖保证异形苹果桃子' } },
            { seq: 1, type: 'user/message', time: 1700000002000, surfaceOp: { kind: 'append' }, data: { text: '你好云端' } },
            { seq: 2, type: 'assistant/message', time: 1700000003000, surfaceOp: { kind: 'append' }, data: { text: '已切到云端并保留历史' } },
          ],
          imageBytes: Buffer.from('fake-png-bytes-for-materialize'),
        });

        // 1. Import with materialize: true -> starts/reuses Space runtime and materializes immediately
        const importRes = await apiJson(server.baseUrl, `/api/v1/spaces/${spaceId}/sessions/import`, {
          method: 'POST',
          token,
          body: {
            bundleSha256: bundle.bundleSha256,
            manifest: bundle.manifest,
            eventsGzipBase64: bundle.eventsGzipBase64,
            blobs: bundle.blobs,
            materialize: true,
          },
        });
        expect(importRes.status).toBe(201);
        expect(importRes.json.data.materialized).toBe(true);
        expect(importRes.json.data.targetMode).toBe('cloud-sandbox');
        expect(importRes.json.data.executionTarget).toEqual({ kind: 'sandbox' });
        expect(importRes.json.data.session.targetMode).toBe('cloud-sandbox');
        expect(importRes.json.data.session.executionTarget).toEqual({ kind: 'sandbox' });
        const cloudSessionId = importRes.json.data.sessionId as string;
        expect(cloudSessionId).toMatch(/^ses_/);

        // 2. session/list proxy enriches items with targetMode & executionTarget
        const listRes = await apiJson(server.baseUrl, `/spaces/${spaceId}/api/session/list`, {
          method: 'POST',
          token,
          body: {
            type: 'client-request',
            rpcId: 'rpc_list_1',
            method: 'session/list',
            payload: {},
          },
        });
        expect(listRes.status).toBe(200);
        const listRpc = listRes.json as unknown as { result: { value: { items: Array<Record<string, unknown>> } } };
        const listItems = listRpc.result.value.items;
        const importedSummary = listItems.find((item) => item.sessionId === cloudSessionId);
        expect(importedSummary).toBeDefined();
        expect(importedSummary?.targetMode).toBe('cloud-sandbox');
        expect(importedSummary?.executionTarget).toEqual({ kind: 'sandbox' });

        // 3. session/create proxy also returns targetMode & executionTarget
        const createRes = await apiJson(server.baseUrl, `/spaces/${spaceId}/api/session/create`, {
          method: 'POST',
          token,
          body: {
            type: 'client-request',
            rpcId: 'rpc_create_1',
            method: 'session/create',
            payload: { title: 'Fresh Cloud Chat' },
          },
        });
        expect(createRes.status).toBe(200);
        const createRpc = createRes.json as unknown as {
          result: { value: { targetMode: string; executionTarget: unknown; summary: { targetMode: string } } };
        };
        expect(createRpc.result.value.targetMode).toBe('cloud-sandbox');
        expect(createRpc.result.value.executionTarget).toEqual({ kind: 'sandbox' });
        expect(createRpc.result.value.summary.targetMode).toBe('cloud-sandbox');

        // 4. WS session/follow immediately returns snapshot with full history (NO session/not-found!)
        const wsUrl = `${server.baseUrl.replace(/^http/, 'ws')}/spaces/${spaceId}/api/remote.mux`;
        const ws = new WebSocket(wsUrl, ['wisle.v1', `bearer.${token}`]);
        try {
          await waitForWsOpen(ws);
          ws.send(
            JSON.stringify({
              type: 'open',
              streamId: 'str_follow_1',
              endpoint: 'session/follow',
              payload: { address: { sessionId: cloudSessionId } },
            }),
          );
          const followFrame = await waitForMatchingWsFrame(
            ws,
            (msg) => msg.streamId === 'str_follow_1',
          );
          expect(followFrame.type).toBe('item');
          const snapshot = followFrame.value as Record<string, unknown>;
          expect(snapshot.type).toBe('snapshot');
          const header = snapshot.header as Record<string, unknown>;
          expect(header.id).toBe(cloudSessionId);
          expect(typeof header.cwd).toBe('string');
          expect(String(header.cwd).length).toBeGreaterThan(0);
          const records = snapshot.records as Array<Record<string, unknown>>;
          expect(records.length).toBe(3);
          expect((records[1]?.data as Record<string, unknown>)?.text).toBe('你好云端');

          // 5. Subscribe to $events and verify api-session/added carries targetMode & executionTarget
          ws.send(
            JSON.stringify({
              type: 'open',
              streamId: 'str_events_1',
              endpoint: '$events',
              payload: {},
            }),
          );
          await waitForMatchingWsFrame(
            ws,
            (msg) => msg.streamId === 'str_events_1' && (msg.value as Record<string, unknown>)?.type === 'ready',
          );

          const addedPromise = waitForMatchingWsFrame(
            ws,
            (msg) =>
              msg.streamId === 'str_events_1' &&
              (msg.value as Record<string, unknown>)?.event === 'api-session/added',
          );

          const bundle2 = buildSignedBundle({
            spaceId,
            sessionId: 'local_src_ses_2',
            title: 'Second Push Test',
            events: [{ seq: 0, type: 'user/message', time: 1700000010000, surfaceOp: { kind: 'append' }, data: { text: 'second' } }],
          });
          const importRes2 = await apiJson(server.baseUrl, `/api/v1/spaces/${spaceId}/sessions/import`, {
            method: 'POST',
            token,
            body: {
              bundleSha256: bundle2.bundleSha256,
              manifest: bundle2.manifest,
              eventsGzipBase64: bundle2.eventsGzipBase64,
              blobs: bundle2.blobs,
              materialize: true,
            },
          });
          expect(importRes2.status).toBe(201);
          const addedFrame = await addedPromise;
          const addedArgs = (addedFrame.value as { args: Array<Record<string, unknown>> }).args;
          expect(addedArgs[0]?.sessionId).toBe(importRes2.json.data.sessionId);
          expect(addedArgs[0]?.targetMode).toBe('cloud-sandbox');
          expect(addedArgs[0]?.executionTarget).toEqual({ kind: 'sandbox' });
        } finally {
          ws.close();
        }
      },
    );
  });

  it('rolls back DB session and blobs cleanly when upstream materialization fails (zero ghost sessions)', async () => {
    const failingServer = http.createServer((req, res) => {
      if (req.url === '/_wisle/sessions/materialize') {
        res.writeHead(500, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ ok: false, error: 'Simulated disk full in container' }));
        return;
      }
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ ok: true }));
    });
    await new Promise<void>((resolve) => failingServer.listen(0, '127.0.0.1', resolve));
    const addr = failingServer.address();
    const failPort = typeof addr === 'object' && addr ? addr.port : 0;
    const failBaseUrl = `http://127.0.0.1:${failPort}`;

    const fakeDriver: SandboxDriver = {
      mode: 'self_hosted_process',
      async start(input): Promise<SandboxInstanceDescriptor> {
        return {
          runnerId: 'proc_fail_test',
          spaceId: input.spaceId,
          executionMode: 'self_hosted_process',
          executionOwnerId: input.executionOwnerId,
          actorUserId: input.actorUserId,
          state: 'running',
          targetDeviceId: null,
          port: failPort,
          upstreamBaseUrl: failBaseUrl,
          lastActiveAtMs: Date.now(),
        };
      },
      async stop(spaceId): Promise<SandboxInstanceDescriptor> {
        return {
          runnerId: 'proc_fail_test',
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
          runnerId: 'proc_fail_test',
          spaceId,
          executionMode: 'self_hosted_process',
          executionOwnerId: actorUserId,
          actorUserId,
          state: 'running',
          targetDeviceId: null,
          port: failPort,
          upstreamBaseUrl: failBaseUrl,
          lastActiveAtMs: Date.now(),
        };
      },
    };

    try {
      await withTempCloudServer(
        {
          config: { subscriptionEnforce: false },
          customDrivers: { self_hosted_process: fakeDriver },
        },
        async ({ server }) => {
          const reg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
            method: 'POST',
            body: { username: 'rbuser', email: 'rbuser@example.com', password: 'password123' },
          });
          const token = reg.json.data.accessToken as string;
          const spacesRes = await apiJson(server.baseUrl, '/api/v1/spaces', { token });
          const spaceId = (spacesRes.json.data.items[0]?.id ?? '') as string;
          expect(spaceId).toBeTruthy();

          const bundle = buildSignedBundle({
            spaceId,
            title: 'Should Roll Back',
            events: [{ seq: 0, type: 'user/message', time: 1700000001000, surfaceOp: { kind: 'append' }, data: { text: 'rollback me' } }],
            imageBytes: Buffer.from('orphan-blob-must-be-rolled-back'),
          });

          const importRes = await apiJson(server.baseUrl, `/api/v1/spaces/${spaceId}/sessions/import`, {
            method: 'POST',
            token,
            body: {
              bundleSha256: bundle.bundleSha256,
              manifest: bundle.manifest,
              eventsGzipBase64: bundle.eventsGzipBase64,
              blobs: bundle.blobs,
              materialize: true,
            },
          });
          expect(importRes.status).toBe(502);
          expect(importRes.json.error.code).toBe('SESSION_MATERIALIZE_FAILED');

          // Zero ghost sessions left in control-plane DB
          const sessionsRes = await apiJson(server.baseUrl, `/api/v1/spaces/${spaceId}/sessions`, {
            token,
          });
          expect(sessionsRes.status).toBe(200);
          expect(sessionsRes.json.data.items).toEqual([]);

          // Orphan blob also rolled back
          const blobRes = await fetch(
            `${server.baseUrl}/api/v1/spaces/${spaceId}/attachments/blobs/${bundle.imageSha}`,
            { headers: { authorization: `Bearer ${token}` } },
          );
          expect(blobRes.status).toBe(404);
        },
      );
    } finally {
      await new Promise<void>((resolve) => failingServer.close(() => resolve()));
    }
  });

  it('auto-materializes legacy DB-only sessions on demand when accessed via WS session/follow or HTTP session/events', async () => {
    await withTempCloudServer(
      {
        config: { subscriptionEnforce: false },
      },
      async ({ server }) => {
        const reg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
          method: 'POST',
          body: { username: 'lazyuser', email: 'lazyuser@example.com', password: 'password123' },
        });
        const token = reg.json.data.accessToken as string;
        const spacesRes = await apiJson(server.baseUrl, '/api/v1/spaces', { token });
        const spaceId = (spacesRes.json.data.items[0]?.id ?? '') as string;
        expect(spaceId).toBeTruthy();

        const bundleWs = buildSignedBundle({
          spaceId,
          sessionId: 'legacy_ws_1',
          title: 'Legacy WS Session',
          events: [{ seq: 0, type: 'user/message', time: 1700000001000, surfaceOp: { kind: 'append' }, data: { text: 'lazy ws follow' } }],
        });
        const bundleHttp = buildSignedBundle({
          spaceId,
          sessionId: 'legacy_http_1',
          title: 'Legacy HTTP Session',
          events: [{ seq: 0, type: 'user/message', time: 1700000002000, surfaceOp: { kind: 'append' }, data: { text: 'lazy http events' } }],
        });

        // Import DB-only (simulating legacy pre-fix rows or offline import)
        const impWs = await apiJson(server.baseUrl, `/api/v1/spaces/${spaceId}/sessions/import`, {
          method: 'POST',
          token,
          body: {
            bundleSha256: bundleWs.bundleSha256,
            manifest: bundleWs.manifest,
            eventsGzipBase64: bundleWs.eventsGzipBase64,
            blobs: bundleWs.blobs,
            materialize: false,
          },
        });
        expect(impWs.status).toBe(201);
        expect(impWs.json.data.materialized).toBe(false);
        const wsSessionId = impWs.json.data.sessionId as string;

        const impHttp = await apiJson(server.baseUrl, `/api/v1/spaces/${spaceId}/sessions/import`, {
          method: 'POST',
          token,
          body: {
            bundleSha256: bundleHttp.bundleSha256,
            manifest: bundleHttp.manifest,
            eventsGzipBase64: bundleHttp.eventsGzipBase64,
            blobs: bundleHttp.blobs,
            materialize: false,
          },
        });
        expect(impHttp.status).toBe(201);
        expect(impHttp.json.data.materialized).toBe(false);
        const httpSessionId = impHttp.json.data.sessionId as string;

        // Opening WS session/follow transparently materializes legacy DB-only session
        const wsUrl = `${server.baseUrl.replace(/^http/, 'ws')}/spaces/${spaceId}/api/remote.mux`;
        const ws = new WebSocket(wsUrl, ['wisle.v1', `bearer.${token}`]);
        try {
          await waitForWsOpen(ws);
          ws.send(
            JSON.stringify({
              type: 'open',
              streamId: 'str_lazy_1',
              endpoint: 'session/follow',
              payload: { address: { sessionId: wsSessionId } },
            }),
          );
          const frame = await waitForMatchingWsFrame(ws, (m) => m.streamId === 'str_lazy_1');
          expect(frame.type).toBe('item');
          const snap = frame.value as { type: string; records: Array<{ data: { text: string } }> };
          expect(snap.type).toBe('snapshot');
          expect(snap.records[0]?.data?.text).toBe('lazy ws follow');
        } finally {
          ws.close();
        }

        // Calling HTTP session/events transparently materializes the second DB-only session
        const evRes = await apiJson(server.baseUrl, `/spaces/${spaceId}/api/session/events`, {
          method: 'POST',
          token,
          body: {
            type: 'client-request',
            rpcId: 'rpc_ev_1',
            method: 'session/events',
            payload: { sessionId: httpSessionId },
          },
        });
        expect(evRes.status).toBe(200);
        const evRpc = evRes.json as unknown as {
          result: { ok: boolean; value: { items: Array<{ data: { text: string } }> } };
        };
        expect(evRpc.result.ok).toBe(true);
        expect(evRpc.result.value.items[0]?.data.text).toBe('lazy http events');
      },
    );
  });

  it('materializeBundleToDshHome writes valid DSH v4 JSONL with non-empty header.cwd and verified attachments', () => {
    const tmpDir = mkdtempSync(join(tmpdir(), 'wisle-mat-unit-'));
    try {
      const imgBytes = Buffer.from('unit-test-png');
      const imgSha = sha256Hex(imgBytes);
      const result = materializeBundleToDshHome({
        dshHome: tmpDir,
        payload: {
          sessionId: 'ses_unit_mat_1',
          spaceId: 'spc_unit_1',
          title: 'Unit Materialize Title',
          createdAtMs: 1700000000000,
          updatedAtMs: 1700000005000,
          events: [
            { seq: 0, type: 'user/message', time: 1700000001000, data: { text: 'hello' } },
          ],
          attachments: [
            {
              attachmentId: `att_${imgSha.slice(0, 16)}`,
              sha256: imgSha,
              kind: 'image',
              mediaType: 'image/png',
              bytes: imgBytes.byteLength,
            },
          ],
          blobs: { [imgSha]: imgBytes.toString('base64') },
        },
      });

      expect(result.verified).toBe(true);
      expect(result.cwd).toBe(join(tmpDir, 'workspace'));
      const expectedPath = join(
        tmpDir,
        'sessions',
        projectKey(result.cwd),
        encodeSegment('ses_unit_mat_1'),
        'session.v4.jsonl',
      );
      expect(result.sessionPath).toBe(expectedPath);
      expect(existsSync(expectedPath)).toBe(true);

      const lines = readFileSync(expectedPath, 'utf8').trim().split('\n').map((l) => JSON.parse(l));
      expect(lines[0]).toMatchObject({
        type: 'session',
        version: 4,
        id: 'ses_unit_mat_1',
        cwd: result.cwd,
      });
      expect(lines[1].type).toBe('user/message');
      // Auto-appended session/title since payload had no title event
      expect(lines[2]).toMatchObject({
        type: 'session/title',
        data: { title: 'Unit Materialize Title' },
      });

      const attPath = join(tmpDir, 'attachments', 'v1', 'objects', imgSha.slice(0, 2), imgSha);
      expect(readFileSync(attPath)).toEqual(imgBytes);

      expect(resolveCloudExecutionTarget(null)).toEqual({
        targetMode: 'cloud-sandbox',
        executionTarget: { kind: 'sandbox' },
      });
      expect(resolveCloudExecutionTarget({ targetDeviceId: 'dev_home_1' })).toEqual({
        targetMode: 'cloud-local-target',
        targetDeviceId: 'dev_home_1',
        executionTarget: { kind: 'local-daemon', deviceId: 'dev_home_1' },
      });

      // NUL byte or escaped cwd safely falls back to <dshHome>/workspace
      const nulResult = materializeBundleToDshHome({
        dshHome: tmpDir,
        payload: {
          sessionId: 'ses_unit_nul_1',
          spaceId: 'spc_unit_1',
          title: 'Nul Cwd Fallback',
          cwd: 'bad\0cwd',
          createdAtMs: 1700000000000,
          updatedAtMs: 1700000005000,
          events: [],
          attachments: [],
          blobs: {},
        },
      });
      expect(nulResult.cwd).toBe(join(tmpDir, 'workspace'));
    } finally {
      rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('rejects upstream 200 response with verified: false as VERIFICATION_FAILED', async () => {
    await expect(
      materializeSessionIntoUpstream({
        upstreamBaseUrl: 'http://127.0.0.1:1',
        spaceId: 'spc_verify',
        actorUserId: 'usr_1',
        executionOwnerId: 'usr_1',
        payload: {
          sessionId: 'ses_unverified_1',
          spaceId: 'spc_verify',
          title: 'Unverified',
          createdAtMs: 1700000000000,
          updatedAtMs: 1700000001000,
          events: [],
          attachments: [],
          blobs: {},
        },
        fetchImpl: async () =>
          new Response(JSON.stringify({ ok: true, sessionId: 'ses_unverified_1', verified: false }), {
            status: 200,
            headers: { 'content-type': 'application/json' },
          }),
      }),
    ).rejects.toMatchObject({ code: 'VERIFICATION_FAILED', status: 502 });
  });
});
