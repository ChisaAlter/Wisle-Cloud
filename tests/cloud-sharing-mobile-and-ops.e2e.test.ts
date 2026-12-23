import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import { describe, expect, it } from 'vitest';
import WebSocket from 'ws';
import { botWakeSchedules } from '../src/db/schema.js';
import { normalizeMetricPath } from '../src/modules/observability/metrics.js';
import type { SandboxDriver, SandboxInstanceDescriptor } from '../src/modules/runtime/sandbox-driver.js';
import {
  apiJson,
  createPkcePair,
  nextWsJson,
  waitForWsClose,
  waitForWsOpen,
  withTempCloudServer,
} from './helpers.js';

const MACHINE_M = 'mch_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';

async function startMockBotHttpServer(
  handler: (req: IncomingMessage, body: any, res: ServerResponse) => void,
) {
  const server = createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on('data', (c) => chunks.push(Buffer.from(c)));
    req.on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8');
      let parsed: any = {};
      try {
        parsed = raw ? JSON.parse(raw) : {};
      } catch {
        parsed = {};
      }
      handler(req, parsed, res);
    });
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
  const { port } = server.address() as AddressInfo;
  return {
    baseUrl: `http://127.0.0.1:${port}`,
    close: () => new Promise<void>((resolve) => server.close(() => resolve())),
  };
}

function createMockUpstreamDriver(upstreamBaseUrl: string): SandboxDriver {
  const active = new Map<string, SandboxInstanceDescriptor>();
  return {
    mode: 'self_hosted_process',
    async start(input) {
      const desc: SandboxInstanceDescriptor = {
        runnerId: `run_${input.spaceId}`,
        spaceId: input.spaceId,
        executionMode: 'self_hosted_process',
        executionOwnerId: input.executionOwnerId,
        actorUserId: input.actorUserId,
        state: 'running',
        targetDeviceId: input.targetDeviceId ?? null,
        upstreamBaseUrl,
        lastActiveAtMs: Date.now(),
      };
      active.set(input.spaceId, desc);
      return desc;
    },
    async stop(spaceId) {
      const prev = active.get(spaceId);
      const desc: SandboxInstanceDescriptor = {
        runnerId: prev?.runnerId ?? `run_${spaceId}`,
        spaceId,
        executionMode: 'self_hosted_process',
        executionOwnerId: prev?.executionOwnerId ?? 'owner',
        actorUserId: prev?.actorUserId ?? 'owner',
        state: 'sleeping',
        targetDeviceId: null,
        lastActiveAtMs: Date.now(),
      };
      active.set(spaceId, desc);
      return desc;
    },
    async wake(spaceId, actorUserId) {
      const prev = active.get(spaceId);
      const desc: SandboxInstanceDescriptor = {
        runnerId: prev?.runnerId ?? `run_${spaceId}`,
        spaceId,
        executionMode: 'self_hosted_process',
        executionOwnerId: prev?.executionOwnerId ?? actorUserId,
        actorUserId,
        state: 'running',
        targetDeviceId: null,
        upstreamBaseUrl,
        lastActiveAtMs: Date.now(),
      };
      active.set(spaceId, desc);
      return desc;
    },
    async closeAll() {
      active.clear();
    },
  };
}

describe('Cloud Sharing Mobile Gateway, Location CAS, Hard-Stop, Spaces/Invitations & Ops E2E', () => {
  it('verifies Mobile Gateway /mobile/v2/ws security, devices.updated broadcasts, dshBots.rpc routing, dshBots.events, and removed fake stubs', async () => {
    const botRequests: Array<{ url: string; method: string; body: any }> = [];
    const mockUpstream = await startMockBotHttpServer((req, body, res) => {
      botRequests.push({ url: req.url ?? '', method: req.method ?? '', body });
      if (req.url === '/dsh-bots/rpc') {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(
          JSON.stringify({
            ok: true,
            result: {
              bots: [{ id: 'bot_cloud_1', name: 'Cloud Bot', hostKind: 'cloud-sandbox' }],
            },
          }),
        );
        return;
      }
      if (req.url === '/api/session/cancel') {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ ok: true, cancelled: true }));
        return;
      }
      res.writeHead(404, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ ok: false }));
    });

    try {
      await withTempCloudServer(
        {
          config: { wakeSchedulerIntervalMs: 0, authGcIntervalMs: 0 },
          customDrivers: {
            self_hosted_process: createMockUpstreamDriver(mockUpstream.baseUrl),
          },
        },
        async ({ server }) => {
          const reg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
            method: 'POST',
            body: { username: 'mobops', email: 'mobops@example.com', password: 'password123' },
          });
          const token = reg.json.data.accessToken as string;
          const hubSpaceId = reg.json.data.accountHubSpaceId as string;

          // 1. Reject ?token= with 4001 JWT_IN_QUERY_FORBIDDEN
          const badMob = new WebSocket(`${server.wsBaseUrl}/mobile/v2/ws?token=${token}`, 'wisle.v1');
          const badMobClose = await waitForWsClose(badMob);
          expect(badMobClose.code).toBe(4001);
          expect(badMobClose.reason).toBe('JWT_IN_QUERY_FORBIDDEN');

          // 2. Connect mobile WS with Bearer header -> hello_ack contains devices snapshot
          const mobileWs = new WebSocket(`${server.wsBaseUrl}/mobile/v2/ws`, 'wisle.v1', {
            headers: { authorization: `Bearer ${token}` },
          });
          const helloPromise = nextWsJson(mobileWs, (m) => m.type === 'mobile.hello_ack');
          await waitForWsOpen(mobileWs);
          const hello = await helloPromise;
          expect(Array.isArray(hello.devices)).toBe(true);
          expect(hello.devices).toHaveLength(0);

          // 3. Removed fake stubs: git-status without cloudGitExecutor & unhandled host RPC -> RUNTIME_UNAVAILABLE
          const gitFailPromise = nextWsJson(
            mobileWs,
            (m) => m.type === 'dshd.git.rpc.response' && m.payload?.requestId === 'git_nostub',
          );
          mobileWs.send(
            JSON.stringify({
              type: 'dshd.git.rpc.request',
              requestId: 'git_nostub',
              action: 'git-status',
              cwd: '.',
            }),
          );
          const gitFail = await gitFailPromise;
          expect(gitFail.payload.ok).toBe(false);
          expect(gitFail.payload.code).toBe('RUNTIME_UNAVAILABLE');

          const hostFailPromise = nextWsJson(
            mobileWs,
            (m) => m.type === 'dshd.host.rpc.response' && m.payload?.requestId === 'host_nostub',
          );
          mobileWs.send(
            JSON.stringify({
              type: 'dshd.host.rpc.request',
              requestId: 'host_nostub',
              method: 'settings.describe',
              payload: {},
            }),
          );
          const hostFail = await hostFailPromise;
          expect(hostFail.payload.ok).toBe(false);
          expect(hostFail.payload.code).toBe('RUNTIME_UNAVAILABLE');

          // 4. Real-time devices.updated on register -> online -> cloud-share -> revoke
          const regUpdatePromise = nextWsJson(
            mobileWs,
            (m) => m.type === 'devices.updated' && m.action === 'registered',
          );
          const devReg = await apiJson(server.baseUrl, '/api/v1/devices/register', {
            method: 'POST',
            token,
            body: {
              spaceId: hubSpaceId,
              name: 'Mob-Linked-PC',
              machineId: MACHINE_M,
              platform: 'win32',
              arch: 'x64',
              clientVersion: '0.4.0',
              protocolVersion: '1.0',
            },
          });
          const devId = devReg.json.data.deviceId as string;
          const devSecret = devReg.json.data.deviceSecret as string;
          const regUpdate = await regUpdatePromise;
          expect(regUpdate.deviceId).toBe(devId);
          expect(regUpdate.devices.length).toBe(1);

          // Connect PC tunnel -> online broadcast
          const onlineUpdatePromise = nextWsJson(
            mobileWs,
            (m) => m.type === 'devices.updated' && m.action === 'online',
          );
          const pcWs = new WebSocket(`${server.wsBaseUrl}/api/v1/devices/tunnel`);
          await waitForWsOpen(pcWs);
          pcWs.on('message', (raw) => {
            const frame = JSON.parse(raw.toString('utf8'));
            if (frame.type === 'rpc.request' && frame.method === 'host.dshBots.read') {
              pcWs.send(
                JSON.stringify({
                  type: 'rpc.response',
                  rpcId: frame.rpcId,
                  ok: true,
                  result: { memory: 'peer-bot-memory-ok' },
                }),
              );
            }
          });
          const pcAck = nextWsJson(pcWs, (m) => m.type === 'device.hello_ack');
          pcWs.send(
            JSON.stringify({
              type: 'device.hello',
              deviceId: devId,
              deviceSecret: devSecret,
              machineId: MACHINE_M,
              hostname: 'mob-pc',
              clientVersion: '0.4.0',
              protocolVersion: '1.0',
              trustMode: 'enforce',
              sealIntact: true,
            }),
          );
          await pcAck;
          const onlineUpdate = await onlineUpdatePromise;
          expect(onlineUpdate.updatedAtMs).toBeGreaterThanOrEqual(regUpdate.updatedAtMs);

          // Enable cloud-share -> cloud_share_updated broadcast
          const shareUpdatePromise = nextWsJson(
            mobileWs,
            (m) => m.type === 'devices.updated' && m.action === 'cloud_share_updated',
          );
          await apiJson(server.baseUrl, `/api/v1/spaces/${hubSpaceId}/devices/${devId}/cloud-share`, {
            method: 'PUT',
            token,
            body: { enabled: true, machineId: MACHINE_M },
          });
          const shareUpdate = await shareUpdatePromise;
          expect(shareUpdate.device.cloudShareEnabled).toBe(true);

          // Sync peer bot into RAM
          const localBotId = 'bot_local_99';
          const peerBotId = `peer~${MACHINE_M}~${localBotId}`;
          pcWs.send(
            JSON.stringify({
              type: 'share.catalog_sync',
              machineId: MACHINE_M,
              deviceId: devId,
              hostName: 'mob-pc',
              platform: 'win32',
              generatedAtMs: Date.now(),
              workspaces: [],
              sessions: [],
              bots: [{ id: localBotId, name: 'Peer Bot 99', status: 'online' }],
            }),
          );
          await new Promise((r) => setTimeout(r, 40));

          // Start mock cloud runtime so dshBots.rpc hits /dsh-bots/rpc AND merges peer bots
          await apiJson(server.baseUrl, `/api/v1/spaces/${hubSpaceId}/runtime/start`, {
            method: 'POST',
            token,
            body: { mode: 'self_hosted_process' },
          });

          // 5. dshBots.rpc bots.list -> hits upstream /dsh-bots/rpc AND merges live peer bot
          const botsListPromise = nextWsJson(
            mobileWs,
            (m) => m.type === 'dshd.host.rpc.response' && m.payload?.requestId === 'bots_list_1',
          );
          mobileWs.send(
            JSON.stringify({
              type: 'dshd.host.rpc.request',
              requestId: 'bots_list_1',
              method: 'dshBots.rpc',
              payload: { method: 'bots.list', params: {} },
            }),
          );
          const botsListResp = await botsListPromise;
          expect(botsListResp.payload.ok).toBe(true);
          expect(botRequests.some((r) => r.url === '/dsh-bots/rpc')).toBe(true);
          const botIds = (botsListResp.payload.value.bots as any[]).map((b) => b.id);
          expect(botIds).toContain('bot_cloud_1');
          expect(botIds).toContain(peerBotId);

          // Direct peer bot RPC via Mobile Gateway -> routePeerBotRpc
          const peerBotReadPromise = nextWsJson(
            mobileWs,
            (m) => m.type === 'dshd.host.rpc.response' && m.payload?.requestId === 'bots_peer_read',
          );
          mobileWs.send(
            JSON.stringify({
              type: 'dshd.host.rpc.request',
              requestId: 'bots_peer_read',
              method: 'dshBots.rpc',
              payload: { method: 'bots.memory.read', params: { botId: peerBotId } },
            }),
          );
          const peerBotRead = await peerBotReadPromise;
          expect(peerBotRead.payload.ok).toBe(true);
          expect(peerBotRead.payload.value.memory).toBe('peer-bot-memory-ok');

          // 6. dshBots.events.subscribe -> receives bot.events_changed -> unsubscribe
          const subAckPromise = nextWsJson(
            mobileWs,
            (m) => m.type === 'dshd.host.rpc.response' && m.payload?.requestId === 'bot_ev_sub',
          );
          mobileWs.send(
            JSON.stringify({
              type: 'dshBots.events.subscribe',
              requestId: 'bot_ev_sub',
              spaceId: hubSpaceId,
            }),
          );
          const subAck = await subAckPromise;
          expect(subAck.payload.ok).toBe(true);

          const botEvtPromise = nextWsJson(mobileWs, (m) => m.type === 'dshBots.events.frame');
          pcWs.send(
            JSON.stringify({
              type: 'bot.events_changed',
              machineId: MACHINE_M,
              event: { type: 'bots:changed', botId: localBotId, reason: 'message' },
            }),
          );
          const botEvt = await botEvtPromise;
          expect(botEvt.payload.botId).toBe(peerBotId);

          const unsubAckPromise = nextWsJson(
            mobileWs,
            (m) => m.type === 'dshd.host.rpc.response' && m.payload?.requestId === 'bot_ev_unsub',
          );
          mobileWs.send(
            JSON.stringify({
              type: 'dshBots.events.unsubscribe',
              requestId: 'bot_ev_unsub',
              spaceId: hubSpaceId,
            }),
          );
          expect((await unsubAckPromise).payload.ok).toBe(true);

          // Revoke device -> devices.updated action=revoked pushed to mobile WS
          const revokeUpdatePromise = nextWsJson(
            mobileWs,
            (m) => m.type === 'devices.updated' && m.action === 'revoked',
          );
          await apiJson(server.baseUrl, `/api/v1/devices/${devId}/revoke`, {
            method: 'POST',
            token,
            body: { reason: 'done' },
          });
          const revokeUpdate = await revokeUpdatePromise;
          expect(revokeUpdate.revoked).toBe(true);

          pcWs.close();
          mobileWs.close();
        },
      );
    } finally {
      await mockUpstream.close();
    }
  });

  it('supports Workspace Location CAS, Worker & Session Hard-Stop, Spaces CRUD & Invitations, OAuth loopback redirects, WakeScheduler tickAllDueSpaces, and Prometheus metric normalization', async () => {
    const cancelCalls: any[] = [];
    const mockUpstream = await startMockBotHttpServer((req, body, res) => {
      if (req.url === '/api/session/cancel') {
        cancelCalls.push(body);
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ ok: true }));
        return;
      }
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ ok: true }));
    });

    try {
      await withTempCloudServer(
        {
          config: { wakeSchedulerIntervalMs: 0, authGcIntervalMs: 0 },
          customDrivers: {
            self_hosted_process: createMockUpstreamDriver(mockUpstream.baseUrl),
          },
        },
        async ({ server }) => {
          const ownerReg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
            method: 'POST',
            body: { username: 'opsowner', email: 'opsowner@example.com', password: 'password123' },
          });
          const ownerToken = ownerReg.json.data.accessToken as string;
          const ownerId = ownerReg.json.data.user.id as string;
          const hubSpaceId = ownerReg.json.data.accountHubSpaceId as string;

          const memberReg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
            method: 'POST',
            body: { username: 'opsmember', email: 'opsmember@example.com', password: 'password123' },
          });
          const memberToken = memberReg.json.data.accessToken as string;

          // 1. Workspace Location CAS (both Space-scoped and /api/v1/workspaces/location-cas)
          const cas1 = await apiJson(
            server.baseUrl,
            `/api/v1/spaces/${hubSpaceId}/workspaces/location-cas`,
            {
              method: 'POST',
              token: ownerToken,
              headers: { 'idempotency-key': 'idem-cas-1' },
              body: {
                workspaceRef: 'git:acme/demo',
                expectedGeneration: 0,
                targetHostId: 'host_pc_1',
              },
            },
          );
          expect(cas1.status).toBe(200);
          expect(cas1.json.data.generation).toBe(1);
          expect(cas1.json.data.hostId).toBe('host_pc_1');
          expect(cas1.json.data.idempotentReplay).toBe(false);

          // Idempotency replay -> 200 idempotentReplay: true
          const cas1Replay = await apiJson(
            server.baseUrl,
            `/api/v1/spaces/${hubSpaceId}/workspaces/location-cas`,
            {
              method: 'POST',
              token: ownerToken,
              headers: { 'idempotency-key': 'idem-cas-1' },
              body: {
                workspaceRef: 'git:acme/demo',
                expectedGeneration: 0,
                targetHostId: 'host_pc_1',
              },
            },
          );
          expect(cas1Replay.status).toBe(200);
          expect(cas1Replay.json.data.idempotentReplay).toBe(true);

          // Idempotency key with different body -> 409 IDEMPOTENCY_DIGEST_MISMATCH
          const cas1Mismatch = await apiJson(
            server.baseUrl,
            `/api/v1/spaces/${hubSpaceId}/workspaces/location-cas`,
            {
              method: 'POST',
              token: ownerToken,
              headers: { 'idempotency-key': 'idem-cas-1' },
              body: {
                workspaceRef: 'git:acme/demo',
                expectedGeneration: 0,
                targetHostId: 'host_pc_other',
              },
            },
          );
          expect(cas1Mismatch.status).toBe(409);
          expect(cas1Mismatch.json.error.code).toBe('IDEMPOTENCY_DIGEST_MISMATCH');

          // Top-level /api/v1/workspaces/location-cas CAS conflict (stale generation -> 409)
          const casConflict = await apiJson(server.baseUrl, '/api/v1/workspaces/location-cas', {
            method: 'POST',
            token: ownerToken,
            body: {
              spaceId: hubSpaceId,
              workspaceRef: 'git:acme/demo',
              expectedGeneration: 0,
              targetHostId: 'host_pc_2',
            },
          });
          expect(casConflict.status).toBe(409);
          expect(casConflict.json.error.code).toBe('LOCATION_CAS_CONFLICT');
          expect((casConflict.json as any).currentLocation.hostId).toBe('host_pc_1');

          // Valid move generation 1 -> 2 via /api/v1/workspaces/location-cas
          const cas2 = await apiJson(server.baseUrl, '/api/v1/workspaces/location-cas', {
            method: 'POST',
            token: ownerToken,
            body: {
              spaceId: hubSpaceId,
              workspaceRef: 'git:acme/demo',
              expectedHostId: 'host_pc_1',
              expectedGeneration: 1,
              targetHostId: 'host_pc_2',
            },
          });
          expect(cas2.status).toBe(200);
          expect(cas2.json.data.generation).toBe(2);
          expect(cas2.json.data.hostId).toBe('host_pc_2');

          // Non-member -> 403; stale authEpoch -> 401
          const casForbidden = await apiJson(
            server.baseUrl,
            `/api/v1/spaces/${hubSpaceId}/workspaces/location-cas`,
            {
              method: 'POST',
              token: memberToken,
              body: {
                workspaceRef: 'git:acme/demo',
                expectedGeneration: 2,
                targetHostId: 'host_pc_3',
              },
            },
          );
          expect(casForbidden.status).toBe(403);

          const casStaleEpoch = await apiJson(server.baseUrl, '/api/v1/workspaces/location-cas', {
            method: 'POST',
            token: ownerToken,
            body: {
              spaceId: hubSpaceId,
              workspaceRef: 'git:acme/demo',
              expectedGeneration: 2,
              targetHostId: 'host_pc_3',
              authEpoch: 99,
            },
          });
          expect(casStaleEpoch.status).toBe(401);
          expect(casStaleEpoch.json.error.code).toBe('AUTH_EPOCH_STALE');

          // 2. Session & Worker Hard-Stop with Idempotency-Key
          await apiJson(server.baseUrl, `/api/v1/spaces/${hubSpaceId}/runtime/start`, {
            method: 'POST',
            token: ownerToken,
            body: { mode: 'self_hosted_process' },
          });
          const ses = server.ctx.services.session.createSession(ownerId, hubSpaceId, {
            title: 'Stop Me',
          });

          const stopSes1 = await apiJson(
            server.baseUrl,
            `/api/v1/spaces/${hubSpaceId}/sessions/${ses.sessionId}/stop`,
            {
              method: 'POST',
              token: ownerToken,
              headers: { 'idempotency-key': 'stop-ses-k1' },
              body: { reason: 'user_cancel' },
            },
          );
          expect(stopSes1.status).toBe(200);
          expect(stopSes1.json.data.stopped).toBe(true);
          expect(stopSes1.json.data.upstreamCancelled).toBe(true);
          expect(stopSes1.json.data.idempotentReplay).toBe(false);

          const stopSesReplay = await apiJson(
            server.baseUrl,
            `/api/v1/spaces/${hubSpaceId}/sessions/${ses.sessionId}/stop`,
            {
              method: 'POST',
              token: ownerToken,
              headers: { 'idempotency-key': 'stop-ses-k1' },
              body: { reason: 'user_cancel' },
            },
          );
          expect(stopSesReplay.status).toBe(200);
          expect(stopSesReplay.json.data.idempotentReplay).toBe(true);

          const stopWorker1 = await apiJson(server.baseUrl, '/api/v1/workers/dsp_test_001/stop', {
            method: 'POST',
            token: ownerToken,
            headers: { 'idempotency-key': 'stop-wrk-k1' },
            body: { spaceId: hubSpaceId, sessionId: null, machineRef: null, reason: 'abort' },
          });
          expect(stopWorker1.status).toBe(200);
          expect(stopWorker1.json.data.stopped).toBe(true);
          expect(stopWorker1.json.data.dispatchId).toBe('dsp_test_001');
          expect(stopWorker1.json.data.upstreamCancelled).toBe(false);

          const stopWorkerWithSes = await apiJson(
            server.baseUrl,
            '/api/v1/workers/dsp_test_002/stop',
            {
              method: 'POST',
              token: ownerToken,
              body: { spaceId: hubSpaceId, sessionId: ses.sessionId, reason: 'abort_session' },
            },
          );
          expect(stopWorkerWithSes.status).toBe(200);
          expect(stopWorkerWithSes.json.data.upstreamCancelled).toBe(true);
          expect(cancelCalls.length).toBeGreaterThanOrEqual(2);

          const stopWorkerReplay = await apiJson(
            server.baseUrl,
            '/api/v1/workers/dsp_test_001/stop',
            {
              method: 'POST',
              token: ownerToken,
              headers: { 'idempotency-key': 'stop-wrk-k1' },
              body: { spaceId: hubSpaceId, sessionId: null, machineRef: null, reason: 'abort' },
            },
          );
          expect(stopWorkerReplay.status).toBe(200);
          expect(stopWorkerReplay.json.data.idempotentReplay).toBe(true);

          // 3. Spaces CRUD + blocking personal Account Hub deletion + Team Space Invitations
          const delPersonal = await apiJson(server.baseUrl, `/api/v1/spaces/${hubSpaceId}`, {
            method: 'DELETE',
            token: ownerToken,
          });
          expect(delPersonal.status).toBe(403);

          const createTeam = await apiJson(server.baseUrl, '/api/v1/spaces', {
            method: 'POST',
            token: ownerToken,
            body: { name: 'Team Ops' },
          });
          expect(createTeam.status).toBe(201);
          const teamId = createTeam.json.data.id as string;

          const patchTeam = await apiJson(server.baseUrl, `/api/v1/spaces/${teamId}`, {
            method: 'PATCH',
            token: ownerToken,
            body: { name: 'Team Ops Renamed' },
          });
          expect(patchTeam.status).toBe(200);
          expect(patchTeam.json.data.name).toBe('Team Ops Renamed');

          const createInv = await apiJson(server.baseUrl, `/api/v1/spaces/${teamId}/invitations`, {
            method: 'POST',
            token: ownerToken,
            body: { role: 'member', maxUses: 2, expiresInSec: 3600 },
          });
          expect(createInv.status).toBe(201);
          const invCode = createInv.json.data.code as string;
          const invId = createInv.json.data.id as string;

          const listInv = await apiJson(server.baseUrl, `/api/v1/spaces/${teamId}/invitations`, {
            method: 'GET',
            token: ownerToken,
          });
          expect(listInv.status).toBe(200);
          expect(listInv.json.data.items.some((i: any) => i.id === invId)).toBe(true);

          // Accept invitation at static route POST /api/v1/spaces/invitations/accept
          const acceptInv = await apiJson(server.baseUrl, '/api/v1/spaces/invitations/accept', {
            method: 'POST',
            token: memberToken,
            body: { code: invCode },
          });
          expect(acceptInv.status).toBe(200);
          expect(acceptInv.json.data.space.id).toBe(teamId);
          expect(acceptInv.json.data.membership.spaceId).toBe(teamId);

          // Revoke invitation & delete team space
          const delInv = await apiJson(
            server.baseUrl,
            `/api/v1/spaces/${teamId}/invitations/${invId}`,
            { method: 'DELETE', token: ownerToken },
          );
          expect(delInv.status).toBe(200);

          const delTeam = await apiJson(server.baseUrl, `/api/v1/spaces/${teamId}`, {
            method: 'DELETE',
            token: ownerToken,
          });
          expect(delTeam.status).toBe(200);

          // 4. OAuth loopback /callback & /oauth/callback redirect URI acceptance
          const { codeChallenge } = createPkcePair();
          for (const uri of [
            'http://127.0.0.1:43210/callback',
            'http://localhost:43210/oauth/callback',
            'http://[::1]:43210/auth/callback',
          ]) {
            const authz = await fetch(
              `${server.baseUrl}/auth/authorize?client_id=wisle-desktop&redirect_uri=${encodeURIComponent(uri)}&code_challenge=${codeChallenge}&code_challenge_method=S256&state=st_loop`,
            );
            expect(authz.status).toBe(200);
          }

          // 5. BotWakeScheduler.tickAllDueSpaces runs due schedules cleanly
          if (server.ctx.dbHandle.dialect === 'sqlite') {
            server.ctx.dbHandle.db
              .insert(botWakeSchedules)
              .values({
                spaceId: hubSpaceId,
                botId: 'bot_ops_1',
                automationId: 'auto_ops_1',
                nextRunAtMs: Date.now() - 1000,
                enabled: true,
                definitionVersion: 1,
                updatedAtMs: Date.now(),
              })
              .run();
          }
          const wakeSummary = await server.ctx.services.botWakeScheduler.tickAllDueSpaces(
            Date.now(),
          );
          expect(wakeSummary.spacesScanned).toBeGreaterThanOrEqual(1);

          // 6. Prometheus metrics normalization for peer~... & mch_...
          expect(
            normalizeMetricPath(`/api/v1/spaces/${hubSpaceId}/sessions/peer~${MACHINE_M}~ses:foo/stop`),
          ).toBe('/api/v1/spaces/:id/sessions/:id/stop');
          expect(
            normalizeMetricPath(`/api/v1/spaces/${hubSpaceId}/devices/${MACHINE_M}/cloud-share`),
          ).toBe('/api/v1/spaces/:id/devices/:id/cloud-share');
          expect(
            normalizeMetricPath(`/spaces/${hubSpaceId}/api/sessions/peer~${MACHINE_M}~ses:foo`),
          ).toBe('/spaces/:spaceId/api/*');
        },
      );
    } finally {
      await mockUpstream.close();
    }
  });
});
