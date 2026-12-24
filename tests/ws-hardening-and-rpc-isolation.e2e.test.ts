import { createConnection } from 'node:net';
import { EventEmitter } from 'node:events';
import type { IncomingMessage } from 'node:http';
import { describe, expect, it, vi } from 'vitest';
import WebSocket from 'ws';
import { DeviceTunnelRegistry } from '../src/modules/devices/registry.js';
import {
  apiJson,
  nextWsJson,
  waitForWsClose,
  waitForWsOpen,
  withTempCloudServer,
} from './helpers.js';

async function registerUserAndSpace(baseUrl: string, username: string) {
  const email = `${username}@example.com`;
  const reg = await apiJson(baseUrl, '/api/v1/auth/register', {
    method: 'POST',
    body: {
      username,
      email,
      password: 'Password123!',
      displayName: username,
    },
  });
  expect(reg.status).toBe(201);
  return {
    token: reg.json.data.accessToken as string,
    userId: reg.json.data.user.id as string,
    spaceId: reg.json.data.defaultSpace.id as string,
  };
}

const MACHINE_PROXY_429 = 'mch_11112222333344445555666677778888';
const MACHINE_WS_MUX = 'mch_22223333444455556666777788889999';
const MACHINE_LARGE_IMG = 'mch_3333444455556666777788889999aaaa';

async function registerAndConnectDevice(
  baseUrl: string,
  wsBaseUrl: string,
  token: string,
  spaceId: string,
  name: string,
  options?: {
    machineId?: string;
    enableCloudShare?: boolean;
    sessions?: Array<{ sessionId: string; workspaceId: string; title?: string }>;
    bots?: Array<{ id: string; name: string }>;
  },
) {
  const reg = await apiJson(baseUrl, '/api/v1/devices/register', {
    method: 'POST',
    token,
    body: {
      spaceId,
      name,
      platform: 'linux',
      arch: 'x64',
      clientVersion: '0.4.0',
      protocolVersion: '1.0',
      ...(options?.machineId ? { machineId: options.machineId } : {}),
    },
  });
  expect(reg.status).toBe(201);
  const deviceId = (reg.json.data.deviceId ?? reg.json.data.device?.id) as string;
  const deviceSecret = reg.json.data.deviceSecret as string;

  if (options?.enableCloudShare && options.machineId) {
    const shareRes = await apiJson(
      baseUrl,
      `/api/v1/spaces/${spaceId}/devices/${deviceId}/cloud-share`,
      {
        method: 'PUT',
        token,
        body: {
          enabled: true,
          machineId: options.machineId,
          shareCapabilities: ['conversations', 'workspaces', 'bots', 'streams'],
        },
      },
    );
    expect(shareRes.status).toBe(200);
  }

  const ws = new WebSocket(`${wsBaseUrl}/api/v1/devices/tunnel`);
  await waitForWsOpen(ws);
  const ackPromise = nextWsJson(ws, (m) => m.type === 'device.hello_ack');
  ws.send(
    JSON.stringify({
      type: 'device.hello',
      deviceId,
      deviceSecret,
      clientVersion: '0.4.0',
      protocolVersion: '1.0',
      ...(options?.machineId ? { machineId: options.machineId } : {}),
      ...(options?.enableCloudShare
        ? {
            cloudShareEnabled: true,
            shareCapabilities: ['conversations', 'workspaces', 'bots', 'streams'],
          }
        : {}),
    }),
  );
  await ackPromise;

  if (options?.enableCloudShare && options.machineId) {
    const sessions = options.sessions ?? [];
    const workspaceIds = Array.from(new Set(sessions.map((s) => s.workspaceId)));
    ws.send(
      JSON.stringify({
        type: 'share.catalog_sync',
        machineId: options.machineId,
        deviceId,
        hostName: `${name}.local`,
        platform: 'linux',
        generatedAtMs: Date.now(),
        workspaces: workspaceIds.map((workspaceId) => ({
          workspaceId,
          title: `Workspace ${workspaceId}`,
          path: `/repo/${workspaceId}`,
          sessionIds: sessions.filter((s) => s.workspaceId === workspaceId).map((s) => s.sessionId),
        })),
        sessions: sessions.map((s) => ({
          sessionId: s.sessionId,
          workspaceId: s.workspaceId,
          cwd: `/repo/${s.workspaceId}`,
          updatedAtMs: Date.now(),
          projections: { asOfSeq: 1, values: { title: s.title ?? s.sessionId } },
        })),
        bots: (options.bots ?? []).map((b) => ({
          id: b.id,
          name: b.name,
          status: 'online',
        })),
      }),
    );
    await new Promise((r) => setTimeout(r, 60));
  }

  return { deviceId, deviceSecret, ws };
}

/**
 * Performs an HTTP WebSocket upgrade over raw TCP, sends raw frame bytes, and waits for closure.
 */
function sendRawWsFramesAfterUpgrade(
  baseUrl: string,
  path: string,
  rawFrameBytes: Buffer,
  options: { subprotocol?: string; authorization?: string; delayMs?: number } = {},
): Promise<{ upgraded: boolean; closed: boolean }> {
  const parsed = new URL(baseUrl);
  const host = parsed.hostname;
  const port = Number(parsed.port);

  return new Promise((resolve) => {
    let upgraded = false;
    let headerBuf = '';
    const socket = createConnection({ host, port }, () => {
      const headers = [
        `GET ${path} HTTP/1.1`,
        `Host: ${host}:${port}`,
        'Upgrade: websocket',
        'Connection: Upgrade',
        'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==',
        'Sec-WebSocket-Version: 13',
      ];
      if (options.subprotocol) {
        headers.push(`Sec-WebSocket-Protocol: ${options.subprotocol}`);
      }
      if (options.authorization) {
        headers.push(`Authorization: ${options.authorization}`);
      }
      headers.push('', '');
      socket.write(headers.join('\r\n'));
    });

    const timeout = setTimeout(() => {
      socket.destroy();
      resolve({ upgraded, closed: false });
    }, 3000);

    socket.on('data', (chunk: Buffer) => {
      if (!upgraded) {
        headerBuf += chunk.toString('latin1');
        if (headerBuf.includes('\r\n\r\n')) {
          upgraded = headerBuf.startsWith('HTTP/1.1 101');
          if (upgraded) {
            if (options.delayMs && options.delayMs > 0) {
              setTimeout(() => {
                if (!socket.destroyed) {
                  socket.write(rawFrameBytes);
                }
              }, options.delayMs);
            } else {
              socket.write(rawFrameBytes);
            }
          } else {
            clearTimeout(timeout);
            socket.destroy();
            resolve({ upgraded: false, closed: true });
          }
        }
      }
    });

    socket.on('close', () => {
      clearTimeout(timeout);
      resolve({ upgraded, closed: true });
    });

    socket.on('error', () => {
      clearTimeout(timeout);
      resolve({ upgraded, closed: true });
    });
  });
}

describe('WebSocket connection error handling, payload limits, and per-device RPC isolation', () => {
  it('handles oversized and malformed frames across all WS endpoints without crashing or disrupting healthy sessions', async () => {
    const uncaughtErrors: Error[] = [];
    const onUncaught = (err: Error) => {
      uncaughtErrors.push(err);
    };
    process.on('uncaughtException', onUncaught);

    try {
      await withTempCloudServer(
        {
          config: {
            wsRelayMaxPayloadBytes: 64 * 1024,
            maxProxyBodyBytes: 64 * 1024,
            wsPreAuthMaxBytes: 128 * 1024,
          },
        },
        async ({ server }) => {
          const user = await registerUserAndSpace(server.baseUrl, 'ws_resilience_user');
          const { ws: healthyDeviceWs } = await registerAndConnectDevice(
            server.baseUrl,
            server.wsBaseUrl,
            user.token,
            user.spaceId,
            'healthy-dev',
            {
              machineId: MACHINE_WS_MUX,
              enableCloudShare: true,
              sessions: [{ sessionId: 'ses_mux_keepalive', workspaceId: 'ws_mux_keepalive' }],
            },
          );

          const healthyMobileWs = new WebSocket(`${server.wsBaseUrl}/mobile/v2/ws`, ['wisle.v1'], {
            headers: { authorization: `Bearer ${user.token}` },
          });
          const healthyHelloPromise = nextWsJson(
            healthyMobileWs,
            (m) => m.type === 'mobile.hello_ack',
          );
          await waitForWsOpen(healthyMobileWs);
          await healthyHelloPromise;

          const oversizedPayload = 'A'.repeat(80 * 1024);
          // 1. Oversized frames (> maxPayload) against all 3 endpoints must close with 1009
          const endpoints: Array<{ path: string; protocols?: string[]; needsAuth?: boolean }> = [
            { path: '/api/v1/devices/tunnel' },
            { path: '/mobile/v2/ws', protocols: ['wisle.v1'] },
            { path: `/spaces/${user.spaceId}/api/remote.mux`, protocols: ['wisle.v1'], needsAuth: true },
          ];

          for (const ep of endpoints) {
            const client = new WebSocket(`${server.wsBaseUrl}${ep.path}`, ep.protocols, {
              headers: ep.needsAuth ? { authorization: `Bearer ${user.token}` } : undefined,
            });
            client.on('error', () => {});
            const closePromise = waitForWsClose(client);
            await waitForWsOpen(client);
            client.send(oversizedPayload);
            const closed = await closePromise;
            expect(closed.code).toBe(1009);
          }

          // 2. Malformed frames: invalid RSV1 bit set (0xc1) and invalid UTF-8 payload (0xff 0xfe)
          const invalidRsvFrame = Buffer.from([0xc1, 0x80, 0x00, 0x00, 0x00, 0x00]);
          const invalidUtf8Frame = Buffer.from([0x81, 0x82, 0x00, 0x00, 0x00, 0x00, 0xff, 0xfe]);

          for (const ep of endpoints) {
            const rsvRes = await sendRawWsFramesAfterUpgrade(
              server.baseUrl,
              ep.path,
              invalidRsvFrame,
              {
                subprotocol: ep.protocols?.[0],
                authorization: ep.needsAuth ? `Bearer ${user.token}` : undefined,
                delayMs: ep.needsAuth ? 50 : 0,
              },
            );
            expect(rsvRes.upgraded).toBe(true);
            expect(rsvRes.closed).toBe(true);

            const utf8Res = await sendRawWsFramesAfterUpgrade(
              server.baseUrl,
              ep.path,
              invalidUtf8Frame,
              {
                subprotocol: ep.protocols?.[0],
                authorization: ep.needsAuth ? `Bearer ${user.token}` : undefined,
                delayMs: ep.needsAuth ? 50 : 0,
              },
            );
            expect(utf8Res.upgraded).toBe(true);
            expect(utf8Res.closed).toBe(true);
          }

          // 3. Verify healthy concurrent device tunnel & mobile gateway sessions still work
          const pongPromise = nextWsJson(healthyDeviceWs, (m) => m.type === 'device.pong');
          healthyDeviceWs.send(JSON.stringify({ type: 'device.ping', seq: 7 }));
          const pong = await pongPromise;
          expect(pong.seq).toBe(7);

          const mobilePongPromise = nextWsJson(healthyMobileWs, (m) => m.type === 'mobile.pong');
          healthyMobileWs.send(JSON.stringify({ type: 'mobile.ping', seq: 9 }));
          const mobilePong = await mobilePongPromise;
          expect(mobilePong.seq).toBe(9);

          healthyDeviceWs.close();
          healthyMobileWs.close();
          await Promise.all([waitForWsClose(healthyDeviceWs), waitForWsClose(healthyMobileWs)]);
        },
      );
      expect(uncaughtErrors).toHaveLength(0);
    } finally {
      process.off('uncaughtException', onUncaught);
    }
  });

  it('catches client socket errors during SpaceWsProxyService async auth/upstream window without leaking stream refcount', async () => {
    await withTempCloudServer({}, async ({ server }) => {
      const user = await registerUserAndSpace(server.baseUrl, 'mux_early_err_user');
      const { auth, runtime, spaceWsProxy } = server.ctx.services;

      // Case A: error during verifyBearerToken await
      const realVerified = await auth.verifyBearerToken(user.token);
      let resolveVerify!: (v: Awaited<ReturnType<typeof auth.verifyBearerToken>>) => void;
      const verifySpy = vi.spyOn(auth, 'verifyBearerToken').mockImplementationOnce(
        () =>
          new Promise((resolve) => {
            resolveVerify = resolve;
          }),
      );

      const fakeSocketA = Object.assign(new EventEmitter(), {
        readyState: WebSocket.OPEN as number,
        close: vi.fn(),
        terminate: vi.fn(() => {
          (fakeSocketA as { readyState: number }).readyState = WebSocket.CLOSED;
        }),
      });

      const reqA = {
        url: `/spaces/${user.spaceId}/api/remote.mux`,
        headers: { authorization: `Bearer ${user.token}` },
      } as IncomingMessage;

      const handlePromiseA = spaceWsProxy.handleMuxConnection(
        fakeSocketA as unknown as WebSocket,
        reqA,
        user.spaceId,
      );
      expect(() => {
        fakeSocketA.emit('error', new Error('early socket error during auth'));
      }).not.toThrow();
      resolveVerify(realVerified);
      await handlePromiseA;
      verifySpy.mockRestore();

      // Case B: error during ensureUpstreamForSpace await -> stream refcount stays 0
      let acquiredCount = 0;
      let releasedCount = 0;
      let resolveUpstream!: (v: any) => void;
      const ensureSpy = vi.spyOn(runtime, 'ensureUpstreamForSpace').mockImplementationOnce(
        () =>
          new Promise((resolve) => {
            resolveUpstream = resolve;
          }),
      );
      const acquireSpy = vi.spyOn(runtime, 'acquireUpstreamStream').mockImplementation(() => {
        acquiredCount += 1;
        return () => {
          releasedCount += 1;
        };
      });

      const fakeSocketB = Object.assign(new EventEmitter(), {
        readyState: WebSocket.OPEN as number,
        close: vi.fn(),
        terminate: vi.fn(() => {
          (fakeSocketB as { readyState: number }).readyState = WebSocket.CLOSED;
        }),
      });

      const handlePromiseB = spaceWsProxy.handleMuxConnection(
        fakeSocketB as unknown as WebSocket,
        reqA,
        user.spaceId,
      );
      // Wait a tick for verifyBearerToken to resolve and reach ensureUpstreamForSpace
      await new Promise((r) => setTimeout(r, 20));
      expect(() => {
        fakeSocketB.emit('error', new Error('early socket error during upstream setup'));
      }).not.toThrow();
      resolveUpstream({
        spaceId: user.spaceId,
        mode: 'self_hosted_process',
        state: 'running',
        upstreamBaseUrl: 'http://127.0.0.1:19999',
      });
      await handlePromiseB;
      expect(acquiredCount - releasedCount).toBe(0);

      ensureSpy.mockRestore();
      acquireSpy.mockRestore();
    });
  });

  it('isolates in-flight RPCs per device and rejects mismatched device or stale socket frames', async () => {
    await withTempCloudServer({}, async ({ server }) => {
      const userA = await registerUserAndSpace(server.baseUrl, 'tenant_a_rpc');
      const userB = await registerUserAndSpace(server.baseUrl, 'tenant_b_rpc');

      const devA = await registerAndConnectDevice(
        server.baseUrl,
        server.wsBaseUrl,
        userA.token,
        userA.spaceId,
        'device-a',
      );
      const devB = await registerAndConnectDevice(
        server.baseUrl,
        server.wsBaseUrl,
        userB.token,
        userB.spaceId,
        'device-b',
      );

      const warnSpy = vi.spyOn(console, 'warn').mockImplementation(() => {});
      const receivedStreams: string[] = [];

      try {
        const reqOnDeviceA = nextWsJson(devA.ws, (m) => m.type === 'rpc.request');
        const rpcPromiseA = server.ctx.services.devices.dispatchDeviceRpc({
          actorUserId: userA.userId,
          deviceId: devA.deviceId,
          rpcId: 'shared_rpc_001',
          method: 'git.status',
          params: { msg: 'hello-a' },
          timeoutMs: 5000,
          onStream: (frame) => {
            receivedStreams.push(frame.data);
          },
        });

        const rpcReq = await reqOnDeviceA;
        expect(rpcReq.rpcId).toBe('shared_rpc_001');

        // Device B sends rpc.stream and rpc.response with Device A's rpcId
        devB.ws.send(
          JSON.stringify({
            type: 'rpc.stream',
            rpcId: 'shared_rpc_001',
            seq: 1,
            channel: 'stdout',
            data: 'unexpected-stream-from-b',
          }),
        );
        devB.ws.send(
          JSON.stringify({
            type: 'rpc.response',
            rpcId: 'shared_rpc_001',
            ok: true,
            result: { from: 'device-b', secret: 'should-not-log' },
          }),
        );

        await new Promise((r) => setTimeout(r, 80));

        // Device A's RPC must still be pending and unpolluted
        expect(receivedStreams).toEqual([]);
        expect(server.ctx.services.devices.registry.listActiveRpcs(devA.deviceId)).toHaveLength(1);

        // Verify structured warning log emitted immediately for first drop without payload data
        const droppedLogs = warnSpy.mock.calls
          .map((call) => {
            try {
              return JSON.parse(String(call[0]));
            } catch {
              return null;
            }
          })
          .filter((entry) => entry?.event === 'device_rpc_frame_dropped');
        expect(droppedLogs.length).toBe(1);
        expect(droppedLogs[0].senderDeviceId).toBe(devB.deviceId);
        expect(droppedLogs[0].rpcId).toBe('shared_rpc_001');
        expect(droppedLogs[0].droppedCount).toBe(1);
        expect(JSON.stringify(droppedLogs)).not.toContain('should-not-log');

        // Now Device A sends its real stream + response
        devA.ws.send(
          JSON.stringify({
            type: 'rpc.stream',
            rpcId: 'shared_rpc_001',
            seq: 1,
            channel: 'stdout',
            data: 'real-stream-from-a',
          }),
        );
        devA.ws.send(
          JSON.stringify({
            type: 'rpc.response',
            rpcId: 'shared_rpc_001',
            ok: true,
            result: { from: 'device-a' },
          }),
        );

        const resultA = await rpcPromiseA;
        expect(resultA).toEqual({ from: 'device-a' });
        expect(receivedStreams).toEqual(['real-stream-from-a']);

        // Stale socket check directly on DeviceTunnelRegistry
        const unitRegistry = new DeviceTunnelRegistry();
        const oldSocket = { readyState: 1, send: vi.fn(), close: vi.fn() } as unknown as WebSocket;
        const newSocket = { readyState: 1, send: vi.fn(), close: vi.fn() } as unknown as WebSocket;
        unitRegistry.registerConnection({
          deviceId: 'dev_stale_check',
          spaceId: 'spc_1',
          ownerUserId: 'usr_1',
          clientVersion: '0.4.0',
          trustMode: 'enforce',
          sealIntact: true,
          socket: oldSocket,
          connectedAtMs: Date.now(),
          lastHeartbeatMs: Date.now(),
          activeJobs: 0,
        });
        // Replace with newer connection
        unitRegistry.registerConnection({
          deviceId: 'dev_stale_check',
          spaceId: 'spc_1',
          ownerUserId: 'usr_1',
          clientVersion: '0.4.0',
          trustMode: 'enforce',
          sealIntact: true,
          socket: newSocket,
          connectedAtMs: Date.now(),
          lastHeartbeatMs: Date.now(),
          activeJobs: 0,
        });
        const newRpcPromise = unitRegistry.dispatchRpc({
          rpcId: 'rpc_fresh',
          deviceId: 'dev_stale_check',
          spaceId: 'spc_1',
          actorUserId: 'usr_1',
          executionOwnerId: 'usr_1',
          permissionTier: 'read-only',
          method: 'ping',
          params: {},
          timeoutMs: 5000,
        });
        // Old socket tries to answer new socket's RPC -> dropped
        unitRegistry.handleRpcResponse('dev_stale_check', oldSocket, {
          rpcId: 'rpc_fresh',
          ok: true,
          result: { stale: true },
        });
        expect(unitRegistry.listActiveRpcs('dev_stale_check')).toHaveLength(1);
        // Active socket answers -> succeeds
        unitRegistry.handleRpcResponse('dev_stale_check', newSocket, {
          rpcId: 'rpc_fresh',
          ok: true,
          result: { fresh: true },
        });
        await expect(newRpcPromise).resolves.toEqual({ fresh: true });
        unitRegistry.closeAll();
      } finally {
        warnSpy.mockRestore();
        devA.ws.close();
        devB.ws.close();
        await Promise.all([waitForWsClose(devA.ws), waitForWsClose(devB.ws)]);
      }
    });
  });

  it('enforces per-device (32) and global RPC concurrency caps, releases quota accurately, and allows identical rpcId across devices', async () => {
    // Part 1: Default per-device cap of 32 + same rpcId on two devices
    await withTempCloudServer({}, async ({ server }) => {
      const user = await registerUserAndSpace(server.baseUrl, 'rpc_cap_user');
      const dev1 = await registerAndConnectDevice(
        server.baseUrl,
        server.wsBaseUrl,
        user.token,
        user.spaceId,
        'cap-dev-1',
      );
      const dev2 = await registerAndConnectDevice(
        server.baseUrl,
        server.wsBaseUrl,
        user.token,
        user.spaceId,
        'cap-dev-2',
      );

      // Same rpcId across two different devices simultaneously
      const req1P = nextWsJson(dev1.ws, (m) => m.type === 'rpc.request' && m.rpcId === 'same_id');
      const req2P = nextWsJson(dev2.ws, (m) => m.type === 'rpc.request' && m.rpcId === 'same_id');

      const sameRpc1 = server.ctx.services.devices.dispatchDeviceRpc({
        actorUserId: user.userId,
        deviceId: dev1.deviceId,
        rpcId: 'same_id',
        method: 'git.status',
        params: { n: 1 },
        timeoutMs: 5000,
      });
      const sameRpc2 = server.ctx.services.devices.dispatchDeviceRpc({
        actorUserId: user.userId,
        deviceId: dev2.deviceId,
        rpcId: 'same_id',
        method: 'git.status',
        params: { n: 2 },
        timeoutMs: 5000,
      });
      await Promise.all([req1P, req2P]);

      dev1.ws.send(JSON.stringify({ type: 'rpc.response', rpcId: 'same_id', ok: true, result: { d: 1 } }));
      dev2.ws.send(JSON.stringify({ type: 'rpc.response', rpcId: 'same_id', ok: true, result: { d: 2 } }));
      expect(await sameRpc1).toEqual({ d: 1 });
      expect(await sameRpc2).toEqual({ d: 2 });

      // Fill 32 in-flight RPCs on dev1 (including 1 short-timeout RPC)
      const inFlight: Array<Promise<unknown>> = [];
      for (let i = 0; i < 32; i++) {
        const p = server.ctx.services.devices.dispatchDeviceRpc({
          actorUserId: user.userId,
          deviceId: dev1.deviceId,
          rpcId: `cap_${i}`,
          method: 'git.status',
          params: { i },
          timeoutMs: i === 31 ? 150 : 10_000,
        });
        // Attach catch to prevent unhandled rejection during test transitions
        p.catch(() => {});
        inFlight.push(p);
      }

      // 33rd RPC via REST must return HTTP 429 RATE_LIMITED (retryable: true)
      const cappedRes = await apiJson(server.baseUrl, `/api/v1/devices/${dev1.deviceId}/rpc`, {
        method: 'POST',
        token: user.token,
        body: { rpcId: 'cap_32', method: 'git.status', params: {}, timeoutMs: 2000 },
      });
      expect(cappedRes.status).toBe(429);
      expect(cappedRes.json.ok).toBe(false);
      expect(cappedRes.json.error.code).toBe('RATE_LIMITED');
      expect(cappedRes.json.error.retryable).toBe(true);

      // Release 3 slots via: (a) completion, (b) explicit cancel, (c) timeout
      dev1.ws.send(JSON.stringify({ type: 'rpc.response', rpcId: 'cap_0', ok: true, result: { done: 0 } }));
      await expect(inFlight[0]).resolves.toEqual({ done: 0 });

      const cancelRes = server.ctx.services.devices.cancelDeviceRpc(
        user.userId,
        dev1.deviceId,
        'cap_1',
        'TEST_CANCEL',
      );
      expect(cancelRes.cancelled).toBe(true);
      await expect(inFlight[1]).rejects.toMatchObject({ code: 'DEVICE_RPC_CANCELLED' });

      await expect(inFlight[31]).rejects.toMatchObject({ code: 'DEVICE_OFFLINE', status: 504 });

      // Now 3 slots are free -> dispatching a new RPC succeeds
      const newReqP = nextWsJson(dev1.ws, (m) => m.type === 'rpc.request' && m.rpcId === 'cap_after_release');
      const afterReleaseP = server.ctx.services.devices.dispatchDeviceRpc({
        actorUserId: user.userId,
        deviceId: dev1.deviceId,
        rpcId: 'cap_after_release',
        method: 'git.status',
        params: {},
        timeoutMs: 5000,
      });
      await newReqP;
      dev1.ws.send(
        JSON.stringify({ type: 'rpc.response', rpcId: 'cap_after_release', ok: true, result: { ok: true } }),
      );
      await expect(afterReleaseP).resolves.toEqual({ ok: true });

      // Complete all remaining RPCs and verify totalPendingRpcs returns to 0
      for (let i = 2; i < 31; i++) {
        dev1.ws.send(JSON.stringify({ type: 'rpc.response', rpcId: `cap_${i}`, ok: true, result: { i } }));
      }
      await Promise.allSettled(inFlight);
      expect(server.ctx.services.devices.registry.getTotalPendingRpcCount()).toBe(0);

      dev1.ws.close();
      dev2.ws.close();
      await Promise.all([waitForWsClose(dev1.ws), waitForWsClose(dev2.ws)]);
    });

    // Part 2: Global in-flight RPC cap
    await withTempCloudServer(
      {
        config: {
          maxInFlightRpcsPerDevice: 2,
          maxGlobalInFlightRpcs: 3,
        },
      },
      async ({ server }) => {
        const user = await registerUserAndSpace(server.baseUrl, 'global_cap_user');
        const devA = await registerAndConnectDevice(
          server.baseUrl,
          server.wsBaseUrl,
          user.token,
          user.spaceId,
          'gcap-a',
        );
        const devB = await registerAndConnectDevice(
          server.baseUrl,
          server.wsBaseUrl,
          user.token,
          user.spaceId,
          'gcap-b',
        );

        const p1 = server.ctx.services.devices.dispatchDeviceRpc({
          actorUserId: user.userId,
          deviceId: devA.deviceId,
          rpcId: 'g1',
          method: 'git.status',
          params: {},
          timeoutMs: 5000,
        });
        const p2 = server.ctx.services.devices.dispatchDeviceRpc({
          actorUserId: user.userId,
          deviceId: devA.deviceId,
          rpcId: 'g2',
          method: 'git.status',
          params: {},
          timeoutMs: 5000,
        });
        const p3 = server.ctx.services.devices.dispatchDeviceRpc({
          actorUserId: user.userId,
          deviceId: devB.deviceId,
          rpcId: 'g3',
          method: 'git.status',
          params: {},
          timeoutMs: 5000,
        });
        p1.catch(() => {});
        p2.catch(() => {});
        p3.catch(() => {});

        // Global count is 3 -> devB has only 1 in-flight (< per-device cap 2) but hits global cap 3
        const globalCapped = await apiJson(server.baseUrl, `/api/v1/devices/${devB.deviceId}/rpc`, {
          method: 'POST',
          token: user.token,
          body: { rpcId: 'g4', method: 'git.status', params: {}, timeoutMs: 2000 },
        });
        expect(globalCapped.status).toBe(429);
        expect(globalCapped.json.error.code).toBe('RATE_LIMITED');
        expect(globalCapped.json.error.retryable).toBe(true);

        // Complete g1 -> global count drops to 2 -> next RPC on devB succeeds
        devA.ws.send(JSON.stringify({ type: 'rpc.response', rpcId: 'g1', ok: true, result: { ok: 1 } }));
        await expect(p1).resolves.toEqual({ ok: 1 });

        const req4P = nextWsJson(devB.ws, (m) => m.type === 'rpc.request' && m.rpcId === 'g4_ok');
        const p4 = server.ctx.services.devices.dispatchDeviceRpc({
          actorUserId: user.userId,
          deviceId: devB.deviceId,
          rpcId: 'g4_ok',
          method: 'git.status',
          params: {},
          timeoutMs: 5000,
        });
        await req4P;

        devA.ws.send(JSON.stringify({ type: 'rpc.response', rpcId: 'g2', ok: true, result: { ok: 2 } }));
        devB.ws.send(JSON.stringify({ type: 'rpc.response', rpcId: 'g3', ok: true, result: { ok: 3 } }));
        devB.ws.send(JSON.stringify({ type: 'rpc.response', rpcId: 'g4_ok', ok: true, result: { ok: 4 } }));
        await Promise.all([p2, p3, p4]);
        expect(server.ctx.services.devices.registry.getTotalPendingRpcCount()).toBe(0);

        devA.ws.close();
        devB.ws.close();
        await Promise.all([waitForWsClose(devA.ws), waitForWsClose(devB.ws)]);
      },
    );
  });

  it('allows legitimate large device/mobile frames and disconnects unauthenticated connections exceeding wsPreAuthMaxBytes', async () => {
    await withTempCloudServer({}, async ({ server }) => {
      const user = await registerUserAndSpace(server.baseUrl, 'large_frame_user');
      const localSesId = 'ses_large_5imgs_local';
      const peerSesId = `peer~${MACHINE_LARGE_IMG}~${localSesId}`;
      const dev = await registerAndConnectDevice(
        server.baseUrl,
        server.wsBaseUrl,
        user.token,
        user.spaceId,
        'large-payload-dev',
        {
          machineId: MACHINE_LARGE_IMG,
          enableCloudShare: true,
          sessions: [{ sessionId: localSesId, workspaceId: 'ws_large_img', title: 'Large Image Session' }],
        },
      );

      // 1. Device tunnel returns a 2 MiB image base64 response (~2.7 MiB)
      const twoMibBase64 = Buffer.alloc(2 * 1024 * 1024, 0x5a).toString('base64');
      const imgReqP = nextWsJson(dev.ws, (m) => m.type === 'rpc.request' && m.rpcId === 'img_2m');
      const imgRpcP = server.ctx.services.devices.dispatchDeviceRpc({
        actorUserId: user.userId,
        deviceId: dev.deviceId,
        rpcId: 'img_2m',
        method: 'fs.readImage',
        params: { path: 'sample.png' },
        timeoutMs: 10_000,
      });
      await imgReqP;
      dev.ws.send(
        JSON.stringify({
          type: 'rpc.response',
          rpcId: 'img_2m',
          ok: true,
          result: { imageBase64: twoMibBase64 },
        }),
      );
      const imgResult = (await imgRpcP) as { imageBase64: string };
      expect(imgResult.imageBase64.length).toBe(twoMibBase64.length);

      // 2. Device tunnel returns a >10 MiB handoff_capture response (~14.7 MiB base64)
      const handoffPackBase64 = Buffer.alloc(11 * 1024 * 1024, 0x3c).toString('base64');
      const handoffReqP = nextWsJson(
        dev.ws,
        (m) => m.type === 'rpc.request' && m.rpcId === 'handoff_11m',
      );
      const handoffRpcP = server.ctx.services.devices.dispatchDeviceRpc({
        actorUserId: user.userId,
        deviceId: dev.deviceId,
        rpcId: 'handoff_11m',
        method: 'handoff_capture',
        params: {},
        timeoutMs: 15_000,
      });
      await handoffReqP;
      dev.ws.send(
        JSON.stringify({
          type: 'rpc.response',
          rpcId: 'handoff_11m',
          ok: true,
          result: { packBase64: handoffPackBase64 },
        }),
      );
      const handoffResult = (await handoffRpcP) as { packBase64: string };
      expect(handoffResult.packBase64.length).toBe(handoffPackBase64.length);

      // 3. Mobile client sends session.prompt with 5 x 2 MB images (~13.5 MiB) to a real session
      //    and verifies the device tunnel receives all 5 images intact
      const mobileWs = new WebSocket(`${server.wsBaseUrl}/mobile/v2/ws`, ['wisle.v1'], {
        headers: { authorization: `Bearer ${user.token}` },
      });
      const mobileHelloPromise = nextWsJson(mobileWs, (m) => m.type === 'mobile.hello_ack');
      await waitForWsOpen(mobileWs);
      await mobileHelloPromise;

      const images = Array.from({ length: 5 }, (_, idx) => ({
        type: 'image',
        mimeType: 'image/png',
        name: `img_${idx}.png`,
        data: Buffer.alloc(2 * 1024 * 1024, 0x70 + idx).toString('base64'),
      }));
      const devicePromptReqP = nextWsJson(
        dev.ws,
        (m) => m.type === 'rpc.request' && m.method === 'host.session.prompt',
      );
      const promptRespP = nextWsJson(
        mobileWs,
        (m) =>
          m.type === 'dshd.host.rpc.response' &&
          (m.requestId === 'req_5imgs' || m.payload?.requestId === 'req_5imgs'),
      );
      mobileWs.send(
        JSON.stringify({
          type: 'dshd.host.rpc.request',
          requestId: 'req_5imgs',
          method: 'session.prompt',
          payload: {
            sessionId: peerSesId,
            content: images,
          },
        }),
      );

      const devicePromptReq = await devicePromptReqP;
      expect(devicePromptReq.params.sessionId).toBe(localSesId);
      expect(Array.isArray(devicePromptReq.params.content)).toBe(true);
      expect(devicePromptReq.params.content).toHaveLength(5);
      for (let idx = 0; idx < 5; idx++) {
        const expectedImg = images[idx]!;
        expect(devicePromptReq.params.content[idx].name).toBe(expectedImg.name);
        expect(devicePromptReq.params.content[idx].mimeType).toBe(expectedImg.mimeType);
        expect(devicePromptReq.params.content[idx].data).toBe(expectedImg.data);
      }
      dev.ws.send(
        JSON.stringify({
          type: 'rpc.response',
          rpcId: devicePromptReq.rpcId,
          ok: true,
          result: { accepted: true, imageCount: 5 },
        }),
      );

      const promptResp = await promptRespP;
      expect(promptResp.requestId ?? promptResp.payload?.requestId).toBe('req_5imgs');
      expect(promptResp.payload?.ok).toBe(true);
      expect(promptResp.payload?.value).toEqual({ accepted: true, imageCount: 5 });
      expect(mobileWs.readyState).toBe(WebSocket.OPEN);

      // 4. Unauthenticated device tunnel connection exceeding wsPreAuthMaxBytes (default 64 KiB) closes with 1006
      const unauthDevWs = new WebSocket(`${server.wsBaseUrl}/api/v1/devices/tunnel`);
      unauthDevWs.on('error', () => {});
      const unauthDevCloseP = waitForWsClose(unauthDevWs);
      await waitForWsOpen(unauthDevWs);
      unauthDevWs.send(JSON.stringify({ type: 'device.hello', pad: 'X'.repeat(80 * 1024) }));
      const unauthDevClosed = await unauthDevCloseP;
      expect(unauthDevClosed.code).toBe(1006);

      // 5. Unauthenticated first-frame-auth mobile connection exceeding wsPreAuthMaxBytes closes with 1006
      const unauthMobileWs = new WebSocket(`${server.wsBaseUrl}/mobile/v2/ws`, ['wisle.v1']);
      unauthMobileWs.on('error', () => {});
      const unauthMobileCloseP = waitForWsClose(unauthMobileWs);
      await waitForWsOpen(unauthMobileWs);
      unauthMobileWs.send(JSON.stringify({ type: 'mobile.auth', token: 'Y'.repeat(80 * 1024) }));
      const unauthMobileClosed = await unauthMobileCloseP;
      expect(unauthMobileClosed.code).toBe(1006);

      dev.ws.close();
      mobileWs.close();
      await Promise.all([waitForWsClose(dev.ws), waitForWsClose(mobileWs)]);
    });
  }, 30_000);

  it('returns HTTP 429 RATE_LIMITED from space proxy /api/session/page and /dsh-bots/rpc when device RPC quota is full', async () => {
    await withTempCloudServer(
      {
        config: {
          maxInFlightRpcsPerDevice: 2,
        },
      },
      async ({ server }) => {
        const user = await registerUserAndSpace(server.baseUrl, 'proxy_429_user');
        const localSesId = 'ses_proxy_429';
        const localBotId = 'bot_proxy_429';
        const peerSesId = `peer~${MACHINE_PROXY_429}~${localSesId}`;
        const peerBotId = `peer~${MACHINE_PROXY_429}~${localBotId}`;

        const dev = await registerAndConnectDevice(
          server.baseUrl,
          server.wsBaseUrl,
          user.token,
          user.spaceId,
          'proxy-429-dev',
          {
            machineId: MACHINE_PROXY_429,
            enableCloudShare: true,
            sessions: [{ sessionId: localSesId, workspaceId: 'ws_proxy_429' }],
            bots: [{ id: localBotId, name: 'Rate Limited Bot' }],
          },
        );

        const inFlight: Array<Promise<unknown>> = [];
        for (let i = 0; i < 2; i++) {
          const p = server.ctx.services.devices.dispatchDeviceRpc({
            actorUserId: user.userId,
            deviceId: dev.deviceId,
            rpcId: `fill_${i}`,
            method: 'git.status',
            params: {},
            timeoutMs: 10_000,
          });
          p.catch(() => {});
          inFlight.push(p);
        }

        try {
          const pageRes = await fetch(
            `${server.baseUrl}/spaces/${user.spaceId}/api/session/page`,
            {
              method: 'POST',
              headers: {
                authorization: `Bearer ${user.token}`,
                'content-type': 'application/json',
                'x-wisle-space-id': user.spaceId,
              },
              body: JSON.stringify({ sessionId: peerSesId }),
            },
          );
          expect(pageRes.status).toBe(429);
          const pageBody = (await pageRes.json()) as {
            ok: boolean;
            error: { code: string };
          };
          expect(pageBody.ok).toBe(false);
          expect(pageBody.error.code).toBe('RATE_LIMITED');

          const botRes = await fetch(`${server.baseUrl}/spaces/${user.spaceId}/dsh-bots/rpc`, {
            method: 'POST',
            headers: {
              authorization: `Bearer ${user.token}`,
              'content-type': 'application/json',
              'x-wisle-space-id': user.spaceId,
            },
            body: JSON.stringify({
              method: 'bots.memory.read',
              params: { botId: peerBotId },
            }),
          });
          expect(botRes.status).toBe(429);
          const botBody = (await botRes.json()) as {
            ok: boolean;
            error: { code: string };
          };
          expect(botBody.ok).toBe(false);
          expect(botBody.error.code).toBe('RATE_LIMITED');
        } finally {
          for (let i = 0; i < 2; i++) {
            dev.ws.send(
              JSON.stringify({ type: 'rpc.response', rpcId: `fill_${i}`, ok: true, result: {} }),
            );
          }
          await Promise.allSettled(inFlight);
          dev.ws.close();
          await waitForWsClose(dev.ws);
        }
      },
    );
  });

  it('truncates logged rpcId and coalesces repeated device_rpc_frame_dropped warnings per connection without timers', async () => {
    let nowMs = 1_000;
    const registry = new DeviceTunnelRegistry({
      droppedFrameLogWindowMs: 5_000,
      now: () => nowMs,
    });
    const socket = { readyState: 1, send: vi.fn(), close: vi.fn() } as unknown as WebSocket;
    registry.registerConnection({
      deviceId: 'dev_log_test',
      spaceId: 'spc_1',
      ownerUserId: 'usr_1',
      clientVersion: '0.4.0',
      trustMode: 'enforce',
      sealIntact: true,
      socket,
      connectedAtMs: nowMs,
      lastHeartbeatMs: nowMs,
      activeJobs: 0,
    });

    const warnSpy = vi.spyOn(console, 'warn').mockImplementation(() => {});
    try {
      const parseDropLogs = () =>
        warnSpy.mock.calls
          .map((call) => {
            try {
              return JSON.parse(String(call[0]));
            } catch {
              return null;
            }
          })
          .filter((entry) => entry?.event === 'device_rpc_frame_dropped');

      // Protocol still accepts >128-char rpcId without restriction
      const longValidRpcId = `rpc_${'v'.repeat(200)}`;
      const longRpcPromise = registry.dispatchRpc({
        rpcId: longValidRpcId,
        deviceId: 'dev_log_test',
        spaceId: 'spc_1',
        actorUserId: 'usr_1',
        executionOwnerId: 'usr_1',
        permissionTier: 'read-only',
        method: 'ping',
        params: {},
        timeoutMs: 5_000,
      });
      registry.handleRpcResponse('dev_log_test', socket, {
        rpcId: longValidRpcId,
        ok: true,
        result: { longOk: true },
      });
      await expect(longRpcPromise).resolves.toEqual({ longOk: true });

      // 1st dropped frame with 256-char rpcId logs immediately with rpcId truncated to 128 chars
      const longDroppedRpcId = `drop_${'x'.repeat(251)}`;
      registry.handleRpcResponse('dev_log_test', socket, {
        rpcId: longDroppedRpcId,
        ok: true,
      });
      let logs = parseDropLogs();
      expect(logs).toHaveLength(1);
      expect(logs[0].rpcId).toHaveLength(128);
      expect(logs[0].rpcId).toBe(longDroppedRpcId.slice(0, 128));
      expect(logs[0].droppedCount).toBe(1);

      // 3 more drops within the 5000ms window are coalesced (no extra log yet)
      nowMs += 1_000;
      registry.handleRpcStream('dev_log_test', socket, {
        rpcId: 'drop_2',
        seq: 1,
        channel: 'stdout',
        data: 'a',
      });
      nowMs += 1_000;
      registry.handleRpcStream('dev_log_test', socket, {
        rpcId: 'drop_3',
        seq: 2,
        channel: 'stdout',
        data: 'b',
      });
      nowMs += 1_000;
      registry.handleRpcResponse('dev_log_test', socket, {
        rpcId: 'drop_4',
        ok: true,
      });
      expect(parseDropLogs()).toHaveLength(1);

      // Next drop after window expires writes summary including suppressed count (3 + 1 = 4)
      nowMs += 2_000; // total elapsed = 5000ms
      registry.handleRpcResponse('dev_log_test', socket, {
        rpcId: 'drop_5',
        ok: true,
      });
      logs = parseDropLogs();
      expect(logs).toHaveLength(2);
      expect(logs[1].droppedCount).toBe(4);
      expect(logs[1].rpcId).toBe('drop_5');

      // Two more drops within new window (including a long rpcId), then connection closes ->
      // flushes suppressedCount = 2 with truncated rpcId and cleans state
      nowMs += 500;
      const longCoalescedRpcId = `coalesced_${'y'.repeat(240)}`;
      registry.handleRpcResponse('dev_log_test', socket, { rpcId: 'drop_6', ok: true });
      registry.handleRpcResponse('dev_log_test', socket, { rpcId: longCoalescedRpcId, ok: true });
      expect(parseDropLogs()).toHaveLength(2);

      const logStateMap = (
        registry as unknown as {
          droppedFrameLogBySocket: WeakMap<WebSocket, { lastRpcId: string }>;
        }
      ).droppedFrameLogBySocket;
      expect(logStateMap.get(socket)?.lastRpcId).toBe(longCoalescedRpcId.slice(0, 128));
      expect(logStateMap.get(socket)?.lastRpcId).toHaveLength(128);

      registry.unregisterConnection('dev_log_test', socket);
      logs = parseDropLogs();
      expect(logs).toHaveLength(3);
      expect(logs[2].droppedCount).toBe(2);
      expect(logs[2].rpcId).toHaveLength(128);
      expect(logs[2].rpcId).toBe(longCoalescedRpcId.slice(0, 128));
      expect(logStateMap.has(socket)).toBe(false);

      // Re-registering/closing without new drops does not emit duplicate summary
      registry.closeAll();
      expect(parseDropLogs()).toHaveLength(3);
    } finally {
      warnSpy.mockRestore();
      registry.closeAll();
    }
  });

  it('flushes dropped frame summaries when a connection is replaced and when the replaced socket later closes', () => {
    let nowMs = 10_000;
    const registry = new DeviceTunnelRegistry({
      droppedFrameLogWindowMs: 5_000,
      now: () => nowMs,
    });
    const oldSocket = { readyState: 1, send: vi.fn(), close: vi.fn() } as unknown as WebSocket;
    const newSocket = { readyState: 1, send: vi.fn(), close: vi.fn() } as unknown as WebSocket;

    registry.registerConnection({
      deviceId: 'dev_replace_log_test',
      spaceId: 'spc_1',
      ownerUserId: 'usr_1',
      clientVersion: '0.4.0',
      trustMode: 'enforce',
      sealIntact: true,
      socket: oldSocket,
      connectedAtMs: nowMs,
      lastHeartbeatMs: nowMs,
      activeJobs: 0,
    });

    const warnSpy = vi.spyOn(console, 'warn').mockImplementation(() => {});
    try {
      const parseDropLogs = () =>
        warnSpy.mock.calls
          .map((call) => {
            try {
              return JSON.parse(String(call[0]));
            } catch {
              return null;
            }
          })
          .filter((entry) => entry?.event === 'device_rpc_frame_dropped');

      const logStateMap = (
        registry as unknown as {
          droppedFrameLogBySocket: WeakMap<WebSocket, { suppressedCount: number }>;
        }
      ).droppedFrameLogBySocket;

      // 1. Drops on oldSocket before replacement (1 immediate + 2 coalesced)
      registry.handleRpcResponse('dev_replace_log_test', oldSocket, { rpcId: 'pre_1', ok: true });
      nowMs += 200;
      registry.handleRpcStream('dev_replace_log_test', oldSocket, {
        rpcId: 'pre_2',
        seq: 1,
        channel: 'stdout',
        data: 'x',
      });
      nowMs += 200;
      registry.handleRpcResponse('dev_replace_log_test', oldSocket, { rpcId: 'pre_3', ok: true });
      expect(parseDropLogs()).toHaveLength(1);
      expect(parseDropLogs()[0].droppedCount).toBe(1);

      // Replacing oldSocket with newSocket must flush oldSocket's suppressed count (2) immediately
      registry.registerConnection({
        deviceId: 'dev_replace_log_test',
        spaceId: 'spc_1',
        ownerUserId: 'usr_1',
        clientVersion: '0.4.0',
        trustMode: 'enforce',
        sealIntact: true,
        socket: newSocket,
        connectedAtMs: nowMs,
        lastHeartbeatMs: nowMs,
        activeJobs: 0,
      });

      let logs = parseDropLogs();
      expect(logs).toHaveLength(2);
      expect(logs[1].droppedCount).toBe(2);
      expect(logs[1].rpcId).toBe('pre_3');
      expect(logStateMap.has(oldSocket)).toBe(false);

      // 2. Replaced oldSocket continues sending RPC frames before closing (1 immediate + 2 coalesced)
      nowMs += 200;
      registry.handleRpcResponse('dev_replace_log_test', oldSocket, { rpcId: 'post_1', ok: true });
      nowMs += 200;
      registry.handleRpcStream('dev_replace_log_test', oldSocket, {
        rpcId: 'post_2',
        seq: 1,
        channel: 'stdout',
        data: 'y',
      });
      nowMs += 200;
      registry.handleRpcResponse('dev_replace_log_test', oldSocket, { rpcId: 'post_3', ok: true });
      expect(parseDropLogs()).toHaveLength(3);
      expect(parseDropLogs()[2].droppedCount).toBe(1);

      // Closing replaced oldSocket via unregisterConnection flushes remaining 2 drops and cleans state
      registry.unregisterConnection('dev_replace_log_test', oldSocket);
      logs = parseDropLogs();
      expect(logs).toHaveLength(4);
      expect(logs[3].droppedCount).toBe(2);
      expect(logs[3].rpcId).toBe('post_3');
      expect(logStateMap.has(oldSocket)).toBe(false);

      // Total droppedCount across all emitted logs equals total dropped frames (3 pre + 3 post = 6)
      const totalLoggedDrops = logs.reduce((sum, entry) => sum + Number(entry.droppedCount), 0);
      expect(totalLoggedDrops).toBe(6);
      // Active connection remains newSocket
      expect(registry.getConnection('dev_replace_log_test')?.socket).toBe(newSocket);
    } finally {
      warnSpy.mockRestore();
      registry.closeAll();
    }
  });

  it('does not register session/user/context entries or event subscriptions when MobileGateway socket closes during async auth', async () => {
    await withTempCloudServer({}, async ({ server }) => {
      const user = await registerUserAndSpace(server.baseUrl, 'mobile_close_during_auth');
      const { auth, mobileGateway, liveShare } = server.ctx.services;

      const realVerified = await auth.verifyBearerToken(user.token);
      let resolveVerify!: (v: Awaited<ReturnType<typeof auth.verifyBearerToken>>) => void;
      const verifySpy = vi.spyOn(auth, 'verifyBearerToken').mockImplementationOnce(
        () =>
          new Promise((resolve) => {
            resolveVerify = resolve;
          }),
      );
      const subscribeBotEventsSpy = liveShare
        ? vi.spyOn(liveShare, 'subscribeBotEvents')
        : null;

      const fakeSocket = Object.assign(new EventEmitter(), {
        readyState: WebSocket.OPEN as number,
        send: vi.fn(),
        close: vi.fn(),
        terminate: vi.fn(),
      });

      const req = {
        url: '/mobile/v2/ws',
        headers: { authorization: `Bearer ${user.token}` },
        socket: new EventEmitter(),
      } as unknown as IncomingMessage;

      try {
        mobileGateway.handleConnection(fakeSocket as unknown as WebSocket, req);

        // Queue an event subscription frame before auth finishes
        fakeSocket.emit(
          'message',
          Buffer.from(
            JSON.stringify({
              type: 'dshBots.events.subscribe',
              requestId: 'sub_before_close',
              spaceId: user.spaceId,
            }),
          ),
        );

        // Close socket before verifyBearerToken resolves
        fakeSocket.readyState = WebSocket.CLOSED;
        fakeSocket.emit('close');

        // Now resolve async auth and let pending microtasks settle
        resolveVerify(realVerified);
        await new Promise((r) => setTimeout(r, 30));

        const internal = mobileGateway as unknown as {
          socketsBySession: Map<string, Set<WebSocket>>;
          socketsByUser: Map<string, Set<WebSocket>>;
          socketContexts: Map<WebSocket, { userId: string; spaceId: string }>;
        };
        expect(internal.socketsBySession.get(realVerified.sessionId)).toBeUndefined();
        expect(internal.socketsByUser.get(user.userId)).toBeUndefined();
        expect(internal.socketContexts.has(fakeSocket as unknown as WebSocket)).toBe(false);
        expect(fakeSocket.send).not.toHaveBeenCalled();
        if (subscribeBotEventsSpy) {
          expect(subscribeBotEventsSpy).not.toHaveBeenCalled();
        }
      } finally {
        verifySpy.mockRestore();
        subscribeBotEventsSpy?.mockRestore();
      }
    });
  });

  it('cancels in-flight RPCs on cancelRpcsForActor revocation and caller AbortSignal abort', async () => {
    const registry = new DeviceTunnelRegistry();
    const sentFrames: Array<Record<string, unknown>> = [];
    const socket = {
      readyState: 1,
      send: vi.fn((raw: string) => {
        sentFrames.push(JSON.parse(raw));
      }),
      close: vi.fn(),
    } as unknown as WebSocket;

    registry.registerConnection({
      deviceId: 'dev_cancel_test',
      spaceId: 'spc_1',
      ownerUserId: 'usr_owner',
      clientVersion: '0.4.0',
      trustMode: 'enforce',
      sealIntact: true,
      socket,
      connectedAtMs: Date.now(),
      lastHeartbeatMs: Date.now(),
      activeJobs: 0,
    });

    try {
      // 1. cancelRpcsForActor cancels only the revoked actor's RPCs
      const rpcActorA = registry.dispatchRpc({
        rpcId: 'rpc_actor_a',
        deviceId: 'dev_cancel_test',
        spaceId: 'spc_1',
        actorUserId: 'usr_actor_a',
        executionOwnerId: 'usr_owner',
        permissionTier: 'read-only',
        method: 'git.status',
        params: {},
        timeoutMs: 5_000,
      });
      const rpcActorB = registry.dispatchRpc({
        rpcId: 'rpc_actor_b',
        deviceId: 'dev_cancel_test',
        spaceId: 'spc_1',
        actorUserId: 'usr_actor_b',
        executionOwnerId: 'usr_owner',
        permissionTier: 'read-only',
        method: 'git.status',
        params: {},
        timeoutMs: 5_000,
      });
      expect(registry.getTotalPendingRpcCount()).toBe(2);

      const cancelledCount = registry.cancelRpcsForActor(
        'dev_cancel_test',
        'usr_actor_a',
        'REMOTE_GRANT_REVOKED',
      );
      expect(cancelledCount).toBe(1);
      await expect(rpcActorA).rejects.toMatchObject({
        code: 'DEVICE_RPC_CANCELLED',
        status: 409,
      });
      expect(
        sentFrames.some(
          (f) =>
            f.type === 'rpc.cancel' &&
            f.rpcId === 'rpc_actor_a' &&
            f.reason === 'REMOTE_GRANT_REVOKED',
        ),
      ).toBe(true);
      expect(registry.getTotalPendingRpcCount()).toBe(1);

      // Actor B's RPC still completes normally
      registry.handleRpcResponse('dev_cancel_test', socket, {
        rpcId: 'rpc_actor_b',
        ok: true,
        result: { actorB: true },
      });
      await expect(rpcActorB).resolves.toEqual({ actorB: true });
      expect(registry.getTotalPendingRpcCount()).toBe(0);

      // 2. Caller AbortSignal aborts in-flight RPC and releases quota
      const controller = new AbortController();
      const rpcSignal = registry.dispatchRpc({
        rpcId: 'rpc_abort_signal',
        deviceId: 'dev_cancel_test',
        spaceId: 'spc_1',
        actorUserId: 'usr_owner',
        executionOwnerId: 'usr_owner',
        permissionTier: 'read-only',
        method: 'git.status',
        params: {},
        timeoutMs: 5_000,
        signal: controller.signal,
      });
      expect(registry.getTotalPendingRpcCount()).toBe(1);

      controller.abort('CALLER_ABORTED');
      await expect(rpcSignal).rejects.toMatchObject({
        code: 'DEVICE_RPC_CANCELLED',
        status: 409,
      });
      expect(
        sentFrames.some(
          (f) =>
            f.type === 'rpc.cancel' &&
            f.rpcId === 'rpc_abort_signal' &&
            f.reason === 'CALLER_ABORTED',
        ),
      ).toBe(true);
      expect(registry.getTotalPendingRpcCount()).toBe(0);
    } finally {
      registry.closeAll();
    }
  });
});
