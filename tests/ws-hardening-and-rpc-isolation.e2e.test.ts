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

async function registerAndConnectDevice(
  baseUrl: string,
  wsBaseUrl: string,
  token: string,
  spaceId: string,
  name: string,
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
    },
  });
  expect(reg.status).toBe(201);
  const deviceId = (reg.json.data.deviceId ?? reg.json.data.device?.id) as string;
  const deviceSecret = reg.json.data.deviceSecret as string;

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
    }),
  );
  await ackPromise;
  return { deviceId, deviceSecret, ws };
}

/**
 * Performs an HTTP WebSocket upgrade over raw TCP, sends raw frame bytes, and waits for closure.
 */
function sendRawWsFramesAfterUpgrade(
  baseUrl: string,
  path: string,
  rawFrameBytes: Buffer,
  options: { subprotocol?: string } = {},
): Promise<{ upgraded: boolean; closed: boolean }> {
  const parsed = new URL(baseUrl);
  const host = parsed.hostname;
  const port = Number(parsed.port);

  return new Promise((resolve, reject) => {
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
            socket.write(rawFrameBytes);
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
          );

          const healthyMobileWs = new WebSocket(`${server.wsBaseUrl}/mobile/v2/ws`, ['wisle.v1'], {
            headers: { authorization: `Bearer ${user.token}` },
          });
          await waitForWsOpen(healthyMobileWs);
          await nextWsJson(healthyMobileWs, (m) => m.type === 'mobile.hello_ack');

          const oversizedPayload = 'A'.repeat(80 * 1024);
          // 1. Oversized frames (> maxPayload) against all 3 endpoints
          const endpoints: Array<{ path: string; protocols?: string[] }> = [
            { path: '/api/v1/devices/tunnel' },
            { path: '/mobile/v2/ws', protocols: ['wisle.v1'] },
            { path: `/spaces/${user.spaceId}/api/remote.mux`, protocols: ['wisle.v1'] },
          ];

          for (const ep of endpoints) {
            const client = new WebSocket(`${server.wsBaseUrl}${ep.path}`, ep.protocols, {
              headers: ep.path.includes('/spaces/')
                ? { authorization: `Bearer ${user.token}` }
                : undefined,
            });
            client.on('error', () => {});
            const closePromise = waitForWsClose(client);
            await waitForWsOpen(client);
            client.send(oversizedPayload);
            const closed = await closePromise;
            expect(closed.code).toBeGreaterThanOrEqual(1000);
          }

          // 2. Malformed frames: invalid RSV1 bit set (0xc1) and invalid UTF-8 payload (0xff 0xfe)
          const invalidRsvFrame = Buffer.from([0xc1, 0x80, 0x00, 0x00, 0x00, 0x00]);
          const invalidUtf8Frame = Buffer.from([0x81, 0x82, 0x00, 0x00, 0x00, 0x00, 0xff, 0xfe]);

          for (const ep of endpoints) {
            const rsvRes = await sendRawWsFramesAfterUpgrade(
              server.baseUrl,
              ep.path,
              invalidRsvFrame,
              { subprotocol: ep.protocols?.[0] },
            );
            expect(rsvRes.upgraded).toBe(true);
            expect(rsvRes.closed).toBe(true);

            const utf8Res = await sendRawWsFramesAfterUpgrade(
              server.baseUrl,
              ep.path,
              invalidUtf8Frame,
              { subprotocol: ep.protocols?.[0] },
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

        // Verify structured warning logs emitted without payload data
        const droppedLogs = warnSpy.mock.calls
          .map((call) => {
            try {
              return JSON.parse(String(call[0]));
            } catch {
              return null;
            }
          })
          .filter((entry) => entry?.event === 'device_rpc_frame_dropped');
        expect(droppedLogs.length).toBeGreaterThanOrEqual(2);
        expect(droppedLogs[0].senderDeviceId).toBe(devB.deviceId);
        expect(droppedLogs[0].rpcId).toBe('shared_rpc_001');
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
      const dev = await registerAndConnectDevice(
        server.baseUrl,
        server.wsBaseUrl,
        user.token,
        user.spaceId,
        'large-payload-dev',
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

      // 3. Mobile client sends session.prompt with 5 x 2 MB images (~13.5 MiB) without disconnect
      const mobileWs = new WebSocket(`${server.wsBaseUrl}/mobile/v2/ws`, ['wisle.v1'], {
        headers: { authorization: `Bearer ${user.token}` },
      });
      await waitForWsOpen(mobileWs);
      await nextWsJson(mobileWs, (m) => m.type === 'mobile.hello_ack');

      const singleImgB64 = Buffer.alloc(2 * 1024 * 1024, 0x77).toString('base64');
      const images = Array.from({ length: 5 }, (_, idx) => ({
        type: 'image',
        mimeType: 'image/png',
        name: `img_${idx}.png`,
        data: singleImgB64,
      }));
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
            sessionId: 'ses_large_test',
            content: images,
          },
        }),
      );
      const promptResp = await promptRespP;
      expect(promptResp.requestId ?? promptResp.payload?.requestId).toBe('req_5imgs');
      expect(mobileWs.readyState).toBe(WebSocket.OPEN);

      // 4. Unauthenticated device tunnel connection exceeding wsPreAuthMaxBytes (default 64 KiB) is disconnected
      const unauthDevWs = new WebSocket(`${server.wsBaseUrl}/api/v1/devices/tunnel`);
      unauthDevWs.on('error', () => {});
      const unauthDevCloseP = waitForWsClose(unauthDevWs);
      await waitForWsOpen(unauthDevWs);
      unauthDevWs.send(JSON.stringify({ type: 'device.hello', pad: 'X'.repeat(80 * 1024) }));
      const unauthDevClosed = await unauthDevCloseP;
      expect(unauthDevClosed.code).toBeGreaterThanOrEqual(1000);

      // 5. Unauthenticated first-frame-auth mobile connection exceeding wsPreAuthMaxBytes is disconnected
      const unauthMobileWs = new WebSocket(`${server.wsBaseUrl}/mobile/v2/ws`, ['wisle.v1']);
      unauthMobileWs.on('error', () => {});
      const unauthMobileCloseP = waitForWsClose(unauthMobileWs);
      await waitForWsOpen(unauthMobileWs);
      unauthMobileWs.send(JSON.stringify({ type: 'mobile.auth', token: 'Y'.repeat(80 * 1024) }));
      const unauthMobileClosed = await unauthMobileCloseP;
      expect(unauthMobileClosed.code).toBeGreaterThanOrEqual(1000);

      dev.ws.close();
      mobileWs.close();
      await Promise.all([waitForWsClose(dev.ws), waitForWsClose(mobileWs)]);
    });
  }, 30_000);
});
