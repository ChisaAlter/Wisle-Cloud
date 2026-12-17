import { afterEach, describe, expect, it, vi } from 'vitest';
import WebSocket from 'ws';
import { DeviceTunnelRegistry } from '../src/modules/devices/registry.js';
import {
  apiJson,
  nextWsJson,
  waitForWsClose,
  waitForWsOpen,
  withTempCloudServer,
} from './helpers.js';

interface MockSocketHandle {
  socket: WebSocket;
  sentFrames: Array<Record<string, unknown>>;
  closed: Array<{ code: number; reason: string }>;
}

function createMockSocket(opts?: {
  onSend?: (frame: Record<string, unknown>) => void;
  throwOnSend?: boolean;
}): MockSocketHandle {
  const sentFrames: Array<Record<string, unknown>> = [];
  const closed: Array<{ code: number; reason: string }> = [];
  const sock = {
    readyState: 1,
    send(raw: string) {
      if (opts?.throwOnSend) {
        throw new Error('simulated EPIPE');
      }
      const frame = JSON.parse(raw) as Record<string, unknown>;
      sentFrames.push(frame);
      opts?.onSend?.(frame);
    },
    close(code: number, reason: string) {
      closed.push({ code, reason });
      sock.readyState = 3;
    },
  };
  return {
    socket: sock as unknown as WebSocket,
    sentFrames,
    closed,
  };
}

describe('DeviceTunnelRegistry active heartbeat ping & stale sweep', () => {
  afterEach(() => {
    vi.useRealTimers();
  });

  it('keeps an idle passive client alive past 90s by sending device.ping every 30s', () => {
    vi.useFakeTimers();
    vi.setSystemTime(1_700_000_000_000);

    const registry = new DeviceTunnelRegistry();
    expect(registry.getHeartbeatIntervalMs()).toBe(30_000);
    expect(registry.getHeartbeatTimeoutMs()).toBe(90_000);

    const mock = createMockSocket({
      onSend(frame) {
        // Mirror Desktop tunnel-client.js: only reply passively when server sends device.ping
        if (frame.type === 'device.ping') {
          registry.updateHeartbeat('dev_idle', 0);
        }
      },
    });

    const startMs = Date.now();
    registry.registerConnection({
      deviceId: 'dev_idle',
      spaceId: 'spc_1',
      ownerUserId: 'usr_1',
      clientVersion: '0.4.0',
      trustMode: 'enforce',
      sealIntact: true,
      socket: mock.socket,
      connectedAtMs: startMs,
      lastHeartbeatMs: startMs,
      activeJobs: 0,
    });

    // Advance 150s (5 full 30s cycles, well beyond 90s heartbeatTimeoutMs)
    vi.advanceTimersByTime(150_000);

    expect(mock.closed).toEqual([]);
    expect(registry.getConnection('dev_idle')).toBeDefined();
    expect(registry.getOnlineState('dev_idle')).toBe('online_idle');
    expect(mock.sentFrames).toHaveLength(5);
    expect(mock.sentFrames.map((f) => f.type)).toEqual([
      'device.ping',
      'device.ping',
      'device.ping',
      'device.ping',
      'device.ping',
    ]);
    expect(mock.sentFrames.map((f) => f.seq)).toEqual([1, 2, 3, 4, 5]);
    expect(mock.sentFrames.map((f) => f.tsMs)).toEqual([
      startMs + 30_000,
      startMs + 60_000,
      startMs + 90_000,
      startMs + 120_000,
      startMs + 150_000,
    ]);

    registry.closeAll();
    expect(vi.getTimerCount()).toBe(0);
  });

  it('closes silent connections with 4000 HEARTBEAT_TIMEOUT after >90s and rejects pending RPCs', async () => {
    vi.useFakeTimers();
    vi.setSystemTime(1_700_000_000_000);

    const registry = new DeviceTunnelRegistry();
    const mock = createMockSocket(); // ignores device.ping

    const startMs = Date.now();
    registry.registerConnection({
      deviceId: 'dev_silent',
      spaceId: 'spc_1',
      ownerUserId: 'usr_1',
      clientVersion: '0.4.0',
      trustMode: 'enforce',
      sealIntact: true,
      socket: mock.socket,
      connectedAtMs: startMs,
      lastHeartbeatMs: startMs,
      activeJobs: 0,
    });

    const pendingRpc = registry.dispatchRpc({
      deviceId: 'dev_silent',
      spaceId: 'spc_1',
      actorUserId: 'usr_1',
      executionOwnerId: 'usr_1',
      permissionTier: 'read-only',
      method: 'worktree_list',
      params: {},
      timeoutMs: 300_000,
    });
    const pendingRpcOutcome = pendingRpc.then(
      () => ({ rejected: false as const, error: null }),
      (err: unknown) => ({ rejected: true as const, error: err }),
    );

    // At 30s, 60s, 90s: receives 3 pings, still within <= 90s
    vi.advanceTimersByTime(90_000);
    expect(mock.closed).toEqual([]);
    expect(mock.sentFrames.filter((f) => f.type === 'device.ping')).toHaveLength(3);

    // At 120s (> 90s): swept BEFORE ping, closed with 4000 HEARTBEAT_TIMEOUT, timer cleared
    vi.advanceTimersByTime(30_000);
    expect(mock.closed).toEqual([{ code: 4000, reason: 'HEARTBEAT_TIMEOUT' }]);
    expect(registry.getConnection('dev_silent')).toBeUndefined();
    expect(mock.sentFrames.filter((f) => f.type === 'device.ping')).toHaveLength(3);
    expect(vi.getTimerCount()).toBe(0);

    const outcome = await pendingRpcOutcome;
    expect(outcome.rejected).toBe(true);
    expect(outcome.error).toMatchObject({ code: 'DEVICE_OFFLINE', status: 503 });
  });

  it('supports distinct ping/sweep intervals and isolates broken socket send failures during ping', () => {
    vi.useFakeTimers();
    vi.setSystemTime(1_700_000_000_000);

    const registry = new DeviceTunnelRegistry({
      heartbeatIntervalMs: 100,
      sweepIntervalMs: 50,
      heartbeatTimeoutMs: 250,
    });

    const broken = createMockSocket({ throwOnSend: true });
    const healthy = createMockSocket({
      onSend(frame) {
        if (frame.type === 'device.ping') {
          registry.updateHeartbeat('dev_healthy', 0);
        }
      },
    });

    const startMs = Date.now();
    registry.registerConnection({
      deviceId: 'dev_broken',
      spaceId: 'spc_1',
      ownerUserId: 'usr_1',
      clientVersion: '0.4.0',
      trustMode: 'enforce',
      sealIntact: true,
      socket: broken.socket,
      connectedAtMs: startMs,
      lastHeartbeatMs: startMs,
      activeJobs: 0,
    });
    registry.registerConnection({
      deviceId: 'dev_healthy',
      spaceId: 'spc_1',
      ownerUserId: 'usr_1',
      clientVersion: '0.4.0',
      trustMode: 'enforce',
      sealIntact: true,
      socket: healthy.socket,
      connectedAtMs: startMs,
      lastHeartbeatMs: startMs,
      activeJobs: 0,
    });

    // Two distinct intervals active (sweep + ping)
    expect(vi.getTimerCount()).toBe(2);

    // At 300ms (> 250ms): dev_broken is swept while dev_healthy received 3 pings and stays alive
    vi.advanceTimersByTime(300);
    expect(broken.closed).toEqual([{ code: 4000, reason: 'HEARTBEAT_TIMEOUT' }]);
    expect(registry.getConnection('dev_broken')).toBeUndefined();
    expect(healthy.closed).toEqual([]);
    expect(registry.getConnection('dev_healthy')).toBeDefined();
    expect(healthy.sentFrames.filter((f) => f.type === 'device.ping')).toHaveLength(3);
    expect(vi.getTimerCount()).toBe(2);

    // Disconnecting last surviving device clears BOTH timers cleanly
    registry.unregisterConnection('dev_healthy', healthy.socket);
    expect(vi.getTimerCount()).toBe(0);

    // Advancing further emits no additional frames
    const countAfterDisconnect = healthy.sentFrames.length;
    vi.advanceTimersByTime(1_000);
    expect(healthy.sentFrames.length).toBe(countAfterDisconnect);
  });

  it('cleans up timers without leaks across unregister, revoke, reregister, stopHeartbeatSweep, and closeAll', () => {
    vi.useFakeTimers();
    vi.setSystemTime(1_700_000_000_000);

    const registry = new DeviceTunnelRegistry({
      heartbeatIntervalMs: 1_000,
      heartbeatTimeoutMs: 3_000,
    });

    const addConn = (deviceId: string) => {
      const handle = createMockSocket();
      const now = Date.now();
      registry.registerConnection({
        deviceId,
        spaceId: 'spc_1',
        ownerUserId: 'usr_1',
        clientVersion: '0.4.0',
        trustMode: 'enforce',
        sealIntact: true,
        socket: handle.socket,
        connectedAtMs: now,
        lastHeartbeatMs: now,
        activeJobs: 0,
      });
      return handle;
    };

    // 1. Multi-connection unregister: timer remains active until the LAST connection leaves
    const d1 = addConn('dev_1');
    const d2 = addConn('dev_2');
    expect(vi.getTimerCount()).toBe(1);
    registry.unregisterConnection('dev_1', d1.socket);
    expect(vi.getTimerCount()).toBe(1);
    registry.unregisterConnection('dev_2', d2.socket);
    expect(vi.getTimerCount()).toBe(0);

    // 2. closeForRevoke on last connection clears timer
    addConn('dev_revoke');
    expect(vi.getTimerCount()).toBe(1);
    registry.closeForRevoke('dev_revoke');
    expect(vi.getTimerCount()).toBe(0);

    // 3. closeForReregister on last connection clears timer
    addConn('dev_rereg');
    expect(vi.getTimerCount()).toBe(1);
    registry.closeForReregister('dev_rereg');
    expect(vi.getTimerCount()).toBe(0);

    // 4. stopHeartbeatSweep clears timers immediately
    const dStop = addConn('dev_stop');
    expect(vi.getTimerCount()).toBe(1);
    registry.stopHeartbeatSweep();
    expect(vi.getTimerCount()).toBe(0);
    vi.advanceTimersByTime(10_000);
    expect(dStop.sentFrames).toHaveLength(0);
    expect(dStop.closed).toHaveLength(0);

    // 5. closeAll (registry dispose) closes active sockets and clears timers
    registry.startHeartbeatSweep();
    expect(vi.getTimerCount()).toBe(1);
    registry.closeAll();
    expect(vi.getTimerCount()).toBe(0);
    expect(dStop.closed).toEqual([{ code: 1001, reason: 'SERVER_SHUTDOWN' }]);

    vi.advanceTimersByTime(60_000);
    expect(dStop.sentFrames).toHaveLength(0);
  });
});

describe('Devices WSS tunnel active heartbeat E2E', () => {
  it('keeps passive desktop-protocol client alive past timeout, refreshes lastSeenAtMs, and kicks silent client with 4000 HEARTBEAT_TIMEOUT', async () => {
    await withTempCloudServer(
      {
        deviceHeartbeat: {
          heartbeatIntervalMs: 80,
          heartbeatTimeoutMs: 280,
        },
      },
      async ({ server }) => {
        const reg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
          method: 'POST',
          body: {
            username: 'hb_user',
            email: 'hb@example.com',
            password: 'Password123!',
          },
        });
        expect(reg.status).toBe(201);
        const token = reg.json.data.accessToken as string;
        const spaceId = reg.json.data.defaultSpace.id as string;

        const registerDevice = async (name: string) => {
          const res = await apiJson(server.baseUrl, '/api/v1/devices/register', {
            method: 'POST',
            token,
            body: {
              spaceId,
              name,
              platform: 'win32',
              arch: 'x64',
              clientVersion: '0.4.0',
              protocolVersion: '1.0',
            },
          });
          expect(res.status).toBe(201);
          return {
            deviceId: res.json.data.deviceId as string,
            deviceSecret: res.json.data.deviceSecret as string,
          };
        };

        const responsiveDev = await registerDevice('Healthy-Desktop');
        const silentDev = await registerDevice('Frozen-Desktop');

        // 1. Healthy passive client (replies to server device.ping identically to Desktop tunnel-client.js)
        const healthyWs = new WebSocket(`${server.wsBaseUrl}/api/v1/devices/tunnel`);
        const silentWs = new WebSocket(`${server.wsBaseUrl}/api/v1/devices/tunnel`);
        try {
          await Promise.all([waitForWsOpen(healthyWs), waitForWsOpen(silentWs)]);

          const healthyAckPromise = nextWsJson(healthyWs, (m) => m.type === 'device.hello_ack');
          healthyWs.send(
            JSON.stringify({
              type: 'device.hello',
              deviceId: responsiveDev.deviceId,
              deviceSecret: responsiveDev.deviceSecret,
              clientVersion: '0.4.0',
              protocolVersion: '1.0',
            }),
          );
          const healthyAck = await healthyAckPromise;
          expect(healthyAck.heartbeatIntervalMs).toBe(80);
          expect(healthyAck.heartbeatTimeoutMs).toBe(280);

          const beforeRes = await apiJson(
            server.baseUrl,
            `/api/v1/devices/${responsiveDev.deviceId}`,
            { token },
          );
          const initialLastSeenAtMs = beforeRes.json.data.lastSeenAtMs as number;
          expect(typeof initialLastSeenAtMs).toBe('number');

          const healthyPings: Array<{ seq: number; tsMs: number }> = [];
          let reportedActiveJobs = 1;
          let healthyClosed = false;
          healthyWs.once('close', () => {
            healthyClosed = true;
          });

          const fivePingsReceived = new Promise<void>((resolve, reject) => {
            const guard = setTimeout(() => {
              reject(new Error(`Only received ${healthyPings.length} device.ping frames`));
            }, 4000);
            healthyWs.on('message', (raw) => {
              const frame = JSON.parse(raw.toString('utf8')) as Record<string, unknown>;
              if (frame.type === 'device.ping') {
                const seq = frame.seq as number;
                const tsMs = frame.tsMs as number;
                healthyPings.push({ seq, tsMs });
                // Match buildDevicePongFrame in Desktop tunnel-protocol.js
                healthyWs.send(
                  JSON.stringify({
                    type: 'device.pong',
                    tsMs,
                    activeJobs: reportedActiveJobs,
                    seq,
                  }),
                );
                if (healthyPings.length >= 5) {
                  clearTimeout(guard);
                  resolve();
                }
              }
            });
          });

          // 2. Silent client: completes hello_ack, then ignores every server device.ping
          const silentAckPromise = nextWsJson(silentWs, (m) => m.type === 'device.hello_ack');
          const silentClosePromise = waitForWsClose(silentWs);
          const silentPings: Array<Record<string, unknown>> = [];
          silentWs.on('message', (raw) => {
            const frame = JSON.parse(raw.toString('utf8')) as Record<string, unknown>;
            if (frame.type === 'device.ping') {
              silentPings.push(frame);
            }
          });
          silentWs.send(
            JSON.stringify({
              type: 'device.hello',
              deviceId: silentDev.deviceId,
              deviceSecret: silentDev.deviceSecret,
              clientVersion: '0.4.0',
              protocolVersion: '1.0',
            }),
          );
          await silentAckPromise;

          // Wait for both: healthy client survives >= 5 pings (> 400ms > 280ms timeout) AND silent client gets evicted
          const [, silentClosed] = await Promise.all([fivePingsReceived, silentClosePromise]);

          expect(silentPings.length).toBeGreaterThanOrEqual(1);
          expect(silentClosed.code).toBe(4000);
          expect(silentClosed.reason).toBe('HEARTBEAT_TIMEOUT');

          expect(healthyClosed).toBe(false);
          expect(healthyWs.readyState).toBe(WebSocket.OPEN);
          expect(healthyPings.length).toBeGreaterThanOrEqual(5);
          for (let i = 0; i < healthyPings.length; i += 1) {
            expect(Number.isInteger(healthyPings[i]!.seq)).toBe(true);
            expect(typeof healthyPings[i]!.tsMs).toBe('number');
            if (i > 0) {
              expect(healthyPings[i]!.seq).toBeGreaterThan(healthyPings[i - 1]!.seq);
            }
          }

          // Healthy client reflects activeJobs=1 ('busy') and refreshed lastSeenAtMs in DB
          const afterBusy = await apiJson(
            server.baseUrl,
            `/api/v1/devices/${responsiveDev.deviceId}`,
            { token },
          );
          expect(afterBusy.json.data.status).toBe('busy');
          expect(afterBusy.json.data.lastSeenAtMs).toBeGreaterThan(initialLastSeenAtMs);

          // Flip activeJobs back to 0 and wait one more ping/pong -> 'online_idle'
          reportedActiveJobs = 0;
          await nextWsJson(healthyWs, (m) => m.type === 'device.ping');
          // Wait briefly for server to process our pong frame
          await new Promise((r) => setTimeout(r, 30));
          const afterIdle = await apiJson(
            server.baseUrl,
            `/api/v1/devices/${responsiveDev.deviceId}`,
            { token },
          );
          expect(afterIdle.json.data.status).toBe('online_idle');

          // Silent client is now paired_offline
          const silentAfter = await apiJson(
            server.baseUrl,
            `/api/v1/devices/${silentDev.deviceId}`,
            { token },
          );
          expect(silentAfter.json.data.status).toBe('paired_offline');
        } finally {
          if (healthyWs.readyState === WebSocket.OPEN || healthyWs.readyState === WebSocket.CONNECTING) {
            healthyWs.close();
          }
          if (silentWs.readyState === WebSocket.OPEN || silentWs.readyState === WebSocket.CONNECTING) {
            silentWs.close();
          }
        }
      },
    );
  });
});
