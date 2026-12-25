import { describe, expect, it } from 'vitest';
import WebSocket from 'ws';
import {
  apiJson,
  nextWsJson,
  waitForWsClose,
  waitForWsOpen,
  withTempCloudServer,
} from './helpers.js';

const MACHINE_A = 'mch_0123456789abcdef0123456789abcdef';
const MACHINE_B = 'mch_fedcba9876543210fedcba9876543210';

async function registerUser(
  baseUrl: string,
  username: string,
  email: string,
  password = 'password123',
) {
  const reg = await apiJson(baseUrl, '/api/v1/auth/register', {
    method: 'POST',
    body: { username, email, password },
  });
  expect(reg.status).toBe(201);
  return {
    token: reg.json.data.accessToken as string,
    userId: reg.json.data.user.id as string,
    hubSpaceId: reg.json.data.defaultSpace.id as string,
    accountHubSpaceId: reg.json.data.accountHubSpaceId as string,
  };
}

describe('Cloud Sharing Plane A: Live Federation, Tunnel, Aggregated Gateway & 0ms Eviction E2E', () => {
  it('exposes cloudSharing capability, verified accountHubSpaceId, cloud-share hub guard, audit log, and dual devices list shape', async () => {
    await withTempCloudServer({}, async ({ server }) => {
      // 1. /api/v1/server-info
      const infoRes = await apiJson(server.baseUrl, '/api/v1/server-info');
      expect(infoRes.status).toBe(200);
      expect(infoRes.json.data.capabilities.cloudSharing).toBe(true);

      // 2. Register, /auth/me, /auth/login
      const user = await registerUser(server.baseUrl, 'planea1', 'planea1@example.com');
      expect(user.accountHubSpaceId).toBe(user.hubSpaceId);

      const meRes = await apiJson(server.baseUrl, '/api/v1/auth/me', { token: user.token });
      expect(meRes.status).toBe(200);
      expect(meRes.json.data.accountHubSpaceId).toBe(user.hubSpaceId);

      const loginRes = await apiJson(server.baseUrl, '/api/v1/auth/login', {
        method: 'POST',
        body: { usernameOrEmail: 'planea1', password: 'password123' },
      });
      expect(loginRes.status).toBe(200);
      expect(loginRes.json.data.accountHubSpaceId).toBe(user.hubSpaceId);
      expect(typeof loginRes.json.data.expiresAtMs).toBe('number');
      expect(loginRes.json.data.expiresAtMs).toBeGreaterThan(Date.now());

      // Create Team Space
      const teamRes = await apiJson(server.baseUrl, '/api/v1/spaces', {
        method: 'POST',
        token: user.token,
        body: { name: 'Team Alpha' },
      });
      expect(teamRes.status).toBe(201);
      const teamSpaceId = teamRes.json.data.id as string;

      // Register device in hub space
      const devRes = await apiJson(server.baseUrl, '/api/v1/devices/register', {
        method: 'POST',
        token: user.token,
        body: {
          spaceId: user.hubSpaceId,
          name: 'Workstation-A',
          hostname: 'ws-alpha.local',
          alias: 'Office PC',
          machineId: MACHINE_A,
          platform: 'win32',
          arch: 'x64',
          clientVersion: '0.4.0',
          protocolVersion: '1.0',
          capabilities: ['worktree', 'fs', 'subprocess'],
        },
      });
      expect(devRes.status).toBe(201);
      const deviceId = devRes.json.data.deviceId as string;

      // 3. Hub guard rejects Team Space with 403 CLOUD_SHARE_SPACE_MISMATCH
      const teamToggle = await apiJson(
        server.baseUrl,
        `/api/v1/spaces/${teamSpaceId}/devices/${deviceId}/cloud-share`,
        {
          method: 'PUT',
          token: user.token,
          body: { enabled: true, machineId: MACHINE_A },
        },
      );
      expect(teamToggle.status).toBe(403);
      expect(teamToggle.json.error.code).toBe('CLOUD_SHARE_SPACE_MISMATCH');

      // 4. Invalid machineId rejected with 400
      const badMachine = await apiJson(
        server.baseUrl,
        `/api/v1/spaces/${user.hubSpaceId}/devices/${deviceId}/cloud-share`,
        {
          method: 'PUT',
          token: user.token,
          body: { enabled: true, machineId: 'bad_machine_id' },
        },
      );
      expect(badMachine.status).toBe(400);

      // 5. Valid enable on personal Account Hub Space
      const enableRes = await apiJson(
        server.baseUrl,
        `/api/v1/spaces/${user.hubSpaceId}/devices/${deviceId}/cloud-share`,
        {
          method: 'PUT',
          token: user.token,
          body: {
            enabled: true,
            machineId: MACHINE_A,
            shareCapabilities: ['conversations', 'workspaces', 'bots', 'streams'],
          },
        },
      );
      expect(enableRes.status).toBe(200);
      expect(enableRes.json.data.enabled).toBe(true);
      expect(enableRes.json.data.cloudShareEnabled).toBe(true);
      expect(enableRes.json.data.machineId).toBe(MACHINE_A);

      // Verify audit row persisted in SQLite
      expect(server.ctx.dbHandle.dialect).toBe('sqlite');
      if (server.ctx.dbHandle.dialect === 'sqlite') {
        const auditRows = server.ctx.dbHandle.rawSqlite
          .prepare(
            'SELECT actor_user_id, space_id, device_id, machine_id, enabled FROM device_cloud_share_audit_logs WHERE device_id = ?',
          )
          .all(deviceId) as Array<Record<string, unknown>>;
        expect(auditRows.length).toBe(1);
        expect(auditRows[0]).toMatchObject({
          actor_user_id: user.userId,
          space_id: user.hubSpaceId,
          device_id: deviceId,
          machine_id: MACHINE_A,
          enabled: 1,
        });
      }

      // 6. Both GET /api/v1/devices and GET /api/v1/spaces/:spaceId/devices return { items, devices }
      const listGlobal = await apiJson(
        server.baseUrl,
        `/api/v1/devices?spaceId=${user.hubSpaceId}`,
        { token: user.token },
      );
      expect(listGlobal.status).toBe(200);
      expect(Array.isArray(listGlobal.json.data.items)).toBe(true);
      expect(Array.isArray(listGlobal.json.data.devices)).toBe(true);
      expect(listGlobal.json.data.items[0].cloudShareEnabled).toBe(true);
      expect(listGlobal.json.data.devices[0].machineId).toBe(MACHINE_A);

      const listSpace = await apiJson(
        server.baseUrl,
        `/api/v1/spaces/${user.hubSpaceId}/devices`,
        { token: user.token },
      );
      expect(listSpace.status).toBe(200);
      expect(listSpace.json.data.items.length).toBe(1);
      expect(listSpace.json.data.devices.length).toBe(1);
      expect(listSpace.json.data.items[0].alias).toBe('Office PC');
    });
  });

  it('federates live peer catalog over WSS with special local IDs, routes desktop gateway RPC/search/bots/mux, and enforces 0ms RAM eviction with zero Plane A DB persistence', async () => {
    await withTempCloudServer({}, async ({ server }) => {
      const user = await registerUser(server.baseUrl, 'planea2', 'planea2@example.com');

      // Seed a real cloud-sandbox session in DB to prove Plane A eviction NEVER touches cloud-sandbox assets
      const cloudSession = server.ctx.services.session.createSession(
        user.userId,
        user.hubSpaceId,
        { title: 'Cloud Sandbox Retained Session' },
      );

      // Register Device A (for toggle-off & going_offline) and Device B (for revoke second-factor)
      const regA = await apiJson(server.baseUrl, '/api/v1/devices/register', {
        method: 'POST',
        token: user.token,
        body: {
          spaceId: user.hubSpaceId,
          name: 'PC-Alpha',
          hostname: 'alpha-box',
          machineId: MACHINE_A,
          platform: 'win32',
          arch: 'x64',
          clientVersion: '0.4.0',
          protocolVersion: '1.0',
        },
      });
      const devAId = regA.json.data.deviceId as string;
      const devASecret = regA.json.data.deviceSecret as string;

      const regB = await apiJson(server.baseUrl, '/api/v1/devices/register', {
        method: 'POST',
        token: user.token,
        body: {
          spaceId: user.hubSpaceId,
          name: 'PC-Beta',
          hostname: 'beta-box',
          machineId: MACHINE_B,
          platform: 'darwin',
          arch: 'arm64',
          clientVersion: '0.4.0',
          protocolVersion: '1.0',
        },
      });
      const devBId = regB.json.data.deviceId as string;
      const devBSecret = regB.json.data.deviceSecret as string;

      // Enable cloud share on Device A and Device B
      for (const [devId, mId] of [
        [devAId, MACHINE_A],
        [devBId, MACHINE_B],
      ] as const) {
        const res = await apiJson(
          server.baseUrl,
          `/api/v1/spaces/${user.hubSpaceId}/devices/${devId}/cloud-share`,
          {
            method: 'PUT',
            token: user.token,
            body: { enabled: true, machineId: mId },
          },
        );
        expect(res.status).toBe(200);
      }

      // Connect Device A tunnel WSS
      const wsA = new WebSocket(`${server.wsBaseUrl}/api/v1/devices/tunnel`);
      await waitForWsOpen(wsA);

      const seenRpcFrames: any[] = [];
      wsA.on('message', (raw) => {
        const frame = JSON.parse(raw.toString('utf8'));
        if (frame.type === 'rpc.request') {
          seenRpcFrames.push(frame);
          if (frame.method === 'host.session.search') {
            wsA.send(
              JSON.stringify({
                type: 'rpc.response',
                rpcId: frame.rpcId,
                ok: true,
                result: {
                  items: [
                    {
                      sessionId: 'ses:foo/bar~baz',
                      snippet: 'Matched local tilde session',
                    },
                  ],
                },
              }),
            );
            return;
          }
          if (frame.method === 'host.dshBots.read') {
            wsA.send(
              JSON.stringify({
                type: 'rpc.response',
                rpcId: frame.rpcId,
                ok: true,
                result: {
                  content: 'Bot soul memory from PC-Alpha',
                  botId: frame.params?.params?.botId ?? frame.params?.botId,
                },
              }),
            );
            return;
          }
          wsA.send(
            JSON.stringify({
              type: 'rpc.response',
              rpcId: frame.rpcId,
              ok: true,
              result: {
                echoedMethod: frame.method,
                echoedParams: frame.params,
                actorUserId: frame.actorUserId,
                sessionId: frame.params?.sessionId ?? 'ses:foo/bar~baz',
              },
            }),
          );
        } else if (frame.type === 'stream.open') {
          wsA.send(
            JSON.stringify({
              type: 'stream.item',
              streamId: frame.streamId,
              seq: 1,
              value: { type: 'assistant/message', text: 'live-peer-stream-chunk' },
            }),
          );
          wsA.send(
            JSON.stringify({
              type: 'stream.end',
              streamId: frame.streamId,
              reason: 'eof',
            }),
          );
        }
      });

      const ackAPromise = nextWsJson(wsA, (m) => m.type === 'device.hello_ack');
      wsA.send(
        JSON.stringify({
          type: 'device.hello',
          deviceId: devAId,
          deviceSecret: devASecret,
          machineId: MACHINE_A,
          hostname: 'alpha-box',
          clientVersion: '0.4.0',
          protocolVersion: '1.0',
          trustMode: 'enforce',
          sealIntact: true,
        }),
      );
      await ackAPromise;

      // Push device.cloud_share + share.catalog_sync with local IDs containing ~, :, /
      const localWsId = 'ws:team/alpha~1';
      const localSesId = 'ses:foo/bar~baz';
      const localSesDeltaId = 'ses:delta/item~2';
      const localBotId = 'bot:ops/helper~v2';
      const peerWsId = `peer~${MACHINE_A}~${localWsId}`;
      const peerSesId = `peer~${MACHINE_A}~${localSesId}`;
      const peerSesDeltaId = `peer~${MACHINE_A}~${localSesDeltaId}`;
      const peerBotId = `peer~${MACHINE_A}~${localBotId}`;

      wsA.send(
        JSON.stringify({
          type: 'device.cloud_share',
          enabled: true,
          machineId: MACHINE_A,
          shareCapabilities: ['conversations', 'workspaces', 'bots', 'streams'],
        }),
      );
      wsA.send(
        JSON.stringify({
          type: 'share.catalog_sync',
          machineId: MACHINE_A,
          deviceId: devAId,
          hostName: 'alpha-box',
          platform: 'win32',
          generatedAtMs: Date.now(),
          workspaces: [
            {
              workspaceId: localWsId,
              title: 'Alpha Repo',
              path: 'C:/repo/alpha',
              sessionIds: [localSesId],
            },
          ],
          sessions: [
            {
              sessionId: localSesId,
              workspaceId: localWsId,
              cwd: 'C:/repo/alpha',
              updatedAtMs: Date.now(),
              projections: { asOfSeq: 2, values: { title: 'Tilde Session' } },
            },
          ],
          bots: [
            {
              id: localBotId,
              name: 'Ops Helper',
              status: 'online',
            },
          ],
        }),
      );

      // Push share.catalog_delta adding a second session, then verify both exist
      wsA.send(
        JSON.stringify({
          type: 'share.catalog_delta',
          machineId: MACHINE_A,
          deviceId: devAId,
          tsMs: Date.now(),
          sessionsUpsert: [
            {
              sessionId: localSesDeltaId,
              workspaceId: localWsId,
              updatedAtMs: Date.now(),
              projections: { asOfSeq: 1, values: { title: 'Delta Session' } },
            },
          ],
        }),
      );

      // Wait briefly for tunnel message loop to process frames
      await new Promise((r) => setTimeout(r, 60));

      // 1. Aggregated /api/workspace/list
      const wsListRes = await fetch(`${server.baseUrl}/spaces/${user.hubSpaceId}/api/workspace/list`, {
        method: 'POST',
        headers: {
          authorization: `Bearer ${user.token}`,
          'content-type': 'application/json',
          'x-wisle-space-id': user.hubSpaceId,
        },
        body: JSON.stringify({ type: 'client-request', rpcId: 'r_ws', args: {} }),
      });
      expect(wsListRes.status).toBe(200);
      const wsListBody = (await wsListRes.json()) as any;
      const wsItems = (wsListBody.result?.value?.items ?? wsListBody.items ?? []) as any[];
      const peerWs = wsItems.find((w) => w.workspaceId === peerWsId);
      expect(peerWs).toBeDefined();
      expect(peerWs.shareSource).toBe('live-peer');
      expect(peerWs.originMachineId).toBe(MACHINE_A);
      expect(peerWs.sessionIds).toContain(peerSesId);

      // 2. Aggregated /api/session/list (both cloud-sandbox and live-peer sessions present)
      const sesListRes = await fetch(`${server.baseUrl}/spaces/${user.hubSpaceId}/api/session/list`, {
        method: 'POST',
        headers: {
          authorization: `Bearer ${user.token}`,
          'content-type': 'application/json',
          'x-wisle-space-id': user.hubSpaceId,
        },
        body: JSON.stringify({ type: 'client-request', rpcId: 'r_ses', args: {} }),
      });
      expect(sesListRes.status).toBe(200);
      const sesListBody = (await sesListRes.json()) as any;
      const sesItems = (sesListBody.result?.value?.items ?? sesListBody.items ?? []) as any[];
      const ids = sesItems.map((s) => s.sessionId);
      expect(ids).toContain(cloudSession.sessionId);
      expect(ids).toContain(peerSesId);
      expect(ids).toContain(peerSesDeltaId);

      // Push share.evict for localSesDeltaId and verify immediate removal
      wsA.send(
        JSON.stringify({
          type: 'share.evict',
          machineId: MACHINE_A,
          sessionIds: [localSesDeltaId],
        }),
      );
      await new Promise((r) => setTimeout(r, 40));

      const afterEvictSes = server.ctx.services.liveShare.listAggregatedSessions(
        user.userId,
        user.hubSpaceId,
      );
      expect(afterEvictSes.sessions.map((s) => s.sessionId)).toEqual([peerSesId]);

      // 3. Aggregated /api/session/search fan-out
      const searchRes = await fetch(`${server.baseUrl}/spaces/${user.hubSpaceId}/api/session/search`, {
        method: 'POST',
        headers: {
          authorization: `Bearer ${user.token}`,
          'content-type': 'application/json',
          'x-wisle-space-id': user.hubSpaceId,
        },
        body: JSON.stringify({
          type: 'client-request',
          rpcId: 'r_search',
          args: { request: { query: 'tilde' } },
        }),
      });
      expect(searchRes.status).toBe(200);
      const searchBody = (await searchRes.json()) as any;
      const searchVal = searchBody.result?.value ?? searchBody;
      expect(searchVal.items.some((i: any) => i.sessionId === peerSesId)).toBe(true);

      // 4. Direct peer RPC strips peer~<machineId>~ prefix & strips spoofed actorUserId
      const peerRpcRes = await fetch(`${server.baseUrl}/spaces/${user.hubSpaceId}/api/session/page`, {
        method: 'POST',
        headers: {
          authorization: `Bearer ${user.token}`,
          'content-type': 'application/json',
          'x-wisle-space-id': user.hubSpaceId,
        },
        body: JSON.stringify({
          type: 'client-request',
          rpcId: 'r_page',
          payload: {
            args: {
              request: {
                sessionId: peerSesId,
                actorUserId: 'spoofed_attacker',
              },
            },
          },
        }),
      });
      expect(peerRpcRes.status).toBe(200);
      const peerRpcBody = (await peerRpcRes.json()) as any;
      expect(peerRpcBody.result?.ok).toBe(true);
      const pageCall = seenRpcFrames.find((f) => f.method === 'host.session.page');
      expect(pageCall).toBeDefined();
      expect(pageCall.actorUserId).toBe(user.userId);
      expect(pageCall.params.sessionId).toBe(localSesId);

      // 5. Destructive delete on live-peer entity blocked with 403 LIVE_PEER_DELETE_SOURCE_ONLY
      const delPeerRes = await fetch(
        `${server.baseUrl}/spaces/${user.hubSpaceId}/api/session/delete`,
        {
          method: 'POST',
          headers: {
            authorization: `Bearer ${user.token}`,
            'content-type': 'application/json',
            'x-wisle-space-id': user.hubSpaceId,
          },
          body: JSON.stringify({
            type: 'client-request',
            rpcId: 'r_del',
            args: { request: { sessionId: peerSesId } },
          }),
        },
      );
      expect(delPeerRes.status).toBe(403);
      const delPeerBody = (await delPeerRes.json()) as any;
      expect(delPeerBody.error.code).toBe('LIVE_PEER_DELETE_SOURCE_ONLY');

      // 6. Desktop /dsh-bots/rpc: aggregated list + allowed read + forbidden method
      const botsListRes = await fetch(`${server.baseUrl}/spaces/${user.hubSpaceId}/dsh-bots/rpc`, {
        method: 'POST',
        headers: {
          authorization: `Bearer ${user.token}`,
          'content-type': 'application/json',
          'x-wisle-space-id': user.hubSpaceId,
        },
        body: JSON.stringify({ method: 'bots.list', params: {} }),
      });
      expect(botsListRes.status).toBe(200);
      const botsListBody = (await botsListRes.json()) as any;
      const listedBots = (botsListBody.result?.bots ?? []) as any[];
      const peerBot = listedBots.find((b) => b.id === peerBotId);
      expect(peerBot).toBeDefined();
      expect(peerBot.hostKind).toBe('device-shared');
      expect(peerBot.shareSource).toBe('live-peer');

      const botReadRes = await fetch(`${server.baseUrl}/spaces/${user.hubSpaceId}/dsh-bots/rpc`, {
        method: 'POST',
        headers: {
          authorization: `Bearer ${user.token}`,
          'content-type': 'application/json',
          'x-wisle-space-id': user.hubSpaceId,
        },
        body: JSON.stringify({
          method: 'bots.memory.read',
          params: { botId: peerBotId },
        }),
      });
      expect(botReadRes.status).toBe(200);
      const botReadBody = (await botReadRes.json()) as any;
      expect(botReadBody.ok).toBe(true);
      expect(botReadBody.result.content).toBe('Bot soul memory from PC-Alpha');

      const botForbiddenRes = await fetch(
        `${server.baseUrl}/spaces/${user.hubSpaceId}/dsh-bots/rpc`,
        {
          method: 'POST',
          headers: {
            authorization: `Bearer ${user.token}`,
            'content-type': 'application/json',
            'x-wisle-space-id': user.hubSpaceId,
          },
          body: JSON.stringify({
            method: 'bots.delete',
            params: { botId: peerBotId },
          }),
        },
      );
      expect(botForbiddenRes.status).toBe(403);
      const botForbiddenBody = (await botForbiddenRes.json()) as any;
      expect(botForbiddenBody.error.code).toBe('DSH_BOTS_METHOD_FORBIDDEN');

      // 7. WSS /spaces/:spaceId/api/remote.mux rejects ?token= with 4001 JWT_IN_QUERY_FORBIDDEN
      const badMux = new WebSocket(
        `${server.wsBaseUrl}/spaces/${user.hubSpaceId}/api/remote.mux?token=${user.token}`,
        'wisle.v1',
      );
      const badMuxClose = await waitForWsClose(badMux);
      expect(badMuxClose.code).toBe(4001);
      expect(badMuxClose.reason).toBe('JWT_IN_QUERY_FORBIDDEN');

      // Valid remote.mux opens peer stream and receives streamed item + end
      const muxWs = new WebSocket(
        `${server.wsBaseUrl}/spaces/${user.hubSpaceId}/api/remote.mux`,
        'wisle.v1',
        { headers: { authorization: `Bearer ${user.token}` } },
      );
      await waitForWsOpen(muxWs);
      const streamItemPromise = nextWsJson(
        muxWs,
        (m) => m.streamId === 'st_peer_1' && m.type === 'item',
      );
      muxWs.send(
        JSON.stringify({
          type: 'open',
          streamId: 'st_peer_1',
          endpoint: 'session/follow',
          payload: { args: { sessionId: peerSesId } },
        }),
      );
      const streamFrame = await streamItemPromise;
      expect(streamFrame.value).toMatchObject({
        type: 'assistant/message',
        text: 'live-peer-stream-chunk',
      });
      muxWs.close();

      // 8. 0ms eviction on cloud-share toggle-off (cloud-sandbox session untouched!)
      const toggleOff = await apiJson(
        server.baseUrl,
        `/api/v1/spaces/${user.hubSpaceId}/devices/${devAId}/cloud-share`,
        {
          method: 'PUT',
          token: user.token,
          body: { enabled: false, machineId: MACHINE_A },
        },
      );
      expect(toggleOff.status).toBe(200);
      expect(
        server.ctx.services.liveShare.listAggregatedWorkspaces(user.userId, user.hubSpaceId),
      ).toHaveLength(0);
      expect(
        server.ctx.services.liveShare.listAggregatedSessions(user.userId, user.hubSpaceId).sessions,
      ).toHaveLength(0);
      expect(
        server.ctx.services.session.listSessions(user.userId, user.hubSpaceId).map((s) => s.sessionId),
      ).toContain(cloudSession.sessionId);

      // Re-enable, re-sync, then 0ms eviction on device.going_offline
      await apiJson(
        server.baseUrl,
        `/api/v1/spaces/${user.hubSpaceId}/devices/${devAId}/cloud-share`,
        {
          method: 'PUT',
          token: user.token,
          body: { enabled: true, machineId: MACHINE_A },
        },
      );
      wsA.send(
        JSON.stringify({
          type: 'share.catalog_sync',
          machineId: MACHINE_A,
          deviceId: devAId,
          hostName: 'alpha-box',
          platform: 'win32',
          generatedAtMs: Date.now(),
          workspaces: [{ workspaceId: localWsId, title: 'Alpha Repo' }],
          sessions: [{ sessionId: localSesId, workspaceId: localWsId }],
          bots: [],
        }),
      );
      await new Promise((r) => setTimeout(r, 40));
      expect(
        server.ctx.services.liveShare.listAggregatedWorkspaces(user.userId, user.hubSpaceId),
      ).toHaveLength(1);

      wsA.send(JSON.stringify({ type: 'device.going_offline', reason: 'app_quit', machineId: MACHINE_A }));
      await new Promise((r) => setTimeout(r, 40));
      expect(
        server.ctx.services.liveShare.listAggregatedWorkspaces(user.userId, user.hubSpaceId),
      ).toHaveLength(0);
      wsA.close();

      // 9. Device B connect -> sync -> revoke with second-factor -> 4003 close reason & 0ms eviction
      const wsB = new WebSocket(`${server.wsBaseUrl}/api/v1/devices/tunnel`);
      await waitForWsOpen(wsB);
      const ackBPromise = nextWsJson(wsB, (m) => m.type === 'device.hello_ack');
      wsB.send(
        JSON.stringify({
          type: 'device.hello',
          deviceId: devBId,
          deviceSecret: devBSecret,
          machineId: MACHINE_B,
          hostname: 'beta-box',
          clientVersion: '0.4.0',
          protocolVersion: '1.0',
          trustMode: 'enforce',
          sealIntact: true,
        }),
      );
      await ackBPromise;
      wsB.send(
        JSON.stringify({
          type: 'share.catalog_sync',
          machineId: MACHINE_B,
          deviceId: devBId,
          hostName: 'beta-box',
          platform: 'darwin',
          generatedAtMs: Date.now(),
          workspaces: [{ workspaceId: 'ws:beta', title: 'Beta WS' }],
          sessions: [{ sessionId: 'ses:beta', workspaceId: 'ws:beta' }],
          bots: [],
        }),
      );
      await new Promise((r) => setTimeout(r, 40));
      expect(
        server.ctx.services.liveShare.listAggregatedWorkspaces(user.userId, user.hubSpaceId),
      ).toHaveLength(1);

      const closeBPromise = waitForWsClose(wsB);
      const revokeB = await apiJson(server.baseUrl, `/api/v1/devices/${devBId}/revoke`, {
        method: 'POST',
        token: user.token,
        body: { reason: 'second-factor check failed' },
      });
      expect(revokeB.status).toBe(200);
      const closedB = await closeBPromise;
      expect(closedB.code).toBe(4003);
      expect(closedB.reason).toContain('second-factor');
      expect(
        server.ctx.services.liveShare.listAggregatedWorkspaces(user.userId, user.hubSpaceId),
      ).toHaveLength(0);

      // 10. Zero Plane A rows or tables in SQLite, cloud-sandbox session intact
      if (server.ctx.dbHandle.dialect === 'sqlite') {
        const tables = server.ctx.dbHandle.rawSqlite
          .prepare("SELECT name FROM sqlite_master WHERE type = 'table'")
          .all() as Array<{ name: string }>;
        const tableNames = tables.map((t) => t.name);
        expect(tableNames.some((n) => n.includes('live_share') || n.includes('peer_catalog'))).toBe(
          false,
        );
        const sessionRows = server.ctx.dbHandle.rawSqlite
          .prepare('SELECT id FROM space_sessions WHERE space_id = ?')
          .all(user.hubSpaceId) as Array<{ id: string }>;
        expect(sessionRows.map((r) => r.id)).toEqual([cloudSession.sessionId]);
      }
    });
  });

  it('fixes BUG-03, BUG-05, BUG-09, BUG-10, BUG-11, BUG-12, BUG-13, BUG-14 end-to-end when sandbox is paused/asleep', async () => {
    await withTempCloudServer(
      {
        config: {
          defaultExecutionMode: 'cloud_sandbox',
          cloudSandboxEnabled: false,
        },
      },
      async ({ server }) => {
        const user = await registerUser(server.baseUrl, 'bugfixuser', 'bugfix@example.com');

        // BUG-05: Normal cloud DB session MUST NOT have synthetic presentation
        const ungroupedCloudSession = server.ctx.services.session.createSession(
          user.userId,
          user.hubSpaceId,
          { title: 'Normal Cloud Chat' },
        );
        expect(ungroupedCloudSession.presentation).toBeUndefined();
        expect(ungroupedCloudSession.projections.values.presentation).toBeUndefined();

        // BUG-09: Persist a real cloud workspace in space_workspaces (and verify synthetic ws_space_* is rejected)
        server.ctx.services.session.upsertSpaceWorkspaces(user.hubSpaceId, [
          {
            workspaceId: `ws_space_${user.hubSpaceId}`,
            title: 'Bugfixuser Personal',
            path: `/wisle/spaces/${user.hubSpaceId}`,
          },
          {
            workspaceId: 'ws_cloud_real_1',
            title: 'Cloud Demo Repo',
            path: '/workspace/cloud-demo-repo',
            gitRemoteKey: 'github.com/acme/cloud-demo',
            createdAt: '2026-01-10T00:00:00.000Z',
            updatedAt: '2026-01-12T00:00:00.000Z',
          },
        ]);
        const cachedWs = server.ctx.services.session.listSpaceWorkspaces(user.hubSpaceId);
        expect(cachedWs).toHaveLength(1);
        expect(cachedWs[0]).toMatchObject({
          workspaceId: 'ws_cloud_real_1',
          title: 'Cloud Demo Repo',
          path: '/workspace/cloud-demo-repo',
          gitRemoteKey: 'github.com/acme/cloud-demo',
        });

        const groupedCloudSession = server.ctx.services.session.createSession(
          user.userId,
          user.hubSpaceId,
          { title: 'Cloud Repo Session', workspaceId: 'ws_cloud_real_1' },
        );

        // BUG-10: Register active device + revoked device, verify default includeRevoked=false
        const regActive = await apiJson(server.baseUrl, '/api/v1/devices/register', {
          method: 'POST',
          token: user.token,
          body: {
            spaceId: user.hubSpaceId,
            name: 'MacBook-Pro',
            hostname: 'macbook.local',
            machineId: MACHINE_A,
            platform: 'darwin',
            arch: 'arm64',
            clientVersion: '0.4.0',
            protocolVersion: '1.0',
          },
        });
        const devActiveId = regActive.json.data.deviceId as string;
        const devActiveSecret = regActive.json.data.deviceSecret as string;

        const regOld = await apiJson(server.baseUrl, '/api/v1/devices/register', {
          method: 'POST',
          token: user.token,
          body: {
            spaceId: user.hubSpaceId,
            name: 'MacBook-Pro',
            hostname: 'macbook.local',
            machineId: MACHINE_B,
            platform: 'darwin',
            arch: 'arm64',
            clientVersion: '0.4.0',
            protocolVersion: '1.0',
          },
        });
        const devOldId = regOld.json.data.deviceId as string;
        await apiJson(server.baseUrl, `/api/v1/devices/${devOldId}/revoke`, {
          method: 'POST',
          token: user.token,
          body: { reason: 're-paired' },
        });

        // Default GET /api/v1/devices and GET /api/v1/spaces/:spaceId/devices exclude revoked
        const defaultGlobalDevs = await apiJson(
          server.baseUrl,
          `/api/v1/devices?spaceId=${user.hubSpaceId}`,
          { token: user.token },
        );
        expect(defaultGlobalDevs.json.data.items.map((d: any) => d.deviceId)).toEqual([
          devActiveId,
        ]);
        const defaultSpaceDevs = await apiJson(
          server.baseUrl,
          `/api/v1/spaces/${user.hubSpaceId}/devices`,
          { token: user.token },
        );
        expect(defaultSpaceDevs.json.data.items.map((d: any) => d.deviceId)).toEqual([
          devActiveId,
        ]);

        // Explicit includeRevoked=true returns both
        const withRevokedSpace = await apiJson(
          server.baseUrl,
          `/api/v1/spaces/${user.hubSpaceId}/devices?includeRevoked=true`,
          { token: user.token },
        );
        expect(withRevokedSpace.json.data.items.map((d: any) => d.deviceId)).toContain(devOldId);
        expect(withRevokedSpace.json.data.items.map((d: any) => d.deviceId)).toContain(devActiveId);

        // Enable cloud share on active device and connect tunnel
        await apiJson(
          server.baseUrl,
          `/api/v1/spaces/${user.hubSpaceId}/devices/${devActiveId}/cloud-share`,
          {
            method: 'PUT',
            token: user.token,
            body: { enabled: true, machineId: MACHINE_A },
          },
        );

        const peerWs = new WebSocket(`${server.wsBaseUrl}/api/v1/devices/tunnel`);
        await waitForWsOpen(peerWs);
        const handledPeerRpcs: Array<{ method: string; params: any }> = [];
        peerWs.on('message', (raw) => {
          const frame = JSON.parse(raw.toString('utf8'));
          if (frame.type === 'rpc.request') {
            handledPeerRpcs.push({ method: frame.method, params: frame.params });
            peerWs.send(
              JSON.stringify({
                type: 'rpc.response',
                rpcId: frame.rpcId,
                ok: true,
                result: {
                  handled: frame.method,
                  sessionId: frame.params?.sessionId ?? 'ses_blank_new',
                  workspaceId: frame.params?.workspaceId ?? 'ws_mac_1',
                  created: frame.method === 'host.session.ensureBlank',
                },
              }),
            );
          }
        });

        const helloAckP = nextWsJson(peerWs, (m) => m.type === 'device.hello_ack');
        peerWs.send(
          JSON.stringify({
            type: 'device.hello',
            deviceId: devActiveId,
            deviceSecret: devActiveSecret,
            machineId: MACHINE_A,
            hostname: 'macbook.local',
            clientVersion: '0.4.0',
            protocolVersion: '1.0',
            trustMode: 'enforce',
            sealIntact: true,
          }),
        );
        await helloAckP;

        const localPeerWsId = 'ws_mac_1';
        const localPeerSes1 = 'ses_mac_1';
        const localPeerSes2 = 'ses_mac_2';
        const peerWsPrefixed = `peer~${MACHINE_A}~${localPeerWsId}`;
        const peerSes1Prefixed = `peer~${MACHINE_A}~${localPeerSes1}`;
        const peerSes2Prefixed = `peer~${MACHINE_A}~${localPeerSes2}`;

        peerWs.send(
          JSON.stringify({
            type: 'share.catalog_sync',
            machineId: MACHINE_A,
            deviceId: devActiveId,
            hostName: 'macbook.local',
            platform: 'darwin',
            scratchCwd: '/Users/dev/.dsh/scratch',
            generatedAtMs: Date.now(),
            workspaces: [
              {
                workspaceId: localPeerWsId,
                title: 'Wisle',
                path: '/Users/dev/Wisle',
                gitRemoteKey: 'github.com/acme/wisle',
                createdAt: '2026-02-01T10:00:00.000Z',
                updatedAt: '2026-02-02T12:00:00.000Z',
                sessionIds: [localPeerSes1, localPeerSes2, 'ses_excluded_local_only'],
              },
            ],
            sessions: [
              {
                sessionId: localPeerSes1,
                workspaceId: localPeerWsId,
                cwd: '/Users/dev/Wisle',
                running: true,
                unread: true,
                updatedAtMs: Date.now(),
                projections: { asOfSeq: 1, values: { title: 'Mac Initial Chat' } },
              },
              {
                sessionId: localPeerSes2,
                workspaceId: localPeerWsId,
                cwd: '/Users/dev/Wisle',
                running: false,
                updatedAtMs: Date.now() - 1000,
                projections: { asOfSeq: 1, values: { title: 'Mac Archived Chat' } },
              },
            ],
            bots: [],
            pinnedSessionIds: [localPeerSes1],
            archivedSessionIds: [localPeerSes2],
          }),
        );
        await new Promise((r) => setTimeout(r, 60));

        // BUG-05 + BUG-09: HTTP /api/session/list & /api/workspace/list while sandbox is PAUSED
        const httpSesList = await fetch(
          `${server.baseUrl}/spaces/${user.hubSpaceId}/api/session/list`,
          {
            method: 'POST',
            headers: {
              authorization: `Bearer ${user.token}`,
              'content-type': 'application/json',
            },
            body: JSON.stringify({ type: 'client-request', rpcId: 'r_sl', args: {} }),
          },
        );
        expect(httpSesList.status).toBe(200);
        const httpSesBody = (await httpSesList.json()) as any;
        const listedSessions = httpSesBody.result.value.items as any[];
        const normalCloudSummary = listedSessions.find(
          (s) => s.sessionId === ungroupedCloudSession.sessionId,
        );
        expect(normalCloudSummary).toBeDefined();
        expect(normalCloudSummary.presentation).toBeUndefined();
        expect(normalCloudSummary.projections.values.presentation).toBeUndefined();

        const httpWsList = await fetch(
          `${server.baseUrl}/spaces/${user.hubSpaceId}/api/workspace/list`,
          {
            method: 'POST',
            headers: {
              authorization: `Bearer ${user.token}`,
              'content-type': 'application/json',
            },
            body: JSON.stringify({ type: 'client-request', rpcId: 'r_wl', args: {} }),
          },
        );
        expect(httpWsList.status).toBe(200);
        const httpWsVal = ((await httpWsList.json()) as any).result.value;
        // No fake ws_space_* ghost workspace
        expect(
          httpWsVal.items.some((w: any) => String(w.workspaceId).startsWith('ws_space_')),
        ).toBe(false);
        // Persisted real cloud workspace returned with shareSource: 'cloud-sandbox' & grouped session
        const persistedCloudWs = httpWsVal.items.find(
          (w: any) => w.workspaceId === 'ws_cloud_real_1',
        );
        expect(persistedCloudWs).toMatchObject({
          workspaceId: 'ws_cloud_real_1',
          shareSource: 'cloud-sandbox',
          gitRemoteKey: 'github.com/acme/cloud-demo',
          createdAt: '2026-01-10T00:00:00.000Z',
          updatedAt: '2026-01-12T00:00:00.000Z',
        });
        expect(persistedCloudWs.sessionIds).toContain(groupedCloudSession.sessionId);
        expect(persistedCloudWs.sessionIds).not.toContain(ungroupedCloudSession.sessionId);
        // Peer workspace preserves gitRemoteKey, createdAt, updatedAt, and strips excluded session
        const listedPeerWs = httpWsVal.items.find((w: any) => w.workspaceId === peerWsPrefixed);
        expect(listedPeerWs).toMatchObject({
          gitRemoteKey: 'github.com/acme/wisle',
          createdAt: '2026-02-01T10:00:00.000Z',
          updatedAt: '2026-02-02T12:00:00.000Z',
        });
        expect(listedPeerWs.sessionIds).toEqual([peerSes1Prefixed, peerSes2Prefixed]);
        expect(httpWsVal.pinnedSessionIds).toContain(peerSes1Prefixed);
        expect(httpWsVal.archivedSessionIds).toContain(peerSes2Prefixed);
        expect(httpWsVal.remoteScratchCwds).toContain('/Users/dev/.dsh/scratch');

        // BUG-03, BUG-12, BUG-13, BUG-14 over /spaces/:spaceId/api/remote.mux when upstreamWs === null
        const muxWs = new WebSocket(
          `${server.wsBaseUrl}/spaces/${user.hubSpaceId}/api/remote.mux`,
          'wisle.v1',
          { headers: { authorization: `Bearer ${user.token}` } },
        );
        await waitForWsOpen(muxWs);

        const receivedFrames: any[] = [];
        muxWs.on('message', (raw) => {
          receivedFrames.push(JSON.parse(raw.toString('utf8')));
        });

        // Open $events, workspace/follow, session/control, sessionStatus/follow
        muxWs.send(
          JSON.stringify({ type: 'open', streamId: 'st_ev', endpoint: '$events', payload: {} }),
        );
        muxWs.send(
          JSON.stringify({
            type: 'open',
            streamId: 'st_ws',
            endpoint: 'workspace/follow',
            payload: {},
          }),
        );
        muxWs.send(
          JSON.stringify({
            type: 'open',
            streamId: 'st_ctrl',
            endpoint: 'session/control',
            payload: {},
          }),
        );
        muxWs.send(
          JSON.stringify({
            type: 'open',
            streamId: 'st_stat',
            endpoint: 'sessionStatus/follow',
            payload: {},
          }),
        );

        await new Promise((r) => setTimeout(r, 80));

        // BUG-03: $events MUST emit ready FIRST, followed by api-session/added for DB + peer sessions
        const evFrames = receivedFrames.filter((f) => f.streamId === 'st_ev' && f.type === 'item');
        expect(evFrames.length).toBeGreaterThanOrEqual(4);
        expect(evFrames[0].value).toMatchObject({
          type: 'ready',
          clientId: `cloud_${user.hubSpaceId}`,
        });
        const addedIds = evFrames
          .slice(1)
          .filter((f) => f.value?.type === 'emit' && f.value?.event === 'api-session/added')
          .map((f) => f.value.args[0].sessionId);
        expect(addedIds).toContain(ungroupedCloudSession.sessionId);
        expect(addedIds).toContain(groupedCloudSession.sessionId);
        expect(addedIds).toContain(peerSes1Prefixed);
        expect(addedIds).toContain(peerSes2Prefixed);

        // BUG-09 + BUG-13: workspace/follow baseline includes persisted cloud workspace, peer workspace, pinnedSessionIds, remoteScratchCwds, NO ws_space_*
        const wsBase = receivedFrames.find(
          (f) => f.streamId === 'st_ws' && f.value?.type === 'baseline',
        );
        expect(wsBase).toBeDefined();
        expect(
          wsBase.value.value.items.some((w: any) => String(w.workspaceId).startsWith('ws_space_')),
        ).toBe(false);
        expect(wsBase.value.value.pinnedSessionIds).toContain(peerSes1Prefixed);
        expect(wsBase.value.value.archivedSessionIds).toContain(peerSes2Prefixed);
        expect(wsBase.value.value.remoteScratchCwds).toContain('/Users/dev/.dsh/scratch');

        // BUG-14: sessionStatus/follow baseline emits { type: 'baseline', items: [...] } (NOT value.statuses)
        const statBase = receivedFrames.find(
          (f) => f.streamId === 'st_stat' && f.value?.type === 'baseline',
        );
        expect(statBase).toBeDefined();
        expect(Array.isArray(statBase.value.items)).toBe(true);
        expect(statBase.value.value).toBeUndefined();
        const peerStatEntry = statBase.value.items.find(
          (i: any) => i.sessionId === peerSes1Prefixed,
        );
        expect(peerStatEntry).toMatchObject({
          sessionId: peerSes1Prefixed,
          running: true,
          unread: true,
          shareSource: 'live-peer',
        });

        // BUG-12 + BUG-13: share.catalog_delta strips excluded sessionIds on workspacesUpsert AND pushes pinned/archived/title/status deltas
        const prevCount = receivedFrames.length;
        peerWs.send(
          JSON.stringify({
            type: 'share.catalog_delta',
            machineId: MACHINE_A,
            deviceId: devActiveId,
            tsMs: Date.now(),
            sessionsUpsert: [
              {
                sessionId: localPeerSes1,
                running: false,
                unread: false,
                projections: { asOfSeq: 5, values: { title: 'Mac Renamed Title' } },
              },
            ],
            workspacesUpsert: [
              {
                workspaceId: localPeerWsId,
                title: 'Wisle',
                path: '/Users/dev/Wisle',
                gitRemoteKey: 'github.com/acme/wisle',
                sessionIds: [localPeerSes1, 'ses_secret_excluded'],
              },
            ],
            pinnedSessionIds: [localPeerSes2],
            archivedSessionIds: [],
          }),
        );
        await new Promise((r) => setTimeout(r, 80));

        const deltaFrames = receivedFrames.slice(prevCount);
        const wsUpsertFrame = deltaFrames.find(
          (f) => f.streamId === 'st_ws' && f.value?.type === 'upsert',
        );
        expect(wsUpsertFrame?.value.workspace.sessionIds).toEqual([peerSes1Prefixed]);
        const pinnedFrame = deltaFrames.find(
          (f) => f.streamId === 'st_ws' && f.value?.type === 'pinned',
        );
        expect(pinnedFrame?.value.pinnedSessionIds).toEqual([peerSes2Prefixed]);
        const archivedFrame = deltaFrames.find(
          (f) => f.streamId === 'st_ws' && f.value?.type === 'archived',
        );
        expect(archivedFrame?.value.archivedSessionIds).toEqual([]);
        const statusEmitFrame = deltaFrames.find(
          (f) => f.streamId === 'st_ev' && f.value?.event === 'api-session/status',
        );
        expect(statusEmitFrame?.value.args).toEqual([peerSes1Prefixed, false]);
        const activityEmitFrame = deltaFrames.find(
          (f) => f.streamId === 'st_ev' && f.value?.event === 'api-session/activity',
        );
        expect(activityEmitFrame?.value.args).toEqual([peerSes1Prefixed]);
        const ctrlDeltaFrame = deltaFrames.find(
          (f) => f.streamId === 'st_ctrl' && f.value?.type === 'projection',
        );
        expect(ctrlDeltaFrame?.value.sessionId).toBe(peerSes1Prefixed);
        expect(ctrlDeltaFrame?.value.changes).toContainEqual({
          key: 'title',
          val: 'Mac Renamed Title',
        });
        const statChangedFrame = deltaFrames.find(
          (f) => f.streamId === 'st_stat' && f.value?.type === 'changed',
        );
        expect(statChangedFrame?.value.state).toMatchObject({
          sessionId: peerSes1Prefixed,
          running: false,
          unread: false,
        });

        // BUG-11: All 7 safe peer sidebar RPCs route to peer~<machineId>~ targets; delete stays blocked
        const sidebarRpcs: Array<[string, Record<string, unknown>, string]> = [
          ['session/ensureBlank', { workspaceId: peerWsPrefixed }, 'host.session.ensureBlank'],
          ['session/rename', { sessionId: peerSes1Prefixed, title: 'Renamed' }, 'host.session.rename'],
          ['workspace/pinSession', { sessionId: peerSes1Prefixed }, 'host.workspace.pinSession'],
          ['workspace/unpinSession', { sessionId: peerSes1Prefixed }, 'host.workspace.unpinSession'],
          ['workspace/archiveSession', { sessionId: peerSes1Prefixed }, 'host.workspace.archiveSession'],
          ['workspace/unarchiveSession', { sessionId: peerSes1Prefixed }, 'host.workspace.unarchiveSession'],
          [
            'sessionStatus/mark',
            { sessionId: peerSes1Prefixed, action: { type: 'read' } },
            'host.sessionStatus.mark',
          ],
        ];
        for (const [endpoint, args, expectedMethod] of sidebarRpcs) {
          const res = await fetch(`${server.baseUrl}/spaces/${user.hubSpaceId}/api/${endpoint}`, {
            method: 'POST',
            headers: {
              authorization: `Bearer ${user.token}`,
              'content-type': 'application/json',
            },
            body: JSON.stringify({
              type: 'client-request',
              rpcId: `rpc_${expectedMethod}`,
              payload: { args },
            }),
          });
          expect(res.status).toBe(200);
          const body = (await res.json()) as any;
          expect(body.result?.ok).toBe(true);
          expect(body.result?.value?.handled).toBe(expectedMethod);
          expect(handledPeerRpcs.some((c) => c.method === expectedMethod)).toBe(true);
        }

        // Workspace delete & session delete remain strictly blocked with 403 LIVE_PEER_DELETE_SOURCE_ONLY
        for (const [delPath, delArgs] of [
          ['workspace/delete', { workspaceId: peerWsPrefixed }],
          ['session/delete', { sessionId: peerSes1Prefixed }],
        ] as const) {
          const delRes = await fetch(`${server.baseUrl}/spaces/${user.hubSpaceId}/api/${delPath}`, {
            method: 'POST',
            headers: {
              authorization: `Bearer ${user.token}`,
              'content-type': 'application/json',
            },
            body: JSON.stringify({
              type: 'client-request',
              rpcId: `rpc_del_${delPath}`,
              payload: { args: delArgs },
            }),
          });
          expect(delRes.status).toBe(403);
          const delBody = (await delRes.json()) as any;
          expect(delBody.error.code).toBe('LIVE_PEER_DELETE_SOURCE_ONLY');
        }

        // Dangerous non-live-share RPCs remain blocked
        const badRpc = await fetch(`${server.baseUrl}/spaces/${user.hubSpaceId}/api/fs/write`, {
          method: 'POST',
          headers: {
            authorization: `Bearer ${user.token}`,
            'content-type': 'application/json',
          },
          body: JSON.stringify({
            workspaceId: peerWsPrefixed,
            path: '/etc/passwd',
            content: 'nope',
          }),
        });
        expect(badRpc.status).toBe(403);
        const badBody = (await badRpc.json()) as any;
        expect(badBody.error.code).toBe('DEVICE_TRUST_DENIED');

        muxWs.close();
        peerWs.close();
      },
    );
  });

  it('falls back to live-peer bots on /dsh-bots/rpc 405 and keeps /dsh-bots/events SSE open on upstream 404', async () => {
    const { createServer } = await import('node:http');
    const mockUpstream = createServer((req, res) => {
      if (req.method === 'POST' && req.url === '/dsh-bots/rpc') {
        res.writeHead(405, { allow: 'GET, HEAD' });
        res.end();
        return;
      }
      if (req.method === 'GET' && req.url?.startsWith('/dsh-bots/events')) {
        res.writeHead(404, { 'content-type': 'text/plain' });
        res.end('not found');
        return;
      }
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ ok: true }));
    });
    await new Promise<void>((resolve) => mockUpstream.listen(0, '127.0.0.1', () => resolve()));
    const addr = mockUpstream.address();
    const upstreamPort = typeof addr === 'object' && addr ? addr.port : 0;
    const upstreamBaseUrl = `http://127.0.0.1:${upstreamPort}`;

    try {
      await withTempCloudServer(
        {
          config: {
            defaultExecutionMode: 'cloud_sandbox',
            cloudSandboxEnabled: true,
          },
          customDrivers: {
            cloud_sandbox: {
              mode: 'cloud_sandbox',
              start: async (input) => ({
                runnerId: 'sbx_legacy_no_whale',
                spaceId: input.spaceId,
                executionMode: 'cloud_sandbox',
                executionOwnerId: input.executionOwnerId,
                actorUserId: input.actorUserId,
                state: 'running',
                targetDeviceId: null,
                port: upstreamPort,
                upstreamBaseUrl,
                lastActiveAtMs: Date.now(),
                restartCount: 0,
              }),
              stop: async (spaceId) => ({
                runnerId: 'sbx_legacy_no_whale',
                spaceId,
                executionMode: 'cloud_sandbox',
                executionOwnerId: 'unknown',
                actorUserId: 'unknown',
                state: 'stopped',
                targetDeviceId: null,
                port: upstreamPort,
                upstreamBaseUrl,
                lastActiveAtMs: Date.now(),
                restartCount: 0,
              }),
              wake: async (spaceId, actorUserId) => ({
                runnerId: 'sbx_legacy_no_whale',
                spaceId,
                executionMode: 'cloud_sandbox',
                executionOwnerId: actorUserId,
                actorUserId,
                state: 'running',
                targetDeviceId: null,
                port: upstreamPort,
                upstreamBaseUrl,
                lastActiveAtMs: Date.now(),
                restartCount: 0,
              }),
            },
          },
        },
        async ({ server }) => {
          const user = await registerUser(server.baseUrl, 'botfallback', 'botfallback@example.com');
          const reg = await apiJson(server.baseUrl, '/api/v1/devices/register', {
            method: 'POST',
            token: user.token,
            body: {
              spaceId: user.hubSpaceId,
              name: 'Mac-Fallback',
              hostname: 'mac-fallback.local',
              machineId: MACHINE_A,
              platform: 'darwin',
              arch: 'arm64',
              clientVersion: '0.3.19',
              protocolVersion: '1.0',
            },
          });
          const devId = reg.json.data.deviceId as string;
          const devSecret = reg.json.data.deviceSecret as string;
          await apiJson(
            server.baseUrl,
            `/api/v1/spaces/${user.hubSpaceId}/devices/${devId}/cloud-share`,
            {
              method: 'PUT',
              token: user.token,
              body: { enabled: true, machineId: MACHINE_A },
            },
          );

          const peerWs = new WebSocket(`${server.wsBaseUrl}/api/v1/devices/tunnel`);
          await waitForWsOpen(peerWs);
          const ackPromise = nextWsJson(peerWs, (m) => m.type === 'device.hello_ack');
          peerWs.send(
            JSON.stringify({
              type: 'device.hello',
              deviceId: devId,
              deviceSecret: devSecret,
              machineId: MACHINE_A,
              hostname: 'mac-fallback.local',
              clientVersion: '0.3.19',
              protocolVersion: '1.0',
              trustMode: 'enforce',
              sealIntact: true,
            }),
          );
          await ackPromise;
          peerWs.send(
            JSON.stringify({
              type: 'share.catalog_sync',
              machineId: MACHINE_A,
              deviceId: devId,
              hostName: 'mac-fallback.local',
              platform: 'darwin',
              generatedAtMs: Date.now(),
              workspaces: [],
              sessions: [],
              bots: [{ id: 'bot_yuyu', name: '鱼鱼', status: 'idle' }],
            }),
          );
          await new Promise((r) => setTimeout(r, 40));

          // 1. POST /dsh-bots/rpc must return 200 with live-peer bots despite upstream 405
          const listRes = await fetch(`${server.baseUrl}/spaces/${user.hubSpaceId}/dsh-bots/rpc`, {
            method: 'POST',
            headers: {
              authorization: `Bearer ${user.token}`,
              'content-type': 'application/json',
            },
            body: JSON.stringify({ method: 'bots.list', params: {} }),
          });
          expect(listRes.status).toBe(200);
          const listBody = (await listRes.json()) as any;
          expect(listBody.ok).toBe(true);
          expect(listBody.result?.bots).toEqual(
            expect.arrayContaining([
              expect.objectContaining({
                id: `peer~${MACHINE_A}~bot_yuyu`,
                name: '鱼鱼',
                hostKind: 'device-shared',
                shareSource: 'live-peer',
              }),
            ]),
          );

          // 2. GET /dsh-bots/events must return 200 SSE with event: ready and relay peer bot events despite upstream 404
          const abort = new AbortController();
          const sseRes = await fetch(`${server.baseUrl}/spaces/${user.hubSpaceId}/dsh-bots/events`, {
            method: 'GET',
            headers: { authorization: `Bearer ${user.token}`, accept: 'text/event-stream' },
            signal: abort.signal,
          });
          expect(sseRes.status).toBe(200);
          expect(sseRes.headers.get('content-type')).toContain('text/event-stream');
          const reader = sseRes.body!.getReader();
          const decoder = new TextDecoder();
          let buf = '';
          const firstChunk = await reader.read();
          buf += decoder.decode(firstChunk.value, { stream: true });
          expect(buf).toContain('event: ready');

          peerWs.send(
            JSON.stringify({
              type: 'bot.events_changed',
              machineId: MACHINE_A,
              event: { type: 'bots:changed', botId: 'bot_yuyu' },
            }),
          );
          const secondChunk = await reader.read();
          buf += decoder.decode(secondChunk.value, { stream: true });
          expect(buf).toContain('event: bots:changed');
          expect(buf).toContain(`peer~${MACHINE_A}~bot_yuyu`);

          abort.abort();
          peerWs.close();
        },
      );
    } finally {
      await new Promise<void>((resolve) => mockUpstream.close(() => resolve()));
    }
  });

  it('prefixes only session/follow envelope IDs, allows idle >1 MiB snapshot, and mirrors expanded bot allowlists', async () => {
    const { PEER_BOT_SCALAR_KEYS, classifyPeerBotMethod } = await import('../src/shared/peer-id.js');
    const { resolveDeviceMethodTier, OWNER_LIVE_SHARE_RUN_METHODS } = await import('../src/modules/devices/version-gate.js');
    const { LiveShareStreamRouter } = await import('../src/modules/live-share/stream-router.js');

    expect(PEER_BOT_SCALAR_KEYS).toContain('chatSessionId');
    expect(PEER_BOT_SCALAR_KEYS).toContain('homeSessionId');
    expect(PEER_BOT_SCALAR_KEYS).toContain('activeRawSessionId');
    expect(PEER_BOT_SCALAR_KEYS).toContain('chatPaneKey');

    expect(classifyPeerBotMethod('bots.taskDeck.standing.list')).toBe('read');
    expect(classifyPeerBotMethod('bots.projects.list')).toBe('read');
    expect(classifyPeerBotMethod('bots.avatar.upload')).toBe('mutate');
    expect(classifyPeerBotMethod('bots.delete')).toBe('blocked');
    expect(classifyPeerBotMethod('bots.settings.set')).toBe('blocked');
    expect(classifyPeerBotMethod('bots.settings.update')).toBe('blocked');
    expect(classifyPeerBotMethod('bots.connectors.update')).toBe('blocked');
    expect(OWNER_LIVE_SHARE_RUN_METHODS.has('host.session.selectModel')).toBe(true);
    expect(resolveDeviceMethodTier('host.session.selectModel')).toBe('run');

    let bufferedBytes = 0;
    const items: any[] = [];
    const errors: any[] = [];
    const sent: any[] = [];
    const router = new LiveShareStreamRouter({
      sendTunnelFrame: (_dev, frame) => { sent.push(frame); return true; },
      getTunnelBufferedAmount: () => bufferedBytes,
      maxStreamOutboxBytes: 1024 * 1024,
    });
    router.openStream(
      {
        ownerUserId: 'u_1',
        spaceId: 'sp_1',
        machineId: MACHINE_A,
        deviceId: 'dev_1',
        hostName: 'Ayase',
        downstreamId: 'ds_1',
        endpoint: 'session/follow',
        payload: { args: { request: { address: { kind: 'session', sessionId: 'sess_1' } } } },
        streamId: 'str_follow_1',
      },
      {
        onItem: (f) => items.push(f),
        onError: (e) => errors.push(e),
      },
    );

    const bigText = 'b'.repeat(1_200_000);
    router.handleTunnelStreamFrame('dev_1', {
      type: 'stream.item',
      streamId: 'str_follow_1',
      seq: 1,
      value: {
        type: 'snapshot',
        header: { id: 'sess_1', parentSession: 'sess_parent' },
        trace: { sessionId: 'sess_1' },
        projections: { values: { subagentCatalog: [{ id: 'sess_child', title: 'child' }] } },
        records: [{ event: { type: 'user/message', data: { sessionId: 'do_not_rewrite', text: bigText } } }],
      },
    });
    expect(items).toHaveLength(1);
    expect(items[0].value.header.id).toBe(`peer~${MACHINE_A}~sess_1`);
    expect(items[0].value.header.parentSession).toBe(`peer~${MACHINE_A}~sess_parent`);
    expect(items[0].value.trace.sessionId).toBe(`peer~${MACHINE_A}~sess_1`);
    expect(items[0].value.projections.values.subagentCatalog[0].id).toBe(`peer~${MACHINE_A}~sess_child`);
    expect(items[0].value.records[0].event.data.sessionId).toBe('do_not_rewrite');

    bufferedBytes = 32;
    router.handleTunnelStreamFrame('dev_1', {
      type: 'stream.item',
      streamId: 'str_follow_1',
      seq: 2,
      value: {
        type: 'snapshot',
        records: [{ event: { type: 'user/message', data: { text: bigText } } }],
      },
    });
    expect(errors).toHaveLength(1);
    expect(errors[0].error.code).toBe('BACKPRESSURE_OVERFLOW');
    router.close();
  });

  it('retries session/follow with progressively smaller windows on pre-item BACKPRESSURE_OVERFLOW', async () => {
    const { LiveShareStreamRouter } = await import('../src/modules/live-share/stream-router.js');
    const items: any[] = [];
    const errors: any[] = [];
    const sent: any[] = [];
    const router = new LiveShareStreamRouter({
      sendTunnelFrame: (_dev, frame) => { sent.push(frame); return true; },
    });
    router.openStream(
      {
        ownerUserId: 'u_1',
        spaceId: 'sp_1',
        machineId: MACHINE_A,
        deviceId: 'dev_1',
        hostName: 'Ayase',
        downstreamId: 'ds_1',
        endpoint: 'session/follow',
        payload: {
          args: {
            request: {
              address: { kind: 'session', sessionId: 'sess_big' },
              maxMessages: 500,
              turnWindow: { minMessages: 50, minTurns: 2 },
            },
          },
        },
        streamId: 'str_retry_1',
      },
      {
        onItem: (f) => items.push(f),
        onError: (e) => errors.push(e),
      },
    );
    expect(sent).toHaveLength(1);

    // First overflow -> downsizes to 20 / {10, 1}
    router.handleTunnelStreamFrame('dev_1', {
      type: 'stream.error',
      streamId: 'str_retry_1',
      error: { code: 'BACKPRESSURE_OVERFLOW', message: 'too big' },
    });
    expect(errors).toHaveLength(0);
    expect(sent).toHaveLength(2);
    expect(sent[1].payload.args.request.maxMessages).toBe(20);
    expect(sent[1].payload.args.request.turnWindow).toEqual({ minMessages: 10, minTurns: 1 });

    // Second overflow -> downsizes to 8 and removes turnWindow
    router.handleTunnelStreamFrame('dev_1', {
      type: 'stream.error',
      streamId: 'str_retry_1',
      error: { code: 'BACKPRESSURE_OVERFLOW', message: 'still too big' },
    });
    expect(errors).toHaveLength(0);
    expect(sent).toHaveLength(3);
    expect(sent[2].payload.args.request.maxMessages).toBe(8);
    expect(sent[2].payload.args.request.turnWindow).toBeUndefined();

    // Snapshot arrives cleanly on the same streamId
    router.handleTunnelStreamFrame('dev_1', {
      type: 'stream.item',
      streamId: 'str_retry_1',
      seq: 1,
      value: { type: 'snapshot', header: { id: 'sess_big' }, records: [] },
    });
    expect(items).toHaveLength(1);
    expect(items[0].value.header.id).toBe(`peer~${MACHINE_A}~sess_big`);
    router.close();
  });
});
