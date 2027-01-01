import { describe, expect, it } from 'vitest';
import WebSocket from 'ws';
import { apiJson, nextWsJson, waitForWsOpen, withTempCloudServer } from './helpers.js';

async function registerUser(baseUrl: string, username: string) {
  const reg = await apiJson(baseUrl, '/api/v1/auth/register', {
    method: 'POST',
    body: { username, email: `${username}@example.com`, password: 'Password123!', displayName: username },
  });
  expect(reg.status).toBe(201);
  return {
    token: reg.json.data.accessToken as string,
    userId: reg.json.data.user.id as string,
    spaceId: (reg.json.data.defaultSpace?.id ?? reg.json.data.spaceId) as string,
  };
}

async function createTeamSpace(baseUrl: string, token: string, name: string): Promise<string> {
  const res = await apiJson(baseUrl, '/api/v1/spaces', {
    method: 'POST',
    token,
    body: { name },
  });
  expect(res.status).toBe(201);
  return (res.json.data?.id ?? res.json.data?.spaceId ?? (res.json as any).id) as string;
}

async function connectDeviceInSpace(baseUrl: string, wsBaseUrl: string, token: string, spaceId: string, name: string) {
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
  const ackPromise = nextWsJson(ws, (m: any) => m.type === 'device.hello_ack');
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

  const rpcFrames: any[] = [];
  ws.on('message', (raw) => {
    const msg = JSON.parse(raw.toString('utf8'));
    if (msg.type === 'rpc.request') {
      rpcFrames.push(msg);
      ws.send(
        JSON.stringify({
          type: 'rpc.response',
          rpcId: msg.rpcId,
          ok: true,
          result: { sessionId: `sess_auto_${msg.rpcId}`, method: msg.method },
        }),
      );
    }
  });

  return { deviceId, ws, rpcFrames };
}

describe('POST /api/v1/devices/:id/rpc host.session.create owner gate', () => {
  it('allows only the device owner even in team spaces; never dispatches denied calls to the device socket', async () => {
    await withTempCloudServer({}, async ({ server }) => {
      const ownerA = await registerUser(server.baseUrl, `owner_a_${Date.now()}`);
      const memberC = await registerUser(server.baseUrl, `member_c_${Date.now()}`);
      const outsiderB = await registerUser(server.baseUrl, `outsider_b_${Date.now()}`);

      const teamA = await createTeamSpace(server.baseUrl, ownerA.token, 'A Team');
      const teamC = await createTeamSpace(server.baseUrl, memberC.token, 'C Team');

      const addC = await apiJson(server.baseUrl, `/api/v1/spaces/${teamA}/members`, {
        method: 'POST',
        token: ownerA.token,
        body: { userId: memberC.userId, role: 'member' },
      });
      expect(addC.status).toBe(200);
      const addA = await apiJson(server.baseUrl, `/api/v1/spaces/${teamC}/members`, {
        method: 'POST',
        token: memberC.token,
        body: { userId: ownerA.userId, role: 'member' },
      });
      expect(addA.status).toBe(200);

      const devA1 = await connectDeviceInSpace(server.baseUrl, server.wsBaseUrl, ownerA.token, teamA, 'A-PC1');
      const devA2 = await connectDeviceInSpace(server.baseUrl, server.wsBaseUrl, ownerA.token, teamC, 'A-PC2-in-C-team');
      try {
        const ownerCall = await apiJson(server.baseUrl, `/api/v1/devices/${devA1.deviceId}/rpc`, {
          method: 'POST',
          token: ownerA.token,
          body: { rpcId: 'owner_in_a_team', method: 'host.session.create', params: { title: 'Owner OK' } },
        });
        expect(ownerCall.status).toBe(200);
        expect(devA1.rpcFrames.length).toBe(1);
        expect(devA1.rpcFrames[0].actorUserId).toBe(ownerA.userId);
        expect(devA1.rpcFrames[0].spaceId).toBe(teamA);

        const nonOwnerAttempts: Array<{
          label: string;
          token: string;
          deviceId: string;
          role?: 'member' | 'admin' | 'viewer';
          body?: Record<string, unknown>;
        }> = [
          { label: 'member in teamA', token: memberC.token, deviceId: devA1.deviceId, role: 'member' },
          { label: 'admin in teamA', token: memberC.token, deviceId: devA1.deviceId, role: 'admin' },
          { label: 'member with forged standingGrantId', token: memberC.token, deviceId: devA1.deviceId, role: 'member', body: { standingGrantId: 'sg_forged' } },
          { label: 'viewer in teamA', token: memberC.token, deviceId: devA1.deviceId, role: 'viewer' },
          { label: 'cross-account non-member', token: outsiderB.token, deviceId: devA1.deviceId },
          { label: 'teamC owner on A-owned devA2 in teamC', token: memberC.token, deviceId: devA2.deviceId },
        ];

        for (const [idx, item] of nonOwnerAttempts.entries()) {
          if (item.role) {
            const up = await apiJson(server.baseUrl, `/api/v1/spaces/${teamA}/members`, {
              method: 'POST',
              token: ownerA.token,
              body: { userId: memberC.userId, role: item.role },
            });
            expect(up.status).toBe(200);
          }
          const before1 = devA1.rpcFrames.length;
          const before2 = devA2.rpcFrames.length;
          const rpcId = `deny_${idx}`;
          const res = await apiJson(server.baseUrl, `/api/v1/devices/${item.deviceId}/rpc`, {
            method: 'POST',
            token: item.token,
            body: { rpcId, method: 'host.session.create', params: { title: `SHOULD_NOT_RUN_${idx}` }, ...(item.body || {}) },
          });
          expect(res.status, item.label).toBe(403);
          const expectedCode = item.role === 'viewer' || item.label === 'cross-account non-member'
            ? 'RBAC_SPACE_ACCESS_DENIED'
            : 'DEVICE_TRUST_DENIED';
          expect(res.json.error?.code, item.label).toBe(expectedCode);
          expect(devA1.rpcFrames.length, `${item.label} devA1 frames`).toBe(before1);
          expect(devA2.rpcFrames.length, `${item.label} devA2 frames`).toBe(before2);
        }

        // Device owner A calling own devA2 while it sits in C's team space still succeeds
        const ownerInCTeam = await apiJson(server.baseUrl, `/api/v1/devices/${devA2.deviceId}/rpc`, {
          method: 'POST',
          token: ownerA.token,
          body: { rpcId: 'owner_in_c_team', method: 'host.session.create', params: { title: 'Owner In C Team' } },
        });
        expect(ownerInCTeam.status).toBe(200);
        expect(devA2.rpcFrames.length).toBe(1);
        expect(devA2.rpcFrames[0].actorUserId).toBe(ownerA.userId);

        // Unrelated method through dispatchDeviceRpc (git.status) keeps existing owner behavior
        const gitRes = await apiJson(server.baseUrl, `/api/v1/devices/${devA1.deviceId}/rpc`, {
          method: 'POST',
          token: ownerA.token,
          body: { rpcId: 'owner_git_status', method: 'git.status', params: {} },
        });
        expect(gitRes.status).toBe(200);
      } finally {
        devA1.ws.close();
        devA2.ws.close();
      }
    });
  });
});
