import { describe, expect, it } from 'vitest';
import WebSocket from 'ws';
import {
  apiJson,
  nextWsJson,
  waitForWsClose,
  waitForWsOpen,
  withTempCloudServer,
} from './helpers.js';

describe('Wisle-Cloud Devices Tunnel, Runtime, Handoff, Confirmation & Mobile Gateway E2E', () => {
  it('handles device register, version gate, WSS tunnel RPC dispatch, and irreversible revocation tombstone', async () => {
    await withTempCloudServer({}, async ({ server }) => {
      const reg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
        method: 'POST',
        body: { username: 'devuser', email: 'dev@example.com', password: 'password123' },
      });
      const token = reg.json.data.accessToken as string;
      const spaceId = reg.json.data.defaultSpace.id as string;

      // Version gate rejects outdated client
      const oldClient = await apiJson(server.baseUrl, '/api/v1/devices/register', {
        method: 'POST',
        token,
        body: {
          spaceId,
          name: 'Legacy-PC',
          platform: 'win32',
          arch: 'x64',
          clientVersion: '0.2.9',
          protocolVersion: '1.0',
        },
      });
      expect(oldClient.status).toBe(426);
      expect(oldClient.json.error.code).toBe('DEVICE_VERSION_TOO_OLD');

      // Valid device registration
      const devRes = await apiJson(server.baseUrl, '/api/v1/devices/register', {
        method: 'POST',
        token,
        body: {
          spaceId,
          name: 'Alice-Workstation',
          platform: 'win32',
          arch: 'x64',
          clientVersion: '0.4.0',
          protocolVersion: '1.0',
          capabilities: ['worktree', 'handoff', 'dev_loop', 'ports', 'fs', 'subprocess'],
        },
      });
      expect(devRes.status).toBe(201);
      const deviceId = devRes.json.data.deviceId as string;
      const deviceSecret = devRes.json.data.deviceSecret as string;
      expect(devRes.json.data.status).toBe('paired_offline');

      // Connect outbound WSS tunnel
      const ws = new WebSocket(`${server.wsBaseUrl}/api/v1/devices/tunnel`);
      await waitForWsOpen(ws);

      const ackPromise = nextWsJson(ws, (m) => m.type === 'device.hello_ack');
      ws.send(
        JSON.stringify({
          type: 'device.hello',
          deviceId,
          deviceSecret,
          clientVersion: '0.4.0',
          protocolVersion: '1.0',
          trustMode: 'enforce',
          sealIntact: true,
        }),
      );
      const ack = await ackPromise;
      expect(ack.deviceId).toBe(deviceId);
      expect(ack.spaceId).toBe(spaceId);

      // Device shows online_idle
      const listed = await apiJson(server.baseUrl, `/api/v1/devices?spaceId=${spaceId}`, { token });
      expect(listed.json.data.items[0].status).toBe('online_idle');

      // Device handles inbound Capy primitive RPC
      ws.on('message', (raw) => {
        const frame = JSON.parse(raw.toString('utf8'));
        if (frame.type === 'rpc.request') {
          ws.send(
            JSON.stringify({
              type: 'rpc.response',
              rpcId: frame.rpcId,
              ok: true,
              result: {
                worktreeId: 'wt_01',
                branch: frame.params.branch,
                tierSeen: frame.permissionTier,
                actorSeen: frame.actorUserId,
                ownerSeen: frame.executionOwnerId,
              },
            }),
          );
        }
      });

      const rpcRes = await apiJson(server.baseUrl, `/api/v1/devices/${deviceId}/rpc`, {
        method: 'POST',
        token,
        body: {
          method: 'worktree_ensure',
          params: { repoKey: 'github.com/wisle/wisle-cloud', branch: 'main' },
        },
      });
      expect(rpcRes.status).toBe(200);
      expect(rpcRes.json.data.result.worktreeId).toBe('wt_01');
      expect(rpcRes.json.data.result.tierSeen).toBe('run');

      // Disallowed method rejected before dispatch
      const badMethodRes = await apiJson(server.baseUrl, `/api/v1/devices/${deviceId}/rpc`, {
        method: 'POST',
        token,
        body: { method: 'arbitrary.eval', params: {} },
      });
      expect(badMethodRes.status).toBe(403);
      expect(badMethodRes.json.error.code).toBe('DEVICE_TRUST_DENIED');

      // Revoke device -> immediately closes online WS with 4003 tombstone
      const closePromise = waitForWsClose(ws);
      const revokeRes = await apiJson(server.baseUrl, `/api/v1/devices/${deviceId}`, {
        method: 'DELETE',
        token,
        body: { reason: 'Lost laptop' },
      });
      expect(revokeRes.status).toBe(200);
      expect(revokeRes.json.data.status).toBe('revoked');

      const closed = await closePromise;
      expect(closed.code).toBe(4003);

      // Reconnecting with revoked credentials is rejected
      const reconnectWs = new WebSocket(`${server.wsBaseUrl}/api/v1/devices/tunnel`);
      await waitForWsOpen(reconnectWs);
      const reconnectClose = waitForWsClose(reconnectWs);
      reconnectWs.send(
        JSON.stringify({
          type: 'device.hello',
          deviceId,
          deviceSecret,
          clientVersion: '0.4.0',
          protocolVersion: '1.0',
        }),
      );
      const rc = await reconnectClose;
      expect(rc.code).toBe(4003);

      // Re-registering same deviceId blocked by tombstone
      const reregister = await apiJson(server.baseUrl, '/api/v1/devices/register', {
        method: 'POST',
        token,
        body: {
          deviceId,
          spaceId,
          name: 'Spoofed-PC',
          platform: 'win32',
          arch: 'x64',
          clientVersion: '0.4.0',
          protocolVersion: '1.0',
        },
      });
      expect(reregister.status).toBe(403);
      expect(reregister.json.error.code).toBe('DEVICE_REVOKED');

      // Dispatch RPC to revoked device rejected
      const rpcAfterRevoke = await apiJson(server.baseUrl, `/api/v1/devices/${deviceId}/rpc`, {
        method: 'POST',
        token,
        body: { method: 'worktree_list', params: {} },
      });
      expect(rpcAfterRevoke.status).toBe(403);
      expect(rpcAfterRevoke.json.error.code).toBe('DEVICE_REVOKED');
    });
  });

  it('authenticates /mobile/v2/ws via Bearer JWT, routes ChisaCode v2 host/git/mux frames, and enforces whitelists', async () => {
    await withTempCloudServer(
      {
        cloudGitExecutor: async ({ action, cwd }) => ({
          action,
          cwd,
          branch: 'main',
          clean: true,
        }),
      },
      async ({ server }) => {
      const reg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
        method: 'POST',
        body: { username: 'mobuser', email: 'mob@example.com', password: 'password123' },
      });
      const jwt = reg.json.data.accessToken as string;
      const userId = reg.json.data.user.id as string;
      const spaceId = reg.json.data.defaultSpace.id as string;

      // Reject missing token on upgrade/handshake
      const unauthWs = new WebSocket(`${server.wsBaseUrl}/mobile/v2/ws`);
      await waitForWsOpen(unauthWs);
      const unauthClose = waitForWsClose(unauthWs);
      unauthWs.send(
        JSON.stringify({
          type: 'dshd.host.rpc.request',
          requestId: 'r0',
          method: 'session.list',
        }),
      );
      expect((await unauthClose).code).toBe(4001);

      // Reject JWT placed in URL query string
      const queryTokenWs = new WebSocket(`${server.wsBaseUrl}/mobile/v2/ws?token=${jwt}`);
      const queryClose = await waitForWsClose(queryTokenWs);
      expect(queryClose.code).toBe(4001);

      // Connect with standard Authorization: Bearer <jwt>
      const mobileWs = new WebSocket(`${server.wsBaseUrl}/mobile/v2/ws`, {
        headers: { authorization: `Bearer ${jwt}` },
      });
      const helloPromise = nextWsJson(mobileWs, (m) => m.type === 'mobile.hello_ack');
      await waitForWsOpen(mobileWs);
      const hello = await helloPromise;
      expect(hello.actorUserId).toBe(userId);
      expect(hello.executionOwnerId).toBe(userId);
      expect(hello.spaceId).toBe(spaceId);
      expect(hello.protocolVersion).toBe('2.0');

      // Subscribe mux
      const subAckPromise = nextWsJson(
        mobileWs,
        (m) => m.type === 'dshd.host.rpc.response' && m.payload?.requestId === 'mux_1',
      );
      mobileWs.send(
        JSON.stringify({ type: 'dshd.host.mux.subscribe', requestId: 'mux_1' }),
      );
      const subAck = await subAckPromise;
      expect(subAck.payload.ok).toBe(true);

      // Create session over dshd.host.rpc.request -> also pushes mux frame
      const muxAddedPromise = nextWsJson(
        mobileWs,
        (m) =>
          m.type === 'dshd.host.mux.frame' &&
          m.payload?.envelope?.payload?.type === 'host/session-added',
      );
      const createRespPromise = nextWsJson(
        mobileWs,
        (m) => m.type === 'dshd.host.rpc.response' && m.payload?.requestId === 'rpc_create',
      );
      mobileWs.send(
        JSON.stringify({
          type: 'dshd.host.rpc.request',
          requestId: 'rpc_create',
          method: 'session.create',
          payload: { title: 'Mobile Cloud Session' },
        }),
      );
      const createResp = await createRespPromise;
      expect(createResp.payload.ok).toBe(true);
      const sessionId = createResp.payload.value.sessionId as string;
      await muxAddedPromise;

      // Append normal event + assistant/chunk -> session.history drops assistant/chunk
      server.ctx.services.session.appendEvent(userId, spaceId, sessionId, {
        type: 'user/message',
        data: { text: 'hello cloud' },
        surfaceOp: 'append',
      });
      server.ctx.services.session.appendEvent(userId, spaceId, sessionId, {
        type: 'assistant/chunk',
        data: { delta: 'hi' },
      });
      server.ctx.services.session.appendEvent(userId, spaceId, sessionId, {
        type: 'assistant/message',
        data: { text: 'hi from cloud' },
        surfaceOp: 'append',
      });

      let historyId = 0;
      const history = async (payload: Record<string, unknown>) => {
        const requestId = `rpc_hist_${++historyId}`;
        const response = nextWsJson(
          mobileWs, (m) => m.type === 'dshd.host.rpc.response' && m.payload?.requestId === requestId,
        );
        mobileWs.send(JSON.stringify({ type: 'dshd.host.rpc.request', requestId, method: 'session.history', payload }));
        return (await response).payload;
      };
      const all = await history({ sessionId });
      expect(all.ok).toBe(true);
      expect(all.value.events.map((e: { type: string }) => e.type)).toEqual(['user/message', 'assistant/message']);
      expect(all.value.hasMore).toBe(false);
      expect(all.value).not.toHaveProperty('records');
      const tail = await history({ sessionId, maxMessages: 1 });
      expect(tail.value).toEqual({ events: [all.value.events[1]], hasMore: true });
      const beforeSeq = tail.value.events[0].seq;
      const head = await history({ sessionId, beforeSeq, maxMessages: 1 });
      expect(head.value).toEqual({ events: [all.value.events[0]], hasMore: false });
      expect((await history({ sessionId, afterSeq: 0, throughSeq: beforeSeq })).value)
        .toEqual({ events: [all.value.events[1]], hasMore: false });
      expect((await history({ args: { request: {
        address: { kind: 'session', sessionId }, throughSeq: 1, maxMessages: 1,
      } } })).value).toEqual(head.value);
      expect((await history({ sessionId, beforeSeq: 0 })).value).toEqual({ events: [], hasMore: false });
      expect((await history({ sessionId, throughSeq: -1 })).value).toEqual({ events: [], hasMore: false });
      for (const invalid of [{ maxMessages: 0 }, { beforeSeq: -1 }, { throughSeq: 1.5 }]) {
        expect(await history({ sessionId, ...invalid })).toMatchObject({ ok: false, code: 'VALIDATION_ERROR' });
      }

      // Cloud confirmation -> pushed to mux -> answered via mobile respond RPC
      const approvalAskedPromise = nextWsJson(
        mobileWs,
        (m) =>
          m.type === 'dshd.host.mux.frame' &&
          m.payload?.envelope?.payload?.type === 'approval/requested',
      );
      const approvalReq = server.ctx.services.confirmation.createConfirmationRequest(
        userId,
        spaceId,
        {
          sessionId,
          kind: 'tool_approval',
          permissionTier: 'run',
          toolName: 'subprocess.exec',
          title: 'Run tests',
          reason: 'Verify sandbox test run',
        },
      );
      const askedFrame = await approvalAskedPromise;
      expect(askedFrame.payload.envelope.payload.approvalId).toBe(approvalReq.approvalId);

      const approvalResolvedPromise = nextWsJson(
        mobileWs,
        (m) =>
          m.type === 'dshd.host.mux.frame' &&
          m.payload?.envelope?.payload?.type === 'approval/resolved',
      );
      const respondPromise = nextWsJson(
        mobileWs,
        (m) => m.type === 'dshd.host.rpc.response' && m.payload?.requestId === 'rpc_approve',
      );
      mobileWs.send(
        JSON.stringify({
          type: 'dshd.host.rpc.request',
          requestId: 'rpc_approve',
          method: 'respond',
          payload: { approvalId: approvalReq.approvalId, decision: 'allowed-once' },
        }),
      );
      const respondAck = await respondPromise;
      expect(respondAck.payload.ok).toBe(true);
      expect(respondAck.payload.value.status).toBe('accepted');
      const resolvedFrame = await approvalResolvedPromise;
      expect(resolvedFrame.payload.envelope.payload.outcome).toBe('allowed-once');

      // Git RPC whitelist: allow git-status, reject git-discard
      const gitOkPromise = nextWsJson(
        mobileWs,
        (m) => m.type === 'dshd.git.rpc.response' && m.payload?.requestId === 'git_1',
      );
      mobileWs.send(
        JSON.stringify({
          type: 'dshd.git.rpc.request',
          requestId: 'git_1',
          action: 'git-status',
          cwd: '.',
        }),
      );
      const gitOk = await gitOkPromise;
      expect(gitOk.payload.ok).toBe(true);

      const gitDenyPromise = nextWsJson(
        mobileWs,
        (m) => m.type === 'dshd.git.rpc.response' && m.payload?.requestId === 'git_bad',
      );
      mobileWs.send(
        JSON.stringify({
          type: 'dshd.git.rpc.request',
          requestId: 'git_bad',
          action: 'git-discard',
          cwd: '.',
        }),
      );
      const gitDeny = await gitDenyPromise;
      expect(gitDeny.payload.ok).toBe(false);
      expect(gitDeny.payload.error).toContain('not allowed');

      mobileWs.close();
    });
  });

  it('provides isolated Space runner config, sandbox sleep/wake, handoff staging, and standing-grant guardrails', async () => {
    const runningContainers = new Set<string>();
    await withTempCloudServer(
      {
        dockerDriverOptions: {
          watchIntervalMs: 0,
          portAllocator: async () => 49101,
          healthProbe: async () => true,
          executor: async (_bin, args) => {
            const sub = args[0];
            if (sub === 'run') {
              const nameIdx = args.indexOf('--name');
              if (nameIdx !== -1 && args[nameIdx + 1]) {
                runningContainers.add(args[nameIdx + 1]!);
              }
              return { stdout: 'cid_test_001\n', stderr: '', exitCode: 0 };
            }
            if (sub === 'start') {
              if (args[1]) runningContainers.add(args[1]);
              return { stdout: args[1] ?? '', stderr: '', exitCode: 0 };
            }
            if (sub === 'stop') {
              const name = args[args.length - 1];
              if (name) runningContainers.delete(name);
              return { stdout: name ?? '', stderr: '', exitCode: 0 };
            }
            if (sub === 'inspect') {
              const name = args[1] ?? '';
              if (!runningContainers.has(name)) {
                return { stdout: '', stderr: `No such object: ${name}`, exitCode: 1 };
              }
              return {
                stdout: JSON.stringify([
                  {
                    Id: 'cid_test_001',
                    State: { Running: true, Status: 'running', ExitCode: 0 },
                    NetworkSettings: {
                      Ports: {
                        '8788/tcp': [{ HostIp: '127.0.0.1', HostPort: '49101' }],
                      },
                    },
                  },
                ]),
                stderr: '',
                exitCode: 0,
              };
            }
            return { stdout: '', stderr: '', exitCode: 0 };
          },
        },
      },
      async ({ server }) => {
      const reg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
        method: 'POST',
        body: { username: 'runuser', email: 'run@example.com', password: 'password123' },
      });
      const token = reg.json.data.accessToken as string;
      const spaceId = reg.json.data.defaultSpace.id as string;

      // Self-hosted isolated runner config excludes control-plane secrets
      const started = await apiJson(server.baseUrl, `/api/v1/spaces/${spaceId}/runtime/start`, {
        method: 'POST',
        token,
        body: { mode: 'self_hosted_process' },
      });
      expect(started.status).toBe(200);
      expect(started.json.data.state).toBe('running');
      expect(started.json.data.runnerSpec.isolated).toBe(true);
      expect(started.json.data.runnerSpec.env.WISLE_JWT_SECRET).toBeUndefined();
      expect(started.json.data.runnerSpec.env.WISLE_CREDENTIALS_MASTER_KEY).toBeUndefined();
      expect(started.json.data.runnerSpec.env.DSH_HOME).toContain(spaceId);

      // Cloud sandbox driver sleep & wake
      const cloudStart = await apiJson(server.baseUrl, `/api/v1/spaces/${spaceId}/runtime/start`, {
        method: 'POST',
        token,
        body: { mode: 'cloud_sandbox' },
      });
      expect(cloudStart.json.data.volumeId).toBe(`wisle_space_${spaceId}`);

      const stopped = await apiJson(server.baseUrl, `/api/v1/spaces/${spaceId}/runtime/stop`, {
        method: 'POST',
        token,
      });
      expect(stopped.json.data.state).toBe('sleeping');

      const woken = await apiJson(server.baseUrl, `/api/v1/spaces/${spaceId}/runtime/wake`, {
        method: 'POST',
        token,
      });
      expect(woken.json.data.state).toBe('running');

      // Handoff snapshot stage -> fetch -> release
      const staged = await apiJson(server.baseUrl, `/api/v1/spaces/${spaceId}/handoffs`, {
        method: 'POST',
        token,
        body: {
          logicalRepoKey: 'github.com/wisle/wisle-cloud',
          branch: 'feat/handoff',
          baseCommitSha: 'abcdef123456',
          patchPayload: 'diff --git a/a.ts b/a.ts',
        },
      });
      expect(staged.status).toBe(201);
      const handoffId = staged.json.data.handoffId as string;

      const fetched = await apiJson(
        server.baseUrl,
        `/api/v1/spaces/${spaceId}/handoffs/${handoffId}`,
        { token },
      );
      expect(fetched.status).toBe(200);
      expect(fetched.json.data.bundleSha256).toBe(staged.json.data.bundleSha256);

      const released = await apiJson(
        server.baseUrl,
        `/api/v1/spaces/${spaceId}/handoffs/${handoffId}`,
        { method: 'DELETE', token },
      );
      expect(released.status).toBe(200);

      const afterRelease = await apiJson(
        server.baseUrl,
        `/api/v1/spaces/${spaceId}/handoffs/${handoffId}`,
        { token },
      );
      expect(afterRelease.status).toBe(404);

      // Standing-grant guardrails: <= 30d, no computer-use, requires localAttestation for device run
      const denyComputerUse = await apiJson(
        server.baseUrl,
        `/api/v1/spaces/${spaceId}/standing-grants`,
        {
          method: 'POST',
          token,
          body: {
            botId: 'bot_1',
            allowedTier: 'computer-use',
            toolAllowlist: ['screen.capture'],
            ttlDays: 7,
          },
        },
      );
      expect(denyComputerUse.status).toBe(403);

      const denyMissingAttestation = await apiJson(
        server.baseUrl,
        `/api/v1/spaces/${spaceId}/standing-grants`,
        {
          method: 'POST',
          token,
          body: {
            botId: 'bot_1',
            deviceId: 'dev_win_1',
            allowedTier: 'run',
            toolAllowlist: ['subprocess.exec'],
            ttlDays: 14,
          },
        },
      );
      expect(denyMissingAttestation.status).toBe(403);
      expect(denyMissingAttestation.json.error.code).toBe('DEVICE_TRUST_DENIED');

      const regDev = await apiJson(server.baseUrl, '/api/v1/devices/register', {
        method: 'POST',
        token,
        body: {
          spaceId,
          name: 'Standing-Grant-PC',
          platform: 'win32',
          arch: 'x64',
          clientVersion: '0.4.0',
          protocolVersion: '1.0',
        },
      });
      expect(regDev.status).toBe(201);
      const registeredDeviceId = regDev.json.data.deviceId as string;

      const validAttestation = JSON.stringify({
        scheme: 'wisle-seal-attestation-v1',
        trustMode: 'enforce',
        nonce: 'nonce_test_standing_grant_0001',
        issuedAtMs: Date.now(),
        digest: Buffer.alloc(32, 7).toString('base64url'),
      });

      const okGrant = await apiJson(server.baseUrl, `/api/v1/spaces/${spaceId}/standing-grants`, {
        method: 'POST',
        token,
        body: {
          botId: 'bot_1',
          deviceId: registeredDeviceId,
          logicalRepoKey: 'github.com/wisle/wisle-cloud',
          allowedTier: 'run',
          toolAllowlist: ['worktree_ensure', 'subprocess.exec'],
          commandPrefixes: ['npm test'],
          ttlDays: 30,
          localAttestation: validAttestation,
        },
      });
      expect(okGrant.status).toBe(201);
    });
  });

  it('blocks Space viewer write RPCs and rejects logged-out JWTs on /mobile/v2/ws', async () => {
    await withTempCloudServer({}, async ({ server }) => {
      const ownerReg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
        method: 'POST',
        body: { username: 'mg_owner', email: 'mg_owner@example.com', password: 'password123' },
      });
      const viewerReg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
        method: 'POST',
        body: { username: 'mg_viewer', email: 'mg_viewer@example.com', password: 'password123' },
      });

      const ownerToken = ownerReg.json.data.accessToken as string;
      const viewerToken = viewerReg.json.data.accessToken as string;
      const viewerId = viewerReg.json.data.user.id as string;

      const teamSpaceRes = await apiJson(server.baseUrl, '/api/v1/spaces', {
        method: 'POST',
        token: ownerToken,
        body: { name: 'Mobile Viewer Team', maxMembers: 5 },
      });
      const teamSpaceId = teamSpaceRes.json.data.id as string;

      await apiJson(server.baseUrl, `/api/v1/spaces/${teamSpaceId}/members`, {
        method: 'POST',
        token: ownerToken,
        body: { userId: viewerId, role: 'viewer' },
      });

      const viewerWs = new WebSocket(`${server.wsBaseUrl}/mobile/v2/ws?spaceId=${teamSpaceId}`, {
        headers: { authorization: `Bearer ${viewerToken}` },
      });
      const helloPromise = nextWsJson(viewerWs, (m) => m.type === 'mobile.hello_ack');
      await waitForWsOpen(viewerWs);
      const hello = await helloPromise;
      expect(hello.role).toBe('viewer');

      // Read-only session.list succeeds for viewer
      const listPromise = nextWsJson(
        viewerWs,
        (m) => m.type === 'dshd.host.rpc.response' && m.payload?.requestId === 'v_list',
      );
      viewerWs.send(
        JSON.stringify({
          type: 'dshd.host.rpc.request',
          requestId: 'v_list',
          method: 'session.list',
        }),
      );
      const listResp = await listPromise;
      expect(listResp.payload.ok).toBe(true);

      // Mutating / side-effect methods that were previously missing from HOST_WRITE_METHODS must be blocked
      for (const method of [
        'session.attachment',
        'mcpServers.retry',
        'mcpServers.test',
        'mcpServers.authorize',
        'account.startSignIn',
        'account.signOut',
        'dshBots.rpc',
      ]) {
        const reqId = `v_deny_${method}`;
        const denyPromise = nextWsJson(
          viewerWs,
          (m) => m.type === 'dshd.host.rpc.response' && m.payload?.requestId === reqId,
        );
        viewerWs.send(
          JSON.stringify({
            type: 'dshd.host.rpc.request',
            requestId: reqId,
            method,
          }),
        );
        const denyResp = await denyPromise;
        expect(denyResp.payload.ok).toBe(false);
        expect(denyResp.payload.error).toContain('Viewer role');
      }

      viewerWs.close();

      // Logout invalidates JWT for /mobile/v2/ws
      await apiJson(server.baseUrl, '/api/v1/auth/logout', {
        method: 'POST',
        token: viewerToken,
        body: {},
      });

      const loggedOutWs = new WebSocket(`${server.wsBaseUrl}/mobile/v2/ws?spaceId=${teamSpaceId}`, {
        headers: { authorization: `Bearer ${viewerToken}` },
      });
      const closed = await waitForWsClose(loggedOutWs);
      expect(closed.code).toBe(4001);
    });
  });

  it('unpacks nested mobile approval respond payloads, supports pending replay rpcId, and rejects invalid or unmatched approvals', async () => {
    await withTempCloudServer({}, async ({ server }) => {
      const reg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
        method: 'POST',
        body: { username: 'appruser', email: 'appr@example.com', password: 'password123' },
      });
      const jwt = reg.json.data.accessToken as string;
      const userId = reg.json.data.user.id as string;
      const spaceId = reg.json.data.defaultSpace.id as string;

      const session = server.ctx.services.session.createSession(userId, spaceId, {
        title: 'Approval Contract Session',
      });
      const sessionId = session.sessionId;

      const mobileWs = new WebSocket(`${server.wsBaseUrl}/mobile/v2/ws`, {
        headers: { authorization: `Bearer ${jwt}` },
      });
      const helloPromise = nextWsJson(mobileWs, (m) => m.type === 'mobile.hello_ack');
      await waitForWsOpen(mobileWs);
      await helloPromise;

      const sendRespond = async (requestId: string, payload: unknown) => {
        const respPromise = nextWsJson(
          mobileWs,
          (m) => m.type === 'dshd.host.rpc.response' && m.payload?.requestId === requestId,
        );
        mobileWs.send(
          JSON.stringify({
            type: 'dshd.host.rpc.request',
            requestId,
            method: 'respond',
            payload,
          }),
        );
        return respPromise;
      };

      // Subscribe mux for live approval push frames (cloud::<spaceId>::<seq>)
      const subAckPromise = nextWsJson(
        mobileWs,
        (m) => m.type === 'dshd.host.rpc.response' && m.payload?.requestId === 'mux_live',
      );
      mobileWs.send(JSON.stringify({ type: 'dshd.host.mux.subscribe', requestId: 'mux_live' }));
      expect((await subAckPromise).payload.ok).toBe(true);

      // 1. Live push rpcId (cloud::<spaceId>::<seq>) with nested mobile contract for allowed-once, rejected, snooze
      const liveCases: Array<{
        kind: 'tool_approval' | 'needs_you_ask';
        outcome: 'allowed-once' | 'rejected' | 'snooze';
        expectedStatus: 'allowed-once' | 'rejected' | 'snoozed';
      }> = [
        { kind: 'tool_approval', outcome: 'allowed-once', expectedStatus: 'allowed-once' },
        { kind: 'tool_approval', outcome: 'rejected', expectedStatus: 'rejected' },
        { kind: 'needs_you_ask', outcome: 'snooze', expectedStatus: 'snoozed' },
      ];

      for (const tc of liveCases) {
        const askedPromise = nextWsJson(
          mobileWs,
          (m) =>
            m.type === 'dshd.host.mux.frame' &&
            m.payload?.envelope?.payload?.type === 'approval/requested',
        );
        const req = server.ctx.services.confirmation.createConfirmationRequest(userId, spaceId, {
          sessionId,
          kind: tc.kind,
          permissionTier: 'run',
          toolName: 'subprocess.exec',
          title: `Live ${tc.outcome}`,
          reason: `Test live nested ${tc.outcome}`,
        });
        const askedFrame = await askedPromise;
        const liveRpcId = askedFrame.payload.rpcId as string;
        expect(liveRpcId).toMatch(new RegExp(`^cloud::${spaceId}::\\d+$`));

        const resolvedPromise = nextWsJson(
          mobileWs,
          (m) =>
            m.type === 'dshd.host.mux.frame' &&
            m.payload?.envelope?.payload?.type === 'approval/resolved' &&
            m.payload?.envelope?.payload?.approvalId === req.approvalId,
        );
        const ack = await sendRespond(`rpc_live_${tc.outcome}`, {
          rpcId: liveRpcId,
          value: {
            sessionId,
            approvalId: req.approvalId,
            outcome: tc.outcome,
          },
        });
        expect(ack.payload.ok).toBe(true);
        expect(ack.payload.value.status).toBe('accepted');
        expect(ack.payload.value.outcome).toBe(tc.expectedStatus);
        const resolvedFrame = await resolvedPromise;
        expect(resolvedFrame.payload.envelope.payload.outcome).toBe(tc.expectedStatus);

        // Idempotent retry on already-resolved approval still returns ok: true
        const retryAck = await sendRespond(`rpc_retry_${tc.outcome}`, {
          rpcId: liveRpcId,
          value: {
            sessionId,
            approvalId: req.approvalId,
            outcome: tc.outcome,
          },
        });
        expect(retryAck.payload.ok).toBe(true);
        expect(retryAck.payload.value.status).toBe('already-resolved');
      }

      // 2. Failure paths must return ok: false with VALIDATION_ERROR and leave pending approvals intact
      const guardAskedPromise = nextWsJson(
        mobileWs,
        (m) =>
          m.type === 'dshd.host.mux.frame' &&
          m.payload?.envelope?.payload?.type === 'approval/requested',
      );
      const guardPending = server.ctx.services.confirmation.createConfirmationRequest(
        userId,
        spaceId,
        {
          sessionId,
          kind: 'tool_approval',
          permissionTier: 'run',
          toolName: 'subprocess.exec',
          title: 'Pending guard approval',
          reason: 'Must stay pending on invalid respond payloads',
        },
      );
      const guardAskedFrame = await guardAskedPromise;
      const guardLiveRpcId = guardAskedFrame.payload.rpcId as string;

      // 2a. Non-existent approvalId -> not-pending mapped to ok: false
      const missingIdAck = await sendRespond('rpc_not_found', {
        rpcId: guardLiveRpcId,
        value: {
          sessionId,
          approvalId: 'apr_does_not_exist',
          outcome: 'allowed-once',
        },
      });
      expect(missingIdAck.payload.ok).toBe(false);
      expect(missingIdAck.payload.code).toBe('VALIDATION_ERROR');

      // 2b. Missing approvalId with live cloud::<spaceId>::<seq> rpcId -> ok: false
      const noApprovalIdAck = await sendRespond('rpc_missing_approval_id', {
        rpcId: guardLiveRpcId,
        value: {
          sessionId,
          outcome: 'allowed-once',
        },
      });
      expect(noApprovalIdAck.payload.ok).toBe(false);
      expect(noApprovalIdAck.payload.code).toBe('VALIDATION_ERROR');

      // 2c. Unsupported outcome -> ok: false (never silently coerced to rejected)
      const badOutcomeAck = await sendRespond('rpc_bad_outcome', {
        rpcId: guardLiveRpcId,
        value: {
          sessionId,
          approvalId: guardPending.approvalId,
          outcome: 'not-a-valid-decision',
        },
      });
      expect(badOutcomeAck.payload.ok).toBe(false);
      expect(badOutcomeAck.payload.code).toBe('VALIDATION_ERROR');

      // 2d. value: null without top-level decision -> ok: false (no runtime TypeError)
      const nullValueAck = await sendRespond('rpc_null_value', {
        approvalId: guardPending.approvalId,
        value: null,
      });
      expect(nullValueAck.payload.ok).toBe(false);
      expect(nullValueAck.payload.code).toBe('VALIDATION_ERROR');

      // Verify guardPending was NOT mutated by any of the failed calls
      const stillPending = server.ctx.services.confirmation.listPending(userId, spaceId);
      expect(stillPending.map((item) => item.approvalId)).toEqual([guardPending.approvalId]);

      // 3. Replayed pending approval (cloud::<spaceId>::pending::<approvalId>) on fresh mux subscribe
      const replayWs = new WebSocket(`${server.wsBaseUrl}/mobile/v2/ws`, {
        headers: { authorization: `Bearer ${jwt}` },
      });
      const replayHelloPromise = nextWsJson(replayWs, (m) => m.type === 'mobile.hello_ack');
      await waitForWsOpen(replayWs);
      await replayHelloPromise;

      const replayFramePromise = nextWsJson(
        replayWs,
        (m) =>
          m.type === 'dshd.host.mux.frame' &&
          m.payload?.envelope?.payload?.type === 'approval/requested' &&
          m.payload?.envelope?.payload?.approvalId === guardPending.approvalId,
      );
      const replaySubPromise = nextWsJson(
        replayWs,
        (m) => m.type === 'dshd.host.rpc.response' && m.payload?.requestId === 'mux_replay',
      );
      replayWs.send(JSON.stringify({ type: 'dshd.host.mux.subscribe', requestId: 'mux_replay' }));
      expect((await replaySubPromise).payload.ok).toBe(true);
      const replayFrame = await replayFramePromise;
      const pendingRpcId = replayFrame.payload.rpcId as string;
      expect(pendingRpcId).toBe(`cloud::${spaceId}::pending::${guardPending.approvalId}`);

      // 3a. Nested mobile payload with replayed pending rpcId
      const replayAckPromise = nextWsJson(
        replayWs,
        (m) => m.type === 'dshd.host.rpc.response' && m.payload?.requestId === 'rpc_replay_nested',
      );
      replayWs.send(
        JSON.stringify({
          type: 'dshd.host.rpc.request',
          requestId: 'rpc_replay_nested',
          method: 'respond',
          payload: {
            rpcId: pendingRpcId,
            value: {
              sessionId,
              approvalId: guardPending.approvalId,
              outcome: 'allowed-once',
            },
          },
        }),
      );
      const replayAck = await replayAckPromise;
      expect(replayAck.payload.ok).toBe(true);
      expect(replayAck.payload.value.status).toBe('accepted');
      expect(replayAck.payload.value.outcome).toBe('allowed-once');

      // 3b. Fallback extraction of <approvalId> from cloud::<spaceId>::pending::<approvalId> when approvalId is omitted
      const fallbackReq = server.ctx.services.confirmation.createConfirmationRequest(
        userId,
        spaceId,
        {
          sessionId,
          kind: 'tool_approval',
          permissionTier: 'run',
          toolName: 'subprocess.exec',
          title: 'Pending rpcId fallback',
          reason: 'Verify pending rpcId fallback extraction',
        },
      );
      const fallbackAck = await sendRespond('rpc_pending_rpcid_fallback', {
        rpcId: `cloud::${spaceId}::pending::${fallbackReq.approvalId}`,
        value: 'deny',
      });
      expect(fallbackAck.payload.ok).toBe(true);
      expect(fallbackAck.payload.value.status).toBe('accepted');
      expect(fallbackAck.payload.value.outcome).toBe('rejected');

      replayWs.close();
      mobileWs.close();
    });
  });
});
