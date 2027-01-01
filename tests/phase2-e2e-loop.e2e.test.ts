import { createHash } from 'node:crypto';
import { existsSync } from 'node:fs';
import {
  createServer as createHttpServer,
  request as httpRequest,
  type RequestListener,
  type Server as HttpServer,
} from 'node:http';
import type { AddressInfo } from 'node:net';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import WebSocket, { WebSocketServer } from 'ws';
import type { RunnerProcessHandle } from '../src/modules/runtime/self-hosted-runner.js';
import type { SandboxDriver, SandboxInstanceDescriptor } from '../src/modules/runtime/sandbox-driver.js';
import {
  apiJson,
  createPkcePair,
  nextWsJson,
  serveMuxBaselines,
  waitForWsClose,
  waitForWsOpen,
  withTempCloudServer,
} from './helpers.js';

async function startTempHttpServer(
  handler: RequestListener,
  onUpgrade?: (wss: WebSocketServer, server: HttpServer) => void,
): Promise<{
  baseUrl: string;
  wsBaseUrl: string;
  wss?: WebSocketServer;
  close(): Promise<void>;
}> {
  const server = createHttpServer(handler);
  let wss: WebSocketServer | undefined;
  if (onUpgrade) {
    wss = new WebSocketServer({ noServer: true });
    onUpgrade(wss, server);
  }
  await new Promise<void>((resolveListen, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => resolveListen());
  });
  const addr = server.address() as AddressInfo;
  const baseUrl = `http://127.0.0.1:${addr.port}`;
  const wsBaseUrl = `ws://127.0.0.1:${addr.port}`;
  return {
    baseUrl,
    wsBaseUrl,
    wss,
    async close() {
      if (wss) {
        for (const client of wss.clients) {
          try {
            client.terminate();
          } catch {
            // Ignore cleanup errors
          }
        }
        await new Promise<void>((resolveWss) => wss!.close(() => resolveWss()));
      }
      await new Promise<void>((resolveClose, reject) => {
        server.close((err) => {
          if (err) reject(err);
          else resolveClose();
        });
      });
    },
  };
}

describe('Wisle-Cloud Phase 2 Full End-to-End Closed Loop', () => {
  it('runs built-in OAuth2 PKCE authorize page with strict redirect_uri whitelist and single-use code exchange', async () => {
    await withTempCloudServer({}, async ({ server }) => {
      await apiJson(server.baseUrl, '/api/v1/auth/register', {
        method: 'POST',
        body: {
          username: 'pkceuser',
          email: 'pkce@example.com',
          password: 'strong-password-99',
          displayName: 'PKCE User',
        },
      });

      const { codeVerifier, codeChallenge } = createPkcePair();

      // Reject disallowed redirect_uri variations
      const disallowedUris = [
        'http://127.0.0.1/auth/callback', // missing port
        'http://127.0.0.1:4321/evil-callback', // wrong path
        'http://127.0.0.2:4321/auth/callback', // non-loopback host
        'https://evil.example/auth/callback',
        'http://evil.example@127.0.0.1:4321/auth/callback',
        'wisle://other/callback',
        'http://127.0.0.1:4321/auth/callback?extra=1',
      ];
      for (const badUri of disallowedUris) {
        const res = await fetch(
          `${server.baseUrl}/auth/authorize?client_id=wisle-desktop&redirect_uri=${encodeURIComponent(badUri)}&code_challenge=${codeChallenge}&code_challenge_method=S256&state=st_bad`,
        );
        expect(res.status).toBe(400);
        const body = (await res.json()) as { ok: boolean; error: { code: string } };
        expect(body.error.code).toBe('AUTH_PKCE_INVALID');
      }

      // Allowed redirect_uri: wisle://auth/callback & http://127.0.0.1:<port>/auth/callback
      const allowedLoopback = 'http://127.0.0.1:48921/auth/callback';
      const getPage = await fetch(
        `${server.baseUrl}/auth/authorize?client_id=wisle-desktop&redirect_uri=${encodeURIComponent(allowedLoopback)}&code_challenge=${codeChallenge}&code_challenge_method=S256&state=st_ok_1`,
      );
      expect(getPage.status).toBe(200);
      expect(getPage.headers.get('x-frame-options')).toBe('DENY');
      expect(getPage.headers.get('cache-control')).toBe('no-store');
      const html = await getPage.text();
      expect(html).toContain('action="/auth/authorize"');
      expect(html).toContain(allowedLoopback);

      const getDeepLinkPage = await fetch(
        `${server.baseUrl}/auth/authorize?client_id=wisle-desktop&redirect_uri=${encodeURIComponent('wisle://auth/callback')}&code_challenge=${codeChallenge}&code_challenge_method=S256&state=st_ok_2`,
      );
      expect(getDeepLinkPage.status).toBe(200);

      // Invalid password renders 401 form without issuing redirect
      const badForm = await fetch(`${server.baseUrl}/auth/authorize`, {
        method: 'POST',
        redirect: 'manual',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          client_id: 'wisle-desktop',
          redirect_uri: allowedLoopback,
          code_challenge: codeChallenge,
          code_challenge_method: 'S256',
          state: 'st_ok_1',
          usernameOrEmail: 'pkceuser',
          password: 'wrong-password',
        }).toString(),
      });
      expect(badForm.status).toBe(401);
      expect(await badForm.text()).toContain('role="alert"');

      // Valid form submit returns 302 redirect with one-time PKCE authorization code
      const okForm = await fetch(`${server.baseUrl}/auth/authorize`, {
        method: 'POST',
        redirect: 'manual',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          client_id: 'wisle-desktop',
          redirect_uri: allowedLoopback,
          code_challenge: codeChallenge,
          code_challenge_method: 'S256',
          state: 'st_ok_1',
          usernameOrEmail: 'pkceuser',
          password: 'strong-password-99',
        }).toString(),
      });
      expect(okForm.status).toBe(302);
      const location = okForm.headers.get('location')!;
      expect(location.startsWith(`${allowedLoopback}?`)).toBe(true);
      const locUrl = new URL(location);
      const code = locUrl.searchParams.get('code')!;
      expect(locUrl.searchParams.get('state')).toBe('st_ok_1');
      expect(code).toMatch(/^ac_/);

      // Exchange code via standard form-urlencoded OAuth2 token request
      const tokenRes = await fetch(`${server.baseUrl}/api/v1/auth/oauth/token`, {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          grant_type: 'authorization_code',
          code,
          redirect_uri: allowedLoopback,
          client_id: 'wisle-desktop',
          code_verifier: codeVerifier,
        }).toString(),
      });
      expect(tokenRes.status).toBe(200);
      const tokenJson = (await tokenRes.json()) as {
        ok: boolean;
        data: { accessToken: string; user: { username: string } };
      };
      expect(tokenJson.data.user.username).toBe('pkceuser');

      // Code replay is rejected
      const replayRes = await apiJson(server.baseUrl, '/api/v1/auth/oauth/token', {
        method: 'POST',
        body: {
          grantType: 'authorization_code',
          code,
          redirectUri: allowedLoopback,
          clientId: 'wisle-desktop',
          codeVerifier,
        },
      });
      expect(replayRes.status).toBe(400);
      expect(replayRes.json.error.code).toBe('AUTH_PKCE_INVALID');

      // Issued JWT accesses protected endpoint
      const me = await apiJson(server.baseUrl, '/api/v1/auth/me', {
        token: tokenJson.data.accessToken,
      });
      expect(me.status).toBe(200);
      expect(me.json.data.user.username).toBe('pkceuser');
    });
  });

  it('supports bidirectional device tunnel RPC (stream/timeout/cancel) and full handoff packfile lifecycle', async () => {
    await withTempCloudServer(
      {
        config: {
          maxHandoffPackBytes: 2048,
          defaultHandoffTtlSec: 60,
        },
      },
      async ({ server, tmpDir }) => {
        const ownerReg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
          method: 'POST',
          body: { username: 'hndowner', email: 'hndowner@example.com', password: 'password123' },
        });
        const outsiderReg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
          method: 'POST',
          body: { username: 'outsider', email: 'outsider@example.com', password: 'password123' },
        });
        const viewerReg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
          method: 'POST',
          body: { username: 'hndviewer', email: 'hndviewer@example.com', password: 'password123' },
        });

        const ownerToken = ownerReg.json.data.accessToken as string;
        const outsiderToken = outsiderReg.json.data.accessToken as string;
        const viewerToken = viewerReg.json.data.accessToken as string;
        const viewerId = viewerReg.json.data.user.id as string;

        const spaceRes = await apiJson(server.baseUrl, '/api/v1/spaces', {
          method: 'POST',
          token: ownerToken,
          body: { name: 'Handoff Team' },
        });
        const spaceId = spaceRes.json.data.id as string;

        await apiJson(server.baseUrl, `/api/v1/spaces/${spaceId}/members`, {
          method: 'POST',
          token: ownerToken,
          body: { userId: viewerId, role: 'viewer' },
        });

        // Register & connect device tunnel
        const devReg = await apiJson(server.baseUrl, '/api/v1/devices/register', {
          method: 'POST',
          token: ownerToken,
          body: {
            spaceId,
            name: 'Build-Box',
            platform: 'win32',
            arch: 'x64',
            clientVersion: '0.4.0',
            protocolVersion: '1.0',
          },
        });
        const deviceId = devReg.json.data.deviceId as string;
        const deviceSecret = devReg.json.data.deviceSecret as string;

        const tunnelWs = new WebSocket(`${server.wsBaseUrl}/api/v1/devices/tunnel`);
        await waitForWsOpen(tunnelWs);
        const ackPromise = nextWsJson(tunnelWs, (m) => m.type === 'device.hello_ack');
        tunnelWs.send(
          JSON.stringify({
            type: 'device.hello',
            deviceId,
            deviceSecret,
            clientVersion: '0.4.0',
            protocolVersion: '1.0',
          }),
        );
        await ackPromise;

        const cancelledRpcIds: Array<{ rpcId: string; reason: string }> = [];
        tunnelWs.on('message', (raw) => {
          const frame = JSON.parse(raw.toString('utf8'));
          if (frame.type === 'rpc.cancel') {
            cancelledRpcIds.push({ rpcId: frame.rpcId, reason: frame.reason });
            return;
          }
          if (frame.type !== 'rpc.request') return;

          if (frame.params?.hang === true) {
            // Deliberately hang so timeout or explicit cancel triggers rpc.cancel
            return;
          }

          if (frame.method === 'dev_loop_start' || frame.method === 'subprocess.exec') {
            tunnelWs.send(
              JSON.stringify({
                type: 'rpc.stream',
                rpcId: frame.rpcId,
                seq: 1,
                channel: 'stdout',
                data: `running ${frame.method}\n`,
              }),
            );
          }

          tunnelWs.send(
            JSON.stringify({
              type: 'rpc.response',
              rpcId: frame.rpcId,
              ok: true,
              result: {
                method: frame.method,
                tier: frame.permissionTier,
                params: frame.params,
              },
            }),
          );
        });

        // Dispatch Capy primitives including streaming dev_loop_start & subprocess.exec
        for (const [method, expectedTier, params] of [
          ['worktree_ensure', 'run', { repoKey: 'github.com/wisle/app', branch: 'feat/p2' }],
          ['handoff_capture', 'run', { worktreeId: 'wt_1', baseSha: 'abc123' }],
          ['ports.list', 'read-only', {}],
          ['fs.read', 'read-only', { path: 'package.json' }],
        ] as const) {
          const res = await apiJson(server.baseUrl, `/api/v1/devices/${deviceId}/rpc`, {
            method: 'POST',
            token: ownerToken,
            body: { method, params },
          });
          expect(res.status).toBe(200);
          expect(res.json.data.result.method).toBe(method);
          expect(res.json.data.result.tier).toBe(expectedTier);
        }

        const streamedChunks: string[] = [];
        const streamResult = (await server.ctx.services.devices.dispatchDeviceRpc({
          actorUserId: ownerReg.json.data.user.id,
          deviceId,
          method: 'dev_loop_start',
          params: { worktreeId: 'wt_1', command: 'npm run dev' },
          onStream: (chunk) => streamedChunks.push(`${chunk.channel}:${chunk.data}`),
        })) as { method: string };
        expect(streamResult.method).toBe('dev_loop_start');
        expect(streamedChunks).toEqual(['stdout:running dev_loop_start\n']);

        // Timeout sends rpc.cancel (TIMEOUT)
        const timeoutRes = await apiJson(server.baseUrl, `/api/v1/devices/${deviceId}/rpc`, {
          method: 'POST',
          token: ownerToken,
          body: {
            rpcId: 'rpc_hang_timeout',
            method: 'subprocess.exec',
            params: { command: 'sleep', hang: true },
            timeoutMs: 60,
          },
        });
        expect(timeoutRes.status).toBe(504);
        await new Promise((r) => setTimeout(r, 30));
        expect(cancelledRpcIds).toContainEqual({
          rpcId: 'rpc_hang_timeout',
          reason: 'TIMEOUT',
        });

        // Explicit cancel endpoint while RPC is in-flight
        const inflightPromise = apiJson(server.baseUrl, `/api/v1/devices/${deviceId}/rpc`, {
          method: 'POST',
          token: ownerToken,
          body: {
            rpcId: 'rpc_hang_cancel',
            method: 'subprocess.exec',
            params: { command: 'build', hang: true },
            timeoutMs: 5000,
          },
        });
        await new Promise((r) => setTimeout(r, 40));

        const activeList = await apiJson(
          server.baseUrl,
          `/api/v1/devices/${deviceId}/rpc/active`,
          { token: ownerToken },
        );
        expect(activeList.status).toBe(200);
        expect(activeList.json.data.items.some((x: any) => x.rpcId === 'rpc_hang_cancel')).toBe(
          true,
        );

        const cancelRes = await apiJson(
          server.baseUrl,
          `/api/v1/devices/${deviceId}/rpc/rpc_hang_cancel/cancel`,
          {
            method: 'POST',
            token: ownerToken,
            body: { reason: 'USER_STOPPED' },
          },
        );
        expect(cancelRes.status).toBe(200);
        expect(cancelRes.json.data.cancelled).toBe(true);

        const inflightRes = await inflightPromise;
        expect(inflightRes.status).toBe(409);
        expect(inflightRes.json.error.code).toBe('DEVICE_RPC_CANCELLED');
        await new Promise((r) => setTimeout(r, 20));
        expect(cancelledRpcIds).toContainEqual({
          rpcId: 'rpc_hang_cancel',
          reason: 'USER_STOPPED',
        });

        // Handoff packfile upload / SHA-256 / size limit / RBAC / download / delete / expiry
        const packBytes = Buffer.from('PACK\x00\x00\x00\x02\x00\x00\x00\x01wisle-pack-payload');
        const packSha = createHash('sha256').update(packBytes).digest('hex');

        // SHA-256 mismatch rejected
        const badShaUpload = await fetch(`${server.baseUrl}/api/v1/handoffs/hnd_pack_1/pack`, {
          method: 'POST',
          headers: {
            authorization: `Bearer ${ownerToken}`,
            'x-wisle-space-id': spaceId,
            'x-wisle-pack-sha256': '0'.repeat(64),
            'content-type': 'application/octet-stream',
          },
          body: packBytes,
        });
        expect(badShaUpload.status).toBe(400);

        // Size limit enforced (limit = 2048 bytes)
        const tooBig = await fetch(`${server.baseUrl}/api/v1/handoffs/hnd_pack_big/pack`, {
          method: 'POST',
          headers: {
            authorization: `Bearer ${ownerToken}`,
            'x-wisle-space-id': spaceId,
            'content-type': 'application/octet-stream',
          },
          body: Buffer.alloc(4096, 0x61),
        });
        expect(tooBig.status).toBe(413);

        // Viewer cannot upload packfile
        const viewerUpload = await fetch(`${server.baseUrl}/api/v1/handoffs/hnd_pack_1/pack`, {
          method: 'POST',
          headers: {
            authorization: `Bearer ${viewerToken}`,
            'x-wisle-space-id': spaceId,
            'x-wisle-pack-sha256': packSha,
            'content-type': 'application/octet-stream',
          },
          body: packBytes,
        });
        expect(viewerUpload.status).toBe(403);

        // Owner uploads packfile successfully
        const okUpload = await fetch(`${server.baseUrl}/api/v1/handoffs/hnd_pack_1/pack`, {
          method: 'POST',
          headers: {
            authorization: `Bearer ${ownerToken}`,
            'x-wisle-space-id': spaceId,
            'x-wisle-pack-sha256': packSha,
            'content-type': 'application/octet-stream',
          },
          body: packBytes,
        });
        expect(okUpload.status).toBe(201);
        const uploadMeta = (await okUpload.json()) as { data: { sha256: string; byteSize: number } };
        expect(uploadMeta.data.sha256).toBe(packSha);
        expect(uploadMeta.data.byteSize).toBe(packBytes.byteLength);

        // Outsider blocked from downloading or overwriting
        const outsiderGet = await fetch(`${server.baseUrl}/api/v1/handoffs/hnd_pack_1/pack`, {
          headers: { authorization: `Bearer ${outsiderToken}` },
        });
        expect(outsiderGet.status).toBe(403);

        const outsiderOverwrite = await fetch(
          `${server.baseUrl}/api/v1/handoffs/hnd_pack_1/pack`,
          {
            method: 'POST',
            headers: {
              authorization: `Bearer ${outsiderToken}`,
              'content-type': 'application/octet-stream',
            },
            body: packBytes,
          },
        );
        expect(outsiderOverwrite.status).toBe(403);

        // Viewer (Space member) can download packfile byte-for-byte
        const viewerGet = await fetch(`${server.baseUrl}/api/v1/handoffs/hnd_pack_1/pack`, {
          headers: { authorization: `Bearer ${viewerToken}` },
        });
        expect(viewerGet.status).toBe(200);
        expect(viewerGet.headers.get('x-wisle-pack-sha256')).toBe(packSha);
        const downloaded = Buffer.from(await viewerGet.arrayBuffer());
        expect(downloaded.equals(packBytes)).toBe(true);

        // Viewer cannot delete; owner deletes cleanly
        const viewerDel = await fetch(`${server.baseUrl}/api/v1/handoffs/hnd_pack_1/pack`, {
          method: 'DELETE',
          headers: { authorization: `Bearer ${viewerToken}` },
        });
        expect(viewerDel.status).toBe(403);

        const ownerDel = await fetch(`${server.baseUrl}/api/v1/handoffs/hnd_pack_1/pack`, {
          method: 'DELETE',
          headers: { authorization: `Bearer ${ownerToken}` },
        });
        expect(ownerDel.status).toBe(200);

        const afterDelGet = await fetch(`${server.baseUrl}/api/v1/handoffs/hnd_pack_1/pack`, {
          headers: { authorization: `Bearer ${ownerToken}` },
        });
        expect(afterDelGet.status).toBe(404);

        // TTL expiration sweeps disk file + DB record
        const expiringUpload = await fetch(
          `${server.baseUrl}/api/v1/handoffs/hnd_pack_exp/pack?ttlSec=1`,
          {
            method: 'POST',
            headers: {
              authorization: `Bearer ${ownerToken}`,
              'x-wisle-space-id': spaceId,
              'content-type': 'application/octet-stream',
            },
            body: packBytes,
          },
        );
        expect(expiringUpload.status).toBe(201);
        const diskPath = resolve(tmpDir, 'handoffs', spaceId, 'hnd_pack_exp.pack');
        expect(existsSync(diskPath)).toBe(true);

        server.ctx.services.handoff.sweepExpiredPacks(Date.now() + 5000);
        expect(existsSync(diskPath)).toBe(false);
        const afterSweep = await fetch(`${server.baseUrl}/api/v1/handoffs/hnd_pack_exp/pack`, {
          headers: { authorization: `Bearer ${ownerToken}` },
        });
        expect(afterSweep.status).toBe(404);

        tunnelWs.close();
      },
    );
  });

  it('completes HTTP MCP cloud OAuth callback flow, stores encrypted tokens, and supports refresh', async () => {
    const issuedCodes = new Map<
      string,
      { codeChallenge: string; redirectUri: string; clientId: string }
    >();
    let refreshCount = 0;

    const mockMcpAuthServer = await startTempHttpServer((req, res) => {
      const url = new URL(req.url || '/', 'http://127.0.0.1');
      if (req.method === 'POST' && url.pathname === '/oauth/token') {
        const chunks: Buffer[] = [];
        req.on('data', (c: Buffer) => chunks.push(c));
        req.on('end', () => {
          const form = new URLSearchParams(Buffer.concat(chunks).toString('utf8'));
          const grantType = form.get('grant_type');
          if (grantType === 'authorization_code') {
            const code = form.get('code') || '';
            const verifier = form.get('code_verifier') || '';
            const rec = issuedCodes.get(code);
            const expectedChallenge = createHash('sha256')
              .update(verifier, 'ascii')
              .digest('base64url');
            if (!rec || rec.codeChallenge !== expectedChallenge) {
              res.writeHead(400, { 'content-type': 'application/json' });
              res.end(JSON.stringify({ error: 'invalid_grant' }));
              return;
            }
            issuedCodes.delete(code);
            res.writeHead(200, { 'content-type': 'application/json' });
            res.end(
              JSON.stringify({
                access_token: 'mcp_at_initial_secret_001',
                refresh_token: 'mcp_rt_initial_secret_001',
                token_type: 'Bearer',
                // 30s TTL triggers Broker refresh (>5min rule)
                expires_in: 30,
                scope: 'mcp:read mcp:write',
              }),
            );
            return;
          }
          if (grantType === 'refresh_token') {
            refreshCount += 1;
            const rt = form.get('refresh_token');
            if (rt !== 'mcp_rt_initial_secret_001') {
              res.writeHead(400, { 'content-type': 'application/json' });
              res.end(JSON.stringify({ error: 'invalid_grant' }));
              return;
            }
            res.writeHead(200, { 'content-type': 'application/json' });
            res.end(
              JSON.stringify({
                access_token: 'mcp_at_refreshed_secret_002',
                refresh_token: 'mcp_rt_rotated_secret_002',
                token_type: 'Bearer',
                expires_in: 3600,
              }),
            );
            return;
          }
          res.writeHead(400, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ error: 'unsupported_grant_type' }));
        });
        return;
      }
      res.writeHead(404);
      res.end();
    });

    try {
      await withTempCloudServer(
        { config: { oauthAllowPrivateEndpoints: true } },
        async ({ server }) => {
        const reg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
          method: 'POST',
          body: { username: 'mcpuser', email: 'mcp@example.com', password: 'password123' },
        });
        const token = reg.json.data.accessToken as string;

        const startRes = await apiJson(server.baseUrl, '/api/v1/mcp-oauth/start', {
          method: 'POST',
          token,
          body: {
            scope: 'personal',
            serverName: 'linear',
            serverUrl: 'https://mcp.linear.app/sse',
            authorizationEndpoint: `${mockMcpAuthServer.baseUrl}/oauth/authorize`,
            tokenEndpoint: `${mockMcpAuthServer.baseUrl}/oauth/token`,
            clientId: 'wisle-mcp-client',
            clientSecret: 'mcp-client-secret-xyz',
            scopes: ['mcp:read', 'mcp:write'],
          },
        });
        expect(startRes.status).toBe(201);
        expect(startRes.json.data.redirectUri).toBe(
          `${server.baseUrl}/api/v1/mcp-oauth/callback`,
        );

        const authUrl = new URL(startRes.json.data.authorizeUrl);
        const state = authUrl.searchParams.get('state')!;
        const codeChallenge = authUrl.searchParams.get('code_challenge')!;
        expect(authUrl.searchParams.get('code_challenge_method')).toBe('S256');
        expect(state).toMatch(/^mcps_/);

        // Ensure state row in DB never stores plaintext codeVerifier/clientSecret
        if (server.ctx.dbHandle.dialect !== 'sqlite') {
          throw new Error('Expected sqlite handle');
        }
        const stateRow = server.ctx.dbHandle.rawSqlite
          .prepare('SELECT secret_ciphertext FROM mcp_oauth_states WHERE state = ?')
          .get(state) as { secret_ciphertext: string };
        expect(stateRow.secret_ciphertext).toBeTruthy();
        expect(stateRow.secret_ciphertext).not.toContain('mcp-client-secret-xyz');

        // Simulate upstream issuing authorization code bound to codeChallenge
        const upstreamCode = 'mcp_auth_code_123';
        issuedCodes.set(upstreamCode, {
          codeChallenge,
          redirectUri: startRes.json.data.redirectUri,
          clientId: 'wisle-mcp-client',
        });

        // CSRF protection: wrong state rejected
        const csrfAttempt = await apiJson(
          server.baseUrl,
          `/api/v1/mcp-oauth/callback?state=mcps_forged&code=${upstreamCode}`,
        );
        expect(csrfAttempt.status).toBe(400);
        expect(csrfAttempt.json.error.code).toBe('AUTH_PKCE_INVALID');

        // Valid callback exchanges code and encrypts tokens in vault
        const cbRes = await apiJson(
          server.baseUrl,
          `/api/v1/mcp-oauth/callback?state=${encodeURIComponent(state)}&code=${encodeURIComponent(upstreamCode)}`,
        );
        expect(cbRes.status).toBe(200);
        const credId = cbRes.json.data.credentialId as string;
        expect(cbRes.json.data.provider).toBe('mcp:linear');
        expect(JSON.stringify(cbRes.json)).not.toContain('mcp_at_initial_secret_001');
        expect(JSON.stringify(cbRes.json)).not.toContain('mcp_rt_initial_secret_001');

        // Replay callback rejected
        const replayCb = await apiJson(
          server.baseUrl,
          `/api/v1/mcp-oauth/callback?state=${encodeURIComponent(state)}&code=${encodeURIComponent(upstreamCode)}`,
        );
        expect(replayCb.status).toBe(400);

        // Vault stores encrypted ciphertext with zero plaintext
        const rawCred = server.ctx.dbHandle.rawSqlite
          .prepare('SELECT ciphertext FROM credentials WHERE id = ?')
          .get(credId) as { ciphertext: string };
        expect(rawCred.ciphertext).not.toContain('mcp_at_initial_secret_001');
        expect(rawCred.ciphertext).not.toContain('mcp_rt_initial_secret_001');

        // Mode A Broker refreshes near-expiring MCP OAuth token over real HTTP
        const mintRes = await apiJson(
          server.baseUrl,
          `/api/v1/credentials/${credId}/access-token`,
          { method: 'POST', token },
        );
        expect(mintRes.status).toBe(200);
        expect(mintRes.json.data.refreshed).toBe(true);
        expect(mintRes.json.data.accessToken).toBe('mcp_at_refreshed_secret_002');
        expect(JSON.stringify(mintRes.json)).not.toContain('mcp_rt_rotated_secret_002');
        expect(refreshCount).toBe(1);
      });
    } finally {
      await mockMcpAuthServer.close();
    }
  });

  it('orchestrates per-Space isolated OS subprocesses, idle eviction, crash self-healing, and HTTP/WS Space proxy', async () => {
    // Part 1: Real OS subprocesses + HTTP proxy + WS remote.mux passthrough + RBAC
    await withTempCloudServer(
      { config: { runnerIdleTimeoutMs: 0 } },
      async ({ server, tmpDir }) => {
        const ownerReg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
          method: 'POST',
          body: { username: 'prxowner', email: 'prxowner@example.com', password: 'password123' },
        });
        const viewerReg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
          method: 'POST',
          body: { username: 'prxviewer', email: 'prxviewer@example.com', password: 'password123' },
        });
        const outsiderReg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
          method: 'POST',
          body: { username: 'prxother', email: 'prxother@example.com', password: 'password123' },
        });

        const ownerToken = ownerReg.json.data.accessToken as string;
        const viewerToken = viewerReg.json.data.accessToken as string;
        const outsiderToken = outsiderReg.json.data.accessToken as string;
        const viewerId = viewerReg.json.data.user.id as string;

        const spaceARes = await apiJson(server.baseUrl, '/api/v1/spaces', {
          method: 'POST',
          token: ownerToken,
          body: { name: 'Isolated Space A' },
        });
        const spaceBRes = await apiJson(server.baseUrl, '/api/v1/spaces', {
          method: 'POST',
          token: ownerToken,
          body: { name: 'Isolated Space B' },
        });
        const spaceA = spaceARes.json.data.id as string;
        const spaceB = spaceBRes.json.data.id as string;

        await apiJson(server.baseUrl, `/api/v1/spaces/${spaceA}/members`, {
          method: 'POST',
          token: ownerToken,
          body: { userId: viewerId, role: 'viewer' },
        });

        const runA = await apiJson(server.baseUrl, `/api/v1/spaces/${spaceA}/runtime/start`, {
          method: 'POST',
          token: ownerToken,
          body: { mode: 'self_hosted_process' },
        });
        const runB = await apiJson(server.baseUrl, `/api/v1/spaces/${spaceB}/runtime/start`, {
          method: 'POST',
          token: ownerToken,
          body: { mode: 'self_hosted_process' },
        });

        expect(runA.status).toBe(200);
        expect(runB.status).toBe(200);
        expect(runA.json.data.pid).toBeTypeOf('number');
        expect(runB.json.data.pid).toBeTypeOf('number');
        expect(runA.json.data.pid).not.toBe(runB.json.data.pid);
        expect(runA.json.data.port).not.toBe(runB.json.data.port);
        expect(runA.json.data.dshHomeDir).toBe(resolve(tmpDir, 'spaces', spaceA));
        expect(runB.json.data.dshHomeDir).toBe(resolve(tmpDir, 'spaces', spaceB));

        // Proxy GET into Space A real subprocess
        const proxyGet = await fetch(`${server.baseUrl}/spaces/${spaceA}/api/echo?x=1`, {
          headers: { authorization: `Bearer ${ownerToken}` },
        });
        expect(proxyGet.status).toBe(200);
        const proxyJson = (await proxyGet.json()) as any;
        expect(proxyJson.spaceId).toBe(spaceA);
        expect(proxyJson.dshHome).toBe(resolve(tmpDir, 'spaces', spaceA));
        expect(proxyJson.isolatedHome).toBe('1');
        expect(proxyJson.actorUserId).toBe(ownerReg.json.data.user.id);

        // Verify sanitized env inside real child process excludes control-plane secrets
        const healthProxy = await fetch(
          `${runA.json.data.upstreamBaseUrl}/healthz`,
        );
        const healthBody = (await healthProxy.json()) as { envKeys: string[] };
        expect(healthBody.envKeys).toContain('DSH_HOME');
        expect(healthBody.envKeys).toContain('DSH_CLOUD_ISOLATED_HOME');
        expect(healthBody.envKeys).not.toContain('WISLE_JWT_SECRET');
        expect(healthBody.envKeys).not.toContain('WISLE_CREDENTIALS_MASTER_KEY');

        // RBAC on HTTP proxy: outsider 403, viewer GET 200, viewer POST 403
        const outsiderProxy = await fetch(`${server.baseUrl}/spaces/${spaceA}/api/echo`, {
          headers: { authorization: `Bearer ${outsiderToken}` },
        });
        expect(outsiderProxy.status).toBe(403);

        const viewerGetProxy = await fetch(`${server.baseUrl}/spaces/${spaceA}/api/echo`, {
          headers: { authorization: `Bearer ${viewerToken}` },
        });
        expect(viewerGetProxy.status).toBe(200);

        const viewerPostProxy = await fetch(`${server.baseUrl}/spaces/${spaceA}/api/mutate`, {
          method: 'POST',
          headers: {
            authorization: `Bearer ${viewerToken}`,
            'content-type': 'application/json',
          },
          body: JSON.stringify({ hello: 'blocked' }),
        });
        expect(viewerPostProxy.status).toBe(403);

        // WS passthrough /spaces/:spaceId/api/remote.mux
        const viewerMuxWs = new WebSocket(`${server.wsBaseUrl}/spaces/${spaceA}/api/remote.mux`, {
          headers: { authorization: `Bearer ${viewerToken}` },
        });
        expect((await waitForWsClose(viewerMuxWs)).code).toBe(4003);

        const ownerMuxWs = new WebSocket(`${server.wsBaseUrl}/spaces/${spaceA}/api/remote.mux`, {
          headers: { authorization: `Bearer ${ownerToken}` },
        });
        const readyPromise = nextWsJson(ownerMuxWs, (m) => m.type === 'mux/ready');
        await waitForWsOpen(ownerMuxWs);
        const readyFrame = await readyPromise;
        expect(readyFrame.spaceId).toBe(spaceA);
        expect(readyFrame.pid).toBe(runA.json.data.pid);

        const echoPromise = nextWsJson(ownerMuxWs, (m) => m.type === 'mux/echo');
        ownerMuxWs.send(JSON.stringify({ ping: 'hello-space-mux' }));
        const echoFrame = await echoPromise;
        expect(echoFrame.spaceId).toBe(spaceA);
        expect(echoFrame.data).toContain('hello-space-mux');
        ownerMuxWs.close();
      },
    );

    // Part 2: Idle eviction -> sleeping -> auto-wake, AND crash self-healing via injectable spawnFactory
    let spawnSeq = 0;
    const handles: Array<{ triggerCrash: () => void; killed: boolean }> = [];
    const upstreamStub = await startTempHttpServer((req, res) => {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ ok: true, spawnSeq, path: req.url }));
    });

    const waitForStatus = async (
      baseUrl: string,
      spaceId: string,
      token: string,
      predicate: (data: any) => boolean,
      timeoutMs = 1500,
    ) => {
      const deadline = Date.now() + timeoutMs;
      while (Date.now() < deadline) {
        const res = await apiJson(baseUrl, `/api/v1/spaces/${spaceId}/runtime/status`, { token });
        if (predicate(res.json.data)) return res.json.data;
        await new Promise((r) => setTimeout(r, 15));
      }
      const last = await apiJson(baseUrl, `/api/v1/spaces/${spaceId}/runtime/status`, { token });
      return last.json.data;
    };

    try {
      await withTempCloudServer(
        {
          config: {
            runnerIdleTimeoutMs: 320,
            runnerCrashBackoffMs: 25,
            runnerMaxCrashRestarts: 2,
          },
          runnerSpawnFactory: async (spec) => {
            spawnSeq += 1;
            const currentPid = 40_000 + spawnSeq;
            const exitListeners = new Set<(code: number | null, signal: NodeJS.Signals | null) => void>();
            const rec = {
              killed: false,
              triggerCrash() {
                for (const cb of exitListeners) cb(1, null);
              },
            };
            handles.push(rec);
            const port = Number(new URL(upstreamStub.baseUrl).port);
            const handle: RunnerProcessHandle = {
              pid: currentPid,
              port,
              upstreamBaseUrl: upstreamStub.baseUrl,
              onExit(cb) {
                exitListeners.add(cb);
              },
              async kill() {
                rec.killed = true;
              },
            };
            expect(spec.env.DSH_CLOUD_ISOLATED_HOME).toBe('1');
            expect(spec.env.WISLE_JWT_SECRET).toBeUndefined();
            return handle;
          },
        },
        async ({ server }) => {
          const reg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
            method: 'POST',
            body: { username: 'healuser', email: 'heal@example.com', password: 'password123' },
          });
          const token = reg.json.data.accessToken as string;
          const spaceId = reg.json.data.defaultSpace.id as string;

          const start1 = await apiJson(server.baseUrl, `/api/v1/spaces/${spaceId}/runtime/start`, {
            method: 'POST',
            token,
            body: { mode: 'self_hosted_process' },
          });
          expect(start1.json.data.state).toBe('running');
          expect(spawnSeq).toBe(1);

          // Simulate unexpected crash -> self-healing restarts process well before 320ms idle window
          handles[0]!.triggerCrash();
          const afterHeal = await waitForStatus(
            server.baseUrl,
            spaceId,
            token,
            (d) => d.state === 'running' && d.restartCount === 1,
            300,
          );
          expect(afterHeal.state).toBe('running');
          expect(afterHeal.restartCount).toBe(1);
          expect(spawnSeq).toBe(2);

          // Wait for idle eviction (>320ms) -> sleeping
          const idleStatus = await waitForStatus(
            server.baseUrl,
            spaceId,
            token,
            (d) => d.state === 'sleeping',
            1000,
          );
          expect(idleStatus.state).toBe('sleeping');
          expect(handles[1]!.killed).toBe(true);

          // Incoming proxy request wakes sleeping runner transparently
          const wokenProxy = await fetch(`${server.baseUrl}/spaces/${spaceId}/api/ping`, {
            headers: { authorization: `Bearer ${token}` },
          });
          expect(wokenProxy.status).toBe(200);
          const wokenBody = (await wokenProxy.json()) as { spawnSeq: number };
          expect(wokenBody.spawnSeq).toBe(3);

          // Exceeding maxCrashRestarts enters error state
          handles[2]!.triggerCrash();
          await waitForStatus(server.baseUrl, spaceId, token, () => handles.length >= 4, 300);
          handles[3]!.triggerCrash();
          await waitForStatus(server.baseUrl, spaceId, token, () => handles.length >= 5, 300);
          handles[4]!.triggerCrash();

          const errStatus = await waitForStatus(
            server.baseUrl,
            spaceId,
            token,
            (d) => d.state === 'error',
            500,
          );
          expect(errStatus.state).toBe('error');
        },
      );
    } finally {
      await upstreamStub.close();
    }
  });

  it('bridges Mobile Gateway host/git/mux frames to live SpaceRuntime upstream with RBAC and sid revocation', async () => {
    const upstreamMuxClients = new Set<WebSocket>();
    let holdControl!: (resume: () => void) => void;
    const awaitingControl = new Promise<() => void>(resolve => { holdControl = resolve; });
    const receivedHostCalls: Array<{ method: string; actor: string; owner: string }> = [];
    const receivedGitCalls: Array<{ action: string; actor: string; owner: string }> = [];

    const upstreamDshHost = await startTempHttpServer(
      (req, res) => {
        const url = new URL(req.url || '/', 'http://127.0.0.1');
        const chunks: Buffer[] = [];
        req.on('data', (c: Buffer) => chunks.push(c));
        req.on('end', () => {
          const body = JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}');
          if (url.pathname === '/api/host/rpc') {
            receivedHostCalls.push({
              method: body.method,
              actor: String(req.headers['x-wisle-actor-user-id'] || ''),
              owner: String(req.headers['x-wisle-execution-owner-id'] || ''),
            });

            if (body.method === 'session.list') {
              res.writeHead(200, { 'content-type': 'application/json' });
              res.end(
                JSON.stringify({
                  ok: true,
                  value: {
                    items: [
                      {
                        sessionId: 'ses_up_1',
                        projections: {
                          values: {
                            title: 'Upstream Session',
                            sessionListMetadata: { blank: false },
                            hugeHistoryBlob: 'SHOULD_BE_STRIPPED',
                          },
                        },
                      },
                    ],
                  },
                }),
              );
              return;
            }
            if (body.method === 'session.history') {
              res.writeHead(200, { 'content-type': 'application/json' });
              res.end(
                JSON.stringify({
                  ok: true,
                  value: {
                    events: [
                      { seq: 0, type: 'user/message', data: { text: 'hi' } },
                      { seq: 1, type: 'assistant/chunk', data: { delta: 'drop me' } },
                      { seq: 2, type: 'assistant/message', data: { text: 'done' } },
                    ],
                  },
                }),
              );
              return;
            }
            res.writeHead(200, { 'content-type': 'application/json' });
            res.end(
              JSON.stringify({
                ok: true,
                value: { fromUpstreamHost: true, method: body.method, payload: body.payload },
              }),
            );
            return;
          }

          if (url.pathname === '/api/git/rpc') {
            receivedGitCalls.push({
              action: body.action,
              actor: String(req.headers['x-wisle-actor-user-id'] || ''),
              owner: String(req.headers['x-wisle-execution-owner-id'] || ''),
            });
            res.writeHead(200, { 'content-type': 'application/json' });
            res.end(
              JSON.stringify({
                ok: true,
                value: { fromUpstreamGit: true, action: body.action, branch: 'feat/live' },
              }),
            );
            return;
          }

          res.writeHead(404);
          res.end();
        });
      },
      (wss, httpServer) => {
        httpServer.on('upgrade', (req, socket, head) => {
          const url = new URL(req.url || '/', 'http://127.0.0.1');
          if (url.pathname === '/api/remote.mux') {
            wss.handleUpgrade(req, socket, head, (ws) => {
              upstreamMuxClients.add(ws);
              serveMuxBaselines(ws, holdControl);
              ws.on('close', () => upstreamMuxClients.delete(ws));
            });
          } else {
            socket.destroy();
          }
        });
      },
    );

    const cloudSandboxWithUpstream: SandboxDriver = {
      mode: 'cloud_sandbox',
      async start(input): Promise<SandboxInstanceDescriptor> {
        return {
          runnerId: 'sbx_live_1',
          spaceId: input.spaceId,
          executionMode: 'cloud_sandbox',
          executionOwnerId: input.executionOwnerId,
          actorUserId: input.actorUserId,
          state: 'running',
          targetDeviceId: input.targetDeviceId ?? null,
          upstreamBaseUrl: upstreamDshHost.baseUrl,
          volumeId: `vol_${input.spaceId}`,
          lastActiveAtMs: Date.now(),
        };
      },
      async stop(spaceId): Promise<SandboxInstanceDescriptor> {
        return {
          runnerId: 'sbx_live_1',
          spaceId,
          executionMode: 'cloud_sandbox',
          executionOwnerId: '',
          actorUserId: '',
          state: 'sleeping',
          targetDeviceId: null,
          lastActiveAtMs: Date.now(),
        };
      },
      async wake(spaceId, actorUserId): Promise<SandboxInstanceDescriptor> {
        return this.start({ spaceId, executionOwnerId: actorUserId, actorUserId });
      },
    };

    try {
      await withTempCloudServer(
        {
          config: { serverMode: 'official' },
          customDrivers: { cloud_sandbox: cloudSandboxWithUpstream },
        },
        async ({ server }) => {
          const ownerReg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
            method: 'POST',
            body: { username: 'gwowner', email: 'gwowner@example.com', password: 'password123' },
          }).catch(() => null);
          // Official mode blocks password register; test self-hosted or create user via identity + pkce
          expect(ownerReg?.status).toBe(403);
        },
      );

      await withTempCloudServer(
        {
          config: { serverMode: 'self-hosted' },
          customDrivers: { cloud_sandbox: cloudSandboxWithUpstream },
        },
        async ({ server }) => {
          const ownerReg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
            method: 'POST',
            body: { username: 'gwowner', email: 'gwowner@example.com', password: 'password123' },
          });
          const viewerReg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
            method: 'POST',
            body: { username: 'gwviewer', email: 'gwviewer@example.com', password: 'password123' },
          });
          const ownerToken = ownerReg.json.data.accessToken as string;
          const ownerId = ownerReg.json.data.user.id as string;
          const viewerToken = viewerReg.json.data.accessToken as string;
          const viewerId = viewerReg.json.data.user.id as string;

          const spaceRes = await apiJson(server.baseUrl, '/api/v1/spaces', {
            method: 'POST',
            token: ownerToken,
            body: { name: 'Gateway Live Space' },
          });
          const spaceId = spaceRes.json.data.id as string;
          await apiJson(server.baseUrl, `/api/v1/spaces/${spaceId}/members`, {
            method: 'POST',
            token: ownerToken,
            body: { userId: viewerId, role: 'viewer' },
          });

          // Start Space runtime backed by upstreamDshHost
          const started = await apiJson(server.baseUrl, `/api/v1/spaces/${spaceId}/runtime/start`, {
            method: 'POST',
            token: ownerToken,
            body: { mode: 'cloud_sandbox' },
          });
          expect(started.status).toBe(200);
          expect(started.json.data.upstreamBaseUrl).toBe(upstreamDshHost.baseUrl);

          const mobileWs = new WebSocket(`${server.wsBaseUrl}/mobile/v2/ws?spaceId=${spaceId}`, {
            headers: { authorization: `Bearer ${ownerToken}` },
          });
          const helloPromise = nextWsJson(mobileWs, (m) => m.type === 'mobile.hello_ack');
          await waitForWsOpen(mobileWs);
          const hello = await helloPromise;
          expect(hello.runtimeState).toBe('running');

          // A transport-only connection is not yet a working subscription.
          let acknowledged = false;
          const subAck = nextWsJson(
            mobileWs,
            (m) => m.type === 'dshd.host.rpc.response' && m.payload?.requestId === 'm_sub',
          );
          mobileWs.send(
            JSON.stringify({ type: 'dshd.host.mux.subscribe', requestId: 'm_sub', spaceId }),
          );
          void subAck.then(() => { acknowledged = true; });
          const resume = await awaitingControl;
          const firstRpc = nextWsJson(mobileWs, m => m.payload?.requestId === 'first_rpc');
          mobileWs.send(JSON.stringify({
            type: 'dshd.host.rpc.request', requestId: 'first_rpc', method: 'llm.models',
          }));
          // A pong confirms the gateway saw both requests before we release
          // the control baseline. No sleeps or assumptions about machine speed.
          const pong = nextWsJson(mobileWs, m => m.type === 'mobile.pong');
          mobileWs.send(JSON.stringify({ type: 'mobile.ping', seq: 42 }));
          await pong;
          expect(acknowledged).toBe(false);
          expect(receivedHostCalls).toHaveLength(0);
          resume();
          expect((await subAck).payload.ok).toBe(true);
          expect((await firstRpc).payload.ok).toBe(true);
          expect(upstreamMuxClients.size).toBe(1);

          // Upstream mux pushes assistant/chunk (dropped) and session/event (forwarded)
          const muxEventPromise = nextWsJson(
            mobileWs,
            (m) =>
              m.type === 'dshd.host.mux.frame' &&
              m.payload?.envelope?.payload?.type === 'session/event',
          );
          for (const upClient of upstreamMuxClients) {
            upClient.send(JSON.stringify({ type: 'assistant/chunk', data: { delta: 'ignored' } }));
            upClient.send(JSON.stringify({ type: 'session/event', data: { text: 'delivered' } }));
          }
          const deliveredMux = await muxEventPromise;
          expect(deliveredMux.payload.rpcId).toContain(`cloud::${spaceId}::`);
          expect(deliveredMux.payload.envelope.payload.data.text).toBe('delivered');

          // Host RPC bridges to upstream (including non-hardcoded methods like llm.models) & enforces slimming/filtering
          const modelsPromise = nextWsJson(
            mobileWs,
            (m) => m.type === 'dshd.host.rpc.response' && m.payload?.requestId === 'r_models',
          );
          mobileWs.send(
            JSON.stringify({
              type: 'dshd.host.rpc.request',
              requestId: 'r_models',
              method: 'llm.models',
            }),
          );
          const modelsResp = await modelsPromise;
          expect(modelsResp.payload.ok).toBe(true);
          expect(modelsResp.payload.value.fromUpstreamHost).toBe(true);
          expect(modelsResp.payload.value.method).toBe('llm.models');

          const listPromise = nextWsJson(
            mobileWs,
            (m) => m.type === 'dshd.host.rpc.response' && m.payload?.requestId === 'r_list',
          );
          mobileWs.send(
            JSON.stringify({
              type: 'dshd.host.rpc.request',
              requestId: 'r_list',
              method: 'session.list',
            }),
          );
          const listResp = await listPromise;
          expect(listResp.payload.value.items[0].projections.values.title).toBe('Upstream Session');
          expect(listResp.payload.value.items[0].projections.values.hugeHistoryBlob).toBeUndefined();

          const histPromise = nextWsJson(
            mobileWs,
            (m) => m.type === 'dshd.host.rpc.response' && m.payload?.requestId === 'r_hist',
          );
          mobileWs.send(
            JSON.stringify({
              type: 'dshd.host.rpc.request',
              requestId: 'r_hist',
              method: 'session.history',
              payload: { sessionId: 'ses_up_1' },
            }),
          );
          const histResp = await histPromise;
          expect(histResp.payload.value.events.map((e: any) => e.type)).toEqual([
            'user/message',
            'assistant/message',
          ]);

          // Git RPC bridges to upstream /api/git/rpc
          const gitPromise = nextWsJson(
            mobileWs,
            (m) => m.type === 'dshd.git.rpc.response' && m.payload?.requestId === 'g_up',
          );
          mobileWs.send(
            JSON.stringify({
              type: 'dshd.git.rpc.request',
              requestId: 'g_up',
              action: 'git-status',
              cwd: '.',
            }),
          );
          const gitResp = await gitPromise;
          expect(gitResp.payload.ok).toBe(true);
          expect(gitResp.payload.value.fromUpstreamGit).toBe(true);
          expect(gitResp.payload.value.branch).toBe('feat/live');
          expect(receivedGitCalls[0]).toEqual({
            action: 'git-status',
            actor: ownerId,
            owner: ownerId,
          });

          // Viewer RBAC enforcement & live sid revocation kicks active WS immediately
          const viewerWs = new WebSocket(`${server.wsBaseUrl}/mobile/v2/ws?spaceId=${spaceId}`, {
            headers: { authorization: `Bearer ${viewerToken}` },
          });
          const vHello = nextWsJson(viewerWs, (m) => m.type === 'mobile.hello_ack');
          await waitForWsOpen(viewerWs);
          expect((await vHello).role).toBe('viewer');

          const callsBeforeViewer = receivedHostCalls.length;
          const vDenyPromise = nextWsJson(
            viewerWs,
            (m) => m.type === 'dshd.host.rpc.response' && m.payload?.requestId === 'v_write',
          );
          viewerWs.send(
            JSON.stringify({
              type: 'dshd.host.rpc.request',
              requestId: 'v_write',
              method: 'session.prompt',
              payload: { sessionId: 'ses_up_1', content: 'blocked' },
            }),
          );
          const vDeny = await vDenyPromise;
          expect(vDeny.payload.ok).toBe(false);
          expect(vDeny.payload.error).toContain('Viewer role');
          expect(receivedHostCalls.length).toBe(callsBeforeViewer);

          // Logout revokes viewer sid -> active WS is immediately disconnected with 4001
          const kickedPromise = waitForWsClose(viewerWs);
          await apiJson(server.baseUrl, '/api/v1/auth/logout', {
            method: 'POST',
            token: viewerToken,
            body: {},
          });
          const kicked = await kickedPromise;
          expect(kicked.code).toBe(4001);

          mobileWs.close();
        },
      );
    } finally {
      await upstreamDshHost.close();
    }
  });

  it('executes single continuous E2E chain: PKCE authorize -> JWT -> device tunnel -> packfile -> MCP OAuth -> live subprocess Space proxy & Mobile Gateway', async () => {
    const mcpCodes = new Map<string, string>();
    const mcpOAuthUpstream = await startTempHttpServer((req, res) => {
      const url = new URL(req.url || '/', 'http://127.0.0.1');
      if (req.method === 'POST' && url.pathname === '/token') {
        const chunks: Buffer[] = [];
        req.on('data', (c: Buffer) => chunks.push(c));
        req.on('end', () => {
          const form = new URLSearchParams(Buffer.concat(chunks).toString('utf8'));
          const code = form.get('code') || '';
          const verifier = form.get('code_verifier') || '';
          const expected = createHash('sha256').update(verifier, 'ascii').digest('base64url');
          if (mcpCodes.get(code) !== expected) {
            res.writeHead(400, { 'content-type': 'application/json' });
            res.end(JSON.stringify({ error: 'invalid_grant' }));
            return;
          }
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(
            JSON.stringify({
              access_token: 'chain_mcp_at_001',
              refresh_token: 'chain_mcp_rt_001',
              expires_in: 3600,
            }),
          );
        });
        return;
      }
      res.writeHead(404);
      res.end();
    });

    try {
      await withTempCloudServer(
        { config: { runnerIdleTimeoutMs: 0, oauthAllowPrivateEndpoints: true } },
        async ({ server }) => {
          // 1. Register user + PKCE /auth/authorize -> JWT
          await apiJson(server.baseUrl, '/api/v1/auth/register', {
            method: 'POST',
            body: {
              username: 'chainuser',
              email: 'chain@example.com',
              password: 'chain-password-123',
            },
          });
          const { codeVerifier, codeChallenge } = createPkcePair();
          const redirectUri = 'http://127.0.0.1:49100/auth/callback';
          const authPost = await fetch(`${server.baseUrl}/auth/authorize`, {
            method: 'POST',
            redirect: 'manual',
            headers: { 'content-type': 'application/x-www-form-urlencoded' },
            body: new URLSearchParams({
              client_id: 'wisle-desktop',
              redirect_uri: redirectUri,
              code_challenge: codeChallenge,
              code_challenge_method: 'S256',
              state: 'chain_st',
              usernameOrEmail: 'chainuser',
              password: 'chain-password-123',
            }).toString(),
          });
          expect(authPost.status).toBe(302);
          const pkceCode = new URL(authPost.headers.get('location')!).searchParams.get('code')!;

          const tokRes = await apiJson(server.baseUrl, '/api/v1/auth/oauth/token', {
            method: 'POST',
            body: {
              grantType: 'authorization_code',
              code: pkceCode,
              redirectUri,
              clientId: 'wisle-desktop',
              codeVerifier,
            },
          });
          expect(tokRes.status).toBe(200);
          const jwt = tokRes.json.data.accessToken as string;
          const spaceId = tokRes.json.data.defaultSpace.id as string;

          // 2. Register device + establish real WS tunnel + dispatch worktree_ensure/handoff_capture/dev_loop_start
          const devReg = await apiJson(server.baseUrl, '/api/v1/devices/register', {
            method: 'POST',
            token: jwt,
            body: {
              spaceId,
              name: 'Chain-Workstation',
              platform: 'win32',
              arch: 'x64',
              clientVersion: '0.4.0',
              protocolVersion: '1.0',
            },
          });
          const deviceId = devReg.json.data.deviceId as string;
          const deviceSecret = devReg.json.data.deviceSecret as string;

          const tunnelWs = new WebSocket(`${server.wsBaseUrl}/api/v1/devices/tunnel`);
          await waitForWsOpen(tunnelWs);
          const ack = nextWsJson(tunnelWs, (m) => m.type === 'device.hello_ack');
          tunnelWs.send(
            JSON.stringify({
              type: 'device.hello',
              deviceId,
              deviceSecret,
              clientVersion: '0.4.0',
              protocolVersion: '1.0',
            }),
          );
          await ack;

          tunnelWs.on('message', (raw) => {
            const msg = JSON.parse(raw.toString('utf8'));
            if (msg.type === 'rpc.request') {
              tunnelWs.send(
                JSON.stringify({
                  type: 'rpc.response',
                  rpcId: msg.rpcId,
                  ok: true,
                  result: { executed: msg.method, handoffId: 'hnd_chain_1' },
                }),
              );
            }
          });

          for (const method of ['worktree_ensure', 'handoff_capture', 'dev_loop_start']) {
            const rpc = await apiJson(server.baseUrl, `/api/v1/devices/${deviceId}/rpc`, {
              method: 'POST',
              token: jwt,
              body: { method, params: { repoKey: 'github.com/wisle/chain' } },
            });
            expect(rpc.status).toBe(200);
            expect(rpc.json.data.result.executed).toBe(method);
          }

          // 3. Upload & download Handoff Packfile
          const pack = Buffer.from('PACK\x00\x00\x00\x02chain-diff');
          const packSha = createHash('sha256').update(pack).digest('hex');
          const upPack = await fetch(`${server.baseUrl}/api/v1/handoffs/hnd_chain_1/pack`, {
            method: 'POST',
            headers: {
              authorization: `Bearer ${jwt}`,
              'x-wisle-space-id': spaceId,
              'x-wisle-pack-sha256': packSha,
              'content-type': 'application/octet-stream',
            },
            body: pack,
          });
          expect(upPack.status).toBe(201);

          const dlPack = await fetch(`${server.baseUrl}/api/v1/handoffs/hnd_chain_1/pack`, {
            headers: { authorization: `Bearer ${jwt}` },
          });
          expect(dlPack.status).toBe(200);
          expect(Buffer.from(await dlPack.arrayBuffer()).equals(pack)).toBe(true);

          // 4. HTTP MCP cloud OAuth callback -> encrypted vault
          const mcpStart = await apiJson(server.baseUrl, '/api/v1/mcp-oauth/start', {
            method: 'POST',
            token: jwt,
            body: {
              scope: 'personal',
              serverName: 'github-mcp',
              serverUrl: 'https://api.githubcopilot.com/mcp/',
              authorizationEndpoint: `${mcpOAuthUpstream.baseUrl}/authorize`,
              tokenEndpoint: `${mcpOAuthUpstream.baseUrl}/token`,
              clientId: 'chain-mcp-client',
            },
          });
          expect(mcpStart.status).toBe(201);
          const mcpUrl = new URL(mcpStart.json.data.authorizeUrl);
          mcpCodes.set('mcp_code_chain', mcpUrl.searchParams.get('code_challenge')!);
          const mcpCb = await apiJson(
            server.baseUrl,
            `/api/v1/mcp-oauth/callback?state=${encodeURIComponent(mcpUrl.searchParams.get('state')!)}&code=mcp_code_chain`,
          );
          expect(mcpCb.status).toBe(200);
          expect(mcpCb.json.data.provider).toBe('mcp:github-mcp');

          // 5. Start Space isolated OS subprocess -> Space proxy + Mobile Gateway bridge against live subprocess
          const rtStart = await apiJson(server.baseUrl, `/api/v1/spaces/${spaceId}/runtime/start`, {
            method: 'POST',
            token: jwt,
            body: { mode: 'self_hosted_process' },
          });
          expect(rtStart.status).toBe(200);
          const subprocessPid = rtStart.json.data.pid;

          const spaceMuxWs = new WebSocket(`${server.wsBaseUrl}/spaces/${spaceId}/api/remote.mux`, {
            headers: { authorization: `Bearer ${jwt}` },
          });
          const spaceReady = nextWsJson(spaceMuxWs, (m) => m.type === 'mux/ready');
          await waitForWsOpen(spaceMuxWs);
          expect((await spaceReady).pid).toBe(subprocessPid);

          const mobileWs = new WebSocket(`${server.wsBaseUrl}/mobile/v2/ws?spaceId=${spaceId}`, {
            headers: { authorization: `Bearer ${jwt}` },
          });
          const mHello = nextWsJson(mobileWs, (m) => m.type === 'mobile.hello_ack');
          await waitForWsOpen(mobileWs);
          expect((await mHello).runtimeState).toBe('running');

          const mSub = nextWsJson(
            mobileWs,
            (m) => m.type === 'dshd.host.rpc.response' && m.payload?.requestId === 'chain_sub',
          );
          mobileWs.send(
            JSON.stringify({ type: 'dshd.host.mux.subscribe', requestId: 'chain_sub', spaceId }),
          );
          expect((await mSub).payload.ok).toBe(true);

          const mCreateMux = nextWsJson(
            mobileWs,
            (m) =>
              m.type === 'dshd.host.mux.frame' &&
              m.payload?.envelope?.payload?.type === 'host/session-added',
          );
          const mCreate = nextWsJson(
            mobileWs,
            (m) => m.type === 'dshd.host.rpc.response' && m.payload?.requestId === 'chain_create',
          );
          mobileWs.send(
            JSON.stringify({
              type: 'dshd.host.rpc.request',
              requestId: 'chain_create',
              method: 'session.create',
              payload: { title: 'Chain Subprocess Session' },
            }),
          );
          const createdSession = await mCreate;
          expect(createdSession.payload.ok).toBe(true);
          expect(createdSession.payload.value.sessionId).toMatch(/^ses_sub_/);
          await mCreateMux;

          const mGit = nextWsJson(
            mobileWs,
            (m) => m.type === 'dshd.git.rpc.response' && m.payload?.requestId === 'chain_git',
          );
          mobileWs.send(
            JSON.stringify({
              type: 'dshd.git.rpc.request',
              requestId: 'chain_git',
              action: 'git-status',
              cwd: '.',
            }),
          );
          const gitResp = await mGit;
          expect(gitResp.payload.ok).toBe(true);
          expect(gitResp.payload.value.pid).toBe(subprocessPid);
          expect(gitResp.payload.value.source).toBe('self_hosted_subprocess');

          // Logout kicks both Mobile Gateway WS and Space remote.mux proxy WS
          const mobileKicked = waitForWsClose(mobileWs);
          const spaceKicked = waitForWsClose(spaceMuxWs);
          await apiJson(server.baseUrl, '/api/v1/auth/logout', {
            method: 'POST',
            token: jwt,
            body: {},
          });
          expect((await mobileKicked).code).toBe(4001);
          expect((await spaceKicked).code).toBe(4001);

          tunnelWs.close();
        },
      );
    } finally {
      await mcpOAuthUpstream.close();
    }
  });

  it('enforces regression guards: MCP OAuth origin/header hardening, proxy path/body caps, streaming packfile caps, concurrent stop, and RPC send cleanup', async () => {
    let slowKilled = false;
    let releaseSlowStart!: () => void;
    const slowStartEntered = new Promise<void>((res) => {
      releaseSlowStart = res;
    });
    let allowSlowStartFinish!: () => void;
    const slowStartGate = new Promise<void>((res) => {
      allowSlowStartFinish = res;
    });

    await withTempCloudServer(
      {
        config: {
          runnerIdleTimeoutMs: 0,
          maxHandoffPackBytes: 512,
          maxProxyBodyBytes: 256,
        },
        runnerSpawnFactory: async (spec) => {
          releaseSlowStart();
          await slowStartGate;
          return {
            pid: 55_123,
            port: 55_123,
            upstreamBaseUrl: 'http://127.0.0.1:55123',
            onExit() {},
            async kill() {
              slowKilled = true;
            },
          };
        },
      },
      async ({ server }) => {
        const reg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
          method: 'POST',
          body: { username: 'secuser', email: 'sec@example.com', password: 'password123' },
        });
        const token = reg.json.data.accessToken as string;
        const spaceId = reg.json.data.defaultSpace.id as string;

        // 1. Concurrent stop() while start() is in-flight kills the just-spawned handle cleanly
        const startPromise = apiJson(server.baseUrl, `/api/v1/spaces/${spaceId}/runtime/start`, {
          method: 'POST',
          token,
          body: { mode: 'self_hosted_process' },
        });
        await slowStartEntered;
        const stopPromise = apiJson(server.baseUrl, `/api/v1/spaces/${spaceId}/runtime/stop`, {
          method: 'POST',
          token,
        });
        allowSlowStartFinish();
        await startPromise;
        const stopRes = await stopPromise;
        expect(stopRes.status).toBe(200);
        expect(stopRes.json.data.state).toBe('stopped');
        expect(slowKilled).toBe(true);

        // 2. MCP OAuth rejects arbitrary callbackBaseUrl and ignores untrusted X-Forwarded-* headers
        const badCb = await apiJson(server.baseUrl, '/api/v1/mcp-oauth/start', {
          method: 'POST',
          token,
          body: {
            scope: 'personal',
            serverName: 'evil-cb',
            serverUrl: 'https://mcp.example.com/sse',
            authorizationEndpoint: 'https://mcp.example.com/authorize',
            tokenEndpoint: 'https://mcp.example.com/token',
            clientId: 'cli_1',
            callbackBaseUrl: 'https://evil.attacker',
          },
        });
        expect(badCb.status).toBe(400);
        expect(badCb.json.error.code).toBe('VALIDATION_ERROR');

        const spoofFwd = await apiJson(server.baseUrl, '/api/v1/mcp-oauth/start', {
          method: 'POST',
          token,
          headers: {
            'x-forwarded-proto': 'https',
            'x-forwarded-host': 'evil.attacker',
          },
          body: {
            scope: 'personal',
            serverName: 'safe-cb',
            serverUrl: 'https://mcp.example.com/sse',
            authorizationEndpoint: 'https://mcp.example.com/authorize',
            tokenEndpoint: 'https://mcp.example.com/token',
            clientId: 'cli_1',
          },
        });
        expect(spoofFwd.status).toBe(201);
        expect(spoofFwd.json.data.redirectUri).toBe(
          `${server.baseUrl}/api/v1/mcp-oauth/callback`,
        );

        // 3. Space proxy rejects invalid spaceId, encoded .. traversal (fetch & raw HTTP), and oversized request body
        const badSpaceProxy = await fetch(`${server.baseUrl}/spaces/bad..id/api/echo`, {
          headers: { authorization: `Bearer ${token}` },
        });
        expect(badSpaceProxy.status).toBe(400);

        const traversalProxy = await fetch(
          `${server.baseUrl}/spaces/${spaceId}/api/..%2fsecret`,
          {
            method: 'POST',
            headers: {
              authorization: `Bearer ${token}`,
              'content-type': 'application/json',
            },
            body: '{}',
          },
        );
        expect(traversalProxy.status).toBe(400);

        const rawTraversalStatus = await new Promise<number>((resolveStatus, rejectStatus) => {
          const target = new URL(server.baseUrl);
          const req = httpRequest(
            {
              hostname: target.hostname,
              port: Number(target.port),
              method: 'GET',
              path: `/spaces/${spaceId}/api/%2e%2e/secret`,
              headers: { authorization: `Bearer ${token}` },
            },
            (res) => {
              res.resume();
              resolveStatus(res.statusCode ?? 0);
            },
          );
          req.on('error', rejectStatus);
          req.end();
        });
        expect(rawTraversalStatus).toBe(400);

        // 4. Handoff packfile streaming size cap without Content-Length + strict Base64 + ttlSec bounds
        const chunkedStream = new ReadableStream<Uint8Array>({
          start(controller) {
            controller.enqueue(new Uint8Array(300).fill(0x41));
            controller.enqueue(new Uint8Array(300).fill(0x42));
            controller.close();
          },
        });
        const chunkedOverLimit = await fetch(`${server.baseUrl}/api/v1/handoffs/hnd_stream/pack`, {
          method: 'POST',
          headers: {
            authorization: `Bearer ${token}`,
            'x-wisle-space-id': spaceId,
            'content-type': 'application/octet-stream',
          },
          body: chunkedStream,
          duplex: 'half',
        } as RequestInit);
        expect(chunkedOverLimit.status).toBe(413);

        const badBase64 = await apiJson(server.baseUrl, '/api/v1/handoffs/hnd_b64/pack', {
          method: 'POST',
          token,
          body: { spaceId, packBase64: 'not@valid#base64!' },
        });
        expect(badBase64.status).toBe(400);
        expect(badBase64.json.error.code).toBe('VALIDATION_ERROR');

        const badTtl = await fetch(`${server.baseUrl}/api/v1/handoffs/hnd_ttl/pack?ttlSec=999999`, {
          method: 'POST',
          headers: {
            authorization: `Bearer ${token}`,
            'x-wisle-space-id': spaceId,
            'content-type': 'application/octet-stream',
          },
          body: Buffer.from('abc'),
        });
        expect(badTtl.status).toBe(400);

        // 5. Device tunnel sync send() failure cleans up activeJobs & pendingRpcs
        const devReg = await apiJson(server.baseUrl, '/api/v1/devices/register', {
          method: 'POST',
          token,
          body: {
            spaceId,
            name: 'Flaky-Socket-PC',
            platform: 'win32',
            arch: 'x64',
            clientVersion: '0.4.0',
            protocolVersion: '1.0',
          },
        });
        const deviceId = devReg.json.data.deviceId as string;
        const fakeWs = {
          readyState: 1,
          send() {
            throw new Error('EPIPE simulated');
          },
          close() {},
        } as unknown as WebSocket;
        server.ctx.services.devices.registry.registerConnection({
          deviceId,
          spaceId,
          ownerUserId: reg.json.data.user.id,
          clientVersion: '0.4.0',
          trustMode: 'enforce',
          sealIntact: true,
          socket: fakeWs,
          connectedAtMs: Date.now(),
          lastHeartbeatMs: Date.now(),
          activeJobs: 0,
        });

        const sendFailRes = await apiJson(server.baseUrl, `/api/v1/devices/${deviceId}/rpc`, {
          method: 'POST',
          token,
          body: { method: 'worktree_list', params: {} },
        });
        expect(sendFailRes.status).toBe(503);
        expect(sendFailRes.json.error.code).toBe('DEVICE_OFFLINE');
        expect(server.ctx.services.devices.registry.listActiveRpcs(deviceId)).toHaveLength(0);
        expect(server.ctx.services.devices.registry.getOnlineState(deviceId)).toBe('online_idle');
      },
    );

    // Also test Space proxy path traversal & body size limit with a live running runner
    await withTempCloudServer(
      {
        config: {
          runnerIdleTimeoutMs: 0,
          maxProxyBodyBytes: 128,
        },
      },
      async ({ server }) => {
        const reg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
          method: 'POST',
          body: { username: 'prxcap', email: 'prxcap@example.com', password: 'password123' },
        });
        const token = reg.json.data.accessToken as string;
        const spaceId = reg.json.data.defaultSpace.id as string;
        await apiJson(server.baseUrl, `/api/v1/spaces/${spaceId}/runtime/start`, {
          method: 'POST',
          token,
          body: { mode: 'self_hosted_process' },
        });

        const traversalRes = await fetch(
          `${server.baseUrl}/spaces/${spaceId}/api/foo/%252e%252e/bar`,
          { headers: { authorization: `Bearer ${token}` } },
        );
        expect(traversalRes.status).toBe(400);

        const rawLiveTraversal = await new Promise<number>((resolveStatus, rejectStatus) => {
          const target = new URL(server.baseUrl);
          const req = httpRequest(
            {
              hostname: target.hostname,
              port: Number(target.port),
              method: 'GET',
              path: `/spaces/${spaceId}/api/foo/%2e%2e/bar`,
              headers: { authorization: `Bearer ${token}` },
            },
            (res) => {
              res.resume();
              resolveStatus(res.statusCode ?? 0);
            },
          );
          req.on('error', rejectStatus);
          req.end();
        });
        expect(rawLiveTraversal).toBe(400);

        const oversizedProxy = await fetch(`${server.baseUrl}/spaces/${spaceId}/api/upload`, {
          method: 'POST',
          headers: {
            authorization: `Bearer ${token}`,
            'content-type': 'application/octet-stream',
          },
          body: Buffer.alloc(512, 0x7a),
        });
        expect(oversizedProxy.status).toBe(413);
      },
    );
  });
});
