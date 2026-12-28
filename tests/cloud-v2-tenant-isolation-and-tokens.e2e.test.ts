import { generateKeyPairSync, sign as cryptoSign } from 'node:crypto';
import { createServer, type Server as HttpServer } from 'node:http';
import { SignJWT } from 'jose';
import { describe, expect, it } from 'vitest';
import WebSocket, { WebSocketServer } from 'ws';
import type { SandboxDriver } from '../src/modules/runtime/sandbox-driver.js';
import { apiJson, nextWsJson, waitForWsClose, waitForWsOpen, withTempCloudServer } from './helpers.js';

async function startSimpleProxyUpstream(): Promise<{
  baseUrl: string;
  close(): Promise<void>;
}> {
  const server: HttpServer = createServer((req, res) => {
    const url = req.url || '/';
    if (url.startsWith('/api/session/list')) {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ ok: true, sessions: [] }));
      return;
    }
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ ok: true, echoedPath: url }));
  });
  const wss = new WebSocketServer({ noServer: true });
  server.on('upgrade', (req, socket, head) => {
    wss.handleUpgrade(req, socket, head, (ws) => {
      ws.send(JSON.stringify({ type: 'upstream_ready' }));
    });
  });

  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
  const addr = server.address();
  const port = typeof addr === 'object' && addr ? addr.port : 0;
  return {
    baseUrl: `http://127.0.0.1:${port}`,
    async close() {
      await new Promise<void>((resolve) => wss.close(() => resolve()));
      await new Promise<void>((resolve) => server.close(() => resolve()));
    },
  };
}

function createStaticDriver(upstreamBaseUrl: string): SandboxDriver {
  return {
    mode: 'cloud_sandbox',
    async start(input) {
      return {
        runnerId: `run_${input.spaceId}`,
        spaceId: input.spaceId,
        executionMode: 'cloud_sandbox',
        executionOwnerId: input.executionOwnerId,
        actorUserId: input.actorUserId,
        state: 'running',
        targetDeviceId: null,
        upstreamBaseUrl,
        lastActiveAtMs: Date.now(),
      };
    },
    async stop(spaceId) {
      return {
        runnerId: `run_${spaceId}`,
        spaceId,
        executionMode: 'cloud_sandbox',
        executionOwnerId: 'usr_none',
        actorUserId: 'usr_none',
        state: 'stopped',
        targetDeviceId: null,
        lastActiveAtMs: Date.now(),
      };
    },
    async wake(spaceId, actorUserId) {
      return {
        runnerId: `run_${spaceId}`,
        spaceId,
        executionMode: 'cloud_sandbox',
        executionOwnerId: actorUserId,
        actorUserId,
        state: 'running',
        targetDeviceId: null,
        upstreamBaseUrl,
        lastActiveAtMs: Date.now(),
      };
    },
  };
}

describe('Wisle-Cloud v2: multi-tenant isolation, scoped data-plane tokens, query JWT guard & Ed25519 devices', () => {
  it('enforces strict cross-tenant IDOR boundaries (403 RBAC_SPACE_ACCESS_DENIED) and rejects query-string JWTs (4001 JWT_IN_QUERY_FORBIDDEN)', async () => {
    const upstream = await startSimpleProxyUpstream();
    try {
      await withTempCloudServer(
        {
          config: {
            serverMode: 'self-hosted',
            defaultExecutionMode: 'cloud_sandbox',
            cloudSandboxEnabled: true,
          },
          customDrivers: {
            cloud_sandbox: createStaticDriver(upstream.baseUrl),
          },
        },
        async ({ server }) => {
          const alice = await apiJson(server.baseUrl, '/api/v1/auth/register', {
            method: 'POST',
            body: { username: 'alice_iso', email: 'alice_iso@example.com', password: 'Password123!' },
          });
          const bob = await apiJson(server.baseUrl, '/api/v1/auth/register', {
            method: 'POST',
            body: { username: 'bob_iso', email: 'bob_iso@example.com', password: 'Password123!' },
          });
          expect(alice.status).toBe(201);
          expect(bob.status).toBe(201);

          const aliceToken = alice.json.data.accessToken as string;
          const aliceSpaceId = alice.json.data.defaultSpace.id as string;
          const aliceTenantId = alice.json.data.user.tenantId as string;
          const bobToken = bob.json.data.accessToken as string;
          const bobSpaceId = bob.json.data.defaultSpace.id as string;
          const bobTenantId = bob.json.data.user.tenantId as string;

          expect(aliceTenantId).toBeTruthy();
          expect(bobTenantId).toBeTruthy();
          expect(aliceTenantId).not.toBe(bobTenantId);

          // Start Alice's runtime & create session + credit hold
          await apiJson(server.baseUrl, `/api/v1/spaces/${aliceSpaceId}/runtime/start`, {
            method: 'POST',
            token: aliceToken,
            body: { mode: 'cloud_sandbox' },
          });
          const aliceSes = await apiJson(server.baseUrl, `/api/v1/spaces/${aliceSpaceId}/sessions`, {
            method: 'POST',
            token: aliceToken,
            body: { title: 'Alice Secret' },
          });
          const aliceSesId = aliceSes.json.data.sessionId as string;
          server.ctx.services.credits.grantCycleCredits(aliceTenantId, {
            amountMilliCredits: 5_000,
          });
          const aliceHold = await apiJson(server.baseUrl, '/api/v1/credits/holds', {
            method: 'POST',
            token: aliceToken,
            body: { amountMilliCredits: 1_000, spaceId: aliceSpaceId },
          });
          expect(aliceHold.status).toBe(201);
          const aliceHoldId = aliceHold.json.data.hold.holdId as string;

          // Cross-tenant IDOR checks: Bob -> Alice's space / switches / credits / proxy -> 403 RBAC_SPACE_ACCESS_DENIED
          const idorChecks = await Promise.all([
            apiJson(server.baseUrl, `/api/v1/spaces/${aliceSpaceId}/runtime/probe`, { token: bobToken }),
            apiJson(server.baseUrl, `/api/v1/spaces/${aliceSpaceId}/sessions/${aliceSesId}/ready`, {
              token: bobToken,
            }),
            apiJson(server.baseUrl, `/api/v1/spaces/${aliceSpaceId}/switches`, { token: bobToken }),
            apiJson(server.baseUrl, `/api/v1/spaces/${aliceSpaceId}/data-plane-token`, {
              method: 'POST',
              token: bobToken,
              body: { ttlSec: 60 },
            }),
            apiJson(server.baseUrl, `/api/v1/spaces/${aliceSpaceId}/sessions/${aliceSesId}/export-cold`, {
              method: 'POST',
              token: bobToken,
            }),
            apiJson(server.baseUrl, `/api/v1/credits/balance?spaceId=${aliceSpaceId}`, {
              token: bobToken,
            }),
            apiJson(server.baseUrl, `/api/v1/credits/holds/${aliceHoldId}/settle`, {
              method: 'POST',
              token: bobToken,
              body: { actualMilliCredits: 500 },
            }),
            apiJson(server.baseUrl, `/api/v1/credits/holds/${aliceHoldId}/refund`, {
              method: 'POST',
              token: bobToken,
            }),
            apiJson(server.baseUrl, `/spaces/${aliceSpaceId}/api/session/list`, { token: bobToken }),
          ]);

          for (const check of idorChecks) {
            expect(check.status).toBe(403);
            expect(check.json.error.code).toBe('RBAC_SPACE_ACCESS_DENIED');
          }

          // Non-member sending X-Wisle-Space-Id + X-Wisle-Tenant-Id to non-space routes MUST get 403 (zero oracle!)
          const oracleMe = await apiJson(server.baseUrl, '/api/v1/auth/me', {
            token: bobToken,
            headers: {
              'x-wisle-space-id': aliceSpaceId,
              'x-wisle-tenant-id': aliceTenantId,
            },
          });
          expect(oracleMe.status).toBe(403);
          expect(oracleMe.json.error.code).toBe('RBAC_SPACE_ACCESS_DENIED');

          const oracleDevices = await apiJson(server.baseUrl, '/api/v1/devices', {
            token: bobToken,
            headers: {
              'x-wisle-space-id': aliceSpaceId,
              'x-wisle-tenant-id': aliceTenantId,
            },
          });
          expect(oracleDevices.status).toBe(403);
          expect(oracleDevices.json.error.code).toBe('RBAC_SPACE_ACCESS_DENIED');

          // Legitimate team-space member passing X-Wisle-Tenant-Id = teamSpace's tenantId MUST SUCCEED!
          const teamSpace = server.ctx.services.identity.createTeamSpace(alice.json.data.user.id, {
            name: 'Alice Team',
          });
          server.ctx.services.identity.upsertSpaceMember(
            alice.json.data.user.id,
            teamSpace.id,
            bob.json.data.user.id,
            'member',
          );
          const teamProbe = await apiJson(
            server.baseUrl,
            `/api/v1/spaces/${teamSpace.id}/runtime/probe`,
            { token: bobToken, headers: { 'x-wisle-tenant-id': aliceTenantId } },
          );
          expect(teamProbe.status).toBe(200);
          const teamSwitches = await apiJson(
            server.baseUrl,
            `/api/v1/spaces/${teamSpace.id}/switches`,
            { token: bobToken, headers: { 'x-wisle-tenant-id': aliceTenantId } },
          );
          expect(teamSwitches.status).toBe(200);
          const teamBalance = await apiJson(
            server.baseUrl,
            `/api/v1/credits/balance?spaceId=${teamSpace.id}`,
            { token: bobToken, headers: { 'x-wisle-tenant-id': aliceTenantId } },
          );
          expect(teamBalance.status).toBe(200);

          // Forged X-Wisle-Tenant-Id header -> 403 RBAC_SPACE_ACCESS_DENIED
          const forgedTenantRes = await apiJson(
            server.baseUrl,
            `/api/v1/spaces/${aliceSpaceId}/runtime/probe`,
            {
              token: aliceToken,
              headers: { 'x-wisle-tenant-id': bobTenantId },
            },
          );
          expect(forgedTenantRes.status).toBe(403);
          expect(forgedTenantRes.json.error.code).toBe('RBAC_SPACE_ACCESS_DENIED');

          // Query-string JWT rejection on HTTP endpoints
          const queryHttp1 = await apiJson(
            server.baseUrl,
            `/api/v1/credits/balance?token=${encodeURIComponent(aliceToken)}`,
          );
          expect(queryHttp1.status).toBe(401);
          expect(queryHttp1.json.error.code).toBe('JWT_IN_QUERY_FORBIDDEN');
          expect(queryHttp1.json.error.details.wsCloseCode).toBe(4001);

          const queryHttp2 = await apiJson(
            server.baseUrl,
            `/spaces/${aliceSpaceId}/api/session/list?jwt=${encodeURIComponent(aliceToken)}`,
          );
          expect(queryHttp2.status).toBe(401);
          expect(queryHttp2.json.error.code).toBe('JWT_IN_QUERY_FORBIDDEN');

          // Query-string JWT rejection on ALL WebSocket endpoints -> 4001 JWT_IN_QUERY_FORBIDDEN
          const badMuxWs = new WebSocket(
            `${server.wsBaseUrl}/spaces/${aliceSpaceId}/api/remote.mux?token=${encodeURIComponent(aliceToken)}`,
            'wisle.v2',
          );
          const badMuxClose = await waitForWsClose(badMuxWs);
          expect(badMuxClose.code).toBe(4001);
          expect(badMuxClose.reason).toBe('JWT_IN_QUERY_FORBIDDEN');

          const badDevWs = new WebSocket(
            `${server.wsBaseUrl}/api/v1/devices/tunnel?access_token=${encodeURIComponent(aliceToken)}`,
          );
          const badDevClose = await waitForWsClose(badDevWs);
          expect(badDevClose.code).toBe(4001);
          expect(badDevClose.reason).toBe('JWT_IN_QUERY_FORBIDDEN');

          // Mobile gateway WS must also reject data_plane_token / auth_token / bearer in query string!
          const badMobileWs = new WebSocket(
            `${server.wsBaseUrl}/mobile/v2/ws?data_plane_token=${encodeURIComponent(aliceToken)}`,
            'wisle.v2',
          );
          const badMobileClose = await waitForWsClose(badMobileWs);
          expect(badMobileClose.code).toBe(4001);
          expect(badMobileClose.reason).toBe('JWT_IN_QUERY_FORBIDDEN');

          // Keep bobSpaceId referenced
          expect(bobSpaceId).not.toBe(aliceSpaceId);
        },
      );
    } finally {
      await upstream.close();
    }
  });

  it('mints <=300s scoped data-plane tokens with audience/space/tenant/endpoint binding, jti replay protection & WS wisle.v2 protocol', async () => {
    const upstream = await startSimpleProxyUpstream();
    try {
      await withTempCloudServer(
        {
          config: {
            serverMode: 'self-hosted',
            defaultExecutionMode: 'cloud_sandbox',
            cloudSandboxEnabled: true,
          },
          customDrivers: {
            cloud_sandbox: createStaticDriver(upstream.baseUrl),
          },
        },
        async ({ server }) => {
          const alice = await apiJson(server.baseUrl, '/api/v1/auth/register', {
            method: 'POST',
            body: { username: 'dp_alice', email: 'dp_alice@example.com', password: 'Password123!' },
          });
          const bob = await apiJson(server.baseUrl, '/api/v1/auth/register', {
            method: 'POST',
            body: { username: 'dp_bob', email: 'dp_bob@example.com', password: 'Password123!' },
          });
          const aliceToken = alice.json.data.accessToken as string;
          const aliceSpaceId = alice.json.data.defaultSpace.id as string;
          const bobSpaceId = bob.json.data.defaultSpace.id as string;
          const bobTenantId = bob.json.data.user.tenantId as string;

          await apiJson(server.baseUrl, `/api/v1/spaces/${aliceSpaceId}/runtime/start`, {
            method: 'POST',
            token: aliceToken,
            body: { mode: 'cloud_sandbox' },
          });

          // 1. TTL > 300s and unlisted audiences are strictly rejected
          const badTtl = await apiJson(
            server.baseUrl,
            `/api/v1/spaces/${aliceSpaceId}/data-plane-token`,
            {
              method: 'POST',
              token: aliceToken,
              body: { ttlSec: 301 },
            },
          );
          expect(badTtl.status).toBe(400);

          const badAudienceMint = await apiJson(
            server.baseUrl,
            `/api/v1/spaces/${aliceSpaceId}/data-plane-token`,
            {
              method: 'POST',
              token: aliceToken,
              body: { audience: 'unlisted-evil-audience', ttlSec: 60 },
            },
          );
          expect(badAudienceMint.status).toBe(400);

          // 1b. staged-read capability tokens MUST be strictly read-only (reject POST/PUT/DELETE!)
          const mintedStagedRead = await apiJson(
            server.baseUrl,
            `/api/v1/spaces/${aliceSpaceId}/data-plane-token`,
            {
              method: 'POST',
              token: aliceToken,
              body: {
                audience: 'staged-read',
                endpoint: '/api',
                ttlSec: 60,
              },
            },
          );
          expect(mintedStagedRead.status).toBe(201);
          const stagedReadDpt = mintedStagedRead.json.data.token as string;
          const stagedGet = await fetch(`${server.baseUrl}/spaces/${aliceSpaceId}/api/session/list`, {
            headers: { authorization: `Bearer ${stagedReadDpt}` },
          });
          expect(stagedGet.status).toBe(200);
          const stagedPostWrite = await apiJson(
            server.baseUrl,
            `/spaces/${aliceSpaceId}/api/session/prompt`,
            { method: 'POST', token: stagedReadDpt, body: { text: 'mutating write forbidden' } },
          );
          expect(stagedPostWrite.status).toBe(403);
          expect(stagedPostWrite.json.error.code).toBe('DATA_PLANE_TOKEN_AUDIENCE_MISMATCH');

          // 1c. Data-plane token missing mandatory `ae` (authEpoch) claim MUST be rejected!
          const noAeJwt = await new SignJWT({
            sid: 'ses_fake',
            tid: alice.json.data.user.tenantId,
            spc: aliceSpaceId,
            ep: '/api',
            su: false,
          })
            .setProtectedHeader({ alg: 'HS256', typ: 'wisle-dp+jwt' })
            .setIssuer(server.ctx.config.jwtIssuer)
            .setSubject(alice.json.data.user.id)
            .setAudience('space-proxy')
            .setJti('dpt_missing_ae')
            .setIssuedAt()
            .setExpirationTime('60s')
            .sign(new TextEncoder().encode(server.ctx.config.jwtSecret));
          const noAeRes = await apiJson(
            server.baseUrl,
            `/spaces/${aliceSpaceId}/api/session/list`,
            { token: noAeJwt },
          );
          expect(noAeRes.status).toBe(401);
          expect(noAeRes.json.error.code).toBe('AUTH_EPOCH_STALE');

          // 1d. Team-space viewer CANNOT revoke owner's jti!
          const teamSpace = server.ctx.services.identity.createTeamSpace(alice.json.data.user.id, {
            name: 'Revoke RBAC Team',
          });
          server.ctx.services.identity.upsertSpaceMember(
            alice.json.data.user.id,
            teamSpace.id,
            bob.json.data.user.id,
            'viewer',
          );
          const ownerTeamDpt = await apiJson(
            server.baseUrl,
            `/api/v1/spaces/${teamSpace.id}/data-plane-token`,
            { method: 'POST', token: aliceToken, body: { audience: 'space-proxy', ttlSec: 60 } },
          );
          expect(ownerTeamDpt.status).toBe(201);
          const viewerRevokeAttempt = await apiJson(
            server.baseUrl,
            `/api/v1/spaces/${teamSpace.id}/data-plane-token/revoke`,
            {
              method: 'POST',
              token: bob.json.data.accessToken as string,
              body: { jti: ownerTeamDpt.json.data.jti },
            },
          );
          expect(viewerRevokeAttempt.status).toBe(403);
          expect(viewerRevokeAttempt.json.error.code).toBe('RBAC_SPACE_ACCESS_DENIED');

          // 2. Mint valid HTTP space-proxy token bound to /api/session/list
          const mintedHttp = await apiJson(
            server.baseUrl,
            `/api/v1/spaces/${aliceSpaceId}/data-plane-token`,
            {
              method: 'POST',
              token: aliceToken,
              body: {
                audience: 'space-proxy',
                endpoint: '/api/session/list',
                ttlSec: 120,
              },
            },
          );
          expect(mintedHttp.status).toBe(201);
          const httpDpt = mintedHttp.json.data.token as string;
          expect(mintedHttp.json.data.ttlSec).toBe(120);

          // Accepted by space proxy on exact bound endpoint
          const okProxy = await fetch(`${server.baseUrl}/spaces/${aliceSpaceId}/api/session/list`, {
            headers: { authorization: `Bearer ${httpDpt}` },
          });
          expect(okProxy.status).toBe(200);

          // Rejected on control-plane API (strict control/data plane separation!)
          const cpReject = await apiJson(server.baseUrl, '/api/v1/credits/balance', {
            token: httpDpt,
          });
          expect(cpReject.status).toBe(403);
          expect(cpReject.json.error.code).toBe('AUTH_FORBIDDEN');

          // Rejected on wrong space -> 403 DATA_PLANE_TOKEN_SPACE_MISMATCH
          const wrongSpace = await apiJson(
            server.baseUrl,
            `/spaces/${bobSpaceId}/api/session/list`,
            { token: httpDpt },
          );
          expect(wrongSpace.status).toBe(403);
          expect(wrongSpace.json.error.code).toBe('DATA_PLANE_TOKEN_SPACE_MISMATCH');

          // Rejected on wrong tenant header -> 403 DATA_PLANE_TOKEN_TENANT_MISMATCH
          const wrongTenant = await apiJson(
            server.baseUrl,
            `/spaces/${aliceSpaceId}/api/session/list`,
            { token: httpDpt, headers: { 'x-wisle-tenant-id': bobTenantId } },
          );
          expect(wrongTenant.status).toBe(403);
          expect(wrongTenant.json.error.code).toBe('DATA_PLANE_TOKEN_TENANT_MISMATCH');

          // Rejected on wrong endpoint -> 403 DATA_PLANE_TOKEN_ENDPOINT_MISMATCH
          const wrongEndpoint = await apiJson(
            server.baseUrl,
            `/spaces/${aliceSpaceId}/api/workspace/list`,
            { token: httpDpt },
          );
          expect(wrongEndpoint.status).toBe(403);
          expect(wrongEndpoint.json.error.code).toBe('DATA_PLANE_TOKEN_ENDPOINT_MISMATCH');

          // 3. Wrong audience (space-mux token sent to HTTP proxy -> 403 DATA_PLANE_TOKEN_AUDIENCE_MISMATCH)
          const mintedMux = await apiJson(
            server.baseUrl,
            `/api/v1/spaces/${aliceSpaceId}/data-plane-token`,
            {
              method: 'POST',
              token: aliceToken,
              body: {
                audience: 'space-mux',
                endpoint: '/api/remote.mux',
                ttlSec: 60,
              },
            },
          );
          expect(mintedMux.status).toBe(201);
          const muxDpt = mintedMux.json.data.token as string;

          const wrongAudHttp = await apiJson(
            server.baseUrl,
            `/spaces/${aliceSpaceId}/api/remote.mux`,
            { token: muxDpt },
          );
          expect(wrongAudHttp.status).toBe(403);
          expect(wrongAudHttp.json.error.code).toBe('DATA_PLANE_TOKEN_AUDIENCE_MISMATCH');

          // 4. Single-use jti replay protection
          const mintedSingle = await apiJson(
            server.baseUrl,
            `/api/v1/spaces/${aliceSpaceId}/data-plane-token`,
            {
              method: 'POST',
              token: aliceToken,
              body: {
                audience: 'space-proxy',
                endpoint: '/api/session/list',
                ttlSec: 60,
                singleUse: true,
              },
            },
          );
          const singleDpt = mintedSingle.json.data.token as string;
          const firstUse = await fetch(`${server.baseUrl}/spaces/${aliceSpaceId}/api/session/list`, {
            headers: { 'x-wisle-data-plane-token': singleDpt },
          });
          expect(firstUse.status).toBe(200);

          const replayUse = await apiJson(
            server.baseUrl,
            `/spaces/${aliceSpaceId}/api/session/list`,
            { headers: { 'x-wisle-data-plane-token': singleDpt } },
          );
          expect(replayUse.status).toBe(403);
          expect(replayUse.json.error.code).toBe('DATA_PLANE_TOKEN_REPLAYED');

          // 5. WS mux accepts wisle.v2 + auth.<muxDpt> without echoing token; rejects wrong audience with 4003
          const badAudWs = new WebSocket(
            `${server.wsBaseUrl}/spaces/${aliceSpaceId}/api/remote.mux`,
            ['wisle.v2', `auth.${httpDpt}`],
          );
          const badAudWsClose = await waitForWsClose(badAudWs);
          expect(badAudWsClose.code).toBe(4003);
          expect(badAudWsClose.reason).toBe('DATA_PLANE_TOKEN_AUDIENCE_MISMATCH');

          const goodMuxWs = new WebSocket(
            `${server.wsBaseUrl}/spaces/${aliceSpaceId}/api/remote.mux`,
            ['wisle.v2', `auth.${muxDpt}`],
          );
          await waitForWsOpen(goodMuxWs);
          // Server MUST echo only 'wisle.v2', never the token!
          expect(goodMuxWs.protocol).toBe('wisle.v2');
          goodMuxWs.close();
          await waitForWsClose(goodMuxWs);
        },
      );
    } finally {
      await upstream.close();
    }
  });

  it('supports Ed25519 device public-key registration, challenge verification, replay rejection & WS tunnel auth alongside v1 compatibility', async () => {
    await withTempCloudServer({}, async ({ server }) => {
      const reg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
        method: 'POST',
        body: { username: 'ed_user', email: 'ed_user@example.com', password: 'Password123!' },
      });
      const token = reg.json.data.accessToken as string;
      const spaceId = reg.json.data.defaultSpace.id as string;

      const { publicKey, privateKey } = generateKeyPairSync('ed25519');
      const publicPem = publicKey.export({ format: 'pem', type: 'spki' }).toString();

      const devReg = await apiJson(server.baseUrl, '/api/v1/devices/register', {
        method: 'POST',
        token,
        body: {
          spaceId,
          name: 'MacBook Pro Ed25519',
          platform: 'darwin',
          arch: 'arm64',
          clientVersion: '1.0.0',
          protocolVersion: '1.0',
          ed25519PublicKey: publicPem,
        },
      });
      expect(devReg.status).toBe(201);
      const deviceId = devReg.json.data.deviceId as string;
      const deviceSecret = devReg.json.data.deviceSecret as string;
      expect(devReg.json.data.ed25519PublicKey).toContain('BEGIN PUBLIC KEY');
      expect(devReg.json.data.keyFingerprint).toMatch(/^[0-9a-f]{64}$/);
      expect(deviceSecret).toMatch(/^dsec_/);

      // 1. Issue challenge and verify valid Ed25519 signature
      const ch1 = await apiJson(server.baseUrl, `/api/v1/devices/${deviceId}/challenge`, {
        method: 'POST',
        token,
      });
      expect(ch1.status).toBe(201);
      const sig1 = cryptoSign(
        null,
        Buffer.from(ch1.json.data.messageToSign, 'utf8'),
        privateKey,
      ).toString('base64url');

      const verifyOk = await apiJson(
        server.baseUrl,
        `/api/v1/devices/${deviceId}/challenge/verify`,
        {
          method: 'POST',
          token,
          body: { challengeId: ch1.json.data.challengeId, signature: sig1 },
        },
      );
      expect(verifyOk.status).toBe(200);
      expect(verifyOk.json.data.verified).toBe(true);
      expect(verifyOk.json.data.keyFingerprint).toBe(devReg.json.data.keyFingerprint);

      // 2. Replaying the same challenge MUST fail
      const replayCh = await apiJson(
        server.baseUrl,
        `/api/v1/devices/${deviceId}/challenge/verify`,
        {
          method: 'POST',
          token,
          body: { challengeId: ch1.json.data.challengeId, signature: sig1 },
        },
      );
      expect(replayCh.status).toBe(401);
      expect(replayCh.json.error.code).toBe('DEVICE_CHALLENGE_INVALID');

      // 3. Invalid signature with wrong key MUST fail
      const ch2 = await apiJson(server.baseUrl, `/api/v1/devices/${deviceId}/challenge`, {
        method: 'POST',
        token,
      });
      const wrongKey = generateKeyPairSync('ed25519').privateKey;
      const badSig = cryptoSign(
        null,
        Buffer.from(ch2.json.data.messageToSign, 'utf8'),
        wrongKey,
      ).toString('base64url');
      const verifyBad = await apiJson(
        server.baseUrl,
        `/api/v1/devices/${deviceId}/challenge/verify`,
        {
          method: 'POST',
          token,
          body: { challengeId: ch2.json.data.challengeId, signature: badSig },
        },
      );
      expect(verifyBad.status).toBe(401);
      expect(verifyBad.json.error.code).toBe('DEVICE_CHALLENGE_INVALID');

      // 4. Authenticate device tunnel WebSocket using Ed25519 challenge signature!
      const sig2 = cryptoSign(
        null,
        Buffer.from(ch2.json.data.messageToSign, 'utf8'),
        privateKey,
      ).toString('base64url');
      const ws = new WebSocket(`${server.wsBaseUrl}/api/v1/devices/tunnel`);
      await waitForWsOpen(ws);
      ws.send(
        JSON.stringify({
          type: 'device.hello',
          deviceId,
          challengeId: ch2.json.data.challengeId,
          signature: sig2,
          clientVersion: '1.0.0',
          protocolVersion: '1.0',
        }),
      );
      const helloAck = await nextWsJson(ws, (m) => m.type === 'device.hello_ack');
      expect(helloAck.deviceId).toBe(deviceId);
      ws.close();
      await waitForWsClose(ws);
    });
  });
});
