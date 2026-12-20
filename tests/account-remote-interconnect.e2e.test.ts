import { generateKeyPairSync, randomUUID } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import WebSocket from 'ws';
import { billingAccounts } from '../src/db/schema.js';
import { apiJson, withTempCloudServer } from './helpers.js';

function makeRsaPublicModulus(): string {
  const { publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const jwk = publicKey.export({ format: 'jwk' }) as { n?: string };
  if (!jwk.n || !/^[A-Za-z0-9_-]{342}$/.test(jwk.n)) {
    throw new Error('Unexpected RSA JWK modulus');
  }
  return jwk.n;
}

function connectDeviceTunnel(
  baseUrl: string,
  creds: { deviceId: string; deviceSecret: string },
  onRpcRequest?: (
    req: Record<string, unknown>,
    ws: WebSocket,
  ) => void | Promise<void>,
): Promise<{
  ws: WebSocket;
  receivedFrames: Array<Record<string, unknown>>;
  send: (frame: Record<string, unknown>) => void;
  waitForFrame: (
    predicate: (frame: Record<string, unknown>) => boolean,
    timeoutMs?: number,
  ) => Promise<Record<string, unknown>>;
}> {
  return new Promise((resolve, reject) => {
    const wsUrl = baseUrl.replace(/^http/, 'ws') + '/api/v1/devices/tunnel';
    const ws = new WebSocket(wsUrl);
    const receivedFrames: Array<Record<string, unknown>> = [];
    const waiters: Array<{
      predicate: (frame: Record<string, unknown>) => boolean;
      resolve: (frame: Record<string, unknown>) => void;
      reject: (err: Error) => void;
      timer: ReturnType<typeof setTimeout>;
    }> = [];

    const send = (frame: Record<string, unknown>) => {
      ws.send(JSON.stringify(frame));
    };

    const waitForFrame = (
      predicate: (frame: Record<string, unknown>) => boolean,
      timeoutMs = 3000,
    ) => {
      const existing = receivedFrames.find(predicate);
      if (existing) return Promise.resolve(existing);
      return new Promise<Record<string, unknown>>((res, rej) => {
        const timer = setTimeout(() => {
          rej(new Error('Timed out waiting for tunnel frame'));
        }, timeoutMs);
        waiters.push({ predicate, resolve: res, reject: rej, timer });
      });
    };

    ws.on('open', () => {
      send({
        type: 'device.hello',
        deviceId: creds.deviceId,
        deviceSecret: creds.deviceSecret,
        clientVersion: '0.3.19',
        protocolVersion: '1.0',
        trustMode: 'enforce',
        sealIntact: true,
      });
    });

    ws.on('message', (raw) => {
      const parsed = JSON.parse(raw.toString('utf8')) as Record<string, unknown>;
      receivedFrames.push(parsed);
      for (let i = waiters.length - 1; i >= 0; i -= 1) {
        const waiter = waiters[i]!;
        if (waiter.predicate(parsed)) {
          clearTimeout(waiter.timer);
          waiters.splice(i, 1);
          waiter.resolve(parsed);
        }
      }
      if (parsed.type === 'device.hello_ack') {
        resolve({ ws, receivedFrames, send, waitForFrame });
      } else if (parsed.type === 'rpc.request' && onRpcRequest) {
        void onRpcRequest(parsed, ws);
      }
    });

    ws.on('error', reject);
  });
}

describe('Free Official Mode (Billing Off + Cloud Sandbox Paused) & Account Remote Interconnection E2E', () => {
  it('defaults official mode to free (billing=false, cloudSandbox=false) while keeping self-hosted cloud enabled', async () => {
    await withTempCloudServer(
      { config: { serverMode: 'official', authMethods: ['password', 'pkce'] } },
      async ({ server }) => {
        const info = await apiJson(server.baseUrl, '/api/v1/server-info');
        expect(info.status).toBe(200);
        expect(info.json.data.serverMode).toBe('official');
        expect(info.json.data.capabilities).toMatchObject({
          billing: false,
          cloudSandbox: false,
          accountRemote: true,
          crossAccountRemote: true,
          credentialsVault: true,
          deviceTunnel: true,
          mobileGateway: true,
        });

        const reg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
          method: 'POST',
          body: { username: 'alice', email: 'alice@example.com', password: 'Password123!' },
        });
        expect(reg.status).toBe(201);
        const token = reg.json.data.accessToken as string;
        const spaceId = reg.json.data.defaultSpace.id as string;
        expect(reg.json.data.defaultSpace.sandboxConfigAllowed).toBe(false);

        // Billing endpoints disabled cleanly with BILLING_DISABLED
        const plans = await apiJson(server.baseUrl, '/api/v1/billing/plans');
        expect(plans.status).toBe(404);
        expect(plans.json.error.code).toBe('BILLING_DISABLED');

        const acct = await apiJson(server.baseUrl, '/api/v1/billing/account', { token });
        expect(acct.status).toBe(404);
        expect(acct.json.error.code).toBe('BILLING_DISABLED');

        // Wallet mutation cannot be accessed by regular users
        const topup = await apiJson(server.baseUrl, '/api/v1/billing/topup', {
          method: 'POST',
          token,
          body: { amountCents: 1000, idempotencyKey: 'nope' },
        });
        expect(topup.status).toBe(404);
        expect(topup.json.error.code).toBe('BILLING_DISABLED');

        // Cloud sandbox start, wake, sandbox-config, and switch to cloud-sandbox fail fast with CLOUD_SANDBOX_DISABLED
        const startRes = await apiJson(server.baseUrl, `/api/v1/spaces/${spaceId}/runtime/start`, {
          method: 'POST',
          token,
          body: { mode: 'cloud_sandbox' },
        });
        expect(startRes.status).toBe(503);
        expect(startRes.json.error.code).toBe('CLOUD_SANDBOX_DISABLED');

        const wakeRes = await apiJson(server.baseUrl, `/api/v1/spaces/${spaceId}/runtime/wake`, {
          method: 'POST',
          token,
        });
        expect(wakeRes.status).toBe(503);
        expect(wakeRes.json.error.code).toBe('CLOUD_SANDBOX_DISABLED');
        // No billing_accounts row created as a side effect when billingEnabled=false
        expect(server.ctx.dbHandle.dialect).toBe('sqlite');
        if (server.ctx.dbHandle.dialect === 'sqlite') {
          expect(server.ctx.dbHandle.db.select().from(billingAccounts).all()).toHaveLength(0);
        }

        const cfgRes = await apiJson(server.baseUrl, `/api/v1/spaces/${spaceId}/sandbox-config`, {
          method: 'PATCH',
          token,
          body: { machineSize: 'm_2c4g' },
        });
        expect(cfgRes.status).toBe(503);
        expect(cfgRes.json.error.code).toBe('CLOUD_SANDBOX_DISABLED');

        const swRes = await apiJson(server.baseUrl, `/api/v1/spaces/${spaceId}/switches`, {
          method: 'POST',
          token,
          body: {
            operationId: 'op_paused_cloud',
            resourceKind: 'session',
            resourceId: 'ses_1',
            sourceHost: { kind: 'local', instanceId: 'dev_1' },
            targetHost: { kind: 'cloud-sandbox', instanceId: 'cloud_1' },
          },
        });
        expect(swRes.status).toBe(503);
        expect(swRes.json.error.code).toBe('CLOUD_SANDBOX_DISABLED');

        // Encrypted credentials vault remains unrestricted (>10 credentials allowed without paid plan!)
        for (let i = 0; i < 12; i += 1) {
          const credRes = await apiJson(server.baseUrl, '/api/v1/credentials', {
            method: 'POST',
            token,
            body: {
              scope: 'personal',
              provider: `provider_${i}`,
              label: `Key ${i}`,
              authKind: 'api_key',
              secret: { apiKey: `sk-test-${i}` },
            },
          });
          expect(credRes.status).toBe(201);
        }
      },
    );

    // Self-hosted defaults: billing=false, cloudSandbox=true
    await withTempCloudServer({ config: { serverMode: 'self-hosted' } }, async ({ server }) => {
      const info = await apiJson(server.baseUrl, '/api/v1/server-info');
      expect(info.status).toBe(200);
      expect(info.json.data.capabilities).toMatchObject({
        billing: false,
        cloudSandbox: true,
        accountRemote: true,
        crossAccountRemote: true,
      });
    });
  });

  it('supports same-account and cross-account remote interconnection, atomic invites, lease isolation, and instant revocation', async () => {
    await withTempCloudServer(
      { config: { serverMode: 'official', authMethods: ['password', 'pkce'] } },
      async ({ server }) => {
        const regA = await apiJson(server.baseUrl, '/api/v1/auth/register', {
          method: 'POST',
          body: {
            username: 'host_alice',
            email: 'host_alice@example.com',
            password: 'Password123!',
            displayName: 'Alice Host',
          },
        });
        const regB = await apiJson(server.baseUrl, '/api/v1/auth/register', {
          method: 'POST',
          body: {
            username: 'peer_bob',
            email: 'peer_bob@example.com',
            password: 'Password123!',
            displayName: 'Bob Peer',
          },
        });
        const regC = await apiJson(server.baseUrl, '/api/v1/auth/register', {
          method: 'POST',
          body: {
            username: 'outsider_charlie',
            email: 'charlie@example.com',
            password: 'Password123!',
            displayName: 'Charlie',
          },
        });

        const tokenA = regA.json.data.accessToken as string;
        const userA = regA.json.data.user.id as string;
        const tokenB = regB.json.data.accessToken as string;
        const userB = regB.json.data.user.id as string;
        const tokenC = regC.json.data.accessToken as string;

        // Register Alice's workstation and connect outbound WSS tunnel
        const devReg = await apiJson(server.baseUrl, '/api/v1/devices/register', {
          method: 'POST',
          token: tokenA,
          body: {
            name: 'Alice Studio Mac',
            platform: 'darwin',
            arch: 'arm64',
            clientVersion: '0.3.19',
            protocolVersion: '1.0',
          },
        });
        expect(devReg.status).toBe(201);
        const deviceId = (devReg.json.data.deviceId ?? devReg.json.data.device?.id) as string;
        const deviceSecret = devReg.json.data.deviceSecret as string;

        const seenRpcRequests: Array<Record<string, unknown>> = [];
        const tunnel = await connectDeviceTunnel(
          server.baseUrl,
          { deviceId, deviceSecret },
          (req, ws) => {
            seenRpcRequests.push(req);
            const params = req.params as Record<string, unknown>;
            if (params.action === 'open') {
              ws.send(
                JSON.stringify({
                  type: 'rpc.response',
                  rpcId: req.rpcId,
                  ok: true,
                  result: {
                    deviceId: `account_${params.leaseId}`,
                    serverId: 'srv_daemon_1',
                    daemonPublicKeyB64: 'pk_b64',
                    relayEndpoint: 'relay.wisle.net:443',
                    useTls: true,
                    wrapped: 'wrapped_cipher_b64',
                  },
                }),
              );
            } else if (params.action === 'renew') {
              ws.send(
                JSON.stringify({
                  type: 'rpc.response',
                  rpcId: req.rpcId,
                  ok: true,
                  result: { renewed: true },
                }),
              );
            } else if (params.action === 'close') {
              ws.send(
                JSON.stringify({
                  type: 'rpc.response',
                  rpcId: req.rpcId,
                  ok: true,
                  result: { closed: true },
                }),
              );
            }
          },
        );

        try {
          // Before publishing, device is online=true, available=false
          const beforeList = await apiJson(server.baseUrl, '/api/v1/devices/account-remote', {
            token: tokenA,
          });
          expect(beforeList.status).toBe(200);
          expect(beforeList.json.data.items).toHaveLength(1);
          expect(beforeList.json.data.items[0]).toMatchObject({
            deviceId,
            name: 'Alice Studio Mac',
            platform: 'darwin',
            online: true,
            available: false,
            ownership: 'own',
          });

          // Publish remote availability from host desktop
          tunnel.send({ type: 'device.account_remote', enabled: true });
          await new Promise((r) => setTimeout(r, 30));

          const afterListA = await apiJson(server.baseUrl, '/api/v1/devices/account-remote', {
            token: tokenA,
          });
          expect(afterListA.json.data.items[0].available).toBe(true);

          // Same-account open/renew/close works
          const ownLeaseId = randomUUID();
          const pubKey = makeRsaPublicModulus();
          const ownOpen = await apiJson(
            server.baseUrl,
            `/api/v1/devices/${deviceId}/account-remote`,
            {
              method: 'POST',
              token: tokenA,
              body: { action: 'open', leaseId: ownLeaseId, publicKey: pubKey },
            },
          );
          expect(ownOpen.status).toBe(200);
          expect(ownOpen.json.data.deviceId).toBe(`account_${ownLeaseId}`);
          expect(seenRpcRequests[0]).toMatchObject({
            method: 'account.remote',
            permissionTier: 'computer-use',
            actorUserId: userA,
            executionOwnerId: userA,
            params: {
              action: 'open',
              leaseId: ownLeaseId,
              accessKind: 'own',
              grantId: null,
            },
          });

          // Bob cannot see or connect to Alice's device before invitation
          const beforeListB = await apiJson(server.baseUrl, '/api/v1/devices/account-remote', {
            token: tokenB,
          });
          expect(beforeListB.json.data.items).toEqual([]);

          const unauthB = await apiJson(
            server.baseUrl,
            `/api/v1/devices/${deviceId}/account-remote`,
            {
              method: 'POST',
              token: tokenB,
              body: { action: 'open', leaseId: randomUUID(), publicKey: pubKey },
            },
          );
          expect(unauthB.status).toBe(403);
          expect(unauthB.json.error.code).toBe('DEVICE_TRUST_DENIED');

          // Alice creates a single-use invitation targeted at peer_bob
          const invRes = await apiJson(
            server.baseUrl,
            '/api/v1/devices/account-remote/invitations',
            {
              method: 'POST',
              token: tokenA,
              body: {
                deviceId,
                targetIdentifier: 'peer_bob',
                note: 'Pair debugging session',
                expiresInHours: 12,
                grantExpiresInDays: 7,
              },
            },
          );
          expect(invRes.status).toBe(201);
          const inviteCode = invRes.json.data.code as string;
          expect(inviteCode.startsWith('wri_')).toBe(true);

          // Alice cannot accept her own invite
          const selfAccept = await apiJson(
            server.baseUrl,
            '/api/v1/devices/account-remote/invitations/accept',
            { method: 'POST', token: tokenA, body: { code: inviteCode } },
          );
          expect(selfAccept.status).toBe(409);

          // Charlie is rejected because targetIdentifier is peer_bob
          const wrongUserAccept = await apiJson(
            server.baseUrl,
            '/api/v1/devices/account-remote/invitations/accept',
            { method: 'POST', token: tokenC, body: { code: inviteCode } },
          );
          expect(wrongUserAccept.status).toBe(403);

          // Bob accepts the invite
          const bobAccept = await apiJson(
            server.baseUrl,
            '/api/v1/devices/account-remote/invitations/accept',
            { method: 'POST', token: tokenB, body: { code: inviteCode } },
          );
          expect(bobAccept.status).toBe(201);
          const grantId = bobAccept.json.data.grant.id as string;
          expect(bobAccept.json.data.grant).toMatchObject({
            ownerUserId: userA,
            granteeUserId: userB,
            deviceId,
          });

          // Single-use: second accept fails
          const replayAccept = await apiJson(
            server.baseUrl,
            '/api/v1/devices/account-remote/invitations/accept',
            { method: 'POST', token: tokenB, body: { code: inviteCode } },
          );
          expect(replayAccept.status).toBe(404);

          // Bob now sees Alice's computer as shared and available
          const afterListB = await apiJson(server.baseUrl, '/api/v1/devices/account-remote', {
            token: tokenB,
          });
          expect(afterListB.json.data.items).toHaveLength(1);
          expect(afterListB.json.data.items[0]).toMatchObject({
            deviceId,
            ownership: 'shared',
            ownerUserId: userA,
            ownerName: 'Alice Host',
            ownerUsername: 'host_alice',
            grantId,
            online: true,
            available: true,
          });

          // Bob opens a cross-account remote lease -> server injects authoritative cross-account identity
          const bobLeaseId = randomUUID();
          const bobOpen = await apiJson(
            server.baseUrl,
            `/api/v1/devices/${deviceId}/account-remote`,
            {
              method: 'POST',
              token: tokenB,
              body: { action: 'open', leaseId: bobLeaseId, publicKey: pubKey },
            },
          );
          expect(bobOpen.status).toBe(200);
          expect(seenRpcRequests[1]).toMatchObject({
            method: 'account.remote',
            permissionTier: 'computer-use',
            actorUserId: userB,
            executionOwnerId: userA,
            params: {
              action: 'open',
              leaseId: bobLeaseId,
              accessKind: 'grant',
              grantId,
              actorDisplayName: 'Bob Peer',
              actorUsername: 'peer_bob',
            },
          });

          // Alice cannot renew Bob's leaseId (lease ownership isolation)
          const hijackedRenew = await apiJson(
            server.baseUrl,
            `/api/v1/devices/${deviceId}/account-remote`,
            {
              method: 'POST',
              token: tokenA,
              body: { action: 'renew', leaseId: bobLeaseId },
            },
          );
          expect(hijackedRenew.status).toBe(403);
          expect(hijackedRenew.json.error.code).toBe('DEVICE_TRUST_DENIED');

          // Bob renews his own lease
          const bobRenew = await apiJson(
            server.baseUrl,
            `/api/v1/devices/${deviceId}/account-remote`,
            {
              method: 'POST',
              token: tokenB,
              body: { action: 'renew', leaseId: bobLeaseId },
            },
          );
          expect(bobRenew.status).toBe(200);
          expect(bobRenew.json.data.renewed).toBe(true);

          // Alice revokes Bob's grant -> host tunnel immediately receives device.account_remote_revoked with leaseIds
          const revokeFramePromise = tunnel.waitForFrame(
            (f) => f.type === 'device.account_remote_revoked',
          );
          const revokeRes = await apiJson(
            server.baseUrl,
            `/api/v1/devices/account-remote/grants/${grantId}`,
            { method: 'DELETE', token: tokenA },
          );
          expect(revokeRes.status).toBe(200);
          expect(revokeRes.json.data).toMatchObject({
            revoked: true,
            id: grantId,
            notifiedDevices: 1,
            closedLeases: 1,
          });

          const revokeFrame = await revokeFramePromise;
          expect(revokeFrame).toMatchObject({
            type: 'device.account_remote_revoked',
            grantId,
            granteeUserId: userB,
            leaseIds: [bobLeaseId],
          });

          // Bob can no longer renew or list Alice's computer
          const postRevokeRenew = await apiJson(
            server.baseUrl,
            `/api/v1/devices/${deviceId}/account-remote`,
            {
              method: 'POST',
              token: tokenB,
              body: { action: 'renew', leaseId: bobLeaseId },
            },
          );
          expect(postRevokeRenew.status).toBe(403);

          const postRevokeListB = await apiJson(server.baseUrl, '/api/v1/devices/account-remote', {
            token: tokenB,
          });
          expect(postRevokeListB.json.data.items).toEqual([]);

          // Direct /api/v1/devices/:id/rpc with method="account.remote" MUST be rejected (no spoofing/bypass)
          const beforeRpcCount = seenRpcRequests.length;
          const directRpcRes = await apiJson(server.baseUrl, `/api/v1/devices/${deviceId}/rpc`, {
            method: 'POST',
            token: tokenA,
            body: {
              method: 'account.remote',
              params: {
                action: 'open',
                leaseId: randomUUID(),
                publicKey: makeRsaPublicModulus(),
                accessKind: 'grant',
                grantId: 'forged_grant',
              },
            },
          });
          expect(directRpcRes.status).toBe(403);
          expect(directRpcRes.json.error.code).toBe('DEVICE_TRUST_DENIED');
          expect(seenRpcRequests.length).toBe(beforeRpcCount);
        } finally {
          tunnel.ws.close();
        }
      },
    );
  });

  it('forbids @ or whitespace in usernames, enforces strict email/username invite targets, and keeps official billing admin mutations working when billingEnabled=true', async () => {
    await withTempCloudServer(
      {
        config: {
          serverMode: 'official',
          billingEnabled: true,
          subscriptionEnforce: false,
          adminApiToken: 'official-admin-token-1234',
          authMethods: ['password', 'pkce'],
        },
      },
      async ({ server }) => {
        // Reject usernames containing @ or whitespace
        const badAt = await apiJson(server.baseUrl, '/api/v1/auth/register', {
          method: 'POST',
          body: { username: 'victim@example.com', email: 'attacker@example.com', password: 'Password123!' },
        });
        expect(badAt.status).toBe(400);
        expect(badAt.json.error.code).toBe('VALIDATION_ERROR');

        const badSpace = await apiJson(server.baseUrl, '/api/v1/auth/register', {
          method: 'POST',
          body: { username: 'bad user', email: 'attacker2@example.com', password: 'Password123!' },
        });
        expect(badSpace.status).toBe(400);
        expect(badSpace.json.error.code).toBe('VALIDATION_ERROR');

        const regAlice = await apiJson(server.baseUrl, '/api/v1/auth/register', {
          method: 'POST',
          body: { username: 'target_alice', email: 'alice_strict@example.com', password: 'Password123!' },
        });
        const regBob = await apiJson(server.baseUrl, '/api/v1/auth/register', {
          method: 'POST',
          body: { username: 'target_bob', email: 'bob_strict@example.com', password: 'Password123!' },
        });
        expect(regAlice.status).toBe(201);
        expect(regBob.status).toBe(201);

        const aliceToken = regAlice.json.data.accessToken as string;
        const aliceId = regAlice.json.data.user.id as string;
        const bobToken = regBob.json.data.accessToken as string;

        // Email-targeted invite matches Bob's email cleanly
        const invEmail = await apiJson(server.baseUrl, '/api/v1/devices/account-remote/invitations', {
          method: 'POST',
          token: aliceToken,
          body: { targetIdentifier: 'bob_strict@example.com' },
        });
        expect(invEmail.status).toBe(201);
        const acceptEmail = await apiJson(
          server.baseUrl,
          '/api/v1/devices/account-remote/invitations/accept',
          {
            method: 'POST',
            token: bobToken,
            body: { code: invEmail.json.data.code },
          },
        );
        expect(acceptEmail.status).toBe(201);

        // Official mode + billingEnabled=true + subscriptionEnforce=false: user token blocked (403) while admin wallet mutations succeed (200, no 500)
        const userTopupBlocked = await apiJson(server.baseUrl, '/api/v1/billing/topup', {
          method: 'POST',
          token: aliceToken,
          body: { amountCents: 500, idempotencyKey: 'usr_top_official_blocked' },
        });
        expect(userTopupBlocked.status).toBe(403);
        const adminHeaders = { 'x-wisle-admin-token': 'official-admin-token-1234' };
        const topupRes = await apiJson(server.baseUrl, '/api/v1/billing/topup', {
          method: 'POST',
          headers: adminHeaders,
          body: { ownerUserId: aliceId, amountCents: 500, idempotencyKey: 'adm_top_official_1' },
        });
        expect(topupRes.status).toBe(200);
        expect(topupRes.json.data.balanceCents).toBe(500);

        const usageRes = await apiJson(server.baseUrl, '/api/v1/billing/usage', {
          method: 'POST',
          headers: adminHeaders,
          body: { ownerUserId: aliceId, costCents: 100, idempotencyKey: 'adm_usg_official_1' },
        });
        expect(usageRes.status).toBe(200);
        expect(usageRes.json.data.balanceCents).toBe(400);

        const quotaRes = await apiJson(server.baseUrl, '/api/v1/billing/quota', {
          method: 'POST',
          headers: adminHeaders,
          body: { ownerUserId: aliceId, quotaLimitCents: 2000, status: 'active' },
        });
        expect(quotaRes.status).toBe(200);
        expect(quotaRes.json.data.quotaLimitCents).toBe(2000);
      },
    );
  });
});
