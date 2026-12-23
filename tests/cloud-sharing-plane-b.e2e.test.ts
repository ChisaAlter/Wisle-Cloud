import { createHash } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import WebSocket from 'ws';
import { signAccessJwt } from '../src/modules/auth/crypto.js';
import { apiJson, nextWsJson, waitForWsOpen, withTempCloudServer } from './helpers.js';

function sha256Hex(buf: Buffer | string): string {
  return createHash('sha256').update(buf).digest('hex');
}

describe('Cloud Sharing Plane B: Account Profile Sync, Space Drive, E2EE Vault & KMS Credential Unseal E2E', () => {
  it('supports all 6 account-profile domains, ETag/If-Match CAS, null tombstones, 413 >1MiB, and Team Space 403 fail-closed', async () => {
    await withTempCloudServer({}, async ({ server }) => {
      const reg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
        method: 'POST',
        body: { username: 'planeb1', email: 'planeb1@example.com', password: 'password123' },
      });
      const token = reg.json.data.accessToken as string;
      const hubSpaceId = reg.json.data.accountHubSpaceId as string;

      const teamRes = await apiJson(server.baseUrl, '/api/v1/spaces', {
        method: 'POST',
        token,
        body: { name: 'Team B1' },
      });
      const teamSpaceId = teamRes.json.data.id as string;

      // Team Space rejected fail-closed with 403
      const teamGet = await apiJson(
        server.baseUrl,
        `/api/v1/spaces/${teamSpaceId}/account-profile/settings`,
        { token },
      );
      expect(teamGet.status).toBe(403);
      expect(teamGet.json.error.code).toBe('FORBIDDEN');

      // Uninitialized domain -> 404
      const initGet = await apiJson(
        server.baseUrl,
        `/api/v1/spaces/${hubSpaceId}/account-profile/settings`,
        { token },
      );
      expect(initGet.status).toBe(404);

      // All 6 standard domains round-trip with null tombstones preserved
      const domains = ['settings', 'keybindings', 'skills', 'plugins', 'mcp', 'routing'] as const;
      let settingsEtag = '';
      for (const domain of domains) {
        const payload = {
          domain,
          active: true,
          removedKey: null,
          nested: { deletedEntry: null, value: 42 },
        };
        const putRes = await fetch(
          `${server.baseUrl}/api/v1/spaces/${hubSpaceId}/account-profile/${domain}`,
          {
            method: 'PUT',
            headers: {
              authorization: `Bearer ${token}`,
              'content-type': 'application/json',
            },
            body: JSON.stringify(payload),
          },
        );
        expect(putRes.status).toBe(200);
        const etag = putRes.headers.get('etag');
        expect(etag).toBeTruthy();
        const putJson = (await putRes.json()) as any;
        expect(putJson.data.payload.removedKey).toBeNull();
        expect(putJson.data.payload.nested.deletedEntry).toBeNull();
        if (domain === 'settings') settingsEtag = etag!;

        const getRes = await apiJson(
          server.baseUrl,
          `/api/v1/spaces/${hubSpaceId}/account-profile/${domain}`,
          { token },
        );
        expect(getRes.status).toBe(200);
        expect(getRes.json.data.etag).toBe(etag);
        expect(getRes.json.data.payload.removedKey).toBeNull();
      }

      // Stale If-Match -> 412 ETAG_CONFLICT with currentEtag
      const stalePut = await fetch(
        `${server.baseUrl}/api/v1/spaces/${hubSpaceId}/account-profile/settings`,
        {
          method: 'PUT',
          headers: {
            authorization: `Bearer ${token}`,
            'content-type': 'application/json',
            'if-match': '"stale-etag"',
          },
          body: JSON.stringify({ theme: 'dark' }),
        },
      );
      expect(stalePut.status).toBe(412);
      expect(stalePut.headers.get('etag')).toBe(settingsEtag);
      const staleJson = (await stalePut.json()) as any;
      expect(staleJson.currentEtag).toBe(settingsEtag);
      expect(staleJson.error.code).toBe('ETAG_CONFLICT');

      // Matching If-Match succeeds and bumps version
      const casOk = await fetch(
        `${server.baseUrl}/api/v1/spaces/${hubSpaceId}/account-profile/settings`,
        {
          method: 'PUT',
          headers: {
            authorization: `Bearer ${token}`,
            'content-type': 'application/json',
            'if-match': settingsEtag,
          },
          body: JSON.stringify({ theme: 'dark', obsoleteFlag: null }),
        },
      );
      expect(casOk.status).toBe(200);
      const casJson = (await casOk.json()) as any;
      expect(casJson.data.version).toBe(2);
      expect(casJson.data.payload.obsoleteFlag).toBeNull();

      // > 1 MiB payload -> 413 FILE_TOO_LARGE
      const hugePayload = JSON.stringify({ blob: 'x'.repeat(1024 * 1024 + 512) });
      const tooBig = await fetch(
        `${server.baseUrl}/api/v1/spaces/${hubSpaceId}/account-profile/settings`,
        {
          method: 'PUT',
          headers: {
            authorization: `Bearer ${token}`,
            'content-type': 'application/json',
          },
          body: hugePayload,
        },
      );
      expect(tooBig.status).toBe(413);
      const tooBigJson = (await tooBig.json()) as any;
      expect(tooBigJson.error.code).toBe('FILE_TOO_LARGE');
    });
  });

  it('supports Space Drive manifest, single-shot & chunked Content-Range uploads, 206 Range downloads, If-Match 412, traversal 400, checksum 400, and E2EE Vault CAS', async () => {
    await withTempCloudServer({}, async ({ server }) => {
      const reg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
        method: 'POST',
        body: { username: 'planeb2', email: 'planeb2@example.com', password: 'password123' },
      });
      const token = reg.json.data.accessToken as string;
      const hubSpaceId = reg.json.data.accountHubSpaceId as string;

      // 1. Single-shot artifact upload
      const singleBuf = Buffer.from('hello-space-drive-single-shot', 'utf8');
      const singleSha = sha256Hex(singleBuf);
      const putSingle = await fetch(
        `${server.baseUrl}/api/v1/spaces/${hubSpaceId}/drive/artifacts/skills/demo/SKILL.md`,
        {
          method: 'PUT',
          headers: {
            authorization: `Bearer ${token}`,
            'content-type': 'text/markdown',
            'x-content-sha256': singleSha,
          },
          body: singleBuf,
        },
      );
      expect(putSingle.status).toBe(201);
      const singleEtag = putSingle.headers.get('etag')!;
      expect(singleEtag).toBeTruthy();

      // 2. Chunked Content-Range upload (2 chunks)
      const chunk1 = Buffer.from('0123456789abcdef', 'utf8'); // 16 bytes
      const chunk2 = Buffer.from('FEDCBA9876543210', 'utf8'); // 16 bytes
      const fullBuf = Buffer.concat([chunk1, chunk2]);
      const fullSha = sha256Hex(fullBuf);

      const putC1 = await fetch(
        `${server.baseUrl}/api/v1/spaces/${hubSpaceId}/drive/artifacts/plugins/pack.bin`,
        {
          method: 'PUT',
          headers: {
            authorization: `Bearer ${token}`,
            'content-type': 'application/octet-stream',
            'content-range': `bytes 0-15/${fullBuf.length}`,
            'x-chunk-sha256': sha256Hex(chunk1),
            'x-content-sha256': fullSha,
          },
          body: chunk1,
        },
      );
      expect(putC1.status).toBe(200);
      const c1Json = (await putC1.json()) as any;
      expect(c1Json.data.partial).toBe(true);

      const putC2 = await fetch(
        `${server.baseUrl}/api/v1/spaces/${hubSpaceId}/drive/artifacts/plugins/pack.bin`,
        {
          method: 'PUT',
          headers: {
            authorization: `Bearer ${token}`,
            'content-type': 'application/octet-stream',
            'content-range': `bytes 16-31/${fullBuf.length}`,
            'x-chunk-sha256': sha256Hex(chunk2),
            'x-content-sha256': fullSha,
          },
          body: chunk2,
        },
      );
      expect(putC2.status).toBe(201);
      const packEtag = putC2.headers.get('etag')!;
      expect(putC2.headers.get('x-content-sha256')).toBe(fullSha);

      // 3. Manifest with ?prefix=
      const manifestSkills = await apiJson(
        server.baseUrl,
        `/api/v1/spaces/${hubSpaceId}/drive/manifest?prefix=skills/`,
        { token },
      );
      expect(manifestSkills.status).toBe(200);
      expect(manifestSkills.json.data.entries.map((i: any) => i.path)).toEqual([
        'skills/demo/SKILL.md',
      ]);
      expect(manifestSkills.json.data.manifestSha256).toMatch(/^[0-9a-f]{64}$/);

      // 4. Range GET -> 206 Partial Content
      const rangeRes = await fetch(
        `${server.baseUrl}/api/v1/spaces/${hubSpaceId}/drive/artifacts/plugins/pack.bin`,
        {
          method: 'GET',
          headers: {
            authorization: `Bearer ${token}`,
            range: 'bytes=4-11',
          },
        },
      );
      expect(rangeRes.status).toBe(206);
      expect(rangeRes.headers.get('content-range')).toBe(`bytes 4-11/${fullBuf.length}`);
      expect(rangeRes.headers.get('accept-ranges')).toBe('bytes');
      expect(Buffer.from(await rangeRes.arrayBuffer()).toString('utf8')).toBe('456789ab');

      // 5. If-Match conflict -> 412 DRIVE_ETAG_CONFLICT
      const staleDrivePut = await fetch(
        `${server.baseUrl}/api/v1/spaces/${hubSpaceId}/drive/artifacts/plugins/pack.bin`,
        {
          method: 'PUT',
          headers: {
            authorization: `Bearer ${token}`,
            'if-match': '"wrong-drive-etag"',
          },
          body: Buffer.from('overwrite', 'utf8'),
        },
      );
      expect(staleDrivePut.status).toBe(412);
      const staleDriveJson = (await staleDrivePut.json()) as any;
      expect(staleDriveJson.error.code).toBe('DRIVE_ETAG_CONFLICT');
      expect(staleDriveJson.currentEtag).toBe(packEtag);

      // 6. Path traversal -> 400
      const traversalRes = await fetch(
        `${server.baseUrl}/api/v1/spaces/${hubSpaceId}/drive/artifacts/skills/..%2F..%2Fetc/passwd`,
        {
          method: 'GET',
          headers: { authorization: `Bearer ${token}` },
        },
      );
      expect(traversalRes.status).toBe(400);

      // 7. Checksum mismatch -> 400 DRIVE_CHECKSUM_MISMATCH
      const badChecksumRes = await fetch(
        `${server.baseUrl}/api/v1/spaces/${hubSpaceId}/drive/artifacts/skills/bad.txt`,
        {
          method: 'PUT',
          headers: {
            authorization: `Bearer ${token}`,
            'x-content-sha256': '0'.repeat(64),
          },
          body: Buffer.from('actual-bytes', 'utf8'),
        },
      );
      expect(badChecksumRes.status).toBe(400);
      const badChecksumJson = (await badChecksumRes.json()) as any;
      expect(badChecksumJson.error.code).toBe('DRIVE_CHECKSUM_MISMATCH');

      // 8. Mode B Zero-Knowledge E2EE Vault: validation, PUT/GET, 412 CAS
      const badVault = await apiJson(
        server.baseUrl,
        `/api/v1/spaces/${hubSpaceId}/e2ee-vault`,
        {
          method: 'PUT',
          token,
          body: { version: 2, cipher: 'plain' },
        },
      );
      expect(badVault.status).toBe(400);

      const validEnvelope = {
        version: 1,
        kdf: {
          algorithm: 'argon2id',
          saltB64: Buffer.from('1234567890abcdef').toString('base64'),
          memoryKiB: 65536,
          iterations: 3,
          parallelism: 1,
        },
        cipher: 'aes-256-gcm',
        ivB64: Buffer.from('123456789012').toString('base64'),
        ciphertextB64: Buffer.from('opaque-ciphertext-payload').toString('base64'),
        tagB64: Buffer.from('1234567890abcdef').toString('base64'),
        aad: `wisle-vault:v1:${hubSpaceId}`,
      };
      const putVault1 = await fetch(
        `${server.baseUrl}/api/v1/spaces/${hubSpaceId}/e2ee-vault`,
        {
          method: 'PUT',
          headers: {
            authorization: `Bearer ${token}`,
            'content-type': 'application/json',
          },
          body: JSON.stringify(validEnvelope),
        },
      );
      expect(putVault1.status).toBe(200);
      const vaultEtag = putVault1.headers.get('etag')!;
      expect(vaultEtag).toBeTruthy();

      const getVault = await apiJson(
        server.baseUrl,
        `/api/v1/spaces/${hubSpaceId}/e2ee-vault`,
        { token },
      );
      expect(getVault.status).toBe(200);
      expect(getVault.json.data.envelope.ciphertextB64).toBe(validEnvelope.ciphertextB64);

      const vaultConflict = await fetch(
        `${server.baseUrl}/api/v1/spaces/${hubSpaceId}/e2ee-vault`,
        {
          method: 'PUT',
          headers: {
            authorization: `Bearer ${token}`,
            'content-type': 'application/json',
            'if-match': '"wrong-vault-etag"',
          },
          body: JSON.stringify(validEnvelope),
        },
      );
      expect(vaultConflict.status).toBe(412);
      const vaultConflictJson = (await vaultConflict.json()) as any;
      expect(vaultConflictJson.error.code).toBe('ETAG_CONFLICT');
      expect(vaultConflictJson.currentEtag).toBe(vaultEtag);
    });
  });

  it('supports Mode A KMS unseal, envKeys metadata, authEpoch staleness after password change, OAuth denial, audit logs, and live credential.revoked over Device Tunnel WSS', async () => {
    await withTempCloudServer({}, async ({ server }) => {
      const reg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
        method: 'POST',
        body: { username: 'planeb3', email: 'planeb3@example.com', password: 'password123' },
      });
      const token1 = reg.json.data.accessToken as string;
      const userId = reg.json.data.user.id as string;
      const hubSpaceId = reg.json.data.accountHubSpaceId as string;

      // Register & connect a device tunnel to verify live credential.revoked push
      const devReg = await apiJson(server.baseUrl, '/api/v1/devices/register', {
        method: 'POST',
        token: token1,
        body: {
          spaceId: hubSpaceId,
          name: 'KMS-PC',
          platform: 'win32',
          arch: 'x64',
          clientVersion: '0.4.0',
          protocolVersion: '1.0',
        },
      });
      const deviceId = devReg.json.data.deviceId as string;
      const deviceSecret = devReg.json.data.deviceSecret as string;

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
      await ackPromise;

      // 1. Create static api_key credential with envKeys metadata
      const apiKeyCredRes = await apiJson(server.baseUrl, '/api/v1/credentials', {
        method: 'POST',
        token: token1,
        body: {
          scope: 'personal',
          provider: 'deepseek',
          authKind: 'api_key',
          label: 'DeepSeek Prod Key',
          envKeys: ['DEEPSEEK_API_KEY'],
          secret: {
            apiKey: 'sk-live-secret-998877',
            baseUrl: 'https://api.deepseek.com',
            env: { DEEPSEEK_ORG: 'org_acme' },
          },
        },
      });
      expect(apiKeyCredRes.status).toBe(201);
      const apiKeyCredId = apiKeyCredRes.json.data.id as string;
      expect(apiKeyCredRes.json.data.envKeys).toEqual(['DEEPSEEK_API_KEY', 'DEEPSEEK_ORG']);
      expect(apiKeyCredRes.json.data.keyVersion).toBe(1);

      // List metadata never leaks secret values
      const listCreds = await apiJson(server.baseUrl, '/api/v1/credentials', { token: token1 });
      expect(listCreds.status).toBe(200);
      const metaItem = listCreds.json.data.items.find((i: any) => i.id === apiKeyCredId);
      expect(metaItem.envKeys).toEqual(['DEEPSEEK_API_KEY', 'DEEPSEEK_ORG']);
      expect(JSON.stringify(metaItem)).not.toContain('sk-live-secret-998877');

      // 2. Unseal static api_key credential -> 200 with secret & ttlSec: 900
      const unsealOk = await apiJson(
        server.baseUrl,
        `/api/v1/credentials/${apiKeyCredId}/unseal`,
        {
          method: 'POST',
          token: token1,
          body: { spaceId: hubSpaceId, deviceId },
        },
      );
      expect(unsealOk.status).toBe(200);
      expect(unsealOk.json.data.ttlSec).toBe(900);
      expect(unsealOk.json.data.secret.apiKey).toBe('sk-live-secret-998877');
      expect(unsealOk.json.data.secret.env).toEqual({ DEEPSEEK_ORG: 'org_acme' });
      expect(unsealOk.json.data.envKeys).toEqual(['DEEPSEEK_API_KEY', 'DEEPSEEK_ORG']);

      // 3. Create OAuth credential -> unseal denied with 403 CREDENTIAL_NOT_UNSEALABLE
      const oauthCredRes = await apiJson(server.baseUrl, '/api/v1/credentials', {
        method: 'POST',
        token: token1,
        body: {
          scope: 'personal',
          provider: 'github-mcp',
          authKind: 'oauth',
          label: 'GitHub OAuth',
          secret: {
            accessToken: 'gho_access_token_123',
            refreshToken: 'ghr_refresh_token_456',
            expiresAtMs: Date.now() + 3_600_000,
          },
        },
      });
      expect(oauthCredRes.status).toBe(201);
      const oauthCredId = oauthCredRes.json.data.id as string;

      const oauthUnseal = await apiJson(
        server.baseUrl,
        `/api/v1/credentials/${oauthCredId}/unseal`,
        {
          method: 'POST',
          token: token1,
          body: { spaceId: hubSpaceId, deviceId },
        },
      );
      expect(oauthUnseal.status).toBe(403);
      expect(oauthUnseal.json.error.code).toBe('CREDENTIAL_NOT_UNSEALABLE');

      // 4. Password change bumps users.auth_epoch -> old token1 gets 401 AUTH_EPOCH_STALE on unseal
      const pwRes = await apiJson(server.baseUrl, '/api/v1/auth/password', {
        method: 'POST',
        token: token1,
        body: {
          currentPassword: 'password123',
          newPassword: 'new-strong-password-456',
        },
      });
      expect(pwRes.status).toBe(200);

      const staleUnseal = await apiJson(
        server.baseUrl,
        `/api/v1/credentials/${apiKeyCredId}/unseal`,
        {
          method: 'POST',
          token: token1,
          body: { spaceId: hubSpaceId, deviceId },
        },
      );
      expect(staleUnseal.status).toBe(401);
      expect(staleUnseal.json.error.code).toBe('AUTH_EPOCH_STALE');

      // Verify audit logs recorded ok + denied attempts
      if (server.ctx.dbHandle.dialect === 'sqlite') {
        const logs = server.ctx.dbHandle.rawSqlite
          .prepare(
            'SELECT credential_id, outcome, error_code FROM credential_unseal_audit_logs WHERE actor_user_id = ? ORDER BY created_at_ms ASC',
          )
          .all(userId) as Array<Record<string, unknown>>;
        expect(logs.length).toBeGreaterThanOrEqual(3);
        expect(logs.some((l) => l.outcome === 'ok' && l.credential_id === apiKeyCredId)).toBe(true);
        expect(logs.some((l) => l.error_code === 'CREDENTIAL_NOT_UNSEALABLE')).toBe(true);
        expect(logs.some((l) => l.error_code === 'AUTH_EPOCH_STALE')).toBe(true);
      }

      // 5. Re-login with fresh authEpoch and DELETE credential -> pushes live credential.revoked over Device Tunnel WSS
      const login2 = await apiJson(server.baseUrl, '/api/v1/auth/login', {
        method: 'POST',
        body: { usernameOrEmail: 'planeb3', password: 'new-strong-password-456' },
      });
      expect(login2.status).toBe(200);
      const token2 = login2.json.data.accessToken as string;

      const revokedFramePromise = nextWsJson(ws, (m) => m.type === 'credential.revoked');
      const delRes = await apiJson(server.baseUrl, `/api/v1/credentials/${apiKeyCredId}`, {
        method: 'DELETE',
        token: token2,
      });
      expect(delRes.status).toBe(200);
      const revokedFrame = await revokedFramePromise;
      expect(revokedFrame).toMatchObject({
        type: 'credential.revoked',
        credentialId: apiKeyCredId,
        id: apiKeyCredId,
      });

      ws.close();
    });
  });

  it('fails closed (401 AUTH_EPOCH_STALE + audit log) when a legacy JWT missing the ae claim calls unseal or post-epoch-bump location-cas', async () => {
    await withTempCloudServer({}, async ({ server }) => {
      const reg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
        method: 'POST',
        body: {
          username: 'planeb_legacy_ae',
          email: 'planeb_legacy_ae@example.com',
          password: 'password123',
        },
      });
      expect(reg.status).toBe(201);
      const token1 = reg.json.data.accessToken as string;
      const refreshToken1 = reg.json.data.refreshToken as string;
      const userId = reg.json.data.user.id as string;
      const hubSpaceId = reg.json.data.accountHubSpaceId as string;

      const verified1 = await server.ctx.services.auth.verifyBearerToken(token1);
      expect(verified1.authEpoch).toBe(1);

      // Create a static api_key credential to test unseal fail-closed behavior
      const credRes = await apiJson(server.baseUrl, '/api/v1/credentials', {
        method: 'POST',
        token: token1,
        body: {
          scope: 'personal',
          provider: 'deepseek',
          authKind: 'api_key',
          label: 'Legacy JWT Guard Key',
          envKeys: ['DEEPSEEK_API_KEY'],
          secret: {
            apiKey: 'sk-legacy-guard-secret-4242',
          },
        },
      });
      expect(credRes.status).toBe(201);
      const credId = credRes.json.data.id as string;

      // Mint a valid signed legacy JWT WITHOUT the `ae` claim for the live session
      const legacyJwt = await signAccessJwt(
        {
          userId,
          sessionId: verified1.sessionId,
          spaceId: hubSpaceId,
        },
        {
          secret: server.ctx.config.jwtSecret,
          issuer: server.ctx.config.jwtIssuer,
          ttlSec: 900,
        },
      );
      const verifiedLegacy = await server.ctx.services.auth.verifyBearerToken(legacyJwt);
      expect(verifiedLegacy.authEpoch).toBeUndefined();

      // AuthService.assertFreshAuthEpoch must fail closed when tokenAuthEpoch is undefined
      expect(() => server.ctx.services.auth.assertFreshAuthEpoch(userId, undefined)).toThrowError(
        expect.objectContaining({
          code: 'AUTH_EPOCH_STALE',
          status: 401,
        }),
      );

      // 1. Before password change / revokeOtherUserSessions: legacy JWT missing `ae` -> 401 AUTH_EPOCH_STALE + audit row
      const unsealLegacyBefore = await apiJson(
        server.baseUrl,
        `/api/v1/credentials/${credId}/unseal`,
        {
          method: 'POST',
          token: legacyJwt,
          body: { spaceId: hubSpaceId },
        },
      );
      expect(unsealLegacyBefore.status).toBe(401);
      expect(unsealLegacyBefore.json.error.code).toBe('AUTH_EPOCH_STALE');

      // 2. Bump users.auth_epoch via password change (calls revokeOtherUserSessions while keeping current session alive)
      const pwRes = await apiJson(server.baseUrl, '/api/v1/auth/password', {
        method: 'POST',
        token: token1,
        body: {
          currentPassword: 'password123',
          newPassword: 'new-strong-password-789',
        },
      });
      expect(pwRes.status).toBe(200);
      expect(server.ctx.services.identity.getUserAuthEpoch(userId)).toBe(2);

      // After password change: legacy JWT missing `ae` is STILL rejected with 401 AUTH_EPOCH_STALE + audit row
      const unsealLegacyAfterPw = await apiJson(
        server.baseUrl,
        `/api/v1/credentials/${credId}/unseal`,
        {
          method: 'POST',
          token: legacyJwt,
          body: { spaceId: hubSpaceId },
        },
      );
      expect(unsealLegacyAfterPw.status).toBe(401);
      expect(unsealLegacyAfterPw.json.error.code).toBe('AUTH_EPOCH_STALE');

      // Also bump via direct revokeOtherUserSessions -> legacy JWT still fails closed
      await server.ctx.services.auth.revokeOtherUserSessions(userId, verified1.sessionId);
      expect(server.ctx.services.identity.getUserAuthEpoch(userId)).toBe(3);

      const unsealLegacyAfterRevoke = await apiJson(
        server.baseUrl,
        `/api/v1/credentials/${credId}/unseal`,
        {
          method: 'POST',
          token: legacyJwt,
          body: { spaceId: hubSpaceId },
        },
      );
      expect(unsealLegacyAfterRevoke.status).toBe(401);
      expect(unsealLegacyAfterRevoke.json.error.code).toBe('AUTH_EPOCH_STALE');

      // WorkspaceLocationService must also fail closed for legacy JWT missing `ae` once authEpoch > 1
      const casLegacyAfterBump = await apiJson(server.baseUrl, '/api/v1/workspaces/location-cas', {
        method: 'POST',
        token: legacyJwt,
        body: {
          spaceId: hubSpaceId,
          workspaceRef: 'git:acme/legacy-ae',
          expectedGeneration: 0,
          targetHostId: 'host_pc_1',
        },
      });
      expect(casLegacyAfterBump.status).toBe(401);
      expect(casLegacyAfterBump.json.error.code).toBe('AUTH_EPOCH_STALE');

      // Verify all denied unseal attempts wrote denied/AUTH_EPOCH_STALE rows to credential_unseal_audit_logs
      if (server.ctx.dbHandle.dialect === 'sqlite') {
        const logs = server.ctx.dbHandle.rawSqlite
          .prepare(
            'SELECT credential_id, outcome, error_code FROM credential_unseal_audit_logs WHERE actor_user_id = ? ORDER BY created_at_ms ASC',
          )
          .all(userId) as Array<Record<string, unknown>>;
        expect(logs.length).toBe(3);
        expect(
          logs.every(
            (l) =>
              l.credential_id === credId &&
              l.outcome === 'denied' &&
              l.error_code === 'AUTH_EPOCH_STALE',
          ),
        ).toBe(true);
      }

      // 3. Refresh token on the kept session family -> mints fresh JWT with current `ae` claim (3) -> unseal & CAS succeed
      const refreshRes = await apiJson(server.baseUrl, '/api/v1/auth/oauth/token', {
        method: 'POST',
        body: {
          grant_type: 'refresh_token',
          refresh_token: refreshToken1,
        },
      });
      expect(refreshRes.status).toBe(200);
      const refreshedToken = refreshRes.json.data.accessToken as string;
      const verifiedRefreshed = await server.ctx.services.auth.verifyBearerToken(refreshedToken);
      expect(verifiedRefreshed.authEpoch).toBe(3);

      const unsealRefreshed = await apiJson(
        server.baseUrl,
        `/api/v1/credentials/${credId}/unseal`,
        {
          method: 'POST',
          token: refreshedToken,
          body: { spaceId: hubSpaceId },
        },
      );
      expect(unsealRefreshed.status).toBe(200);
      expect(unsealRefreshed.json.data.secret.apiKey).toBe('sk-legacy-guard-secret-4242');

      const casRefreshed = await apiJson(server.baseUrl, '/api/v1/workspaces/location-cas', {
        method: 'POST',
        token: refreshedToken,
        body: {
          spaceId: hubSpaceId,
          workspaceRef: 'git:acme/legacy-ae',
          expectedGeneration: 0,
          targetHostId: 'host_pc_1',
        },
      });
      expect(casRefreshed.status).toBe(200);
      expect(casRefreshed.json.data.authEpoch).toBe(3);

      // 4. Re-login also mints fresh JWT with current `ae` -> unseal returns 200 OK
      const reloginRes = await apiJson(server.baseUrl, '/api/v1/auth/login', {
        method: 'POST',
        body: {
          usernameOrEmail: 'planeb_legacy_ae',
          password: 'new-strong-password-789',
        },
      });
      expect(reloginRes.status).toBe(200);
      const reloginToken = reloginRes.json.data.accessToken as string;

      const unsealRelogin = await apiJson(
        server.baseUrl,
        `/api/v1/credentials/${credId}/unseal`,
        {
          method: 'POST',
          token: reloginToken,
          body: { spaceId: hubSpaceId },
        },
      );
      expect(unsealRelogin.status).toBe(200);
      expect(unsealRelogin.json.data.secret.apiKey).toBe('sk-legacy-guard-secret-4242');
    });
  });
});
