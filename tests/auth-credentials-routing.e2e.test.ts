import { existsSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { createConfig } from '../src/config.js';
import { OAuthPermanentRefreshError } from '../src/modules/credentials/service.js';
import { apiJson, createPkcePair, withTempCloudServer } from './helpers.js';

describe('Wisle-Cloud Auth, Vault, OAuth Broker & 3-Tier Model Routing E2E', () => {
  it('exposes /api/v1/server-info and enforces official vs self-hosted auth boundaries', async () => {
    let observedDir = '';
    await withTempCloudServer({ config: { serverMode: 'self-hosted' } }, async ({ server, tmpDir }) => {
      observedDir = tmpDir;
      const res = await apiJson(server.baseUrl, '/api/v1/server-info');
      expect(res.status).toBe(200);
      expect(res.json.ok).toBe(true);
      expect(res.json.data.serverMode).toBe('self-hosted');
      expect(res.json.data.authMethods).toEqual(['password', 'pkce']);
      expect(res.json.data.oauth.codeChallengeMethodsSupported).toEqual(['S256']);
      expect(res.json.data.capabilities.credentialsVault).toBe(true);
      expect(res.json.data.defaultModels.length).toBeGreaterThanOrEqual(2);
    });
    expect(existsSync(observedDir)).toBe(false);

    await withTempCloudServer({ config: { serverMode: 'official' } }, async ({ server }) => {
      const info = await apiJson(server.baseUrl, '/api/v1/server-info');
      expect(info.json.data.serverMode).toBe('official');
      expect(info.json.data.authMethods).toEqual(['pkce', 'github']);

      const reg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
        method: 'POST',
        body: { username: 'alice', email: 'alice@example.com', password: 'password123' },
      });
      expect(reg.status).toBe(403);
      expect(reg.json.error.code).toBe('AUTH_FORBIDDEN');
    });
  });

  it('supports scrypt password register/login and full OAuth2 PKCE S256 code exchange & token rotation', async () => {
    await withTempCloudServer({}, async ({ server }) => {
      const reg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
        method: 'POST',
        body: {
          username: 'Alice',
          email: 'alice@example.com',
          password: 'super-secret-password',
          displayName: 'Alice Chen',
        },
      });
      expect(reg.status).toBe(201);
      expect(reg.json.data.user.username).toBe('alice');
      expect(reg.json.data.defaultSpace.kind).toBe('personal');
      expect(reg.json.data.defaultSpace.ownerUserId).toBe(reg.json.data.user.id);

      // Verify DB stores scrypt salted hash, never plaintext password
      const dbUser = server.ctx.services.identity.getUserById(reg.json.data.user.id)!;
      expect(dbUser.passwordHash).toMatch(/^scrypt\$/);
      expect(dbUser.passwordHash).not.toContain('super-secret-password');

      // Wrong password rejected
      const badLogin = await apiJson(server.baseUrl, '/api/v1/auth/login', {
        method: 'POST',
        body: { usernameOrEmail: 'alice', password: 'wrong-password' },
      });
      expect(badLogin.status).toBe(401);
      expect(badLogin.json.error.code).toBe('AUTH_INVALID_CREDENTIALS');

      // Valid password login
      const login = await apiJson(server.baseUrl, '/api/v1/auth/login', {
        method: 'POST',
        body: { usernameOrEmail: 'alice@example.com', password: 'super-secret-password' },
      });
      expect(login.status).toBe(200);
      expect(login.json.data.tokens?.accessToken ?? login.json.data.accessToken).toBeTruthy();

      // PKCE S256 flow: reject open redirect & plain method
      const { codeVerifier, codeChallenge } = createPkcePair();
      const badRedirect = await apiJson(server.baseUrl, '/api/v1/auth/oauth/authorize', {
        method: 'POST',
        body: {
          clientId: 'wisle-desktop',
          redirectUri: 'https://evil.example/steal',
          codeChallenge,
          codeChallengeMethod: 'S256',
          state: 'st1',
          usernameOrEmail: 'alice',
          password: 'super-secret-password',
        },
      });
      expect(badRedirect.status).toBe(400);
      expect(badRedirect.json.error.code).toBe('AUTH_PKCE_INVALID');

      const badMethod = await apiJson(server.baseUrl, '/api/v1/auth/oauth/authorize', {
        method: 'POST',
        body: {
          clientId: 'wisle-desktop',
          redirectUri: 'wisle://auth/callback',
          codeChallenge,
          codeChallengeMethod: 'plain',
          state: 'st1',
          usernameOrEmail: 'alice',
          password: 'super-secret-password',
        },
      });
      expect(badMethod.status).toBe(400);
      expect(badMethod.json.error.code).toBe('AUTH_PKCE_INVALID');

      // Valid authorize
      const authz = await apiJson(server.baseUrl, '/api/v1/auth/oauth/authorize', {
        method: 'POST',
        body: {
          clientId: 'wisle-desktop',
          redirectUri: 'wisle://auth/callback',
          codeChallenge,
          codeChallengeMethod: 'S256',
          state: 'state_xyz',
          usernameOrEmail: 'alice',
          password: 'super-secret-password',
        },
      });
      expect(authz.status).toBe(200);
      expect(authz.json.data.redirectUrl).toContain('wisle://auth/callback?code=');
      const authCode = authz.json.data.code as string;

      // Wrong verifier rejected without consuming code
      const wrongVerifier = await apiJson(server.baseUrl, '/api/v1/auth/oauth/token', {
        method: 'POST',
        body: {
          grantType: 'authorization_code',
          code: authCode,
          redirectUri: 'wisle://auth/callback',
          clientId: 'wisle-desktop',
          codeVerifier: 'a'.repeat(50),
        },
      });
      expect(wrongVerifier.status).toBe(401);
      expect(wrongVerifier.json.error.code).toBe('AUTH_PKCE_INVALID');

      // Correct verifier succeeds
      const exchanged = await apiJson(server.baseUrl, '/api/v1/auth/oauth/token', {
        method: 'POST',
        body: {
          grantType: 'authorization_code',
          code: authCode,
          redirectUri: 'wisle://auth/callback',
          clientId: 'wisle-desktop',
          codeVerifier,
        },
      });
      expect(exchanged.status).toBe(200);
      const accessJwt = exchanged.json.data.accessToken as string;
      const refresh1 = exchanged.json.data.refreshToken as string;

      // Replay authorization_code rejected
      const replayCode = await apiJson(server.baseUrl, '/api/v1/auth/oauth/token', {
        method: 'POST',
        body: {
          grantType: 'authorization_code',
          code: authCode,
          redirectUri: 'wisle://auth/callback',
          clientId: 'wisle-desktop',
          codeVerifier,
        },
      });
      expect(replayCode.status).toBe(400);

      // /auth/me with JWT
      const me = await apiJson(server.baseUrl, '/api/v1/auth/me', { token: accessJwt });
      expect(me.status).toBe(200);
      expect(me.json.data.user.username).toBe('alice');

      // Refresh rotation + replay detection
      const rotated = await apiJson(server.baseUrl, '/api/v1/auth/oauth/token', {
        method: 'POST',
        body: { grantType: 'refresh_token', refreshToken: refresh1 },
      });
      expect(rotated.status).toBe(200);
      const refresh2 = rotated.json.data.refreshToken as string;
      expect(refresh2).not.toBe(refresh1);

      const replayRefresh = await apiJson(server.baseUrl, '/api/v1/auth/oauth/token', {
        method: 'POST',
        body: { grantType: 'refresh_token', refreshToken: refresh1 },
      });
      expect(replayRefresh.status).toBe(401);

      // Family revoked after replay
      const afterReplay = await apiJson(server.baseUrl, '/api/v1/auth/oauth/token', {
        method: 'POST',
        body: { grantType: 'refresh_token', refreshToken: refresh2 },
      });
      expect(afterReplay.status).toBe(401);
    });
  });

  it('stores credentials with AES-256-GCM, never leaks plaintext on reads, and physically deletes on remove', async () => {
    expect(() =>
      createConfig({
        jwtSecret: '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef',
        credentialsMasterKey: '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef',
      }),
    ).toThrow(/strictly separate/i);

    let upstreamRevokedCount = 0;
    await withTempCloudServer(
      {
        upstreamRevoker: async () => {
          upstreamRevokedCount += 1;
        },
      },
      async ({ server }) => {
        const reg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
          method: 'POST',
          body: { username: 'vaultuser', email: 'vault@example.com', password: 'password123' },
        });
        const token = reg.json.data.accessToken as string;
        const secretApiKey = 'sk-super-secret-deepseek-key-99887766';

        const created = await apiJson(server.baseUrl, '/api/v1/credentials', {
          method: 'POST',
          token,
          body: {
            scope: 'personal',
            provider: 'deepseek',
            modelPattern: '*',
            authKind: 'api_key',
            label: 'Personal DeepSeek Key',
            secret: { apiKey: secretApiKey },
          },
        });
        expect(created.status).toBe(201);
        const credId = created.json.data.id as string;
        expect(JSON.stringify(created.json)).not.toContain(secretApiKey);
        expect(created.json.data.maskedPreview).toBe('sk-...7766');

        // Inspect raw SQLite row directly to verify ciphertext & zero plaintext
        if (server.ctx.dbHandle.dialect !== 'sqlite') {
          throw new Error('Expected sqlite handle in SQLite credential test');
        }
        const rawRow = server.ctx.dbHandle.rawSqlite
          .prepare('SELECT ciphertext, iv, auth_tag, masked_preview FROM credentials WHERE id = ?')
          .get(credId) as { ciphertext: string; iv: string; auth_tag: string; masked_preview: string };
        expect(rawRow.ciphertext).toBeTruthy();
        expect(rawRow.iv).toBeTruthy();
        expect(rawRow.auth_tag).toBeTruthy();
        expect(rawRow.ciphertext).not.toContain(secretApiKey);
        expect(Buffer.from(rawRow.ciphertext, 'base64').toString('utf8')).not.toContain(secretApiKey);

        // Read endpoints must never return plaintext
        const listRes = await apiJson(server.baseUrl, '/api/v1/credentials', { token });
        expect(listRes.status).toBe(200);
        expect(listRes.json.data.items).toHaveLength(1);
        expect(JSON.stringify(listRes.json)).not.toContain(secretApiKey);
        expect(listRes.json.data.items[0].ciphertext).toBeUndefined();

        const detailRes = await apiJson(server.baseUrl, `/api/v1/credentials/${credId}`, { token });
        expect(detailRes.status).toBe(200);
        expect(JSON.stringify(detailRes.json)).not.toContain(secretApiKey);

        // Delete without revokeUpstream=true removes DB record without calling upstream revoker
        const delRes = await apiJson(server.baseUrl, `/api/v1/credentials/${credId}`, {
          method: 'DELETE',
          token,
        });
        expect(delRes.status).toBe(200);
        expect(delRes.json.data).toEqual({ deleted: true, upstreamRevoked: false });
        expect(upstreamRevokedCount).toBe(0);

        const countAfter = server.ctx.dbHandle.rawSqlite
          .prepare('SELECT COUNT(*) AS cnt FROM credentials WHERE id = ?')
          .get(credId) as { cnt: number };
        expect(countAfter.cnt).toBe(0);
      },
    );
  });

  it('prevents concurrent OAuth refresh races via DB lease mutex (N concurrent requests -> 1 upstream refresh)', async () => {
    let upstreamCalls = 0;
    const initialRefreshToken = 'rt_initial_rotating_001';
    const rotatedAccessToken = 'at_fresh_from_upstream_002';
    const rotatedRefreshToken = 'rt_rotated_002';

    await withTempCloudServer(
      {
        oauthRefresher: async (input) => {
          upstreamCalls += 1;
          expect(input.refreshToken).toBe(initialRefreshToken);
          await new Promise((r) => setTimeout(r, 60));
          return {
            accessToken: rotatedAccessToken,
            refreshToken: rotatedRefreshToken,
            expiresAtMs: Date.now() + 3600_000,
          };
        },
      },
      async ({ server }) => {
        const reg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
          method: 'POST',
          body: { username: 'oauthuser', email: 'oauth@example.com', password: 'password123' },
        });
        const token = reg.json.data.accessToken as string;

        // Remaining TTL is 60s (< 5min window), so broker MUST refresh
        const cred = await apiJson(server.baseUrl, '/api/v1/credentials', {
          method: 'POST',
          token,
          body: {
            scope: 'personal',
            provider: 'deepseek',
            authKind: 'oauth',
            label: 'DeepSeek OAuth Subscription',
            secret: {
              accessToken: 'at_nearly_expired_001',
              refreshToken: initialRefreshToken,
              expiresAtMs: Date.now() + 60_000,
            },
          },
        });
        const credId = cred.json.data.id as string;

        // Fire 12 concurrent requests
        const concurrentResults = await Promise.all(
          Array.from({ length: 12 }, () =>
            apiJson(server.baseUrl, `/api/v1/credentials/${credId}/access-token`, {
              method: 'POST',
              token,
            }),
          ),
        );

        expect(upstreamCalls).toBe(1);
        let refreshedCount = 0;
        for (const res of concurrentResults) {
          expect(res.status).toBe(200);
          expect(res.json.data.accessToken).toBe(rotatedAccessToken);
          expect(res.json.data.expiresInSec).toBeGreaterThan(300);
          expect(JSON.stringify(res.json)).not.toContain(rotatedRefreshToken);
          expect(JSON.stringify(res.json)).not.toContain(initialRefreshToken);
          if (res.json.data.refreshed) refreshedCount += 1;
        }
        expect(refreshedCount).toBe(1);

        // Subsequent request within valid >5min window uses cached DB token, zero new upstream refresh
        const followUp = await apiJson(server.baseUrl, `/api/v1/credentials/${credId}/access-token`, {
          method: 'POST',
          token,
        });
        expect(followUp.status).toBe(200);
        expect(followUp.json.data.accessToken).toBe(rotatedAccessToken);
        expect(followUp.json.data.refreshed).toBe(false);
        expect(upstreamCalls).toBe(1);

        // Permanent upstream invalid_grant marks credential reauth_required
        server.ctx.services.credentials.setOAuthRefresher(async () => {
          throw new OAuthPermanentRefreshError('invalid_grant: token revoked upstream');
        });
        const expiring = await apiJson(server.baseUrl, '/api/v1/credentials', {
          method: 'POST',
          token,
          body: {
            scope: 'personal',
            provider: 'deepseek',
            authKind: 'oauth',
            label: 'Expired OAuth',
            secret: {
              accessToken: 'at_old',
              refreshToken: 'rt_dead',
              expiresAtMs: Date.now() - 1000,
            },
          },
        });
        const badBroker = await apiJson(
          server.baseUrl,
          `/api/v1/credentials/${expiring.json.data.id}/access-token`,
          { method: 'POST', token },
        );
        expect(badBroker.status).toBe(409);
        expect(badBroker.json.error.code).toBe('CREDENTIAL_REAUTH_REQUIRED');
      },
    );
  });

  it('resolves 3-tier model routing (personal > space > server_default) and isolates actor_user_id vs execution_owner_id', async () => {
    await withTempCloudServer({}, async ({ server }) => {
      const ownerReg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
        method: 'POST',
        body: { username: 'owner', email: 'owner@example.com', password: 'password123' },
      });
      const memberReg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
        method: 'POST',
        body: { username: 'member', email: 'member@example.com', password: 'password123' },
      });
      const viewerReg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
        method: 'POST',
        body: { username: 'viewer', email: 'viewer@example.com', password: 'password123' },
      });

      const ownerToken = ownerReg.json.data.accessToken as string;
      const ownerId = ownerReg.json.data.user.id as string;
      const memberToken = memberReg.json.data.accessToken as string;
      const memberId = memberReg.json.data.user.id as string;
      const viewerToken = viewerReg.json.data.accessToken as string;
      const viewerId = viewerReg.json.data.user.id as string;

      // Owner creates team space & adds member + viewer
      const teamSpaceRes = await apiJson(server.baseUrl, '/api/v1/spaces', {
        method: 'POST',
        token: ownerToken,
        body: { name: 'Team Alpha', maxMembers: 10 },
      });
      expect(teamSpaceRes.status).toBe(201);
      const teamSpaceId = teamSpaceRes.json.data.id as string;

      await apiJson(server.baseUrl, `/api/v1/spaces/${teamSpaceId}/members`, {
        method: 'POST',
        token: ownerToken,
        body: { userId: memberId, role: 'member' },
      });
      await apiJson(server.baseUrl, `/api/v1/spaces/${teamSpaceId}/members`, {
        method: 'POST',
        token: ownerToken,
        body: { userId: viewerId, role: 'viewer' },
      });

      // Viewer cannot create space sessions
      const viewerSessionAttempt = await apiJson(
        server.baseUrl,
        `/api/v1/spaces/${teamSpaceId}/sessions`,
        { method: 'POST', token: viewerToken, body: { title: 'Blocked' } },
      );
      expect(viewerSessionAttempt.status).toBe(403);
      expect(viewerSessionAttempt.json.error.code).toBe('RBAC_SPACE_ACCESS_DENIED');

      // Add space credential (owned by team space owner) and member's personal credential
      const spaceCred = await apiJson(server.baseUrl, '/api/v1/credentials', {
        method: 'POST',
        token: ownerToken,
        body: {
          scope: 'space',
          spaceId: teamSpaceId,
          provider: 'deepseek',
          modelPattern: 'deepseek-chat',
          authKind: 'api_key',
          label: 'Team Shared Key',
          secret: { apiKey: 'sk-space-key-1111' },
        },
      });
      const spaceCredId = spaceCred.json.data.id as string;

      const personalCred = await apiJson(server.baseUrl, '/api/v1/credentials', {
        method: 'POST',
        token: memberToken,
        body: {
          scope: 'personal',
          provider: 'deepseek',
          modelPattern: 'deepseek-chat',
          authKind: 'api_key',
          label: 'Member Personal Key',
          secret: { apiKey: 'sk-member-key-2222' },
        },
      });
      const personalCredId = personalCred.json.data.id as string;

      // Tier 1: Personal wins over Space and Server Default
      const r1 = await apiJson(server.baseUrl, '/api/v1/model-routes/resolve', {
        method: 'POST',
        token: memberToken,
        body: { spaceId: teamSpaceId, provider: 'deepseek', model: 'deepseek-chat' },
      });
      expect(r1.status).toBe(200);
      expect(r1.json.data.source).toBe('personal');
      expect(r1.json.data.credentialId).toBe(personalCredId);
      expect(r1.json.data.actorUserId).toBe(memberId);
      expect(r1.json.data.executionOwnerId).toBe(memberId);

      // Remove personal -> Tier 2: Space wins over Server Default; actor != executionOwner
      await apiJson(server.baseUrl, `/api/v1/credentials/${personalCredId}`, {
        method: 'DELETE',
        token: memberToken,
      });
      const r2 = await apiJson(server.baseUrl, '/api/v1/model-routes/resolve', {
        method: 'POST',
        token: memberToken,
        body: { spaceId: teamSpaceId, provider: 'deepseek', model: 'deepseek-chat' },
      });
      expect(r2.status).toBe(200);
      expect(r2.json.data.source).toBe('space');
      expect(r2.json.data.credentialId).toBe(spaceCredId);
      expect(r2.json.data.actorUserId).toBe(memberId);
      expect(r2.json.data.executionOwnerId).toBe(ownerId);

      // Remove space -> Tier 3: Server Default (or blocked if blockServerFallback=true)
      await apiJson(server.baseUrl, `/api/v1/credentials/${spaceCredId}`, {
        method: 'DELETE',
        token: ownerToken,
      });
      const r3 = await apiJson(server.baseUrl, '/api/v1/model-routes/resolve', {
        method: 'POST',
        token: memberToken,
        body: { spaceId: teamSpaceId, provider: 'deepseek', model: 'deepseek-chat' },
      });
      expect(r3.status).toBe(200);
      expect(r3.json.data.source).toBe('server_default');
      expect(r3.json.data.credentialId).toBeNull();
      expect(r3.json.data.actorUserId).toBe(memberId);
      expect(r3.json.data.executionOwnerId).toBe(ownerId);

      const blocked = await apiJson(server.baseUrl, '/api/v1/model-routes/resolve', {
        method: 'POST',
        token: memberToken,
        body: {
          spaceId: teamSpaceId,
          provider: 'deepseek',
          model: 'deepseek-chat',
          blockServerFallback: true,
        },
      });
      expect(blocked.status).toBe(403);
      expect(blocked.json.error.code).toBe('MODEL_FALLBACK_BLOCKED');
    });
  });

  it('blocks Space viewer from minting OAuth access_token, prevents cross-scope AAD tear, and revokes JWT on logout', async () => {
    await withTempCloudServer({}, async ({ server }) => {
      const ownerReg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
        method: 'POST',
        body: { username: 'sp_owner', email: 'sp_owner@example.com', password: 'password123' },
      });
      const memberReg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
        method: 'POST',
        body: { username: 'sp_member', email: 'sp_member@example.com', password: 'password123' },
      });
      const viewerReg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
        method: 'POST',
        body: { username: 'sp_viewer', email: 'sp_viewer@example.com', password: 'password123' },
      });

      const ownerToken = ownerReg.json.data.accessToken as string;
      const memberToken = memberReg.json.data.accessToken as string;
      const memberId = memberReg.json.data.user.id as string;
      const viewerToken = viewerReg.json.data.accessToken as string;
      const viewerId = viewerReg.json.data.user.id as string;

      const teamSpaceRes = await apiJson(server.baseUrl, '/api/v1/spaces', {
        method: 'POST',
        token: ownerToken,
        body: { name: 'Sec Team', maxMembers: 5 },
      });
      const teamSpaceId = teamSpaceRes.json.data.id as string;

      await apiJson(server.baseUrl, `/api/v1/spaces/${teamSpaceId}/members`, {
        method: 'POST',
        token: ownerToken,
        body: { userId: memberId, role: 'member' },
      });
      await apiJson(server.baseUrl, `/api/v1/spaces/${teamSpaceId}/members`, {
        method: 'POST',
        token: ownerToken,
        body: { userId: viewerId, role: 'viewer' },
      });

      // Space OAuth credential
      const spaceOAuth = await apiJson(server.baseUrl, '/api/v1/credentials', {
        method: 'POST',
        token: ownerToken,
        body: {
          scope: 'space',
          spaceId: teamSpaceId,
          provider: 'deepseek',
          authKind: 'oauth',
          label: 'Space Shared OAuth',
          secret: {
            accessToken: 'at_space_secret_token_999',
            refreshToken: 'rt_space_secret_refresh_999',
            expiresAtMs: Date.now() + 3600_000,
          },
        },
      });
      expect(spaceOAuth.status).toBe(201);
      const spaceOAuthId = spaceOAuth.json.data.id as string;

      // Viewer can list metadata (zero plaintext) but MUST NOT mint access_token
      const viewerList = await apiJson(
        server.baseUrl,
        `/api/v1/credentials?spaceId=${teamSpaceId}`,
        { token: viewerToken },
      );
      expect(viewerList.status).toBe(200);
      expect(viewerList.json.data.items).toHaveLength(1);
      expect(JSON.stringify(viewerList.json)).not.toContain('at_space_secret_token_999');

      const viewerMint = await apiJson(
        server.baseUrl,
        `/api/v1/credentials/${spaceOAuthId}/access-token`,
        { method: 'POST', token: viewerToken },
      );
      expect(viewerMint.status).toBe(403);
      expect(viewerMint.json.error.code).toBe('RBAC_SPACE_ACCESS_DENIED');

      // Member CAN mint Space OAuth access_token
      const memberMint = await apiJson(
        server.baseUrl,
        `/api/v1/credentials/${spaceOAuthId}/access-token`,
        { method: 'POST', token: memberToken },
      );
      expect(memberMint.status).toBe(200);
      expect(memberMint.json.data.accessToken).toBe('at_space_secret_token_999');

      // Cross-scope upsert with existing id must be rejected without corrupting AAD
      const crossScopeAttempt = await apiJson(server.baseUrl, '/api/v1/credentials', {
        method: 'POST',
        token: ownerToken,
        body: {
          id: spaceOAuthId,
          scope: 'personal',
          provider: 'deepseek',
          authKind: 'oauth',
          label: 'Tamper Scope',
          secret: {
            accessToken: 'at_tampered',
            refreshToken: 'rt_tampered',
            expiresAtMs: Date.now() + 3600_000,
          },
        },
      });
      expect(crossScopeAttempt.status).toBe(400);
      expect(crossScopeAttempt.json.error.code).toBe('VALIDATION_ERROR');

      // Existing credential remains decryptable after rejected cross-scope attempt
      const stillValidMint = await apiJson(
        server.baseUrl,
        `/api/v1/credentials/${spaceOAuthId}/access-token`,
        { method: 'POST', token: ownerToken },
      );
      expect(stillValidMint.status).toBe(200);
      expect(stillValidMint.json.data.accessToken).toBe('at_space_secret_token_999');

      // Logout immediately invalidates JWT
      const logoutRes = await apiJson(server.baseUrl, '/api/v1/auth/logout', {
        method: 'POST',
        token: viewerToken,
        body: {},
      });
      expect(logoutRes.status).toBe(200);

      const afterLogoutMe = await apiJson(server.baseUrl, '/api/v1/auth/me', {
        token: viewerToken,
      });
      expect(afterLogoutMe.status).toBe(401);
      expect(afterLogoutMe.json.error.code).toBe('AUTH_INVALID_CREDENTIALS');
    });
  });
});
