import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { createServer as createNetServer } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { decodeJwt, decodeProtectedHeader } from 'jose';
import { describe, expect, it } from 'vitest';
import { createConfig } from '../src/config.js';
import { pgSchema, runPgMigrations, type PgPoolLike, type PgQueryResult } from '../src/db/index.js';
import { startWisleCloudServer } from '../src/server.js';
import { apiJson, createPkcePair } from './helpers.js';

async function reserveLocalPort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const srv = createNetServer();
    srv.once('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      const addr = srv.address();
      if (!addr || typeof addr === 'string') {
        srv.close(() => reject(new Error('Failed to reserve local port')));
        return;
      }
      const port = addr.port;
      srv.close((err) => {
        if (err) reject(err);
        else resolve(port);
      });
    });
  });
}

function createFakePgMigrationPool(): { pool: PgPoolLike; statements: string[]; appliedIds: Set<string> } {
  const statements: string[] = [];
  const applied = new Map<string, string>();
  const pool: PgPoolLike = {
    async query<T = Record<string, unknown>>(sql: string, params: unknown[] = []): Promise<PgQueryResult<T>> {
      statements.push(sql);
      if (sql.includes('SELECT id, checksum FROM wisle_schema_migrations')) {
        return {
          rows: Array.from(applied.entries()).map(([id, checksum]) => ({ id, checksum })) as T[],
          rowCount: applied.size,
        };
      }
      if (sql.includes('INSERT INTO wisle_schema_migrations')) {
        applied.set(String(params[0]), String(params[2]));
      }
      return { rows: [], rowCount: 1 };
    },
    async connect() {
      return {
        async query<T = Record<string, unknown>>(sql: string, params: unknown[] = []): Promise<PgQueryResult<T>> {
          return pool.query<T>(sql, params);
        },
        release() {},
      };
    },
    async end() {},
  };
  return {
    pool,
    statements,
    appliedIds: new Set<string>(),
  };
}

describe('Federated User-Linked Servers & Official OIDC IdP (Category 2A)', () => {
  it('completes real two-server OIDC federation E2E across official IdP and self-hosted node', async () => {
    const tmpRoot = mkdtempSync(join(tmpdir(), 'wisle-fed-e2e-'));
    let officialServer = await startWisleCloudServer({
      githubExchanger: async (code) => ({
        id: code === 'gh_bob' ? 'gh_9001' : 'gh_9002',
        login: code === 'gh_bob' ? 'bob_gh' : 'other_gh',
        email: code === 'gh_bob' ? 'bob@verified.example.com' : 'other@verified.example.com',
        emailVerified: true,
        name: code === 'gh_bob' ? 'Bob Verified' : 'Other User',
      }),
      config: {
        serverMode: 'official',
        serverId: 'srv_official_fed',
        displayName: 'Wisle Official Cloud',
        authMethods: ['password', 'pkce', 'github'],
        host: '127.0.0.1',
        port: 0,
        sqlitePath: join(tmpRoot, 'official.sqlite'),
        runnerWorkspaceRoot: join(tmpRoot, 'official-spaces'),
        jwtSecret: 'official-fed-jwt-secret-at-least-32-chars-long-01',
        credentialsMasterKey: Buffer.alloc(32, 0x31),
      },
    });

    const selfHostedPort = await reserveLocalPort();
    const selfHostedOrigin = `http://127.0.0.1:${selfHostedPort}`;

    let selfHostedServer: Awaited<ReturnType<typeof startWisleCloudServer>> | null = null;

    try {
      const regAlice = await apiJson(officialServer.baseUrl, '/api/v1/auth/register', {
        method: 'POST',
        body: {
          username: 'alice_fed',
          email: 'alice@unverified-password.example.com',
          password: 'Password123!',
          displayName: 'Alice Fed',
        },
      });
      expect(regAlice.status).toBe(201);
      const aliceToken = regAlice.json.data.accessToken as string;

      const bobGhPkce = createPkcePair();
      const bobGhCallback = await apiJson(officialServer.baseUrl, '/api/v1/auth/github/callback', {
        method: 'POST',
        body: {
          githubCode: 'gh_bob',
          clientId: 'wisle-client',
          redirectUri: 'wisle://auth/callback',
          codeChallenge: bobGhPkce.codeChallenge,
          codeChallengeMethod: 'S256',
          state: 'gh_bob_state',
        },
      });
      expect(bobGhCallback.status).toBe(200);
      const bobLogin = await apiJson(officialServer.baseUrl, '/api/v1/auth/oauth/token', {
        method: 'POST',
        body: {
          grantType: 'authorization_code',
          code: bobGhCallback.json.data.code,
          redirectUri: 'wisle://auth/callback',
          clientId: 'wisle-client',
          codeVerifier: bobGhPkce.codeVerifier,
        },
      });
      expect(bobLogin.status).toBe(200);
      const bobToken = bobLogin.json.data.accessToken as string;

      // Runner token must be rejected from linked-servers endpoints.
      const aliceSpaceId = regAlice.json.data.defaultSpace.id as string;
      const runnerTok = await officialServer.ctx.services.auth.mintRunnerAccessToken({
        userId: regAlice.json.data.user.id,
        spaceId: aliceSpaceId,
      });
      const runnerDenied = await apiJson(officialServer.baseUrl, '/api/v1/linked-servers', {
        token: runnerTok.token,
      });
      expect(runnerDenied.status).toBe(403);

      // Register Alice's self-hosted server on official node directory.
      const createRes = await apiJson(officialServer.baseUrl, '/api/v1/linked-servers', {
        method: 'POST',
        token: aliceToken,
        body: {
          name: 'Alice Home VPS <Main>',
          serverOrigin: `${selfHostedOrigin}/`,
          serverId: 'srv_alice_vps',
          oidcProviderId: 'wisle',
          allowAnyWisleUser: false,
        },
      });
      expect(createRes.status).toBe(201);
      const linkedServer = createRes.json.data.server;
      const clientSecret = createRes.json.data.oidcClientSecret as string;
      expect(linkedServer.serverOrigin).toBe(selfHostedOrigin);
      expect(linkedServer.oidcClientId).toMatch(/^woc_/);
      expect(clientSecret).toMatch(/^wos_/);
      expect(createRes.json.data.oidcEnvSnippet).toContain(`OIDC_ISSUER=${officialServer.baseUrl}`);
      expect(createRes.json.data.oidcEnvSnippet).toContain(`OIDC_CLIENT_ID=${linkedServer.oidcClientId}`);
      expect(createRes.json.data.oidcEnvSnippet).toContain(`OIDC_CLIENT_SECRET=${clientSecret}`);

      // Listing must never return clientSecret or hash.
      const listRes = await apiJson(officialServer.baseUrl, '/api/v1/linked-servers', {
        token: aliceToken,
      });
      expect(listRes.status).toBe(200);
      expect(listRes.json.data.enabled).toBe(true);
      expect(listRes.json.data.servers).toHaveLength(1);
      expect(JSON.stringify(listRes.json.data.servers)).not.toContain(clientSecret);

      // Start genuine self-hosted instance wired to official OIDC IdP.
      selfHostedServer = await startWisleCloudServer({
        config: {
          serverMode: 'self-hosted',
          serverId: 'srv_alice_vps',
          displayName: 'Alice Home VPS',
          authMethods: ['password', 'pkce', 'oidc'],
          externalOAuthProviders: [
            {
              id: 'wisle',
              name: 'Wisle Account',
              kind: 'oidc',
              clientId: linkedServer.oidcClientId,
              clientSecret,
              issuer: officialServer.baseUrl,
            },
          ],
          host: '127.0.0.1',
          port: selfHostedPort,
          sqlitePath: join(tmpRoot, 'self-hosted.sqlite'),
          runnerWorkspaceRoot: join(tmpRoot, 'self-hosted-spaces'),
          jwtSecret: 'selfhosted-fed-jwt-secret-at-least-32-chars-long',
          credentialsMasterKey: Buffer.alloc(32, 0x55),
        },
      });

      // Self-hosted mode keeps OIDC IdP disabled by default.
      const selfWellKnown = await fetch(`${selfHostedServer.baseUrl}/.well-known/openid-configuration`);
      expect(selfWellKnown.status).toBe(404);
      const selfLinkedDenied = await apiJson(selfHostedServer.baseUrl, '/api/v1/linked-servers', {
        method: 'POST',
        token: aliceToken,
        body: { name: 'Bad', serverOrigin: 'https://bad.example.com' },
      });
      expect(selfLinkedDenied.status).toBe(401);

      // Desktop starts external OIDC auth against self-hosted server.
      const desktopPkce = createPkcePair();
      const desktopCallback = 'http://127.0.0.1:48899/auth/callback';
      const startRes = await apiJson(
        selfHostedServer.baseUrl,
        `/api/v1/auth/external/wisle/start?redirect_uri=${encodeURIComponent(desktopCallback)}&code_challenge=${encodeURIComponent(desktopPkce.codeChallenge)}&code_challenge_method=S256&state=desk_state_alice`,
      );
      expect(startRes.status).toBe(200);
      const authorizeUrl = startRes.json.data.authorizeUrl as string;
      expect(authorizeUrl.startsWith(`${officialServer.baseUrl}/oidc/authorize?`)).toBe(true);

      // Verify GET /oidc/authorize HTML escaping & strict security headers.
      const authPageRes = await fetch(authorizeUrl);
      expect(authPageRes.status).toBe(200);
      expect(authPageRes.headers.get('x-frame-options')).toBe('DENY');
      expect(authPageRes.headers.get('cache-control')).toBe('no-store');
      expect(authPageRes.headers.get('content-security-policy')).toContain("default-src 'none'");
      expect(authPageRes.headers.get('content-security-policy')).toContain("frame-ancestors 'none'");
      const authHtml = await authPageRes.text();
      expect(authHtml).toContain('Alice Home VPS &lt;Main&gt;');
      expect(authHtml).not.toContain('<Main>');

      // Parse query params forwarded by selfHostedServer.
      const authParams = new URL(authorizeUrl).searchParams;

      // Runner token rejected at POST /oidc/authorize.
      const runnerOidcAuth = await fetch(`${officialServer.baseUrl}/oidc/authorize`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          authorization: `Bearer ${runnerTok.token}`,
        },
        body: JSON.stringify(Object.fromEntries(authParams.entries())),
      });
      expect(runnerOidcAuth.status).toBe(403);

      // Non-owner Bob blocked when allowAnyWisleUser=false.
      const bobDenied = await apiJson(officialServer.baseUrl, '/oidc/authorize', {
        method: 'POST',
        token: bobToken,
        body: Object.fromEntries(authParams.entries()),
      });
      expect(bobDenied.status).toBe(403);

      // Alice authorizes on officialServer -> redirects to selfHosted callback -> real OIDC token/JWKS/userinfo exchange!
      const aliceAuthRes = await apiJson(officialServer.baseUrl, '/oidc/authorize', {
        method: 'POST',
        token: aliceToken,
        body: Object.fromEntries(authParams.entries()),
      });
      expect(aliceAuthRes.status).toBe(200);
      const callbackToSelfHosted = aliceAuthRes.json.data.redirectUrl as string;
      expect(callbackToSelfHosted.startsWith(linkedServer.redirectUri)).toBe(true);

      const callbackRes = await fetch(callbackToSelfHosted, { redirect: 'manual' });
      expect(callbackRes.status).toBe(302);
      const desktopLocation = callbackRes.headers.get('location')!;
      expect(desktopLocation.startsWith(`${desktopCallback}?`)).toBe(true);
      const desktopCode = new URL(desktopLocation).searchParams.get('code')!;
      expect(new URL(desktopLocation).searchParams.get('state')).toBe('desk_state_alice');

      // Exchange desktop PKCE code at selfHostedServer for real session tokens!
      const selfTokenRes = await apiJson(selfHostedServer.baseUrl, '/api/v1/auth/oauth/token', {
        method: 'POST',
        body: {
          grantType: 'authorization_code',
          code: desktopCode,
          redirectUri: desktopCallback,
          clientId: 'wisle-client',
          codeVerifier: desktopPkce.codeVerifier,
        },
      });
      expect(selfTokenRes.status).toBe(200);
      const selfAliceToken = selfTokenRes.json.data.accessToken as string;
      // Password account on official had unverified email, so email was omitted & synthesized safely on selfHosted.
      expect(selfTokenRes.json.data.user.email).toMatch(/@users\.noreply\.wisle\.local$/);

      const selfMeRes = await apiJson(selfHostedServer.baseUrl, '/api/v1/auth/me', {
        token: selfAliceToken,
      });
      expect(selfMeRes.status).toBe(200);
      expect(selfMeRes.json.data.user.id).toBe(selfTokenRes.json.data.user.id);

      // Enable allowAnyWisleUser and complete Bob (verified GitHub user) federated login too.
      const patchRes = await apiJson(
        officialServer.baseUrl,
        `/api/v1/linked-servers/${linkedServer.id}`,
        {
          method: 'PATCH',
          token: aliceToken,
          body: { allowAnyWisleUser: true },
        },
      );
      expect(patchRes.status).toBe(200);
      expect(patchRes.json.data.server.allowAnyWisleUser).toBe(true);

      const bobPkce = createPkcePair();
      const bobStart = await apiJson(
        selfHostedServer.baseUrl,
        `/api/v1/auth/external/wisle/start?redirect_uri=${encodeURIComponent(desktopCallback)}&code_challenge=${encodeURIComponent(bobPkce.codeChallenge)}&code_challenge_method=S256&state=desk_state_bob`,
      );
      expect(bobStart.status).toBe(200);
      const bobAuthParams = Object.fromEntries(new URL(bobStart.json.data.authorizeUrl).searchParams.entries());
      const bobOidcAuth = await apiJson(officialServer.baseUrl, '/oidc/authorize', {
        method: 'POST',
        token: bobToken,
        body: bobAuthParams,
      });
      expect(bobOidcAuth.status).toBe(200);

      const bobCb = await fetch(bobOidcAuth.json.data.redirectUrl, { redirect: 'manual' });
      expect(bobCb.status).toBe(302);
      const bobDeskCode = new URL(bobCb.headers.get('location')!).searchParams.get('code')!;
      const bobSelfToken = await apiJson(selfHostedServer.baseUrl, '/api/v1/auth/oauth/token', {
        method: 'POST',
        body: {
          grantType: 'authorization_code',
          code: bobDeskCode,
          redirectUri: desktopCallback,
          clientId: 'wisle-client',
          codeVerifier: bobPkce.codeVerifier,
        },
      });
      expect(bobSelfToken.status).toBe(200);
      // Verified GitHub user preserves verified email across federation!
      expect(bobSelfToken.json.data.user.email).toBe('bob@verified.example.com');

      // Verify OIDC RS256 id_token + oidc:userinfo isolation + replay + verifier + secret rotation.
      const directPkce = createPkcePair();
      const directAuth = await apiJson(officialServer.baseUrl, '/oidc/authorize', {
        method: 'POST',
        token: aliceToken,
        body: {
          response_type: 'code',
          client_id: linkedServer.oidcClientId,
          redirect_uri: linkedServer.redirectUri,
          code_challenge: directPkce.codeChallenge,
          code_challenge_method: 'S256',
          state: 'direct_state',
          nonce: 'direct_nonce_123',
        },
      });
      expect(directAuth.status).toBe(200);
      const directCode = directAuth.json.data.code as string;

      // Wrong client_secret rejected 401
      const wrongSecretRes = await fetch(`${officialServer.baseUrl}/oidc/token`, {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          grant_type: 'authorization_code',
          code: directCode,
          redirect_uri: linkedServer.redirectUri,
          client_id: linkedServer.oidcClientId,
          client_secret: 'wos_wrong_secret',
          code_verifier: directPkce.codeVerifier,
        }).toString(),
      });
      expect(wrongSecretRes.status).toBe(401);

      // Wrong code_verifier rejected 400 (and doesn't burn code)
      const wrongVerifierRes = await fetch(`${officialServer.baseUrl}/oidc/token`, {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          grant_type: 'authorization_code',
          code: directCode,
          redirect_uri: linkedServer.redirectUri,
          client_id: linkedServer.oidcClientId,
          client_secret: clientSecret,
          code_verifier: createPkcePair().codeVerifier,
        }).toString(),
      });
      expect(wrongVerifierRes.status).toBe(400);

      // Valid token exchange succeeds cleanly
      const validTokenRes = await fetch(`${officialServer.baseUrl}/oidc/token`, {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          grant_type: 'authorization_code',
          code: directCode,
          redirect_uri: linkedServer.redirectUri,
          client_id: linkedServer.oidcClientId,
          client_secret: clientSecret,
          code_verifier: directPkce.codeVerifier,
        }).toString(),
      });
      expect(validTokenRes.status).toBe(200);
      const validTokJson = (await validTokenRes.json()) as {
        access_token: string;
        id_token: string;
      };
      const idHeader = decodeProtectedHeader(validTokJson.id_token);
      expect(idHeader.alg).toBe('RS256');
      const idPayload = decodeJwt(validTokJson.id_token);
      expect(idPayload.email_verified).toBe(false);
      expect(idPayload.email).toBeUndefined();

      // OIDC userinfo token cannot access normal Wisle /api/v1/auth/me!
      const spoofMe = await apiJson(officialServer.baseUrl, '/api/v1/auth/me', {
        token: validTokJson.access_token,
      });
      expect(spoofMe.status).toBe(401);

      // Reusing same code fails cleanly
      const replayRes = await fetch(`${officialServer.baseUrl}/oidc/token`, {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          grant_type: 'authorization_code',
          code: directCode,
          redirect_uri: linkedServer.redirectUri,
          client_id: linkedServer.oidcClientId,
          client_secret: clientSecret,
          code_verifier: directPkce.codeVerifier,
        }).toString(),
      });
      expect(replayRes.status).toBe(400);

      // Rotate secret invalidates old secret immediately & new secret works!
      const rotRes = await apiJson(
        officialServer.baseUrl,
        `/api/v1/linked-servers/${linkedServer.id}/rotate-secret`,
        { method: 'POST', token: aliceToken },
      );
      expect(rotRes.status).toBe(200);
      const newSecret = rotRes.json.data.oidcClientSecret as string;
      expect(newSecret).not.toBe(clientSecret);

      const pkceAfterRot = createPkcePair();
      const authAfterRot = await apiJson(officialServer.baseUrl, '/oidc/authorize', {
        method: 'POST',
        token: aliceToken,
        body: {
          response_type: 'code',
          client_id: linkedServer.oidcClientId,
          redirect_uri: linkedServer.redirectUri,
          code_challenge: pkceAfterRot.codeChallenge,
          code_challenge_method: 'S256',
          state: 'rot_state',
          nonce: 'rot_nonce',
        },
      });
      const oldSecRejected = await fetch(`${officialServer.baseUrl}/oidc/token`, {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          grant_type: 'authorization_code',
          code: authAfterRot.json.data.code,
          redirect_uri: linkedServer.redirectUri,
          client_id: linkedServer.oidcClientId,
          client_secret: clientSecret,
          code_verifier: pkceAfterRot.codeVerifier,
        }).toString(),
      });
      expect(oldSecRejected.status).toBe(401);

      const newSecAccepted = await fetch(`${officialServer.baseUrl}/oidc/token`, {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          grant_type: 'authorization_code',
          code: authAfterRot.json.data.code,
          redirect_uri: linkedServer.redirectUri,
          client_id: linkedServer.oidcClientId,
          client_secret: newSecret,
          code_verifier: pkceAfterRot.codeVerifier,
        }).toString(),
      });
      expect(newSecAccepted.status).toBe(200);

      // Record current kid before server restart & verify identical JWKS kid survives restart.
      const jwksBefore = (await (await fetch(`${officialServer.baseUrl}/.well-known/jwks.json`)).json()) as {
        keys: Array<{ kid: string }>;
      };
      expect(jwksBefore.keys).toHaveLength(1);
      const kidBefore = jwksBefore.keys[0]!.kid;

      // Restart official server on same SQLite & credentialsMasterKey WITH mounted external siteDir!
      const siteRoot = join(tmpRoot, 'site');
      mkdirSync(siteRoot, { recursive: true });
      writeFileSync(join(siteRoot, 'index.html'), '<!doctype html><title>SiteRoot</title>', 'utf8');
      await officialServer.close();
      officialServer = await startWisleCloudServer({
        config: {
          serverMode: 'official',
          serverId: 'srv_official_fed',
          displayName: 'Wisle Official Cloud',
          authMethods: ['password', 'pkce', 'github'],
          siteDir: siteRoot,
          host: '127.0.0.1',
          port: 0,
          sqlitePath: join(tmpRoot, 'official.sqlite'),
          runnerWorkspaceRoot: join(tmpRoot, 'official-spaces'),
          jwtSecret: 'official-fed-jwt-secret-at-least-32-chars-long-01',
          credentialsMasterKey: Buffer.alloc(32, 0x31),
        },
      });

      const jwksAfterRes = await fetch(`${officialServer.baseUrl}/.well-known/jwks.json`);
      expect(jwksAfterRes.status).toBe(200);
      const jwksAfter = (await jwksAfterRes.json()) as { keys: Array<{ kid: string }> };
      expect(jwksAfter.keys[0]!.kid).toBe(kidBefore);

      // Site hosting does not shadow /.well-known/openid-configuration or /oidc/authorize!
      const discWithSite = await fetch(`${officialServer.baseUrl}/.well-known/openid-configuration`);
      expect(discWithSite.status).toBe(200);
      const siteHomeRes = await fetch(`${officialServer.baseUrl}/`);
      expect(siteHomeRes.status).toBe(200);
      expect(await siteHomeRes.text()).toContain('SiteRoot');
    } finally {
      if (selfHostedServer) await selfHostedServer.close();
      await officialServer.close();
      rmSync(tmpRoot, { recursive: true, force: true });
    }
  });

  it('enforces origin validation, max 20 nodes limit, and idempotent PG 0007 migration', async () => {
    const tmpRoot = mkdtempSync(join(tmpdir(), 'wisle-fed-unit-'));
    const server = await startWisleCloudServer({
      config: {
        serverMode: 'official',
        serverId: 'srv_fed_limits',
        displayName: 'Wisle Official',
        authMethods: ['password', 'pkce'],
        host: '127.0.0.1',
        port: 0,
        sqlitePath: join(tmpRoot, 'db.sqlite'),
        runnerWorkspaceRoot: join(tmpRoot, 'spaces'),
        jwtSecret: 'official-fed-limits-secret-at-least-32-chars-01',
        credentialsMasterKey: Buffer.alloc(32, 0x32),
      },
    });

    try {
      const reg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
        method: 'POST',
        body: {
          username: 'limit_user',
          email: 'limit@example.com',
          password: 'Password123!',
        },
      });
      expect(reg.status).toBe(201);
      const token = reg.json.data.accessToken as string;

      // Reject non-origin paths/userinfo/unspecified hosts.
      for (const badOrigin of [
        'https://vps.example.com/subpath',
        'https://user:pass@vps.example.com',
        'http://0.0.0.0:8787',
        'ftp://vps.example.com',
      ]) {
        const bad = await apiJson(server.baseUrl, '/api/v1/linked-servers', {
          method: 'POST',
          token,
          body: { name: 'Bad', serverOrigin: badOrigin },
        });
        expect(bad.status, badOrigin).toBe(400);
      }

      // Max 20 linked servers per user + clean delete.
      const createdIds: string[] = [];
      for (let i = 0; i < 20; i += 1) {
        const res = await apiJson(server.baseUrl, '/api/v1/linked-servers', {
          method: 'POST',
          token,
          body: {
            name: `Node ${i}`,
            serverOrigin: `https://node-${i}.example.com`,
          },
        });
        expect(res.status).toBe(201);
        createdIds.push(res.json.data.server.id);
      }

      const overLimit = await apiJson(server.baseUrl, '/api/v1/linked-servers', {
        method: 'POST',
        token,
        body: {
          name: 'Node 20',
          serverOrigin: 'https://node-20.example.com',
        },
      });
      expect(overLimit.status).toBe(400);

      const del = await apiJson(server.baseUrl, `/api/v1/linked-servers/${createdIds[0]}`, {
        method: 'DELETE',
        token,
      });
      expect(del.status).toBe(200);

      // Config default check for WISLE_OIDC_IDP_ENABLED.
      expect(createConfig({ serverMode: 'official' }).oidcIdpEnabled).toBe(true);
      expect(createConfig({ serverMode: 'self-hosted' }).oidcIdpEnabled).toBe(false);
      expect(createConfig({ serverMode: 'self-hosted' }, { WISLE_OIDC_IDP_ENABLED: 'true' }).oidcIdpEnabled).toBe(true);

      // PostgreSQL migration 0007, 0009, 0010 idempotency & schema presence.
      const fakePg = createFakePgMigrationPool();
      const firstRun = await runPgMigrations(fakePg.pool);
      expect(firstRun.applied).toContain('0007_federated_nodes_and_oidc_idp');
      expect(firstRun.applied).toContain('0009_federation_oidc_provenance');
      expect(firstRun.applied).toContain('0010_auth_refresh_rotations');
      const secondRun = await runPgMigrations(fakePg.pool);
      expect(secondRun.skipped).toContain('0007_federated_nodes_and_oidc_idp');
      expect(secondRun.skipped).toContain('0009_federation_oidc_provenance');
      expect(secondRun.skipped).toContain('0010_auth_refresh_rotations');
      expect(pgSchema.pgUserLinkedServers).toBeDefined();
      expect(pgSchema.pgOidcIdpCodes).toBeDefined();
      expect(pgSchema.pgOidcIdpKeys).toBeDefined();
      expect(pgSchema.pgOidcIdpExternalStates).toBeDefined();
    } finally {
      await server.close();
      rmSync(tmpRoot, { recursive: true, force: true });
    }
  });

  it('completes OIDC federation via external GitHub OAuth when default official mode disables password login', async () => {
    const tmpRoot = mkdtempSync(join(tmpdir(), 'wisle-fed-ext-e2e-'));
    const mockGithubFetch: typeof fetch = async (input, init) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      if (url === 'https://github.com/login/oauth/access_token') {
        const bodyParams = new URLSearchParams(typeof init?.body === 'string' ? init.body : '');
        const code = bodyParams.get('code');
        return new Response(
          JSON.stringify({
            access_token: code === 'gh_other_code' ? 'gh_tok_other' : 'gh_tok_owner',
            token_type: 'bearer',
          }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );
      }
      if (url === 'https://api.github.com/user') {
        const headers = new Headers(init?.headers);
        const authHeader = headers.get('authorization') || '';
        const isOther = authHeader === 'Bearer gh_tok_other';
        return new Response(
          JSON.stringify({
            id: isOther ? 7002 : 7001,
            login: isOther ? 'other_gh' : 'owner_gh',
            name: isOther ? 'Other GitHub' : 'Owner GitHub',
          }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );
      }
      if (url === 'https://api.github.com/user/emails') {
        const headers = new Headers(init?.headers);
        const authHeader = headers.get('authorization') || '';
        const isOther = authHeader === 'Bearer gh_tok_other';
        return new Response(
          JSON.stringify([
            {
              email: isOther ? 'other@github-fed.example.com' : 'owner@github-fed.example.com',
              primary: true,
              verified: true,
            },
          ]),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );
      }
      throw new Error(`Unexpected external fetch URL: ${url}`);
    };

    // Intentionally omit authMethods override so default official mode ['pkce', 'github'] applies (password disabled).
    const officialServer = await startWisleCloudServer({
      externalOAuthFetch: mockGithubFetch,
      config: {
        serverMode: 'official',
        serverId: 'srv_official_ext',
        displayName: 'Wisle Official Cloud',
        githubClientId: 'gh_fed_client',
        githubClientSecret: 'gh_fed_secret',
        host: '127.0.0.1',
        port: 0,
        sqlitePath: join(tmpRoot, 'official.sqlite'),
        runnerWorkspaceRoot: join(tmpRoot, 'official-spaces'),
        jwtSecret: 'official-ext-fed-jwt-secret-at-least-32-chars',
        credentialsMasterKey: Buffer.alloc(32, 0x41),
      },
    });

    const selfHostedPort = await reserveLocalPort();
    const selfHostedOrigin = `http://127.0.0.1:${selfHostedPort}`;
    let selfHostedServer: Awaited<ReturnType<typeof startWisleCloudServer>> | null = null;

    try {
      expect(officialServer.ctx.config.authMethods).toEqual(['pkce', 'github']);

      // Owner logs into official server via external GitHub OAuth session mode.
      const ownerStart = await apiJson(officialServer.baseUrl, '/api/v1/auth/external/github/start');
      expect(ownerStart.status).toBe(200);
      const ownerExtState = ownerStart.json.data.state as string;
      const ownerLogin = await fetch(
        `${officialServer.baseUrl}/api/v1/auth/external/github/callback?state=${encodeURIComponent(ownerExtState)}&code=gh_owner_code&format=json`,
      );
      expect(ownerLogin.status).toBe(200);
      const ownerLoginJson = (await ownerLogin.json()) as { ok: boolean; data: { accessToken: string } };
      const ownerToken = ownerLoginJson.data.accessToken;

      const createRes = await apiJson(officialServer.baseUrl, '/api/v1/linked-servers', {
        method: 'POST',
        token: ownerToken,
        body: {
          name: 'Owner Default Official Node',
          serverOrigin: selfHostedOrigin,
          oidcProviderId: 'wisle',
          allowAnyWisleUser: false,
        },
      });
      expect(createRes.status).toBe(201);
      const linkedServer = createRes.json.data.server;
      const clientSecret = createRes.json.data.oidcClientSecret as string;

      selfHostedServer = await startWisleCloudServer({
        config: {
          serverMode: 'self-hosted',
          serverId: 'srv_owner_node',
          displayName: 'Owner Node',
          authMethods: ['pkce', 'oidc'],
          externalOAuthProviders: [
            {
              id: 'wisle',
              name: 'Wisle Account',
              kind: 'oidc',
              clientId: linkedServer.oidcClientId,
              clientSecret,
              issuer: officialServer.baseUrl,
            },
          ],
          host: '127.0.0.1',
          port: selfHostedPort,
          sqlitePath: join(tmpRoot, 'self-hosted.sqlite'),
          runnerWorkspaceRoot: join(tmpRoot, 'self-hosted-spaces'),
          jwtSecret: 'selfhosted-ext-fed-jwt-secret-at-least-32-chars',
          credentialsMasterKey: Buffer.alloc(32, 0x62),
        },
      });

      const desktopPkce = createPkcePair();
      const desktopCallback = 'http://127.0.0.1:48901/auth/callback';
      const selfStartRes = await apiJson(
        selfHostedServer.baseUrl,
        `/api/v1/auth/external/wisle/start?redirect_uri=${encodeURIComponent(desktopCallback)}&code_challenge=${encodeURIComponent(desktopPkce.codeChallenge)}&code_challenge_method=S256&state=desk_ext_1`,
      );
      expect(selfStartRes.status).toBe(200);
      const oidcAuthorizeUrl = selfStartRes.json.data.authorizeUrl as string;

      // GET /oidc/authorize renders external GitHub login button & frame-ancestors 'none', with NO password form.
      const oidcPageRes = await fetch(oidcAuthorizeUrl);
      expect(oidcPageRes.status).toBe(200);
      expect(oidcPageRes.headers.get('content-security-policy')).toContain("frame-ancestors 'none'");
      const oidcHtml = await oidcPageRes.text();
      expect(oidcHtml).toContain('/oidc/external/github/start?');
      expect(oidcHtml).toContain('使用 GitHub 登录并授权');
      expect(oidcHtml).not.toContain('name="password"');
      expect(oidcHtml).not.toContain('name="usernameOrEmail"');

      // Extract the exact /oidc/external/github/start href from the rendered HTML.
      const hrefMatch = /href="(\/oidc\/external\/github\/start\?[^"]+)"/.exec(oidcHtml);
      expect(hrefMatch).not.toBeNull();
      const extStartRelativeUrl = hrefMatch![1]!.replace(/&amp;/g, '&');

      // Non-owner GitHub callback returns 403 fail-closed in both JSON and HTML browser modes.
      const denyJsonStart = await fetch(`${officialServer.baseUrl}${extStartRelativeUrl}`, {
        redirect: 'manual',
      });
      expect(denyJsonStart.status).toBe(302);
      const denyUpstreamLoc = new URL(denyJsonStart.headers.get('location')!);
      expect(denyUpstreamLoc.origin).toBe('https://github.com');
      expect(denyUpstreamLoc.searchParams.get('redirect_uri')).toBe(
        `${officialServer.baseUrl}/api/v1/auth/external/github/callback`,
      );
      const denyStateJson = denyUpstreamLoc.searchParams.get('state')!;
      const denyJsonCb = await fetch(
        `${officialServer.baseUrl}/api/v1/auth/external/github/callback?state=${encodeURIComponent(denyStateJson)}&code=gh_other_code&format=json`,
      );
      expect(denyJsonCb.status).toBe(403);

      const denyHtmlStart = await fetch(`${officialServer.baseUrl}${extStartRelativeUrl}`, {
        redirect: 'manual',
      });
      const denyStateHtml = new URL(denyHtmlStart.headers.get('location')!).searchParams.get('state')!;
      const denyHtmlCb = await fetch(
        `${officialServer.baseUrl}/api/v1/auth/external/github/callback?state=${encodeURIComponent(denyStateHtml)}&code=gh_other_code`,
        { redirect: 'manual', headers: { accept: 'text/html' } },
      );
      expect(denyHtmlCb.status).toBe(403);
      expect(denyHtmlCb.headers.get('location')).toBeNull();
      expect(denyHtmlCb.headers.get('content-security-policy')).toContain("frame-ancestors 'none'");

      // Owner completes GitHub login through /oidc/external/github/start -> reused /api/v1/auth/external/github/callback -> 302 to self-hosted node.
      const allowStart = await fetch(`${officialServer.baseUrl}${extStartRelativeUrl}`, {
        redirect: 'manual',
      });
      expect(allowStart.status).toBe(302);
      const allowState = new URL(allowStart.headers.get('location')!).searchParams.get('state')!;
      const allowCb = await fetch(
        `${officialServer.baseUrl}/api/v1/auth/external/github/callback?state=${encodeURIComponent(allowState)}&code=gh_owner_code`,
        { redirect: 'manual' },
      );
      expect(allowCb.status).toBe(302);
      const backToSelfHosted = allowCb.headers.get('location')!;
      expect(backToSelfHosted.startsWith(`${linkedServer.redirectUri}?`)).toBe(true);
      expect(new URL(backToSelfHosted).searchParams.get('code')).toMatch(/^oidc_ac_/);

      // Self-hosted exchanges OIDC code, verifies RS256 id_token + userinfo, and issues desktop PKCE code.
      const selfCbRes = await fetch(backToSelfHosted, { redirect: 'manual' });
      expect(selfCbRes.status).toBe(302);
      const deskRedirect = selfCbRes.headers.get('location')!;
      expect(deskRedirect.startsWith(`${desktopCallback}?`)).toBe(true);
      const deskCode = new URL(deskRedirect).searchParams.get('code')!;
      expect(new URL(deskRedirect).searchParams.get('state')).toBe('desk_ext_1');

      const selfTokenRes = await apiJson(selfHostedServer.baseUrl, '/api/v1/auth/oauth/token', {
        method: 'POST',
        body: {
          grantType: 'authorization_code',
          code: deskCode,
          redirectUri: desktopCallback,
          clientId: 'wisle-client',
          codeVerifier: desktopPkce.codeVerifier,
        },
      });
      expect(selfTokenRes.status).toBe(200);
      expect(selfTokenRes.json.data.user.email).toBe('owner@github-fed.example.com');

      const selfMeRes = await apiJson(selfHostedServer.baseUrl, '/api/v1/auth/me', {
        token: selfTokenRes.json.data.accessToken as string,
      });
      expect(selfMeRes.status).toBe(200);
      expect(selfMeRes.json.data.user.email).toBe('owner@github-fed.example.com');

      // Mid-flight linked-server deletion must fail closed (400), never downgrade to session login!
      const staleStart = await fetch(`${officialServer.baseUrl}${extStartRelativeUrl}`, {
        redirect: 'manual',
      });
      expect(staleStart.status).toBe(302);
      const staleState = new URL(staleStart.headers.get('location')!).searchParams.get('state')!;
      const delRes = await apiJson(
        officialServer.baseUrl,
        `/api/v1/linked-servers/${linkedServer.id}`,
        { method: 'DELETE', token: ownerToken },
      );
      expect(delRes.status).toBe(200);

      const staleCb = await fetch(
        `${officialServer.baseUrl}/api/v1/auth/external/github/callback?state=${encodeURIComponent(staleState)}&code=gh_owner_code&format=json`,
      );
      expect(staleCb.status).toBe(400);
    } finally {
      if (selfHostedServer) await selfHostedServer.close();
      await officialServer.close();
      rmSync(tmpRoot, { recursive: true, force: true });
    }
  });

  it('propagates current session provenance through Wisle federation OIDC so password login cannot unlock downstream email-allowlisted admin endpoints', async () => {
    const tmpRoot = mkdtempSync(join(tmpdir(), 'wisle-fed-prov-e2e-'));
    const adminEmail = 'alice-fed-admin@corp.example.com';

    const mockGithubFetch: typeof fetch = async (input) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      if (url === 'https://github.com/login/oauth/access_token') {
        return new Response(
          JSON.stringify({ access_token: 'gh_tok_alice_fed', token_type: 'bearer' }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );
      }
      if (url === 'https://api.github.com/user') {
        return new Response(
          JSON.stringify({
            id: 9101,
            login: 'alice_fed_gh',
            name: 'Alice Fed Admin',
          }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );
      }
      if (url === 'https://api.github.com/user/emails') {
        return new Response(
          JSON.stringify([{ email: adminEmail, primary: true, verified: true }]),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );
      }
      throw new Error(`Unexpected external fetch URL: ${url}`);
    };

    const officialServer = await startWisleCloudServer({
      externalOAuthFetch: mockGithubFetch,
      config: {
        serverMode: 'official',
        serverId: 'srv_official_prov',
        displayName: 'Wisle Official Provenance',
        authMethods: ['password', 'pkce', 'github'],
        githubClientId: 'gh_prov_client',
        githubClientSecret: 'gh_prov_secret',
        host: '127.0.0.1',
        port: 0,
        sqlitePath: join(tmpRoot, 'official.sqlite'),
        runnerWorkspaceRoot: join(tmpRoot, 'official-spaces'),
        jwtSecret: 'official-fed-prov-jwt-secret-at-least-32-chars',
        credentialsMasterKey: Buffer.alloc(32, 0x71),
      },
    });

    const selfHostedPort = await reserveLocalPort();
    const selfHostedOrigin = `http://127.0.0.1:${selfHostedPort}`;
    let selfHostedServer: Awaited<ReturnType<typeof startWisleCloudServer>> | null = null;

    try {
      // 1. User signs in via verified GitHub email matching downstream adminEmails, then also sets a password
      const ghLinkStart = await apiJson(officialServer.baseUrl, '/api/v1/auth/external/github/start');
      expect(ghLinkStart.status).toBe(200);
      const ghLinkCb = await fetch(
        `${officialServer.baseUrl}/api/v1/auth/external/github/callback?state=${encodeURIComponent(ghLinkStart.json.data.state)}&code=gh_alice_link&format=json`,
      );
      expect(ghLinkCb.status).toBe(200);
      const ghLinkJson = (await ghLinkCb.json()) as {
        ok: boolean;
        data: { accessToken: string; user: { id: string } };
      };
      const ghBearer = ghLinkJson.data.accessToken;

      const setPwdRes = await apiJson(officialServer.baseUrl, '/api/v1/auth/password', {
        method: 'POST',
        token: ghBearer,
        body: { newPassword: 'Password123!' },
      });
      expect(setPwdRes.status).toBe(200);

      const pwdLogin = await apiJson(officialServer.baseUrl, '/api/v1/auth/login', {
        method: 'POST',
        body: {
          usernameOrEmail: adminEmail,
          password: 'Password123!',
        },
      });
      expect(pwdLogin.status).toBe(200);
      expect(pwdLogin.json.data.user.id).toBe(ghLinkJson.data.user.id);
      const pwdBearer = pwdLogin.json.data.accessToken as string;

      const createRes = await apiJson(officialServer.baseUrl, '/api/v1/linked-servers', {
        method: 'POST',
        token: pwdBearer,
        body: {
          name: 'Self-Hosted Admin Node',
          serverOrigin: selfHostedOrigin,
          oidcProviderId: 'wisle',
          allowAnyWisleUser: true,
        },
      });
      expect(createRes.status).toBe(201);
      const linkedServer = createRes.json.data.server;
      const clientSecret = createRes.json.data.oidcClientSecret as string;

      selfHostedServer = await startWisleCloudServer({
        config: {
          serverMode: 'self-hosted',
          serverId: 'srv_self_admin_prov',
          displayName: 'Self-Hosted Node',
          authMethods: ['pkce', 'oidc'],
          adminEmails: [adminEmail],
          externalOAuthProviders: [
            {
              id: 'wisle',
              name: 'Wisle Account',
              kind: 'oidc',
              clientId: linkedServer.oidcClientId,
              clientSecret,
              issuer: officialServer.baseUrl,
            },
          ],
          host: '127.0.0.1',
          port: selfHostedPort,
          sqlitePath: join(tmpRoot, 'self-hosted.sqlite'),
          runnerWorkspaceRoot: join(tmpRoot, 'self-hosted-spaces'),
          jwtSecret: 'selfhosted-fed-prov-jwt-secret-at-least-32-chars',
          credentialsMasterKey: Buffer.alloc(32, 0x72),
        },
      });

      const desktopCallback = 'http://127.0.0.1:48922/auth/callback';

      // 2a. Authorize via password form -> IdP claims MUST report password provenance & unverified email; downstream admin rejected 403
      const pwdDirectPkce = createPkcePair();
      const pwdFormAuth = await apiJson(officialServer.baseUrl, '/oidc/authorize', {
        method: 'POST',
        body: {
          response_type: 'code',
          client_id: linkedServer.oidcClientId,
          redirect_uri: linkedServer.redirectUri,
          code_challenge: pwdDirectPkce.codeChallenge,
          code_challenge_method: 'S256',
          state: 'pwd_direct_state',
          nonce: 'pwd_direct_nonce',
          usernameOrEmail: adminEmail,
          password: 'Password123!',
        },
      });
      expect(pwdFormAuth.status).toBe(200);
      const pwdDirectTokRes = await fetch(`${officialServer.baseUrl}/oidc/token`, {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          grant_type: 'authorization_code',
          code: pwdFormAuth.json.data.code,
          redirect_uri: linkedServer.redirectUri,
          client_id: linkedServer.oidcClientId,
          client_secret: clientSecret,
          code_verifier: pwdDirectPkce.codeVerifier,
        }).toString(),
      });
      expect(pwdDirectTokRes.status).toBe(200);
      const pwdDirectTok = (await pwdDirectTokRes.json()) as {
        access_token: string;
        id_token: string;
      };
      const pwdIdClaims = decodeJwt(pwdDirectTok.id_token);
      expect(pwdIdClaims.email_verified).toBe(false);
      expect(pwdIdClaims.email).toBeUndefined();
      expect(pwdIdClaims.wisle_auth_method).toBe('password');
      expect(pwdIdClaims.wisle_admin_verified_email).toBeUndefined();

      const pwdUserInfoRes = await fetch(`${officialServer.baseUrl}/oidc/userinfo`, {
        headers: { authorization: `Bearer ${pwdDirectTok.access_token}` },
      });
      expect(pwdUserInfoRes.status).toBe(200);
      const pwdUserInfo = (await pwdUserInfoRes.json()) as Record<string, unknown>;
      expect(pwdUserInfo.email_verified).toBe(false);
      expect(pwdUserInfo.email).toBeUndefined();
      expect(pwdUserInfo.wisle_auth_method).toBe('password');
      expect(pwdUserInfo.wisle_admin_verified_email).toBeUndefined();

      // 2b. Full E2E via password Bearer -> self-hosted node MUST reject /admin/session with 403
      const deskPwdPkce = createPkcePair();
      const selfPwdStart = await apiJson(
        selfHostedServer.baseUrl,
        `/api/v1/auth/external/wisle/start?redirect_uri=${encodeURIComponent(desktopCallback)}&code_challenge=${encodeURIComponent(deskPwdPkce.codeChallenge)}&code_challenge_method=S256&state=desk_pwd_state`,
      );
      expect(selfPwdStart.status).toBe(200);
      const pwdOidcParams = Object.fromEntries(
        new URL(selfPwdStart.json.data.authorizeUrl).searchParams.entries(),
      );
      const pwdBearerAuth = await apiJson(officialServer.baseUrl, '/oidc/authorize', {
        method: 'POST',
        token: pwdBearer,
        body: pwdOidcParams,
      });
      expect(pwdBearerAuth.status).toBe(200);
      const selfPwdCb = await fetch(pwdBearerAuth.json.data.redirectUrl, { redirect: 'manual' });
      expect(selfPwdCb.status).toBe(302);
      const deskPwdCode = new URL(selfPwdCb.headers.get('location')!).searchParams.get('code')!;
      const selfPwdTok = await apiJson(selfHostedServer.baseUrl, '/api/v1/auth/oauth/token', {
        method: 'POST',
        body: {
          grantType: 'authorization_code',
          code: deskPwdCode,
          redirectUri: desktopCallback,
          clientId: 'wisle-client',
          codeVerifier: deskPwdPkce.codeVerifier,
        },
      });
      expect(selfPwdTok.status).toBe(200);
      expect(selfPwdTok.json.data.user.email).toMatch(/@users\.noreply\.wisle\.local$/);
      const selfPwdAdmin = await apiJson(selfHostedServer.baseUrl, '/api/v1/admin/session', {
        token: selfPwdTok.json.data.accessToken as string,
      });
      expect(selfPwdAdmin.status).toBe(403);

      // 3a. Authorize via GitHub OAuth Bearer -> IdP emits verified external_oauth provenance -> downstream admin GRANTED 200
      const deskGhBearerPkce = createPkcePair();
      const selfGhBearerStart = await apiJson(
        selfHostedServer.baseUrl,
        `/api/v1/auth/external/wisle/start?redirect_uri=${encodeURIComponent(desktopCallback)}&code_challenge=${encodeURIComponent(deskGhBearerPkce.codeChallenge)}&code_challenge_method=S256&state=desk_gh_bearer`,
      );
      const ghOidcParams = Object.fromEntries(
        new URL(selfGhBearerStart.json.data.authorizeUrl).searchParams.entries(),
      );
      const ghBearerAuth = await apiJson(officialServer.baseUrl, '/oidc/authorize', {
        method: 'POST',
        token: ghBearer,
        body: ghOidcParams,
      });
      expect(ghBearerAuth.status).toBe(200);
      const selfGhBearerCb = await fetch(ghBearerAuth.json.data.redirectUrl, { redirect: 'manual' });
      const deskGhBearerCode = new URL(selfGhBearerCb.headers.get('location')!).searchParams.get('code')!;
      const selfGhBearerTok = await apiJson(selfHostedServer.baseUrl, '/api/v1/auth/oauth/token', {
        method: 'POST',
        body: {
          grantType: 'authorization_code',
          code: deskGhBearerCode,
          redirectUri: desktopCallback,
          clientId: 'wisle-client',
          codeVerifier: deskGhBearerPkce.codeVerifier,
        },
      });
      expect(selfGhBearerTok.status).toBe(200);
      const selfGhBearerAdmin = await apiJson(selfHostedServer.baseUrl, '/api/v1/admin/session', {
        token: selfGhBearerTok.json.data.accessToken as string,
      });
      expect(selfGhBearerAdmin.status).toBe(200);

      // 3b. Authorize via /oidc/external/github/start bridge -> external_oauth provenance preserved -> downstream admin GRANTED 200
      const deskGhBridgePkce = createPkcePair();
      const selfGhBridgeStart = await apiJson(
        selfHostedServer.baseUrl,
        `/api/v1/auth/external/wisle/start?redirect_uri=${encodeURIComponent(desktopCallback)}&code_challenge=${encodeURIComponent(deskGhBridgePkce.codeChallenge)}&code_challenge_method=S256&state=desk_gh_bridge`,
      );
      const authorizeHtmlRes = await fetch(selfGhBridgeStart.json.data.authorizeUrl);
      const authorizeHtml = await authorizeHtmlRes.text();
      const hrefMatch = /href="(\/oidc\/external\/github\/start\?[^"]+)"/.exec(authorizeHtml);
      expect(hrefMatch).not.toBeNull();
      const bridgeStart = await fetch(
        `${officialServer.baseUrl}${hrefMatch![1]!.replace(/&amp;/g, '&')}`,
        { redirect: 'manual' },
      );
      expect(bridgeStart.status).toBe(302);
      const bridgeState = new URL(bridgeStart.headers.get('location')!).searchParams.get('state')!;
      const bridgeCb = await fetch(
        `${officialServer.baseUrl}/api/v1/auth/external/github/callback?state=${encodeURIComponent(bridgeState)}&code=gh_bridge_code`,
        { redirect: 'manual' },
      );
      expect(bridgeCb.status).toBe(302);
      const selfBridgeCb = await fetch(bridgeCb.headers.get('location')!, { redirect: 'manual' });
      expect(selfBridgeCb.status).toBe(302);
      const deskBridgeCode = new URL(selfBridgeCb.headers.get('location')!).searchParams.get('code')!;
      const selfBridgeTok = await apiJson(selfHostedServer.baseUrl, '/api/v1/auth/oauth/token', {
        method: 'POST',
        body: {
          grantType: 'authorization_code',
          code: deskBridgeCode,
          redirectUri: desktopCallback,
          clientId: 'wisle-client',
          codeVerifier: deskGhBridgePkce.codeVerifier,
        },
      });
      expect(selfBridgeTok.status).toBe(200);
      const selfBridgeAdmin = await apiJson(selfHostedServer.baseUrl, '/api/v1/admin/session', {
        token: selfBridgeTok.json.data.accessToken as string,
      });
      expect(selfBridgeAdmin.status).toBe(200);

      // 3c. Reverse order: clear local self-hosted sub mapping & re-login via GitHub first (persists adminEmail locally),
      // then re-authorize via password -> password federation MUST still get 403!
      const selfSqlite = (selfHostedServer.ctx.dbHandle as any).rawSqlite;
      selfSqlite.prepare('DELETE FROM external_identities').run();
      selfSqlite.prepare('DELETE FROM users').run();

      const ghFirstPkce = createPkcePair();
      const ghFirstStart = await apiJson(
        selfHostedServer.baseUrl,
        `/api/v1/auth/external/wisle/start?redirect_uri=${encodeURIComponent(desktopCallback)}&code_challenge=${encodeURIComponent(ghFirstPkce.codeChallenge)}&code_challenge_method=S256&state=gh_first_state`,
      );
      const ghFirstAuth = await apiJson(officialServer.baseUrl, '/oidc/authorize', {
        method: 'POST',
        token: ghBearer,
        body: Object.fromEntries(new URL(ghFirstStart.json.data.authorizeUrl).searchParams.entries()),
      });
      const ghFirstCb = await fetch(ghFirstAuth.json.data.redirectUrl, { redirect: 'manual' });
      const ghFirstTok = await apiJson(selfHostedServer.baseUrl, '/api/v1/auth/oauth/token', {
        method: 'POST',
        body: {
          grantType: 'authorization_code',
          code: new URL(ghFirstCb.headers.get('location')!).searchParams.get('code')!,
          redirectUri: desktopCallback,
          clientId: 'wisle-client',
          codeVerifier: ghFirstPkce.codeVerifier,
        },
      });
      expect(ghFirstTok.status).toBe(200);
      expect(ghFirstTok.json.data.user.email).toBe(adminEmail);
      expect(
        (
          await apiJson(selfHostedServer.baseUrl, '/api/v1/admin/session', {
            token: ghFirstTok.json.data.accessToken as string,
          })
        ).status,
      ).toBe(200);

      const pwdAfterGhPkce = createPkcePair();
      const pwdAfterGhStart = await apiJson(
        selfHostedServer.baseUrl,
        `/api/v1/auth/external/wisle/start?redirect_uri=${encodeURIComponent(desktopCallback)}&code_challenge=${encodeURIComponent(pwdAfterGhPkce.codeChallenge)}&code_challenge_method=S256&state=pwd_after_gh`,
      );
      const pwdAfterGhAuth = await apiJson(officialServer.baseUrl, '/oidc/authorize', {
        method: 'POST',
        token: pwdBearer,
        body: Object.fromEntries(
          new URL(pwdAfterGhStart.json.data.authorizeUrl).searchParams.entries(),
        ),
      });
      const pwdAfterGhCb = await fetch(pwdAfterGhAuth.json.data.redirectUrl, { redirect: 'manual' });
      const pwdAfterGhTok = await apiJson(selfHostedServer.baseUrl, '/api/v1/auth/oauth/token', {
        method: 'POST',
        body: {
          grantType: 'authorization_code',
          code: new URL(pwdAfterGhCb.headers.get('location')!).searchParams.get('code')!,
          redirectUri: desktopCallback,
          clientId: 'wisle-client',
          codeVerifier: pwdAfterGhPkce.codeVerifier,
        },
      });
      expect(pwdAfterGhTok.status).toBe(200);
      expect(
        (
          await apiJson(selfHostedServer.baseUrl, '/api/v1/admin/session', {
            token: pwdAfterGhTok.json.data.accessToken as string,
          })
        ).status,
      ).toBe(403);
    } finally {
      if (selfHostedServer) await selfHostedServer.close();
      await officialServer.close();
      rmSync(tmpRoot, { recursive: true, force: true });
    }
  });
});
