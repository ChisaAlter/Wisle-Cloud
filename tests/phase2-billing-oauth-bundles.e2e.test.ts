import { createHash } from 'node:crypto';
import { existsSync } from 'node:fs';
import { gunzipSync, gzipSync } from 'node:zlib';
import { exportJWK, generateKeyPair, SignJWT } from 'jose';
import { describe, expect, it } from 'vitest';
import WebSocket from 'ws';
import { createConfig } from '../src/config.js';
import { computeBundleSha256, type BundleManifestV1 } from '../src/modules/runtime/bundle-service.js';
import {
  apiJson,
  createPkcePair,
  nextWsJson,
  waitForWsOpen,
  withTempCloudServer,
} from './helpers.js';

function makeJsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json' },
  });
}

describe('Wisle-Cloud Wave 3: Billing, External OAuth/OIDC & Portable Session Bundle v1', () => {
  it('supports idempotent topup, usage deduction, ledger pagination, RBAC, and fail-closed 402 QUOTA_EXCEEDED', async () => {
    await withTempCloudServer({ config: { billingEnabled: true } }, async ({ server, tmpDir }) => {
      const ownerReg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
        method: 'POST',
        body: { username: 'billowner', email: 'billowner@example.com', password: 'password123' },
      });
      const memberReg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
        method: 'POST',
        body: { username: 'billmember', email: 'billmember@example.com', password: 'password123' },
      });
      const viewerReg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
        method: 'POST',
        body: { username: 'billviewer', email: 'billviewer@example.com', password: 'password123' },
      });

      const ownerToken = ownerReg.json.data.accessToken as string;
      const memberToken = memberReg.json.data.accessToken as string;
      const memberId = memberReg.json.data.user.id as string;
      const viewerToken = viewerReg.json.data.accessToken as string;
      const viewerId = viewerReg.json.data.user.id as string;

      const spaceRes = await apiJson(server.baseUrl, '/api/v1/spaces', {
        method: 'POST',
        token: ownerToken,
        body: { name: 'Billing Team Space', maxMembers: 5 },
      });
      const spaceId = spaceRes.json.data.id as string;
      await apiJson(server.baseUrl, `/api/v1/spaces/${spaceId}/members`, {
        method: 'POST',
        token: ownerToken,
        body: { userId: memberId, role: 'member' },
      });
      await apiJson(server.baseUrl, `/api/v1/spaces/${spaceId}/members`, {
        method: 'POST',
        token: ownerToken,
        body: { userId: viewerId, role: 'viewer' },
      });

      // Unauthenticated billing endpoints rejected
      const unauth = await apiJson(server.baseUrl, '/api/v1/billing/account');
      expect(unauth.status).toBe(401);

      // Initial billing account summary
      const initAcct = await apiJson(server.baseUrl, '/api/v1/billing/account', { token: ownerToken });
      expect(initAcct.status).toBe(200);
      expect(initAcct.json.data).toMatchObject({
        balanceCents: 0,
        currency: 'USD',
        quotaLimitCents: null,
        usedThisPeriodCents: 0,
        status: 'active',
      });

      // Usage with 0 balance fails closed with 402 QUOTA_EXCEEDED
      const emptyUsage = await apiJson(server.baseUrl, '/api/v1/billing/usage', {
        method: 'POST',
        token: ownerToken,
        body: { spaceId, provider: 'deepseek', model: 'deepseek-chat', inputTokens: 1000, costCents: 50 },
      });
      expect(emptyUsage.status).toBe(402);
      expect(emptyUsage.json.error.code).toBe('QUOTA_EXCEEDED');

      // Non-owner member cannot mutate owner's Space quota or top up owner's Space account
      const memberQuotaAttempt = await apiJson(server.baseUrl, '/api/v1/billing/quota', {
        method: 'POST',
        token: memberToken,
        body: { spaceId, quotaLimitCents: 999999 },
      });
      expect(memberQuotaAttempt.status).toBe(403);
      expect(memberQuotaAttempt.json.error.code).toBe('RBAC_SPACE_ACCESS_DENIED');

      // Idempotent topup: duplicate idempotencyKey returns identical balance without double-crediting
      const topup1 = await apiJson(server.baseUrl, '/api/v1/billing/topup', {
        method: 'POST',
        token: ownerToken,
        body: { amountCents: 1000, idempotencyKey: 'topup_key_001', description: 'Initial credit' },
      });
      expect(topup1.status).toBe(200);
      expect(topup1.json.data.balanceCents).toBe(1000);
      expect(topup1.json.data.replayed).toBe(false);

      const topupReplay = await apiJson(server.baseUrl, '/api/v1/billing/topup', {
        method: 'POST',
        token: ownerToken,
        body: { amountCents: 1000, idempotencyKey: 'topup_key_001', description: 'Retry credit' },
      });
      expect(topupReplay.status).toBe(200);
      expect(topupReplay.json.data.balanceCents).toBe(1000);
      expect(topupReplay.json.data.replayed).toBe(true);
      expect(topupReplay.json.data.ledgerEntry.id).toBe(topup1.json.data.ledgerEntry.id);

      // Conflicting payload with same idempotencyKey rejected
      const topupConflict = await apiJson(server.baseUrl, '/api/v1/billing/topup', {
        method: 'POST',
        token: ownerToken,
        body: { amountCents: 2000, idempotencyKey: 'topup_key_001' },
      });
      expect(topupConflict.status).toBe(409);

      // Set period quota cap to 600 cents
      const setQuota = await apiJson(server.baseUrl, '/api/v1/billing/quota', {
        method: 'POST',
        token: ownerToken,
        body: { quotaLimitCents: 600 },
      });
      expect(setQuota.status).toBe(200);
      expect(setQuota.json.data.quotaLimitCents).toBe(600);

      // Viewer cannot record usage on team space (403 RBAC before billing)
      const viewerUsage = await apiJson(server.baseUrl, '/api/v1/billing/usage', {
        method: 'POST',
        token: viewerToken,
        body: { spaceId, costCents: 10 },
      });
      expect(viewerUsage.status).toBe(403);
      expect(viewerUsage.json.error.code).toBe('RBAC_SPACE_ACCESS_DENIED');

      // Member records LLM token usage (250 cents) + sandbox duration usage (200 cents) against space owner's quota
      const u1 = await apiJson(server.baseUrl, '/api/v1/billing/usage', {
        method: 'POST',
        token: memberToken,
        body: {
          spaceId,
          kind: 'llm_tokens',
          provider: 'deepseek',
          model: 'deepseek-reasoner',
          inputTokens: 12000,
          outputTokens: 4000,
          costCents: 250,
          idempotencyKey: 'usg_001',
        },
      });
      expect(u1.status).toBe(200);
      expect(u1.json.data.balanceCents).toBe(750);
      expect(u1.json.data.usedThisPeriodCents).toBe(250);

      // Usage idempotency replay does not double-charge
      const u1Replay = await apiJson(server.baseUrl, '/api/v1/billing/usage', {
        method: 'POST',
        token: memberToken,
        body: {
          spaceId,
          kind: 'llm_tokens',
          provider: 'deepseek',
          model: 'deepseek-reasoner',
          inputTokens: 12000,
          outputTokens: 4000,
          costCents: 250,
          idempotencyKey: 'usg_001',
        },
      });
      expect(u1Replay.status).toBe(200);
      expect(u1Replay.json.data.balanceCents).toBe(750);
      expect(u1Replay.json.data.replayed).toBe(true);

      const u2 = await apiJson(server.baseUrl, '/api/v1/billing/usage', {
        method: 'POST',
        token: memberToken,
        body: {
          spaceId,
          kind: 'sandbox_time',
          sandboxSeconds: 180,
          costCents: 200,
        },
      });
      expect(u2.status).toBe(200);
      expect(u2.json.data.balanceCents).toBe(550);
      expect(u2.json.data.usedThisPeriodCents).toBe(450);

      // Usage exceeding quotaLimitCents (450 + 200 = 650 > 600) fails closed with 402
      const overQuota = await apiJson(server.baseUrl, '/api/v1/billing/usage', {
        method: 'POST',
        token: memberToken,
        body: { spaceId, costCents: 200 },
      });
      expect(overQuota.status).toBe(402);
      expect(overQuota.json.error.code).toBe('QUOTA_EXCEEDED');

      // Exhaust remaining 150 cents of period quota -> runtime/start and sessions/create must fail closed with 402
      const u3 = await apiJson(server.baseUrl, '/api/v1/billing/usage', {
        method: 'POST',
        token: ownerToken,
        body: { spaceId, costCents: 150 },
      });
      expect(u3.status).toBe(200);
      expect(u3.json.data.usedThisPeriodCents).toBe(600);
      expect(u3.json.data.balanceCents).toBe(400);

      const blockedRuntime = await apiJson(server.baseUrl, `/api/v1/spaces/${spaceId}/runtime/start`, {
        method: 'POST',
        token: ownerToken,
        body: { mode: 'cloud_sandbox' },
      });
      expect(blockedRuntime.status).toBe(402);
      expect(blockedRuntime.json.error.code).toBe('QUOTA_EXCEEDED');

      const blockedSession = await apiJson(server.baseUrl, `/api/v1/spaces/${spaceId}/sessions`, {
        method: 'POST',
        token: ownerToken,
        body: { title: 'Blocked by quota' },
      });
      expect(blockedSession.status).toBe(402);
      expect(blockedSession.json.error.code).toBe('QUOTA_EXCEEDED');

      // Viewer still receives 403 RBAC before quota check
      const viewerBlocked = await apiJson(server.baseUrl, `/api/v1/spaces/${spaceId}/sessions`, {
        method: 'POST',
        token: viewerToken,
        body: { title: 'Viewer blocked' },
      });
      expect(viewerBlocked.status).toBe(403);
      expect(viewerBlocked.json.error.code).toBe('RBAC_SPACE_ACCESS_DENIED');

      // Raise quota limit and drain balance to 0 -> runtime/start blocked with 402 until topped up
      await apiJson(server.baseUrl, '/api/v1/billing/quota', {
        method: 'POST',
        token: ownerToken,
        body: { quotaLimitCents: 2000 },
      });
      const drain = await apiJson(server.baseUrl, '/api/v1/billing/usage', {
        method: 'POST',
        token: ownerToken,
        body: { spaceId, costCents: 400 },
      });
      expect(drain.status).toBe(200);
      expect(drain.json.data.balanceCents).toBe(0);

      const blockedEmptyBalance = await apiJson(
        server.baseUrl,
        `/api/v1/spaces/${spaceId}/sessions`,
        { method: 'POST', token: ownerToken, body: { title: 'Empty balance' } },
      );
      expect(blockedEmptyBalance.status).toBe(402);
      expect(blockedEmptyBalance.json.error.code).toBe('QUOTA_EXCEEDED');

      // Top up restores execution
      await apiJson(server.baseUrl, '/api/v1/billing/topup', {
        method: 'POST',
        token: ownerToken,
        body: { amountCents: 500, idempotencyKey: 'topup_restore_002' },
      });
      const okSession = await apiJson(server.baseUrl, `/api/v1/spaces/${spaceId}/sessions`, {
        method: 'POST',
        token: ownerToken,
        body: { title: 'Restored session' },
      });
      expect(okSession.status).toBe(201);

      // Usage without explicit costCents computes deterministic token+sandbox cost
      const computedUsage = await apiJson(server.baseUrl, '/api/v1/billing/usage', {
        method: 'POST',
        token: ownerToken,
        body: {
          spaceId,
          inputTokens: 2000,
          outputTokens: 1000,
          sandboxSeconds: 60,
        },
      });
      expect(computedUsage.status).toBe(200);
      expect(computedUsage.json.data.usageRecord.kind).toBe('mixed');
      expect(computedUsage.json.data.usageRecord.costCents).toBeGreaterThan(0);

      // Suspending account blocks appendEvent with 402
      await apiJson(server.baseUrl, '/api/v1/billing/quota', {
        method: 'POST',
        token: ownerToken,
        body: { status: 'suspended' },
      });
      const suspendedEvt = await apiJson(
        server.baseUrl,
        `/api/v1/spaces/${spaceId}/sessions/${okSession.json.data.sessionId}/events`,
        {
          method: 'POST',
          token: ownerToken,
          body: { type: 'user/message', data: { text: 'blocked' }, surfaceOp: 'append' },
        },
      );
      expect(suspendedEvt.status).toBe(402);
      expect(suspendedEvt.json.error.code).toBe('QUOTA_EXCEEDED');

      // Ledger pagination check (7 entries: 2 topups + 5 usage records, newest first)
      const page1 = await apiJson(server.baseUrl, '/api/v1/billing/ledger?limit=2&offset=0', {
        token: ownerToken,
      });
      const page2 = await apiJson(server.baseUrl, '/api/v1/billing/ledger?limit=2&offset=2', {
        token: ownerToken,
      });
      expect(page1.status).toBe(200);
      expect(page1.json.data.total).toBe(7);
      expect(page1.json.data.items).toHaveLength(2);
      expect(page1.json.data.items[0].kind).toBe('usage');
      expect(page1.json.data.items[1].kind).toBe('topup');
      expect(page1.json.data.items[1].amountCents).toBe(500);
      expect(page2.json.data.items).toHaveLength(2);
      expect(tmpDir).toBeTruthy();
    });
  });

  it('supports GitHub / Google / generic OIDC discovery + JWKS, /auth/authorize UI buttons, PKCE desktop redirect, and anti-hijack email_verified checks', async () => {
    // Generate RSA keypair for OIDC JWKS id_token signing
    const { privateKey, publicKey } = await generateKeyPair('RS256');
    const publicJwk = await exportJWK(publicKey);
    publicJwk.kid = 'oidc-test-key-1';
    publicJwk.use = 'sig';
    publicJwk.alg = 'RS256';

    // Validate config parsing from environment variables as well
    const envParsedCfg = createConfig(
      {},
      {
        GITHUB_CLIENT_ID: 'env_gh_cid',
        GITHUB_CLIENT_SECRET: 'env_gh_sec',
        GOOGLE_CLIENT_ID: 'env_goog_cid',
        GOOGLE_CLIENT_SECRET: 'env_goog_sec',
        OIDC_PROVIDER_ID: 'corp-sso',
        OIDC_DISPLAY_NAME: 'Corp OIDC',
        OIDC_CLIENT_ID: 'env_oidc_cid',
        OIDC_ISSUER: 'https://sso.corp.example',
      },
    );
    expect(envParsedCfg.externalOAuthProviders.map((p) => p.id)).toEqual([
      'github',
      'google',
      'corp-sso',
    ]);

    let nextOidcPayload: {
      sub: string;
      email?: string;
      email_verified?: unknown;
      nonceOverride?: string;
      name?: string;
      preferred_username?: string;
    } = {
      sub: 'oidc_alice_1',
      email: 'alice@example.com',
      email_verified: true,
      name: 'Alice OIDC',
      preferred_username: 'alice_oidc',
    };

    let nextGithubPayload: {
      id: string;
      login: string;
      name: string;
      userEmail?: string;
      userEmailVerified?: boolean;
      emails: Array<{ email: string; primary: boolean; verified: boolean }>;
    } = {
      id: '778899',
      login: 'gh-newuser',
      name: 'GitHub New User',
      emails: [{ email: 'ghnew@example.com', primary: true, verified: true }],
    };

    let lastTokenChallengeCodeVerifierCheck: string | null = null;
    let lastNonceIssuedToUpstream: string | null = null;

    const mockFetch: typeof fetch = async (input, init) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;

      // GitHub mock endpoints
      if (url === 'https://github.com/login/oauth/access_token') {
        const params = new URLSearchParams(String(init?.body ?? ''));
        lastTokenChallengeCodeVerifierCheck = params.get('code_verifier');
        return makeJsonResponse({ access_token: 'gh_at_123', token_type: 'bearer' });
      }
      if (url === 'https://api.github.com/user') {
        return makeJsonResponse({
          id: nextGithubPayload.id,
          login: nextGithubPayload.login,
          name: nextGithubPayload.name,
          ...(nextGithubPayload.userEmail !== undefined ? { email: nextGithubPayload.userEmail } : {}),
          ...(nextGithubPayload.userEmailVerified !== undefined
            ? { email_verified: nextGithubPayload.userEmailVerified }
            : {}),
        });
      }
      if (url === 'https://api.github.com/user/emails') {
        return makeJsonResponse(nextGithubPayload.emails);
      }

      // Google mock endpoints
      if (url === 'https://oauth2.googleapis.com/token') {
        return makeJsonResponse({ access_token: 'google_at_123', token_type: 'Bearer' });
      }
      if (url === 'https://openidconnect.googleapis.com/v1/userinfo') {
        return makeJsonResponse({
          sub: 'goog_user_1',
          email: 'googleuser@example.com',
          email_verified: true,
          name: 'Google Tester',
        });
      }

      // OIDC mock discovery, JWKS, token & userinfo
      if (url === 'https://oidc.example.com/.well-known/openid-configuration') {
        return makeJsonResponse({
          issuer: 'https://oidc.example.com',
          authorization_endpoint: 'https://oidc.example.com/authorize',
          token_endpoint: 'https://oidc.example.com/token',
          userinfo_endpoint: 'https://oidc.example.com/userinfo',
          jwks_uri: 'https://oidc.example.com/.well-known/jwks.json',
        });
      }
      if (url === 'https://oidc.example.com/.well-known/jwks.json') {
        return makeJsonResponse({ keys: [publicJwk] });
      }
      if (url === 'https://oidc.example.com/token') {
        const params = new URLSearchParams(String(init?.body ?? ''));
        lastTokenChallengeCodeVerifierCheck = params.get('code_verifier');
        const idToken = await new SignJWT({
          nonce: nextOidcPayload.nonceOverride ?? lastNonceIssuedToUpstream ?? 'missing',
          ...(nextOidcPayload.email !== undefined ? { email: nextOidcPayload.email } : {}),
          ...(nextOidcPayload.email_verified !== undefined
            ? { email_verified: nextOidcPayload.email_verified }
            : {}),
          ...(nextOidcPayload.name ? { name: nextOidcPayload.name } : {}),
        })
          .setProtectedHeader({ alg: 'RS256', kid: 'oidc-test-key-1' })
          .setIssuer('https://oidc.example.com')
          .setAudience('oidc_client_1')
          .setSubject(nextOidcPayload.sub)
          .setIssuedAt()
          .setExpirationTime('10m')
          .sign(privateKey);

        return makeJsonResponse({
          access_token: 'oidc_at_xyz',
          token_type: 'Bearer',
          id_token: idToken,
        });
      }
      if (url === 'https://oidc.example.com/userinfo') {
        return makeJsonResponse({
          sub: nextOidcPayload.sub,
          ...(nextOidcPayload.email !== undefined ? { email: nextOidcPayload.email } : {}),
          ...(nextOidcPayload.email_verified !== undefined
            ? { email_verified: nextOidcPayload.email_verified }
            : {}),
          ...(nextOidcPayload.preferred_username
            ? { preferred_username: nextOidcPayload.preferred_username }
            : {}),
        });
      }

      throw new Error(`Unexpected external fetch URL: ${url}`);
    };

    await withTempCloudServer(
      {
        externalOAuthFetch: mockFetch,
        config: {
          githubClientId: 'gh_client_1',
          githubClientSecret: 'gh_secret_1',
          googleClientId: 'google_client_1',
          googleClientSecret: 'google_secret_1',
          externalOAuthProviders: [
            {
              id: 'corp-oidc',
              name: 'Corp OIDC',
              kind: 'oidc',
              clientId: 'oidc_client_1',
              clientSecret: 'oidc_secret_1',
              issuer: 'https://oidc.example.com',
            },
          ],
        },
      },
      async ({ server }) => {
        // 1. /api/v1/auth/providers lists GitHub, Google, and OIDC without leaking secrets
        const providersRes = await apiJson(server.baseUrl, '/api/v1/auth/providers');
        expect(providersRes.status).toBe(200);
        expect(providersRes.json.data.providers).toEqual([
          {
            id: 'github',
            name: 'GitHub',
            kind: 'github',
            startUrl: '/api/v1/auth/external/github/start',
          },
          {
            id: 'google',
            name: 'Google',
            kind: 'google',
            startUrl: '/api/v1/auth/external/google/start',
          },
          {
            id: 'corp-oidc',
            name: 'Corp OIDC',
            kind: 'oidc',
            startUrl: '/api/v1/auth/external/corp-oidc/start',
          },
        ]);
        expect(JSON.stringify(providersRes.json)).not.toContain('gh_secret_1');
        expect(JSON.stringify(providersRes.json)).not.toContain('oidc_secret_1');

        // 2. Upgraded /auth/authorize HTML page dynamically renders OAuth buttons + password login form
        const { codeVerifier, codeChallenge } = createPkcePair();
        const authPage = await fetch(
          `${server.baseUrl}/auth/authorize?client_id=wisle-desktop&redirect_uri=${encodeURIComponent('wisle://auth/callback')}&code_challenge=${codeChallenge}&code_challenge_method=S256&state=desk_state_1`,
        );
        expect(authPage.status).toBe(200);
        expect(authPage.headers.get('x-frame-options')).toBe('DENY');
        const html = await authPage.text();
        expect(html).toContain('使用 GitHub 登录');
        expect(html).toContain('使用 Google 登录');
        expect(html).toContain('使用 Corp OIDC 登录');
        expect(html).toContain('/api/v1/auth/external/github/start');
        expect(html).toContain('name="usernameOrEmail"');
        expect(html).toContain('name="password"');

        // 3. GitHub start -> redirect mode (302) & JSON mode, plus PKCE desktop callback flow
        const redirectStart = await fetch(
          `${server.baseUrl}/api/v1/auth/external/github/start?redirect=true`,
          { redirect: 'manual' },
        );
        expect(redirectStart.status).toBe(302);
        const redirectLoc = new URL(redirectStart.headers.get('location')!);
        expect(redirectLoc.origin).toBe('https://github.com');

        // Start GitHub login WITH desktop PKCE context
        const ghStart = await apiJson(
          server.baseUrl,
          `/api/v1/auth/external/github/start?client_id=wisle-desktop&redirect_uri=${encodeURIComponent('wisle://auth/callback')}&code_challenge=${codeChallenge}&code_challenge_method=S256&state=desk_state_99`,
        );
        expect(ghStart.status).toBe(200);
        const ghAuthUrl = new URL(ghStart.json.data.authorizeUrl);
        expect(ghAuthUrl.searchParams.get('code_challenge_method')).toBe('S256');
        const ghOAuthState = ghStart.json.data.state as string;

        // CSRF tampered state rejected
        const badStateCb = await fetch(
          `${server.baseUrl}/api/v1/auth/external/github/callback?state=forged_state&code=gh_code_1`,
          { headers: { accept: 'application/json' } },
        );
        expect(badStateCb.status).toBe(400);

        // Valid GitHub callback issues single-use Wisle PKCE auth code and 302-redirects to wisle://auth/callback
        const ghCb = await fetch(
          `${server.baseUrl}/api/v1/auth/external/github/callback?state=${encodeURIComponent(ghOAuthState)}&code=gh_code_ok`,
          { redirect: 'manual' },
        );
        expect(ghCb.status).toBe(302);
        const ghRedirectBack = ghCb.headers.get('location')!;
        expect(ghRedirectBack.startsWith('wisle://auth/callback?')).toBe(true);
        const cbParams = new URL(ghRedirectBack).searchParams;
        expect(cbParams.get('state')).toBe('desk_state_99');
        const wisleAuthCode = cbParams.get('code')!;
        expect(lastTokenChallengeCodeVerifierCheck).toBeTruthy();

        // Replay of GitHub OAuth state rejected
        const ghReplay = await fetch(
          `${server.baseUrl}/api/v1/auth/external/github/callback?state=${encodeURIComponent(ghOAuthState)}&code=gh_code_ok`,
          { headers: { accept: 'application/json' } },
        );
        expect(ghReplay.status).toBe(400);

        // Exchange Wisle PKCE code for JWT
        const tokenRes = await apiJson(server.baseUrl, '/api/v1/auth/oauth/token', {
          method: 'POST',
          body: {
            grantType: 'authorization_code',
            code: wisleAuthCode,
            redirectUri: 'wisle://auth/callback',
            clientId: 'wisle-desktop',
            codeVerifier,
          },
        });
        expect(tokenRes.status).toBe(200);
        expect(tokenRes.json.data.user.email).toBe('ghnew@example.com');
        const ghMe = await apiJson(server.baseUrl, '/api/v1/auth/me', {
          token: tokenRes.json.data.accessToken,
        });
        expect(ghMe.status).toBe(200);

        // 4. Anti-Hijacking: existing password user alice@example.com MUST NOT be hijacked by unverified email
        const victimReg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
          method: 'POST',
          body: { username: 'alice', email: 'alice@example.com', password: 'victim-strong-password' },
        });
        const victimId = victimReg.json.data.user.id as string;

        // 4a. OIDC provider returns alice@example.com with email_verified: false -> 403 AUTH_FORBIDDEN
        const oidcStartUnverified = await apiJson(
          server.baseUrl,
          '/api/v1/auth/external/corp-oidc/start',
        );
        expect(oidcStartUnverified.status).toBe(200);
        lastNonceIssuedToUpstream = oidcStartUnverified.json.data.nonce as string;
        nextOidcPayload = {
          sub: 'attacker_sub_001',
          email: 'alice@example.com',
          email_verified: false,
          preferred_username: 'attacker',
        };
        const hijackAttempt1 = await apiJson(
          server.baseUrl,
          `/api/v1/auth/external/corp-oidc/callback?state=${encodeURIComponent(oidcStartUnverified.json.data.state)}&code=oidc_code_1&format=json`,
        );
        expect(hijackAttempt1.status).toBe(403);
        expect(hijackAttempt1.json.error.code).toBe('AUTH_FORBIDDEN');

        // 4b. GitHub provider returns alice@example.com with verified: false -> 403 AUTH_FORBIDDEN
        const ghHijackStart = await apiJson(server.baseUrl, '/api/v1/auth/external/github/start');
        nextGithubPayload = {
          id: '999000111',
          login: 'evil_gh',
          name: 'Evil GH',
          emails: [{ email: 'alice@example.com', primary: true, verified: false }],
        };
        const ghHijackAttempt = await apiJson(
          server.baseUrl,
          `/api/v1/auth/external/github/callback?state=${encodeURIComponent(ghHijackStart.json.data.state)}&code=gh_evil&format=json`,
        );
        expect(ghHijackAttempt.status).toBe(403);
        expect(ghHijackAttempt.json.error.code).toBe('AUTH_FORBIDDEN');

        // 4c. OIDC id_token nonce mismatch rejected
        const oidcStartBadNonce = await apiJson(
          server.baseUrl,
          '/api/v1/auth/external/corp-oidc/start',
        );
        lastNonceIssuedToUpstream = oidcStartBadNonce.json.data.nonce as string;
        nextOidcPayload = {
          sub: 'oidc_alice_1',
          email: 'alice@example.com',
          email_verified: true,
          nonceOverride: 'wrong_nonce_value',
        };
        const badNonceRes = await apiJson(
          server.baseUrl,
          `/api/v1/auth/external/corp-oidc/callback?state=${encodeURIComponent(oidcStartBadNonce.json.data.state)}&code=oidc_bad_nonce&format=json`,
        );
        expect(badNonceRes.status).toBe(401);
        expect(badNonceRes.json.error.code).toBe('AUTH_PKCE_INVALID');

        // 5a. Pre-Account-Takeover protection: verified OIDC MUST refuse silent merge into pure unverified password account alice@example.com
        const oidcStartConflict = await apiJson(
          server.baseUrl,
          '/api/v1/auth/external/corp-oidc/start',
        );
        lastNonceIssuedToUpstream = oidcStartConflict.json.data.nonce as string;
        nextOidcPayload = {
          sub: 'oidc_alice_verified',
          email: 'alice@example.com',
          email_verified: true,
          name: 'Alice Verified',
          preferred_username: 'alice_corp',
        };
        const conflictOidcRes = await apiJson(
          server.baseUrl,
          `/api/v1/auth/external/corp-oidc/callback?state=${encodeURIComponent(oidcStartConflict.json.data.state)}&code=oidc_conflict&format=json`,
        );
        expect(conflictOidcRes.status).toBe(409);
        expect(conflictOidcRes.json.error.code).toBe('CONFLICT');
        expect(victimId).toBeTruthy();

        // 5b. Verified OIDC login (email_verified: true + valid RS256 JWKS + matching nonce) safely links to existing verified external OAuth user (ghnew@example.com)
        const oidcStartValid = await apiJson(
          server.baseUrl,
          '/api/v1/auth/external/corp-oidc/start',
        );
        lastNonceIssuedToUpstream = oidcStartValid.json.data.nonce as string;
        nextOidcPayload = {
          sub: 'oidc_ghnew_verified',
          email: 'ghnew@example.com',
          email_verified: true,
          name: 'GH New Verified',
          preferred_username: 'ghnew_corp',
        };
        const validOidcRes = await apiJson(
          server.baseUrl,
          `/api/v1/auth/external/corp-oidc/callback?state=${encodeURIComponent(oidcStartValid.json.data.state)}&code=oidc_ok&format=json`,
        );
        expect(validOidcRes.status).toBe(200);
        expect(validOidcRes.json.data.mode).toBe('session');
        expect(validOidcRes.json.data.linked).toBe(true);
        expect(validOidcRes.json.data.created).toBe(false);
        expect(validOidcRes.json.data.user.id).toBe(tokenRes.json.data.user.id);
        expect(validOidcRes.json.data.accessToken).toBeTruthy();

        // Password login for Alice still works undisturbed
        const pwdStillWorks = await apiJson(server.baseUrl, '/api/v1/auth/login', {
          method: 'POST',
          body: { usernameOrEmail: 'alice', password: 'victim-strong-password' },
        });
        expect(pwdStillWorks.status).toBe(200);

        // 6. Google OAuth with loopback 127.0.0.1 PKCE redirect
        const loopbackRedirect = 'http://127.0.0.1:45123/auth/callback';
        const googStart = await apiJson(
          server.baseUrl,
          `/api/v1/auth/external/google/start?redirect_uri=${encodeURIComponent(loopbackRedirect)}&code_challenge=${codeChallenge}&code_challenge_method=S256&state=goog_desk_1`,
        );
        expect(googStart.status).toBe(200);
        const googCb = await fetch(
          `${server.baseUrl}/api/v1/auth/external/google/callback?state=${encodeURIComponent(googStart.json.data.state)}&code=goog_code_1`,
          { redirect: 'manual' },
        );
        expect(googCb.status).toBe(302);
        expect(googCb.headers.get('location')!.startsWith(`${loopbackRedirect}?code=ac_`)).toBe(true);
      },
    );
  });

  it('exports/imports Portable Session Bundle v1 with gzip NDJSON, SHA-256 blob dedup, path-traversal defense, and tamper rejection', async () => {
    let observedDir = '';
    await withTempCloudServer({}, async ({ server, tmpDir }) => {
      observedDir = tmpDir;
      const ownerReg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
        method: 'POST',
        body: { username: 'bndowner', email: 'bndowner@example.com', password: 'password123' },
      });
      const viewerReg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
        method: 'POST',
        body: { username: 'bndviewer', email: 'bndviewer@example.com', password: 'password123' },
      });
      const outsiderReg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
        method: 'POST',
        body: { username: 'bndoutsider', email: 'bndoutsider@example.com', password: 'password123' },
      });

      const ownerToken = ownerReg.json.data.accessToken as string;
      const ownerId = ownerReg.json.data.user.id as string;
      const viewerToken = viewerReg.json.data.accessToken as string;
      const viewerId = viewerReg.json.data.user.id as string;
      const outsiderToken = outsiderReg.json.data.accessToken as string;

      const spaceRes = await apiJson(server.baseUrl, '/api/v1/spaces', {
        method: 'POST',
        token: ownerToken,
        body: { name: 'Bundle Migration Team', maxMembers: 5 },
      });
      const spaceId = spaceRes.json.data.id as string;
      await apiJson(server.baseUrl, `/api/v1/spaces/${spaceId}/members`, {
        method: 'POST',
        token: ownerToken,
        body: { userId: viewerId, role: 'viewer' },
      });

      const targetSpaceRes = await apiJson(server.baseUrl, '/api/v1/spaces', {
        method: 'POST',
        token: ownerToken,
        body: { name: 'Target Cloud Space', maxMembers: 5 },
      });
      const targetSpaceId = targetSpaceRes.json.data.id as string;

      // Create session with repo metadata, events (including transient chunk, host path, secret key, duplicate attachments)
      const sessionRes = await apiJson(server.baseUrl, `/api/v1/spaces/${spaceId}/sessions`, {
        method: 'POST',
        token: ownerToken,
        body: {
          title: 'Portable Migration Session',
          logicalRepoKey: 'github.com/wisle-ai/wisle-cloud',
          branch: 'feat/portable-bundle',
        },
      });
      expect(sessionRes.status).toBe(201);
      const sessionId = sessionRes.json.data.sessionId as string;

      const fakePng = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 1, 2, 3, 4]);
      const fakePngSha = createHash('sha256').update(fakePng).digest('hex');
      const fakePngB64 = fakePng.toString('base64');

      server.ctx.services.session.appendEvent(ownerId, spaceId, sessionId, {
        type: 'user/message',
        data: {
          text: 'Inspect this diagram twice',
          apiKey: 'sk-must-be-redacted',
          attachments: [
            {
              attachmentId: 'att_1',
              sha256: fakePngSha,
              kind: 'image',
              mediaType: 'image/png',
              originalName: 'C:\\Users\\Alice\\Desktop\\arch.png',
              contentBase64: fakePngB64,
            },
            {
              attachmentId: 'att_2',
              sha256: fakePngSha,
              kind: 'image',
              mediaType: 'image/png',
              originalName: 'arch-copy.png',
              contentBase64: fakePngB64,
            },
          ],
        },
        surfaceOp: 'append',
      });
      server.ctx.services.session.appendEvent(ownerId, spaceId, sessionId, {
        type: 'assistant/chunk',
        data: { delta: 'ephemeral stream chunk' },
      });
      server.ctx.services.session.appendEvent(ownerId, spaceId, sessionId, {
        type: 'working-directory/change',
        data: { path: 'C:\\Users\\Alice\\Projects\\wisle-cloud\\src' },
      });
      server.ctx.services.session.appendEvent(ownerId, spaceId, sessionId, {
        type: 'assistant/message',
        data: { text: 'Migration ready' },
        surfaceOp: 'append',
      });

      // 1. Export Portable Session Bundle v1
      const exported = await apiJson(
        server.baseUrl,
        `/api/v1/spaces/${spaceId}/sessions/${sessionId}/export`,
        {
          method: 'POST',
          token: ownerToken,
          body: {
            workspaceRef: {
              baseCommitSha: '4e1c8a9d2f7a3e6b8c1d0f4a2e9b7c5d3a1f8e2b',
              relativeSubdir: 'src',
              legacyCwdHint: 'C:\\Users\\Alice\\Projects\\wisle-cloud',
            },
            modelContext: { provider: 'deepseek', model: 'deepseek-reasoner', reasoningEffort: 'high' },
          },
        },
      );
      expect(exported.status).toBe(200);
      const bundle = exported.json.data;
      expect(bundle.bundleVersion).toBe('1.0');
      expect(bundle.eventsCodec).toBe('gzip');
      expect(bundle.manifest.workspaceRef).toMatchObject({
        mode: 'git-repo',
        logicalRepoKey: 'github.com/wisle-ai/wisle-cloud',
        branch: 'feat/portable-bundle',
        relativeSubdir: 'src',
        legacyCwdHint: '~/Projects/wisle-cloud',
      });
      expect(bundle.manifest.eventsDigest.eventCount).toBe(3);
      expect(bundle.manifest.eventsDigest.firstSeq).toBe(0);
      expect(bundle.manifest.eventsDigest.lastSeq).toBe(2);

      // Verify SHA-256 attachment dedup (2 attachment entries, 1 blob stored)
      expect(bundle.manifest.attachments).toHaveLength(2);
      expect(Object.keys(bundle.blobs)).toEqual([fakePngSha]);
      expect(bundle.manifest.attachments[0].originalName).toBe('arch.png');

      // Verify NDJSON sanitization (secret redacted, absolute host path stripped, seq 0..2 contiguous)
      const ndjsonText = gunzipSync(Buffer.from(bundle.eventsGzipBase64, 'base64')).toString('utf8');
      expect(ndjsonText).not.toContain('sk-must-be-redacted');
      expect(ndjsonText).not.toContain('C:\\\\Users\\\\Alice');
      const exportedEvents = ndjsonText
        .trim()
        .split('\n')
        .map((line) => JSON.parse(line));
      expect(exportedEvents.map((e) => e.seq)).toEqual([0, 1, 2]);
      expect(exportedEvents[0].data.apiKey).toBe('[REDACTED]');
      expect(exportedEvents[1].data.path).toBe('~/Projects/wisle-cloud/src');

      // 2. GET /bundles/:bundleId & outsider isolation
      const getBundleRes = await apiJson(
        server.baseUrl,
        `/api/v1/spaces/${spaceId}/bundles/${bundle.bundleId}`,
        { token: ownerToken },
      );
      expect(getBundleRes.status).toBe(200);
      expect(getBundleRes.json.data.bundleSha256).toBe(bundle.bundleSha256);

      const outsiderGet = await apiJson(
        server.baseUrl,
        `/api/v1/spaces/${spaceId}/bundles/${bundle.bundleId}`,
        { token: outsiderToken },
      );
      expect(outsiderGet.status).toBe(403);

      // 3. Reject viewer import & path traversal & SHA-256 tampering & invalid event logs
      const viewerImport = await apiJson(
        server.baseUrl,
        `/api/v1/spaces/${targetSpaceId}/sessions/import`,
        {
          method: 'POST',
          token: viewerToken,
          body: {
            bundleSha256: bundle.bundleSha256,
            manifest: bundle.manifest,
            eventsGzipBase64: bundle.eventsGzipBase64,
            blobs: bundle.blobs,
          },
        },
      );
      expect(viewerImport.status).toBe(403);
      expect(viewerImport.json.error.code).toBe('RBAC_SPACE_ACCESS_DENIED');

      // Path traversal in relativeSubdir & attachment filename & URL
      const traversalManifest: BundleManifestV1 = structuredClone(bundle.manifest);
      traversalManifest.workspaceRef.relativeSubdir = '../..%2fetc/passwd';
      const traversalImport = await apiJson(
        server.baseUrl,
        `/api/v1/spaces/${targetSpaceId}/sessions/import`,
        {
          method: 'POST',
          token: ownerToken,
          body: {
            bundleSha256: computeBundleSha256(traversalManifest),
            manifest: traversalManifest,
            eventsGzipBase64: bundle.eventsGzipBase64,
            blobs: bundle.blobs,
          },
        },
      );
      expect(traversalImport.status).toBe(400);

      const badFilenameManifest: BundleManifestV1 = structuredClone(bundle.manifest);
      badFilenameManifest.attachments[0]!.originalName = '../../evil.png';
      const badFilenameImport = await apiJson(
        server.baseUrl,
        `/api/v1/spaces/${targetSpaceId}/sessions/import`,
        {
          method: 'POST',
          token: ownerToken,
          body: {
            bundleSha256: computeBundleSha256(badFilenameManifest),
            manifest: badFilenameManifest,
            eventsGzipBase64: bundle.eventsGzipBase64,
            blobs: bundle.blobs,
          },
        },
      );
      expect(badFilenameImport.status).toBe(400);

      const urlTraversalRes = await apiJson(
        server.baseUrl,
        `/api/v1/spaces/${spaceId}/bundles/%2e%2e%2fsecret`,
        { token: ownerToken },
      );
      expect(urlTraversalRes.status).toBe(400);

      // SHA-256 tamper rejections
      const tamperedOuter = await apiJson(
        server.baseUrl,
        `/api/v1/spaces/${targetSpaceId}/sessions/import`,
        {
          method: 'POST',
          token: ownerToken,
          body: {
            bundleSha256: '0'.repeat(64),
            manifest: bundle.manifest,
            eventsGzipBase64: bundle.eventsGzipBase64,
            blobs: bundle.blobs,
          },
        },
      );
      expect(tamperedOuter.status).toBe(400);

      const tamperedEventsBuf = gzipSync(Buffer.from('{"type":"user/message","seq":0,"time":1,"surfaceOp":"append","data":{"text":"hacked"}}\n'));
      const tamperedEvents = await apiJson(
        server.baseUrl,
        `/api/v1/spaces/${targetSpaceId}/sessions/import`,
        {
          method: 'POST',
          token: ownerToken,
          body: {
            bundleSha256: bundle.bundleSha256,
            manifest: bundle.manifest,
            eventsGzipBase64: tamperedEventsBuf.toString('base64'),
            blobs: bundle.blobs,
          },
        },
      );
      expect(tamperedEvents.status).toBe(400);

      const tamperedBlob = await apiJson(
        server.baseUrl,
        `/api/v1/spaces/${targetSpaceId}/sessions/import`,
        {
          method: 'POST',
          token: ownerToken,
          body: {
            bundleSha256: bundle.bundleSha256,
            manifest: bundle.manifest,
            eventsGzipBase64: bundle.eventsGzipBase64,
            blobs: { [fakePngSha]: Buffer.from('corrupted').toString('base64') },
          },
        },
      );
      expect(tamperedBlob.status).toBe(400);

      // Unknown non-ignorable event type rejected fail-closed
      const unknownNdjson = Buffer.from(
        `${JSON.stringify({ type: 'future/breaking-event', seq: 0, time: 1000, data: {} })}\n`,
        'utf8',
      );
      const unknownGz = gzipSync(unknownNdjson);
      const unknownManifest: BundleManifestV1 = {
        ...structuredClone(bundle.manifest),
        attachments: [],
        eventsDigest: {
          codec: 'gzip',
          sha256Uncompressed: createHash('sha256').update(unknownNdjson).digest('hex'),
          sha256Compressed: createHash('sha256').update(unknownGz).digest('hex'),
          uncompressedBytes: unknownNdjson.byteLength,
          compressedBytes: unknownGz.byteLength,
          eventCount: 1,
          firstSeq: 0,
          lastSeq: 0,
        },
      };
      const rejectUnknown = await apiJson(
        server.baseUrl,
        `/api/v1/spaces/${targetSpaceId}/sessions/import`,
        {
          method: 'POST',
          token: ownerToken,
          body: {
            bundleSha256: computeBundleSha256(unknownManifest),
            manifest: unknownManifest,
            eventsGzipBase64: unknownGz.toString('base64'),
            blobs: {},
          },
        },
      );
      expect(rejectUnknown.status).toBe(400);

      // Surface event missing surfaceOp and non-surface event with surfaceOp rejected
      const badSurfaceNdjson = Buffer.from(
        `${JSON.stringify({ type: 'user/message', seq: 0, time: 1000, data: { text: 'no surfaceOp' } })}\n`,
        'utf8',
      );
      const badSurfaceGz = gzipSync(badSurfaceNdjson);
      const badSurfaceManifest: BundleManifestV1 = {
        ...unknownManifest,
        eventsDigest: {
          codec: 'gzip',
          sha256Uncompressed: createHash('sha256').update(badSurfaceNdjson).digest('hex'),
          sha256Compressed: createHash('sha256').update(badSurfaceGz).digest('hex'),
          uncompressedBytes: badSurfaceNdjson.byteLength,
          compressedBytes: badSurfaceGz.byteLength,
          eventCount: 1,
          firstSeq: 0,
          lastSeq: 0,
        },
      };
      const rejectMissingSurfaceOp = await apiJson(
        server.baseUrl,
        `/api/v1/spaces/${targetSpaceId}/sessions/import`,
        {
          method: 'POST',
          token: ownerToken,
          body: {
            bundleSha256: computeBundleSha256(badSurfaceManifest),
            manifest: badSurfaceManifest,
            eventsGzipBase64: badSurfaceGz.toString('base64'),
            blobs: {},
          },
        },
      );
      expect(rejectMissingSurfaceOp.status).toBe(400);

      // Unknown event WITH ignorable: true IS accepted and preserved
      const ignorableNdjson = Buffer.from(
        `${JSON.stringify({ type: 'future/optional-telemetry', seq: 0, time: 1000, ignorable: true, data: { v: 2 } })}\n`,
        'utf8',
      );
      const ignorableGz = gzipSync(ignorableNdjson);
      const ignorableManifest: BundleManifestV1 = {
        ...unknownManifest,
        title: 'Ignorable Event Session',
        eventsDigest: {
          codec: 'gzip',
          sha256Uncompressed: createHash('sha256').update(ignorableNdjson).digest('hex'),
          sha256Compressed: createHash('sha256').update(ignorableGz).digest('hex'),
          uncompressedBytes: ignorableNdjson.byteLength,
          compressedBytes: ignorableGz.byteLength,
          eventCount: 1,
          firstSeq: 0,
          lastSeq: 0,
        },
      };
      const acceptIgnorable = await apiJson(
        server.baseUrl,
        `/api/v1/spaces/${targetSpaceId}/sessions/import`,
        {
          method: 'POST',
          token: ownerToken,
          body: {
            bundleSha256: computeBundleSha256(ignorableManifest),
            manifest: ignorableManifest,
            eventsGzipBase64: ignorableGz.toString('base64'),
            blobs: {},
          },
        },
      );
      expect(acceptIgnorable.status).toBe(201);
      expect(acceptIgnorable.json.data.importedEventCount).toBe(1);

      // Verify zero partial sessions created by rejected imports (only the 1 valid ignorable session exists)
      const beforeSuccessList = await apiJson(
        server.baseUrl,
        `/api/v1/spaces/${targetSpaceId}/sessions`,
        { token: ownerToken },
      );
      expect(beforeSuccessList.json.data.items).toHaveLength(1);

      // 4. Two-phase deduplicated attachment probe + CAS upload + import into targetSpaceId
      const probe1 = await apiJson(
        server.baseUrl,
        `/api/v1/spaces/${targetSpaceId}/attachments/probe`,
        {
          method: 'POST',
          token: ownerToken,
          body: { items: [{ sha256: fakePngSha, bytes: fakePng.byteLength }] },
        },
      );
      expect(probe1.status).toBe(200);
      expect(probe1.json.data.missing).toEqual([fakePngSha]);

      const putBlobRes = await fetch(
        `${server.baseUrl}/api/v1/spaces/${targetSpaceId}/attachments/blobs/${fakePngSha}`,
        {
          method: 'PUT',
          headers: { authorization: `Bearer ${ownerToken}` },
          body: new Uint8Array(fakePng),
        },
      );
      expect(putBlobRes.status).toBe(201);

      const probe2 = await apiJson(
        server.baseUrl,
        `/api/v1/spaces/${targetSpaceId}/attachments/probe`,
        {
          method: 'POST',
          token: ownerToken,
          body: { items: [{ sha256: fakePngSha, bytes: fakePng.byteLength }] },
        },
      );
      expect(probe2.json.data.existing).toEqual([fakePngSha]);
      expect(probe2.json.data.missing).toEqual([]);

      // Import WITHOUT inline blobs (relying on Space CAS pool)
      const imported = await apiJson(
        server.baseUrl,
        `/api/v1/spaces/${targetSpaceId}/sessions/import`,
        {
          method: 'POST',
          token: ownerToken,
          body: {
            bundleSha256: bundle.bundleSha256,
            manifest: bundle.manifest,
            eventsGzipBase64: bundle.eventsGzipBase64,
          },
        },
      );
      expect(imported.status).toBe(201);
      expect(imported.json.data.importedEventCount).toBe(3);
      expect(imported.json.data.importedAttachmentCount).toBe(2);
      const importedSessionId = imported.json.data.sessionId as string;
      expect(importedSessionId).not.toBe(sessionId);

      // Verify imported session and events are persisted in target Space
      const importedEvents = await apiJson(
        server.baseUrl,
        `/api/v1/spaces/${targetSpaceId}/sessions/${importedSessionId}/events`,
        { token: ownerToken },
      );
      expect(importedEvents.status).toBe(200);
      expect(importedEvents.json.data.items).toHaveLength(3);
      expect(importedEvents.json.data.items.map((e: any) => e.type)).toEqual([
        'user/message',
        'working-directory/change',
        'assistant/message',
      ]);

      // 5. Delete bundle
      const viewerDel = await apiJson(
        server.baseUrl,
        `/api/v1/spaces/${spaceId}/bundles/${bundle.bundleId}`,
        { method: 'DELETE', token: viewerToken },
      );
      expect(viewerDel.status).toBe(403);

      const ownerDel = await apiJson(
        server.baseUrl,
        `/api/v1/spaces/${spaceId}/bundles/${bundle.bundleId}`,
        { method: 'DELETE', token: ownerToken },
      );
      expect(ownerDel.status).toBe(200);
      expect(ownerDel.json.data).toEqual({ deleted: true, bundleId: bundle.bundleId });

      const afterDelGet = await apiJson(
        server.baseUrl,
        `/api/v1/spaces/${spaceId}/bundles/${bundle.bundleId}`,
        { token: ownerToken },
      );
      expect(afterDelGet.status).toBe(404);
      expect(afterDelGet.json.error.code).toBe('BUNDLE_NOT_FOUND');
    });
    expect(existsSync(observedDir)).toBe(false);
  });

  it('enforces default minClientVersion 0.3.0 (accepting 0.3.17 and rejecting 0.2.9) while honoring explicit overrides', async () => {
    expect(createConfig({}, {}).minClientVersion).toBe('0.3.0');

    let observedDir = '';
    await withTempCloudServer({}, async ({ server, tmpDir }) => {
      observedDir = tmpDir;
      const reg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
        method: 'POST',
        body: { username: 'veruser', email: 'veruser@example.com', password: 'password123' },
      });
      const token = reg.json.data.accessToken as string;
      const spaceId = reg.json.data.defaultSpace.id as string;

      const desktopRes = await apiJson(server.baseUrl, '/api/v1/devices/register', {
        method: 'POST',
        token,
        body: {
          spaceId,
          name: 'Wisle-Desktop-0.3.17',
          platform: 'win32',
          arch: 'x64',
          clientVersion: '0.3.17',
          protocolVersion: '1.0',
        },
      });
      expect(desktopRes.status).toBe(201);

      const legacyRes = await apiJson(server.baseUrl, '/api/v1/devices/register', {
        method: 'POST',
        token,
        body: {
          spaceId,
          name: 'Wisle-Desktop-0.2.9',
          platform: 'win32',
          arch: 'x64',
          clientVersion: '0.2.9',
          protocolVersion: '1.0',
        },
      });
      expect(legacyRes.status).toBe(426);
      expect(legacyRes.json.error.code).toBe('DEVICE_VERSION_TOO_OLD');
    });
    expect(existsSync(observedDir)).toBe(false);

    let overrideDir = '';
    await withTempCloudServer({ config: { minClientVersion: '0.4.0' } }, async ({ server, tmpDir }) => {
      overrideDir = tmpDir;
      const reg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
        method: 'POST',
        body: { username: 'veruser2', email: 'veruser2@example.com', password: 'password123' },
      });
      const token = reg.json.data.accessToken as string;
      const spaceId = reg.json.data.defaultSpace.id as string;

      const blockedRes = await apiJson(server.baseUrl, '/api/v1/devices/register', {
        method: 'POST',
        token,
        body: {
          spaceId,
          name: 'Blocked-0.3.17',
          platform: 'win32',
          arch: 'x64',
          clientVersion: '0.3.17',
          protocolVersion: '1.0',
        },
      });
      expect(blockedRes.status).toBe(426);
      expect(blockedRes.json.error.code).toBe('DEVICE_VERSION_TOO_OLD');
    });
    expect(existsSync(overrideDir)).toBe(false);
  });

  it('exports Harness v4 session attachments referenced only by attachmentId "sha256:<64hex>" and preserves bytes on re-import', async () => {
    let observedDir = '';
    await withTempCloudServer({}, async ({ server, tmpDir }) => {
      observedDir = tmpDir;
      const reg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
        method: 'POST',
        body: { username: 'harnessatt', email: 'harnessatt@example.com', password: 'password123' },
      });
      const token = reg.json.data.accessToken as string;
      const sourceSpaceId = reg.json.data.defaultSpace.id as string;

      const targetSpaceRes = await apiJson(server.baseUrl, '/api/v1/spaces', {
        method: 'POST',
        token,
        body: { name: 'Harness Attachment Target Space', maxMembers: 4 },
      });
      const targetSpaceId = targetSpaceRes.json.data.id as string;

      const imgA = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x61, 0x62, 0x63]);
      const imgB = Buffer.from([0x52, 0x49, 0x46, 0x46, 0x00, 0x00, 0x00, 0x0c, 0x57, 0x45, 0x42, 0x50]);
      const shaA = createHash('sha256').update(imgA).digest('hex');
      const shaB = createHash('sha256').update(imgB).digest('hex');

      const putA = await fetch(
        `${server.baseUrl}/api/v1/spaces/${sourceSpaceId}/attachments/blobs/${shaA}`,
        {
          method: 'PUT',
          headers: { authorization: `Bearer ${token}` },
          body: new Uint8Array(imgA),
        },
      );
      expect(putA.status).toBe(201);

      const putB = await fetch(
        `${server.baseUrl}/api/v1/spaces/${sourceSpaceId}/attachments/blobs/${shaB}`,
        {
          method: 'PUT',
          headers: { authorization: `Bearer ${token}` },
          body: new Uint8Array(imgB),
        },
      );
      expect(putB.status).toBe(201);

      const createSes = await apiJson(server.baseUrl, `/api/v1/spaces/${sourceSpaceId}/sessions`, {
        method: 'POST',
        token,
        body: { title: 'Harness v4 Attachment Export' },
      });
      expect(createSes.status).toBe(201);
      const sessionId = createSes.json.data.sessionId as string;

      // Append events containing Harness v4 attachmentId: "sha256:<64hex>" without separate sha256 field
      await apiJson(server.baseUrl, `/api/v1/spaces/${sourceSpaceId}/sessions/${sessionId}/events`, {
        method: 'POST',
        token,
        body: {
          type: 'user/message',
          surfaceOp: 'append',
          data: {
            text: 'inspect screenshots',
            attachments: [
              {
                attachmentId: `sha256:${shaA}`,
                kind: 'image',
                mediaType: 'image/png',
                originalName: 'shot-a.png',
              },
              {
                attachmentId: `sha256:${shaA}`,
                kind: 'image',
                mediaType: 'image/png',
              },
            ],
            parts: [
              { type: 'text', text: 'also check webp' },
              {
                type: 'image',
                source: {
                  attachmentId: `sha256:${shaB.toUpperCase()}`,
                  mediaType: 'image/webp',
                },
              },
            ],
          },
        },
      });
      await apiJson(server.baseUrl, `/api/v1/spaces/${sourceSpaceId}/sessions/${sessionId}/events`, {
        method: 'POST',
        token,
        body: {
          type: 'assistant/message',
          surfaceOp: 'append',
          data: {
            text: 'done',
            attachmentId: `sha256:${shaA}`,
          },
        },
      });

      const exportRes = await apiJson(
        server.baseUrl,
        `/api/v1/spaces/${sourceSpaceId}/sessions/${sessionId}/export`,
        {
          method: 'POST',
          token,
          body: { logicalRepoKey: 'repo_harness_v4', branch: 'main' },
        },
      );
      expect(exportRes.status).toBe(200);
      const bundle = exportRes.json.data;
      expect(bundle.manifest.attachments).toHaveLength(2);
      expect(bundle.manifest.attachments.map((a: any) => a.sha256)).toEqual([shaA, shaB]);
      expect(bundle.manifest.attachments[0].attachmentId).toBe(`sha256:${shaA}`);
      expect(bundle.manifest.attachments[1].attachmentId).toBe(`sha256:${shaB.toUpperCase()}`);
      expect(Buffer.from(bundle.blobs[shaA], 'base64').equals(imgA)).toBe(true);
      expect(Buffer.from(bundle.blobs[shaB], 'base64').equals(imgB)).toBe(true);

      // Re-importing exported bundle validates attachmentId "sha256:<64hex>" cleanly
      const reimportRes = await apiJson(
        server.baseUrl,
        `/api/v1/spaces/${targetSpaceId}/sessions/import`,
        {
          method: 'POST',
          token,
          body: {
            bundleSha256: bundle.bundleSha256,
            manifest: bundle.manifest,
            eventsGzipBase64: bundle.eventsGzipBase64,
            blobs: bundle.blobs,
          },
        },
      );
      expect(reimportRes.status).toBe(201);
      expect(reimportRes.json.data.importedAttachmentCount).toBe(2);
    });
    expect(existsSync(observedDir)).toBe(false);
  });

  it('serves Harness client-request RPC, /api/remote.mux streams, and merges DB sessions via space-proxy', async () => {
    let observedDir = '';
    await withTempCloudServer({}, async ({ server, tmpDir }) => {
      observedDir = tmpDir;
      const reg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
        method: 'POST',
        body: { username: 'harnessrpc', email: 'harnessrpc@example.com', password: 'password123' },
      });
      const token = reg.json.data.accessToken as string;
      const spaceId = reg.json.data.defaultSpace.id as string;

      // Seed a persistent DB session (e.g., created via Mobile / Bundle Import)
      const dbSesRes = await apiJson(server.baseUrl, `/api/v1/spaces/${spaceId}/sessions`, {
        method: 'POST',
        token,
        body: { title: 'Imported Cloud DB Session' },
      });
      expect(dbSesRes.status).toBe(201);
      const dbSessionId = dbSesRes.json.data.sessionId as string;

      // Start built-in self-hosted runner
      const startRes = await apiJson(server.baseUrl, `/api/v1/spaces/${spaceId}/runtime/start`, {
        method: 'POST',
        token,
        body: { mode: 'self_hosted_process' },
      });
      expect(startRes.status).toBe(200);

      // Connect WebSocket to /spaces/:spaceId/api/remote.mux
      const muxWs = new WebSocket(`${server.wsBaseUrl}/spaces/${spaceId}/api/remote.mux`, {
        headers: { authorization: `Bearer ${token}` },
      });
      const muxReadyPromise = nextWsJson(muxWs, (m) => m.type === 'mux/ready');
      await waitForWsOpen(muxWs);
      const muxReady = await muxReadyPromise;
      expect(muxReady.spaceId).toBe(spaceId);

      // Subscribe to $events, workspace/follow, session/control, and sessionStatus/follow
      const eventsReadyPromise = nextWsJson(
        muxWs,
        (m) => m.type === 'item' && m.streamId === 'st_events' && m.value?.type === 'ready',
      );
      muxWs.send(JSON.stringify({ type: 'open', streamId: 'st_events', endpoint: '$events', payload: {} }));
      const eventsReady = await eventsReadyPromise;
      expect(eventsReady.value.clientId).toBe(`cloud_${spaceId}`);

      const wsBaselinePromise = nextWsJson(
        muxWs,
        (m) => m.type === 'item' && m.streamId === 'st_ws' && m.value?.type === 'baseline',
      );
      muxWs.send(
        JSON.stringify({ type: 'open', streamId: 'st_ws', endpoint: 'workspace/follow', payload: {} }),
      );
      const wsBaseline = await wsBaselinePromise;
      expect(Array.isArray(wsBaseline.value.value.items)).toBe(true);
      // BUG-09: never synthesize a fake Space-named ghost workspace `ws_space_<spaceId>`
      expect(
        wsBaseline.value.value.items.some((w: any) => w.workspaceId === `ws_space_${spaceId}`),
      ).toBe(false);
      expect(Array.isArray(wsBaseline.value.value.archivedSessionIds)).toBe(true);
      expect(Array.isArray(wsBaseline.value.value.pinnedSessionIds)).toBe(true);
      expect(typeof wsBaseline.value.value.scratchCwd).toBe('string');

      const ctrlBaselinePromise = nextWsJson(
        muxWs,
        (m) => m.type === 'item' && m.streamId === 'st_ctrl' && m.value?.type === 'baseline',
      );
      muxWs.send(
        JSON.stringify({ type: 'open', streamId: 'st_ctrl', endpoint: 'session/control', payload: {} }),
      );
      const ctrlBaseline = await ctrlBaselinePromise;
      expect(ctrlBaseline.value.value.projections[dbSessionId]).toEqual({
        asOfSeq: 0,
        values: {
          title: 'Imported Cloud DB Session',
          sessionListMetadata: { blank: false },
        },
      });

      const statusBaselinePromise = nextWsJson(
        muxWs,
        (m) => m.type === 'item' && m.streamId === 'st_status' && m.value?.type === 'baseline',
      );
      muxWs.send(
        JSON.stringify({
          type: 'open',
          streamId: 'st_status',
          endpoint: 'sessionStatus/follow',
          payload: {},
        }),
      );
      const statusBaseline = await statusBaselinePromise;
      expect(statusBaseline.value.items).toEqual([]);
      expect(statusBaseline.value.statuses).toEqual({});

      // Helper for Harness unary RPC via /spaces/:spaceId/api/<endpoint>
      const callHarnessRpc = async (method: string, payload: unknown, rpcId: string) => {
        const res = await fetch(`${server.baseUrl}/spaces/${spaceId}/api/${method}`, {
          method: 'POST',
          headers: {
            authorization: `Bearer ${token}`,
            'content-type': 'application/json',
          },
          body: JSON.stringify({
            type: 'client-request',
            rpcId,
            method,
            payload,
          }),
        });
        expect(res.status).toBe(200);
        return (await res.json()) as any;
      };

      // workspace/create + workspace/list
      const wsCreateRpc = await callHarnessRpc(
        'workspace/create',
        { path: '/workspace/demo-repo', title: 'Demo Repo' },
        'rpc_ws_create',
      );
      expect(wsCreateRpc).toMatchObject({
        type: 'server-response',
        rpcId: 'rpc_ws_create',
        result: {
          ok: true,
          value: {
            created: true,
            workspace: {
              path: '/workspace/demo-repo',
              title: 'Demo Repo',
            },
          },
        },
      });
      const createdWsId = wsCreateRpc.result.value.workspace.workspaceId as string;

      const wsListRpc = await callHarnessRpc('workspace/list', {}, 'rpc_ws_list');
      expect(wsListRpc.result.value.items).toHaveLength(1);
      expect(wsListRpc.result.value.items.map((w: any) => w.workspaceId)).not.toContain(
        `ws_space_${spaceId}`,
      );
      expect(wsListRpc.result.value.items.map((w: any) => w.workspaceId)).toContain(createdWsId);

      // session/create also emits api-session/added on open $events stream
      const addedEmitPromise = nextWsJson(
        muxWs,
        (m) =>
          m.type === 'item' &&
          m.streamId === 'st_events' &&
          m.value?.type === 'emit' &&
          m.value?.event === 'api-session/added',
      );
      const sesCreateRpc = await callHarnessRpc(
        'session/create',
        { workspaceId: createdWsId, title: 'Harness Live Session' },
        'rpc_ses_create',
      );
      expect(sesCreateRpc.type).toBe('server-response');
      expect(sesCreateRpc.result.ok).toBe(true);
      const runnerSessionId = sesCreateRpc.result.value.sessionId as string;
      const addedEmit = await addedEmitPromise;
      expect(addedEmit.value.args[0].sessionId).toBe(runnerSessionId);
      expect(addedEmit.value.args[0].projections.kind).toBe('sequenced');

      // session/list merges runner sessions AND Cloud DB sessions with strict SessionSummary shape
      const sesListRpc = await callHarnessRpc('session/list', {}, 'rpc_ses_list');
      expect(sesListRpc.type).toBe('server-response');
      expect(sesListRpc.result.ok).toBe(true);
      const listedIds = (sesListRpc.result.value.items as any[]).map((i) => i.sessionId);
      expect(listedIds).toContain(runnerSessionId);
      expect(listedIds).toContain(dbSessionId);
      for (const item of sesListRpc.result.value.items as any[]) {
        expect(item.projections.kind).toBe('sequenced');
        expect(typeof item.projections.asOfSeq).toBe('number');
        expect(item.projections.values.sessionListMetadata).toEqual({
          blank: item.sessionId === runnerSessionId,
        });
      }

      // session/projections resolves both runner session and DB session fallback
      const runnerProjRpc = await callHarnessRpc(
        'session/projections',
        { sessionId: runnerSessionId },
        'rpc_proj_runner',
      );
      expect(runnerProjRpc.result.value.kind).toBe('sequenced');
      expect(runnerProjRpc.result.value.values.title).toBe('Harness Live Session');

      const dbProjRpc = await callHarnessRpc(
        'session/projections',
        { sessionId: dbSessionId },
        'rpc_proj_db',
      );
      expect(dbProjRpc.result.value.kind).toBe('sequenced');
      expect(dbProjRpc.result.value.values.title).toBe('Imported Cloud DB Session');

      // session/search merges runner + DB matches
      const searchRpc = await callHarnessRpc(
        'session/search',
        { query: 'Session' },
        'rpc_search',
      );
      expect(searchRpc.result.ok).toBe(true);
      const searchIds = (searchRpc.result.value.items as any[]).map((i) => i.sessionId);
      expect(searchIds).toContain(runnerSessionId);
      expect(searchIds).toContain(dbSessionId);

      // Stream cancel works silently without mux/echo noise, while non-stream JSON preserves mux/echo
      muxWs.send(JSON.stringify({ type: 'cancel', streamId: 'st_status' }));
      const echoPromise = nextWsJson(muxWs, (m) => m.type === 'mux/echo');
      muxWs.send(JSON.stringify({ ping: 'still-works' }));
      const echoMsg = await echoPromise;
      expect(echoMsg.data).toContain('still-works');

      muxWs.close();
    });
    expect(existsSync(observedDir)).toBe(false);
  });

  it('merges DB sessions into workspace/follow and session/control baselines and pushes live session creations over /spaces/:spaceId/api/remote.mux', async () => {
    let observedDir = '';
    await withTempCloudServer({}, async ({ server, tmpDir }) => {
      observedDir = tmpDir;
      const reg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
        method: 'POST',
        body: { username: 'bug7user', email: 'bug7@example.com', password: 'password123' },
      });
      const token = reg.json.data.accessToken as string;

      const spaceRes = await apiJson(server.baseUrl, '/api/v1/spaces', {
        method: 'POST',
        token,
        body: { name: 'Bug7 Cloud Space', maxMembers: 5 },
      });
      expect(spaceRes.status).toBe(201);
      const spaceId = spaceRes.json.data.id as string;

      // Preset 1 persistent DB session (e.g., Mobile Web / Bundle import)
      const presetRes = await apiJson(server.baseUrl, `/api/v1/spaces/${spaceId}/sessions`, {
        method: 'POST',
        token,
        body: { title: 'Preset Cloud Session Alpha' },
      });
      expect(presetRes.status).toBe(201);
      const presetSessionId = presetRes.json.data.sessionId as string;

      // Start built-in self-hosted runner, create a real workspace, and create a session in it
      const startRes = await apiJson(server.baseUrl, `/api/v1/spaces/${spaceId}/runtime/start`, {
        method: 'POST',
        token,
        body: { mode: 'self_hosted_process' },
      });
      expect(startRes.status).toBe(200);

      const wsCreateRes = await fetch(`${server.baseUrl}/spaces/${spaceId}/api/workspace/create`, {
        method: 'POST',
        headers: {
          authorization: `Bearer ${token}`,
          'content-type': 'application/json',
        },
        body: JSON.stringify({
          type: 'client-request',
          rpcId: 'rpc_ws_bug7',
          method: 'workspace/create',
          payload: { path: '/workspace/bug7-repo', title: 'Bug7 Repo' },
        }),
      });
      expect(wsCreateRes.status).toBe(200);
      const wsCreateJson = (await wsCreateRes.json()) as any;
      const realWsId = wsCreateJson.result.value.workspace.workspaceId as string;

      const runnerCreateRes = await fetch(`${server.baseUrl}/spaces/${spaceId}/api/session/create`, {
        method: 'POST',
        headers: {
          authorization: `Bearer ${token}`,
          'content-type': 'application/json',
        },
        body: JSON.stringify({
          type: 'client-request',
          rpcId: 'rpc_runner_unassigned',
          method: 'session/create',
          payload: { title: 'Runner Workspace Session', workspaceId: realWsId },
        }),
      });
      expect(runnerCreateRes.status).toBe(200);
      const runnerCreateJson = (await runnerCreateRes.json()) as any;
      const runnerSessionId = runnerCreateJson.result.value.sessionId as string;

      // Connect WebSocket with wisle.v1 subprotocol to /spaces/:spaceId/api/remote.mux
      const muxWs = new WebSocket(`${server.wsBaseUrl}/spaces/${spaceId}/api/remote.mux`, ['wisle.v1'], {
        headers: { authorization: `Bearer ${token}` },
      });
      const muxReadyPromise = nextWsJson(muxWs, (m) => m.type === 'mux/ready');
      await waitForWsOpen(muxWs);
      const muxReady = await muxReadyPromise;
      expect(muxReady.spaceId).toBe(spaceId);

      // Open $events, workspace/follow, and session/control
      const eventsReadyPromise = nextWsJson(
        muxWs,
        (m) => m.type === 'item' && m.streamId === 'st_events' && m.value?.type === 'ready',
      );
      muxWs.send(JSON.stringify({ type: 'open', streamId: 'st_events', endpoint: '$events', payload: {} }));
      await eventsReadyPromise;

      const wsBaselinePromise = nextWsJson(
        muxWs,
        (m) => m.type === 'item' && m.streamId === 'st_ws' && m.value?.type === 'baseline',
      );
      muxWs.send(
        JSON.stringify({ type: 'open', streamId: 'st_ws', endpoint: 'workspace/follow', payload: {} }),
      );
      const wsBaseline = await wsBaselinePromise;
      expect(
        wsBaseline.value.value.items.some((w: any) => w.workspaceId === `ws_space_${spaceId}`),
      ).toBe(false);
      const realWs = wsBaseline.value.value.items.find((w: any) => w.workspaceId === realWsId);
      expect(realWs).toBeDefined();
      expect(realWs.path).toBe('/workspace/bug7-repo');
      expect(realWs.title).toBe('Bug7 Repo');
      expect(Number.isNaN(Date.parse(realWs.createdAt))).toBe(false);
      expect(Number.isNaN(Date.parse(realWs.updatedAt))).toBe(false);
      expect(realWs.sessionIds).toContain(runnerSessionId);
      expect(realWs.sessionIds).not.toContain(presetSessionId);

      const ctrlBaselinePromise = nextWsJson(
        muxWs,
        (m) => m.type === 'item' && m.streamId === 'st_ctrl' && m.value?.type === 'baseline',
      );
      muxWs.send(
        JSON.stringify({ type: 'open', streamId: 'st_ctrl', endpoint: 'session/control', payload: {} }),
      );
      const ctrlBaseline = await ctrlBaselinePromise;
      expect(ctrlBaseline.value.value.projections[presetSessionId]).toEqual({
        asOfSeq: 0,
        values: {
          title: 'Preset Cloud Session Alpha',
          sessionListMetadata: { blank: false },
        },
      });
      expect(ctrlBaseline.value.value.projections[runnerSessionId]).toBeDefined();

      // Create a 2nd DB session assigned to the real workspace via REST API while WS streams remain open
      const liveEventPromise = nextWsJson(
        muxWs,
        (m) =>
          m.type === 'item' &&
          m.streamId === 'st_events' &&
          m.value?.type === 'emit' &&
          m.value?.event === 'api-session/added' &&
          m.value?.args?.[0]?.sessionId !== runnerSessionId,
      );
      const liveWsUpsertPromise = nextWsJson(
        muxWs,
        (m) =>
          m.type === 'item' &&
          m.streamId === 'st_ws' &&
          m.value?.type === 'upsert' &&
          m.value?.workspace?.workspaceId === realWsId,
      );
      const liveCtrlDeltaPromise = nextWsJson(
        muxWs,
        (m) => m.type === 'item' && m.streamId === 'st_ctrl' && m.value?.type === 'projection',
      );

      const secondRes = await apiJson(server.baseUrl, `/api/v1/spaces/${spaceId}/sessions`, {
        method: 'POST',
        token,
        body: { title: 'Live Mobile Session Beta', workspaceId: realWsId },
      });
      expect(secondRes.status).toBe(201);
      const secondSessionId = secondRes.json.data.sessionId as string;

      const [liveEvent, liveWsUpsert, liveCtrlDelta] = await Promise.all([
        liveEventPromise,
        liveWsUpsertPromise,
        liveCtrlDeltaPromise,
      ]);

      expect(liveEvent.value.args[0].sessionId).toBe(secondSessionId);
      expect(liveEvent.value.args[0].projections.kind).toBe('sequenced');
      expect(liveEvent.value.args[0].projections.values.title).toBe('Live Mobile Session Beta');

      expect(liveWsUpsert.value.workspace.sessionIds).toContain(secondSessionId);
      expect(liveWsUpsert.value.workspace.sessionIds).toContain(runnerSessionId);
      expect(liveWsUpsert.value.workspace.sessionIds).not.toContain(presetSessionId);

      expect(liveCtrlDelta.value.sessionId).toBe(secondSessionId);
      expect(liveCtrlDelta.value.changes).toEqual([
        { key: 'title', val: 'Live Mobile Session Beta' },
        { key: 'sessionListMetadata', val: { blank: false } },
      ]);

      // HTTP POST /:spaceId/api/workspace/list returns only real workspaces (never synthetic ws_space_*)
      const wsListRes = await fetch(`${server.baseUrl}/spaces/${spaceId}/api/workspace/list`, {
        method: 'POST',
        headers: {
          authorization: `Bearer ${token}`,
          'content-type': 'application/json',
        },
        body: JSON.stringify({
          type: 'client-request',
          rpcId: 'rpc_ws_list_bug7',
          method: 'workspace/list',
          payload: {},
        }),
      });
      expect(wsListRes.status).toBe(200);
      const wsListJson = (await wsListRes.json()) as any;
      expect(
        wsListJson.result.value.items.some((w: any) => w.workspaceId === `ws_space_${spaceId}`),
      ).toBe(false);
      const httpRealWs = wsListJson.result.value.items.find((w: any) => w.workspaceId === realWsId);
      expect(httpRealWs.sessionIds).toContain(secondSessionId);
      expect(httpRealWs.sessionIds).toContain(runnerSessionId);
      expect(httpRealWs.sessionIds).not.toContain(presetSessionId);

      muxWs.close();
    });
    expect(existsSync(observedDir)).toBe(false);
  });
});
