import type { Context } from 'hono';
import { describe, expect, it, vi } from 'vitest';
import { createWisleCloudApp } from '../src/app.js';
import {
  getPasswordHashInvocationCount,
  PASSWORD_HASH_MAX_CONCURRENT,
  PASSWORD_HASH_MAX_QUEUE,
  runWithPasswordHashSlot,
} from '../src/modules/auth/crypto.js';
import { AppError } from '../src/shared/errors.js';
import type { AppEnv } from '../src/shared/http.js';
import {
  FixedWindowRateLimiter,
  RATE_LIMIT_RULES,
  resolveClientSource,
  warnIfProxyTrustMisconfiguredOnStartup,
} from '../src/shared/rate-limit.js';
import { apiJson, createPkcePair, withTempCloudServer } from './helpers.js';

function makeMockContext(opts: {
  remoteAddress?: string;
  headers?: Record<string, string | undefined>;
}): Context<AppEnv> {
  const lowerHeaders = new Map<string, string>();
  for (const [k, v] of Object.entries(opts.headers ?? {})) {
    if (v !== undefined) {
      lowerHeaders.set(k.toLowerCase(), v);
    }
  }
  return {
    env: opts.remoteAddress
      ? { incoming: { socket: { remoteAddress: opts.remoteAddress } } as any }
      : {},
    req: {
      header: (name: string) => lowerHeaders.get(name.toLowerCase()),
    },
  } as unknown as Context<AppEnv>;
}

describe('bounded rate limiting for auth, token, admin, and redeem endpoints', () => {
  it('1. limits failed logins per account+source, blocks valid password until window expires, and isolates other accounts', async () => {
    let nowMs = 1_700_000_000_000;
    await withTempCloudServer({ now: () => nowMs }, async ({ server }) => {
      const regAlice = await apiJson(server.baseUrl, '/api/v1/auth/register', {
        method: 'POST',
        body: { username: 'alice', email: 'alice@example.com', password: 'password-alice-123' },
      });
      expect(regAlice.status).toBe(201);

      const regBob = await apiJson(server.baseUrl, '/api/v1/auth/register', {
        method: 'POST',
        body: { username: 'bob', email: 'bob@example.com', password: 'password-bob-123' },
      });
      expect(regBob.status).toBe(201);

      for (let i = 0; i < 10; i += 1) {
        const res = await fetch(`${server.baseUrl}/api/v1/auth/login`, {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ usernameOrEmail: 'alice', password: 'wrong-password' }),
        });
        expect(res.status).toBe(401);
      }

      // 11th failed attempt returns 429 with RATE_LIMITED, retryable: true, positive integer Retry-After
      const eleventh = await fetch(`${server.baseUrl}/api/v1/auth/login`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ usernameOrEmail: 'alice', password: 'wrong-password' }),
      });
      expect(eleventh.status).toBe(429);
      const retryAfter = Number(eleventh.headers.get('retry-after'));
      expect(Number.isInteger(retryAfter) && retryAfter > 0).toBe(true);
      const eleventhJson = (await eleventh.json()) as any;
      expect(eleventhJson.ok).toBe(false);
      expect(eleventhJson.error.code).toBe('RATE_LIMITED');
      expect(eleventhJson.error.retryable).toBe(true);
      expect(eleventhJson.error.details).toEqual({
        retryAfterSec: retryAfter,
        scope: 'login',
      });
      expect(eleventhJson.error.message).toBe(
        `Too many attempts. Please retry in ${retryAfter} seconds.`,
      );

      // Correct password for alice is also blocked while window is active
      const validWhileLimited = await apiJson(server.baseUrl, '/api/v1/auth/login', {
        method: 'POST',
        body: { usernameOrEmail: 'alice', password: 'password-alice-123' },
      });
      expect(validWhileLimited.status).toBe(429);

      // Another account (bob) can still log in
      const bobLogin = await apiJson(server.baseUrl, '/api/v1/auth/login', {
        method: 'POST',
        body: { usernameOrEmail: 'bob', password: 'password-bob-123' },
      });
      expect(bobLogin.status).toBe(200);

      // Advancing clock by 15 minutes restores alice's login
      nowMs += RATE_LIMIT_RULES.loginAccountSource.windowMs;
      const aliceAfterWindow = await apiJson(server.baseUrl, '/api/v1/auth/login', {
        method: 'POST',
        body: { usernameOrEmail: 'alice', password: 'password-alice-123' },
      });
      expect(aliceAfterWindow.status).toBe(200);
    });
  });

  it('2. resets account login failure counter and refunds login source count on success, and enforces 100-failure login source limit', async () => {
    await withTempCloudServer({}, async ({ server }) => {
      await apiJson(server.baseUrl, '/api/v1/auth/register', {
        method: 'POST',
        body: { username: 'resetuser', email: 'reset@example.com', password: 'correct-password-1' },
      });

      for (let i = 0; i < 9; i += 1) {
        const res = await apiJson(server.baseUrl, '/api/v1/auth/login', {
          method: 'POST',
          body: { usernameOrEmail: 'resetuser', password: 'wrong' },
        });
        expect(res.status).toBe(401);
      }

      const okRes = await apiJson(server.baseUrl, '/api/v1/auth/login', {
        method: 'POST',
        body: { usernameOrEmail: 'resetuser', password: 'correct-password-1' },
      });
      expect(okRes.status).toBe(200);

      for (let i = 0; i < 9; i += 1) {
        const res = await apiJson(server.baseUrl, '/api/v1/auth/login', {
          method: 'POST',
          body: { usernameOrEmail: 'resetuser', password: 'wrong' },
        });
        expect(res.status).toBe(401);
      }
    });

    // Verify login source total limit (100) and source-count refund on successful login
    await withTempCloudServer({}, async ({ server }) => {
      const reg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
        method: 'POST',
        body: { username: 'srcuser', email: 'srcuser@example.com', password: 'src-password-123' },
      });
      expect(reg.status).toBe(201);

      // 99 failed attempts across distinct nonexistent accounts bring source count to 99
      for (let i = 0; i < 99; i += 1) {
        const res = await apiJson(server.baseUrl, '/api/v1/auth/login', {
          method: 'POST',
          body: { usernameOrEmail: `missing_acct_${i}`, password: 'wrong' },
        });
        expect(res.status).toBe(401);
      }

      // Multiple successful logins must refund source count rather than tripping the 100-failure cap
      for (let i = 0; i < 5; i += 1) {
        const ok = await apiJson(server.baseUrl, '/api/v1/auth/login', {
          method: 'POST',
          body: { usernameOrEmail: 'srcuser', password: 'src-password-123' },
        });
        expect(ok.status).toBe(200);
      }

      // 100th failed attempt still returns 401
      const hundredth = await apiJson(server.baseUrl, '/api/v1/auth/login', {
        method: 'POST',
        body: { usernameOrEmail: 'missing_acct_99', password: 'wrong' },
      });
      expect(hundredth.status).toBe(401);

      // 101st attempt from the same source is rate-limited (429)
      const limited = await fetch(`${server.baseUrl}/api/v1/auth/login`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ usernameOrEmail: 'srcuser', password: 'src-password-123' }),
      });
      expect(limited.status).toBe(429);
      expect(Number(limited.headers.get('retry-after'))).toBeGreaterThan(0);
      const limitedJson = (await limited.json()) as any;
      expect(limitedJson.error.code).toBe('RATE_LIMITED');
      expect(limitedJson.error.details.scope).toBe('login');
    });
  });

  it('3. shares login failure counter across all 5 entrypoints and renders HTML 429 with Retry-After for forms', async () => {
    await withTempCloudServer(
      { config: { oidcIdpEnabled: true } },
      async ({ server }) => {
        const reg = await apiJson<{ accessToken: string }>(server.baseUrl, '/api/v1/auth/register', {
          method: 'POST',
          body: { username: 'shareduser', email: 'shared@example.com', password: 'shared-password-1' },
        });
        expect(reg.status).toBe(201);
        const accessToken = reg.json.data!.accessToken;

        // Create a linked server so /oidc/authorize validates client_id/redirect_uri
        const linked = await apiJson<{
          server: { oidcClientId: string; oidcProviderId: string; serverOrigin: string };
        }>(server.baseUrl, '/api/v1/linked-servers', {
          method: 'POST',
          token: accessToken,
          body: {
            name: 'Node 1',
            serverOrigin: 'https://node1.example.com',
            allowAnyWisleUser: true,
          },
        });
        expect(linked.status).toBe(201);
        const oidcClientId = linked.json.data!.server.oidcClientId;
        const oidcRedirectUri = `${linked.json.data!.server.serverOrigin}/api/v1/auth/external/${linked.json.data!.server.oidcProviderId}/callback`;

        const { codeChallenge } = createPkcePair();
        const pkceFormBody = new URLSearchParams({
          client_id: 'wisle-desktop',
          redirect_uri: 'wisle://auth/callback',
          code_challenge: codeChallenge,
          code_challenge_method: 'S256',
          state: 'st_1',
          usernameOrEmail: 'shareduser',
          password: 'wrong-password',
        });

        // 1-2: POST /api/v1/auth/login
        for (let i = 0; i < 2; i += 1) {
          const r = await apiJson(server.baseUrl, '/api/v1/auth/login', {
            method: 'POST',
            body: { usernameOrEmail: 'shareduser', password: 'wrong-password' },
          });
          expect(r.status).toBe(401);
        }

        // 3-4: POST /auth/authorize (form)
        for (let i = 0; i < 2; i += 1) {
          const r = await fetch(`${server.baseUrl}/auth/authorize`, {
            method: 'POST',
            headers: { 'content-type': 'application/x-www-form-urlencoded' },
            body: pkceFormBody.toString(),
          });
          expect(r.status).toBe(401);
        }

        // 5-6: POST /api/v1/auth/authorize (JSON)
        for (let i = 0; i < 2; i += 1) {
          const r = await apiJson(server.baseUrl, '/api/v1/auth/authorize', {
            method: 'POST',
            body: {
              clientId: 'wisle-desktop',
              redirectUri: 'wisle://auth/callback',
              codeChallenge,
              codeChallengeMethod: 'S256',
              state: 'st_2',
              usernameOrEmail: 'shareduser',
              password: 'wrong-password',
            },
          });
          expect(r.status).toBe(401);
        }

        // 7-8: POST /api/v1/auth/oauth/authorize (JSON)
        for (let i = 0; i < 2; i += 1) {
          const r = await apiJson(server.baseUrl, '/api/v1/auth/oauth/authorize', {
            method: 'POST',
            body: {
              clientId: 'wisle-desktop',
              redirectUri: 'wisle://auth/callback',
              codeChallenge,
              codeChallengeMethod: 'S256',
              state: 'st_3',
              usernameOrEmail: 'shareduser',
              password: 'wrong-password',
            },
          });
          expect(r.status).toBe(401);
        }

        // 9-10: POST /oidc/authorize (form)
        const oidcFormBody = new URLSearchParams({
          client_id: oidcClientId,
          redirect_uri: oidcRedirectUri,
          code_challenge: codeChallenge,
          code_challenge_method: 'S256',
          state: 'st_oidc',
          nonce: 'nonce_1',
          scope: 'openid profile email',
          usernameOrEmail: 'shareduser',
          password: 'wrong-password',
        });
        for (let i = 0; i < 2; i += 1) {
          const r = await fetch(`${server.baseUrl}/oidc/authorize`, {
            method: 'POST',
            headers: { 'content-type': 'application/x-www-form-urlencoded' },
            body: oidcFormBody.toString(),
          });
          expect(r.status).toBe(401);
        }

        // 11th via form POST /auth/authorize -> HTML 429 with Retry-After
        const htmlAuthRes = await fetch(`${server.baseUrl}/auth/authorize`, {
          method: 'POST',
          headers: { 'content-type': 'application/x-www-form-urlencoded' },
          body: pkceFormBody.toString(),
        });
        expect(htmlAuthRes.status).toBe(429);
        expect(htmlAuthRes.headers.get('content-type')).toContain('text/html');
        expect(Number(htmlAuthRes.headers.get('retry-after'))).toBeGreaterThan(0);
        const htmlAuthText = await htmlAuthRes.text();
        expect(htmlAuthText).toContain('Too many attempts. Please retry in');

        // Form POST /oidc/authorize -> HTML 429 with Retry-After
        const htmlOidcRes = await fetch(`${server.baseUrl}/oidc/authorize`, {
          method: 'POST',
          headers: { 'content-type': 'application/x-www-form-urlencoded' },
          body: oidcFormBody.toString(),
        });
        expect(htmlOidcRes.status).toBe(429);
        expect(htmlOidcRes.headers.get('content-type')).toContain('text/html');
        expect(Number(htmlOidcRes.headers.get('retry-after'))).toBeGreaterThan(0);
        const htmlOidcText = await htmlOidcRes.text();
        expect(htmlOidcText).toContain('Too many attempts. Please retry in');

        // Existing Bearer session on /api/v1/auth/oauth/authorize is unaffected and skips password hashing
        const hashBeforeBearer = getPasswordHashInvocationCount();
        const bearerAuth = await apiJson(server.baseUrl, '/api/v1/auth/oauth/authorize', {
          method: 'POST',
          token: accessToken,
          body: {
            clientId: 'wisle-desktop',
            redirectUri: 'wisle://auth/callback',
            codeChallenge,
            codeChallengeMethod: 'S256',
            state: 'st_bearer',
          },
        });
        expect(bearerAuth.status).toBe(200);
        expect(getPasswordHashInvocationCount()).toBe(hashBeforeBearer);
      },
    );
  });

  it('4. enforces concurrency-safe login reservation so exactly 10 of 40 concurrent attempts reach password verification', async () => {
    await withTempCloudServer({}, async ({ server }) => {
      await apiJson(server.baseUrl, '/api/v1/auth/register', {
        method: 'POST',
        body: { username: 'concuser', email: 'conc@example.com', password: 'conc-password-123' },
      });

      const beforeCount = getPasswordHashInvocationCount();
      const responses = await Promise.all(
        Array.from({ length: 40 }, () =>
          fetch(`${server.baseUrl}/api/v1/auth/login`, {
            method: 'POST',
            headers: { 'content-type': 'application/json' },
            body: JSON.stringify({ usernameOrEmail: 'concuser', password: 'wrong-password' }),
          }),
        ),
      );
      const afterCount = getPasswordHashInvocationCount();

      const statuses = responses.map((r) => r.status);
      expect(statuses.filter((s) => s === 401).length).toBe(10);
      expect(statuses.filter((s) => s === 429).length).toBe(30);
      expect(afterCount - beforeCount).toBe(10);
    });
  });

  it('5. falls back to per-account limit (30) when trustProxyHeaders is false behind loopback proxy with varying forwarded headers', async () => {
    await withTempCloudServer({ config: { trustProxyHeaders: false } }, async ({ server }) => {
      await apiJson(server.baseUrl, '/api/v1/auth/register', {
        method: 'POST',
        body: { username: 'proxya', email: 'proxya@example.com', password: 'password-proxya-1' },
      });
      await apiJson(server.baseUrl, '/api/v1/auth/register', {
        method: 'POST',
        body: { username: 'proxyb', email: 'proxyb@example.com', password: 'password-proxyb-1' },
      });

      for (let i = 0; i < 30; i += 1) {
        const res = await apiJson(server.baseUrl, '/api/v1/auth/login', {
          method: 'POST',
          headers: { 'x-forwarded-for': `198.51.101.${(i % 200) + 1}` },
          body: { usernameOrEmail: 'proxya', password: 'wrong' },
        });
        expect(res.status).toBe(401);
      }

      const thirtyFirst = await apiJson(server.baseUrl, '/api/v1/auth/login', {
        method: 'POST',
        headers: { 'x-forwarded-for': '8.8.8.8' },
        body: { usernameOrEmail: 'proxya', password: 'wrong' },
      });
      expect(thirtyFirst.status).toBe(429);

      // Another account is unaffected
      const otherAccount = await apiJson(server.baseUrl, '/api/v1/auth/login', {
        method: 'POST',
        headers: { 'x-forwarded-for': '1.1.1.1' },
        body: { usernameOrEmail: 'proxyb', password: 'password-proxyb-1' },
      });
      expect(otherAccount.status).toBe(200);
    });
  });

  it('6. ignores forwarded headers when trustProxyHeaders is false and direct IP is public', () => {
    const c1 = makeMockContext({
      remoteAddress: '93.184.216.34',
      headers: { 'x-forwarded-for': '1.1.1.1' },
    });
    const c2 = makeMockContext({
      remoteAddress: '93.184.216.34',
      headers: { 'x-forwarded-for': '8.8.8.8', 'x-real-ip': '9.9.9.9' },
    });
    expect(resolveClientSource(c1, { trustProxyHeaders: false })).toEqual({
      kind: 'ip',
      key: '93.184.216.34',
    });
    expect(resolveClientSource(c2, { trustProxyHeaders: false })).toEqual({
      kind: 'ip',
      key: '93.184.216.34',
    });
  });

  it('7. uses the last X-Forwarded-For address when trustProxyHeaders is true', async () => {
    await withTempCloudServer({ config: { trustProxyHeaders: true } }, async ({ server }) => {
      await apiJson(server.baseUrl, '/api/v1/auth/register', {
        method: 'POST',
        body: { username: 'xffuser', email: 'xff@example.com', password: 'xff-password-123' },
      });

      // Vary the earlier spoofed addresses, keep the last proxy-appended address constant
      for (let i = 0; i < 10; i += 1) {
        const res = await apiJson(server.baseUrl, '/api/v1/auth/login', {
          method: 'POST',
          headers: { 'x-forwarded-for': `198.51.101.${i + 1}, 1.1.1.1` },
          body: { usernameOrEmail: 'xffuser', password: 'wrong' },
        });
        expect(res.status).toBe(401);
      }

      // 11th with another spoofed prefix but same last address -> 429
      const limited = await apiJson(server.baseUrl, '/api/v1/auth/login', {
        method: 'POST',
        headers: { 'x-forwarded-for': '9.9.9.9, 1.1.1.1' },
        body: { usernameOrEmail: 'xffuser', password: 'wrong' },
      });
      expect(limited.status).toBe(429);

      // Different last address -> separate counter, allowed
      const differentLast = await apiJson(server.baseUrl, '/api/v1/auth/login', {
        method: 'POST',
        headers: { 'x-forwarded-for': '9.9.9.9, 8.8.8.8' },
        body: { usernameOrEmail: 'xffuser', password: 'xff-password-123' },
      });
      expect(differentLast.status).toBe(200);
    });
  });

  it('8. resolves client source across all matrix rows, IPv4-mapped IPv6, IPv6 /64, and invalid values', () => {
    // trust=false, public direct, no forwarded -> direct
    expect(
      resolveClientSource(makeMockContext({ remoteAddress: '93.184.216.34' }), {
        trustProxyHeaders: false,
      }),
    ).toEqual({ kind: 'ip', key: '93.184.216.34' });

    // trust=false, IPv4-mapped public direct with forwarded -> unwrapped public IPv4
    expect(
      resolveClientSource(
        makeMockContext({
          remoteAddress: '::ffff:93.184.216.34',
          headers: { 'x-forwarded-for': '1.1.1.1' },
        }),
        { trustProxyHeaders: false },
      ),
    ).toEqual({ kind: 'ip', key: '93.184.216.34' });

    // trust=false, loopback/private without forwarded -> direct
    expect(
      resolveClientSource(makeMockContext({ remoteAddress: '127.0.0.1' }), {
        trustProxyHeaders: false,
      }),
    ).toEqual({ kind: 'ip', key: '127.0.0.1' });
    expect(
      resolveClientSource(makeMockContext({ remoteAddress: '::ffff:10.0.0.5' }), {
        trustProxyHeaders: false,
      }),
    ).toEqual({ kind: 'ip', key: '10.0.0.5' });

    // trust=false, private/loopback with XFF, X-Real-IP, or Forwarded -> indistinguishable
    for (const headers of [
      { 'x-forwarded-for': '1.1.1.1' },
      { 'x-real-ip': '1.1.1.1' },
      { forwarded: 'for=1.1.1.1' },
    ]) {
      expect(
        resolveClientSource(
          makeMockContext({ remoteAddress: '::ffff:127.0.0.1', headers }),
          { trustProxyHeaders: false },
        ).kind,
      ).toBe('indistinguishable');
    }

    // trust=false, link-local IPv6 with zone id + forwarded -> private -> indistinguishable (untrusted_proxy)
    expect(
      resolveClientSource(
        makeMockContext({
          remoteAddress: 'fe80::1%eth0',
          headers: { 'x-forwarded-for': '1.1.1.1' },
        }),
        { trustProxyHeaders: false },
      ),
    ).toEqual({ kind: 'indistinguishable', reason: 'untrusted_proxy' });

    // trust=true, with XFF -> last IP; without XFF with X-Real-IP -> X-Real-IP
    expect(
      resolveClientSource(
        makeMockContext({
          remoteAddress: '127.0.0.1',
          headers: { 'x-forwarded-for': '1.1.1.1, 8.8.8.8' },
        }),
        { trustProxyHeaders: true },
      ),
    ).toEqual({ kind: 'ip', key: '8.8.8.8' });

    expect(
      resolveClientSource(
        makeMockContext({
          remoteAddress: '127.0.0.1',
          headers: { 'x-real-ip': '9.9.9.9' },
        }),
        { trustProxyHeaders: true },
      ),
    ).toEqual({ kind: 'ip', key: '9.9.9.9' });

    // trust=true, invalid forwarded values or only Forwarded header -> indistinguishable
    for (const headers of [
      { 'x-forwarded-for': '1.1.1.1, not-an-ip' },
      { 'x-forwarded-for': '1.1.1.1:8080' },
      { 'x-real-ip': 'invalid' },
      { forwarded: 'for=1.1.1.1' },
    ]) {
      expect(
        resolveClientSource(
          makeMockContext({ remoteAddress: '127.0.0.1', headers }),
          { trustProxyHeaders: true },
        ).kind,
      ).toBe('indistinguishable');
    }

    // trust=true, no forwarded headers -> direct IP
    expect(
      resolveClientSource(makeMockContext({ remoteAddress: '127.0.0.1' }), {
        trustProxyHeaders: true,
      }),
    ).toEqual({ kind: 'ip', key: '127.0.0.1' });

    // Missing remoteAddress -> indistinguishable
    expect(resolveClientSource(makeMockContext({}), { trustProxyHeaders: true }).kind).toBe(
      'indistinguishable',
    );
    expect(resolveClientSource(makeMockContext({}), { trustProxyHeaders: false }).kind).toBe(
      'indistinguishable',
    );

    // IPv6 /64 grouping
    const v6a = resolveClientSource(
      makeMockContext({
        remoteAddress: '127.0.0.1',
        headers: { 'x-forwarded-for': '2606:4700:4700:1234::1' },
      }),
      { trustProxyHeaders: true },
    );
    const v6b = resolveClientSource(
      makeMockContext({
        remoteAddress: '127.0.0.1',
        headers: { 'x-forwarded-for': '2606:4700:4700:1234:abcd:ef01:2345:6789' },
      }),
      { trustProxyHeaders: true },
    );
    expect(v6a).toEqual({ kind: 'ip', key: '2606:4700:4700:1234::/64' });
    expect(v6b).toEqual(v6a);
  });

  it('9. limits registration on the 21st attempt without invoking password hashing', async () => {
    await withTempCloudServer({}, async ({ server }) => {
      for (let i = 0; i < 20; i += 1) {
        const res = await apiJson(server.baseUrl, '/api/v1/auth/register', {
          method: 'POST',
          body: {
            username: `regu_${i}`,
            email: `regu_${i}@example.com`,
            password: 'password-123456',
          },
        });
        expect(res.status).toBe(201);
      }

      const beforeHash = getPasswordHashInvocationCount();
      const twentyFirst = await fetch(`${server.baseUrl}/api/v1/auth/register`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          username: 'regu_20',
          email: 'regu_20@example.com',
          password: 'password-123456',
        }),
      });
      expect(twentyFirst.status).toBe(429);
      expect(Number(twentyFirst.headers.get('retry-after'))).toBeGreaterThan(0);
      expect(getPasswordHashInvocationCount()).toBe(beforeHash);
    });
  });

  it('10. limits refresh token rotation per session family without revoking the session or affecting other sessions', async () => {
    let nowMs = 1_700_000_000_000;
    await withTempCloudServer({ now: () => nowMs }, async ({ server }) => {
      const reg = await apiJson<{ refreshToken: string }>(server.baseUrl, '/api/v1/auth/register', {
        method: 'POST',
        body: { username: 'refuser', email: 'ref@example.com', password: 'ref-password-123' },
      });
      expect(reg.status).toBe(201);
      let sessionARefresh = reg.json.data!.refreshToken;

      const loginB = await apiJson<{ refreshToken: string }>(server.baseUrl, '/api/v1/auth/login', {
        method: 'POST',
        body: { usernameOrEmail: 'refuser', password: 'ref-password-123' },
      });
      expect(loginB.status).toBe(200);
      const sessionBRefresh = loginB.json.data!.refreshToken;

      for (let i = 0; i < 60; i += 1) {
        const res = await apiJson<{ refreshToken: string }>(
          server.baseUrl,
          '/api/v1/auth/oauth/token',
          {
            method: 'POST',
            body: { grantType: 'refresh_token', refreshToken: sessionARefresh },
          },
        );
        expect(res.status).toBe(200);
        sessionARefresh = res.json.data!.refreshToken;
      }

      // 61st refresh on session A returns 429
      const sixtyFirst = await fetch(`${server.baseUrl}/api/v1/auth/oauth/token`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ grantType: 'refresh_token', refreshToken: sessionARefresh }),
      });
      expect(sixtyFirst.status).toBe(429);
      expect(Number(sixtyFirst.headers.get('retry-after'))).toBeGreaterThan(0);
      const sixtyFirstJson = (await sixtyFirst.json()) as any;
      expect(sixtyFirstJson.error.code).toBe('RATE_LIMITED');
      expect(sixtyFirstJson.error.retryable).toBe(true);

      // Session B is unaffected
      const sessionBRes = await apiJson<{ refreshToken: string }>(
        server.baseUrl,
        '/api/v1/auth/oauth/token',
        {
          method: 'POST',
          body: { grantType: 'refresh_token', refreshToken: sessionBRefresh },
        },
      );
      expect(sessionBRes.status).toBe(200);

      // After 5-minute window, session A's unrotated token still refreshes cleanly (not revoked)
      nowMs += RATE_LIMIT_RULES.oauthTokenRefreshSession.windowMs;
      const recovered = await apiJson<{ refreshToken: string }>(
        server.baseUrl,
        '/api/v1/auth/oauth/token',
        {
          method: 'POST',
          body: { grantType: 'refresh_token', refreshToken: sessionARefresh },
        },
      );
      expect(recovered.status).toBe(200);
    });

    // Verify per-source 600-request limit on POST /api/v1/auth/oauth/token
    await withTempCloudServer({}, async ({ server }) => {
      for (let batch = 0; batch < 12; batch += 1) {
        const results = await Promise.all(
          Array.from({ length: 50 }, () =>
            fetch(`${server.baseUrl}/api/v1/auth/oauth/token`, {
              method: 'POST',
              headers: { 'content-type': 'application/json' },
              body: JSON.stringify({ grantType: 'authorization_code', code: 'invalid' }),
            }),
          ),
        );
        for (const res of results) {
          expect(res.status).not.toBe(429);
        }
      }

      const limited = await fetch(`${server.baseUrl}/api/v1/auth/oauth/token`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ grantType: 'authorization_code', code: 'invalid' }),
      });
      expect(limited.status).toBe(429);
      expect(Number(limited.headers.get('retry-after'))).toBeGreaterThan(0);
      const body = (await limited.json()) as any;
      expect(body.ok).toBe(false);
      expect(body.error.code).toBe('RATE_LIMITED');
      expect(body.error.retryable).toBe(true);
      expect(body.error.details.scope).toBe('oauth_token');
    });
  });

  it('11. returns 429 RATE_LIMITED (not invalid_grant) when /oidc/token exceeds source limit', async () => {
    await withTempCloudServer(
      { config: { oidcIdpEnabled: true } },
      async ({ server }) => {
        // Send 600 requests in batches of 50
        for (let batch = 0; batch < 12; batch += 1) {
          const results = await Promise.all(
            Array.from({ length: 50 }, () =>
              fetch(`${server.baseUrl}/oidc/token`, {
                method: 'POST',
                headers: { 'content-type': 'application/json' },
                body: JSON.stringify({ grant_type: 'authorization_code', code: 'invalid' }),
              }),
            ),
          );
          for (const res of results) {
            expect(res.status).not.toBe(429);
          }
        }

        const limited = await fetch(`${server.baseUrl}/oidc/token`, {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ grant_type: 'authorization_code', code: 'invalid' }),
        });
        expect(limited.status).toBe(429);
        expect(Number(limited.headers.get('retry-after'))).toBeGreaterThan(0);
        const body = (await limited.json()) as any;
        expect(body.ok).toBe(false);
        expect(body.error.code).toBe('RATE_LIMITED');
        expect(body.error.retryable).toBe(true);
        expect(body.error.details.scope).toBe('oidc_token');
      },
    );
  });

  it('12. enforces admin auth failure limit without counting valid, expired, revoked, non-admin, missing-credential, or indistinguishable requests', async () => {
    const adminToken = 'test-admin-secret-token-value-123456';
    await withTempCloudServer(
      {
        config: {
          adminApiToken: adminToken,
          adminUserIds: ['usr_allowlisted_placeholder'],
          trustProxyHeaders: false,
        },
      },
      async ({ server }) => {
        // 40 consecutive valid admin requests are never limited
        for (let i = 0; i < 40; i += 1) {
          const res = await apiJson(server.baseUrl, '/api/v1/admin/session', {
            headers: { 'x-wisle-admin-token': adminToken },
          });
          expect(res.status).toBe(200);
        }

        // Register a normal non-admin user to get valid, revoked, and expired JWTs
        const reg = await apiJson<{ accessToken: string; refreshToken: string; user: { id: string } }>(
          server.baseUrl,
          '/api/v1/auth/register',
          {
            method: 'POST',
            body: { username: 'nonadmin', email: 'nonadmin@example.com', password: 'password-123456' },
          },
        );
        expect(reg.status).toBe(201);
        const nonAdminJwt = reg.json.data!.accessToken;

        const regRevoked = await apiJson<{ accessToken: string; refreshToken: string }>(
          server.baseUrl,
          '/api/v1/auth/register',
          {
            method: 'POST',
            body: { username: 'revokeduser', email: 'revoked@example.com', password: 'password-123456' },
          },
        );
        expect(regRevoked.status).toBe(201);
        const revokedJwt = regRevoked.json.data!.accessToken;
        await apiJson(server.baseUrl, '/api/v1/auth/logout', {
          method: 'POST',
          token: revokedJwt,
          body: { refreshToken: regRevoked.json.data!.refreshToken },
        });

        // 25 missing credentials, 25 non-admin JWTs, 25 revoked JWTs -> none count toward admin limit
        for (let i = 0; i < 25; i += 1) {
          const noCred = await apiJson(server.baseUrl, '/api/v1/admin/session');
          expect(noCred.status).toBe(403);
          const nonAdmin = await apiJson(server.baseUrl, '/api/v1/admin/session', {
            token: nonAdminJwt,
          });
          expect(nonAdmin.status).toBe(403);
          const revoked = await apiJson(server.baseUrl, '/api/v1/admin/session', {
            token: revokedJwt,
          });
          expect(revoked.status).toBe(401);
        }

        // Valid token still works
        const stillOk = await apiJson(server.baseUrl, '/api/v1/admin/session', {
          headers: { 'x-wisle-admin-token': adminToken },
        });
        expect(stillOk.status).toBe(200);

        // When source is indistinguishable (loopback + forwarded header while trustProxyHeaders=false),
        // even 25 bad tokens do not block valid admin token
        for (let i = 0; i < 25; i += 1) {
          const bad = await apiJson(server.baseUrl, '/api/v1/admin/session', {
            headers: {
              'x-wisle-admin-token': 'wrong-token',
              'x-forwarded-for': '1.1.1.1',
            },
          });
          expect(bad.status).toBe(403);
        }
        const okIndistinguishable = await apiJson(server.baseUrl, '/api/v1/admin/session', {
          headers: {
            'x-wisle-admin-token': adminToken,
            'x-forwarded-for': '1.1.1.1',
          },
        });
        expect(okIndistinguishable.status).toBe(200);

        // Now send 20 bad tokens directly (distinguishable loopback source)
        for (let i = 0; i < 20; i += 1) {
          const bad = await apiJson(server.baseUrl, '/api/v1/admin/session', {
            headers: { 'x-wisle-admin-token': 'wrong-token' },
          });
          expect(bad.status).toBe(403);
        }

        // 21st request returns 429 even with valid token
        const blockedValid = await fetch(`${server.baseUrl}/api/v1/admin/session`, {
          headers: { 'x-wisle-admin-token': adminToken },
        });
        expect(blockedValid.status).toBe(429);
        expect(Number(blockedValid.headers.get('retry-after'))).toBeGreaterThan(0);

        // Missing credentials still returns 403 even when source is limited
        const missingCred = await apiJson(server.baseUrl, '/api/v1/admin/session');
        expect(missingCred.status).toBe(403);
      },
    );

    // Also verify expired JWT (AUTH_TOKEN_EXPIRED) does not count
    await withTempCloudServer(
      {
        config: {
          adminApiToken: adminToken,
          adminUserIds: ['usr_allowlisted_placeholder'],
          accessTokenTtlSec: 1,
        },
      },
      async ({ server }) => {
        const reg = await apiJson<{ accessToken: string }>(server.baseUrl, '/api/v1/auth/register', {
          method: 'POST',
          body: { username: 'expuser', email: 'exp@example.com', password: 'password-123456' },
        });
        expect(reg.status).toBe(201);
        const expiredJwt = reg.json.data!.accessToken;
        await new Promise((r) => setTimeout(r, 1100));

        for (let i = 0; i < 22; i += 1) {
          const res = await apiJson(server.baseUrl, '/api/v1/admin/session', {
            token: expiredJwt,
          });
          expect(res.status).toBe(401);
          expect(res.json.error.code).toBe('AUTH_TOKEN_EXPIRED');
        }

        const ok = await apiJson(server.baseUrl, '/api/v1/admin/session', {
          headers: { 'x-wisle-admin-token': adminToken },
        });
        expect(ok.status).toBe(200);
      },
    );

    // Verify invalid non-JWT Bearer and invalid JWT-shaped session token both count toward admin auth failures
    await withTempCloudServer(
      {
        config: {
          adminApiToken: adminToken,
          adminUserIds: ['usr_allowlisted_placeholder'],
          trustProxyHeaders: true,
        },
      },
      async ({ server }) => {
        // 20 invalid non-JWT Bearer tokens -> 21st request from same source returns 429
        for (let i = 0; i < 20; i += 1) {
          const res = await apiJson(server.baseUrl, '/api/v1/admin/session', {
            headers: {
              authorization: 'Bearer not-a-session-token',
              'x-forwarded-for': '198.51.100.10',
            },
          });
          expect(res.status).toBe(403);
        }
        const blockedNonJwt = await fetch(`${server.baseUrl}/api/v1/admin/session`, {
          headers: {
            'x-wisle-admin-token': adminToken,
            'x-forwarded-for': '198.51.100.10',
          },
        });
        expect(blockedNonJwt.status).toBe(429);
        expect(Number(blockedNonJwt.headers.get('retry-after'))).toBeGreaterThan(0);

        // 20 invalid JWT-shaped session tokens -> 21st request from same source returns 429
        for (let i = 0; i < 20; i += 1) {
          const res = await apiJson(server.baseUrl, '/api/v1/admin/session', {
            headers: {
              authorization: 'Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c3JfZmFrZSJ9.invalid_sig',
              'x-forwarded-for': '198.51.100.11',
            },
          });
          expect(res.status).toBe(403);
        }
        const blockedInvalidJwt = await fetch(`${server.baseUrl}/api/v1/admin/session`, {
          headers: {
            'x-wisle-admin-token': adminToken,
            'x-forwarded-for': '198.51.100.11',
          },
        });
        expect(blockedInvalidJwt.status).toBe(429);
        expect(Number(blockedInvalidJwt.headers.get('retry-after'))).toBeGreaterThan(0);
      },
    );
  });

  it('13. limits password change and redemption failures on the 11th attempt, and does not count redeem success or 5xx', async () => {
    const adminToken = 'redeem-admin-token-1234567890';
    await withTempCloudServer(
      {
        config: {
          billingEnabled: true,
          paidBillingEnabled: true,
          adminApiToken: adminToken,
        },
      },
      async ({ server }) => {
        const reg = await apiJson<{ accessToken: string }>(server.baseUrl, '/api/v1/auth/register', {
          method: 'POST',
          body: { username: 'pwredeem', email: 'pwredeem@example.com', password: 'old-password-123' },
        });
        expect(reg.status).toBe(201);
        let token = reg.json.data!.accessToken;

        // Missing currentPassword does NOT count as an old-password failure:
        // 11 consecutive requests without currentPassword all return 401, then valid change succeeds
        for (let i = 0; i < 11; i += 1) {
          const res = await apiJson(server.baseUrl, '/api/v1/auth/password', {
            method: 'POST',
            token,
            body: { newPassword: 'changed-password-1' },
          });
          expect(res.status).toBe(401);
          expect(res.json.error.code).toBe('AUTH_INVALID_CREDENTIALS');
        }
        const okAfterMissing = await apiJson(server.baseUrl, '/api/v1/auth/password', {
          method: 'POST',
          token,
          body: { currentPassword: 'old-password-123', newPassword: 'changed-password-1' },
        });
        expect(okAfterMissing.status).toBe(200);

        const loginAfterFirstChange = await apiJson<{ accessToken: string }>(
          server.baseUrl,
          '/api/v1/auth/login',
          {
            method: 'POST',
            body: { usernameOrEmail: 'pwredeem', password: 'changed-password-1' },
          },
        );
        expect(loginAfterFirstChange.status).toBe(200);
        token = loginAfterFirstChange.json.data!.accessToken;

        // Successful password change resets failure counter:
        // 9 wrong attempts -> 1 valid change -> 10 more wrong attempts still return 401 before 11th returns 429
        for (let i = 0; i < 9; i += 1) {
          const res = await apiJson(server.baseUrl, '/api/v1/auth/password', {
            method: 'POST',
            token,
            body: { currentPassword: 'wrong-old-password', newPassword: 'changed-password-2' },
          });
          expect(res.status).toBe(401);
        }
        const okResetChange = await apiJson(server.baseUrl, '/api/v1/auth/password', {
          method: 'POST',
          token,
          body: { currentPassword: 'changed-password-1', newPassword: 'changed-password-2' },
        });
        expect(okResetChange.status).toBe(200);

        const loginAfterSecondChange = await apiJson<{ accessToken: string }>(
          server.baseUrl,
          '/api/v1/auth/login',
          {
            method: 'POST',
            body: { usernameOrEmail: 'pwredeem', password: 'changed-password-2' },
          },
        );
        expect(loginAfterSecondChange.status).toBe(200);
        token = loginAfterSecondChange.json.data!.accessToken;

        // Password change: 10 wrong currentPassword -> 11th returns 429
        for (let i = 0; i < 10; i += 1) {
          const res = await apiJson(server.baseUrl, '/api/v1/auth/password', {
            method: 'POST',
            token,
            body: { currentPassword: 'wrong-old-password', newPassword: 'new-password-123' },
          });
          expect(res.status).toBe(401);
        }
        const eleventhPw = await fetch(`${server.baseUrl}/api/v1/auth/password`, {
          method: 'POST',
          headers: {
            'content-type': 'application/json',
            authorization: `Bearer ${token}`,
          },
          body: JSON.stringify({
            currentPassword: 'changed-password-2',
            newPassword: 'new-password-123',
          }),
        });
        expect(eleventhPw.status).toBe(429);
        expect(Number(eleventhPw.headers.get('retry-after'))).toBeGreaterThan(0);

        // Generate 1 valid redemption code
        const createdCodes = await apiJson<{ items: Array<{ code: string }> }>(
          server.baseUrl,
          '/api/v1/billing/admin/codes',
          {
            method: 'POST',
            headers: { 'x-wisle-admin-token': adminToken },
            body: { planId: 'pro', count: 1 },
          },
        );
        expect(createdCodes.status).toBe(201);
        const validCode = createdCodes.json.data!.items[0]!.code;

        // 9 failed redemptions
        for (let i = 0; i < 9; i += 1) {
          const res = await apiJson(server.baseUrl, '/api/v1/billing/redeem', {
            method: 'POST',
            token,
            body: { code: `INVALID-CODE-${i}` },
          });
          expect(res.status).toBe(404);
        }

        // 1 successful redemption does NOT consume a failure slot
        const okRedeem = await apiJson(server.baseUrl, '/api/v1/billing/redeem', {
          method: 'POST',
          token,
          body: { code: validCode },
        });
        expect(okRedeem.status).toBe(200);

        // 1 5xx error during redeemCode does NOT consume a failure slot
        const origRedeem = server.ctx.services.subscription.redeemCode.bind(
          server.ctx.services.subscription,
        );
        const spy = vi
          .spyOn(server.ctx.services.subscription, 'redeemCode')
          .mockRejectedValueOnce(new Error('transient db error'));
        const err500 = await apiJson(server.baseUrl, '/api/v1/billing/redeem', {
          method: 'POST',
          token,
          body: { code: 'TRIGGER-500' },
        });
        expect(err500.status).toBe(500);
        spy.mockImplementation(origRedeem);

        // 10th failure still gets 404
        const tenthFail = await apiJson(server.baseUrl, '/api/v1/billing/redeem', {
          method: 'POST',
          token,
          body: { code: 'INVALID-CODE-10' },
        });
        expect(tenthFail.status).toBe(404);

        // 11th failure returns 429
        const eleventhFail = await fetch(`${server.baseUrl}/api/v1/billing/redeem`, {
          method: 'POST',
          headers: {
            'content-type': 'application/json',
            authorization: `Bearer ${token}`,
          },
          body: JSON.stringify({ code: 'INVALID-CODE-11' }),
        });
        expect(eleventhFail.status).toBe(429);
        expect(Number(eleventhFail.headers.get('retry-after'))).toBeGreaterThan(0);
      },
    );
  });

  it('14. keeps limiter size bounded at maxEntries=50 across 5000 keys while preserving active limits', () => {
    const nowMs = 1_700_000_000_000;
    const limiter = new FixedWindowRateLimiter({ maxEntries: 50, now: () => nowMs });

    // Exhaust a key so it is actively rate-limited
    for (let i = 0; i < 10; i += 1) {
      const res = limiter.consume({
        key: 'login:acct_src:blocked',
        limit: 10,
        windowMs: 60_000,
        scope: 'login',
      });
      expect(res.allowed).toBe(true);
    }
    expect(
      limiter.consume({
        key: 'login:acct_src:blocked',
        limit: 10,
        windowMs: 60_000,
        scope: 'login',
      }).allowed,
    ).toBe(false);

    // Insert 5000 distinct non-limited keys
    for (let i = 0; i < 5000; i += 1) {
      const res = limiter.consume({
        key: `login:acct_src:noise_${i}`,
        limit: 10,
        windowMs: 60_000,
        scope: 'login',
      });
      expect(res.allowed).toBe(true);
      expect(limiter.size).toBeLessThanOrEqual(50);
    }

    // Actively limited key was NOT evicted
    expect(
      limiter.consume({
        key: 'login:acct_src:blocked',
        limit: 10,
        windowMs: 60_000,
        scope: 'login',
      }).allowed,
    ).toBe(false);
  });

  it('15. caps password hash concurrency at 2, rejects when queue of 64 is full, releases slots on error, and does not count queue rejection as login failure', async () => {
    let active = 0;
    let maxActive = 0;
    const releases: Array<{ resolve: () => void; reject: (err: Error) => void }> = [];

    const totalAccepted = PASSWORD_HASH_MAX_CONCURRENT + PASSWORD_HASH_MAX_QUEUE;
    const tasks: Array<Promise<{ ok: true; value: string } | { ok: false; err: unknown }>> = [];

    for (let i = 0; i < totalAccepted + 4; i += 1) {
      const p = runWithPasswordHashSlot(async () => {
        active += 1;
        maxActive = Math.max(maxActive, active);
        try {
          await new Promise<void>((resolve, reject) => {
            releases.push({ resolve, reject });
          });
          return `ok_${i}`;
        } finally {
          active -= 1;
        }
      }).then(
        (value) => ({ ok: true as const, value }),
        (err) => ({ ok: false as const, err }),
      );
      tasks.push(p);
    }

    // Give microtasks a turn so the first 2 enter and 64 queue
    await new Promise((r) => setTimeout(r, 10));
    expect(maxActive).toBe(PASSWORD_HASH_MAX_CONCURRENT);
    expect(active).toBe(PASSWORD_HASH_MAX_CONCURRENT);

    // The 4 overflow tasks immediately rejected with 429 RATE_LIMITED (scope: password_hash)
    for (let i = totalAccepted; i < totalAccepted + 4; i += 1) {
      const settled = await tasks[i]!;
      expect(settled.ok).toBe(false);
      const err = !settled.ok ? settled.err : null;
      expect(err).toBeInstanceOf(AppError);
      const appErr = err as AppError;
      expect(appErr.status).toBe(429);
      expect(appErr.code).toBe('RATE_LIMITED');
      expect(appErr.retryable).toBe(true);
      expect(appErr.details).toEqual({ retryAfterSec: 1, scope: 'password_hash' });
    }

    // Verify login while queue is full returns 429 password_hash AND does NOT consume a login failure slot
    await withTempCloudServer({}, async ({ server }) => {
      // Release all slots first to register a user, then refill queue
      while (releases.length > 0) {
        releases.shift()!.resolve();
        await new Promise((r) => setTimeout(r, 0));
      }
      await Promise.all(tasks);

      await apiJson(server.baseUrl, '/api/v1/auth/register', {
        method: 'POST',
        body: { username: 'qlogin', email: 'qlogin@example.com', password: 'qlogin-password-1' },
      });

      // Fill the 2 active + 64 queued slots again
      const holdReleases: Array<{ resolve: () => void; reject: (err: Error) => void }> = [];
      const heldTasks: Array<Promise<void>> = [];
      for (let i = 0; i < totalAccepted; i += 1) {
        heldTasks.push(
          runWithPasswordHashSlot(
            () =>
              new Promise<void>((resolve, reject) => {
                holdReleases.push({ resolve, reject });
              }),
          ).catch(() => {}),
        );
      }
      await new Promise((r) => setTimeout(r, 10));

      // Login attempt while queue is full -> 429 password_hash
      const queueFullRes = await fetch(`${server.baseUrl}/api/v1/auth/login`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ usernameOrEmail: 'qlogin', password: 'wrong-password' }),
      });
      expect(queueFullRes.status).toBe(429);
      expect(queueFullRes.headers.get('retry-after')).toBe('1');
      const queueFullJson = (await queueFullRes.json()) as any;
      expect(queueFullJson.error.details.scope).toBe('password_hash');

      // Drain held tasks
      while (holdReleases.length > 0) {
        holdReleases.shift()!.resolve();
        await new Promise((r) => setTimeout(r, 0));
      }
      await Promise.all(heldTasks);

      // Reject at least PASSWORD_HASH_MAX_CONCURRENT (2) tasks sequentially, then verify
      // subsequent concurrent tasks all complete and still observe max concurrency of 2
      for (let i = 0; i < PASSWORD_HASH_MAX_CONCURRENT; i += 1) {
        await expect(
          runWithPasswordHashSlot(async () => {
            throw new Error(`simulated hash failure ${i}`);
          }),
        ).rejects.toThrow(`simulated hash failure ${i}`);
      }

      let postErrActive = 0;
      let postErrMaxActive = 0;
      const postErrReleases: Array<() => void> = [];
      const postErrTasks = Array.from({ length: PASSWORD_HASH_MAX_CONCURRENT + 2 }, (_, idx) =>
        runWithPasswordHashSlot(async () => {
          postErrActive += 1;
          postErrMaxActive = Math.max(postErrMaxActive, postErrActive);
          try {
            await new Promise<void>((resolve) => {
              postErrReleases.push(resolve);
            });
            return idx;
          } finally {
            postErrActive -= 1;
          }
        }),
      );
      await new Promise((r) => setTimeout(r, 10));
      expect(postErrMaxActive).toBe(PASSWORD_HASH_MAX_CONCURRENT);
      expect(postErrActive).toBe(PASSWORD_HASH_MAX_CONCURRENT);
      while (postErrReleases.length > 0) {
        postErrReleases.shift()!();
        await new Promise((r) => setTimeout(r, 0));
      }
      expect(await Promise.all(postErrTasks)).toEqual([0, 1, 2, 3]);

      // Account still has all 10 login failure attempts available (queue rejection was refunded)
      for (let i = 0; i < 10; i += 1) {
        const res = await apiJson(server.baseUrl, '/api/v1/auth/login', {
          method: 'POST',
          body: { usernameOrEmail: 'qlogin', password: 'wrong-password' },
        });
        expect(res.status).toBe(401);
      }
    });
  });

  it('16. disables request rate limits when rateLimitEnabled is false while keeping password hash concurrency limit active', async () => {
    await withTempCloudServer({ config: { rateLimitEnabled: false } }, async ({ server }) => {
      await apiJson(server.baseUrl, '/api/v1/auth/register', {
        method: 'POST',
        body: { username: 'nolimit', email: 'nolimit@example.com', password: 'nolimit-password-1' },
      });

      for (let i = 0; i < 15; i += 1) {
        const res = await apiJson(server.baseUrl, '/api/v1/auth/login', {
          method: 'POST',
          body: { usernameOrEmail: 'nolimit', password: 'wrong-password' },
        });
        expect(res.status).toBe(401);
      }

      // Password hash queue cap still rejects when full
      const totalAccepted = PASSWORD_HASH_MAX_CONCURRENT + PASSWORD_HASH_MAX_QUEUE;
      const releases: Array<() => void> = [];
      const held = Array.from({ length: totalAccepted }, () =>
        runWithPasswordHashSlot(
          () =>
            new Promise<void>((resolve) => {
              releases.push(resolve);
            }),
        ),
      );
      await new Promise((r) => setTimeout(r, 10));

      const queueFull = await fetch(`${server.baseUrl}/api/v1/auth/login`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ usernameOrEmail: 'nolimit', password: 'wrong-password' }),
      });
      expect(queueFull.status).toBe(429);

      while (releases.length > 0) {
        releases.shift()!();
        await new Promise((r) => setTimeout(r, 0));
      }
      await Promise.allSettled(held);
    });
  });

  it('17. does not rate limit /healthz, /readyz, /spaces/*, or /api/v1/runner/*', async () => {
    await withTempCloudServer({}, async ({ server }) => {
      for (let i = 0; i < 25; i += 1) {
        const health = await fetch(`${server.baseUrl}/healthz`);
        expect(health.status).toBe(200);
        const ready = await fetch(`${server.baseUrl}/readyz`);
        expect(ready.status).toBe(200);
        const space = await fetch(`${server.baseUrl}/spaces/spc_nonexistent/api/ping`);
        expect(space.status).not.toBe(429);
        const runner = await fetch(`${server.baseUrl}/api/v1/runner/desktop/cloud-credentials`, {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ action: 'list-records' }),
        });
        expect(runner.status).not.toBe(429);
      }
    });
  });

  it('18. emits startup and runtime proxy-trust warnings once when misconfigured and never logs IPs or accounts', async () => {
    const warnSpy = vi.spyOn(console, 'warn').mockImplementation(() => {});
    try {
      // Startup warning: emitted once when enabled + !trustProxyHeaders + loopback host + non-loopback publicOrigin
      warnIfProxyTrustMisconfiguredOnStartup({
        rateLimitEnabled: true,
        trustProxyHeaders: false,
        host: '127.0.0.1',
        publicOrigin: 'https://cloud.example.com',
      });
      expect(warnSpy).toHaveBeenCalledTimes(1);
      const startupMsg = String(warnSpy.mock.calls[0]?.[0] ?? '');
      expect(startupMsg).toContain('WISLE_TRUST_PROXY_HEADERS=true');
      expect(startupMsg).not.toContain('127.0.0.1');

      // Not emitted when trustProxyHeaders=true or loopback publicOrigin or disabled
      warnSpy.mockClear();
      warnIfProxyTrustMisconfiguredOnStartup({
        rateLimitEnabled: true,
        trustProxyHeaders: true,
        host: '127.0.0.1',
        publicOrigin: 'https://cloud.example.com',
      });
      warnIfProxyTrustMisconfiguredOnStartup({
        rateLimitEnabled: true,
        trustProxyHeaders: false,
        host: '127.0.0.1',
        publicOrigin: 'http://127.0.0.1:8787',
      });
      warnIfProxyTrustMisconfiguredOnStartup({
        rateLimitEnabled: false,
        trustProxyHeaders: false,
        host: '127.0.0.1',
        publicOrigin: 'https://cloud.example.com',
      });
      expect(warnSpy).not.toHaveBeenCalled();

      // Runtime warning: emitted once per app instance on untrusted private/loopback peer with forwarded header
      warnSpy.mockClear();
      const ctx = createWisleCloudApp({
        config: {
          sqlitePath: ':memory:',
          trustProxyHeaders: false,
          host: '0.0.0.0',
        },
      });
      try {
        const mockReq = makeMockContext({
          remoteAddress: '10.0.0.25',
          headers: { 'x-forwarded-for': '93.184.216.34' },
        });
        resolveClientSource(mockReq, ctx.config, ctx.services.rateLimiter);
        resolveClientSource(mockReq, ctx.config, ctx.services.rateLimiter);
        expect(warnSpy).toHaveBeenCalledTimes(1);
        const runtimeMsg = String(warnSpy.mock.calls[0]?.[0] ?? '');
        expect(runtimeMsg).toContain('WISLE_TRUST_PROXY_HEADERS=true');
        expect(runtimeMsg).not.toContain('10.0.0.25');
        expect(runtimeMsg).not.toContain('93.184.216.34');
      } finally {
        await ctx.close();
      }

      // Runtime warning NOT emitted when trustProxyHeaders=true
      warnSpy.mockClear();
      const trustedCtx = createWisleCloudApp({
        config: {
          sqlitePath: ':memory:',
          trustProxyHeaders: true,
        },
      });
      try {
        const mockReq = makeMockContext({
          remoteAddress: '127.0.0.1',
          headers: { 'x-forwarded-for': '93.184.216.34' },
        });
        resolveClientSource(mockReq, trustedCtx.config, trustedCtx.services.rateLimiter);
        expect(warnSpy).not.toHaveBeenCalled();
      } finally {
        await trustedCtx.close();
      }
    } finally {
      warnSpy.mockRestore();
    }
  });
});
