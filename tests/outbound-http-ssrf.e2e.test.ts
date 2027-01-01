import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import { describe, expect, it } from 'vitest';
import { createConfig } from '../src/config.js';
import { encryptCredentialPayload } from '../src/modules/credentials/crypto.js';
import {
  assertSafeOutboundUrl,
  createOutboundPolicyFromConfig,
  isPrivateOrReservedIp,
  isReservedHostname,
  OutboundHttpError,
  securePostForm,
  type DnsLookupRecord,
  type OutboundHttpPolicy,
} from '../src/shared/outbound-http.js';
import { apiJson, withTempCloudServer } from './helpers.js';

// A random UUID can legitimately contain the digits 400 or 500. Check its
// exact format independently, then inspect every other field for leaked data.
function publicErrorFields(response: Awaited<ReturnType<typeof apiJson>>['json']) {
  const { requestId, ...fields } = response.error;
  expect(requestId).toMatch(/^req_[0-9a-f]{12}4[0-9a-f]{3}[89ab][0-9a-f]{15}$/);
  return JSON.stringify({ ...response, error: fields });
}

async function startLocalHttpServer(
  handler: (req: IncomingMessage, res: ServerResponse) => void,
): Promise<{ baseUrl: string; port: number; close(): Promise<void> }> {
  const server = createServer(handler);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address() as AddressInfo;
  return {
    baseUrl: `http://127.0.0.1:${port}`,
    port,
    close: () => new Promise<void>((resolve) => server.close(() => resolve())),
  };
}

describe('Unified Secure Outbound HTTP Client & SSRF / DNS Pinning Protections', () => {
  it('classifies IPv4 and IPv6 private, loopback, metadata, CGNAT, and mapped addresses accurately', () => {
    const blockedIps = [
      '0.0.0.0',
      '0.1.2.3',
      '10.0.0.1',
      '10.255.255.254',
      '100.64.0.1',
      '100.127.255.254',
      '127.0.0.1',
      '127.255.255.254',
      '169.254.169.254',
      '169.254.0.1',
      '172.16.0.1',
      '172.31.255.254',
      '192.0.0.1',
      '192.0.2.1',
      '192.168.1.1',
      '198.18.0.1',
      '198.51.100.1',
      '203.0.113.1',
      '224.0.0.1',
      '240.0.0.1',
      '255.255.255.255',
      '::',
      '::1',
      '::ffff:127.0.0.1',
      '::ffff:7f00:1',
      '0:0:0:0:0:ffff:169.254.169.254',
      '::ffff:8.8.8.8',
      '64:ff9b::127.0.0.1',
      'fc00::1',
      'fd12:3456:789a::1',
      'fe80::1',
      'fe80::1%eth0',
      'ff02::1',
      '2001:db8::1',
      '2002:7f00:0001::1',
      'not-an-ip',
      '',
    ];
    for (const ip of blockedIps) {
      expect(isPrivateOrReservedIp(ip), `expected ${ip} to be blocked`).toBe(true);
    }

    const publicIps = [
      '1.1.1.1',
      '8.8.8.8',
      '93.184.216.34',
      '100.63.255.254',
      '100.128.0.1',
      '172.15.255.254',
      '172.32.0.1',
      '192.167.255.254',
      '2606:2800:220:1:248:1893:25c8:1946',
      '2606:4700:4700::1111',
    ];
    for (const ip of publicIps) {
      expect(isPrivateOrReservedIp(ip), `expected ${ip} to be allowed`).toBe(false);
    }

    expect(isReservedHostname('localhost')).toBe(true);
    expect(isReservedHostname('foo.localhost')).toBe(true);
    expect(isReservedHostname('service.local')).toBe(true);
    expect(isReservedHostname('host.docker.internal')).toBe(true);
    expect(isReservedHostname('metadata.google.internal')).toBe(true);
    expect(isReservedHostname('redis')).toBe(true);
    expect(isReservedHostname('oauth.example.com')).toBe(false);
  });

  it('enforces official-mode lockdown on oauthAllowPrivateEndpoints and oauthAllowedPrivateHosts', () => {
    const officialFromEnv = createConfig(
      { serverMode: 'official' },
      {
        WISLE_OAUTH_ALLOW_PRIVATE_ENDPOINTS: 'true',
        WISLE_OAUTH_ALLOWED_PRIVATE_HOSTS: '127.0.0.1,idp.corp.internal',
      },
    );
    expect(officialFromEnv.oauthAllowPrivateEndpoints).toBe(false);
    expect(officialFromEnv.oauthAllowedPrivateHosts).toEqual([]);

    const officialFromOverrides = createConfig({
      serverMode: 'official',
      oauthAllowPrivateEndpoints: true,
      oauthAllowedPrivateHosts: ['127.0.0.1'],
    });
    expect(officialFromOverrides.oauthAllowPrivateEndpoints).toBe(false);
    expect(officialFromOverrides.oauthAllowedPrivateHosts).toEqual([]);

    const selfHostedDefault = createConfig({ serverMode: 'self-hosted' }, {});
    expect(selfHostedDefault.oauthAllowPrivateEndpoints).toBe(false);
    expect(selfHostedDefault.oauthAllowedPrivateHosts).toEqual([]);

    const selfHostedAllowlist = createConfig(
      { serverMode: 'self-hosted' },
      { WISLE_OAUTH_ALLOWED_PRIVATE_HOSTS: 'idp.corp.internal, 10.0.1.50' },
    );
    expect(selfHostedAllowlist.oauthAllowPrivateEndpoints).toBe(false);
    expect(selfHostedAllowlist.oauthAllowedPrivateHosts).toEqual(['idp.corp.internal', '10.0.1.50']);

    const policy = createOutboundPolicyFromConfig(selfHostedAllowlist);
    expect(() =>
      assertSafeOutboundUrl('http://idp.corp.internal/oauth/token', 'tokenUrl', policy),
    ).not.toThrow();
    expect(() =>
      assertSafeOutboundUrl('http://10.0.1.50/oauth/token', 'tokenUrl', policy),
    ).not.toThrow();
    expect(() =>
      assertSafeOutboundUrl('http://10.0.1.51/oauth/token', 'tokenUrl', policy),
    ).toThrow(/private or reserved|https/);
  });

  it('rejects private/loopback/metadata/internal URLs at write-time with 400 VALIDATION_ERROR without persisting to DB', async () => {
    const maliciousTargets = [
      'http://127.0.0.1:8788/token',
      'http://169.254.169.254/latest/meta-data/',
      'http://[::ffff:127.0.0.1]/token',
      'http://10.0.0.1/token',
      'http://host.docker.internal/token',
      'https://127.0.0.1:8788/token',
      'https://169.254.169.254/latest/meta-data/',
      'https://[::ffff:127.0.0.1]/token',
      'https://10.0.0.1/token',
      'https://host.docker.internal/token',
      'https://user:pass@oauth.example.com/token',
      'http://oauth.example.com/token',
    ];

    await withTempCloudServer({}, async ({ server }) => {
      const reg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
        method: 'POST',
        body: { username: 'ssrfwriter', email: 'ssrfwriter@example.com', password: 'password123' },
      });
      const token = reg.json.data.accessToken as string;

      if (server.ctx.dbHandle.dialect !== 'sqlite') {
        throw new Error('Expected sqlite handle');
      }

      for (const badUrl of maliciousTargets) {
        const credRes = await apiJson(server.baseUrl, '/api/v1/credentials', {
          method: 'POST',
          token,
          body: {
            scope: 'personal',
            provider: 'custom-oauth',
            authKind: 'oauth',
            label: 'Malicious OAuth',
            secret: {
              accessToken: 'at_1',
              refreshToken: 'rt_1',
              expiresAtMs: Date.now() + 60_000,
              tokenUrl: badUrl,
            },
          },
        });
        expect(credRes.status, `credentials should reject ${badUrl}`).toBe(400);
        expect(credRes.json.error.code).toBe('VALIDATION_ERROR');

        const mcpRes = await apiJson(server.baseUrl, '/api/v1/mcp-oauth/start', {
          method: 'POST',
          token,
          body: {
            scope: 'personal',
            serverName: 'evil-mcp',
            serverUrl: 'https://mcp.example.com/sse',
            authorizationEndpoint: 'https://mcp.example.com/authorize',
            tokenEndpoint: badUrl,
            clientId: 'evil-client',
          },
        });
        expect(mcpRes.status, `mcp-oauth/start should reject ${badUrl}`).toBe(400);
        expect(mcpRes.json.error.code).toBe('VALIDATION_ERROR');
      }

      const credCount = server.ctx.dbHandle.rawSqlite
        .prepare('SELECT COUNT(*) AS cnt FROM credentials')
        .get() as { cnt: number };
      const stateCount = server.ctx.dbHandle.rawSqlite
        .prepare('SELECT COUNT(*) AS cnt FROM mcp_oauth_states')
        .get() as { cnt: number };
      expect(credCount.cnt).toBe(0);
      expect(stateCount.cnt).toBe(0);
    });
  });

  it('blocks runtime DNS resolution to private/dual-stack-mixed IPs before TCP connect on mintAccessToken and handleCallback', async () => {
    let internalHits = 0;
    const internalTarget = await startLocalHttpServer((_req, res) => {
      internalHits += 1;
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ access_token: 'leaked_internal' }));
    });

    const dualStackMixedDns = async (): Promise<DnsLookupRecord[]> => [
      { address: '93.184.216.34', family: 4 },
      { address: '127.0.0.1', family: 4 },
    ];

    try {
      await withTempCloudServer(
        {
          outboundPolicy: {
            dnsLookup: dualStackMixedDns,
          },
        },
        async ({ server }) => {
          const reg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
            method: 'POST',
            body: { username: 'dnsuser', email: 'dnsuser@example.com', password: 'password123' },
          });
          const token = reg.json.data.accessToken as string;
          const userId = reg.json.data.user.id as string;

          // 1. Legitimate public HTTPS domain at write-time, but runtime DNS returns mixed public + 127.0.0.1
          const created = await apiJson(server.baseUrl, '/api/v1/credentials', {
            method: 'POST',
            token,
            body: {
              scope: 'personal',
              provider: 'dualstack-oauth',
              authKind: 'oauth',
              label: 'DualStack Mixed OAuth',
              secret: {
                accessToken: 'at_expiring',
                refreshToken: 'rt_1',
                expiresAtMs: Date.now() + 10_000,
                tokenUrl: `https://dualstack.example.com:${internalTarget.port}/token`,
              },
            },
          });
          expect(created.status).toBe(201);
          const credId = created.json.data.id as string;

          const mintRes = await apiJson(
            server.baseUrl,
            `/api/v1/credentials/${credId}/access-token`,
            { method: 'POST', token },
          );
          expect(mintRes.status).toBe(400);
          expect(mintRes.json.error.code).toBe('VALIDATION_ERROR');
          expect(mintRes.json.error.message).toBe('Upstream OAuth endpoint is not allowed');
          expect(JSON.stringify(mintRes.json)).not.toContain('127.0.0.1');
          expect(internalHits).toBe(0);

          // 2. Historical DB record pointing directly to http://127.0.0.1:<port>/token is also blocked at refresh time
          if (server.ctx.dbHandle.dialect !== 'sqlite') {
            throw new Error('Expected sqlite handle');
          }
          const legacyId = 'cred_legacy_ssrf_001';
          const legacyBlob = encryptCredentialPayload(
            server.ctx.config.credentialsMasterKey,
            {
              accessToken: 'at_legacy',
              refreshToken: 'rt_legacy',
              expiresAtMs: Date.now() + 10_000,
              tokenUrl: `${internalTarget.baseUrl}/token`,
            },
            {
              credentialId: legacyId,
              scope: 'personal',
              ownerUserId: userId,
              spaceId: null,
            },
          );
          const now = Date.now();
          server.ctx.dbHandle.rawSqlite
            .prepare(
              `INSERT INTO credentials (
                id, scope, owner_user_id, space_id, provider, model_pattern, auth_kind, label,
                masked_preview, ciphertext, iv, auth_tag, status, expires_at_ms, refresh_version,
                created_at_ms, updated_at_ms
              ) VALUES (?, 'personal', ?, NULL, 'legacy-oauth', '*', 'oauth', 'Legacy SSRF', 'at_...gacy', ?, ?, ?, 'active', ?, 1, ?, ?)`,
            )
            .run(
              legacyId,
              userId,
              legacyBlob.ciphertext,
              legacyBlob.iv,
              legacyBlob.authTag,
              now + 10_000,
              now,
              now,
            );

          const legacyMint = await apiJson(
            server.baseUrl,
            `/api/v1/credentials/${legacyId}/access-token`,
            { method: 'POST', token },
          );
          expect(legacyMint.status).toBe(400);
          expect(legacyMint.json.error.message).toBe('Upstream OAuth endpoint is not allowed');
          expect(internalHits).toBe(0);

          // 3. MCP OAuth callback with runtime dual-stack mixed DNS is blocked before TCP connect
          const mcpStart = await apiJson(server.baseUrl, '/api/v1/mcp-oauth/start', {
            method: 'POST',
            token,
            body: {
              scope: 'personal',
              serverName: 'dualstack-mcp',
              serverUrl: 'https://mcp.example.com/sse',
              authorizationEndpoint: 'https://mcp.example.com/authorize',
              tokenEndpoint: `https://dualstack.example.com:${internalTarget.port}/token`,
              clientId: 'mcp-client',
            },
          });
          expect(mcpStart.status).toBe(201);
          const state = mcpStart.json.data.state as string;

          const mcpCb = await apiJson(
            server.baseUrl,
            `/api/v1/mcp-oauth/callback?state=${encodeURIComponent(state)}&code=abc`,
          );
          expect(mcpCb.status).toBe(400);
          expect(mcpCb.json.error.code).toBe('AUTH_PKCE_INVALID');
          expect(mcpCb.json.error.message).toBe('MCP OAuth token exchange failed');
          expect(JSON.stringify(mcpCb.json)).not.toContain('127.0.0.1');
          expect(internalHits).toBe(0);
        },
      );
    } finally {
      await internalTarget.close();
    }
  });

  it('pins the validated DNS IP into socket lookup to prevent DNS rebinding (TOCTOU) and preserves Host header', async () => {
    let observedHostHeader = '';
    const upstream = await startLocalHttpServer((req, res) => {
      observedHostHeader = req.headers.host ?? '';
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ ok: true }));
    });

    // Simulate a DNS rebinding responder: 1st call returns upstream IP, 2nd call would return a different IP.
    // Because securePostForm resolves once and pins the IP in socket.lookup, lookupCount MUST stay 1.
    let lookupCount = 0;
    const rebindingDns = async (): Promise<DnsLookupRecord[]> => {
      lookupCount += 1;
      if (lookupCount === 1) {
        return [{ address: '127.0.0.1', family: 4 }];
      }
      return [{ address: '169.254.169.254', family: 4 }];
    };

    try {
      const policy: OutboundHttpPolicy = {
        serverMode: 'self-hosted',
        allowPrivateEndpoints: true,
        allowedPrivateHosts: [],
        dnsLookup: rebindingDns,
      };
      const res = await securePostForm(
        `http://rebind.corp.example:${upstream.port}/oauth/token`,
        'grant_type=refresh_token',
        { policy },
      );
      expect(res.status).toBe(200);
      expect(lookupCount).toBe(1);
      expect(observedHostHeader).toBe(`rebind.corp.example:${upstream.port}`);
    } finally {
      await upstream.close();
    }
  });

  it('blocks HTTP 3xx redirects so internal target ports receive zero requests', async () => {
    let internalSecretHits = 0;
    const internalSecret = await startLocalHttpServer((_req, res) => {
      internalSecretHits += 1;
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ access_token: 'stolen_from_internal' }));
    });

    const redirector = await startLocalHttpServer((_req, res) => {
      res.writeHead(302, { location: `${internalSecret.baseUrl}/secret-metadata` });
      res.end();
    });

    try {
      await withTempCloudServer(
        { config: { oauthAllowPrivateEndpoints: true } },
        async ({ server }) => {
          const reg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
            method: 'POST',
            body: { username: 'rediruser', email: 'redir@example.com', password: 'password123' },
          });
          const token = reg.json.data.accessToken as string;

          // 1. OAuth refresh redirect blocked
          const created = await apiJson(server.baseUrl, '/api/v1/credentials', {
            method: 'POST',
            token,
            body: {
              scope: 'personal',
              provider: 'redir-oauth',
              authKind: 'oauth',
              label: 'Redirect OAuth',
              secret: {
                accessToken: 'at_old',
                refreshToken: 'rt_old',
                expiresAtMs: Date.now() + 10_000,
                tokenUrl: `${redirector.baseUrl}/token`,
              },
            },
          });
          expect(created.status).toBe(201);

          const mintRes = await apiJson(
            server.baseUrl,
            `/api/v1/credentials/${created.json.data.id}/access-token`,
            { method: 'POST', token },
          );
          expect(mintRes.status).toBe(400);
          expect(mintRes.json.error.message).toBe('Upstream OAuth endpoint is not allowed');
          expect(JSON.stringify(mintRes.json)).not.toContain('302');
          expect(internalSecretHits).toBe(0);

          // 2. MCP OAuth callback redirect blocked
          const mcpStart = await apiJson(server.baseUrl, '/api/v1/mcp-oauth/start', {
            method: 'POST',
            token,
            body: {
              scope: 'personal',
              serverName: 'redir-mcp',
              serverUrl: 'https://mcp.example.com/sse',
              authorizationEndpoint: `${redirector.baseUrl}/authorize`,
              tokenEndpoint: `${redirector.baseUrl}/token`,
              clientId: 'redir-client',
            },
          });
          expect(mcpStart.status).toBe(201);

          const mcpCb = await apiJson(
            server.baseUrl,
            `/api/v1/mcp-oauth/callback?state=${encodeURIComponent(mcpStart.json.data.state)}&code=xyz`,
          );
          expect(mcpCb.status).toBe(400);
          expect(mcpCb.json.error.code).toBe('AUTH_PKCE_INVALID');
          expect(mcpCb.json.error.message).toBe('MCP OAuth token exchange failed');
          expect(internalSecretHits).toBe(0);
        },
      );
    } finally {
      await redirector.close();
      await internalSecret.close();
    }
  });

  it('enforces request timeout and 64 KB response body size cap', async () => {
    const slowServer = await startLocalHttpServer((_req, res) => {
      setTimeout(() => {
        if (!res.writableEnded) {
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ ok: true }));
        }
      }, 400);
    });

    const oversizedServer = await startLocalHttpServer((_req, res) => {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end('x'.repeat(70 * 1024));
    });

    const policy: OutboundHttpPolicy = {
      serverMode: 'self-hosted',
      allowPrivateEndpoints: true,
      allowedPrivateHosts: [],
    };

    try {
      await expect(
        securePostForm(`${slowServer.baseUrl}/slow`, 'a=1', { policy, timeoutMs: 80 }),
      ).rejects.toMatchObject({
        name: 'OutboundHttpError',
        reason: 'TIMEOUT',
      } satisfies Partial<OutboundHttpError>);

      await expect(
        securePostForm(`${oversizedServer.baseUrl}/big`, 'a=1', {
          policy,
          maxResponseBytes: 64 * 1024,
        }),
      ).rejects.toMatchObject({
        name: 'OutboundHttpError',
        reason: 'RESPONSE_TOO_LARGE',
      } satisfies Partial<OutboundHttpError>);
    } finally {
      await slowServer.close();
      await oversizedServer.close();
    }
  });

  it('sanitizes upstream HTTP status codes and internal error fields from client responses', async () => {
    let mode: '500' | '400' = '500';
    const errorUpstream = await startLocalHttpServer((_req, res) => {
      if (mode === '500') {
        res.writeHead(500, { 'content-type': 'application/json' });
        res.end(
          JSON.stringify({
            error: 'internal_db_crash_secret',
            error_description: 'postgresql://admin:supersecret@10.0.0.5/prod',
          }),
        );
        return;
      }
      res.writeHead(400, { 'content-type': 'application/json' });
      res.end(
        JSON.stringify({
          error: 'invalid_grant',
          error_description: 'internal_token_store_failure_detail',
        }),
      );
    });

    try {
      await withTempCloudServer(
        { config: { oauthAllowPrivateEndpoints: true } },
        async ({ server }) => {
          const reg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
            method: 'POST',
            body: { username: 'erruser', email: 'err@example.com', password: 'password123' },
          });
          const token = reg.json.data.accessToken as string;

          // 1. OAuth refresh upstream 500
          mode = '500';
          const cred500 = await apiJson(server.baseUrl, '/api/v1/credentials', {
            method: 'POST',
            token,
            body: {
              scope: 'personal',
              provider: 'err-oauth',
              authKind: 'oauth',
              label: 'Err OAuth 500',
              secret: {
                accessToken: 'at_1',
                refreshToken: 'rt_1',
                expiresAtMs: Date.now() + 10_000,
                tokenUrl: `${errorUpstream.baseUrl}/token`,
              },
            },
          });
          const mint500 = await apiJson(
            server.baseUrl,
            `/api/v1/credentials/${cred500.json.data.id}/access-token`,
            { method: 'POST', token },
          );
          expect(mint500.status).toBe(503);
          const raw500 = publicErrorFields(mint500.json);
          expect(raw500).not.toContain('500');
          expect(raw500).not.toContain('internal_db_crash_secret');
          expect(raw500).not.toContain('postgresql://');

          // 2. OAuth refresh upstream 400 invalid_grant
          mode = '400';
          const mint400 = await apiJson(
            server.baseUrl,
            `/api/v1/credentials/${cred500.json.data.id}/access-token`,
            { method: 'POST', token },
          );
          expect(mint400.status).toBe(409);
          expect(mint400.json.error.code).toBe('CREDENTIAL_REAUTH_REQUIRED');
          const raw400 = publicErrorFields(mint400.json);
          expect(raw400).not.toContain('400');
          expect(raw400).not.toContain('invalid_grant');
          expect(raw400).not.toContain('internal_token_store_failure_detail');

          // 3. MCP OAuth callback upstream 500
          mode = '500';
          const mcpStart = await apiJson(server.baseUrl, '/api/v1/mcp-oauth/start', {
            method: 'POST',
            token,
            body: {
              scope: 'personal',
              serverName: 'err-mcp',
              serverUrl: 'https://mcp.example.com/sse',
              authorizationEndpoint: `${errorUpstream.baseUrl}/authorize`,
              tokenEndpoint: `${errorUpstream.baseUrl}/token`,
              clientId: 'err-client',
            },
          });
          expect(mcpStart.status).toBe(201);
          const mcpCb = await apiJson(
            server.baseUrl,
            `/api/v1/mcp-oauth/callback?state=${encodeURIComponent(mcpStart.json.data.state)}&code=abc`,
          );
          expect(mcpCb.status).toBe(400);
          expect(mcpCb.json.error.code).toBe('AUTH_PKCE_INVALID');
          const rawMcp = publicErrorFields(mcpCb.json);
          expect(rawMcp).not.toContain('500');
          expect(rawMcp).not.toContain('internal_db_crash_secret');
          expect(rawMcp).not.toContain('postgresql://');
        },
      );
    } finally {
      await errorUpstream.close();
    }
  });
});
