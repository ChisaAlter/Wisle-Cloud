import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { createServer as createHttpServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import WebSocket from 'ws';
import { type DockerCommandExecutor } from '../src/modules/runtime/docker-sandbox-driver.js';
import { apiJson, waitForWsOpen, withTempCloudServer } from './helpers.js';

function nextWsJson(ws: WebSocket, predicate: (msg: any) => boolean, timeoutMs = 4000): Promise<any> {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      ws.off('message', onMsg);
      reject(new Error('Timed out waiting for WS JSON message'));
    }, timeoutMs);
    const onMsg = (raw: WebSocket.RawData) => {
      const parsed = JSON.parse(raw.toString('utf8'));
      if (predicate(parsed)) {
        clearTimeout(timer);
        ws.off('message', onMsg);
        resolve(parsed);
      }
    };
    ws.on('message', onMsg);
  });
}

describe('Runner Control Credentials, Sandbox Bootstrap, Real dsh Bridge & Mobile SPA', () => {
  it('serves runner cloud-credentials with Mode A isolation, RBAC, OAuth refresh stripping, and token revocation', async () => {
    await withTempCloudServer(
      {
        oauthRefresher: async (input) => ({
          accessToken: 'fresh_oauth_access_token_999',
          refreshToken: input.refreshToken,
          expiresAtMs: Date.now() + 3600_000,
        }),
      },
      async ({ server }) => {
        const ownerReg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
          method: 'POST',
          body: { username: 'cred_owner', email: 'cred_owner@example.com', password: 'password123' },
        });
        const memberReg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
          method: 'POST',
          body: { username: 'cred_member', email: 'cred_member@example.com', password: 'password123' },
        });
        const viewerReg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
          method: 'POST',
          body: { username: 'cred_viewer', email: 'cred_viewer@example.com', password: 'password123' },
        });

        const ownerToken = ownerReg.json.data.accessToken as string;
        const memberToken = memberReg.json.data.accessToken as string;
        const memberId = memberReg.json.data.user.id as string;
        const viewerToken = viewerReg.json.data.accessToken as string;
        const viewerId = viewerReg.json.data.user.id as string;

        const spaceRes = await apiJson(server.baseUrl, '/api/v1/spaces', {
          method: 'POST',
          token: ownerToken,
          body: { name: 'Runner Creds Team', maxMembers: 5 },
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

        // Space-shared deepseek key + member personal override
        await apiJson(server.baseUrl, '/api/v1/credentials', {
          method: 'POST',
          token: ownerToken,
          body: {
            scope: 'space',
            spaceId,
            provider: 'deepseek',
            authKind: 'api_key',
            label: 'Space DeepSeek Key',
            secret: { apiKey: 'sk-space-deepseek-shared-1111' },
          },
        });
        await apiJson(server.baseUrl, '/api/v1/credentials', {
          method: 'POST',
          token: memberToken,
          body: {
            scope: 'personal',
            provider: 'deepseek',
            authKind: 'api_key',
            label: 'Member Personal DeepSeek Key',
            secret: { apiKey: 'sk-member-personal-deepseek-2222' },
          },
        });
        await apiJson(server.baseUrl, '/api/v1/credentials', {
          method: 'POST',
          token: ownerToken,
          body: {
            scope: 'space',
            spaceId,
            provider: 'anthropic',
            authKind: 'oauth',
            label: 'Space Claude OAuth',
            secret: {
              accessToken: 'expiring_access',
              refreshToken: 'top_secret_refresh_token_never_leak',
              expiresAtMs: Date.now() + 60_000, // < 5 min triggers broker refresh
            },
          },
        });

        // Mint revocable runner token for member
        const minted = await server.ctx.services.auth.mintRunnerAccessToken({
          userId: memberId,
          spaceId,
          ttlSec: 3600,
        });
        expect(minted.token).toBeTruthy();

        // 1. resolve-ref in team space picks space key only (ignores member personal key)
        const resolvedDeepseek = await fetch(`${server.baseUrl}/api/v1/runner/desktop/cloud-credentials`, {
          method: 'POST',
          headers: {
            authorization: `Bearer ${minted.token}`,
            'content-type': 'application/json',
          },
          body: JSON.stringify({ action: 'resolve-ref', ref: 'DEEPSEEK_API_KEY', spaceId }),
        });
        expect(resolvedDeepseek.status).toBe(200);
        const resolvedJson = (await resolvedDeepseek.json()) as any;
        expect(resolvedJson).toEqual({
          ok: true,
          hit: true,
          value: 'sk-space-deepseek-shared-1111',
          source: 'cloud-sync',
        });

        // 2. describe-ref masks secret without plaintext
        const described = await fetch(`${server.baseUrl}/api/v1/runner/desktop/cloud-credentials`, {
          method: 'POST',
          headers: {
            authorization: `Bearer ${minted.token}`,
            'content-type': 'application/json',
          },
          body: JSON.stringify({ action: 'describe-ref', ref: 'DEEPSEEK_API_KEY', spaceId }),
        });
        const describedJson = (await described.json()) as any;
        expect(describedJson.ok).toBe(true);
        expect(describedJson.hit).toBe(true);
        expect(describedJson.configured).toBe(true);
        expect(describedJson.writable).toBe(false);
        expect(JSON.stringify(describedJson)).not.toContain('sk-space-deepseek-shared-1111');
        expect(JSON.stringify(describedJson)).not.toContain('sk-member-personal-deepseek-2222');

        // 3. read-record for OAuth mints access token > 5min and strips refreshToken
        const readOAuth = await fetch(`${server.baseUrl}/api/v1/runner/desktop/cloud-credentials`, {
          method: 'POST',
          headers: {
            authorization: `Bearer ${minted.token}`,
            'content-type': 'application/json',
          },
          body: JSON.stringify({ action: 'read-record', key: 'llm-pi-ai/anthropic', spaceId }),
        });
        const oauthJson = (await readOAuth.json()) as any;
        expect(oauthJson.ok).toBe(true);
        expect(oauthJson.hit).toBe(true);
        expect(oauthJson.record.kind).toBe('grant');
        expect(oauthJson.record.payload.type).toBe('oauth');
        expect(oauthJson.record.payload.access).toBe('fresh_oauth_access_token_999');
        expect(oauthJson.record.payload.expires).toBeGreaterThan(Date.now() + 300_000);
        expect(JSON.stringify(oauthJson)).not.toContain('top_secret_refresh_token_never_leak');

        // 4. list-records returns normalized deduplicated keys
        const listed = await fetch(`${server.baseUrl}/api/v1/runner/desktop/cloud-credentials`, {
          method: 'POST',
          headers: {
            authorization: `Bearer ${minted.token}`,
            'content-type': 'application/json',
          },
          body: JSON.stringify({ action: 'list-records', spaceId }),
        });
        const listedJson = (await listed.json()) as any;
        expect(listedJson.ok).toBe(true);
        expect(listedJson.hit).toBe(true);
        expect(listedJson.records.map((r: any) => r.key).sort()).toEqual([
          'llm-pi-ai/anthropic',
          'llm-pi-ai/deepseek',
        ]);

        // User login token is rejected on runner-only endpoint with 403 AUTH_FORBIDDEN
        const viewerRes = await fetch(`${server.baseUrl}/api/v1/runner/desktop/cloud-credentials`, {
          method: 'POST',
          headers: {
            authorization: `Bearer ${viewerToken}`,
            'content-type': 'application/json',
          },
          body: JSON.stringify({ action: 'resolve-ref', ref: 'DEEPSEEK_API_KEY', spaceId }),
        });
        expect(viewerRes.status).toBe(403);
        const viewerJson = (await viewerRes.json()) as any;
        expect(viewerJson.error?.code).toBe('AUTH_FORBIDDEN');

        // Runner token whose subject is a viewer is still rejected by assertCanMintCredentialToken
        const viewerRunnerMinted = await server.ctx.services.auth.mintRunnerAccessToken({
          userId: viewerId,
          spaceId,
          ttlSec: 3600,
        });
        const viewerRunnerRes = await fetch(
          `${server.baseUrl}/api/v1/runner/desktop/cloud-credentials`,
          {
            method: 'POST',
            headers: {
              authorization: `Bearer ${viewerRunnerMinted.token}`,
              'content-type': 'application/json',
            },
            body: JSON.stringify({ action: 'resolve-ref', ref: 'DEEPSEEK_API_KEY', spaceId }),
          },
        );
        expect(viewerRunnerRes.status).toBe(403);

        // Revoking runner session immediately returns 401
        server.ctx.services.auth.revokeRunnerSession(minted.sessionId);
        const afterRevoke = await fetch(`${server.baseUrl}/api/v1/runner/desktop/cloud-credentials`, {
          method: 'POST',
          headers: {
            authorization: `Bearer ${minted.token}`,
            'content-type': 'application/json',
          },
          body: JSON.stringify({ action: 'list-records', spaceId }),
        });
        expect(afterRevoke.status).toBe(401);
      },
    );
  });

  it('auto-starts default cloud_sandbox via proxy, injects control token via /_wisle/bootstrap, strips cross-origin headers, bridges dsh Gateway RPC, and serves /mobile/', async () => {
    const mobileDir = mkdtempSync(join(tmpdir(), 'wisle-mobile-spa-test-'));
    mkdirSync(join(mobileDir, 'app'), { recursive: true });
    mkdirSync(join(mobileDir, 'cloud'), { recursive: true });
    writeFileSync(join(mobileDir, 'index.html'), '<!doctype html><html><title>Wisle Mobile</title><body>OK</body></html>');
    writeFileSync(join(mobileDir, 'app', 'cloud-connect.js'), 'export const ok = true;\n');
    writeFileSync(join(mobileDir, 'cloud', 'cloud-client.test.js'), '// must not be served\n');

    const observed: {
      bootstrapBody: any;
      proxyHeaders: Array<Record<string, string | string[] | undefined>>;
      harnessRpcBodies: Array<{ path: string; body: any }>;
    } = {
      bootstrapBody: null,
      proxyHeaders: [],
      harnessRpcBodies: [],
    };

    const fakeHarnessServer = createHttpServer((req, res) => {
      const url = new URL(req.url || '/', 'http://127.0.0.1');
      if (req.method === 'GET' && url.pathname === '/healthz') {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ ok: true, mode: 'cloud_sandbox', engine: 'deepseek-harness' }));
        return;
      }
      const chunks: Buffer[] = [];
      req.on('data', (c: Buffer) => chunks.push(c));
      req.on('end', () => {
        const text = Buffer.concat(chunks).toString('utf8');
        const json = text ? JSON.parse(text) : {};
        if (req.method === 'POST' && url.pathname === '/_wisle/bootstrap') {
          observed.bootstrapBody = json;
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ ok: true, bootstrapped: true }));
          return;
        }
        if (url.pathname === '/api/host/rpc') {
          res.writeHead(404, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ error: 'legacy host rpc absent' }));
          return;
        }
        observed.proxyHeaders.push({ ...req.headers });
        observed.harnessRpcBodies.push({ path: url.pathname, body: json });

        if (url.pathname === '/api/session/list') {
          if (!json?.payload?.args || typeof json.payload.args._request !== 'object') {
            res.writeHead(400, { 'content-type': 'application/json' });
            res.end(JSON.stringify({ error: 'session/list requires payload.args._request' }));
            return;
          }
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(
            JSON.stringify({
              type: 'server-response',
              rpcId: json.rpcId ?? 'r1',
              result: {
                ok: true,
                value: {
                  items: [
                    {
                      sessionId: 'ses_real_1',
                      updatedAt: 1000,
                      agentAvailable: true,
                      running: false,
                      blank: false,
                      projections: { kind: 'sequenced', asOfSeq: 1, values: { title: 'Real Harness Session' } },
                    },
                  ],
                },
              },
            }),
          );
          return;
        }
        if (url.pathname === '/api/session/page') {
          const reqObj = json?.payload?.args?.request;
          if (reqObj?.address?.kind !== 'session' || reqObj?.address?.sessionId !== 'ses_real_1') {
            res.writeHead(400, { 'content-type': 'application/json' });
            res.end(JSON.stringify({ error: 'session/page requires payload.args.request.address' }));
            return;
          }
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(
            JSON.stringify({
              type: 'server-response',
              rpcId: json.rpcId ?? 'r_page',
              result: {
                ok: true,
                value: {
                  cursor: 2,
                  records: [
                    { type: 'event', event: { type: 'user/message', seq: 1 } },
                    { type: 'event', event: { type: 'assistant/chunk', seq: 2 } },
                  ],
                  hasMore: false,
                },
              },
            }),
          );
          return;
        }
        if (url.pathname === '/api/session/modelCatalog') {
          if (
            !json?.payload?.args ||
            typeof json.payload.args !== 'object' ||
            Array.isArray(json.payload.args) ||
            Object.keys(json.payload.args).length !== 0
          ) {
            res.writeHead(400, { 'content-type': 'application/json' });
            res.end(JSON.stringify({ error: 'session/modelCatalog requires payload.args = {}' }));
            return;
          }
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(
            JSON.stringify({
              type: 'server-response',
              rpcId: json.rpcId ?? 'r_cat',
              result: { ok: true, value: { routableProviders: ['deepseek-official'], groups: [] } },
            }),
          );
          return;
        }
        res.writeHead(404);
        res.end();
      });
    });

    await new Promise<void>((resolve) => fakeHarnessServer.listen(0, '127.0.0.1', resolve));
    const fakePort = (fakeHarnessServer.address() as AddressInfo).port;

    let running = false;
    const executor: DockerCommandExecutor = async (_bin, args) => {
      const sub = args[0];
      if (sub === 'run') {
        running = true;
        return { stdout: 'cid_fake_real_1\n', stderr: '', exitCode: 0 };
      }
      if (sub === 'stop') {
        running = false;
        return { stdout: 'ok\n', stderr: '', exitCode: 0 };
      }
      if (sub === 'inspect') {
        if (!running) return { stdout: '', stderr: 'No such object', exitCode: 1 };
        return {
          stdout: JSON.stringify([
            {
              Id: 'cid_fake_real_1',
              State: { Running: true, Status: 'running', ExitCode: 0 },
              NetworkSettings: {
                Ports: { '8788/tcp': [{ HostIp: '127.0.0.1', HostPort: String(fakePort) }] },
              },
            },
          ]),
          stderr: '',
          exitCode: 0,
        };
      }
      if (sub === 'rm') {
        running = false;
        return { stdout: 'ok\n', stderr: '', exitCode: 0 };
      }
      return { stdout: '', stderr: 'unsupported', exitCode: 1 };
    };

    try {
      await withTempCloudServer(
        {
          config: {
            defaultExecutionMode: 'cloud_sandbox',
            mobileWebDistDir: mobileDir,
            sandboxControlUrl: 'http://host.docker.internal:8790',
          },
          dockerDriverOptions: {
            watchIntervalMs: 0,
            portAllocator: async () => fakePort,
            executor,
          },
        },
        async ({ server }) => {
          // 1. Mobile SPA routes & path containment
          const redir = await fetch(`${server.baseUrl}/mobile`, { redirect: 'manual' });
          expect(redir.status).toBe(301);
          expect(redir.headers.get('location')).toBe('/mobile/');

          const idx = await fetch(`${server.baseUrl}/mobile/`);
          expect(idx.status).toBe(200);
          expect(await idx.text()).toContain('Wisle Mobile');

          const asset = await fetch(`${server.baseUrl}/mobile/app/cloud-connect.js`);
          expect(asset.status).toBe(200);
          expect(asset.headers.get('content-type')).toContain('application/javascript');

          const blockedTest = await fetch(`${server.baseUrl}/mobile/cloud/cloud-client.test.js`);
          expect(blockedTest.status).toBe(404);

          const traversal = await fetch(`${server.baseUrl}/mobile/%2e%2e/package.json`);
          expect([400, 404]).toContain(traversal.status);

          // 2. Register user & sync API key; NO manual /runtime/start call!
          const reg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
            method: 'POST',
            body: { username: 'auto_sbx', email: 'auto_sbx@example.com', password: 'password123' },
          });
          const userToken = reg.json.data.accessToken as string;
          const spaceId = reg.json.data.defaultSpace.id as string;

          await apiJson(server.baseUrl, '/api/v1/credentials', {
            method: 'POST',
            token: userToken,
            body: {
              scope: 'personal',
              provider: 'deepseek',
              authKind: 'api_key',
              label: 'My DeepSeek Key',
              secret: { apiKey: 'sk-auto-bootstrap-verify' },
            },
          });

          // Hitting Space Proxy directly auto-starts cloud_sandbox and strips browser Origin/Referer/Sec-Fetch-Site
          const proxyRes = await fetch(`${server.baseUrl}/spaces/${spaceId}/api/session/list`, {
            method: 'POST',
            headers: {
              authorization: `Bearer ${userToken}`,
              'content-type': 'application/json',
              origin: 'https://desktop-app.invalid',
              referer: 'https://desktop-app.invalid/index.html',
              'sec-fetch-site': 'cross-site',
            },
            body: JSON.stringify({
              type: 'client-request',
              rpcId: 'rpc_auto_1',
              method: 'session/list',
              payload: { args: { _request: {} } },
            }),
          });
          expect(proxyRes.status).toBe(200);
          const proxyJson = (await proxyRes.json()) as any;
          expect(proxyJson.result.value.items[0].sessionId).toBe('ses_real_1');

          // Bootstrap token was pushed in-memory and works live against /api/v1/runner/desktop/cloud-credentials
          expect(observed.bootstrapBody).toBeTruthy();
          expect(observed.bootstrapBody.spaceId).toBe(spaceId);
          expect(observed.bootstrapBody.controlUrl).toBe('http://host.docker.internal:8790');
          expect(typeof observed.bootstrapBody.controlToken).toBe('string');

          const liveCredRes = await fetch(`${server.baseUrl}/api/v1/runner/desktop/cloud-credentials`, {
            method: 'POST',
            headers: {
              authorization: `Bearer ${observed.bootstrapBody.controlToken}`,
              'content-type': 'application/json',
            },
            body: JSON.stringify({ action: 'resolve-ref', ref: 'DEEPSEEK_API_KEY' }),
          });
          expect(liveCredRes.status).toBe(200);
          expect(((await liveCredRes.json()) as any).value).toBe('sk-auto-bootstrap-verify');

          // Stripped browser cross-origin headers
          const lastHeaders = observed.proxyHeaders[observed.proxyHeaders.length - 1]!;
          expect(lastHeaders.origin).toBeUndefined();
          expect(lastHeaders.referer).toBeUndefined();
          expect(lastHeaders['sec-fetch-site']).toBeUndefined();

          // 3. MobileGateway fallback from 404 /api/host/rpc -> /api/<slash-endpoint>
          const mobWs = new WebSocket(`${server.wsBaseUrl}/mobile/v2/ws`, {
            headers: { authorization: `Bearer ${userToken}` },
          });
          await waitForWsOpen(mobWs);

          const sendRpc = (requestId: string, method: string, payload: unknown = {}) => {
            const p = nextWsJson(
              mobWs,
              (m) => m.type === 'dshd.host.rpc.response' && m.payload?.requestId === requestId,
            );
            mobWs.send(JSON.stringify({ type: 'dshd.host.rpc.request', requestId, method, payload }));
            return p;
          };

          const listResp = await sendRpc('m_list', 'session.list');
          expect(listResp.payload.ok).toBe(true);
          expect(listResp.payload.value.items[0].sessionId).toBe('ses_real_1');

          const histResp = await sendRpc('m_hist', 'session.history', { sessionId: 'ses_real_1' });
          expect(histResp.payload.ok).toBe(true);
          expect(histResp.payload.value).toEqual({
            cursor: 2, hasMore: false, events: [{ type: 'event', event: { type: 'user/message', seq: 1 } }],
          });

          const catResp = await sendRpc('m_models', 'llm.models');
          expect(catResp.payload.ok).toBe(true);
          expect(catResp.payload.value.routableProviders).toEqual(['deepseek-official']);

          mobWs.close();

          // 4. Stopping runtime revokes container runner token
          await apiJson(server.baseUrl, `/api/v1/spaces/${spaceId}/runtime/stop`, {
            method: 'POST',
            token: userToken,
          });
          const afterStopCred = await fetch(`${server.baseUrl}/api/v1/runner/desktop/cloud-credentials`, {
            method: 'POST',
            headers: {
              authorization: `Bearer ${observed.bootstrapBody.controlToken}`,
              'content-type': 'application/json',
            },
            body: JSON.stringify({ action: 'list-records' }),
          });
          expect(afterStopCred.status).toBe(401);
        },
      );
    } finally {
      await new Promise<void>((resolve) => fakeHarnessServer.close(() => resolve()));
      rmSync(mobileDir, { recursive: true, force: true });
    }
  });
});
