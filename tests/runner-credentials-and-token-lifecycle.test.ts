import { createServer as createHttpServer, type IncomingMessage, type ServerResponse } from 'node:http';
import { mkdirSync, mkdtempSync, rmSync } from 'node:fs';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { and, eq, isNull } from 'drizzle-orm';
import { describe, expect, it } from 'vitest';
import { authSessions, credentials as credentialsTable } from '../src/db/schema.js';
import { OAuthPermanentRefreshError } from '../src/modules/credentials/service.js';
import {
  DockerSandboxDriver,
  SANDBOX_INTERNAL_TOKEN_HEADER,
  SANDBOX_SPACE_ID_HEADER,
  type DockerCommandExecutor,
} from '../src/modules/runtime/docker-sandbox-driver.js';
import type { SandboxInstanceDescriptor } from '../src/modules/runtime/sandbox-driver.js';
import { apiJson, withTempCloudServer } from './helpers.js';

const THIS_DIR = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(THIS_DIR, '..');
const DECORATOR_URL = pathToFileURL(
  join(REPO_ROOT, 'docker', 'vendor', 'dsh-cloud', 'lib', 'cloud-credential-decorator.js'),
).href;
const PLUGIN_URL = pathToFileURL(
  join(REPO_ROOT, 'docker', 'wisle-sandbox-plugin', 'index.mjs'),
).href;

interface FakeHarnessController {
  port: number;
  baseUrl: string;
  bootstraps: Array<{ controlToken: string; controlUrl: string; spaceId: string }>;
  setBootstrapHandler(
    handler: (
      body: { controlToken: string; controlUrl: string; spaceId: string },
      req: IncomingMessage,
      res: ServerResponse,
    ) => void | Promise<void>,
  ): void;
  close(): Promise<void>;
}

async function startFakeHarness(): Promise<FakeHarnessController> {
  const bootstraps: Array<{ controlToken: string; controlUrl: string; spaceId: string }> = [];
  let customHandler:
    | ((
        body: { controlToken: string; controlUrl: string; spaceId: string },
        req: IncomingMessage,
        res: ServerResponse,
      ) => void | Promise<void>)
    | null = null;

  const srv = createHttpServer((req, res) => {
    const url = new URL(req.url || '/', 'http://127.0.0.1');
    if (req.method === 'GET' && url.pathname === '/healthz') {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ ok: true }));
      return;
    }
    const chunks: Buffer[] = [];
    req.on('data', (chunk: Buffer) => chunks.push(chunk));
    req.on('end', async () => {
      const text = Buffer.concat(chunks).toString('utf8');
      const body = text ? JSON.parse(text) : {};
      if (req.method === 'POST' && url.pathname === '/_wisle/bootstrap') {
        bootstraps.push(body);
        if (customHandler) {
          await customHandler(body, req, res);
          return;
        }
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ ok: true, bootstrapped: true }));
        return;
      }
      res.writeHead(404, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ ok: false }));
    });
  });

  await new Promise<void>((r) => srv.listen(0, '127.0.0.1', () => r()));
  const port = (srv.address() as AddressInfo).port;
  return {
    port,
    baseUrl: `http://127.0.0.1:${port}`,
    bootstraps,
    setBootstrapHandler(handler) {
      customHandler = handler;
    },
    async close() {
      await new Promise<void>((r) => srv.close(() => r()));
    },
  };
}

function createFakeDockerExecutor(port: number): {
  executor: DockerCommandExecutor;
  setRunning(val: boolean): void;
  isRunning(): boolean;
} {
  let running = false;
  const executor: DockerCommandExecutor = async (_bin, args) => {
    const cmd = args[0];
    if (cmd === 'inspect') {
      if (!running) {
        return { stdout: '', stderr: 'No such object', exitCode: 1 };
      }
      return {
        stdout: JSON.stringify([
          {
            Id: 'cid_test_sandbox_1',
            State: { Running: true, Status: 'running', ExitCode: 0 },
            NetworkSettings: {
              Ports: { '18789/tcp': [{ HostIp: '127.0.0.1', HostPort: String(port) }] },
            },
          },
        ]),
        stderr: '',
        exitCode: 0,
      };
    }
    if (cmd === 'run' || cmd === 'start') {
      running = true;
      return { stdout: 'cid_test_sandbox_1\n', stderr: '', exitCode: 0 };
    }
    if (cmd === 'stop' || cmd === 'rm') {
      running = false;
      return { stdout: '', stderr: '', exitCode: 0 };
    }
    return { stdout: '', stderr: '', exitCode: 0 };
  };
  return {
    executor,
    setRunning(val: boolean) {
      running = val;
    },
    isRunning() {
      return running;
    },
  };
}

async function postRunnerCred(
  baseUrl: string,
  token: string,
  body: Record<string, unknown>,
): Promise<{ status: number; json: any }> {
  const res = await fetch(`${baseUrl}/api/v1/runner/desktop/cloud-credentials`, {
    method: 'POST',
    headers: {
      authorization: `Bearer ${token}`,
      'content-type': 'application/json',
    },
    body: JSON.stringify(body),
  });
  const json = await res.json().catch(() => ({}));
  return { status: res.status, json };
}

describe('Runner Credential Auth, Team Space Credentials & Space-Owned Token Lifecycle', () => {
  it('1. restricts runner credential endpoint to runner tokens only and locks bound spaceId', async () => {
    await withTempCloudServer({}, async ({ server }) => {
      const ownerReg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
        method: 'POST',
        body: { username: 'rc_owner', email: 'rc_owner@example.com', password: 'password123' },
      });
      const adminReg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
        method: 'POST',
        body: { username: 'rc_admin', email: 'rc_admin@example.com', password: 'password123' },
      });
      const memberReg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
        method: 'POST',
        body: { username: 'rc_member', email: 'rc_member@example.com', password: 'password123' },
      });
      const viewerReg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
        method: 'POST',
        body: { username: 'rc_viewer', email: 'rc_viewer@example.com', password: 'password123' },
      });

      const ownerToken = ownerReg.json.data.accessToken as string;
      const adminToken = adminReg.json.data.accessToken as string;
      const memberToken = memberReg.json.data.accessToken as string;
      const viewerToken = viewerReg.json.data.accessToken as string;
      const ownerId = ownerReg.json.data.user.id as string;
      const personalSpaceId = ownerReg.json.data.defaultSpace.id as string;

      const teamRes = await apiJson(server.baseUrl, '/api/v1/spaces', {
        method: 'POST',
        token: ownerToken,
        body: { name: 'Auth Lock Team', maxMembers: 5 },
      });
      const teamSpaceId = teamRes.json.data.id as string;

      await apiJson(server.baseUrl, `/api/v1/spaces/${teamSpaceId}/members`, {
        method: 'POST',
        token: ownerToken,
        body: { userId: adminReg.json.data.user.id, role: 'admin' },
      });
      await apiJson(server.baseUrl, `/api/v1/spaces/${teamSpaceId}/members`, {
        method: 'POST',
        token: ownerToken,
        body: { userId: memberReg.json.data.user.id, role: 'member' },
      });
      await apiJson(server.baseUrl, `/api/v1/spaces/${teamSpaceId}/members`, {
        method: 'POST',
        token: ownerToken,
        body: { userId: viewerReg.json.data.user.id, role: 'viewer' },
      });

      const actions: Array<Record<string, unknown>> = [
        { action: 'resolve-ref', ref: 'DEEPSEEK_API_KEY', spaceId: teamSpaceId },
        { action: 'describe-ref', ref: 'DEEPSEEK_API_KEY', spaceId: teamSpaceId },
        { action: 'read-record', key: 'llm-pi-ai/deepseek', spaceId: teamSpaceId },
        { action: 'list-records', spaceId: teamSpaceId },
      ];

      for (const userToken of [ownerToken, adminToken, memberToken, viewerToken]) {
        for (const payload of actions) {
          const res = await postRunnerCred(server.baseUrl, userToken, payload);
          expect(res.status).toBe(403);
          expect(res.json.error?.code).toBe('AUTH_FORBIDDEN');
          expect(res.json.error?.details?.reason).toBe('runner_session_required');
        }
      }

      const runnerToken = await server.ctx.services.auth.mintRunnerAccessToken({
        userId: ownerId,
        spaceId: teamSpaceId,
        ttlSec: 3600,
      });

      // Cross-space request via body.spaceId must be rejected with 403 RBAC_SPACE_ACCESS_DENIED
      const crossSpace = await postRunnerCred(server.baseUrl, runnerToken.token, {
        action: 'list-records',
        spaceId: personalSpaceId,
      });
      expect(crossSpace.status).toBe(403);
      expect(crossSpace.json.error?.code).toBe('RBAC_SPACE_ACCESS_DENIED');

      // Runner token still cannot access regular user endpoints
      const meRes = await apiJson(server.baseUrl, '/api/v1/auth/me', {
        token: runnerToken.token,
      });
      expect(meRes.status).toBe(403);
      expect(meRes.json.error?.code).toBe('AUTH_FORBIDDEN');
      expect(meRes.json.error?.details?.reason).toBe('runner_session_forbidden');
    });
  });

  it('2. team space never reads owner or member personal API key, OAuth, or env credentials', async () => {
    await withTempCloudServer({}, async ({ server }) => {
      const ownerReg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
        method: 'POST',
        body: { username: 'tp_owner', email: 'tp_owner@example.com', password: 'password123' },
      });
      const memberReg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
        method: 'POST',
        body: { username: 'tp_member', email: 'tp_member@example.com', password: 'password123' },
      });

      const ownerToken = ownerReg.json.data.accessToken as string;
      const memberToken = memberReg.json.data.accessToken as string;
      const ownerId = ownerReg.json.data.user.id as string;
      const memberId = memberReg.json.data.user.id as string;

      const teamRes = await apiJson(server.baseUrl, '/api/v1/spaces', {
        method: 'POST',
        token: ownerToken,
        body: { name: 'No Personal Creds Team', maxMembers: 5 },
      });
      const teamSpaceId = teamRes.json.data.id as string;

      await apiJson(server.baseUrl, `/api/v1/spaces/${teamSpaceId}/members`, {
        method: 'POST',
        token: ownerToken,
        body: { userId: memberId, role: 'member' },
      });

      const createdCredIds: string[] = [];
      for (const [tok, tag] of [
        [ownerToken, 'owner'],
        [memberToken, 'member'],
      ] as const) {
        const apiKeyRes = await apiJson(server.baseUrl, '/api/v1/credentials', {
          method: 'POST',
          token: tok,
          body: {
            scope: 'personal',
            provider: 'deepseek',
            authKind: 'api_key',
            label: `${tag} personal deepseek`,
            secret: { apiKey: `sk-${tag}-personal-deepseek` },
          },
        });
        createdCredIds.push(apiKeyRes.json.data.id);

        const oauthRes = await apiJson(server.baseUrl, '/api/v1/credentials', {
          method: 'POST',
          token: tok,
          body: {
            scope: 'personal',
            provider: 'anthropic',
            authKind: 'oauth',
            label: `${tag} personal anthropic oauth`,
            secret: {
              accessToken: `${tag}_oauth_access_token`,
              refreshToken: `${tag}_oauth_refresh_token`,
              expiresAtMs: Date.now() + 3600_000,
            },
          },
        });
        createdCredIds.push(oauthRes.json.data.id);

        const envRes = await apiJson(server.baseUrl, '/api/v1/credentials', {
          method: 'POST',
          token: tok,
          body: {
            scope: 'personal',
            provider: 'custom-tools',
            authKind: 'api_key',
            label: `${tag} personal env`,
            secret: {
              env: { CUSTOM_PERSONAL_TOKEN: `tok_${tag}_secret` },
            },
          },
        });
        createdCredIds.push(envRes.json.data.id);
      }

      for (const subjectUserId of [ownerId, memberId]) {
        const runner = await server.ctx.services.auth.mintRunnerAccessToken({
          userId: subjectUserId,
          spaceId: teamSpaceId,
          ttlSec: 3600,
        });

        // By env var name
        const rModel = await postRunnerCred(server.baseUrl, runner.token, {
          action: 'resolve-ref',
          ref: 'DEEPSEEK_API_KEY',
        });
        expect(rModel.status).toBe(200);
        expect(rModel.json.hit).toBe(false);

        const rCustomEnv = await postRunnerCred(server.baseUrl, runner.token, {
          action: 'resolve-ref',
          ref: 'CUSTOM_PERSONAL_TOKEN',
        });
        expect(rCustomEnv.status).toBe(200);
        expect(rCustomEnv.json).toEqual({ ok: true, hit: false });

        // By provider
        for (const key of ['llm-pi-ai/deepseek', 'llm-pi-ai/anthropic']) {
          const rec = await postRunnerCred(server.baseUrl, runner.token, {
            action: 'read-record',
            key,
          });
          expect(rec.status).toBe(200);
          expect(rec.json.hit).toBe(false);
        }

        // By exact credential id
        for (const credId of createdCredIds) {
          const byId = await postRunnerCred(server.baseUrl, runner.token, {
            action: 'read-record',
            key: credId,
          });
          expect(byId.status).toBe(200);
          expect(byId.json).toEqual({ ok: true, hit: false });
        }

        // By env/ prefix
        const byEnvPrefix = await postRunnerCred(server.baseUrl, runner.token, {
          action: 'read-record',
          key: 'env/CUSTOM_PERSONAL_TOKEN',
        });
        expect(byEnvPrefix.status).toBe(200);
        expect(byEnvPrefix.json).toEqual({ ok: true, hit: false });

        // list-records
        const listed = await postRunnerCred(server.baseUrl, runner.token, {
          action: 'list-records',
        });
        expect(listed.status).toBe(200);
        expect(listed.json).toEqual({ ok: true, hit: false, records: [], localFallback: false });
      }
    });
  });

  it('3. personal space preserves personal > space priority and exact miss shape', async () => {
    await withTempCloudServer({}, async ({ server }) => {
      const reg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
        method: 'POST',
        body: { username: 'ps_user', email: 'ps_user@example.com', password: 'password123' },
      });
      const userToken = reg.json.data.accessToken as string;
      const userId = reg.json.data.user.id as string;
      const personalSpaceId = reg.json.data.defaultSpace.id as string;

      await apiJson(server.baseUrl, '/api/v1/credentials', {
        method: 'POST',
        token: userToken,
        body: {
          scope: 'space',
          spaceId: personalSpaceId,
          provider: 'deepseek',
          authKind: 'api_key',
          label: 'Space DeepSeek',
          secret: { apiKey: 'sk-personal-space-key' },
        },
      });
      await apiJson(server.baseUrl, '/api/v1/credentials', {
        method: 'POST',
        token: userToken,
        body: {
          scope: 'personal',
          provider: 'deepseek',
          authKind: 'api_key',
          label: 'Personal DeepSeek',
          secret: { apiKey: 'sk-personal-override-key' },
        },
      });

      const runner = await server.ctx.services.auth.mintRunnerAccessToken({
        userId,
        spaceId: personalSpaceId,
        ttlSec: 3600,
      });

      const hit = await postRunnerCred(server.baseUrl, runner.token, {
        action: 'resolve-ref',
        ref: 'DEEPSEEK_API_KEY',
      });
      expect(hit.status).toBe(200);
      expect(hit.json).toEqual({
        ok: true,
        hit: true,
        value: 'sk-personal-override-key',
        source: 'cloud-sync',
      });

      // Misses in personal space must strictly equal { ok: true, hit: false }
      const missResolve = await postRunnerCred(server.baseUrl, runner.token, {
        action: 'resolve-ref',
        ref: 'OPENAI_API_KEY',
      });
      expect(missResolve.json).toEqual({ ok: true, hit: false });

      const missDescribe = await postRunnerCred(server.baseUrl, runner.token, {
        action: 'describe-ref',
        ref: 'OPENAI_API_KEY',
      });
      expect(missDescribe.json).toEqual({ ok: true, hit: false });

      const missRead = await postRunnerCred(server.baseUrl, runner.token, {
        action: 'read-record',
        key: 'llm-pi-ai/openai',
      });
      expect(missRead.json).toEqual({ ok: true, hit: false });

      const listRes = await postRunnerCred(server.baseUrl, runner.token, {
        action: 'list-records',
      });
      expect(listRes.json).toEqual({
        ok: true,
        hit: true,
        records: [{ key: 'llm-pi-ai/deepseek', kind: 'api-key', source: 'cloud-sync' }],
      });
      expect('localFallback' in listRes.json).toBe(false);
    });
  });

  it('4. returns localFallback and reason metadata for team space covering alias groups, reauth_required, permanent refresh failure, and non-model keys', async () => {
    await withTempCloudServer(
      {
        oauthRefresher: async () => {
          throw new OAuthPermanentRefreshError('invalid_grant');
        },
      },
      async ({ server }) => {
        const ownerReg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
          method: 'POST',
          body: { username: 'mr_owner', email: 'mr_owner@example.com', password: 'password123' },
        });
        const ownerToken = ownerReg.json.data.accessToken as string;
        const ownerId = ownerReg.json.data.user.id as string;

        const teamRes = await apiJson(server.baseUrl, '/api/v1/spaces', {
          method: 'POST',
          token: ownerToken,
          body: { name: 'Miss Reason Team', maxMembers: 5 },
        });
        const teamSpaceId = teamRes.json.data.id as string;

        const runner = await server.ctx.services.auth.mintRunnerAccessToken({
          userId: ownerId,
          spaceId: teamSpaceId,
          ttlSec: 3600,
        });

        // Missing model key: resolve-ref & read-record include localFallback: false + SPACE_CREDENTIAL_NOT_CONFIGURED
        const rMiss = await postRunnerCred(server.baseUrl, runner.token, {
          action: 'resolve-ref',
          ref: 'DEEPSEEK_API_KEY',
        });
        expect(rMiss.status).toBe(200);
        expect(rMiss.json.ok).toBe(true);
        expect(rMiss.json.hit).toBe(false);
        expect(rMiss.json.localFallback).toBe(false);
        expect(rMiss.json.reason?.code).toBe('SPACE_CREDENTIAL_NOT_CONFIGURED');
        expect(rMiss.json.reason?.message).toBe(
          'This team space has no key for this provider. Ask a space admin to add a space credential.',
        );

        const recMiss = await postRunnerCred(server.baseUrl, runner.token, {
          action: 'read-record',
          key: 'llm-pi-ai/openai',
        });
        expect(recMiss.status).toBe(200);
        expect(recMiss.json.localFallback).toBe(false);
        expect(recMiss.json.reason?.code).toBe('SPACE_CREDENTIAL_NOT_CONFIGURED');

        // describe-ref on model key: localFallback: false, NO reason
        const dMiss = await postRunnerCred(server.baseUrl, runner.token, {
          action: 'describe-ref',
          ref: 'DEEPSEEK_API_KEY',
        });
        expect(dMiss.json).toEqual({ ok: true, hit: false, localFallback: false });

        // list-records (empty): localFallback: false, NO reason
        const lEmpty = await postRunnerCred(server.baseUrl, runner.token, {
          action: 'list-records',
        });
        expect(lEmpty.json).toEqual({ ok: true, hit: false, records: [], localFallback: false });

        // Non-model refs/keys: NO localFallback, NO reason
        const ghMiss = await postRunnerCred(server.baseUrl, runner.token, {
          action: 'resolve-ref',
          ref: 'GITHUB_TOKEN',
        });
        expect(ghMiss.json).toEqual({ ok: true, hit: false });
        const ghDesc = await postRunnerCred(server.baseUrl, runner.token, {
          action: 'describe-ref',
          ref: 'GITHUB_TOKEN',
        });
        expect(ghDesc.json).toEqual({ ok: true, hit: false });
        const mcpMiss = await postRunnerCred(server.baseUrl, runner.token, {
          action: 'read-record',
          key: 'mcp/linear',
        });
        expect(mcpMiss.json).toEqual({ ok: true, hit: false });

        // Alias group: space has active kimi OAuth credential -> MOONSHOT_API_KEY resolve-ref misses
        // without reason (so sandbox can still try KIMI_API_KEY / OAuth record)
        await apiJson(server.baseUrl, '/api/v1/credentials', {
          method: 'POST',
          token: ownerToken,
          body: {
            scope: 'space',
            spaceId: teamSpaceId,
            provider: 'kimi',
            authKind: 'oauth',
            label: 'Space Kimi OAuth',
            secret: {
              accessToken: 'kimi_valid_access',
              refreshToken: 'kimi_refresh',
              expiresAtMs: Date.now() + 3600_000,
            },
          },
        });
        const moonshotMiss = await postRunnerCred(server.baseUrl, runner.token, {
          action: 'resolve-ref',
          ref: 'MOONSHOT_API_KEY',
        });
        expect(moonshotMiss.json).toEqual({ ok: true, hit: false, localFallback: false });

        // list-records (non-empty) still includes localFallback: false
        const lNonEmpty = await postRunnerCred(server.baseUrl, runner.token, {
          action: 'list-records',
        });
        expect(lNonEmpty.json).toEqual({
          ok: true,
          hit: true,
          records: [{ key: 'llm-pi-ai/kimi', kind: 'grant', source: 'cloud-sync' }],
          localFallback: false,
        });

        // Explicit reauth_required credential -> CREDENTIAL_REAUTH_REQUIRED
        const googleCred = await apiJson(server.baseUrl, '/api/v1/credentials', {
          method: 'POST',
          token: ownerToken,
          body: {
            scope: 'space',
            spaceId: teamSpaceId,
            provider: 'google',
            authKind: 'oauth',
            label: 'Space Google OAuth',
            secret: {
              accessToken: 'google_old_access',
              refreshToken: 'google_old_refresh',
              expiresAtMs: Date.now() + 3600_000,
            },
          },
        });
        const db = (server.ctx.dbHandle as any).db;
        db.update(credentialsTable)
          .set({ status: 'reauth_required' })
          .where(eq(credentialsTable.id, googleCred.json.data.id))
          .run();

        const geminiReauth = await postRunnerCred(server.baseUrl, runner.token, {
          action: 'resolve-ref',
          ref: 'GEMINI_API_KEY',
        });
        expect(geminiReauth.json.localFallback).toBe(false);
        expect(geminiReauth.json.reason?.code).toBe('CREDENTIAL_REAUTH_REQUIRED');

        // Permanent OAuth refresh failure during read-record -> immediately reports CREDENTIAL_REAUTH_REQUIRED
        await apiJson(server.baseUrl, '/api/v1/credentials', {
          method: 'POST',
          token: ownerToken,
          body: {
            scope: 'space',
            spaceId: teamSpaceId,
            provider: 'anthropic',
            authKind: 'oauth',
            label: 'Expiring Space Anthropic OAuth',
            secret: {
              accessToken: 'expiring_anthropic_access',
              refreshToken: 'broken_refresh_token',
              expiresAtMs: Date.now() + 30_000, // < 5 min triggers refresh -> permanent failure
            },
          },
        });
        const permanentRefreshMiss = await postRunnerCred(server.baseUrl, runner.token, {
          action: 'read-record',
          key: 'llm-pi-ai/anthropic',
        });
        expect(permanentRefreshMiss.status).toBe(200);
        expect(permanentRefreshMiss.json.hit).toBe(false);
        expect(permanentRefreshMiss.json.localFallback).toBe(false);
        expect(permanentRefreshMiss.json.reason?.code).toBe('CREDENTIAL_REAUTH_REQUIRED');
      },
    );
  });

  it('5. mints space-owned token with executionOwnerId, preserves launchedByUserId across reuse, survives member removal & owner logout, and revokes on stop', async () => {
    const harness = await startFakeHarness();
    const docker = createFakeDockerExecutor(harness.port);
    try {
      await withTempCloudServer(
        {
          config: {
            defaultExecutionMode: 'cloud_sandbox',
            sandboxHealthTimeoutMs: 5000,
          },
          dockerDriverOptions: {
            executor: docker.executor,
            portAllocator: async () => harness.port,
            watchIntervalMs: 0,
            billingTickMs: 0,
          },
        },
        async ({ server }) => {
          const ownerReg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
            method: 'POST',
            body: { username: 'lc_owner', email: 'lc_owner@example.com', password: 'password123' },
          });
          const memberReg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
            method: 'POST',
            body: { username: 'lc_member', email: 'lc_member@example.com', password: 'password123' },
          });
          const ownerToken = ownerReg.json.data.accessToken as string;
          const ownerRefresh = ownerReg.json.data.refreshToken as string;
          const memberToken = memberReg.json.data.accessToken as string;
          const ownerId = ownerReg.json.data.user.id as string;
          const memberId = memberReg.json.data.user.id as string;

          const teamRes = await apiJson(server.baseUrl, '/api/v1/spaces', {
            method: 'POST',
            token: ownerToken,
            body: { name: 'Lifecycle Team', maxMembers: 5 },
          });
          const spaceId = teamRes.json.data.id as string;
          await apiJson(server.baseUrl, `/api/v1/spaces/${spaceId}/members`, {
            method: 'POST',
            token: ownerToken,
            body: { userId: memberId, role: 'member' },
          });
          await apiJson(server.baseUrl, '/api/v1/credentials', {
            method: 'POST',
            token: ownerToken,
            body: {
              scope: 'space',
              spaceId,
              provider: 'deepseek',
              authKind: 'api_key',
              label: 'Team Key',
              secret: { apiKey: 'sk-team-lifecycle-key' },
            },
          });

          // Member starts the team sandbox
          const startByMember = await apiJson(
            server.baseUrl,
            `/api/v1/spaces/${spaceId}/runtime/start`,
            { method: 'POST', token: memberToken, body: { mode: 'cloud_sandbox' } },
          );
          expect(startByMember.status).toBe(200);
          expect(startByMember.json.data.launchedByUserId).toBe(memberId);
          expect(startByMember.json.data.actorUserId).toBe(memberId);
          expect(harness.bootstraps.length).toBe(1);

          const issuedToken = harness.bootstraps[0]!.controlToken;
          const verified = await server.ctx.services.auth.verifyBearerToken(issuedToken, {
            requireRunnerOnly: true,
          });
          expect(verified.actorUserId).toBe(ownerId);
          expect(verified.activeSpaceId).toBe(spaceId);

          // Owner reuses the running sandbox -> no redundant bootstrap, launchedByUserId unchanged
          const reuseByOwner = await apiJson(
            server.baseUrl,
            `/api/v1/spaces/${spaceId}/runtime/start`,
            { method: 'POST', token: ownerToken, body: { mode: 'cloud_sandbox' } },
          );
          expect(reuseByOwner.status).toBe(200);
          expect(harness.bootstraps.length).toBe(1);
          expect(reuseByOwner.json.data.launchedByUserId).toBe(memberId);
          expect(reuseByOwner.json.data.actorUserId).toBe(ownerId);

          // Remove member from team and log out owner -> runner token still fetches space key
          const delMember = await apiJson(
            server.baseUrl,
            `/api/v1/spaces/${spaceId}/members/${memberId}`,
            { method: 'DELETE', token: ownerToken },
          );
          expect(delMember.status).toBe(200);

          const logoutOwner = await apiJson(server.baseUrl, '/api/v1/auth/logout', {
            method: 'POST',
            token: ownerToken,
            body: { refreshToken: ownerRefresh },
          });
          expect(logoutOwner.status).toBe(200);

          const credRes = await postRunnerCred(server.baseUrl, issuedToken, {
            action: 'resolve-ref',
            ref: 'DEEPSEEK_API_KEY',
          });
          expect(credRes.status).toBe(200);
          expect(credRes.json.value).toBe('sk-team-lifecycle-key');

          // Stop sandbox -> runner token immediately returns 401
          await server.ctx.services.runtime.stopRuntime(ownerId, spaceId);
          const afterStop = await postRunnerCred(server.baseUrl, issuedToken, {
            action: 'resolve-ref',
            ref: 'DEEPSEEK_API_KEY',
          });
          expect(afterStop.status).toBe(401);
        },
      );
    } finally {
      await harness.close();
    }
  });

  it('6. deduplicates 12 concurrent refreshes across missing, expired, revoked, and subject-mismatch states for both ensureRunning-only and mixed paths', async () => {
    const scenarios = ['missing', 'expired', 'revoked', 'subject_mismatch'] as const;
    const modes = ['ensure_only', 'mixed'] as const;

    for (const scenario of scenarios) {
      for (const mode of modes) {
        const harness = await startFakeHarness();
        const docker = createFakeDockerExecutor(harness.port);
        try {
          await withTempCloudServer(
            {
              config: {
                defaultExecutionMode: 'cloud_sandbox',
                sandboxHealthTimeoutMs: 5000,
              },
              dockerDriverOptions: {
                executor: docker.executor,
                portAllocator: async () => harness.port,
                watchIntervalMs: 0,
                billingTickMs: 0,
              },
            },
            async ({ server }) => {
              const ownerReg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
                method: 'POST',
                body: {
                  username: `c_${scenario}_${mode}_o`,
                  email: `c_${scenario}_${mode}_o@example.com`,
                  password: 'password123',
                },
              });
              const memberReg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
                method: 'POST',
                body: {
                  username: `c_${scenario}_${mode}_m`,
                  email: `c_${scenario}_${mode}_m@example.com`,
                  password: 'password123',
                },
              });
              const ownerToken = ownerReg.json.data.accessToken as string;
              const ownerId = ownerReg.json.data.user.id as string;
              const memberId = memberReg.json.data.user.id as string;

              const teamRes = await apiJson(server.baseUrl, '/api/v1/spaces', {
                method: 'POST',
                token: ownerToken,
                body: { name: `Conc ${scenario} ${mode}`, maxMembers: 5 },
              });
              const spaceId = teamRes.json.data.id as string;
              await apiJson(server.baseUrl, `/api/v1/spaces/${spaceId}/members`, {
                method: 'POST',
                token: ownerToken,
                body: { userId: memberId, role: 'member' },
              });
              await apiJson(server.baseUrl, '/api/v1/credentials', {
                method: 'POST',
                token: ownerToken,
                body: {
                  scope: 'space',
                  spaceId,
                  provider: 'deepseek',
                  authKind: 'api_key',
                  label: 'Conc Key',
                  secret: { apiKey: 'sk-conc-space-key' },
                },
              });

              await server.ctx.services.runtime.startRuntime(ownerId, spaceId, {
                mode: 'cloud_sandbox',
              });
              expect(harness.bootstraps.length).toBe(1);

              const dockerDriver = (server.ctx.services.runtime as any).drivers
                .cloud_sandbox as DockerSandboxDriver;
              const entry = (dockerDriver as any).entries.get(spaceId);
              const initialSessionId = entry.runnerSessionId as string;
              const db = (server.ctx.dbHandle as any).db;

              if (scenario === 'missing') {
                entry.runnerSessionId = null;
              } else if (scenario === 'expired') {
                db.update(authSessions)
                  .set({ expiresAtMs: Date.now() - 1000 })
                  .where(eq(authSessions.id, initialSessionId))
                  .run();
              } else if (scenario === 'revoked') {
                server.ctx.services.auth.revokeRunnerSession(initialSessionId);
              } else if (scenario === 'subject_mismatch') {
                db.update(authSessions)
                  .set({ userId: memberId })
                  .where(eq(authSessions.id, initialSessionId))
                  .run();
              }

              // Slow down bootstrap slightly to force all 12 callers to overlap
              harness.setBootstrapHandler(async (_body, _req, res) => {
                await new Promise((r) => setTimeout(r, 40));
                res.writeHead(200, { 'content-type': 'application/json' });
                res.end(JSON.stringify({ ok: true, bootstrapped: true }));
              });

              const calls: Array<Promise<unknown>> = [];
              for (let i = 0; i < 12; i += 1) {
                if (mode === 'ensure_only' || i % 2 === 0) {
                  calls.push(dockerDriver.ensureRunning(spaceId, memberId));
                } else {
                  calls.push(
                    dockerDriver.start({
                      spaceId,
                      executionOwnerId: ownerId,
                      actorUserId: memberId,
                    }),
                  );
                }
              }
              await Promise.all(calls);

              // Must have pushed exactly ONE new token
              expect(harness.bootstraps.length).toBe(2);

              // Only 1 active rses_ session should remain for this space
              const activeRunnerSessions = db
                .select()
                .from(authSessions)
                .where(and(eq(authSessions.spaceId, spaceId), isNull(authSessions.revokedAtMs)))
                .all()
                .filter((row: any) => String(row.id).startsWith('rses_'));
              expect(activeRunnerSessions.length).toBe(1);

              // The newly pushed token works
              const latestToken = harness.bootstraps[1]!.controlToken;
              const credRes = await postRunnerCred(server.baseUrl, latestToken, {
                action: 'resolve-ref',
                ref: 'DEEPSEEK_API_KEY',
              });
              expect(credRes.status).toBe(200);
              expect(credRes.json.value).toBe('sk-conc-space-key');
            },
          );
        } finally {
          await harness.close();
        }
      }
    }
  });

  it('7. proactively refreshes via watchSandboxes, keeps old/pending tokens usable on failure, resends same pending token on retry, and enforces 30s backoff', async () => {
    const harness = await startFakeHarness();
    const docker = createFakeDockerExecutor(harness.port);
    let fakeNow = Date.now();
    try {
      await withTempCloudServer(
        {
          config: {
            defaultExecutionMode: 'cloud_sandbox',
            sandboxHealthTimeoutMs: 5000,
          },
          now: () => fakeNow,
          dockerDriverOptions: {
            executor: docker.executor,
            portAllocator: async () => harness.port,
            watchIntervalMs: 0,
            billingTickMs: 0,
            now: () => fakeNow,
          },
        },
        async ({ server }) => {
          const ownerReg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
            method: 'POST',
            body: { username: 'wr_owner', email: 'wr_owner@example.com', password: 'password123' },
          });
          const ownerToken = ownerReg.json.data.accessToken as string;
          const ownerId = ownerReg.json.data.user.id as string;

          const teamRes = await apiJson(server.baseUrl, '/api/v1/spaces', {
            method: 'POST',
            token: ownerToken,
            body: { name: 'Watch Refresh Team', maxMembers: 5 },
          });
          const spaceId = teamRes.json.data.id as string;
          await apiJson(server.baseUrl, '/api/v1/credentials', {
            method: 'POST',
            token: ownerToken,
            body: {
              scope: 'space',
              spaceId,
              provider: 'deepseek',
              authKind: 'api_key',
              label: 'Watch Key',
              secret: { apiKey: 'sk-watch-key' },
            },
          });

          await server.ctx.services.runtime.startRuntime(ownerId, spaceId, {
            mode: 'cloud_sandbox',
          });
          const dockerDriver = (server.ctx.services.runtime as any).drivers
            .cloud_sandbox as DockerSandboxDriver;
          const entry = (dockerDriver as any).entries.get(spaceId);
          const db = (server.ctx.dbHandle as any).db;

          const token1 = harness.bootstraps[0]!.controlToken;
          const session1 = entry.runnerSessionId as string;

          // 1) Remaining < 1h -> watchSandboxes triggers refresh; simulate sandbox rejecting (HTTP 500)
          db.update(authSessions)
            .set({ expiresAtMs: Date.now() + 30 * 60 * 1000 })
            .where(eq(authSessions.id, session1))
            .run();

          harness.setBootstrapHandler((_body, _req, res) => {
            res.writeHead(500, { 'content-type': 'application/json' });
            res.end(JSON.stringify({ ok: false, error: 'temporary sandbox error' }));
          });

          await dockerDriver.watchSandboxes();
          expect(harness.bootstraps.length).toBe(2);
          const pendingToken = harness.bootstraps[1]!.controlToken;

          // Old token1 MUST still be usable when bootstrap fails
          const oldStillWorks = await postRunnerCred(server.baseUrl, token1, {
            action: 'resolve-ref',
            ref: 'DEEPSEEK_API_KEY',
          });
          expect(oldStillWorks.status).toBe(200);
          expect(oldStillWorks.json.value).toBe('sk-watch-key');

          // Pending token received by sandbox (if response dropped after applying) MUST also be usable
          const pendingWorks = await postRunnerCred(server.baseUrl, pendingToken, {
            action: 'resolve-ref',
            ref: 'DEEPSEEK_API_KEY',
          });
          expect(pendingWorks.status).toBe(200);
          expect(pendingWorks.json.value).toBe('sk-watch-key');

          // Within 30s backoff: watchSandboxes must NOT retry
          fakeNow += 10_000;
          await dockerDriver.watchSandboxes();
          expect(harness.bootstraps.length).toBe(2);

          // After 30s backoff: retry succeeds and MUST resend the exact same pending token
          fakeNow += 25_000;
          harness.setBootstrapHandler((_body, _req, res) => {
            res.writeHead(200, { 'content-type': 'application/json' });
            res.end(JSON.stringify({ ok: true, bootstrapped: true }));
          });
          await dockerDriver.watchSandboxes();
          expect(harness.bootstraps.length).toBe(3);
          expect(harness.bootstraps[2]!.controlToken).toBe(pendingToken);

          // Now old token1 is revoked, and pendingToken (now current) works
          const oldAfterSuccess = await postRunnerCred(server.baseUrl, token1, {
            action: 'resolve-ref',
            ref: 'DEEPSEEK_API_KEY',
          });
          expect(oldAfterSuccess.status).toBe(401);

          const newAfterSuccess = await postRunnerCred(server.baseUrl, pendingToken, {
            action: 'resolve-ref',
            ref: 'DEEPSEEK_API_KEY',
          });
          expect(newAfterSuccess.status).toBe(200);
          expect(newAfterSuccess.json.value).toBe('sk-watch-key');
        },
      );
    } finally {
      await harness.close();
    }
  });

  it('8. handles legacy 404 bootstrap once without leaving active tokens and skips issuance while pending stop', async () => {
    const harness = await startFakeHarness();
    const docker = createFakeDockerExecutor(harness.port);
    try {
      await withTempCloudServer(
        {
          config: {
            defaultExecutionMode: 'cloud_sandbox',
            sandboxHealthTimeoutMs: 5000,
          },
          dockerDriverOptions: {
            executor: docker.executor,
            portAllocator: async () => harness.port,
            watchIntervalMs: 0,
            billingTickMs: 0,
          },
        },
        async ({ server }) => {
          const ownerReg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
            method: 'POST',
            body: { username: 'l404_owner', email: 'l404_owner@example.com', password: 'password123' },
          });
          const ownerToken = ownerReg.json.data.accessToken as string;
          const ownerId = ownerReg.json.data.user.id as string;

          const teamRes = await apiJson(server.baseUrl, '/api/v1/spaces', {
            method: 'POST',
            token: ownerToken,
            body: { name: 'Legacy 404 Team', maxMembers: 5 },
          });
          const spaceId = teamRes.json.data.id as string;

          // Simulate legacy image returning 404 for /_wisle/bootstrap
          harness.setBootstrapHandler((_body, _req, res) => {
            res.writeHead(404, { 'content-type': 'application/json' });
            res.end(JSON.stringify({ ok: false, error: 'Not Found' }));
          });

          await server.ctx.services.runtime.startRuntime(ownerId, spaceId, {
            mode: 'cloud_sandbox',
          });
          expect(harness.bootstraps.length).toBe(1);

          const db = (server.ctx.dbHandle as any).db;
          const activeAfter404 = db
            .select()
            .from(authSessions)
            .where(and(eq(authSessions.spaceId, spaceId), isNull(authSessions.revokedAtMs)))
            .all()
            .filter((row: any) => String(row.id).startsWith('rses_'));
          expect(activeAfter404.length).toBe(0);

          const dockerDriver = (server.ctx.services.runtime as any).drivers
            .cloud_sandbox as DockerSandboxDriver;

          // Subsequent ensureRunning, reuse, and watchSandboxes must NOT retry /_wisle/bootstrap
          await dockerDriver.ensureRunning(spaceId, ownerId);
          await dockerDriver.start({ spaceId, executionOwnerId: ownerId, actorUserId: ownerId });
          await dockerDriver.watchSandboxes();
          expect(harness.bootstraps.length).toBe(1);

          // Pending stop guard: even if bootstrapUnsupported is cleared, pending stop prevents issuance
          const entry = (dockerDriver as any).entries.get(spaceId);
          entry.bootstrapUnsupported = false;
          entry.stopTargetReason = 'stop';
          await (dockerDriver as any).ensureRunnerControlTokenFreshUnlocked(entry, {
            trigger: 'watch',
            minRemainingMs: 0,
          });
          expect(harness.bootstraps.length).toBe(1);
          entry.stopTargetReason = null;
        },
      );
    } finally {
      await harness.close();
    }
  });

  it('9. adopts persisted container with legacy member token, blocks personal creds immediately, then replaces with owner token on watch', async () => {
    const harness = await startFakeHarness();
    const docker = createFakeDockerExecutor(harness.port);
    docker.setRunning(true);
    try {
      await withTempCloudServer(
        {
          config: {
            defaultExecutionMode: 'cloud_sandbox',
            sandboxHealthTimeoutMs: 5000,
          },
          dockerDriverOptions: {
            executor: docker.executor,
            portAllocator: async () => harness.port,
            watchIntervalMs: 0,
            billingTickMs: 0,
          },
        },
        async ({ server }) => {
          const ownerReg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
            method: 'POST',
            body: { username: 'ad_owner', email: 'ad_owner@example.com', password: 'password123' },
          });
          const memberReg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
            method: 'POST',
            body: { username: 'ad_member', email: 'ad_member@example.com', password: 'password123' },
          });
          const ownerToken = ownerReg.json.data.accessToken as string;
          const memberToken = memberReg.json.data.accessToken as string;
          const ownerId = ownerReg.json.data.user.id as string;
          const memberId = memberReg.json.data.user.id as string;

          const teamRes = await apiJson(server.baseUrl, '/api/v1/spaces', {
            method: 'POST',
            token: ownerToken,
            body: { name: 'Adopt Team', maxMembers: 5 },
          });
          const spaceId = teamRes.json.data.id as string;
          await apiJson(server.baseUrl, `/api/v1/spaces/${spaceId}/members`, {
            method: 'POST',
            token: ownerToken,
            body: { userId: memberId, role: 'member' },
          });

          // Member has a personal key, space has a shared key
          await apiJson(server.baseUrl, '/api/v1/credentials', {
            method: 'POST',
            token: memberToken,
            body: {
              scope: 'personal',
              provider: 'openai',
              authKind: 'api_key',
              label: 'Member Personal OpenAI',
              secret: { apiKey: 'sk-member-personal-openai' },
            },
          });
          await apiJson(server.baseUrl, '/api/v1/credentials', {
            method: 'POST',
            token: ownerToken,
            body: {
              scope: 'space',
              spaceId,
              provider: 'deepseek',
              authKind: 'api_key',
              label: 'Space DeepSeek',
              secret: { apiKey: 'sk-adopted-space-deepseek' },
            },
          });

          // Mint a legacy runner token whose subject is memberId
          const legacyRunner = await server.ctx.services.auth.mintRunnerAccessToken({
            userId: memberId,
            spaceId,
            ttlSec: 3600,
          });

          const dockerDriver = (server.ctx.services.runtime as any).drivers
            .cloud_sandbox as DockerSandboxDriver;

          const persisted: SandboxInstanceDescriptor = {
            runnerId: 'sbx_persisted_1',
            spaceId,
            executionMode: 'cloud_sandbox',
            executionOwnerId: ownerId,
            actorUserId: memberId,
            state: 'running',
            targetDeviceId: null,
            port: harness.port,
            upstreamBaseUrl: harness.baseUrl,
            lastActiveAtMs: Date.now(),
          };
          const adoptState = await dockerDriver.reconcilePersistedContainer(persisted, () => {});
          expect(adoptState).toBe('running');
          expect(harness.bootstraps.length).toBe(0);

          // Immediately after adoption, legacy token can read space key but NOT member's personal key
          const spaceKeyRes = await postRunnerCred(server.baseUrl, legacyRunner.token, {
            action: 'resolve-ref',
            ref: 'DEEPSEEK_API_KEY',
          });
          expect(spaceKeyRes.status).toBe(200);
          expect(spaceKeyRes.json.value).toBe('sk-adopted-space-deepseek');

          const personalKeyRes = await postRunnerCred(server.baseUrl, legacyRunner.token, {
            action: 'resolve-ref',
            ref: 'OPENAI_API_KEY',
          });
          expect(personalKeyRes.status).toBe(200);
          expect(personalKeyRes.json.hit).toBe(false);

          // Watch cycle pushes owner-subject token and revokes legacy member-subject token
          await dockerDriver.watchSandboxes();
          expect(harness.bootstraps.length).toBe(1);
          const newToken = harness.bootstraps[0]!.controlToken;
          const verifiedNew = await server.ctx.services.auth.verifyBearerToken(newToken, {
            requireRunnerOnly: true,
          });
          expect(verifiedNew.actorUserId).toBe(ownerId);

          const legacyAfterWatch = await postRunnerCred(server.baseUrl, legacyRunner.token, {
            action: 'resolve-ref',
            ref: 'DEEPSEEK_API_KEY',
          });
          expect(legacyAfterWatch.status).toBe(401);

          const newAfterWatch = await postRunnerCred(server.baseUrl, newToken, {
            action: 'resolve-ref',
            ref: 'DEEPSEEK_API_KEY',
          });
          expect(newAfterWatch.status).toBe(200);
          expect(newAfterWatch.json.value).toBe('sk-adopted-space-deepseek');
        },
      );
    } finally {
      await harness.close();
    }
  });

  it('10. cloud-credential-decorator respects localFallback: false and onMiss, and wisle-sandbox-plugin wires onMiss when LlmError is available', async () => {
    const { registerCloudCredentialDecorator } = await import(DECORATOR_URL);

    const makeBaseCreds = () => ({
      async resolve(ref: string) {
        if (ref === 'OPENAI_API_KEY') return { value: 'local-openai-key', source: 'local' };
        if (ref === 'GITHUB_TOKEN') return { value: 'local-github-token', source: 'local' };
        return undefined;
      },
      async describe(ref: string) {
        if (ref === 'OPENAI_API_KEY') return { configured: true, source: 'local', writable: true };
        if (ref === 'GITHUB_TOKEN') return { configured: true, source: 'local', writable: true };
        return { configured: false, writable: true };
      },
      async readRecord(key: string) {
        if (key === 'llm-pi-ai/openai') return { kind: 'api-key', key: 'local-openai-key' };
        if (key === 'mcp/linear') return { kind: 'api-key', key: 'local-linear-key' };
        return undefined;
      },
      async listRecords() {
        return [
          { key: 'llm-pi-ai/openai', kind: 'api-key' },
          { key: 'mcp/linear', kind: 'api-key' },
        ];
      },
    });

    const makeFakeCtx = (base: any) => ({
      inject(_deps: string[], fn: (c: any) => void) {
        fn({ credentials: base });
      },
    });

    // Case A: Without localFallback: false (personal space / legacy server) -> falls back to local
    const basePersonal = makeBaseCreds();
    const regPersonal = registerCloudCredentialDecorator(makeFakeCtx(basePersonal), {
      token: 'tok_test',
      env: { DSH_DESKTOP_INSTALL_URL: 'http://127.0.0.1:9999/api/v1/runner' },
      fetchImpl: (async (_url: any, init: any) => {
        const body = JSON.parse(String(init?.body ?? '{}'));
        if (body.action === 'list-records') {
          return new Response(JSON.stringify({ ok: true, hit: false, records: [] }), { status: 200 });
        }
        return new Response(JSON.stringify({ ok: true, hit: false }), { status: 200 });
      }) as typeof fetch,
    });
    expect(regPersonal.active).toBe(true);
    expect(await basePersonal.resolve('OPENAI_API_KEY')).toEqual({
      value: 'local-openai-key',
      source: 'local',
    });
    expect(await basePersonal.resolve('GITHUB_TOKEN')).toEqual({
      value: 'local-github-token',
      source: 'local',
    });
    expect(await basePersonal.describe('OPENAI_API_KEY')).toEqual({
      configured: true,
      source: 'local',
      writable: true,
    });
    expect(await basePersonal.readRecord('llm-pi-ai/openai')).toEqual({
      kind: 'api-key',
      key: 'local-openai-key',
    });
    expect(await basePersonal.listRecords()).toEqual([
      { key: 'llm-pi-ai/openai', kind: 'api-key' },
      { key: 'mcp/linear', kind: 'api-key' },
    ]);
    regPersonal.dispose();

    // Case B: With localFallback: false (team space) -> blocks local model fallback, preserves non-model fallback, invokes onMiss
    const baseTeam = makeBaseCreds();
    const observedMisses: any[] = [];
    let listShouldHit = false;
    const regTeam = registerCloudCredentialDecorator(makeFakeCtx(baseTeam), {
      token: 'tok_test',
      env: { DSH_DESKTOP_INSTALL_URL: 'http://127.0.0.1:9999/api/v1/runner' },
      onMiss: (info: any) => {
        observedMisses.push(info);
      },
      fetchImpl: (async (_url: any, init: any) => {
        const body = JSON.parse(String(init?.body ?? '{}'));
        if (body.action === 'resolve-ref' && body.ref === 'OPENAI_API_KEY') {
          return new Response(
            JSON.stringify({
              ok: true,
              hit: false,
              localFallback: false,
              reason: { code: 'SPACE_CREDENTIAL_NOT_CONFIGURED', message: 'No space key' },
            }),
            { status: 200 },
          );
        }
        if (body.action === 'describe-ref' && body.ref === 'OPENAI_API_KEY') {
          return new Response(
            JSON.stringify({ ok: true, hit: false, localFallback: false }),
            { status: 200 },
          );
        }
        if (body.action === 'read-record' && body.key === 'llm-pi-ai/openai') {
          return new Response(
            JSON.stringify({
              ok: true,
              hit: false,
              localFallback: false,
              reason: { code: 'SPACE_CREDENTIAL_NOT_CONFIGURED', message: 'No space key' },
            }),
            { status: 200 },
          );
        }
        if (body.action === 'list-records') {
          return new Response(
            JSON.stringify(
              listShouldHit
                ? {
                    ok: true,
                    hit: true,
                    localFallback: false,
                    records: [{ key: 'llm-pi-ai/deepseek', kind: 'api-key' }],
                  }
                : { ok: true, hit: false, localFallback: false, records: [] },
            ),
            { status: 200 },
          );
        }
        return new Response(JSON.stringify({ ok: true, hit: false }), { status: 200 });
      }) as typeof fetch,
    });
    expect(regTeam.active).toBe(true);
    expect(await baseTeam.resolve('OPENAI_API_KEY')).toBeUndefined();
    expect(observedMisses.length).toBe(1);
    expect(observedMisses[0]).toMatchObject({
      action: 'resolve-ref',
      ref: 'OPENAI_API_KEY',
      data: { localFallback: false, reason: { code: 'SPACE_CREDENTIAL_NOT_CONFIGURED' } },
    });
    expect(await baseTeam.resolve('GITHUB_TOKEN')).toEqual({
      value: 'local-github-token',
      source: 'local',
    });
    expect(await baseTeam.describe('OPENAI_API_KEY')).toEqual({
      configured: false,
      writable: false,
    });
    expect(await baseTeam.describe('GITHUB_TOKEN')).toEqual({
      configured: true,
      source: 'local',
      writable: true,
    });
    expect(await baseTeam.readRecord('llm-pi-ai/openai')).toBeUndefined();
    expect(await baseTeam.readRecord('mcp/linear')).toEqual({
      kind: 'api-key',
      key: 'local-linear-key',
    });
    // listRecords miss: strips local llm-pi-ai/openai, keeps mcp/linear
    expect(await baseTeam.listRecords()).toEqual([{ key: 'mcp/linear', kind: 'api-key' }]);
    // listRecords hit: strips local llm-pi-ai/openai, keeps mcp/linear + cloud llm-pi-ai/deepseek
    listShouldHit = true;
    expect(await baseTeam.listRecords()).toEqual([
      { key: 'mcp/linear', kind: 'api-key' },
      { key: 'llm-pi-ai/deepseek', kind: 'api-key' },
    ]);
    regTeam.dispose();

    // Case C: wisle-sandbox-plugin passes onMiss throwing LlmError(message, 'MISSING_CREDENTIAL')
    class FakeLlmError extends Error {
      code: string;
      constructor(message: string, code: string) {
        super(message);
        this.name = 'LlmError';
        this.code = code;
      }
    }

    const pluginMod = await import(PLUGIN_URL);
    const tempRoot = mkdtempSync(join(tmpdir(), 'wisle-plugin-onmiss-'));
    const dshHome = join(tempRoot, 'dsh-home');
    mkdirSync(dshHome, { recursive: true });
    const envBackup = {
      WISLE_VENDOR_DIR: process.env.WISLE_VENDOR_DIR,
      DSH_HOME: process.env.DSH_HOME,
      WISLE_SPACE_ID: process.env.WISLE_SPACE_ID,
      WISLE_SANDBOX_INTERNAL_TOKEN: process.env.WISLE_SANDBOX_INTERNAL_TOKEN,
    };

    const fakeCloudServer = createHttpServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on('data', (c: Buffer) => chunks.push(c));
      req.on('end', () => {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(
          JSON.stringify({
            ok: true,
            hit: false,
            localFallback: false,
            reason: {
              code: 'SPACE_CREDENTIAL_NOT_CONFIGURED',
              message:
                'This team space has no key for this provider. Ask a space admin to add a space credential.',
            },
          }),
        );
      });
    });
    await new Promise<void>((r) => fakeCloudServer.listen(0, '127.0.0.1', () => r()));
    const fakeCloudUrl = `http://127.0.0.1:${(fakeCloudServer.address() as AddressInfo).port}`;

    try {
      process.env.WISLE_VENDOR_DIR = join(REPO_ROOT, 'docker', 'vendor');
      process.env.DSH_HOME = dshHome;
      process.env.WISLE_SPACE_ID = 'spc_plugin_onmiss';
      process.env.WISLE_SANDBOX_INTERNAL_TOKEN = 'internal_secret_123';

      const routes = new Map<string, (req: IncomingMessage, res: ServerResponse) => Promise<void>>();
      const credsService: any = makeBaseCreds();
      const pluginCtx = {
        webServer: {
          register(entry: { path: string; handler: any }) {
            routes.set(entry.path, entry.handler);
            return () => routes.delete(entry.path);
          },
        },
        connection: {
          createPeer: () => ({ dispose() {} }),
          authentication: { register: () => () => {} },
          fetch: { register: () => () => {} },
        },
        get: (key: string) => (key === 'credentials' ? credsService : {}),
        inject: (_deps: string[], fn: (c: any) => void) => fn({ credentials: credsService }),
        effect: () => {},
      };

      await pluginMod.apply(pluginCtx, {
        importLlmModule: async () => ({ LlmError: FakeLlmError }),
      });

      const pluginSrv = createHttpServer((req, res) => {
        const handler = routes.get(new URL(req.url || '/', 'http://127.0.0.1').pathname);
        if (!handler) {
          res.writeHead(404);
          res.end();
          return;
        }
        void handler(req, res);
      });
      await new Promise<void>((r) => pluginSrv.listen(0, '127.0.0.1', () => r()));
      const pluginUrl = `http://127.0.0.1:${(pluginSrv.address() as AddressInfo).port}`;

      try {
        const bsRes = await fetch(`${pluginUrl}/_wisle/bootstrap`, {
          method: 'POST',
          headers: {
            'content-type': 'application/json',
            [SANDBOX_INTERNAL_TOKEN_HEADER]: 'internal_secret_123',
            [SANDBOX_SPACE_ID_HEADER]: 'spc_plugin_onmiss',
          },
          body: JSON.stringify({
            controlToken: 'rses_token_abc',
            controlUrl: fakeCloudUrl,
            spaceId: 'spc_plugin_onmiss',
          }),
        });
        expect(bsRes.status).toBe(200);

        let caught: unknown;
        try {
          await credsService.resolve('OPENAI_API_KEY');
        } catch (err) {
          caught = err;
        }
        expect(caught).toBeInstanceOf(FakeLlmError);
        expect((caught as FakeLlmError).code).toBe('MISSING_CREDENTIAL');
        expect((caught as FakeLlmError).message).toBe(
          'This team space has no key for this provider. Ask a space admin to add a space credential.',
        );
      } finally {
        await new Promise<void>((r) => pluginSrv.close(() => r()));
      }
    } finally {
      for (const [k, v] of Object.entries(envBackup)) {
        if (v === undefined) delete process.env[k];
        else process.env[k] = v;
      }
      await new Promise<void>((r) => fakeCloudServer.close(() => r()));
      rmSync(tempRoot, { recursive: true, force: true });
    }
  });
});
