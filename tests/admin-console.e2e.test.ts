import { existsSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { createServer as createHttpServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import Database from 'better-sqlite3';
import { eq } from 'drizzle-orm';
import { decodeJwt, exportJWK, generateKeyPair, SignJWT } from 'jose';
import { describe, expect, it } from 'vitest';
import WebSocket, { WebSocketServer } from 'ws';
import { createConfig } from '../src/config.js';
import {
  initializeDatabaseFromConfig,
  PG_CORE_MIGRATIONS,
  pgSchema,
  runPgMigrations,
  type PgPoolLike,
  type PgQueryResult,
} from '../src/db/index.js';
import { AdminAuditService } from '../src/modules/admin/audit.js';
import { computePkceS256Challenge, signAccessJwt } from '../src/modules/auth/crypto.js';
import type { DockerCommandExecutor } from '../src/modules/runtime/docker-sandbox-driver.js';
import {
  apiJson,
  nextWsJson,
  waitForWsClose,
  waitForWsOpen,
  withTempCloudServer,
} from './helpers.js';

function createFakeDockerExecutor(): {
  executor: DockerCommandExecutor;
  failingStopContainers: Set<string>;
  stopNoOpContainers: Set<string>;
  unknownInspectContainers: Set<string>;
  inspectCounts: Map<string, number>;
  containers: Map<
    string,
    {
      id: string;
      running: boolean;
      status: string;
      exitCode: number;
      hostIp: string;
      hostPort: number;
      spaceId?: string;
      ownerId?: string;
      runnerId?: string;
    }
  >;
} {
  const failingStopContainers = new Set<string>();
  const stopNoOpContainers = new Set<string>();
  const unknownInspectContainers = new Set<string>();
  const inspectCounts = new Map<string, number>();
  const containers = new Map<
    string,
    {
      id: string;
      running: boolean;
      status: string;
      exitCode: number;
      hostIp: string;
      hostPort: number;
      spaceId?: string;
      ownerId?: string;
      runnerId?: string;
    }
  >();

  let seq = 0;
  const executor: DockerCommandExecutor = async (_bin, args) => {
    const sub = args[0];
    if (sub === 'run') {
      seq += 1;
      const nameIdx = args.indexOf('--name');
      const containerName = nameIdx !== -1 ? args[nameIdx + 1]! : `unknown_${seq}`;
      const pIdx = args.indexOf('-p');
      const portSpec = pIdx !== -1 ? args[pIdx + 1]! : '127.0.0.1:49000:8788';
      const [hostIp, hostPortStr] = portSpec.split(':');
      let spaceId: string | undefined;
      let ownerId: string | undefined;
      let runnerId: string | undefined;
      for (let i = 0; i < args.length - 1; i += 1) {
        if (args[i] === '--label') {
          const kv = args[i + 1] ?? '';
          if (kv.startsWith('wisle.space_id=')) spaceId = kv.slice('wisle.space_id='.length);
          else if (kv.startsWith('wisle.owner_id=')) ownerId = kv.slice('wisle.owner_id='.length);
          else if (kv.startsWith('wisle.runner_id=')) runnerId = kv.slice('wisle.runner_id='.length);
        }
      }
      const id = `cid_${containerName}_${seq}`;
      containers.set(containerName, {
        id,
        running: true,
        status: 'running',
        exitCode: 0,
        hostIp: hostIp ?? '127.0.0.1',
        hostPort: Number(hostPortStr),
        spaceId,
        ownerId,
        runnerId,
      });
      return { stdout: `${id}\n`, stderr: '', exitCode: 0 };
    }
    if (sub === 'start') {
      const containerName = args[1] ?? '';
      const existing = containers.get(containerName);
      if (!existing) return { stdout: '', stderr: `No such container: ${containerName}`, exitCode: 1 };
      existing.running = true;
      existing.status = 'running';
      return { stdout: `${containerName}\n`, stderr: '', exitCode: 0 };
    }
    if (sub === 'stop') {
      const containerName = args[args.length - 1] ?? '';
      if (failingStopContainers.has(containerName)) {
        return { stdout: '', stderr: `Docker daemon timeout stopping ${containerName}`, exitCode: 1 };
      }
      const existing = containers.get(containerName);
      if (!existing) return { stdout: '', stderr: `No such container: ${containerName}`, exitCode: 1 };
      if (!stopNoOpContainers.has(containerName)) {
        existing.running = false;
        existing.status = 'exited';
      }
      return { stdout: `${containerName}\n`, stderr: '', exitCode: 0 };
    }
    if (sub === 'inspect') {
      const containerName = args[1] ?? '';
      inspectCounts.set(containerName, (inspectCounts.get(containerName) ?? 0) + 1);
      if (unknownInspectContainers.has(containerName)) {
        return { stdout: '', stderr: `Docker daemon inspect timeout for ${containerName}`, exitCode: 1 };
      }
      const existing = containers.get(containerName);
      if (!existing) return { stdout: '', stderr: `No such object: ${containerName}`, exitCode: 1 };
      return {
        stdout: JSON.stringify([
          {
            Id: existing.id,
            State: {
              Running: existing.running,
              Status: existing.status,
              ExitCode: existing.exitCode,
            },
            NetworkSettings: {
              Ports: {
                '8788/tcp': [{ HostIp: existing.hostIp, HostPort: String(existing.hostPort) }],
              },
            },
          },
        ]),
        stderr: '',
        exitCode: 0,
      };
    }
    if (sub === 'ps') {
      const lines = Array.from(containers.entries()).map(([name, c]) => {
        const labels = [
          'wisle.managed=true',
          ...(c.spaceId ? [`wisle.space_id=${c.spaceId}`] : []),
          ...(c.ownerId ? [`wisle.owner_id=${c.ownerId}`] : []),
          ...(c.runnerId ? [`wisle.runner_id=${c.runnerId}`] : []),
        ].join(',');
        return JSON.stringify({
          ID: c.id,
          Names: name,
          State: c.running ? 'running' : 'exited',
          Status: c.running ? 'Up 10 seconds' : 'Exited (0)',
          Labels: labels,
          Ports: `${c.hostIp}:${c.hostPort}->8788/tcp`,
        });
      });
      return { stdout: lines.join('\n'), stderr: '', exitCode: 0 };
    }
    if (sub === 'rm') {
      const containerName = args[args.length - 1] ?? '';
      containers.delete(containerName);
      return { stdout: `${containerName}\n`, stderr: '', exitCode: 0 };
    }
    return { stdout: '', stderr: `Unsupported: ${sub}`, exitCode: 1 };
  };

  return {
    executor,
    failingStopContainers,
    stopNoOpContainers,
    unknownInspectContainers,
    inspectCounts,
    containers,
  };
}

function createMockPgPool() {
  const tables = new Map<string, Array<Record<string, unknown>>>();
  const indexes = new Set<string>();
  const executedDdl: string[] = [];
  let txSnapshot: { tables: Map<string, Array<Record<string, unknown>>>; indexes: Set<string> } | null =
    null;

  const execQuery = async <R = Record<string, unknown>>(
    sqlOrConfig: string | { text: string; rowMode?: string },
    params: unknown[] = [],
  ): Promise<PgQueryResult<R>> => {
    const rawSql = typeof sqlOrConfig === 'string' ? sqlOrConfig : sqlOrConfig.text;
    const rowMode = typeof sqlOrConfig === 'object' ? sqlOrConfig.rowMode : undefined;
    const sql = rawSql.trim();

    if (sql === 'BEGIN') {
      txSnapshot = {
        tables: new Map(
          Array.from(tables.entries()).map(([k, rows]) => [k, rows.map((r) => ({ ...r }))]),
        ),
        indexes: new Set(indexes),
      };
      return { rows: [] };
    }
    if (sql === 'COMMIT') {
      txSnapshot = null;
      return { rows: [] };
    }
    if (sql === 'ROLLBACK') {
      if (txSnapshot) {
        tables.clear();
        for (const [k, v] of txSnapshot.tables) tables.set(k, v);
        indexes.clear();
        for (const idx of txSnapshot.indexes) indexes.add(idx);
        txSnapshot = null;
      }
      return { rows: [] };
    }
    if (/^SELECT\s+1(?:\s+AS\s+ok)?$/i.test(sql)) {
      return { rows: [{ ok: 1 } as unknown as R], rowCount: 1 };
    }
    const createTableMatch = /^CREATE\s+TABLE\s+IF\s+NOT\s+EXISTS\s+([a-z0-9_]+)/i.exec(sql);
    if (createTableMatch) {
      const name = createTableMatch[1]!;
      if (!tables.has(name)) tables.set(name, []);
      executedDdl.push(sql);
      return { rows: [] };
    }
    const createIdxMatch = /^CREATE\s+(?:UNIQUE\s+)?INDEX\s+IF\s+NOT\s+EXISTS\s+([a-z0-9_]+)/i.exec(
      sql,
    );
    if (createIdxMatch) {
      indexes.add(createIdxMatch[1]!);
      executedDdl.push(sql);
      return { rows: [] };
    }
    if (/^CREATE\s+(?:OR\s+REPLACE\s+)?FUNCTION\s+/i.test(sql) || /^(?:DROP|CREATE)\s+TRIGGER\s+/i.test(sql)) {
      executedDdl.push(sql);
      return { rows: [], rowCount: 0 };
    }
    if (/^ALTER\s+TABLE\s+/i.test(sql)) {
      executedDdl.push(sql);
      return { rows: [], rowCount: 0 };
    }

    if (sql.startsWith('SELECT id, checksum FROM wisle_schema_migrations')) {
      const rows = (tables.get('wisle_schema_migrations') ?? []).map((r) => ({
        id: r.id,
        checksum: r.checksum,
      }));
      return { rows: rows as R[], rowCount: rows.length };
    }
    if (sql.startsWith('INSERT INTO wisle_schema_migrations')) {
      const rows = tables.get('wisle_schema_migrations') ?? [];
      const [id, name, checksum, appliedAtMs] = params;
      if (!rows.some((r) => r.id === id)) {
        rows.push({ id, name, checksum, applied_at_ms: appliedAtMs });
      }
      tables.set('wisle_schema_migrations', rows);
      return { rows: [], rowCount: 1 };
    }
    if (/^INSERT\s+INTO\s+"?site_config_revisions"?/i.test(sql)) {
      const rows = tables.get('site_config_revisions') ?? [];
      const rec = {
        id: params[0],
        config_key: params[1],
        version: params[2],
        payload_json: params[3],
        updated_by_user_id: params[4],
        updated_by_label: params[5],
        created_at_ms: params[6],
      };
      rows.push(rec);
      tables.set('site_config_revisions', rows);
      return { rows: [], rowCount: 1 };
    }
    if (/FROM\s+"?site_config_revisions"?/i.test(sql)) {
      const rows = (tables.get('site_config_revisions') ?? []).filter(
        (r) => params.length === 0 || r.config_key === params[0],
      );
      if (rowMode === 'array') {
        return {
          rows: rows.map((r) => [
            r.id,
            r.config_key,
            r.version,
            r.payload_json,
            r.updated_by_user_id,
            r.updated_by_label,
            r.created_at_ms,
          ] as unknown as R),
          rowCount: rows.length,
        };
      }
      return { rows: rows as R[], rowCount: rows.length };
    }

    return { rows: [], rowCount: 0 };
  };

  const pool: PgPoolLike = {
    query: execQuery,
    async connect() {
      return {
        query: execQuery,
        release() {},
      };
    },
    async end() {},
  };

  return { pool, tables, indexes, executedDdl };
}

describe('Wisle-Cloud Admin Console E2E', () => {
  it('enforces dual-track admin auth matrix, runner isolation, verified allowlists, and signup reservations', async () => {
    // 1. Fail-closed when neither admin allowlist nor adminApiToken is configured
    await withTempCloudServer(
      {
        config: {
          serverMode: 'official',
          authMethods: ['password', 'pkce'],
          adminEmails: [],
          adminUserIds: [],
          adminExternalSubjects: [],
        },
      },
      async ({ server }) => {
        const reg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
          method: 'POST',
          body: { username: 'unconf', email: 'unconf@example.com', password: 'password123' },
        });
        const jwt = reg.json.data.accessToken as string;

        const me = await apiJson(server.baseUrl, '/api/v1/auth/me', { token: jwt });
        expect(me.status).toBe(200);
        expect(me.json.data.isAdmin).toBe(false);

        const unauthOverview = await apiJson(server.baseUrl, '/api/v1/admin/overview');
        expect(unauthOverview.status).toBe(403);
        expect(unauthOverview.json.error.code).toBe('AUTH_FORBIDDEN');

        const jwtOverview = await apiJson(server.baseUrl, '/api/v1/admin/overview', { token: jwt });
        expect(jwtOverview.status).toBe(403);
        expect(jwtOverview.json.error.code).toBe('AUTH_FORBIDDEN');

        const billingAdmin = await apiJson(server.baseUrl, '/api/v1/billing/admin/codes', {
          method: 'POST',
          token: jwt,
          body: { planId: 'pro' },
        });
        expect(billingAdmin.status).toBe(403);
        expect(billingAdmin.json.error.code).toBe('AUTH_FORBIDDEN');
      },
    );

    // 2. Dual-track allowlist + adminApiToken matrix
    const adminToken = 'adm_tok_matrix_secret';
    await withTempCloudServer(
      {
        config: {
          serverMode: 'official',
          authMethods: ['password', 'pkce'],
          subscriptionEnforce: true,
          adminApiToken: adminToken,
          adminEmails: ['VerifiedAdmin@Example.com', 'gh_999@users.noreply.wisle.local'],
          adminExternalSubjects: ['oidc:ext_admin_sub'],
        },
      },
      async ({ server }) => {
        const regularReg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
          method: 'POST',
          body: { username: 'regular', email: 'regular@example.com', password: 'password123' },
        });
        const regularJwt = regularReg.json.data.accessToken as string;
        const regularSpaceId = regularReg.json.data.defaultSpace.id as string;

        // Public password signup CANNOT claim an email listed in WISLE_ADMIN_EMAILS
        const squatRes = await apiJson(server.baseUrl, '/api/v1/auth/register', {
          method: 'POST',
          body: {
            username: 'squatter',
            email: 'verifiedadmin@example.com',
            password: 'password123',
          },
        });
        expect(squatRes.status).toBe(403);
        expect(squatRes.json.error.code).toBe('AUTH_FORBIDDEN');

        // Pre-existing password-only user whose email is added to adminEmails later MUST STILL BE DENIED
        const unverifiedPwdReg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
          method: 'POST',
          body: {
            username: 'unverified_pwd_claim',
            email: 'late-added@example.com',
            password: 'password123',
          },
        });
        const unverifiedPwdJwt = unverifiedPwdReg.json.data.accessToken as string;
        server.ctx.config.adminEmails.push('late-added@example.com');
        expect(
          (await apiJson(server.baseUrl, '/api/v1/auth/me', { token: unverifiedPwdJwt })).json.data.isAdmin,
        ).toBe(false);
        const unverifiedPwdAdmin = await apiJson(server.baseUrl, '/api/v1/admin/session', {
          token: unverifiedPwdJwt,
        });
        expect(unverifiedPwdAdmin.status).toBe(403);
        expect(unverifiedPwdAdmin.json.error.code).toBe('AUTH_FORBIDDEN');

        // Explicit WISLE_ADMIN_USER_IDS allowlist grants access
        const explicitAdminReg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
          method: 'POST',
          body: { username: 'explicit_ops', email: 'explicit-ops@example.com', password: 'password123' },
        });
        const explicitAdminJwt = explicitAdminReg.json.data.accessToken as string;
        const explicitAdminUserId = explicitAdminReg.json.data.user.id as string;
        server.ctx.config.adminUserIds.push(explicitAdminUserId);

        // Verified external identity session matching adminEmails gets admin access
        const verifiedExt = server.ctx.services.identity.resolveOrCreateExternalUser({
          providerId: 'oidc',
          kind: 'oidc',
          subject: 'verified_mail_sub',
          email: 'verifiedadmin@example.com',
          emailVerified: true,
          usernameHint: 'verified_idp_adm',
          displayName: 'Verified IdP Admin',
        });
        const verifiedExtSession = await server.ctx.services.auth.issueSessionTokensForUser(
          verifiedExt.user.id,
          verifiedExt.defaultSpace.id,
          {
            method: 'external_oauth',
            providerId: 'oidc',
            externalSubject: 'verified_mail_sub',
            verifiedEmail: 'verifiedadmin@example.com',
          },
        );
        const verifiedExtJwt = verifiedExtSession.accessToken;

        // Explicit adminExternalSubjects (<providerId>:<subject>) session grants access even without email
        const extSubAdm = server.ctx.services.identity.resolveOrCreateExternalUser({
          providerId: 'oidc',
          kind: 'oidc',
          subject: 'ext_admin_sub',
          email: null,
          emailVerified: true,
          usernameHint: 'ext_sub_adm',
          displayName: 'Ext Subject Admin',
        });
        const extSubSession = await server.ctx.services.auth.issueSessionTokensForUser(
          extSubAdm.user.id,
          extSubAdm.defaultSpace.id,
          {
            method: 'external_oauth',
            providerId: 'oidc',
            externalSubject: 'ext_admin_sub',
            verifiedEmail: null,
          },
        );
        const extSubJwt = extSubSession.accessToken;

        // Synthesize an OAuth user whose email matches noreply pattern without external subject grant
        const extCreated = server.ctx.services.identity.resolveOrCreateExternalUser({
          providerId: 'github',
          kind: 'github',
          subject: '999',
          email: null,
          emailVerified: true,
          usernameHint: 'gh_noreply',
          displayName: 'GH NoReply',
        });
        const noreplyId = extCreated.user.id;
        expect(extCreated.user.email).toMatch(/@users\.noreply\.wisle\.local$/);
        server.ctx.config.adminEmails.push(extCreated.user.email);
        const noreplySession = await server.ctx.services.auth.issueSessionTokensForUser(
          noreplyId,
          extCreated.defaultSpace.id,
          {
            method: 'external_oauth',
            providerId: 'github',
            externalSubject: '999',
            verifiedEmail: extCreated.user.email,
          },
        );
        const noreplyJwt = noreplySession.accessToken;

        // /auth/me isAdmin flags
        expect((await apiJson(server.baseUrl, '/api/v1/auth/me', { token: regularJwt })).json.data.isAdmin).toBe(
          false,
        );
        expect(
          (await apiJson(server.baseUrl, '/api/v1/auth/me', { token: explicitAdminJwt })).json.data.isAdmin,
        ).toBe(true);
        expect(
          (await apiJson(server.baseUrl, '/api/v1/auth/me', { token: verifiedExtJwt })).json.data.isAdmin,
        ).toBe(true);
        expect(
          (await apiJson(server.baseUrl, '/api/v1/auth/me', { token: extSubJwt })).json.data.isAdmin,
        ).toBe(true);
        expect((await apiJson(server.baseUrl, '/api/v1/auth/me', { token: noreplyJwt })).json.data.isAdmin).toBe(
          false,
        );

        // NoReply rejected
        const noreplyRes = await apiJson(server.baseUrl, '/api/v1/admin/session', { token: noreplyJwt });
        expect(noreplyRes.status).toBe(403);
        expect(noreplyRes.json.error.code).toBe('AUTH_FORBIDDEN');

        // Regular user rejected
        const regRes = await apiJson(server.baseUrl, '/api/v1/admin/session', { token: regularJwt });
        expect(regRes.status).toBe(403);
        expect(regRes.json.error.code).toBe('AUTH_FORBIDDEN');

        // Trusted allowlist admins accepted
        const sesExplicit = await apiJson(server.baseUrl, '/api/v1/admin/session', { token: explicitAdminJwt });
        expect(sesExplicit.status).toBe(200);
        expect(sesExplicit.json.data.actor.kind).toBe('admin_user');
        expect(sesExplicit.json.data.actor.userId).toBe(explicitAdminUserId);

        const sesExtEmail = await apiJson(server.baseUrl, '/api/v1/admin/session', { token: verifiedExtJwt });
        expect(sesExtEmail.status).toBe(200);
        expect(sesExtEmail.json.data.actor.userId).toBe(verifiedExt.user.id);

        const sesExtSub = await apiJson(server.baseUrl, '/api/v1/admin/session', { token: extSubJwt });
        expect(sesExtSub.status).toBe(200);
        expect(sesExtSub.json.data.actor.userId).toBe(extSubAdm.user.id);

        // X-Wisle-Admin-Token & Bearer adminApiToken
        const headerTok = await apiJson(server.baseUrl, '/api/v1/admin/session', {
          headers: { 'x-wisle-admin-token': adminToken },
        });
        expect(headerTok.status).toBe(200);
        expect(headerTok.json.data.actor.kind).toBe('admin_token');

        const bearerTok = await apiJson(server.baseUrl, '/api/v1/admin/session', {
          token: adminToken,
        });
        expect(bearerTok.status).toBe(200);
        expect(bearerTok.json.data.actor.kind).toBe('admin_token');

        // Invalid token, non-JWT bearer, AND forged/signature-invalid JWT-shaped bearer return 403 AUTH_FORBIDDEN
        const wrongHeader = await apiJson(server.baseUrl, '/api/v1/admin/session', {
          headers: { 'x-wisle-admin-token': 'wrong-token' },
        });
        expect(wrongHeader.status).toBe(403);
        expect(wrongHeader.json.error.code).toBe('AUTH_FORBIDDEN');

        const invalidBearer = await apiJson(server.baseUrl, '/api/v1/admin/session', {
          token: 'bogus-non-jwt-token',
        });
        expect(invalidBearer.status).toBe(403);
        expect(invalidBearer.json.error.code).toBe('AUTH_FORBIDDEN');

        const forgedJwt = await signAccessJwt(
          {
            userId: explicitAdminUserId,
            sessionId: 'ses_forged',
            spaceId: String(decodeJwt(explicitAdminJwt).spaceId),
          },
          {
            secret: 'completely-wrong-signing-secret-must-fail-403',
            issuer: server.ctx.config.jwtIssuer,
            ttlSec: 300,
          },
        );
        const forgedJwtRes = await apiJson(server.baseUrl, '/api/v1/admin/session', {
          token: forgedJwt,
        });
        expect(forgedJwtRes.status).toBe(403);
        expect(forgedJwtRes.json.error.code).toBe('AUTH_FORBIDDEN');

        // Signed expired admin JWT returns 401 AUTH_TOKEN_EXPIRED (so browser triggers refresh)
        const decoded = decodeJwt(explicitAdminJwt);
        const expiredAdminJwt = await signAccessJwt(
          {
            userId: explicitAdminUserId,
            sessionId: String(decoded.sid),
            spaceId: String(decoded.spaceId),
          },
          {
            secret: server.ctx.config.jwtSecret,
            issuer: server.ctx.config.jwtIssuer,
            ttlSec: -10,
          },
        );
        const expiredRes = await apiJson(server.baseUrl, '/api/v1/admin/overview', {
          token: expiredAdminJwt,
        });
        expect(expiredRes.status).toBe(401);
        expect(expiredRes.json.error.code).toBe('AUTH_TOKEN_EXPIRED');

        // Signed logged-out / revoked admin session JWT returns 401 AUTH_INVALID_CREDENTIALS
        await apiJson(server.baseUrl, '/api/v1/auth/logout', {
          method: 'POST',
          token: explicitAdminJwt,
          body: {},
        });
        const revokedSessionRes = await apiJson(server.baseUrl, '/api/v1/admin/overview', {
          token: explicitAdminJwt,
        });
        expect(revokedSessionRes.status).toBe(401);
        expect(revokedSessionRes.json.error.code).toBe('AUTH_INVALID_CREDENTIALS');

        // Runner rses_ control token minted for allowlisted passwordless admin MUST be isolated in auth domain
        const extDecoded = decodeJwt(verifiedExtJwt);
        const runnerMinted = await server.ctx.services.auth.mintRunnerAccessToken({
          userId: verifiedExt.user.id,
          spaceId: String(extDecoded.spaceId),
        });

        const runnerMe = await apiJson(server.baseUrl, '/api/v1/auth/me', {
          token: runnerMinted.token,
        });
        expect(runnerMe.status).toBe(403);
        expect(runnerMe.json.error.code).toBe('AUTH_FORBIDDEN');

        const runnerPkceApi = await apiJson(server.baseUrl, '/api/v1/auth/oauth/authorize', {
          method: 'POST',
          token: runnerMinted.token,
          body: {
            clientId: 'evil-client',
            redirectUri: 'http://127.0.0.1:43210/auth/callback',
            codeChallenge: 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM',
            codeChallengeMethod: 'S256',
            state: 'st_runner',
          },
        });
        expect(runnerPkceApi.status).toBe(403);
        expect(runnerPkceApi.json.error.code).toBe('AUTH_FORBIDDEN');

        const runnerPkceBrowser = await apiJson(server.baseUrl, '/auth/authorize', {
          method: 'POST',
          token: runnerMinted.token,
          body: {
            response_type: 'code',
            client_id: 'evil-client',
            redirect_uri: 'http://127.0.0.1:43210/auth/callback',
            code_challenge: 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM',
            code_challenge_method: 'S256',
            state: 'st_runner',
          },
        });
        expect(runnerPkceBrowser.status).toBe(403);
        expect(runnerPkceBrowser.json.error.code).toBe('AUTH_FORBIDDEN');

        const runnerPasswordSet = await apiJson(server.baseUrl, '/api/v1/auth/password', {
          method: 'POST',
          token: runnerMinted.token,
          body: { newPassword: 'RunnerEscalatedPassword123!' },
        });
        expect(runnerPasswordSet.status).toBe(403);
        expect(runnerPasswordSet.json.error.code).toBe('AUTH_FORBIDDEN');

        const runnerAdminSes = await apiJson(server.baseUrl, '/api/v1/admin/session', {
          token: runnerMinted.token,
        });
        expect(runnerAdminSes.status).toBe(403);
        expect(runnerAdminSes.json.error.code).toBe('AUTH_FORBIDDEN');

        const runnerBillingAdmin = await apiJson(server.baseUrl, '/api/v1/billing/admin/codes', {
          method: 'POST',
          token: runnerMinted.token,
          body: { planId: 'pro' },
        });
        expect(runnerBillingAdmin.status).toBe(403);
        expect(runnerBillingAdmin.json.error.code).toBe('AUTH_FORBIDDEN');

        // Runner rses_ token still works on /api/v1/runner for its bound space, and blocks cross-space access
        const runnerCredsOk = await apiJson(server.baseUrl, '/api/v1/runner/desktop/cloud-credentials', {
          method: 'POST',
          token: runnerMinted.token,
          body: { action: 'list-records', spaceId: String(extDecoded.spaceId) },
        });
        expect(runnerCredsOk.status).toBe(200);

        const runnerCredsCrossSpace = await apiJson(
          server.baseUrl,
          '/api/v1/runner/desktop/cloud-credentials',
          {
            method: 'POST',
            token: runnerMinted.token,
            body: { action: 'list-records', spaceId: regularSpaceId },
          },
        );
        expect(runnerCredsCrossSpace.status).toBe(403);
        expect(runnerCredsCrossSpace.json.error.code).toBe('RBAC_SPACE_ACCESS_DENIED');
      },
    );
  });

  it('binds admin privileges to session provenance after external OAuth linking and enforces OIDC email/verified pairing', async () => {
    const { publicKey, privateKey } = await generateKeyPair('RS256');
    const publicJwk = await exportJWK(publicKey);
    publicJwk.kid = 'adm-oidc-k1';
    publicJwk.use = 'sig';
    publicJwk.alg = 'RS256';

    let nextOidc: {
      sub: string;
      omitInfoSub?: boolean;
      rawInfoBody?: string;
      idEmail: string | undefined;
      idVerified: unknown;
      infoEmail: string | undefined;
      infoVerified: unknown;
      wisleAuthMethod?: string;
      wisleAdminVerifiedEmail?: string;
    } = {
      sub: 'oidc_linked_sub',
      idEmail: 'linked_admin@example.com',
      idVerified: true,
      infoEmail: 'linked_admin@example.com',
      infoVerified: true,
    };
    let lastNonce = 'missing';

    const makeJson = (body: unknown) =>
      new Response(JSON.stringify(body), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      });

    const mockFetch: typeof fetch = async (input) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      if (url === 'https://oidc-adm.example.com/.well-known/openid-configuration') {
        return makeJson({
          issuer: 'https://oidc-adm.example.com',
          authorization_endpoint: 'https://oidc-adm.example.com/authorize',
          token_endpoint: 'https://oidc-adm.example.com/token',
          userinfo_endpoint: 'https://oidc-adm.example.com/userinfo',
          jwks_uri: 'https://oidc-adm.example.com/.well-known/jwks.json',
        });
      }
      if (url === 'https://oidc-adm.example.com/.well-known/jwks.json') {
        return makeJson({ keys: [publicJwk] });
      }
      if (url === 'https://oidc-adm.example.com/token') {
        const idToken = await new SignJWT({
          nonce: lastNonce,
          ...(nextOidc.idEmail !== undefined ? { email: nextOidc.idEmail } : {}),
          ...(nextOidc.idVerified !== undefined ? { email_verified: nextOidc.idVerified } : {}),
          ...(nextOidc.wisleAuthMethod !== undefined
            ? { wisle_auth_method: nextOidc.wisleAuthMethod }
            : {}),
          ...(nextOidc.wisleAdminVerifiedEmail !== undefined
            ? { wisle_admin_verified_email: nextOidc.wisleAdminVerifiedEmail }
            : {}),
        })
          .setProtectedHeader({ alg: 'RS256', kid: 'adm-oidc-k1' })
          .setIssuer('https://oidc-adm.example.com')
          .setAudience('oidc_adm_cid')
          .setSubject(nextOidc.sub)
          .setIssuedAt()
          .setExpirationTime('10m')
          .sign(privateKey);
        return makeJson({ access_token: 'adm_oidc_at', token_type: 'Bearer', id_token: idToken });
      }
      if (url === 'https://oidc-adm.example.com/userinfo') {
        if (nextOidc.rawInfoBody !== undefined) {
          return new Response(nextOidc.rawInfoBody, {
            status: 200,
            headers: { 'content-type': 'application/json' },
          });
        }
        return makeJson({
          ...(nextOidc.omitInfoSub ? {} : { sub: nextOidc.sub }),
          ...(nextOidc.infoEmail !== undefined ? { email: nextOidc.infoEmail } : {}),
          ...(nextOidc.infoVerified !== undefined ? { email_verified: nextOidc.infoVerified } : {}),
          ...(nextOidc.wisleAuthMethod !== undefined
            ? { wisle_auth_method: nextOidc.wisleAuthMethod }
            : {}),
          ...(nextOidc.wisleAdminVerifiedEmail !== undefined
            ? { wisle_admin_verified_email: nextOidc.wisleAdminVerifiedEmail }
            : {}),
        });
      }
      throw new Error(`Unexpected OIDC URL: ${url}`);
    };

    await withTempCloudServer(
      {
        externalOAuthFetch: mockFetch,
        config: {
          serverMode: 'official',
          authMethods: ['password', 'pkce'],
          adminEmails: [],
          adminExternalSubjects: ['corp-oidc:oidc_linked_sub'],
          externalOAuthProviders: [
            {
              id: 'corp-oidc',
              name: 'Corp OIDC',
              kind: 'oidc',
              clientId: 'oidc_adm_cid',
              issuer: 'https://oidc-adm.example.com',
            },
          ],
        },
      },
      async ({ server }) => {
        // 1. Existing password account created before external link
        const pwdReg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
          method: 'POST',
          body: {
            username: 'legacy_pwd_user',
            email: 'linked_admin@example.com',
            password: 'StrongPassword123!',
          },
        });
        expect(pwdReg.status).toBe(201);
        const userId = pwdReg.json.data.user.id as string;
        const oldPwdJwt = pwdReg.json.data.accessToken as string;
        const oldPwdRefresh = pwdReg.json.data.refreshToken as string;

        // Add email to adminEmails dynamically (simulates later config / subject link)
        server.ctx.config.adminEmails.push('linked_admin@example.com', 'id_only@example.com');

        // Even after adding email to allowlist, unverified password session MUST NOT have admin access
        expect((await apiJson(server.baseUrl, '/api/v1/auth/me', { token: oldPwdJwt })).json.data.isAdmin).toBe(
          false,
        );
        expect((await apiJson(server.baseUrl, '/api/v1/admin/session', { token: oldPwdJwt })).status).toBe(403);

        // 2. Link verified OIDC identity to existing password account via real external callback
        const start1 = await apiJson(server.baseUrl, '/api/v1/auth/external/corp-oidc/start');
        lastNonce = start1.json.data.nonce as string;
        const cb1 = await apiJson(
          server.baseUrl,
          `/api/v1/auth/external/corp-oidc/callback?state=${encodeURIComponent(start1.json.data.state)}&code=c1&format=json`,
        );
        expect(cb1.status).toBe(200);
        expect(cb1.json.data.user.id).toBe(userId);
        expect(cb1.json.data.linked).toBe(true);
        const oidcJwt = cb1.json.data.accessToken as string;

        // Verified OIDC session IS admin
        expect((await apiJson(server.baseUrl, '/api/v1/auth/me', { token: oidcJwt })).json.data.isAdmin).toBe(true);
        expect((await apiJson(server.baseUrl, '/api/v1/admin/session', { token: oidcJwt })).status).toBe(200);

        // Pre-link password session, post-link password login, refreshed password token, and password-issued PKCE
        // MUST ALL REMAIN non-admin (cannot inherit linked external identity privilege)!
        expect((await apiJson(server.baseUrl, '/api/v1/auth/me', { token: oldPwdJwt })).json.data.isAdmin).toBe(
          false,
        );
        expect((await apiJson(server.baseUrl, '/api/v1/admin/session', { token: oldPwdJwt })).status).toBe(403);

        const newPwdLogin = await apiJson(server.baseUrl, '/api/v1/auth/login', {
          method: 'POST',
          body: { usernameOrEmail: 'linked_admin@example.com', password: 'StrongPassword123!' },
        });
        expect(newPwdLogin.status).toBe(200);
        const newPwdJwt = newPwdLogin.json.data.accessToken as string;
        expect((await apiJson(server.baseUrl, '/api/v1/auth/me', { token: newPwdJwt })).json.data.isAdmin).toBe(
          false,
        );
        expect((await apiJson(server.baseUrl, '/api/v1/admin/session', { token: newPwdJwt })).status).toBe(403);

        const refreshedPwd = await apiJson(server.baseUrl, '/api/v1/auth/oauth/token', {
          method: 'POST',
          body: { grantType: 'refresh_token', refreshToken: oldPwdRefresh },
        });
        expect(refreshedPwd.status).toBe(200);
        expect(
          (await apiJson(server.baseUrl, '/api/v1/admin/session', { token: refreshedPwd.json.data.accessToken }))
            .status,
        ).toBe(403);

        const verifier = 'v_pwd_pkce_verifier_should_preserve_password_provenance_0123456789';
        const challenge = computePkceS256Challenge(verifier);
        const pkceAuth = await apiJson(server.baseUrl, '/api/v1/auth/oauth/authorize', {
          method: 'POST',
          token: newPwdJwt,
          body: {
            clientId: 'cli-test',
            redirectUri: 'wisle://auth/callback',
            codeChallenge: challenge,
            codeChallengeMethod: 'S256',
            state: 'st_pwd_pkce',
          },
        });
        expect(pkceAuth.status).toBe(200);
        const pkceTok = await apiJson(server.baseUrl, '/api/v1/auth/oauth/token', {
          method: 'POST',
          body: {
            grantType: 'authorization_code',
            code: pkceAuth.json.data.code,
            redirectUri: 'wisle://auth/callback',
            clientId: 'cli-test',
            codeVerifier: verifier,
          },
        });
        expect(pkceTok.status).toBe(200);
        expect(
          (await apiJson(server.baseUrl, '/api/v1/admin/session', { token: pkceTok.json.data.accessToken }))
            .status,
        ).toBe(403);

        // 3. OIDC email / email_verified mismatch must NOT allow mismatched userinfo verification to endorse id_token email
        const startMismatch1 = await apiJson(server.baseUrl, '/api/v1/auth/external/corp-oidc/start');
        lastNonce = startMismatch1.json.data.nonce as string;
        nextOidc = {
          sub: 'oidc_mismatch_1',
          idEmail: 'id_only@example.com',
          idVerified: undefined,
          infoEmail: 'other_verified@example.com',
          infoVerified: true,
        };
        const cbMismatch1 = await apiJson(
          server.baseUrl,
          `/api/v1/auth/external/corp-oidc/callback?state=${encodeURIComponent(startMismatch1.json.data.state)}&code=m1&format=json`,
        );
        expect(cbMismatch1.status).toBe(403);
        expect(cbMismatch1.json.error.code).toBe('AUTH_FORBIDDEN');

        const startMismatch2 = await apiJson(server.baseUrl, '/api/v1/auth/external/corp-oidc/start');
        lastNonce = startMismatch2.json.data.nonce as string;
        nextOidc = {
          sub: 'oidc_mismatch_2',
          idEmail: 'id_only@example.com',
          idVerified: undefined,
          infoEmail: undefined,
          infoVerified: true,
        };
        const cbMismatch2 = await apiJson(
          server.baseUrl,
          `/api/v1/auth/external/corp-oidc/callback?state=${encodeURIComponent(startMismatch2.json.data.state)}&code=m2&format=json`,
        );
        expect(cbMismatch2.status).toBe(403);
        expect(cbMismatch2.json.error.code).toBe('AUTH_FORBIDDEN');

        // 4. P1-2: OIDC userinfo missing sub MUST reject 401 before constructing any email proof
        const startMissingSub = await apiJson(server.baseUrl, '/api/v1/auth/external/corp-oidc/start');
        lastNonce = startMissingSub.json.data.nonce as string;
        nextOidc = {
          sub: 'oidc_missing_userinfo_sub',
          omitInfoSub: true,
          idEmail: 'id_only@example.com',
          idVerified: undefined,
          infoEmail: 'id_only@example.com',
          infoVerified: true,
        };
        const cbMissingSub = await apiJson(
          server.baseUrl,
          `/api/v1/auth/external/corp-oidc/callback?state=${encodeURIComponent(startMissingSub.json.data.state)}&code=m_nosub&format=json`,
        );
        expect(cbMissingSub.status).toBe(401);
        expect(cbMissingSub.json.error.code).toBe('AUTH_INVALID_CREDENTIALS');

        // 5. P1-2: Ordinary email_verified=true with wisle_auth_method='password' MUST allow user login without granting admin allowlist access
        const startWislePwd = await apiJson(server.baseUrl, '/api/v1/auth/external/corp-oidc/start');
        lastNonce = startWislePwd.json.data.nonce as string;
        nextOidc = {
          sub: 'oidc_wisle_pwd_hist',
          idEmail: 'id_only@example.com',
          idVerified: true,
          infoEmail: 'id_only@example.com',
          infoVerified: true,
          wisleAuthMethod: 'password',
        };
        const cbWislePwd = await apiJson(
          server.baseUrl,
          `/api/v1/auth/external/corp-oidc/callback?state=${encodeURIComponent(startWislePwd.json.data.state)}&code=w_pwd&format=json`,
        );
        expect(cbWislePwd.status).toBe(200);
        const wislePwdJwt = cbWislePwd.json.data.accessToken as string;
        expect((await apiJson(server.baseUrl, '/api/v1/auth/me', { token: wislePwdJwt })).json.data.isAdmin).toBe(
          false,
        );
        expect((await apiJson(server.baseUrl, '/api/v1/admin/session', { token: wislePwdJwt })).status).toBe(403);

        // 6. P2-1: OIDC 200 UserInfo JSON `null` or malformed JSON MUST fail closed 401 even when id_token is valid
        const startNullInfo = await apiJson(server.baseUrl, '/api/v1/auth/external/corp-oidc/start');
        lastNonce = startNullInfo.json.data.nonce as string;
        nextOidc = {
          sub: 'oidc_null_userinfo',
          rawInfoBody: 'null',
          idEmail: 'id_only@example.com',
          idVerified: true,
          infoEmail: undefined,
          infoVerified: undefined,
        };
        const cbNullInfo = await apiJson(
          server.baseUrl,
          `/api/v1/auth/external/corp-oidc/callback?state=${encodeURIComponent(startNullInfo.json.data.state)}&code=m_null&format=json`,
        );
        expect(cbNullInfo.status).toBe(401);
        expect(cbNullInfo.json.error.code).toBe('AUTH_INVALID_CREDENTIALS');

        const startBadJsonInfo = await apiJson(server.baseUrl, '/api/v1/auth/external/corp-oidc/start');
        lastNonce = startBadJsonInfo.json.data.nonce as string;
        nextOidc = {
          sub: 'oidc_bad_json_userinfo',
          rawInfoBody: '{not-valid-json',
          idEmail: 'id_only@example.com',
          idVerified: true,
          infoEmail: undefined,
          infoVerified: undefined,
        };
        const cbBadJsonInfo = await apiJson(
          server.baseUrl,
          `/api/v1/auth/external/corp-oidc/callback?state=${encodeURIComponent(startBadJsonInfo.json.data.state)}&code=m_badjson&format=json`,
        );
        expect(cbBadJsonInfo.status).toBe(401);
        expect(cbBadJsonInfo.json.error.code).toBe('AUTH_INVALID_CREDENTIALS');
      },
    );
  });

  it('handles codes, grants, read-only views, required idempotency, atomic & append-only audit logs, and FK cascade safety', async () => {
    await withTempCloudServer(
      {
        config: {
          serverMode: 'official',
          authMethods: ['password', 'pkce'],
          subscriptionEnforce: true,
        },
      },
      async ({ server }) => {
        const adminReg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
          method: 'POST',
          body: { username: 'admin_main', email: 'admin@example.com', password: 'password123' },
        });
        const adminJwt = adminReg.json.data.accessToken as string;
        const adminId = adminReg.json.data.user.id as string;
        server.ctx.config.adminUserIds.push(adminId);

        const custReg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
          method: 'POST',
          body: { username: 'alice_cust', email: 'alice@example.com', password: 'password123' },
        });
        const custId = custReg.json.data.user.id as string;
        const custSpaceId = custReg.json.data.defaultSpace.id as string;

        if (server.ctx.dbHandle.dialect !== 'sqlite') throw new Error('Expected sqlite');
        const sqlite = server.ctx.dbHandle.rawSqlite;

        // Direct SQLite insert of uninitialized user (no subscriptions / billing_accounts rows)
        // and user with stale expired paid subscription -> admin GET /users & /users/:id must NOT write DB rows
        const rawTs = Date.now();
        const uninitUserId = 'usr_direct_uninit';
        const uninitSpaceId = 'spc_direct_uninit';
        const expiredUserId = 'usr_direct_expired';
        const expiredSpaceId = 'spc_direct_expired';
        sqlite
          .prepare(
            `INSERT INTO users (id, username, email, display_name, auth_provider, created_at_ms, updated_at_ms)
             VALUES (?, 'direct_uninit', 'direct-uninit@example.com', 'Direct Uninit', 'password', ?, ?)`,
          )
          .run(uninitUserId, rawTs, rawTs);
        sqlite
          .prepare(
            `INSERT INTO spaces (id, name, kind, owner_user_id, created_at_ms, updated_at_ms)
             VALUES (?, 'Uninit Personal', 'personal', ?, ?, ?)`,
          )
          .run(uninitSpaceId, uninitUserId, rawTs, rawTs);
        sqlite
          .prepare(
            `INSERT INTO space_members (id, space_id, user_id, role, created_at_ms)
             VALUES ('spm_direct_uninit', ?, ?, 'owner', ?)`,
          )
          .run(uninitSpaceId, uninitUserId, rawTs);

        sqlite
          .prepare(
            `INSERT INTO users (id, username, email, display_name, auth_provider, created_at_ms, updated_at_ms)
             VALUES (?, 'direct_expired', 'direct-expired@example.com', 'Direct Expired', 'password', ?, ?)`,
          )
          .run(expiredUserId, rawTs, rawTs);
        sqlite
          .prepare(
            `INSERT INTO spaces (id, name, kind, owner_user_id, created_at_ms, updated_at_ms)
             VALUES (?, 'Expired Personal', 'personal', ?, ?, ?)`,
          )
          .run(expiredSpaceId, expiredUserId, rawTs, rawTs);
        sqlite
          .prepare(
            `INSERT INTO space_members (id, space_id, user_id, role, created_at_ms)
             VALUES ('spm_direct_expired', ?, ?, 'owner', ?)`,
          )
          .run(expiredSpaceId, expiredUserId, rawTs);
        sqlite
          .prepare(
            `INSERT INTO subscriptions (id, owner_user_id, plan_id, status, billing_cycle, source, included_compute_minutes, used_compute_minutes, current_period_start_ms, current_period_end_ms, created_at_ms, updated_at_ms)
             VALUES ('sub_direct_expired', ?, 'pro', 'active', 'monthly', 'redeem_code', 18000, 120, ?, ?, ?, ?)`,
          )
          .run(expiredUserId, rawTs - 40 * 86_400_000, rawTs - 86_400_000, rawTs - 40 * 86_400_000, rawTs);

        const subCountBefore = (sqlite.prepare('SELECT COUNT(*) AS cnt FROM subscriptions').get() as { cnt: number })
          .cnt;
        const accCountBefore = (
          sqlite.prepare('SELECT COUNT(*) AS cnt FROM billing_accounts').get() as { cnt: number }
        ).cnt;
        const periodCountBefore = (
          sqlite.prepare('SELECT COUNT(*) AS cnt FROM subscription_periods').get() as { cnt: number }
        ).cnt;

        const listUsersRes = await apiJson(server.baseUrl, '/api/v1/admin/users?q=alice', { token: adminJwt });
        expect(listUsersRes.status).toBe(200);
        expect(listUsersRes.json.data.items).toHaveLength(1);
        expect(listUsersRes.json.data.items[0].id).toBe(custId);
        expect(listUsersRes.json.data.items[0].planId).toBe('free');
        expect(listUsersRes.json.data.items[0].balanceCents).toBe(0);

        const uninitDetail = await apiJson(server.baseUrl, `/api/v1/admin/users/${uninitUserId}`, {
          token: adminJwt,
        });
        expect(uninitDetail.status).toBe(200);
        expect(uninitDetail.json.data.subscription.planId).toBe('free');
        expect(uninitDetail.json.data.spaces[0].sandboxConfigAllowed).toBe(false);

        const expiredDetail = await apiJson(server.baseUrl, `/api/v1/admin/users/${expiredUserId}`, {
          token: adminJwt,
        });
        expect(expiredDetail.status).toBe(200);
        expect(expiredDetail.json.data.subscription.planId).toBe('free');
        expect(expiredDetail.json.data.spaces[0].sandboxConfigAllowed).toBe(false);

        const userDetailRes = await apiJson(server.baseUrl, `/api/v1/admin/users/${custId}`, {
          token: adminJwt,
        });
        expect(userDetailRes.status).toBe(200);
        expect(userDetailRes.json.data.user.email).toBe('alice@example.com');
        expect(userDetailRes.json.data.subscription.planId).toBe('free');
        expect(userDetailRes.json.data.wallet.balanceCents).toBe(0);

        const subCountAfter = (sqlite.prepare('SELECT COUNT(*) AS cnt FROM subscriptions').get() as { cnt: number })
          .cnt;
        const accCountAfter = (sqlite.prepare('SELECT COUNT(*) AS cnt FROM billing_accounts').get() as { cnt: number })
          .cnt;
        const periodCountAfter = (
          sqlite.prepare('SELECT COUNT(*) AS cnt FROM subscription_periods').get() as { cnt: number }
        ).cnt;
        expect(subCountAfter).toBe(subCountBefore);
        expect(accCountAfter).toBe(accCountBefore);
        expect(periodCountAfter).toBe(periodCountBefore);

        const rawExpiredRow = sqlite
          .prepare('SELECT plan_id, status FROM subscriptions WHERE owner_user_id = ?')
          .get(expiredUserId) as { plan_id: string; status: string };
        expect(rawExpiredRow.plan_id).toBe('pro');
        expect(rawExpiredRow.status).toBe('active');

        // Create batch redemption codes (one-time plaintext, masked GET, status + q filter, disable)
        const createCodes = await apiJson(server.baseUrl, '/api/v1/admin/codes', {
          method: 'POST',
          token: adminJwt,
          body: { planId: 'pro', count: 2, durationDays: 30, note: 'batch-1' },
        });
        expect(createCodes.status).toBe(201);
        expect(createCodes.json.data.items).toHaveLength(2);
        const firstCode = createCodes.json.data.items[0];
        const secondCode = createCodes.json.data.items[1];
        expect(firstCode.code).toMatch(/^WSL-PRO-/);

        const listCodesActive = await apiJson(server.baseUrl, '/api/v1/admin/codes?status=active', {
          token: adminJwt,
        });
        expect(listCodesActive.status).toBe(200);
        expect(listCodesActive.json.data.items).toHaveLength(2);
        for (const item of listCodesActive.json.data.items) {
          expect(item.code).toBeUndefined();
          expect(item.codeHint).toBeTruthy();
        }

        const searchCode = await apiJson(
          server.baseUrl,
          `/api/v1/admin/codes?q=${encodeURIComponent(firstCode.codeHint)}`,
          { token: adminJwt },
        );
        expect(searchCode.json.data.items.map((x: any) => x.codeHash)).toEqual([firstCode.codeHash]);

        const disableRes = await apiJson(
          server.baseUrl,
          `/api/v1/admin/codes/${firstCode.codeHash}/disable`,
          { method: 'POST', token: adminJwt },
        );
        expect(disableRes.status).toBe(200);
        expect(disableRes.json.data.item.disabled).toBe(true);

        const listDisabled = await apiJson(server.baseUrl, '/api/v1/admin/codes?status=disabled', {
          token: adminJwt,
        });
        expect(listDisabled.json.data.items.map((x: any) => x.codeHash)).toEqual([firstCode.codeHash]);

        const billingFilteredCodes = await apiJson(
          server.baseUrl,
          `/api/v1/billing/admin/codes?status=disabled&q=${encodeURIComponent(firstCode.codeHint)}`,
          { token: adminJwt },
        );
        expect(billingFilteredCodes.status).toBe(200);
        expect(billingFilteredCodes.json.data.items.map((x: any) => x.codeHash)).toEqual([firstCode.codeHash]);

        const listRemainingActive = await apiJson(server.baseUrl, '/api/v1/admin/codes?status=active', {
          token: adminJwt,
        });
        expect(listRemainingActive.json.data.items.map((x: any) => x.codeHash)).toEqual([secondCode.codeHash]);

        // Manual subscription grant
        const grantRes = await apiJson(server.baseUrl, '/api/v1/admin/grants', {
          method: 'POST',
          token: adminJwt,
          body: { userId: custId, planId: 'max', durationDays: 30, note: 'vip-grant' },
        });
        expect(grantRes.status).toBe(200);
        expect(grantRes.json.data.subscription.planId).toBe('max');

        // Missing idempotencyKey must fail closed (400 VALIDATION_ERROR)
        const missingTopupKey = await apiJson(server.baseUrl, `/api/v1/admin/users/${custId}/wallet/topup`, {
          method: 'POST',
          token: adminJwt,
          body: { amountCents: 100 },
        });
        expect(missingTopupKey.status).toBe(400);
        expect(missingTopupKey.json.error.code).toBe('VALIDATION_ERROR');

        const missingUsageKey = await apiJson(server.baseUrl, `/api/v1/admin/users/${custId}/wallet/usage`, {
          method: 'POST',
          token: adminJwt,
          body: { spaceId: custSpaceId, kind: 'custom', costCents: 100 },
        });
        expect(missingUsageKey.status).toBe(400);
        expect(missingUsageKey.json.error.code).toBe('VALIDATION_ERROR');

        // Wallet topup (body idempotencyKey), usage (Idempotency-Key header), quota/freeze using admin_user JWT
        const topupRes = await apiJson(server.baseUrl, `/api/v1/admin/users/${custId}/wallet/topup`, {
          method: 'POST',
          token: adminJwt,
          body: { amountCents: 2500, idempotencyKey: 'adm_top_test_1', description: 'Manual refund credit' },
        });
        expect(topupRes.status).toBe(200);
        expect(topupRes.json.data.balanceCents).toBe(2500);

        const usageRes = await apiJson(server.baseUrl, `/api/v1/admin/users/${custId}/wallet/usage`, {
          method: 'POST',
          token: adminJwt,
          headers: { 'idempotency-key': 'adm_usg_test_1' },
          body: { spaceId: custSpaceId, kind: 'custom', costCents: 300, description: 'Custom adjust charge' },
        });
        expect(usageRes.status).toBe(200);
        expect(usageRes.json.data.balanceCents).toBe(2200);

        // Same-transaction atomicity: aborting admin_audit_logs insert rolls back topup, code creation, and site update
        const preSite = await apiJson(server.baseUrl, '/api/v1/site/config');
        const rollbackSiteCfg = structuredClone(preSite.json.data.config);
        rollbackSiteCfg.downloads.windows.version = '9.9.9';
        sqlite.exec(`
          CREATE TRIGGER test_fail_audit_insert
          BEFORE INSERT ON admin_audit_logs
          BEGIN
            SELECT RAISE(ABORT, 'simulated audit insert failure');
          END;
        `);
        try {
          const failedTopup = await apiJson(server.baseUrl, `/api/v1/admin/users/${custId}/wallet/topup`, {
            method: 'POST',
            token: adminJwt,
            body: { amountCents: 9999, idempotencyKey: 'adm_top_rollback_1' },
          });
          expect(failedTopup.status).toBe(500);

          const failedCodes = await apiJson(server.baseUrl, '/api/v1/admin/codes', {
            method: 'POST',
            token: adminJwt,
            body: { planId: 'pro', count: 1, note: 'should-rollback' },
          });
          expect(failedCodes.status).toBe(500);

          const failedSite = await apiJson(server.baseUrl, '/api/v1/admin/site-config', {
            method: 'PUT',
            token: adminJwt,
            body: { expectedVersion: 0, config: rollbackSiteCfg },
          });
          expect(failedSite.status).toBe(500);
        } finally {
          sqlite.exec('DROP TRIGGER IF EXISTS test_fail_audit_insert');
        }
        const detailAfterRollback = await apiJson(server.baseUrl, `/api/v1/admin/users/${custId}`, {
          token: adminJwt,
        });
        expect(detailAfterRollback.json.data.wallet.balanceCents).toBe(2200);
        const rolledBackCodes = sqlite
          .prepare("SELECT COUNT(*) AS cnt FROM redemption_codes WHERE note = 'should-rollback'")
          .get() as { cnt: number };
        expect(rolledBackCodes.cnt).toBe(0);
        const siteAfterRollback = await apiJson(server.baseUrl, '/api/v1/site/config');
        expect(siteAfterRollback.json.data.version).toBe(0);

        // Append-only triggers block UPDATE tampering, manual NULLing while user exists, DELETE, and conflict REPLACE
        expect(sqlite.pragma('recursive_triggers', { simple: true })).toBe(1);
        expect(() =>
          sqlite.prepare("UPDATE admin_audit_logs SET summary = 'tampered'").run(),
        ).toThrow(/admin_audit_logs is append-only/);
        expect(() =>
          sqlite.prepare('UPDATE admin_audit_logs SET actor_user_id = NULL WHERE actor_user_id = ?').run(adminId),
        ).toThrow(/admin_audit_logs is append-only/);
        expect(() => sqlite.prepare('DELETE FROM admin_audit_logs').run()).toThrow(
          /admin_audit_logs is append-only/,
        );

        const existingAuditRow = sqlite
          .prepare('SELECT id, created_at_ms FROM admin_audit_logs ORDER BY created_at_ms DESC LIMIT 1')
          .get() as { id: string; created_at_ms: number };
        expect(() =>
          sqlite
            .prepare(
              `INSERT OR REPLACE INTO admin_audit_logs (id, actor_type, actor_user_id, actor_label, action, target_type, target_id, summary, payload_json, request_id, created_at_ms)
               VALUES (?, 'admin_token', NULL, 'evil', 'tamper', 'wal', 'x', 'evil', '{}', 'r1', ?)`,
            )
            .run(existingAuditRow.id, existingAuditRow.created_at_ms),
        ).toThrow(/admin_audit_logs is append-only/);
        expect(() =>
          sqlite
            .prepare(
              `INSERT INTO admin_audit_logs (id, actor_type, actor_user_id, actor_label, action, target_type, target_id, summary, payload_json, request_id, created_at_ms)
               VALUES (?, 'admin_token', NULL, 'evil', 'tamper', 'wal', 'x', 'evil', '{}', 'r1', ?)
               ON CONFLICT(id) DO UPDATE SET summary = 'tampered'`,
            )
            .run(existingAuditRow.id, existingAuditRow.created_at_ms),
        ).toThrow(/admin_audit_logs is append-only/);
        try {
          sqlite.pragma('recursive_triggers = OFF');
          expect(() =>
            sqlite
              .prepare(
                `INSERT OR REPLACE INTO admin_audit_logs (id, actor_type, actor_user_id, actor_label, action, target_type, target_id, summary, payload_json, request_id, created_at_ms)
                 VALUES (?, 'admin_token', NULL, 'evil', 'tamper', 'wal', 'x', 'evil', '{}', 'r1', ?)`,
              )
              .run(existingAuditRow.id, existingAuditRow.created_at_ms),
          ).toThrow(/admin_audit_logs is append-only/);
        } finally {
          sqlite.pragma('recursive_triggers = ON');
        }

        const quotaRes = await apiJson(server.baseUrl, `/api/v1/admin/users/${custId}/wallet/quota`, {
          method: 'POST',
          token: adminJwt,
          body: { quotaLimitCents: 5000, status: 'suspended', reason: 'risk review' },
        });
        expect(quotaRes.status).toBe(200);
        expect(quotaRes.json.data.account.status).toBe('suspended');
        expect(quotaRes.json.data.account.quotaLimitCents).toBe(5000);

        // Verify billing_ledger and usage_records record admin_user while keeping actorUserId === ownerUserId
        const ledgerRes = await apiJson(
          server.baseUrl,
          `/api/v1/admin/ledger?ownerUserId=${custId}&actorType=admin_user`,
          { token: adminJwt },
        );
        expect(ledgerRes.status).toBe(200);
        const entries = ledgerRes.json.data.items as Array<any>;
        expect(entries.length).toBeGreaterThanOrEqual(4); // grant adjustment + topup + usage + quota adjustment
        for (const e of entries) {
          expect(e.actorType).toBe('admin_user');
          expect(e.actorUserId).toBe(custId);
          expect(e.metadata.adminUserId).toBe(adminId);
        }
        const quotaEntry = entries.find(
          (e) => e.kind === 'adjustment' && typeof e.idempotencyKey === 'string' && e.idempotencyKey.startsWith('quota:'),
        );
        expect(quotaEntry).toBeDefined();
        expect(quotaEntry.amountCents).toBe(0);

        const usageList = await apiJson(
          server.baseUrl,
          `/api/v1/admin/usage?ownerUserId=${custId}&actorType=admin_user`,
          { token: adminJwt },
        );
        expect(usageList.status).toBe(200);
        expect(usageList.json.data.items).toHaveLength(1);
        expect(usageList.json.data.items[0].actorUserId).toBe(custId);
        expect(usageList.json.data.items[0].costCents).toBe(300);

        // Audit logs recorded cleanly without plaintext codes
        const auditRes = await apiJson(server.baseUrl, '/api/v1/admin/audit-logs', { token: adminJwt });
        expect(auditRes.status).toBe(200);
        const auditItems = auditRes.json.data.items as Array<any>;
        expect(auditItems.map((x) => x.action)).toEqual(
          expect.arrayContaining([
            'redemption_codes.create',
            'redemption_codes.disable',
            'subscription.grant',
            'wallet.topup',
            'wallet.usage',
            'wallet.quota',
          ]),
        );

        // Deleting admin user must NEVER cascade customer billing_ledger or usage_records,
        // and must preserve audit logs with actor_user_id = NULL.
        const custLedgerCountBeforeDelete = (
          sqlite
            .prepare('SELECT COUNT(*) AS cnt FROM billing_ledger WHERE owner_user_id = ?')
            .get(custId) as { cnt: number }
        ).cnt;
        const custUsageCountBeforeDelete = (
          sqlite
            .prepare('SELECT COUNT(*) AS cnt FROM usage_records WHERE owner_user_id = ?')
            .get(custId) as { cnt: number }
        ).cnt;

        sqlite.prepare('DELETE FROM users WHERE id = ?').run(adminId);

        const custLedgerCountAfterDelete = (
          sqlite
            .prepare('SELECT COUNT(*) AS cnt FROM billing_ledger WHERE owner_user_id = ?')
            .get(custId) as { cnt: number }
        ).cnt;
        const custUsageCountAfterDelete = (
          sqlite
            .prepare('SELECT COUNT(*) AS cnt FROM usage_records WHERE owner_user_id = ?')
            .get(custId) as { cnt: number }
        ).cnt;
        expect(custLedgerCountAfterDelete).toBe(custLedgerCountBeforeDelete);
        expect(custUsageCountAfterDelete).toBe(custUsageCountBeforeDelete);

        const orphanAudits = sqlite
          .prepare('SELECT actor_user_id, actor_label FROM admin_audit_logs')
          .all() as Array<{ actor_user_id: string | null; actor_label: string }>;
        expect(orphanAudits.length).toBeGreaterThanOrEqual(6);
        for (const a of orphanAudits) {
          expect(a.actor_user_id).toBeNull();
          expect(a.actor_label).toBe('admin@example.com');
        }
      },
    );
  });

  it('evicts running & stale sandboxes safely with tail settlement, per-gen idempotency, device revoke, and WAL replay', async () => {
    const {
      executor,
      failingStopContainers,
      stopNoOpContainers,
      unknownInspectContainers,
      inspectCounts,
      containers,
    } = createFakeDockerExecutor();
    const fakeUpstream = createHttpServer((_req, res) => {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ ok: true }));
    });
    const fakeWss = new WebSocketServer({ server: fakeUpstream });
    await new Promise<void>((resolve) => fakeUpstream.listen(0, '127.0.0.1', resolve));
    const upstreamPort = (fakeUpstream.address() as AddressInfo).port;
    const evictedEvents: Array<{ spaceId: string; reason: string; errorCode?: string }> = [];
    let fakeNow = 1_700_300_000_000;

    try {
      await withTempCloudServer(
        {
          now: () => fakeNow,
          config: {
            serverMode: 'official',
            authMethods: ['password', 'pkce'],
            subscriptionEnforce: true,
            runnerIdleTimeoutMs: 0,
            sandboxWatchIntervalMs: 0,
            sandboxBillingTickMs: 0,
          },
          dockerDriverOptions: {
            watchIntervalMs: 0,
            billingTickMs: 0,
            now: () => fakeNow,
            portAllocator: async () => upstreamPort,
            executor,
            onContainerEvicted: (ev) => {
              evictedEvents.push(ev);
            },
          },
        },
        async ({ server }) => {
          const opsReg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
            method: 'POST',
            body: { username: 'opsadmin', email: 'ops@example.com', password: 'password123' },
          });
          const adminJwt = opsReg.json.data.accessToken as string;
          server.ctx.config.adminUserIds.push(opsReg.json.data.user.id as string);

          const userReg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
            method: 'POST',
            body: { username: 'runner_user', email: 'runner@example.com', password: 'password123' },
          });
          const userJwt = userReg.json.data.accessToken as string;
          const userId = userReg.json.data.user.id as string;
          const spaceId = userReg.json.data.defaultSpace.id as string;

          // Second space for stale DB row convergence & stop-failure/tail-settlement verification
          const sp2 = await apiJson(server.baseUrl, '/api/v1/spaces', {
            method: 'POST',
            token: userJwt,
            body: { name: 'Stale Space', maxMembers: 5 },
          });
          const staleSpaceId = sp2.json.data.id as string;

          // Grant Pro and start live sandbox for space 1
          await apiJson(server.baseUrl, '/api/v1/admin/grants', {
            method: 'POST',
            token: adminJwt,
            body: { userId, planId: 'pro', durationDays: 30 },
          });
          const startRes = await apiJson(server.baseUrl, `/api/v1/spaces/${spaceId}/runtime/start`, {
            method: 'POST',
            token: userJwt,
          });
          expect(startRes.status).toBe(200);

          const spaceWs = new WebSocket(`${server.wsBaseUrl}/spaces/${spaceId}/api/remote.mux`, [
            'wisle.v1',
            `bearer.${userJwt}`,
          ]);
          await waitForWsOpen(spaceWs);
          const spaceWsClosed = waitForWsClose(spaceWs);

          // Evict running sandbox: verify single eviction emit & WS close 4503
          fakeNow += 60_000;
          const evictRes = await apiJson(server.baseUrl, `/api/v1/admin/sandboxes/${spaceId}/evict`, {
            method: 'POST',
            token: adminJwt,
            body: { reason: 'Admin maintenance window' },
          });
          expect(evictRes.status).toBe(200);
          expect(evictRes.json.data.stopped).toBe(true);
          expect(evictRes.json.data.evictedStreams).toBe(true);
          expect(evictRes.json.data.previousState).toBe('running');
          expect(evictRes.json.data.descriptor.state).toBe('sleeping');
          expect(evictedEvents).toHaveLength(1);
          expect(evictedEvents[0]!.spaceId).toBe(spaceId);
          expect((await spaceWsClosed).code).toBe(4503);

          // Repeating evict while ALREADY sleeping in the same run generation MUST NOT re-emit eviction
          const evictSleepingAgain = await apiJson(
            server.baseUrl,
            `/api/v1/admin/sandboxes/${spaceId}/evict`,
            {
              method: 'POST',
              token: adminJwt,
              body: { reason: 'Duplicate click while sleeping' },
            },
          );
          expect(evictSleepingAgain.status).toBe(200);
          expect(evictSleepingAgain.json.data.stopped).toBe(true);
          expect(evictSleepingAgain.json.data.evictedStreams).toBe(false);
          expect(evictedEvents).toHaveLength(1);

          // Re-wake into next run generation, then evict again -> emits once for new generation
          const wakeRes = await apiJson(server.baseUrl, `/api/v1/spaces/${spaceId}/runtime/wake`, {
            method: 'POST',
            token: userJwt,
          });
          expect(wakeRes.status).toBe(200);
          fakeNow += 60_000;
          const evictAgain = await apiJson(server.baseUrl, `/api/v1/admin/sandboxes/${spaceId}/evict`, {
            method: 'POST',
            token: adminJwt,
            body: {},
          });
          expect(evictAgain.status).toBe(200);
          expect(evictAgain.json.data.evictedStreams).toBe(true);
          expect(evictedEvents).toHaveLength(2);

          // Insert stale DB runtime row WITH billing cursors + active container, and fail Docker stop first
          if (server.ctx.dbHandle.dialect !== 'sqlite') throw new Error('Expected sqlite');
          const sqlite = server.ctx.dbHandle.rawSqlite;
          const staleContainerName = `wisle-space-${staleSpaceId}`;
          containers.set(staleContainerName, {
            id: 'cid_stale_running',
            running: true,
            status: 'running',
            exitCode: 0,
            hostIp: '127.0.0.1',
            hostPort: upstreamPort,
          });
          failingStopContainers.add(staleContainerName);
          sqlite
            .prepare(
              `INSERT INTO space_runtimes (space_id, execution_mode, execution_owner_id, actor_user_id, state, runner_id, target_device_id, config_json, last_active_at_ms, updated_at_ms)
               VALUES (?, 'cloud_sandbox', ?, ?, 'running', 'sbx_stale_adm', NULL, ?, ?, ?)`,
            )
            .run(
              staleSpaceId,
              userId,
              userId,
              JSON.stringify({
                runnerId: 'sbx_stale_adm',
                spaceId: staleSpaceId,
                executionMode: 'cloud_sandbox',
                executionOwnerId: userId,
                actorUserId: userId,
                state: 'running',
                containerName: staleContainerName,
                billingRunId: 'run_stale_adm_1',
                runningStartedAtMs: fakeNow - 120_000,
                lastBilledAtMs: fakeNow - 120_000,
                sliceSeq: 0,
                lastActiveAtMs: fakeNow - 30_000,
              }),
              fakeNow - 30_000,
              fakeNow - 30_000,
            );

          const listBefore = await apiJson(server.baseUrl, '/api/v1/admin/sandboxes', { token: adminJwt });
          expect(listBefore.status).toBe(200);
          const staleItem = listBefore.json.data.items.find((x: any) => x.spaceId === staleSpaceId);
          expect(staleItem).toBeDefined();
          expect(staleItem.staleDbRow).toBe(true);

          // Fail-closed 503 when Docker stop fails: DB state & billing cursors MUST remain intact
          const evictStaleFail = await apiJson(
            server.baseUrl,
            `/api/v1/admin/sandboxes/${staleSpaceId}/evict`,
            {
              method: 'POST',
              token: adminJwt,
              body: { reason: 'Should fail while Docker stop errors' },
            },
          );
          expect(evictStaleFail.status).toBe(503);
          expect(evictStaleFail.json.error.code).toBe('RUNTIME_UNAVAILABLE');
          const persistedDuringFail = sqlite
            .prepare('SELECT state, config_json FROM space_runtimes WHERE space_id = ?')
            .get(staleSpaceId) as { state: string; config_json: string };
          expect(persistedDuringFail.state).toBe('running');
          expect(JSON.parse(persistedDuringFail.config_json).billingRunId).toBe('run_stale_adm_1');

          // Clear failure, advance clock -> stops container, settles offline billing tail, converges to sleeping, emits once
          failingStopContainers.delete(staleContainerName);
          fakeNow += 60_000;
          const evictStale = await apiJson(
            server.baseUrl,
            `/api/v1/admin/sandboxes/${staleSpaceId}/evict`,
            {
              method: 'POST',
              token: adminJwt,
              body: { reason: 'Clean stale row' },
            },
          );
          expect(evictStale.status).toBe(200);
          expect(evictStale.json.data.stopped).toBe(true);
          expect(evictStale.json.data.evictedStreams).toBe(true);
          expect(evictedEvents).toHaveLength(3);

          const settledTailRow = sqlite
            .prepare("SELECT sandbox_seconds FROM usage_records WHERE idempotency_key = 'sbx:run_stale_adm_1:1'")
            .get() as { sandbox_seconds: number } | undefined;
          expect(settledTailRow).toBeDefined();
          expect(settledTailRow!.sandbox_seconds).toBeGreaterThan(0);

          const listAfter = await apiJson(server.baseUrl, '/api/v1/admin/sandboxes', { token: adminJwt });
          const staleAfter = listAfter.json.data.items.find((x: any) => x.spaceId === staleSpaceId);
          expect(staleAfter.staleDbRow).toBe(false);
          expect(['sleeping', 'stopped']).toContain(staleAfter.state);

          // Repeating evict on converged stale/sleeping row MUST NOT re-emit eviction
          const evictStaleAgain = await apiJson(
            server.baseUrl,
            `/api/v1/admin/sandboxes/${staleSpaceId}/evict`,
            {
              method: 'POST',
              token: adminJwt,
              body: {},
            },
          );
          expect(evictStaleAgain.status).toBe(200);
          expect(evictStaleAgain.json.data.evictedStreams).toBe(false);
          expect(evictedEvents).toHaveLength(3);

          // Register device, connect tunnel, list via admin, revoke via admin
          const devReg = await apiJson(server.baseUrl, '/api/v1/devices/register', {
            method: 'POST',
            token: userJwt,
            body: {
              spaceId,
              name: 'Ops-Test-Mac',
              platform: 'darwin',
              arch: 'arm64',
              clientVersion: '0.4.0',
              protocolVersion: '1.0',
            },
          });
          expect(devReg.status).toBe(201);
          const deviceId = devReg.json.data.deviceId as string;
          const deviceSecret = devReg.json.data.deviceSecret as string;

          const devWs = new WebSocket(`${server.wsBaseUrl}/api/v1/devices/tunnel`);
          await waitForWsOpen(devWs);
          const ackPromise = nextWsJson(devWs, (m) => m.type === 'device.hello_ack');
          devWs.send(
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
          const devWsClosed = waitForWsClose(devWs);

          const devList = await apiJson(server.baseUrl, `/api/v1/admin/devices?q=${deviceId}`, {
            token: adminJwt,
          });
          expect(devList.status).toBe(200);
          expect(devList.json.data.items).toHaveLength(1);
          expect(devList.json.data.items[0].status).toBe('online_idle');

          const revokeRes = await apiJson(server.baseUrl, `/api/v1/admin/devices/${deviceId}/revoke`, {
            method: 'POST',
            token: adminJwt,
            body: { reason: 'Compromised endpoint' },
          });
          expect(revokeRes.status).toBe(200);
          expect(revokeRes.json.data.closedActiveTunnel).toBe(true);
          expect(revokeRes.json.data.device.status).toBe('revoked');
          expect((await devWsClosed).code).toBe(4003);

          // Pending WAL inspection & single-flight replay
          sqlite
            .prepare(
              `INSERT INTO pending_sandbox_settlements (
                 idempotency_key, space_id, runner_id, execution_owner_id, actor_user_id,
                 machine_size, started_at_ms, ended_at_ms, duration_seconds, reason,
                 billing_run_id, slice_seq, entitlement_period_start_ms, attempts, last_error,
                 created_at_ms, updated_at_ms
               ) VALUES (?, ?, 'sbx_wal_1', ?, ?, 's_1c2g', ?, ?, 60, 'tick', 'run_wal_1', 1, NULL, 1, 'transient error', ?, ?)`,
            )
            .run('sbx:run_wal_1:1', spaceId, userId, userId, fakeNow - 60_000, fakeNow, fakeNow, fakeNow);

          const walBefore = await apiJson(server.baseUrl, '/api/v1/admin/wal', { token: adminJwt });
          expect(walBefore.status).toBe(200);
          expect(walBefore.json.data.summary.dbCount).toBe(1);
          expect(walBefore.json.data.summary.failedCount).toBe(1);

          const replayRes = await apiJson(server.baseUrl, '/api/v1/admin/wal/replay', {
            method: 'POST',
            token: adminJwt,
          });
          expect(replayRes.status).toBe(200);
          expect(replayRes.json.data.beforeCount).toBe(1);
          expect(replayRes.json.data.settledCount).toBe(1);
          expect(replayRes.json.data.remainingCount).toBe(0);
          expect(replayRes.json.data.remainingDb).toEqual([]);
          expect(replayRes.json.data.coalesced).toBe(false);

          const walAfter = await apiJson(server.baseUrl, '/api/v1/admin/wal', { token: adminJwt });
          expect(walAfter.json.data.summary.dbCount).toBe(0);

          // Verify external-op audit trail (requested + succeeded/failed paired by EXACT operationId)
          const opsAudits = await apiJson(server.baseUrl, '/api/v1/admin/audit-logs?limit=100', {
            token: adminJwt,
          });
          const opLogs = opsAudits.json.data.items as Array<any>;
          const evictReqOps = new Set(
            opLogs
              .filter((a) => a.action === 'sandbox.evict.requested')
              .map((a) => String(a.payload?.operationId || '')),
          );
          const evictTermOps = new Set(
            opLogs
              .filter((a) => a.action === 'sandbox.evict' || a.action === 'sandbox.evict.failed')
              .map((a) => String(a.payload?.operationId || '')),
          );
          expect(evictReqOps.size).toBeGreaterThanOrEqual(4);
          for (const opId of evictReqOps) {
            expect(opId).toMatch(/^admop_/);
            expect(evictTermOps.has(opId)).toBe(true);
          }
          const walReq = opLogs.find((a) => a.action === 'wal.replay.requested');
          const walSucc = opLogs.find((a) => a.action === 'wal.replay');
          expect(walReq?.payload?.operationId).toMatch(/^admop_/);
          expect(walSucc?.payload?.operationId).toBe(walReq.payload.operationId);

          // P1-4 Live fail-closed 1: stop succeeds as no-op (container still running) -> 503, keeps running state & cursors
          expect(
            (await apiJson(server.baseUrl, `/api/v1/spaces/${spaceId}/runtime/wake`, { method: 'POST', token: userJwt }))
              .status,
          ).toBe(200);
          const liveCname = `wisle-sbx-${spaceId}`;
          stopNoOpContainers.add(liveCname);
          const liveStillRunning = await apiJson(server.baseUrl, `/api/v1/admin/sandboxes/${spaceId}/evict`, {
            method: 'POST',
            token: adminJwt,
            body: { reason: 'Should fail if container stays running' },
          });
          expect(liveStillRunning.status).toBe(503);
          stopNoOpContainers.delete(liveCname);

          // P1-4 Live fail-closed 2: postStop inspect unknown -> 503
          unknownInspectContainers.add(liveCname);
          const liveUnknownInspect = await apiJson(
            server.baseUrl,
            `/api/v1/admin/sandboxes/${spaceId}/evict`,
            { method: 'POST', token: adminJwt, body: { reason: 'Inspect unknown' } },
          );
          expect(liveUnknownInspect.status).toBe(503);
          unknownInspectContainers.delete(liveCname);

          // P1-4 Live fail-closed 3: stop succeeds on Docker, but tail settlement + WAL persist both fail -> 503 (never 200 stopped:false!)
          const drv = server.ctx.services.runtime.getDockerDriver()! as unknown as {
            onSandboxSessionEnded?: unknown;
            persistPendingSettlement?: unknown;
          };
          const origOnEnded = drv.onSandboxSessionEnded;
          const origPersistPending = drv.persistPendingSettlement;
          const origSubSettle = server.ctx.services.subscription.settleSandboxUsage.bind(
            server.ctx.services.subscription,
          );
          server.ctx.services.subscription.settleSandboxUsage = (() => {
            throw new Error('simulated_billing_outage');
          }) as typeof server.ctx.services.subscription.settleSandboxUsage;
          drv.persistPendingSettlement = () => {
            throw new Error('simulated_wal_outage');
          };
          fakeNow += 60_000;
          try {
            const liveTailFail = await apiJson(server.baseUrl, `/api/v1/admin/sandboxes/${spaceId}/evict`, {
              method: 'POST',
              token: adminJwt,
              body: { reason: 'Should 503 while tail cannot settle or persist' },
            });
            expect(liveTailFail.status).toBe(503);
            expect(liveTailFail.json.error.code).toBe('RUNTIME_UNAVAILABLE');
          } finally {
            server.ctx.services.subscription.settleSandboxUsage = origSubSettle;
            drv.persistPendingSettlement = origPersistPending;
            drv.onSandboxSessionEnded = origOnEnded;
          }
          // After billing recovers, retrying evict converges pendingExitFinalize cleanly -> 200 stopped:true
          const liveTailRecover = await apiJson(server.baseUrl, `/api/v1/admin/sandboxes/${spaceId}/evict`, {
            method: 'POST',
            token: adminJwt,
            body: { reason: 'Recover after outage' },
          });
          expect(liveTailRecover.status).toBe(200);
          expect(liveTailRecover.json.data.stopped).toBe(true);

          // P1-4 No-live-entry missing billingRunId MUST refuse DB cursor convergence with 503
          const missingCursorSp = (
            await apiJson(server.baseUrl, '/api/v1/spaces', {
              method: 'POST',
              token: userJwt,
              body: { name: 'Missing Cursor Space', maxMembers: 3 },
            })
          ).json.data.id as string;
          sqlite
            .prepare(
              `INSERT INTO space_runtimes (space_id, execution_mode, execution_owner_id, actor_user_id, state, runner_id, target_device_id, config_json, last_active_at_ms, updated_at_ms)
               VALUES (?, 'cloud_sandbox', ?, ?, 'running', 'sbx_missing_cur', NULL, ?, ?, ?)`,
            )
            .run(
              missingCursorSp,
              userId,
              userId,
              JSON.stringify({
                runnerId: 'sbx_missing_cur',
                spaceId: missingCursorSp,
                executionMode: 'cloud_sandbox',
                executionOwnerId: userId,
                actorUserId: userId,
                state: 'running',
                containerName: `wisle-sbx-${missingCursorSp}`,
                lastActiveAtMs: fakeNow - 20_000,
              }),
              fakeNow - 20_000,
              fakeNow - 20_000,
            );
          const missingCursorEvict = await apiJson(
            server.baseUrl,
            `/api/v1/admin/sandboxes/${missingCursorSp}/evict`,
            { method: 'POST', token: adminJwt },
          );
          expect(missingCursorEvict.status).toBe(503);
          const stillUnconverged = sqlite
            .prepare('SELECT state FROM space_runtimes WHERE space_id = ?')
            .get(missingCursorSp) as { state: string };
          expect(stillUnconverged.state).toBe('running');

          // P1-4 Live sleeping entry MUST verify Docker state on current evict call (not blind shortcut)
          const liveSpaceCname = `wisle-sbx-${spaceId}`;
          const inspectCountBeforeSleepingEvict = inspectCounts.get(liveSpaceCname) ?? 0;
          const evictSleepingChecked = await apiJson(
            server.baseUrl,
            `/api/v1/admin/sandboxes/${spaceId}/evict`,
            { method: 'POST', token: adminJwt, body: { reason: 'Confirm live sleeping entry via inspect' } },
          );
          expect(evictSleepingChecked.status).toBe(200);
          expect(evictSleepingChecked.json.data.stopped).toBe(true);
          expect(evictSleepingChecked.json.data.descriptor.state).toBe('sleeping');
          expect(inspectCounts.get(liveSpaceCname) ?? 0).toBeGreaterThan(
            inspectCountBeforeSleepingEvict,
          );

          // If a sleeping live entry is running externally without active billing cursors, evict stops Docker & fails closed 503 AND retries stay 503
          containers.get(liveSpaceCname)!.running = true;
          containers.get(liveSpaceCname)!.status = 'running';
          const evictSleepingDrifted = await apiJson(
            server.baseUrl,
            `/api/v1/admin/sandboxes/${spaceId}/evict`,
            { method: 'POST', token: adminJwt, body: { reason: 'Stop drifted sleeping container' } },
          );
          expect(evictSleepingDrifted.status).toBe(503);
          expect(containers.get(liveSpaceCname)!.running).toBe(false);
          const evictSleepingDriftedRetry = await apiJson(
            server.baseUrl,
            `/api/v1/admin/sandboxes/${spaceId}/evict`,
            { method: 'POST', token: adminJwt, body: { reason: 'Retry unverified drifted container' } },
          );
          expect(evictSleepingDriftedRetry.status).toBe(503);

          // Round-5 P1-1: pendingExitFinalize entry MUST run fresh Docker inspect on retry after tail drains
          const pendingRetrySp = (
            await apiJson(server.baseUrl, '/api/v1/spaces', {
              method: 'POST',
              token: userJwt,
              body: { name: 'Pending Finalize Retry Space', maxMembers: 3 },
            })
          ).json.data.id as string;
          await apiJson(server.baseUrl, `/api/v1/spaces/${pendingRetrySp}/runtime/sandbox-config`, {
            method: 'PUT',
            token: userJwt,
            body: { machineSize: 's_1c2g' },
          });
          await apiJson(server.baseUrl, `/api/v1/spaces/${pendingRetrySp}/runtime/wake`, {
            method: 'POST',
            token: userJwt,
            body: {},
          });
          const pendingRetryCname = `wisle-sbx-${pendingRetrySp}`;
          expect(containers.get(pendingRetryCname)?.running).toBe(true);
          const pendingRetryDriver = server.ctx.services.runtime.getDockerDriver() as unknown as {
            entries: Map<string, any>;
          };
          const pendingEntry = pendingRetryDriver.entries.get(pendingRetrySp)!;
          pendingEntry.pendingExitFinalize = true;
          pendingEntry.pendingExitTargetState = 'sleeping';
          pendingEntry.descriptor = {
            ...pendingEntry.descriptor,
            state: 'running',
            upstreamBaseUrl: undefined,
          };
          const inspectBeforePendingRetry = inspectCounts.get(pendingRetryCname) ?? 0;
          const pendingRetryEvict = await apiJson(
            server.baseUrl,
            `/api/v1/admin/sandboxes/${pendingRetrySp}/evict`,
            { method: 'POST', token: adminJwt, body: { reason: 'Verify fresh inspect on pendingExitFinalize' } },
          );
          expect(pendingRetryEvict.status).toBe(200);
          expect(pendingRetryEvict.json.data.stopped).toBe(true);
          expect(pendingRetryEvict.json.data.descriptor.state).toBe('sleeping');
          expect(containers.get(pendingRetryCname)!.running).toBe(false);
          expect(inspectCounts.get(pendingRetryCname) ?? 0).toBeGreaterThan(inspectBeforePendingRetry);

          // P1-4 Live 'error' entry fails closed 503 when Docker inspect is unknown, and converges to 'sleeping' once stopped
          const errSp = (
            await apiJson(server.baseUrl, '/api/v1/spaces', {
              method: 'POST',
              token: userJwt,
              body: { name: 'Error State Converge Space', maxMembers: 3 },
            })
          ).json.data.id as string;
          await apiJson(server.baseUrl, `/api/v1/spaces/${errSp}/runtime/sandbox-config`, {
            method: 'PUT',
            token: userJwt,
            body: { machineSize: 's_1c2g' },
          });
          await apiJson(server.baseUrl, `/api/v1/spaces/${errSp}/runtime/wake`, {
            method: 'POST',
            token: userJwt,
            body: {},
          });
          const errCname = `wisle-sbx-${errSp}`;
          await apiJson(server.baseUrl, `/api/v1/spaces/${errSp}/runtime/stop`, {
            method: 'POST',
            token: userJwt,
            body: {},
          });
          const errEntryRef = (
            server.ctx.services.runtime.getDockerDriver() as unknown as {
              entries: Map<string, { descriptor: any }>;
            }
          ).entries.get(errSp)!;
          errEntryRef.descriptor = { ...errEntryRef.descriptor, state: 'error' };
          unknownInspectContainers.add(errCname);
          const errorUnknownEvict = await apiJson(
            server.baseUrl,
            `/api/v1/admin/sandboxes/${errSp}/evict`,
            { method: 'POST', token: adminJwt, body: { reason: 'Error state inspect unknown' } },
          );
          expect(errorUnknownEvict.status).toBe(503);
          unknownInspectContainers.delete(errCname);

          const errorConvergedEvict = await apiJson(
            server.baseUrl,
            `/api/v1/admin/sandboxes/${errSp}/evict`,
            { method: 'POST', token: adminJwt, body: { reason: 'Converge error state after stop check' } },
          );
          expect(errorConvergedEvict.status).toBe(200);
          expect(errorConvergedEvict.json.data.stopped).toBe(true);
          expect(errorConvergedEvict.json.data.descriptor.state).toBe('sleeping');

          // P1-4 Managed orphan container (both standard name & custom non-default containerName) with NO space_runtimes DB row stops compute but fails closed 503
          const orphanSp = (
            await apiJson(server.baseUrl, '/api/v1/spaces', {
              method: 'POST',
              token: userJwt,
              body: { name: 'Orphan Running Container Space', maxMembers: 3 },
            })
          ).json.data.id as string;
          const orphanCname = `wisle-sbx-${orphanSp}`;
          containers.set(orphanCname, {
            id: 'cid_orphan_untracked',
            running: true,
            status: 'running',
            exitCode: 0,
            hostIp: '127.0.0.1',
            hostPort: upstreamPort,
            spaceId: orphanSp,
            ownerId: userId,
          });
          const orphanEvict1 = await apiJson(
            server.baseUrl,
            `/api/v1/admin/sandboxes/${orphanSp}/evict`,
            { method: 'POST', token: adminJwt, body: { reason: 'Orphan missing metadata' } },
          );
          expect(orphanEvict1.status).toBe(503);
          expect(orphanEvict1.json.error.code).toBe('RUNTIME_UNAVAILABLE');
          expect(containers.get(orphanCname)!.running).toBe(false);
          // Repeating evict on the now-stopped orphan ALSO fails closed 503 rather than falsely confirming settled tail
          const orphanEvict2 = await apiJson(
            server.baseUrl,
            `/api/v1/admin/sandboxes/${orphanSp}/evict`,
            { method: 'POST', token: adminJwt, body: { reason: 'Retry stopped orphan' } },
          );
          expect(orphanEvict2.status).toBe(503);
          containers.delete(orphanCname);

          // Non-default custom-named orphan container discovered via label
          const orphanCustomSp = (
            await apiJson(server.baseUrl, '/api/v1/spaces', {
              method: 'POST',
              token: userJwt,
              body: { name: 'Custom Named Orphan Space', maxMembers: 3 },
            })
          ).json.data.id as string;
          const customOrphanCname = 'custom-legacy-orphan-99';
          containers.set(customOrphanCname, {
            id: 'cid_custom_orphan_99',
            running: true,
            status: 'running',
            exitCode: 0,
            hostIp: '127.0.0.1',
            hostPort: upstreamPort,
            spaceId: orphanCustomSp,
            ownerId: userId,
          });
          const customOrphanEvict = await apiJson(
            server.baseUrl,
            `/api/v1/admin/sandboxes/${orphanCustomSp}/evict`,
            { method: 'POST', token: adminJwt, body: { reason: 'Custom named orphan' } },
          );
          expect(customOrphanEvict.status).toBe(503);
          expect(containers.get(customOrphanCname)!.running).toBe(false);
          containers.delete(customOrphanCname);

          // P1-3 External-op audit-write failure after action succeeded: MUST record status='succeeded' & recover without false failed audit
          const spRecov = (
            await apiJson(server.baseUrl, '/api/v1/spaces', {
              method: 'POST',
              token: userJwt,
              body: { name: 'Audit Recovery Space', maxMembers: 3 },
            })
          ).json.data.id as string;
          const spRecovContainer = `wisle-sbx-${spRecov}`;
          containers.set(spRecovContainer, {
            id: 'cid_recov_1',
            running: true,
            status: 'running',
            exitCode: 0,
            hostIp: '127.0.0.1',
            hostPort: upstreamPort,
          });
          sqlite
            .prepare(
              `INSERT INTO space_runtimes (space_id, execution_mode, execution_owner_id, actor_user_id, state, runner_id, target_device_id, config_json, last_active_at_ms, updated_at_ms)
               VALUES (?, 'cloud_sandbox', ?, ?, 'running', 'sbx_recov_adm', NULL, ?, ?, ?)`,
            )
            .run(
              spRecov,
              userId,
              userId,
              JSON.stringify({
                runnerId: 'sbx_recov_adm',
                spaceId: spRecov,
                executionMode: 'cloud_sandbox',
                executionOwnerId: userId,
                actorUserId: userId,
                state: 'running',
                containerName: spRecovContainer,
                billingRunId: 'run_recov_adm_1',
                runningStartedAtMs: fakeNow - 30_000,
                lastBilledAtMs: fakeNow - 30_000,
                sliceSeq: 0,
                lastActiveAtMs: fakeNow - 30_000,
              }),
              fakeNow - 30_000,
              fakeNow - 30_000,
            );
          sqlite.exec(`
            CREATE TRIGGER test_fail_evict_terminal_audit
            BEFORE INSERT ON admin_audit_logs
            WHEN NEW.action = 'sandbox.evict'
            BEGIN
              SELECT RAISE(ABORT, 'simulated_audit_write_failure');
            END;
          `);
          let degradedOpId = '';
          try {
            const degradedEvict = await apiJson(
              server.baseUrl,
              `/api/v1/admin/sandboxes/${spRecov}/evict`,
              { method: 'POST', token: adminJwt, body: { reason: 'Audit write test' } },
            );
            expect(degradedEvict.status).toBe(200);
            expect(degradedEvict.json.data.stopped).toBe(true);
            expect(degradedEvict.json.data.auditFinalized).toBe(false);
            degradedOpId = degradedEvict.json.data.operationId as string;
          } finally {
            sqlite.exec('DROP TRIGGER IF EXISTS test_fail_evict_terminal_audit');
          }
          expect(containers.get(spRecovContainer)!.running).toBe(false);
          const opPendingRow = server.ctx.services.adminAudit.getExternalOperation(degradedOpId);
          expect(opPendingRow?.status).toBe('succeeded');
          expect(opPendingRow?.auditFinalizedAtMs).toBeNull();
          // Confirm NO fake sandbox.evict.failed log was emitted for the succeeded action
          const rawEvictAudits = sqlite
            .prepare('SELECT action, payload_json FROM admin_audit_logs WHERE target_id = ?')
            .all(spRecov) as Array<{ action: string; payload_json: string }>;
          expect(rawEvictAudits.some((r) => r.action === 'sandbox.evict.failed')).toBe(false);

          // Reading audit logs triggers automatic idempotent reconciliation for that operationId
          const reconciledLogsRes = await apiJson(
            server.baseUrl,
            `/api/v1/admin/audit-logs?targetId=${encodeURIComponent(spRecov)}`,
            { token: adminJwt },
          );
          expect(reconciledLogsRes.status).toBe(200);
          const reconciledItems = reconciledLogsRes.json.data.items as Array<any>;
          const recoveredTerminal = reconciledItems.find(
            (a) => a.action === 'sandbox.evict' && a.payload?.operationId === degradedOpId,
          );
          expect(recoveredTerminal).toBeDefined();
          expect(recoveredTerminal.payload.reconciled).toBe(true);
          expect(recoveredTerminal.payload.stopped).toBe(true);
          expect(server.ctx.services.adminAudit.getExternalOperation(degradedOpId)?.auditFinalizedAtMs).toBeGreaterThan(
            0,
          );
          // Second reconciliation run MUST be strictly idempotent (zero duplicate terminal audits)
          expect(server.ctx.services.adminAudit.reconcilePendingOperations().reconciledCount).toBe(0);
          expect(
            sqlite
              .prepare("SELECT COUNT(*) AS cnt FROM admin_audit_logs WHERE target_id = ? AND action = 'sandbox.evict'")
              .get(spRecov),
          ).toEqual({ cnt: 1 });

          // P1-3 Both terminal audit write AND admin_external_operations update fail -> disk journal preserves succeeded outcome across fresh AdminAuditService restart
          sqlite
            .prepare(
              `INSERT INTO pending_sandbox_settlements (
                 idempotency_key, space_id, runner_id, execution_owner_id, actor_user_id,
                 machine_size, started_at_ms, ended_at_ms, duration_seconds, reason,
                 billing_run_id, slice_seq, entitlement_period_start_ms, attempts, last_error,
                 created_at_ms, updated_at_ms
               ) VALUES (?, ?, 'sbx_wal_journal', ?, ?, 's_1c2g', ?, ?, 60, 'tick', 'run_wal_journal', 1, NULL, 1, 'transient', ?, ?)`,
            )
            .run('sbx:run_wal_journal:1', spaceId, userId, userId, fakeNow - 60_000, fakeNow, fakeNow, fakeNow);
          sqlite.exec(`
            CREATE TRIGGER test_fail_wal_terminal_audit
            BEFORE INSERT ON admin_audit_logs
            WHEN NEW.action = 'wal.replay'
            BEGIN
              SELECT RAISE(ABORT, 'simulated_wal_audit_failure');
            END;
            CREATE TRIGGER test_fail_wal_op_status_update
            BEFORE UPDATE ON admin_external_operations
            WHEN OLD.operation_type = 'wal.replay' AND NEW.status IN ('succeeded', 'failed')
            BEGIN
              SELECT RAISE(ABORT, 'simulated_wal_op_status_failure');
            END;
          `);
          let journaledOpId = '';
          try {
            const walJournaled = await apiJson(server.baseUrl, '/api/v1/admin/wal/replay', {
              method: 'POST',
              token: adminJwt,
            });
            expect(walJournaled.status).toBe(200);
            expect(walJournaled.json.data.settledCount).toBe(1);
            expect(walJournaled.json.data.auditFinalized).toBe(false);
            journaledOpId = walJournaled.json.data.operationId as string;
          } finally {
            sqlite.exec(`
              DROP TRIGGER IF EXISTS test_fail_wal_terminal_audit;
              DROP TRIGGER IF EXISTS test_fail_wal_op_status_update;
            `);
          }
          expect(server.ctx.services.adminAudit.getExternalOperation(journaledOpId)?.status).toBe('requested');
          const journalDir = join(dirname(server.ctx.config.sqlitePath), '.wisle-admin-op-journal');
          const journalPath = join(journalDir, `${journaledOpId}.json`);
          expect(existsSync(journalPath)).toBe(true);

          // Simulate fresh process restart (brand-new AdminAuditService instance with empty in-memory map)
          const restartedAudit = new AdminAuditService(
            server.ctx.dbHandle.db,
            () => fakeNow + 1000,
            { outcomeJournalDir: journalDir },
          );
          const restartRec = restartedAudit.reconcilePendingOperations();
          expect(restartRec.reconciledCount).toBe(1);
          const recoveredFromJournal = restartedAudit.getExternalOperation(journaledOpId);
          expect(recoveredFromJournal?.status).toBe('succeeded');
          expect(recoveredFromJournal?.errorCode).toBeNull();
          expect(recoveredFromJournal?.auditFinalizedAtMs).toBeGreaterThan(0);
          expect(existsSync(journalPath)).toBe(false);
          const journaledAudits = sqlite
            .prepare('SELECT action, payload_json FROM admin_audit_logs WHERE target_id = ?')
            .all('pending_sandbox_settlements') as Array<{ action: string; payload_json: string }>;
          expect(
            journaledAudits.some(
              (r) => r.action === 'wal.replay' && JSON.parse(r.payload_json).operationId === journaledOpId,
            ),
          ).toBe(true);
          expect(
            journaledAudits.some(
              (r) =>
                r.action === 'wal.replay.failed' &&
                JSON.parse(r.payload_json).operationId === journaledOpId,
            ),
          ).toBe(false);

          // Interrupted 'requested' op with NO persisted DB or journal evidence converges to '.indeterminate' (OUTCOME_UNVERIFIED), never fabricating '.failed'
          sqlite
            .prepare(
              `INSERT INTO admin_external_operations (id, operation_type, target_type, target_id, actor_type, actor_user_id, actor_label, request_id, reason, status, result_json, error_code, error_message, audit_finalized_at_ms, created_at_ms, updated_at_ms)
               VALUES ('admop_orphan_crash', 'wal.replay', 'wal', 'pending_sandbox_settlements', 'admin_token', NULL, 'admin_token', 'req_crash', '', 'requested', NULL, NULL, NULL, NULL, ?, ?)`,
            )
            .run(fakeNow - 5000, fakeNow - 5000);
          const orphanRec = server.ctx.services.adminAudit.reconcilePendingOperations();
          expect(orphanRec.reconciledCount).toBe(1);
          const orphanAfter = server.ctx.services.adminAudit.getExternalOperation('admop_orphan_crash');
          expect(orphanAfter?.status).toBe('indeterminate');
          expect(orphanAfter?.errorCode).toBe('OUTCOME_UNVERIFIED');
          expect(orphanAfter?.auditFinalizedAtMs).toBeGreaterThan(0);
          const indeterminateLogs = sqlite
            .prepare(
              "SELECT payload_json FROM admin_audit_logs WHERE action = 'wal.replay.indeterminate'",
            )
            .all() as Array<{ payload_json: string }>;
          expect(
            indeterminateLogs.some((r) => JSON.parse(r.payload_json).operationId === 'admop_orphan_crash'),
          ).toBe(true);

          // Round-5 P1-3 & P2-2: Non-ENOENT journal read I/O error MUST isolate the row (leave DB requested & journal intact) until readable, AND DB terminal status takes strict precedence over in-memory
          const ioErrOpId = 'admop_io_err_1';
          const ioErrJournalPath = join(journalDir, `${ioErrOpId}.json`);
          sqlite
            .prepare(
              `INSERT INTO admin_external_operations (id, operation_type, target_type, target_id, actor_type, actor_user_id, actor_label, request_id, reason, status, result_json, error_code, error_message, audit_finalized_at_ms, created_at_ms, updated_at_ms)
               VALUES (?, 'wal.replay', 'wal', 'pending_sandbox_settlements', 'admin_token', NULL, 'admin_token', 'req_io', '', 'requested', NULL, NULL, NULL, NULL, ?, ?)`,
            )
            .run(ioErrOpId, fakeNow - 2000, fakeNow - 2000);
          // Creating a directory at the journal path makes readFileSync throw EISDIR (non-ENOENT I/O error) on Windows and POSIX
          mkdirSync(ioErrJournalPath, { recursive: true });
          const ioErrRec = server.ctx.services.adminAudit.reconcilePendingOperations();
          expect(ioErrRec.reconciledCount).toBe(0);
          const ioErrRowAfter = server.ctx.services.adminAudit.getExternalOperation(ioErrOpId);
          expect(ioErrRowAfter?.status).toBe('requested');
          expect(ioErrRowAfter?.auditFinalizedAtMs).toBeNull();
          expect(existsSync(ioErrJournalPath)).toBe(true);

          // Restore valid JSON journal -> next reconciliation recovers true 'succeeded' outcome
          rmSync(ioErrJournalPath, { recursive: true, force: true });
          writeFileSync(
            ioErrJournalPath,
            JSON.stringify({
              version: 1,
              operationId: ioErrOpId,
              status: 'succeeded',
              resultJson: JSON.stringify({ settledCount: 3 }),
              errorCode: null,
              errorMessage: null,
              updatedAtMs: fakeNow,
            }),
            'utf8',
          );
          const recoveredAfterIo = server.ctx.services.adminAudit.reconcilePendingOperations();
          expect(recoveredAfterIo.reconciledCount).toBe(1);
          expect(server.ctx.services.adminAudit.getExternalOperation(ioErrOpId)?.status).toBe('succeeded');
          expect(existsSync(ioErrJournalPath)).toBe(false);

          // P2-2: DB terminal 'succeeded' MUST beat conflicting in-memory 'failed'
          const dbPrecOpId = 'admop_db_prec_1';
          sqlite
            .prepare(
              `INSERT INTO admin_external_operations (id, operation_type, target_type, target_id, actor_type, actor_user_id, actor_label, request_id, reason, status, result_json, error_code, error_message, audit_finalized_at_ms, created_at_ms, updated_at_ms)
               VALUES (?, 'wal.replay', 'wal', 'pending_sandbox_settlements', 'admin_token', NULL, 'admin_token', 'req_prec', '', 'succeeded', ?, NULL, NULL, NULL, ?, ?)`,
            )
            .run(dbPrecOpId, JSON.stringify({ settledCount: 7 }), fakeNow - 1000, fakeNow - 1000);
          (
            server.ctx.services.adminAudit as unknown as {
              pendingInMemoryFinalizations: Map<string, any>;
            }
          ).pendingInMemoryFinalizations.set(dbPrecOpId, {
            operationId: dbPrecOpId,
            status: 'failed',
            resultJson: null,
            errorCode: 'STALE_MEM_FAIL',
            errorMessage: 'Should lose to DB terminal outcome',
            updatedAtMs: fakeNow,
          });
          const precRec = server.ctx.services.adminAudit.reconcilePendingOperations();
          expect(precRec.reconciledCount).toBe(1);
          const dbPrecRow = server.ctx.services.adminAudit.getExternalOperation(dbPrecOpId);
          expect(dbPrecRow?.status).toBe('succeeded');
          expect(dbPrecRow?.errorCode).toBeNull();
          expect(
            (
              server.ctx.services.adminAudit as unknown as {
                pendingInMemoryFinalizations: Map<string, any>;
              }
            ).pendingInMemoryFinalizations.has(dbPrecOpId),
          ).toBe(false);
        },
      );
    } finally {
      fakeWss.close();
      await new Promise<void>((resolve) => fakeUpstream.close(() => resolve()));
    }
  });

  it('manages public/admin site config split, normalized relative URL checks, corrupted recovery CAS, and revisions', async () => {
    await withTempCloudServer(
      {
        config: {
          serverMode: 'official',
          authMethods: ['password', 'pkce'],
        },
      },
      async ({ server }) => {
        const reg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
          method: 'POST',
          body: { username: 'siteadm', email: 'siteadm@example.com', password: 'password123' },
        });
        const adminJwt = reg.json.data.accessToken as string;
        server.ctx.config.adminUserIds.push(reg.json.data.user.id as string);

        const initialPublic = await apiJson(server.baseUrl, '/api/v1/site/config');
        expect(initialPublic.status).toBe(200);
        expect(initialPublic.json.data.version).toBe(0);
        expect(initialPublic.json.data.source).toBe('default');
        expect(initialPublic.json.data.updatedByLabel).toBeUndefined();

        const nextConfig = structuredClone(initialPublic.json.data.config);
        nextConfig.downloads.windows.version = '0.3.18';
        nextConfig.downloads.windows.githubUrl =
          'https://github.com/ChisaAlter/WhaleIsle/releases/download/v0.3.18/Whale-Isle-Setup-0.3.18.exe';
        nextConfig.announcement = {
          enabled: true,
          level: 'warn',
          textZh: '系统将于今晚例行维护',
          textEn: 'Scheduled maintenance tonight',
          linkUrl: '/account',
          linkLabelZh: '查看账户',
          linkLabelEn: 'View Account',
          dismissible: true,
        };

        const updated = await apiJson(server.baseUrl, '/api/v1/admin/site-config', {
          method: 'PUT',
          token: adminJwt,
          body: { expectedVersion: 0, config: nextConfig },
        });
        expect(updated.status).toBe(200);
        expect(updated.json.data.version).toBe(1);
        expect(updated.json.data.source).toBe('database');

        // Public GET immediately reflects saved version WITHOUT leaking updatedByLabel or admin email
        const publicRaw = await fetch(`${server.baseUrl}/api/v1/site/config`);
        expect(publicRaw.headers.get('cache-control')).toBe('no-store');
        const publicText = await publicRaw.text();
        expect(publicText).not.toContain('siteadm@example.com');
        const publicAfter = JSON.parse(publicText) as any;
        expect(publicAfter.data.updatedByLabel).toBeUndefined();
        expect(publicAfter.data.version).toBe(1);
        expect(publicAfter.data.config.downloads.windows.version).toBe('0.3.18');
        expect(publicAfter.data.config.announcement.enabled).toBe(true);

        // Stale expectedVersion returns 409
        const conflictRes = await apiJson(server.baseUrl, '/api/v1/admin/site-config', {
          method: 'PUT',
          token: adminJwt,
          body: { expectedVersion: 0, config: nextConfig },
        });
        expect(conflictRes.status).toBe(409);

        // Unsafe URL schemes & double-slash normalizing relative paths rejected with 400 VALIDATION_ERROR
        for (const badUrl of ['javascript:alert(1)', 'data:text/html,<svg>', '//evil.example/a.exe']) {
          const badDownloadCfg = structuredClone(nextConfig);
          badDownloadCfg.downloads.windows.githubUrl = badUrl;
          const badRes = await apiJson(server.baseUrl, '/api/v1/admin/site-config', {
            method: 'PUT',
            token: adminJwt,
            body: { expectedVersion: 1, config: badDownloadCfg },
          });
          expect(badRes.status).toBe(400);
          expect(badRes.json.error.code).toBe('VALIDATION_ERROR');
        }
        for (const badBannerUrl of [
          'javascript:alert(1)',
          'data:text/html,<svg>',
          '//evil.example/a.exe',
          '/a/..//evil.example',
        ]) {
          const badBannerCfg = structuredClone(nextConfig);
          badBannerCfg.announcement.linkUrl = badBannerUrl;
          const badBannerRes = await apiJson(server.baseUrl, '/api/v1/admin/site-config', {
            method: 'PUT',
            token: adminJwt,
            body: { expectedVersion: 1, config: badBannerCfg },
          });
          expect(badBannerRes.status).toBe(400);
          expect(badBannerRes.json.error.code).toBe('VALIDATION_ERROR');
        }

        // Corrupted latest revision: admin GET preserves version=2 with corrupted=true; public GET falls back cleanly; PUT recovers v3
        if (server.ctx.dbHandle.dialect !== 'sqlite') throw new Error('Expected sqlite');
        server.ctx.dbHandle.rawSqlite
          .prepare(
            `INSERT INTO site_config_revisions (id, config_key, version, payload_json, updated_by_user_id, updated_by_label, created_at_ms)
             VALUES ('scfg_corrupt_2', 'official_site', 2, '{corrupt', NULL, 'admin_token', ?)`,
          )
          .run(Date.now());

        const publicDuringCorrupt = await apiJson(server.baseUrl, '/api/v1/site/config');
        expect(publicDuringCorrupt.status).toBe(200);
        expect(publicDuringCorrupt.json.data.version).toBe(1);
        expect(publicDuringCorrupt.json.data.source).toBe('database');

        const adminDuringCorrupt = await apiJson(server.baseUrl, '/api/v1/admin/site-config', {
          token: adminJwt,
        });
        expect(adminDuringCorrupt.status).toBe(200);
        expect(adminDuringCorrupt.json.data.version).toBe(2);
        expect(adminDuringCorrupt.json.data.source).toBe('corrupted_fallback');
        expect(adminDuringCorrupt.json.data.corrupted).toBe(true);

        const recoverRes = await apiJson(server.baseUrl, '/api/v1/admin/site-config', {
          method: 'PUT',
          token: adminJwt,
          body: { expectedVersion: 2, config: nextConfig },
        });
        expect(recoverRes.status).toBe(200);
        expect(recoverRes.json.data.version).toBe(3);

        // Revisions list reflects stored history
        const revs = await apiJson(server.baseUrl, '/api/v1/admin/site-config/revisions', {
          token: adminJwt,
        });
        expect(revs.status).toBe(200);
        expect(revs.json.data.items).toHaveLength(3);
        expect(revs.json.data.items[0].version).toBe(3);

        // P2-6 Unbounded keyset recovery scan: >10 consecutive corrupted revisions MUST still locate older valid v3!
        for (let v = 4; v <= 15; v += 1) {
          server.ctx.dbHandle.rawSqlite
            .prepare(
              `INSERT INTO site_config_revisions (id, config_key, version, payload_json, updated_by_user_id, updated_by_label, created_at_ms)
               VALUES (?, 'official_site', ?, '{bad_json', NULL, 'admin_token', ?)`,
            )
            .run(`scfg_corrupt_${v}`, v, Date.now() + v);
        }
        const publicAfter12Corrupt = await apiJson(server.baseUrl, '/api/v1/site/config');
        expect(publicAfter12Corrupt.status).toBe(200);
        expect(publicAfter12Corrupt.json.data.version).toBe(3);
        expect(publicAfter12Corrupt.json.data.source).toBe('database');
        expect(publicAfter12Corrupt.json.data.config.downloads.windows.version).toBe('0.3.18');

        const adminAfter12Corrupt = await apiJson(server.baseUrl, '/api/v1/admin/site-config', {
          token: adminJwt,
        });
        expect(adminAfter12Corrupt.status).toBe(200);
        expect(adminAfter12Corrupt.json.data.version).toBe(15);
        expect(adminAfter12Corrupt.json.data.corrupted).toBe(true);
        expect(adminAfter12Corrupt.json.data.config.downloads.windows.version).toBe('0.3.18');

        const recoverV16 = await apiJson(server.baseUrl, '/api/v1/admin/site-config', {
          method: 'PUT',
          token: adminJwt,
          body: { expectedVersion: 15, config: nextConfig },
        });
        expect(recoverV16.status).toBe(200);
        expect(recoverV16.json.data.version).toBe(16);
      },
    );
  });

  it('runs PG 0006_admin_console and legacy SQLite migrations cleanly, and serves siteDir safely', async () => {
    // 1. Legacy SQLite DB upgrades seamlessly with admin_audit_logs and site_config_revisions
    const migTmp = mkdtempSync(join(tmpdir(), 'wisle-adm-sqlite-mig-'));
    const legacySqlite = join(migTmp, 'legacy.sqlite');
    try {
      const raw = new Database(legacySqlite);
      raw.exec(`
        CREATE TABLE users (
          id TEXT PRIMARY KEY NOT NULL,
          username TEXT NOT NULL UNIQUE,
          email TEXT NOT NULL UNIQUE,
          display_name TEXT NOT NULL,
          avatar_url TEXT,
          password_hash TEXT,
          auth_provider TEXT NOT NULL DEFAULT 'password',
          external_subject TEXT,
          created_at_ms INTEGER NOT NULL,
          updated_at_ms INTEGER NOT NULL
        );
        CREATE TABLE spaces (
          id TEXT PRIMARY KEY NOT NULL,
          name TEXT NOT NULL,
          kind TEXT NOT NULL,
          owner_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
          max_members INTEGER NOT NULL DEFAULT 10,
          block_server_fallback INTEGER NOT NULL DEFAULT 0,
          created_at_ms INTEGER NOT NULL,
          updated_at_ms INTEGER NOT NULL
        );
      `);
      raw.close();

      await withTempCloudServer(
        {
          config: {
            sqlitePath: legacySqlite,
          },
        },
        async ({ server }) => {
          const reg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
            method: 'POST',
            body: { username: 'migadm', email: 'migadm@example.com', password: 'password123' },
          });
          server.ctx.config.adminUserIds.push(reg.json.data.user.id as string);
          const token = reg.json.data.accessToken as string;
          const siteRes = await apiJson(server.baseUrl, '/api/v1/admin/site-config', { token });
          expect(siteRes.status).toBe(200);
          const auditRes = await apiJson(server.baseUrl, '/api/v1/admin/audit-logs', { token });
          expect(auditRes.status).toBe(200);
        },
      );
    } finally {
      rmSync(migTmp, { recursive: true, force: true });
    }

    // 2. PostgreSQL fresh migration + legacy 0006_admin_console (both 6-stmt and superseded 9-stmt) upgrade using frozen SHA-256 checksums
    const FROZEN_HISTORICAL_CHECKSUMS = [
      {
        id: '0001_core_identity_spaces',
        name: 'Core users, spaces, space_members, and OAuth/session tables',
        checksum: 'b7ca6ffe2a9c9a15122857dc54953b04d0291fcd6736b2308179b4ffcd358f51',
      },
      {
        id: '0002_credentials_devices',
        name: 'Credentials and devices tables',
        checksum: 'dbd70d37dfe389bfd5655a6df62279215c41d314ddd59e90e68d06a850ec68cc',
      },
      {
        id: '0003_runtime_sessions_handoffs_confirmations',
        name: 'Runtime, handoffs, confirmations, sessions, and audit tables',
        checksum: '6d4af5368a2e212a638897afecdcde9a1cbf56873f6d381db31a5f040f075d82',
      },
      {
        id: '0004_phase2_billing_oauth_bundles',
        name: 'Phase 2 billing, external OAuth, and session bundles',
        checksum: 'e9c471414874009576d69c16de14fa368cd0fdab931375465dd5e6521fb2b657',
      },
      {
        id: '0004_user_avatar_url',
        name: 'Add avatar_url column on users',
        checksum: '485582d4e8a6f4e915dc6d7d61894ff1f1dc35777428deb915467b12cf4dc671',
      },
      {
        id: '0005_subscription_system',
        name: 'Subscription system tables and columns',
        checksum: '16776d8f81d636cf90a611c99249a3d3272f5fbe55c562b0d0914bb7063e7943',
      },
      {
        id: '0006_admin_console',
        name: 'Admin console immutable audit logs and versioned site config revisions',
        checksum: '1f00fb93335ca6dedfea477b85026fe7503f34a7672a0ca22df547749e30968d',
      },
      {
        id: '0007_federated_nodes_and_oidc_idp',
        name: 'Federated user-linked servers directory and OIDC Identity Provider tables',
        checksum: '27f9ba12e632060d6199ff8c5ce7c994735dbcbf89ec43f75db9ba6d60eddb86',
      },
    ];
    const SUPERCEDED_9STMT_0006_CHECKSUM =
      'a483d47d76014a2602c56eb5f265bf4103a3fac9c5d633a67b925ebd9ccce1e1';

    const { pool, tables, indexes, executedDdl } = createMockPgPool();
    expect(PG_CORE_MIGRATIONS.map((m) => m.id)).toContain('0006_admin_console');
    expect(PG_CORE_MIGRATIONS.map((m) => m.id)).toContain('0008_admin_hardening');
    expect(PG_CORE_MIGRATIONS.map((m) => m.id)).toContain('0010_auth_refresh_rotations');
    const first = await runPgMigrations(pool);
    expect(first.applied).toEqual(PG_CORE_MIGRATIONS.map((m) => m.id));
    expect(tables.has('admin_audit_logs')).toBe(true);
    expect(tables.has('site_config_revisions')).toBe(true);
    expect(tables.has('admin_external_operations')).toBe(true);
    expect(tables.has('auth_refresh_rotations')).toBe(true);
    expect(indexes.has('admin_audit_logs_created_idx')).toBe(true);
    expect(indexes.has('site_config_revisions_key_ver_uq')).toBe(true);
    expect(indexes.has('admin_external_operations_pending_idx')).toBe(true);
    expect(indexes.has('auth_refresh_rotations_expires_idx')).toBe(true);
    expect(executedDdl.some((d) => d.includes('wisle_admin_audit_logs_append_only'))).toBe(true);
    expect(executedDdl.some((d) => d.includes('admin_audit_logs_append_only_trg'))).toBe(true);

    const second = await runPgMigrations(pool);
    expect(second.applied).toEqual([]);
    expect(second.skipped).toEqual(PG_CORE_MIGRATIONS.map((m) => m.id));

    const expectedNewMigrations = PG_CORE_MIGRATIONS.filter((m) =>
      ['0008_admin_hardening', '0009_federation_oidc_provenance', '0010_auth_refresh_rotations'].includes(
        m.id,
      ),
    ).map((m) => m.id);
    const presentPreApplied = FROZEN_HISTORICAL_CHECKSUMS.filter((item) =>
      PG_CORE_MIGRATIONS.some((m) => m.id === item.id),
    );

    // 2a. Upgrading DB that ran original 6-stmt 0006_admin_console
    const upgradeOrigMock = createMockPgPool();
    upgradeOrigMock.tables.set(
      'wisle_schema_migrations',
      presentPreApplied.map((m, idx) => ({
        id: m.id,
        name: m.name,
        checksum: m.checksum,
        applied_at_ms: 1_700_000_000_000 + idx,
      })),
    );
    const upgradeOrigRun = await runPgMigrations(upgradeOrigMock.pool);
    expect(upgradeOrigRun.skipped).toEqual(presentPreApplied.map((m) => m.id));
    expect(upgradeOrigRun.applied).toEqual(expectedNewMigrations);
    expect(upgradeOrigMock.tables.has('admin_external_operations')).toBe(true);
    expect(upgradeOrigMock.tables.has('auth_refresh_rotations')).toBe(true);
    expect(
      upgradeOrigMock.executedDdl.some((d) => d.includes('wisle_admin_audit_logs_append_only')),
    ).toBe(true);
    expect(
      upgradeOrigMock.executedDdl.some((d) =>
        d.includes('ALTER TABLE auth_sessions ADD COLUMN IF NOT EXISTS auth_method'),
      ),
    ).toBe(true);

    // 2b. Upgrading DB that previously ran superseded 9-stmt 0006_admin_console also converges cleanly without checksum break
    const upgradeNineMock = createMockPgPool();
    upgradeNineMock.tables.set(
      'wisle_schema_migrations',
      presentPreApplied.map((m, idx) => ({
        id: m.id,
        name: m.name,
        checksum: m.id === '0006_admin_console' ? SUPERCEDED_9STMT_0006_CHECKSUM : m.checksum,
        applied_at_ms: 1_700_000_000_000 + idx,
      })),
    );
    const upgradeNineRun = await runPgMigrations(upgradeNineMock.pool);
    expect(upgradeNineRun.skipped).toEqual(presentPreApplied.map((m) => m.id));
    expect(upgradeNineRun.applied).toEqual(expectedNewMigrations);

    // 2c. Unrecognized tampered 0006 checksum MUST still abort migration
    const tamperedMock = createMockPgPool();
    tamperedMock.tables.set(
      'wisle_schema_migrations',
      presentPreApplied.map((m, idx) => ({
        id: m.id,
        name: m.name,
        checksum:
          m.id === '0006_admin_console'
            ? '000000000000000000000000000000000000000000000000000000000000dead'
            : m.checksum,
        applied_at_ms: 1_700_000_000_000 + idx,
      })),
    );
    await expect(runPgMigrations(tamperedMock.pool)).rejects.toThrow(/checksum mismatch/i);

    const pgHandle = await initializeDatabaseFromConfig(
      createConfig({
        dbDialect: 'postgresql',
        databaseUrl: 'postgresql://wisle:secret@127.0.0.1:5432/wisle_cloud',
      }),
      { pgPool: pool },
    );
    if (pgHandle.dialect !== 'postgresql') throw new Error('Expected postgresql');
    const now = Date.now();
    await pgHandle.db.insert(pgSchema.pgSiteConfigRevisions).values({
      id: 'scfg_pg_1',
      configKey: 'official_site',
      version: 1,
      payloadJson: JSON.stringify({ test: true }),
      updatedByUserId: null,
      updatedByLabel: 'admin_token',
      createdAtMs: now,
    });
    const pgRows = await pgHandle.db
      .select()
      .from(pgSchema.pgSiteConfigRevisions)
      .where(eq(pgSchema.pgSiteConfigRevisions.configKey, 'official_site'));
    expect(pgRows).toHaveLength(1);
    expect(pgRows[0]!.id).toBe('scfg_pg_1');

    // 3. Static siteDir hosting, X-Frame-Options, HEAD support, MIME types, API isolation, traversal & junction-dotfile guard
    const siteTmp = mkdtempSync(join(tmpdir(), 'wisle-site-static-'));
    try {
      const siteRoot = join(siteTmp, 'site');
      const outsideSecret = join(siteTmp, 'secret.txt');
      writeFileSync(outsideSecret, 'TOP_SECRET', 'utf8');
      mkdirSync(join(siteRoot, '.secret'), { recursive: true });
      writeFileSync(join(siteRoot, '.secret', 'leak.txt'), 'HIDDEN_SECRET', 'utf8');
      symlinkSync(
        join(siteRoot, '.secret'),
        join(siteRoot, 'public-alias'),
        process.platform === 'win32' ? 'junction' : 'dir',
      );
      writeFileSync(join(siteRoot, 'index.html'), '<!doctype html><title>SiteHome</title>', 'utf8');
      writeFileSync(join(siteRoot, 'admin.html'), '<!doctype html><title>AdminConsole</title>', 'utf8');
      writeFileSync(join(siteRoot, 'hero.webp'), Buffer.from([0x52, 0x49, 0x46, 0x46]));

      await withTempCloudServer({ config: { siteDir: siteRoot } }, async ({ server }) => {
        for (const spaRoute of ['/', '/login', '/register', '/account']) {
          const res = await fetch(`${server.baseUrl}${spaRoute}`);
          expect(res.status).toBe(200);
          expect(await res.text()).toContain('SiteHome');
        }

        for (const adminRoute of ['/admin', '/admin/', '/Admin.html']) {
          const res = await fetch(`${server.baseUrl}${adminRoute}`);
          expect(res.status).toBe(200);
          expect(res.headers.get('x-frame-options')).toBe('DENY');
          expect(res.headers.get('referrer-policy')).toBe('same-origin');
          expect(await res.text()).toContain('AdminConsole');
        }

        const headAdmin = await fetch(`${server.baseUrl}/admin`, { method: 'HEAD' });
        expect(headAdmin.status).toBe(200);
        expect(headAdmin.headers.get('x-frame-options')).toBe('DENY');
        expect(await headAdmin.text()).toBe('');

        const webpRes = await fetch(`${server.baseUrl}/hero.webp`);
        expect(webpRes.status).toBe(200);
        expect(webpRes.headers.get('content-type')).toBe('image/webp');

        const junctionLeak = await fetch(`${server.baseUrl}/public-alias/leak.txt`);
        expect(junctionLeak.status).toBe(404);

        const api404 = await fetch(`${server.baseUrl}/api/v1/nonexistent`);
        expect(api404.status).toBe(404);
        expect(api404.headers.get('content-type')).toContain('application/json');
        const api404Json = (await api404.json()) as any;
        expect(api404Json.ok).toBe(false);

        const traversal1 = await fetch(`${server.baseUrl}/../secret.txt`);
        expect(traversal1.status).not.toBe(200);
        const traversal2 = await fetch(`${server.baseUrl}/%2e%2e/secret.txt`);
        expect(traversal2.status).not.toBe(200);
      });
    } finally {
      rmSync(siteTmp, { recursive: true, force: true });
    }
  });

  it('supports idempotent same-generation refresh rotation with Idempotency-Key while revoking family on mismatched/replay attempts', async () => {
    await withTempCloudServer(
      {
        config: {
          serverMode: 'official',
          authMethods: ['password', 'pkce'],
        },
      },
      async ({ server }) => {
        const reg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
          method: 'POST',
          body: {
            username: 'idem_refresh_user',
            email: 'idem-refresh@example.com',
            password: 'StrongPassword123!',
          },
        });
        expect(reg.status).toBe(201);
        const rt1 = reg.json.data.refreshToken as string;
        const rotKey1 = 'rot_same_tab_freeze_generation_1_abcdef';

        // 1. Concurrent same-generation refresh with same Idempotency-Key rotates ONCE and converges identically
        const [r1a, r1b] = await Promise.all([
          apiJson(server.baseUrl, '/api/v1/auth/oauth/token', {
            method: 'POST',
            headers: { 'idempotency-key': rotKey1 },
            body: { grantType: 'refresh_token', refreshToken: rt1 },
          }),
          apiJson(server.baseUrl, '/api/v1/auth/oauth/token', {
            method: 'POST',
            headers: { 'idempotency-key': rotKey1 },
            body: { grantType: 'refresh_token', refreshToken: rt1 },
          }),
        ]);
        expect(r1a.status).toBe(200);
        expect(r1b.status).toBe(200);
        expect(r1b.json.data.accessToken).toBe(r1a.json.data.accessToken);
        expect(r1b.json.data.refreshToken).toBe(r1a.json.data.refreshToken);
        const rt2 = r1a.json.data.refreshToken as string;
        expect(rt2).not.toBe(rt1);

        // Sequential repeat within 60s grace window still returns the identical rotated pair
        const r1c = await apiJson(server.baseUrl, '/api/v1/auth/oauth/token', {
          method: 'POST',
          headers: { 'idempotency-key': rotKey1 },
          body: { grantType: 'refresh_token', refreshToken: rt1 },
        });
        expect(r1c.status).toBe(200);
        expect(r1c.json.data.accessToken).toBe(r1a.json.data.accessToken);
        expect(r1c.json.data.refreshToken).toBe(rt2);

        // 2. Advancing to generation 2 succeeds with new refreshToken
        const rotKey2 = 'rot_generation_2_next_key_0123456789ab';
        const r2 = await apiJson(server.baseUrl, '/api/v1/auth/oauth/token', {
          method: 'POST',
          headers: { 'idempotency-key': rotKey2 },
          body: { grantType: 'refresh_token', refreshToken: rt2 },
        });
        expect(r2.status).toBe(200);
        const rt3 = r2.json.data.refreshToken as string;

        // Replaying rt1 after child rt2 has already rotated MUST revoke the entire family (401)
        const staleOldReplay = await apiJson(server.baseUrl, '/api/v1/auth/oauth/token', {
          method: 'POST',
          headers: { 'idempotency-key': rotKey1 },
          body: { grantType: 'refresh_token', refreshToken: rt1 },
        });
        expect(staleOldReplay.status).toBe(401);

        const afterRevoke = await apiJson(server.baseUrl, '/api/v1/auth/oauth/token', {
          method: 'POST',
          headers: { 'idempotency-key': 'rot_after_revoke_check_0123456789abcd' },
          body: { grantType: 'refresh_token', refreshToken: rt3 },
        });
        expect(afterRevoke.status).toBe(401);

        // 3. Mismatched Idempotency-Key on rotated generation revokes family immediately
        const login2 = await apiJson(server.baseUrl, '/api/v1/auth/login', {
          method: 'POST',
          body: { usernameOrEmail: 'idem-refresh@example.com', password: 'StrongPassword123!' },
        });
        const lrt1 = login2.json.data.refreshToken as string;
        const okRot = await apiJson(server.baseUrl, '/api/v1/auth/oauth/token', {
          method: 'POST',
          headers: { 'idempotency-key': 'rot_legit_client_key_0123456789abcd' },
          body: { grantType: 'refresh_token', refreshToken: lrt1 },
        });
        expect(okRot.status).toBe(200);
        const lrt2 = okRot.json.data.refreshToken as string;

        const mismatchedReplay = await apiJson(server.baseUrl, '/api/v1/auth/oauth/token', {
          method: 'POST',
          headers: { 'idempotency-key': 'rot_attacker_wrong_key_0123456789ab' },
          body: { grantType: 'refresh_token', refreshToken: lrt1 },
        });
        expect(mismatchedReplay.status).toBe(401);

        const childAfterMismatch = await apiJson(server.baseUrl, '/api/v1/auth/oauth/token', {
          method: 'POST',
          headers: { 'idempotency-key': 'rot_child_after_mismatch_0123456789ab' },
          body: { grantType: 'refresh_token', refreshToken: lrt2 },
        });
        expect(childAfterMismatch.status).toBe(401);

        // 4. P2-3: Malformed Idempotency-Key on active token returns 400, while malformed key on ALREADY-ROTATED token MUST trigger 401 family revocation
        const login3 = await apiJson(server.baseUrl, '/api/v1/auth/login', {
          method: 'POST',
          body: { usernameOrEmail: 'idem-refresh@example.com', password: 'StrongPassword123!' },
        });
        const l3rt1 = login3.json.data.refreshToken as string;
        const badActiveRes = await apiJson(server.baseUrl, '/api/v1/auth/oauth/token', {
          method: 'POST',
          headers: { 'idempotency-key': 'bad!' },
          body: { grantType: 'refresh_token', refreshToken: l3rt1 },
        });
        expect(badActiveRes.status).toBe(400);

        const goodRot3 = await apiJson(server.baseUrl, '/api/v1/auth/oauth/token', {
          method: 'POST',
          headers: { 'idempotency-key': 'rot_good_key_gen3_0123456789abcdef' },
          body: { grantType: 'refresh_token', refreshToken: l3rt1 },
        });
        expect(goodRot3.status).toBe(200);
        const l3rt2 = goodRot3.json.data.refreshToken as string;

        const malformedReplay = await apiJson(server.baseUrl, '/api/v1/auth/oauth/token', {
          method: 'POST',
          headers: { 'idempotency-key': 'bad!' },
          body: { grantType: 'refresh_token', refreshToken: l3rt1 },
        });
        expect(malformedReplay.status).toBe(401);

        const childAfterMalformedReplay = await apiJson(server.baseUrl, '/api/v1/auth/oauth/token', {
          method: 'POST',
          headers: { 'idempotency-key': 'rot_child_after_badkey_0123456789ab' },
          body: { grantType: 'refresh_token', refreshToken: l3rt2 },
        });
        expect(childAfterMalformedReplay.status).toBe(401);

        // 5. P1-5: Pre-rotation JWT logout & concurrent logout vs refresh race MUST revoke entire session family (no live child left behind)
        const login4 = await apiJson(server.baseUrl, '/api/v1/auth/login', {
          method: 'POST',
          body: { usernameOrEmail: 'idem-refresh@example.com', password: 'StrongPassword123!' },
        });
        const oldAt = login4.json.data.accessToken as string;
        const oldRt = login4.json.data.refreshToken as string;
        const rotatedChild = await apiJson(server.baseUrl, '/api/v1/auth/oauth/token', {
          method: 'POST',
          headers: { 'idempotency-key': 'rot_before_stale_logout_0123456789' },
          body: { grantType: 'refresh_token', refreshToken: oldRt },
        });
        expect(rotatedChild.status).toBe(200);
        const childAt = rotatedChild.json.data.accessToken as string;
        const childRt = rotatedChild.json.data.refreshToken as string;

        // Tab A logs out with OLD pre-rotation accessToken & old refreshToken -> succeeds 200 and revokes child session too
        const staleLogout = await apiJson(server.baseUrl, '/api/v1/auth/logout', {
          method: 'POST',
          token: oldAt,
          body: { refreshToken: oldRt },
        });
        expect(staleLogout.status).toBe(200);
        expect((await apiJson(server.baseUrl, '/api/v1/auth/me', { token: childAt })).status).toBe(401);
        expect(
          (
            await apiJson(server.baseUrl, '/api/v1/auth/oauth/token', {
              method: 'POST',
              headers: { 'idempotency-key': 'rot_child_after_logout_0123456789ab' },
              body: { grantType: 'refresh_token', refreshToken: childRt },
            })
          ).status,
        ).toBe(401);
        // Repeating logout with already-revoked family MUST return 401
        const repeatLogout = await apiJson(server.baseUrl, '/api/v1/auth/logout', {
          method: 'POST',
          token: oldAt,
          body: {},
        });
        expect(repeatLogout.status).toBe(401);

        // Concurrent refresh & logout race on the same family leaves zero active sessions
        for (let trial = 0; trial < 3; trial += 1) {
          const loginRace = await apiJson(server.baseUrl, '/api/v1/auth/login', {
            method: 'POST',
            body: { usernameOrEmail: 'idem-refresh@example.com', password: 'StrongPassword123!' },
          });
          const rAt = loginRace.json.data.accessToken as string;
          const rRt = loginRace.json.data.refreshToken as string;
          const [refRaceRes, logRaceRes] = await Promise.all([
            apiJson(server.baseUrl, '/api/v1/auth/oauth/token', {
              method: 'POST',
              headers: { 'idempotency-key': `rot_race_trial_${trial}_0123456789abcdef` },
              body: { grantType: 'refresh_token', refreshToken: rRt },
            }),
            apiJson(server.baseUrl, '/api/v1/auth/logout', {
              method: 'POST',
              token: rAt,
              body: { refreshToken: rRt },
            }),
          ]);
          expect(logRaceRes.status).toBe(200);
          expect((await apiJson(server.baseUrl, '/api/v1/auth/me', { token: rAt })).status).toBe(401);
          if (refRaceRes.status === 200) {
            expect(
              (await apiJson(server.baseUrl, '/api/v1/auth/me', { token: refRaceRes.json.data.accessToken })).status,
            ).toBe(401);
            expect(
              (
                await apiJson(server.baseUrl, '/api/v1/auth/oauth/token', {
                  method: 'POST',
                  headers: { 'idempotency-key': `rot_race_verify_${trial}_0123456789abc` },
                  body: { grantType: 'refresh_token', refreshToken: refRaceRes.json.data.refreshToken },
                })
              ).status,
            ).toBe(401);
          }
        }
      },
    );
  });
});
