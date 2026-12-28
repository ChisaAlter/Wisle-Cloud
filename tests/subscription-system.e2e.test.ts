import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { createServer as createHttpServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import { dirname, join } from 'node:path';
import { gunzipSync, gzipSync, zstdCompressSync } from 'node:zlib';
import Database from 'better-sqlite3';
import { eq } from 'drizzle-orm';
import { exportJWK, generateKeyPair, SignJWT } from 'jose';
import { describe, expect, it } from 'vitest';
import WebSocket, { WebSocketServer } from 'ws';
import { createConfig } from '../src/config.js';
import {
  initializeDatabaseFromConfig,
  PG_CORE_MIGRATIONS,
  pgSchema,
  runPgMigrations,
  type PgPoolClientLike,
  type PgPoolLike,
  type PgQueryResult,
} from '../src/db/index.js';
import { normalizeAllowedRedirectUri } from '../src/modules/auth/service.js';
import { computeBundleSha256, type BundleManifestV1 } from '../src/modules/runtime/bundle-service.js';
import { tmpdir } from 'node:os';
import {
  buildDockerRunSpec,
  getSandboxContainerName,
  type DockerCommandExecutor,
} from '../src/modules/runtime/docker-sandbox-driver.js';
import { AppError } from '../src/shared/errors.js';
import { startWisleCloudServer } from '../src/server.js';
import {
  apiJson,
  createPkcePair,
  nextWsJson,
  serveMuxBaselines,
  waitForWsClose,
  waitForWsOpen,
  withTempCloudServer,
} from './helpers.js';

interface FakeDockerTrack {
  commands: string[][];
  containers: Map<
    string,
    {
      id: string;
      running: boolean;
      status: string;
      exitCode: number;
      finishedAt?: string;
      omitState?: boolean;
      invalidState?: boolean;
      hostIp: string;
      hostPort: number;
      volumeName: string;
      args: string[];
    }
  >;
  volumes: Set<string>;
}

function createFakeDockerExecutor(): {
  executor: DockerCommandExecutor;
  docker: FakeDockerTrack;
} {
  const docker: FakeDockerTrack = {
    commands: [],
    containers: new Map(),
    volumes: new Set(),
  };

  const executor: DockerCommandExecutor = async (_bin, args) => {
    docker.commands.push([...args]);
    const sub = args[0];

    if (sub === 'run') {
      const nameIdx = args.indexOf('--name');
      const containerName = nameIdx !== -1 ? args[nameIdx + 1]! : 'unknown';
      const pIdx = args.indexOf('-p');
      const portSpec = pIdx !== -1 ? args[pIdx + 1]! : '127.0.0.1:49000:8788';
      const [hostIp, hostPortStr] = portSpec.split(':');
      const vIdx = args.indexOf('-v');
      const volSpec = vIdx !== -1 ? args[vIdx + 1]! : '';
      const volumeName = volSpec.split(':')[0] || '';
      if (volumeName) docker.volumes.add(volumeName);

      const id = `cid_${containerName}_${docker.commands.length}`;
      docker.containers.set(containerName, {
        id,
        running: true,
        status: 'running',
        exitCode: 0,
        hostIp: hostIp ?? '127.0.0.1',
        hostPort: Number(hostPortStr),
        volumeName,
        args: [...args],
      });
      return { stdout: `${id}\n`, stderr: '', exitCode: 0 };
    }

    if (sub === 'start') {
      const containerName = args[1] ?? '';
      const existing = docker.containers.get(containerName);
      if (!existing) {
        return { stdout: '', stderr: `No such container: ${containerName}`, exitCode: 1 };
      }
      existing.running = true;
      existing.status = 'running';
      existing.exitCode = 0;
      return { stdout: `${containerName}\n`, stderr: '', exitCode: 0 };
    }

    if (sub === 'stop') {
      const containerName = args[args.length - 1] ?? '';
      const existing = docker.containers.get(containerName);
      if (!existing) {
        return { stdout: '', stderr: `No such container: ${containerName}`, exitCode: 1 };
      }
      existing.running = false;
      existing.status = 'exited';
      return { stdout: `${containerName}\n`, stderr: '', exitCode: 0 };
    }

    if (sub === 'inspect') {
      const containerName = args[1] ?? '';
      const existing = docker.containers.get(containerName);
      if (!existing) {
        return { stdout: '', stderr: `Error: No such object: ${containerName}`, exitCode: 1 };
      }
      if (existing.omitState) {
        return {
          stdout: JSON.stringify([
            {
              Id: existing.id,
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
      if (existing.invalidState) {
        return {
          stdout: JSON.stringify([
            {
              Id: existing.id,
              State: {},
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
      return {
        stdout: JSON.stringify([
          {
            Id: existing.id,
            State: {
              Running: existing.running,
              Status: existing.status,
              ExitCode: existing.exitCode,
              ...(existing.finishedAt ? { FinishedAt: existing.finishedAt } : {}),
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

    if (sub === 'rm') {
      const containerName = args[args.length - 1] ?? '';
      docker.containers.delete(containerName);
      return { stdout: `${containerName}\n`, stderr: '', exitCode: 0 };
    }

    return { stdout: '', stderr: `Unsupported: ${sub}`, exitCode: 1 };
  };

  return { executor, docker };
}

function makeSignedTestBundle(spaceId: string, sessionId = 'ses_test_import_1') {
  const events = [
    {
      type: 'user/message',
      seq: 0,
      time: Date.now(),
      surfaceOp: 'append',
      data: { text: 'hello bundle' },
    },
  ];
  const ndjson = `${events.map((e) => JSON.stringify(e)).join('\n')}\n`;
  const uncompressed = Buffer.from(ndjson, 'utf8');
  const compressed = gzipSync(uncompressed);
  const manifest: BundleManifestV1 = {
    bundleVersion: '1.0',
    sessionId,
    spaceId,
    title: 'Imported Subscription Test Session',
    createdAtMs: Date.now(),
    exportedAtMs: Date.now(),
    sourceRuntime: {
      kind: 'desktop',
      os: 'win32',
      arch: 'x64',
      harnessFormatVersion: 4,
      clientVersion: '0.4.0',
    },
    workspaceRef: { mode: 'no-directory' },
    lineage: {
      origin: 'primary',
      parentSessionId: null,
      isSeeded: false,
      inheritedEventCount: 0,
      delegationDepth: 0,
      agentPreset: null,
    },
    eventsDigest: {
      codec: 'gzip',
      sha256Uncompressed: createHash('sha256').update(uncompressed).digest('hex'),
      sha256Compressed: createHash('sha256').update(compressed).digest('hex'),
      uncompressedBytes: uncompressed.byteLength,
      compressedBytes: compressed.byteLength,
      eventCount: 1,
      firstSeq: 0,
      lastSeq: 0,
    },
    attachments: [],
  };
  return {
    bundleSha256: computeBundleSha256(manifest),
    manifest,
    eventsGzipBase64: compressed.toString('base64'),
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
    if (/^ALTER\s+TABLE\s+/i.test(sql)) {
      executedDdl.push(sql);
      return { rows: [], rowCount: 0 };
    }
    if (/^CREATE\s+(?:OR\s+REPLACE\s+)?FUNCTION\s+/i.test(sql) || /^(?:DROP|CREATE)\s+TRIGGER\s+/i.test(sql)) {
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
    const insertUsersMatch = /^insert\s+into\s+"users"\s+\(([^)]+)\)\s+values\s+\(([^)]+)\)/i.exec(
      sql,
    );
    if (insertUsersMatch) {
      const cols = insertUsersMatch[1]!.split(',').map((c) => c.trim().replace(/^"|"$/g, ''));
      const table = tables.get('users') ?? [];
      const row: Record<string, unknown> = {};
      cols.forEach((c, i) => {
        row[c] = params[i] ?? null;
      });
      table.push(row);
      tables.set('users', table);
      return { rows: [], rowCount: 1 };
    }
    const insertSubMatch =
      /^insert\s+into\s+"subscriptions"\s+\(([^)]+)\)\s+values\s+\(([^)]+)\)/i.exec(sql);
    if (insertSubMatch) {
      const cols = insertSubMatch[1]!.split(',').map((c) => c.trim().replace(/^"|"$/g, ''));
      const table = tables.get('subscriptions');
      if (!table) throw new Error('relation "subscriptions" does not exist');
      const row: Record<string, unknown> = {};
      cols.forEach((c, i) => {
        row[c] = params[i] ?? null;
      });
      table.push(row);
      return { rows: [], rowCount: 1 };
    }
    const selectSubMatch =
      /^select\s+(.+?)\s+from\s+"subscriptions"(?:\s+where\s+"subscriptions"\."owner_user_id"\s*=\s*\$1)?/i.exec(
        sql,
      );
    if (selectSubMatch) {
      const table = tables.get('subscriptions');
      if (!table) throw new Error('relation "subscriptions" does not exist');
      const cols = selectSubMatch[1]!.split(',').map((c) => c.trim().replace(/^"|"$/g, ''));
      const filtered = params.length > 0 ? table.filter((r) => r.owner_user_id === params[0]) : table;
      if (rowMode === 'array') {
        return {
          rows: filtered.map((r) => cols.map((c) => r[c] ?? null)) as unknown as R[],
          rowCount: filtered.length,
        };
      }
      return { rows: filtered as unknown as R[], rowCount: filtered.length };
    }
    throw new Error(`Unhandled mock PG SQL: ${sql}`);
  };

  const pool: PgPoolLike = {
    query: execQuery,
    async connect(): Promise<PgPoolClientLike> {
      return { query: execQuery, release() {} };
    },
    async end() {},
  };

  return { pool, tables, indexes, executedDdl };
}

describe('Wisle-Cloud Subscription System, Machine Specs, Codes, Anti-Abuse Gates & Settlement E2E', () => {
  it('sets updated defaults (300_000ms idle, 1 CPU, 2g RAM) and respects WISLE_SUBSCRIPTION_ENFORCE / WISLE_ADMIN_API_TOKEN', () => {
    const selfHostedDefault = createConfig({}, {});
    expect(selfHostedDefault.runnerIdleTimeoutMs).toBe(300_000);
    expect(selfHostedDefault.sandboxCpuLimit).toBe('1');
    expect(selfHostedDefault.sandboxMemoryLimit).toBe('2g');
    expect(selfHostedDefault.sandboxPidsLimit).toBe(256);
    expect(selfHostedDefault.subscriptionEnforce).toBe(false);
    expect(selfHostedDefault.adminApiToken).toBeUndefined();

    const officialDefault = createConfig({ serverMode: 'official' }, {});
    expect(officialDefault.billingEnabled).toBe(false);
    expect(officialDefault.cloudSandboxEnabled).toBe(false);
    expect(officialDefault.subscriptionEnforce).toBe(false);
    expect(officialDefault.defaultExecutionMode).toBe('cloud_sandbox');

    const officialOverride = createConfig(
      { serverMode: 'official', defaultExecutionMode: 'self_hosted_process' },
      {},
    );
    expect(officialOverride.defaultExecutionMode).toBe('cloud_sandbox');

    const enforcedOverride = createConfig(
      {
        serverMode: 'self-hosted',
        subscriptionEnforce: true,
        defaultExecutionMode: 'self_hosted_process',
      },
      {},
    );
    expect(enforcedOverride.defaultExecutionMode).toBe('cloud_sandbox');

    const envCfg = createConfig(
      {},
      {
        WISLE_SERVER_MODE: 'self-hosted',
        WISLE_SUBSCRIPTION_ENFORCE: 'true',
        WISLE_ADMIN_API_TOKEN: 'adm_env_secret_token',
      },
    );
    expect(envCfg.subscriptionEnforce).toBe(true);
    expect(envCfg.adminApiToken).toBe('adm_env_secret_token');

    const s1 = buildDockerRunSpec(officialDefault, {
      spaceId: 'spc_s1',
      runnerId: 'sbx_1',
      executionOwnerId: 'usr_1',
      actorUserId: 'usr_1',
      hostPort: 49111,
      machineSize: 's_1c2g',
    });
    expect(s1.args).toContain('--cpus=1');
    expect(s1.args).toContain('--memory=2g');
    expect(s1.args).toContain('--pids-limit=256');
    expect(s1.args).toContain('wisle.machine_size=s_1c2g');

    const m2 = buildDockerRunSpec(officialDefault, {
      spaceId: 'spc_m2',
      runnerId: 'sbx_2',
      executionOwnerId: 'usr_1',
      actorUserId: 'usr_1',
      hostPort: 49112,
      machineSize: 'm_2c4g',
    });
    expect(m2.args).toContain('--cpus=2');
    expect(m2.args).toContain('--memory=4g');
    expect(m2.args).toContain('--pids-limit=512');
    expect(m2.args).toContain('wisle.machine_size=m_2c4g');
  });

  it('serves public /plans, enforces fail-closed admin token, and runs code generation/redeem/upgrade/extend/downgrade-reject/expiry lifecycle', async () => {
    // 1. Fail-closed 403 AUTH_FORBIDDEN when adminApiToken is unset (when billingEnabled is explicitly enabled)
    await withTempCloudServer({ config: { billingEnabled: true } }, async ({ server }) => {
      const plansRes = await apiJson(server.baseUrl, '/api/v1/billing/plans');
      expect(plansRes.status).toBe(200);
      expect(plansRes.json.data.enforcementEnabled).toBe(false);
      expect(plansRes.json.data.plans.map((p: any) => p.id)).toEqual(['free', 'pro', 'max']);
      expect(plansRes.json.data.machineSizes.map((m: any) => m.id)).toEqual([
        's_1c2g',
        's_2c2g',
        'm_2c4g',
      ]);

      const unsetAdmin = await apiJson(server.baseUrl, '/api/v1/billing/admin/codes', {
        method: 'POST',
        headers: { 'x-wisle-admin-token': 'anything' },
        body: { planId: 'pro' },
      });
      expect(unsetAdmin.status).toBe(403);
      expect(unsetAdmin.json.error.code).toBe('AUTH_FORBIDDEN');
    });

    // 2. Full code & redemption lifecycle with adminApiToken configured
    const adminToken = 'wisle_admin_super_secret_token_2026';
    await withTempCloudServer(
      {
        config: {
          subscriptionEnforce: true,
          adminApiToken: adminToken,
        },
      },
      async ({ server }) => {
        const regA = await apiJson(server.baseUrl, '/api/v1/auth/register', {
          method: 'POST',
          body: { username: 'sub_alice', email: 'sub_alice@example.com', password: 'password123' },
        });
        const regB = await apiJson(server.baseUrl, '/api/v1/auth/register', {
          method: 'POST',
          body: { username: 'sub_bob', email: 'sub_bob@example.com', password: 'password123' },
        });
        const aliceToken = regA.json.data.accessToken as string;
        const aliceId = regA.json.data.user.id as string;
        const aliceSpaceId = regA.json.data.defaultSpace.id as string;
        const bobToken = regB.json.data.accessToken as string;

        expect(regA.json.data.defaultSpace.sandboxMachineSize).toBe('s_1c2g');

        // Normal user JWT rejected on /admin/* with 403 AUTH_FORBIDDEN (not 401/200)
        const userAsAdmin = await apiJson(server.baseUrl, '/api/v1/billing/admin/codes', {
          method: 'GET',
          token: aliceToken,
        });
        expect(userAsAdmin.status).toBe(403);
        expect(userAsAdmin.json.error.code).toBe('AUTH_FORBIDDEN');

        const badAdmin = await apiJson(server.baseUrl, '/api/v1/billing/admin/grants', {
          method: 'POST',
          headers: { 'x-wisle-admin-token': 'wrong-token' },
          body: { userId: aliceId, planId: 'pro' },
        });
        expect(badAdmin.status).toBe(403);
        expect(badAdmin.json.error.code).toBe('AUTH_FORBIDDEN');

        // Initial Free subscription in both /billing/account and /billing/subscription
        const initAcc = await apiJson(server.baseUrl, '/api/v1/billing/account', { token: aliceToken });
        expect(initAcc.status).toBe(200);
        expect(initAcc.json.data.subscription).toMatchObject({
          planId: 'free',
          planName: 'Free',
          includedComputeMinutes: 0,
          usedComputeMinutes: 0,
          remainingComputeMinutes: 0,
          maxConcurrentSandboxes: 0,
          allowCloudSandbox: false,
          allowHandoff: false,
          allowBundleSync: false,
          maxSyncedCredentials: 10,
          enforcementEnabled: true,
        });

        const initSub = await apiJson(server.baseUrl, '/api/v1/billing/subscription', {
          token: aliceToken,
        });
        expect(initSub.status).toBe(200);
        expect(initSub.json.data.planId).toBe('free');

        // Admin creates codes using X-Wisle-Admin-Token and Authorization: Bearer
        const proCreate = await apiJson(server.baseUrl, '/api/v1/billing/admin/codes', {
          method: 'POST',
          headers: { 'x-wisle-admin-token': adminToken },
          body: {
            planId: 'pro',
            durationDays: 30,
            count: 2,
            maxRedemptions: 2,
            note: 'Launch batch',
          },
        });
        expect(proCreate.status).toBe(201);
        expect(proCreate.json.data.items).toHaveLength(2);
        const proCode1 = proCreate.json.data.items[0].code as string;
        const proHash1 = proCreate.json.data.items[0].codeHash as string;
        const proCode2 = proCreate.json.data.items[1].code as string;
        const proHash2 = proCreate.json.data.items[1].codeHash as string;
        expect(proCode1).toMatch(/^WSL-PRO-/);

        const maxCreate = await apiJson(server.baseUrl, '/api/v1/billing/admin/codes', {
          method: 'POST',
          headers: { authorization: `Bearer ${adminToken}` },
          body: { planId: 'max', durationDays: 30, count: 1, maxRedemptions: 1 },
        });
        expect(maxCreate.status).toBe(201);
        const maxCode = maxCreate.json.data.items[0].code as string;

        const pro60Create = await apiJson(server.baseUrl, '/api/v1/billing/admin/codes', {
          method: 'POST',
          headers: { 'x-wisle-admin-token': adminToken },
          body: { planId: 'pro', durationDays: 60, count: 1, maxRedemptions: 1 },
        });
        const pro60Code = pro60Create.json.data.items[0].code as string;

        // GET /admin/codes must never return plaintext code; DB stores only SHA-256 hash
        const listCodes = await apiJson(server.baseUrl, '/api/v1/billing/admin/codes', {
          headers: { 'x-wisle-admin-token': adminToken },
        });
        expect(listCodes.status).toBe(200);
        expect(listCodes.json.data.items.length).toBe(4);
        for (const item of listCodes.json.data.items) {
          expect(item.code).toBeUndefined();
          expect(String(item.codeHint)).toMatch(/^WISLE-(PRO|MAX)-[A-Z0-9]{6}$/);
        }
        expect(JSON.stringify(listCodes.json.data)).not.toContain(proCode1);
        expect(JSON.stringify(listCodes.json.data)).not.toContain(proCode1.slice(-4));
        expect(JSON.stringify(listCodes.json.data)).not.toContain(maxCode);
        expect(JSON.stringify(listCodes.json.data)).not.toContain(maxCode.slice(-4));

        if (server.ctx.dbHandle.dialect !== 'sqlite') throw new Error('Expected sqlite');
        const dbRow = server.ctx.dbHandle.rawSqlite
          .prepare('SELECT * FROM redemption_codes WHERE code_hash = ?')
          .get(proHash1) as Record<string, unknown>;
        expect(dbRow).toBeTruthy();
        expect(JSON.stringify(dbRow)).not.toContain(proCode1);

        // Disable proCode2 and confirm redeeming fails with 400
        const disableRes = await apiJson(
          server.baseUrl,
          `/api/v1/billing/admin/codes/${proHash2}/disable`,
          {
            method: 'POST',
            headers: { 'x-wisle-admin-token': adminToken },
          },
        );
        expect(disableRes.status).toBe(200);
        expect(disableRes.json.data.item.disabled).toBe(true);

        const disabledRedeem = await apiJson(server.baseUrl, '/api/v1/billing/redeem', {
          method: 'POST',
          token: aliceToken,
          body: { code: proCode2 },
        });
        expect(disabledRedeem.status).toBe(400);

        // Expired code fails with 400
        const expCreate = await apiJson(server.baseUrl, '/api/v1/billing/admin/codes', {
          method: 'POST',
          headers: { 'x-wisle-admin-token': adminToken },
          body: { planId: 'pro', durationDays: 30, count: 1, expiresInDays: 1 },
        });
        const expCode = expCreate.json.data.items[0].code as string;
        const expHash = expCreate.json.data.items[0].codeHash as string;
        server.ctx.dbHandle.rawSqlite
          .prepare('UPDATE redemption_codes SET expires_at_ms = ? WHERE code_hash = ?')
          .run(Date.now() - 10_000, expHash);
        const expiredRedeem = await apiJson(server.baseUrl, '/api/v1/billing/redeem', {
          method: 'POST',
          token: aliceToken,
          body: { code: expCode },
        });
        expect(expiredRedeem.status).toBe(400);

        // Redeem proCode1 (lowercase + whitespace normalized)
        const redeem1 = await apiJson(server.baseUrl, '/api/v1/billing/redeem', {
          method: 'POST',
          token: aliceToken,
          body: { code: `  ${proCode1.toLowerCase()}  `, spaceId: aliceSpaceId },
        });
        expect(redeem1.status).toBe(200);
        expect(redeem1.json.data.redemption.action).toBe('activate');
        expect(redeem1.json.data.subscription).toMatchObject({
          planId: 'pro',
          includedComputeMinutes: 18000,
          usedComputeMinutes: 0,
          remainingComputeMinutes: 18000,
          source: 'redeem_code',
        });
        const firstEndMs = redeem1.json.data.subscription.currentPeriodEndMs as number;

        // Audit entry in billing_ledger (kind: adjustment, amountCents: 0)
        const ledgerRes = await apiJson(server.baseUrl, '/api/v1/billing/ledger', {
          token: aliceToken,
        });
        expect(ledgerRes.status).toBe(200);
        expect(ledgerRes.json.data.items[0]).toMatchObject({
          kind: 'adjustment',
          amountCents: 0,
          spaceId: aliceSpaceId,
        });

        // Same user cannot redeem same code twice (409)
        const replaySameUser = await apiJson(server.baseUrl, '/api/v1/billing/redeem', {
          method: 'POST',
          token: aliceToken,
          body: { code: proCode1 },
        });
        expect(replaySameUser.status).toBe(409);

        // Bob can redeem proCode1 (maxRedemptions = 2), then a 3rd code use is maxed out (409)
        const bobRedeem = await apiJson(server.baseUrl, '/api/v1/billing/redeem', {
          method: 'POST',
          token: bobToken,
          body: { code: proCode1 },
        });
        expect(bobRedeem.status).toBe(200);
        expect(bobRedeem.json.data.subscription.planId).toBe('pro');

        const regC = await apiJson(server.baseUrl, '/api/v1/auth/register', {
          method: 'POST',
          body: { username: 'sub_charlie', email: 'sub_charlie@example.com', password: 'password123' },
        });
        const charlieToken = regC.json.data.accessToken as string;
        const maxedRedeem = await apiJson(server.baseUrl, '/api/v1/billing/redeem', {
          method: 'POST',
          token: charlieToken,
          body: { code: proCode1 },
        });
        expect(maxedRedeem.status).toBe(409);

        // Same-plan extension: pro60Code (60d -> 2 * 18000 = 36000) extends period & adds proportional minutes
        const extendRes = await apiJson(server.baseUrl, '/api/v1/billing/redeem', {
          method: 'POST',
          token: aliceToken,
          body: { code: pro60Code },
        });
        expect(extendRes.status).toBe(200);
        expect(extendRes.json.data.redemption.action).toBe('extend');
        expect(extendRes.json.data.subscription.includedComputeMinutes).toBe(54000);
        expect(extendRes.json.data.subscription.currentPeriodEndMs).toBe(
          firstEndMs + 60 * 86_400_000,
        );

        // Simulate 4,000 used minutes on Pro, then upgrade Pro -> Max
        server.ctx.dbHandle.rawSqlite
          .prepare('UPDATE subscriptions SET used_compute_minutes = 4000 WHERE owner_user_id = ?')
          .run(aliceId);

        const upgradeRes = await apiJson(server.baseUrl, '/api/v1/billing/redeem', {
          method: 'POST',
          token: aliceToken,
          body: { code: maxCode },
        });
        expect(upgradeRes.status).toBe(200);
        expect(upgradeRes.json.data.redemption.action).toBe('upgrade');
        // remainingOld = 54000 - 4000 = 50000; included = Math.max(50000 + 45000, 45000) = 95000, used = 0
        // Upgrade must preserve existing longer Pro expiration (firstEndMs + 60d > now + 30d)
        expect(upgradeRes.json.data.subscription).toMatchObject({
          planId: 'max',
          includedComputeMinutes: 95000,
          usedComputeMinutes: 0,
          remainingComputeMinutes: 95000,
          currentPeriodEndMs: firstEndMs + 60 * 86_400_000,
        });

        // Active Max rejects Pro code with 409 and does NOT consume the Pro code
        const extraProCreate = await apiJson(server.baseUrl, '/api/v1/billing/admin/codes', {
          method: 'POST',
          headers: { 'x-wisle-admin-token': adminToken },
          body: { planId: 'pro', durationDays: 30, count: 1, maxRedemptions: 1 },
        });
        const extraProCode = extraProCreate.json.data.items[0].code as string;

        const downgradeReject = await apiJson(server.baseUrl, '/api/v1/billing/redeem', {
          method: 'POST',
          token: aliceToken,
          body: { code: extraProCode },
        });
        expect(downgradeReject.status).toBe(409);

        // Expired Max automatically downgrades to Free on read, allowing Pro code redemption afterward
        server.ctx.dbHandle.rawSqlite
          .prepare('UPDATE subscriptions SET current_period_end_ms = ? WHERE owner_user_id = ?')
          .run(Date.now() - 1000, aliceId);

        const expiredSub = await apiJson(server.baseUrl, '/api/v1/billing/subscription', {
          token: aliceToken,
        });
        expect(expiredSub.status).toBe(200);
        expect(expiredSub.json.data).toMatchObject({
          planId: 'free',
          includedComputeMinutes: 0,
          usedComputeMinutes: 0,
          currentPeriodEndMs: null,
        });

        const redeemAfterExpiry = await apiJson(server.baseUrl, '/api/v1/billing/redeem', {
          method: 'POST',
          token: aliceToken,
          body: { code: extraProCode },
        });
        expect(redeemAfterExpiry.status).toBe(200);
        expect(redeemAfterExpiry.json.data.subscription.planId).toBe('pro');

        // Admin grant by usernameOrEmail works for Pro, Max, and Free
        const grantMax = await apiJson(server.baseUrl, '/api/v1/billing/admin/grants', {
          method: 'POST',
          headers: { 'x-wisle-admin-token': adminToken },
          body: {
            usernameOrEmail: 'sub_charlie@example.com',
            planId: 'max',
            durationDays: 30,
            note: 'VIP grant',
          },
        });
        expect(grantMax.status).toBe(200);
        expect(grantMax.json.data.subscription).toMatchObject({
          planId: 'max',
          includedComputeMinutes: 45000,
          source: 'admin_grant',
        });

        const grantFree = await apiJson(server.baseUrl, '/api/v1/billing/admin/grants', {
          method: 'POST',
          headers: { 'x-wisle-admin-token': adminToken },
          body: {
            userId: regC.json.data.user.id,
            planId: 'free',
          },
        });
        expect(grantFree.status).toBe(200);
        expect(grantFree.json.data.subscription.planId).toBe('free');
      },
    );
  });

  it('enforces zero-cloud-compute gates for Free users across runtime, HTTP/WS proxy, Mobile Gateway, handoff, bundle, and credentials', async () => {
    const adminToken = 'gate_admin_token_001';
    const { executor } = createFakeDockerExecutor();
    let nextPort = 49200;

    await withTempCloudServer(
      {
        config: {
          serverMode: 'official',
          authMethods: ['password', 'pkce'],
          defaultExecutionMode: 'cloud_sandbox',
          subscriptionEnforce: true,
          adminApiToken: adminToken,
        },
        dockerDriverOptions: {
          watchIntervalMs: 0,
          portAllocator: async () => {
            nextPort += 1;
            return nextPort;
          },
          healthProbe: async () => true,
          executor,
        },
      },
      async ({ server }) => {
        const reg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
          method: 'POST',
          body: { username: 'gatefree', email: 'gatefree@example.com', password: 'password123' },
        });
        const token = reg.json.data.accessToken as string;
        const userId = reg.json.data.user.id as string;
        const spaceId = reg.json.data.defaultSpace.id as string;

        // 1. Runtime start & wake blocked with 402 SUBSCRIPTION_REQUIRED
        const startFree = await apiJson(server.baseUrl, `/api/v1/spaces/${spaceId}/runtime/start`, {
          method: 'POST',
          token,
          body: { mode: 'cloud_sandbox' },
        });
        expect(startFree.status).toBe(402);
        expect(startFree.json.error.code).toBe('SUBSCRIPTION_REQUIRED');

        const wakeFree = await apiJson(server.baseUrl, `/api/v1/spaces/${spaceId}/runtime/wake`, {
          method: 'POST',
          token,
        });
        expect(wakeFree.status).toBe(402);
        expect(wakeFree.json.error.code).toBe('SUBSCRIPTION_REQUIRED');

        // 2. HTTP Space proxy bypass blocked with 402 SUBSCRIPTION_REQUIRED
        const proxyHttp = await fetch(`${server.baseUrl}/spaces/${spaceId}/api/session/list`, {
          method: 'POST',
          headers: {
            authorization: `Bearer ${token}`,
            'content-type': 'application/json',
          },
          body: JSON.stringify({}),
        });
        expect(proxyHttp.status).toBe(402);
        const proxyJson = (await proxyHttp.json()) as any;
        expect(proxyJson.error.code).toBe('SUBSCRIPTION_REQUIRED');

        // 3. WS Space proxy (/spaces/:id/api/remote.mux) blocked cleanly with 4402 SUBSCRIPTION_REQUIRED
        const muxWs = new WebSocket(`${server.wsBaseUrl}/spaces/${spaceId}/api/remote.mux`, [
          'wisle.v1',
          `bearer.${token}`,
        ]);
        const muxClose = await waitForWsClose(muxWs);
        expect(muxClose.code).toBe(4402);
        expect(muxClose.reason).toBe('SUBSCRIPTION_REQUIRED');

        // 4. Mobile Gateway (/mobile/v2/ws) does NOT bypass or swallow SUBSCRIPTION_REQUIRED
        const mobWs = new WebSocket(`${server.wsBaseUrl}/mobile/v2/ws`, {
          headers: { authorization: `Bearer ${token}` },
        });
        await waitForWsOpen(mobWs);
        const mobRespPromise = nextWsJson(
          mobWs,
          (m) => m.type === 'dshd.host.rpc.response' && m.payload?.requestId === 'mob_gate_1',
        );
        mobWs.send(
          JSON.stringify({
            type: 'dshd.host.rpc.request',
            requestId: 'mob_gate_1',
            method: 'session.create',
            payload: { title: 'Blocked Free Cloud' },
          }),
        );
        const mobResp = await mobRespPromise;
        expect(mobResp.payload.ok).toBe(false);
        expect(mobResp.payload.code).toBe('SUBSCRIPTION_REQUIRED');
        mobWs.close();

        // 5. Space sandbox-config blocked for Free user
        const freeCfg = await apiJson(
          server.baseUrl,
          `/api/v1/spaces/${spaceId}/sandbox-config`,
          {
            method: 'PATCH',
            token,
            body: { machineSize: 'm_2c4g' },
          },
        );
        expect(freeCfg.status).toBe(402);
        expect(freeCfg.json.error.code).toBe('SUBSCRIPTION_REQUIRED');

        // 6. Handoff stage & pack upload blocked with 402 SUBSCRIPTION_REQUIRED
        const stageFree = await apiJson(server.baseUrl, `/api/v1/spaces/${spaceId}/handoffs`, {
          method: 'POST',
          token,
          body: {
            logicalRepoKey: 'github.com/wisle/app',
            branch: 'main',
            baseCommitSha: 'abc1234',
            patchPayload: 'diff --git a/x b/x',
          },
        });
        expect(stageFree.status).toBe(402);
        expect(stageFree.json.error.code).toBe('SUBSCRIPTION_REQUIRED');

        const packPayload = Buffer.from('PACK0001');
        const packFree = await apiJson(
          server.baseUrl,
          `/api/v1/handoffs/hnd_free_1/pack?spaceId=${spaceId}`,
          {
            method: 'POST',
            token,
            body: {
              packBase64: packPayload.toString('base64'),
              sha256: createHash('sha256').update(packPayload).digest('hex'),
            },
          },
        );
        expect(packFree.status).toBe(402);
        expect(packFree.json.error.code).toBe('SUBSCRIPTION_REQUIRED');

        // 7. Bundle export, import, and CAS blob upload blocked with 402 SUBSCRIPTION_REQUIRED
        const sessionRes = await apiJson(server.baseUrl, `/api/v1/spaces/${spaceId}/sessions`, {
          method: 'POST',
          token,
          body: { title: 'Local Session' },
        });
        expect(sessionRes.status).toBe(201);
        const sessionId = sessionRes.json.data.sessionId as string;

        const exportFree = await apiJson(
          server.baseUrl,
          `/api/v1/spaces/${spaceId}/sessions/${sessionId}/export`,
          { token },
        );
        expect(exportFree.status).toBe(402);
        expect(exportFree.json.error.code).toBe('SUBSCRIPTION_REQUIRED');

        const signedBundle = makeSignedTestBundle(spaceId);
        const importFree = await apiJson(
          server.baseUrl,
          `/api/v1/spaces/${spaceId}/sessions/import`,
          {
            method: 'POST',
            token,
            body: signedBundle,
          },
        );
        expect(importFree.status).toBe(402);
        expect(importFree.json.error.code).toBe('SUBSCRIPTION_REQUIRED');

        const blobBytes = Buffer.from('hello-blob');
        const blobSha = createHash('sha256').update(blobBytes).digest('hex');
        const blobPutFree = await fetch(
          `${server.baseUrl}/api/v1/spaces/${spaceId}/attachments/blobs/${blobSha}`,
          {
            method: 'PUT',
            headers: {
              authorization: `Bearer ${token}`,
              'content-type': 'application/octet-stream',
            },
            body: blobBytes,
          },
        );
        expect(blobPutFree.status).toBe(402);

        // 8. Credential cap: Free allows 10, blocks 11th with 403 PLAN_LIMIT_EXCEEDED
        const createdCredIds: string[] = [];
        for (let i = 0; i < 10; i += 1) {
          const cRes = await apiJson(server.baseUrl, '/api/v1/credentials', {
            method: 'POST',
            token,
            body: {
              scope: 'personal',
              provider: 'deepseek',
              authKind: 'api_key',
              label: `Key ${i}`,
              secret: { apiKey: `sk-free-key-${i}` },
            },
          });
          expect(cRes.status).toBe(201);
          createdCredIds.push(cRes.json.data.id as string);
        }

        const cred11 = await apiJson(server.baseUrl, '/api/v1/credentials', {
          method: 'POST',
          token,
          body: {
            scope: 'personal',
            provider: 'openai',
            authKind: 'api_key',
            label: 'Key 11 Blocked',
            secret: { apiKey: 'sk-free-key-11' },
          },
        });
        expect(cred11.status).toBe(403);
        expect(cred11.json.error.code).toBe('PLAN_LIMIT_EXCEEDED');

        // Updating existing credential still works at cap
        const credUpdate = await apiJson(server.baseUrl, '/api/v1/credentials', {
          method: 'POST',
          token,
          body: {
            id: createdCredIds[0],
            scope: 'personal',
            provider: 'deepseek',
            authKind: 'api_key',
            label: 'Key 0 Updated',
            secret: { apiKey: 'sk-free-key-0-new' },
          },
        });
        expect(credUpdate.status).toBe(201);

        // Grant Pro -> 11th credential, handoff, bundle, and cumulative 5GB cap enforcement
        await apiJson(server.baseUrl, '/api/v1/billing/admin/grants', {
          method: 'POST',
          headers: { 'x-wisle-admin-token': adminToken },
          body: { userId, planId: 'pro', durationDays: 30 },
        });

        const cred11Pro = await apiJson(server.baseUrl, '/api/v1/credentials', {
          method: 'POST',
          token,
          body: {
            scope: 'personal',
            provider: 'openai',
            authKind: 'api_key',
            label: 'Key 11 Allowed On Pro',
            secret: { apiKey: 'sk-pro-key-11' },
          },
        });
        expect(cred11Pro.status).toBe(201);

        const stagePro = await apiJson(server.baseUrl, `/api/v1/spaces/${spaceId}/handoffs`, {
          method: 'POST',
          token,
          body: {
            logicalRepoKey: 'github.com/wisle/app',
            branch: 'main',
            baseCommitSha: 'abc1234',
            patchPayload: 'diff --git a/x b/x',
          },
        });
        expect(stagePro.status).toBe(201);

        const importPro = await apiJson(
          server.baseUrl,
          `/api/v1/spaces/${spaceId}/sessions/import`,
          {
            method: 'POST',
            token,
            body: signedBundle,
          },
        );
        expect(importPro.status).toBe(201);

        // Cumulative bundle storage GB cap (Pro = 5 GB): seed existing bundle near 5 GB cap, verify 403 PLAN_LIMIT_EXCEEDED, then upgrade to Max (20 GB) and succeed
        if (server.ctx.dbHandle.dialect !== 'sqlite') throw new Error('Expected sqlite');
        server.ctx.dbHandle.rawSqlite
          .prepare('UPDATE session_bundles SET byte_size = ? WHERE id = ?')
          .run(5 * 1024 * 1024 * 1024 - 10, importPro.json.data.bundleId);

        const capBlockedExport = await apiJson(
          server.baseUrl,
          `/api/v1/spaces/${spaceId}/sessions/${sessionId}/export`,
          { token },
        );
        expect(capBlockedExport.status).toBe(403);
        expect(capBlockedExport.json.error.code).toBe('PLAN_LIMIT_EXCEEDED');

        await apiJson(server.baseUrl, '/api/v1/billing/admin/grants', {
          method: 'POST',
          headers: { 'x-wisle-admin-token': adminToken },
          body: { userId, planId: 'max', durationDays: 30 },
        });
        const exportMax = await apiJson(
          server.baseUrl,
          `/api/v1/spaces/${spaceId}/sessions/${sessionId}/export`,
          { token },
        );
        expect(exportMax.status).toBe(200);
      },
    );
  });

  it('enforces sandbox concurrency, RBAC on sandbox-config, container recreation preserving volume on machineSize change, and deterministic compute minute + overage settlement', async () => {
    const adminToken = 'runtime_admin_token_002';
    const { executor, docker } = createFakeDockerExecutor();
    let nextPort = 49300;
    let fakeNow = 1_700_000_000_000;

    // Tiny upstream healthz + /_wisle/bootstrap server so DockerSandboxDriver enters running cleanly
    const fakeUpstream = createHttpServer((req, res) => {
      if (req.url === '/healthz') {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ ok: true }));
        return;
      }
      if (req.url === '/_wisle/bootstrap') {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ ok: true }));
        return;
      }
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ ok: true }));
    });
    await new Promise<void>((resolve) => fakeUpstream.listen(0, '127.0.0.1', resolve));
    const upstreamPort = (fakeUpstream.address() as AddressInfo).port;

    try {
      await withTempCloudServer(
        {
          now: () => fakeNow,
          config: {
            serverMode: 'official',
            authMethods: ['password', 'pkce'],
            defaultExecutionMode: 'cloud_sandbox',
            subscriptionEnforce: true,
            adminApiToken: adminToken,
            runnerIdleTimeoutMs: 300_000,
            sandboxWatchIntervalMs: 0,
            runnerCrashBackoffMs: 20,
            runnerMaxCrashRestarts: 0,
          },
          dockerDriverOptions: {
            watchIntervalMs: 0,
            now: () => fakeNow,
            portAllocator: async () => {
              nextPort += 1;
              return upstreamPort;
            },
            executor,
          },
        },
        async ({ server }) => {
          const ownerReg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
            method: 'POST',
            body: { username: 'rt_owner', email: 'rt_owner@example.com', password: 'password123' },
          });
          const memberReg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
            method: 'POST',
            body: { username: 'rt_member', email: 'rt_member@example.com', password: 'password123' },
          });
          const ownerToken = ownerReg.json.data.accessToken as string;
          const ownerId = ownerReg.json.data.user.id as string;
          const space1 = ownerReg.json.data.defaultSpace.id as string;
          const memberToken = memberReg.json.data.accessToken as string;
          const memberId = memberReg.json.data.user.id as string;

          // Grant Pro to owner (1 concurrent sandbox, 18,000 mins)
          await apiJson(server.baseUrl, '/api/v1/billing/admin/grants', {
            method: 'POST',
            headers: { 'x-wisle-admin-token': adminToken },
            body: { userId: ownerId, planId: 'pro', durationDays: 30 },
          });

          const space2Res = await apiJson(server.baseUrl, '/api/v1/spaces', {
            method: 'POST',
            token: ownerToken,
            body: { name: 'Team Space 2', maxMembers: 5 },
          });
          const space2 = space2Res.json.data.id as string;
          await apiJson(server.baseUrl, `/api/v1/spaces/${space2}/members`, {
            method: 'POST',
            token: ownerToken,
            body: { userId: memberId, role: 'member' },
          });

          // Member cannot change sandbox-config (403 RBAC)
          const memberPatch = await apiJson(
            server.baseUrl,
            `/api/v1/spaces/${space2}/sandbox-config`,
            {
              method: 'PATCH',
              token: memberToken,
              body: { machineSize: 'm_2c4g' },
            },
          );
          expect(memberPatch.status).toBe(403);
          expect(memberPatch.json.error.code).toBe('RBAC_SPACE_ACCESS_DENIED');

          // 1. Start Space 1 with default s_1c2g
          const start1 = await apiJson(server.baseUrl, `/api/v1/spaces/${space1}/runtime/start`, {
            method: 'POST',
            token: ownerToken,
            body: { mode: 'cloud_sandbox' },
          });
          expect(start1.status).toBe(200);
          expect(start1.json.data.machineSize).toBe('s_1c2g');
          const runCmd1 = docker.commands.find(
            (c) => c[0] === 'run' && c.includes(`wisle-sbx-${space1}`),
          )!;
          expect(runCmd1).toContain('--cpus=1');
          expect(runCmd1).toContain('--memory=2g');
          expect(runCmd1).toContain('--pids-limit=256');
          expect(runCmd1).toContain('wisle.machine_size=s_1c2g');

          // Pro concurrency cap (1): starting Space 2 fails with 403 PLAN_LIMIT_EXCEEDED
          const start2Blocked = await apiJson(
            server.baseUrl,
            `/api/v1/spaces/${space2}/runtime/start`,
            {
              method: 'POST',
              token: ownerToken,
              body: { mode: 'cloud_sandbox' },
            },
          );
          expect(start2Blocked.status).toBe(403);
          expect(start2Blocked.json.error.code).toBe('PLAN_LIMIT_EXCEEDED');

          // Advance fake clock by 90 seconds -> stop Space 1 -> deducts Math.ceil(90/60) * 1 = 2 minutes
          fakeNow += 90_000;
          const stop1 = await apiJson(server.baseUrl, `/api/v1/spaces/${space1}/runtime/stop`, {
            method: 'POST',
            token: ownerToken,
          });
          expect(stop1.status).toBe(200);
          expect(stop1.json.data.state).toBe('sleeping');

          // Calling stop again on already sleeping container must NOT double-bill
          await apiJson(server.baseUrl, `/api/v1/spaces/${space1}/runtime/stop`, {
            method: 'POST',
            token: ownerToken,
          });

          const subAfterStop1 = await apiJson(server.baseUrl, '/api/v1/billing/subscription', {
            token: ownerToken,
          });
          expect(subAfterStop1.json.data.usedComputeMinutes).toBe(2);
          expect(subAfterStop1.json.data.remainingComputeMinutes).toBe(17998);

          // Switch Space 1 to m_2c4g while sleeping, then wake -> removes stopped container, creates new m_2c4g container preserving volume
          const patch1 = await apiJson(
            server.baseUrl,
            `/api/v1/spaces/${space1}/sandbox-config`,
            {
              method: 'PATCH',
              token: ownerToken,
              body: { machineSize: 'm_2c4g' },
            },
          );
          expect(patch1.status).toBe(200);
          expect(patch1.json.data.sandboxMachineSize).toBe('m_2c4g');

          const cmdCountBeforeWake = docker.commands.length;
          const wake1 = await apiJson(server.baseUrl, `/api/v1/spaces/${space1}/runtime/wake`, {
            method: 'POST',
            token: ownerToken,
          });
          expect(wake1.status).toBe(200);
          expect(wake1.json.data.machineSize).toBe('m_2c4g');
          const wakeCmds = docker.commands.slice(cmdCountBeforeWake);
          expect(wakeCmds.some((c) => c[0] === 'rm' && c.includes(`wisle-sbx-${space1}`))).toBe(true);
          const newRunCmd = wakeCmds.find((c) => c[0] === 'run')!;
          expect(newRunCmd).toContain('--cpus=2');
          expect(newRunCmd).toContain('--memory=4g');
          expect(newRunCmd).toContain('--pids-limit=512');
          expect(newRunCmd).toContain('wisle.machine_size=m_2c4g');
          expect(newRunCmd).toContain(`wisle_space_${space1}:/home/wisle/.dsh`);

          // Advance 300_000ms (5 min idle) -> idle sweep evicts to sleeping and bills Math.ceil(300/60) * 2 = 10 normalized mins
          fakeNow += 300_000;
          const dockerDriver = server.ctx.services.runtime.getDockerDriver()!;
          const evicted = await dockerDriver.sweepIdleSandboxes();
          expect(evicted).toBe(1);
          expect(dockerDriver.getLiveDescriptor(space1)?.state).toBe('sleeping');

          const subAfterIdle = await apiJson(server.baseUrl, '/api/v1/billing/subscription', {
            token: ownerToken,
          });
          expect(subAfterIdle.json.data.usedComputeMinutes).toBe(12); // 2 + 10

          // Wake again without changing machineSize -> reuses existing container via `docker start`
          const cmdCountReuse = docker.commands.length;
          await apiJson(server.baseUrl, `/api/v1/spaces/${space1}/runtime/wake`, {
            method: 'POST',
            token: ownerToken,
          });
          const reuseCmds = docker.commands.slice(cmdCountReuse);
          expect(reuseCmds.some((c) => c[0] === 'start')).toBe(true);
          expect(reuseCmds.some((c) => c[0] === 'rm')).toBe(false);

          // Unexpected exit settles cleanly once
          fakeNow += 90_000; // 2 raw min * 2x = 4 normalized mins -> total 16
          const crashC1 = docker.containers.get(`wisle-sbx-${space1}`)!;
          crashC1.running = false;
          crashC1.status = 'exited';
          await dockerDriver.watchSandboxes();
          await dockerDriver.watchSandboxes(); // second watch must not double-bill
          const subAfterCrash = await apiJson(server.baseUrl, '/api/v1/billing/subscription', {
            token: ownerToken,
          });
          expect(subAfterCrash.json.data.usedComputeMinutes).toBe(16);

          // User JWT cannot self-topup/self-mutate billing wallet when subscriptionEnforce === true
          const selfTopupDenied = await apiJson(server.baseUrl, '/api/v1/billing/topup', {
            method: 'POST',
            token: ownerToken,
            body: { amountCents: 100, idempotencyKey: 'self_denied_1' },
          });
          expect(selfTopupDenied.status).toBe(403);
          expect(selfTopupDenied.json.error.code).toBe('AUTH_FORBIDDEN');

          const selfQuotaDenied = await apiJson(server.baseUrl, '/api/v1/billing/quota', {
            method: 'POST',
            token: ownerToken,
            body: { status: 'active' },
          });
          expect(selfQuotaDenied.status).toBe(403);
          expect(selfQuotaDenied.json.error.code).toBe('AUTH_FORBIDDEN');

          // Admin top up 100 USD cents, set usedComputeMinutes to 17998 (2 remaining), run m_2c4g for 31 min (62 normalized mins)
          // -> consumes 2 remaining included + 60 overage mins = Math.ceil(60 * 5 / 60) = 5 USD cents!
          const adminTopup = await apiJson(server.baseUrl, '/api/v1/billing/topup', {
            method: 'POST',
            headers: { 'x-wisle-admin-token': adminToken },
            body: { ownerUserId: ownerId, amountCents: 100, idempotencyKey: 'overage_topup_1' },
          });
          expect(adminTopup.status).toBe(200);
          if (server.ctx.dbHandle.dialect !== 'sqlite') throw new Error('Expected sqlite');
          server.ctx.dbHandle.rawSqlite
            .prepare('UPDATE subscriptions SET used_compute_minutes = 17998 WHERE owner_user_id = ?')
            .run(ownerId);

          await apiJson(server.baseUrl, `/api/v1/spaces/${space1}/runtime/start`, {
            method: 'POST',
            token: ownerToken,
            body: { mode: 'cloud_sandbox' },
          });
          fakeNow += 31 * 60_000;
          await apiJson(server.baseUrl, `/api/v1/spaces/${space1}/runtime/stop`, {
            method: 'POST',
            token: ownerToken,
          });

          const afterOverageAcc = await apiJson(server.baseUrl, '/api/v1/billing/account', {
            token: ownerToken,
          });
          expect(afterOverageAcc.json.data.balanceCents).toBe(95);
          expect(afterOverageAcc.json.data.usedThisPeriodCents).toBe(5);
          expect(afterOverageAcc.json.data.subscription.usedComputeMinutes).toBe(18000);
          expect(afterOverageAcc.json.data.subscription.remainingComputeMinutes).toBe(0);

          // User JWT cannot call /usage in enforced mode; admin drains remaining 95 cents -> 0 remaining minutes + 0 balance -> runtime/start blocked with 402 QUOTA_EXCEEDED
          const selfUsageDenied = await apiJson(server.baseUrl, '/api/v1/billing/usage', {
            method: 'POST',
            token: ownerToken,
            body: { costCents: 95, idempotencyKey: 'self_usage_denied' },
          });
          expect(selfUsageDenied.status).toBe(403);
          await apiJson(server.baseUrl, '/api/v1/billing/usage', {
            method: 'POST',
            headers: { 'x-wisle-admin-token': adminToken },
            body: { ownerUserId: ownerId, costCents: 95, idempotencyKey: 'drain_rest' },
          });
          const emptyWalletStart = await apiJson(
            server.baseUrl,
            `/api/v1/spaces/${space1}/runtime/start`,
            {
              method: 'POST',
              token: ownerToken,
              body: { mode: 'cloud_sandbox' },
            },
          );
          expect(emptyWalletStart.status).toBe(402);
          expect(emptyWalletStart.json.error.code).toBe('QUOTA_EXCEEDED');

          // Upgrade to Max (3 concurrent sandboxes) + closeAll settlement check
          await apiJson(server.baseUrl, '/api/v1/billing/admin/grants', {
            method: 'POST',
            headers: { 'x-wisle-admin-token': adminToken },
            body: { userId: ownerId, planId: 'max', durationDays: 30 },
          });
          const space3Res = await apiJson(server.baseUrl, '/api/v1/spaces', {
            method: 'POST',
            token: ownerToken,
            body: { name: 'Team Space 3', maxMembers: 5 },
          });
          const space4Res = await apiJson(server.baseUrl, '/api/v1/spaces', {
            method: 'POST',
            token: ownerToken,
            body: { name: 'Team Space 4', maxMembers: 5 },
          });
          const space3 = space3Res.json.data.id as string;
          const space4 = space4Res.json.data.id as string;

          expect(
            (
              await apiJson(server.baseUrl, `/api/v1/spaces/${space1}/runtime/start`, {
                method: 'POST',
                token: ownerToken,
              })
            ).status,
          ).toBe(200);
          expect(
            (
              await apiJson(server.baseUrl, `/api/v1/spaces/${space2}/runtime/start`, {
                method: 'POST',
                token: ownerToken,
              })
            ).status,
          ).toBe(200);
          expect(
            (
              await apiJson(server.baseUrl, `/api/v1/spaces/${space3}/runtime/start`, {
                method: 'POST',
                token: ownerToken,
              })
            ).status,
          ).toBe(200);
          const space4Blocked = await apiJson(
            server.baseUrl,
            `/api/v1/spaces/${space4}/runtime/start`,
            {
              method: 'POST',
              token: ownerToken,
            },
          );
          expect(space4Blocked.status).toBe(403);
          expect(space4Blocked.json.error.code).toBe('PLAN_LIMIT_EXCEEDED');

          // Concurrent start race guard: stop space3, then grant Pro (cap 1) and stop space1 & space2, fire space1 + space2 simultaneously
          await apiJson(server.baseUrl, `/api/v1/spaces/${space1}/runtime/stop`, {
            method: 'POST',
            token: ownerToken,
          });
          await apiJson(server.baseUrl, `/api/v1/spaces/${space2}/runtime/stop`, {
            method: 'POST',
            token: ownerToken,
          });
          await apiJson(server.baseUrl, `/api/v1/spaces/${space3}/runtime/stop`, {
            method: 'POST',
            token: ownerToken,
          });
          await apiJson(server.baseUrl, '/api/v1/billing/admin/grants', {
            method: 'POST',
            headers: { 'x-wisle-admin-token': adminToken },
            body: { userId: ownerId, planId: 'pro', durationDays: 30 },
          });
          const [race1, race2] = await Promise.all([
            apiJson(server.baseUrl, `/api/v1/spaces/${space1}/runtime/start`, {
              method: 'POST',
              token: ownerToken,
            }),
            apiJson(server.baseUrl, `/api/v1/spaces/${space2}/runtime/start`, {
              method: 'POST',
              token: ownerToken,
            }),
          ]);
          const statuses = [race1.status, race2.status].sort();
          expect(statuses).toEqual([200, 403]);
        },
      );
    } finally {
      await new Promise<void>((resolve) => fakeUpstream.close(() => resolve()));
    }
  });

  it('bills CNY overage rates accurately (¥0.35/h for 1C2G, ¥0.70/h for 2C4G) and settles once on closeAll', async () => {
    const adminToken = 'cny_admin_token';
    const { executor } = createFakeDockerExecutor();
    let fakeNow = 1_700_100_000_000;

    const fakeUpstream = createHttpServer((_req, res) => {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ ok: true }));
    });
    await new Promise<void>((resolve) => fakeUpstream.listen(0, '127.0.0.1', resolve));
    const upstreamPort = (fakeUpstream.address() as AddressInfo).port;

    try {
      await withTempCloudServer(
        {
          now: () => fakeNow,
          config: {
            serverMode: 'official',
            authMethods: ['password', 'pkce'],
            defaultExecutionMode: 'cloud_sandbox',
            subscriptionEnforce: true,
            adminApiToken: adminToken,
            billingDefaultCurrency: 'CNY',
            runnerIdleTimeoutMs: 0,
            sandboxWatchIntervalMs: 0,
          },
          dockerDriverOptions: {
            watchIntervalMs: 0,
            now: () => fakeNow,
            portAllocator: async () => upstreamPort,
            executor,
          },
        },
        async ({ server }) => {
          const reg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
            method: 'POST',
            body: { username: 'cny_user', email: 'cny@example.com', password: 'password123' },
          });
          const token = reg.json.data.accessToken as string;
          const userId = reg.json.data.user.id as string;
          const spaceId = reg.json.data.defaultSpace.id as string;

          await apiJson(server.baseUrl, '/api/v1/billing/admin/grants', {
            method: 'POST',
            headers: { 'x-wisle-admin-token': adminToken },
            body: { userId, planId: 'pro', durationDays: 30 },
          });
          await apiJson(server.baseUrl, '/api/v1/billing/topup', {
            method: 'POST',
            headers: { 'x-wisle-admin-token': adminToken },
            body: { ownerUserId: userId, amountCents: 200, currency: 'CNY', idempotencyKey: 'cny_topup_1' },
          });
          await apiJson(server.baseUrl, `/api/v1/spaces/${spaceId}/sandbox-config`, {
            method: 'PATCH',
            token,
            body: { machineSize: 'm_2c4g' },
          });

          // Exhaust included minutes completely so next session is 100% overage
          if (server.ctx.dbHandle.dialect !== 'sqlite') throw new Error('Expected sqlite');
          server.ctx.dbHandle.rawSqlite
            .prepare('UPDATE subscriptions SET used_compute_minutes = 18000 WHERE owner_user_id = ?')
            .run(userId);

          await apiJson(server.baseUrl, `/api/v1/spaces/${spaceId}/runtime/start`, {
            method: 'POST',
            token,
            body: { mode: 'cloud_sandbox' },
          });

          // Run 60 real minutes on m_2c4g -> 120 normalized minutes -> CNY 70 cents (¥0.70/h)
          fakeNow += 60 * 60_000;
          await server.ctx.services.runtime.closeAll();

          const balRow = server.ctx.dbHandle.rawSqlite
            .prepare('SELECT balance_cents, used_this_period_cents FROM billing_accounts WHERE owner_user_id = ?')
            .get(userId) as { balance_cents: number; used_this_period_cents: number };
          expect(balRow.balance_cents).toBe(130);
          expect(balRow.used_this_period_cents).toBe(70);
        },
      );
    } finally {
      await new Promise<void>((resolve) => fakeUpstream.close(() => resolve()));
    }
  });

  it('keeps self-hosted mode unrestricted, migrates legacy SQLite DBs, and runs PostgreSQL migration 0005 idempotently', async () => {
    // 1. Self-hosted mode (subscriptionEnforce === false) allows >10 creds, handoff, bundle, and cloud_sandbox on Free
    const { executor } = createFakeDockerExecutor();
    await withTempCloudServer(
      {
        dockerDriverOptions: {
          watchIntervalMs: 0,
          portAllocator: async () => 49411,
          healthProbe: async () => true,
          executor,
        },
      },
      async ({ server }) => {
        const reg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
          method: 'POST',
          body: { username: 'sh_free', email: 'sh_free@example.com', password: 'password123' },
        });
        const token = reg.json.data.accessToken as string;
        const spaceId = reg.json.data.defaultSpace.id as string;

        for (let i = 0; i < 12; i += 1) {
          const c = await apiJson(server.baseUrl, '/api/v1/credentials', {
            method: 'POST',
            token,
            body: {
              scope: 'personal',
              provider: 'deepseek',
              authKind: 'api_key',
              label: `SH Key ${i}`,
              secret: { apiKey: `sk-sh-${i}` },
            },
          });
          expect(c.status).toBe(201);
        }

        const h = await apiJson(server.baseUrl, `/api/v1/spaces/${spaceId}/handoffs`, {
          method: 'POST',
          token,
          body: {
            logicalRepoKey: 'github.com/wisle/selfhost',
            branch: 'main',
            baseCommitSha: '123456',
            patchPayload: 'diff',
          },
        });
        expect(h.status).toBe(201);

        const sbx = await apiJson(server.baseUrl, `/api/v1/spaces/${spaceId}/runtime/start`, {
          method: 'POST',
          token,
          body: { mode: 'cloud_sandbox' },
        });
        expect(sbx.status).toBe(200);
      },
    );

    // 2. Legacy SQLite migration adding spaces.sandbox_machine_size + subscription tables
    const tmpDir = mkdtempSync(join(tmpdir(), 'wisle-sub-sqlite-mig-'));
    const legacySqlite = join(tmpDir, 'legacy.sqlite');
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
        { config: { sqlitePath: legacySqlite, billingEnabled: true } },
        async ({ server }) => {
        const reg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
          method: 'POST',
          body: { username: 'mig_user', email: 'mig@example.com', password: 'password123' },
        });
        expect(reg.status).toBe(201);
        expect(reg.json.data.defaultSpace.sandboxMachineSize).toBe('s_1c2g');
        const sub = await apiJson(server.baseUrl, '/api/v1/billing/subscription', {
          token: reg.json.data.accessToken,
        });
        expect(sub.status).toBe(200);
        expect(sub.json.data.planId).toBe('free');
      });
    } finally {
      rmSync(tmpDir, { recursive: true, force: true });
    }

    // 3. PostgreSQL 0005_subscription_system migration & pgSchema verification
    const { pool, tables, indexes, executedDdl } = createMockPgPool();
    expect(PG_CORE_MIGRATIONS.map((m) => m.id)).toContain('0005_subscription_system');
    const first = await runPgMigrations(pool);
    expect(first.applied).toEqual(PG_CORE_MIGRATIONS.map((m) => m.id));
    expect(tables.has('subscriptions')).toBe(true);
    expect(tables.has('redemption_codes')).toBe(true);
    expect(tables.has('subscription_redemptions')).toBe(true);
    expect(tables.has('space_attachment_blobs')).toBe(true);
    expect(tables.has('pending_sandbox_settlements')).toBe(true);
    expect(tables.has('subscription_periods')).toBe(true);
    expect(indexes.has('subscriptions_owner_uq')).toBe(true);
    expect(indexes.has('redemption_codes_hash_uq')).toBe(true);
    expect(indexes.has('subscription_redemptions_code_user_uq')).toBe(true);
    expect(indexes.has('space_attachment_blobs_owner_idx')).toBe(true);
    expect(indexes.has('subscription_periods_owner_start_idx')).toBe(true);
    expect(
      executedDdl.some((stmt) =>
        stmt.includes('ALTER TABLE spaces ADD COLUMN IF NOT EXISTS sandbox_machine_size'),
      ),
    ).toBe(true);
    expect(
      executedDdl.some((stmt) =>
        stmt.includes('ALTER TABLE subscriptions ADD COLUMN IF NOT EXISTS overage_minutes_in_period'),
      ),
    ).toBe(true);
    expect(
      executedDdl.some((stmt) =>
        stmt.includes(
          'ALTER TABLE subscriptions ADD COLUMN IF NOT EXISTS overage_billed_cents_in_period',
        ),
      ),
    ).toBe(true);

    const second = await runPgMigrations(pool);
    expect(second.applied).toEqual([]);
    expect(second.skipped).toEqual(PG_CORE_MIGRATIONS.map((m) => m.id));

    const pgHandle = await initializeDatabaseFromConfig(
      createConfig({
        dbDialect: 'postgresql',
        databaseUrl: 'postgresql://wisle:secret@127.0.0.1:5432/wisle_cloud',
      }),
      { pgPool: pool },
    );
    if (pgHandle.dialect !== 'postgresql') throw new Error('Expected postgresql');
    const now = Date.now();
    await pgHandle.db.insert(pgSchema.pgSubscriptions).values({
      id: 'sub_pg_1',
      ownerUserId: 'usr_pg_1',
      planId: 'pro',
      status: 'active',
      billingCycle: 'monthly',
      source: 'redeem_code',
      includedComputeMinutes: 18000,
      usedComputeMinutes: 0,
      currentPeriodStartMs: now,
      currentPeriodEndMs: now + 30 * 86_400_000,
      createdAtMs: now,
      updatedAtMs: now,
    });
    const rows = await pgHandle.db
      .select()
      .from(pgSchema.pgSubscriptions)
      .where(eq(pgSchema.pgSubscriptions.ownerUserId, 'usr_pg_1'));
    expect(rows).toHaveLength(1);
    expect(rows[0]!.planId).toBe('pro');
    await pgHandle.close();
  });

  it('hardens MobileGateway mux/git/running-container gates, bans self_hosted_process in enforced mode, and keeps control-plane RPCs accessible', async () => {
    const adminToken = 'mob_hardening_admin';
    const { executor } = createFakeDockerExecutor();
    const fakeUpstream = createHttpServer((_req, res) => {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ ok: true }));
    });
    await new Promise<void>((resolve) => fakeUpstream.listen(0, '127.0.0.1', resolve));
    const upstreamPort = (fakeUpstream.address() as AddressInfo).port;

    try {
      // Config defaults to cloud_sandbox whenever subscriptionEnforce === true
      const enforcedCfg = createConfig({ subscriptionEnforce: true });
      expect(enforcedCfg.defaultExecutionMode).toBe('cloud_sandbox');
      expect(enforcedCfg.sandboxBillingTickMs).toBe(60_000);

      await withTempCloudServer(
        {
          config: {
            serverMode: 'official',
            authMethods: ['password', 'pkce'],
            subscriptionEnforce: true,
            adminApiToken: adminToken,
            runnerIdleTimeoutMs: 0,
            sandboxWatchIntervalMs: 0,
            sandboxBillingTickMs: 0,
          },
          dockerDriverOptions: {
            watchIntervalMs: 0,
            billingTickMs: 0,
            portAllocator: async () => upstreamPort,
            executor,
          },
        },
        async ({ server }) => {
          const reg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
            method: 'POST',
            body: { username: 'mob_hard', email: 'mob_hard@example.com', password: 'password123' },
          });
          const token = reg.json.data.accessToken as string;
          const userId = reg.json.data.user.id as string;
          const spaceId = reg.json.data.defaultSpace.id as string;

          // Explicit self_hosted_process rejected with 403 AUTH_FORBIDDEN
          const shDenied = await apiJson(server.baseUrl, `/api/v1/spaces/${spaceId}/runtime/start`, {
            method: 'POST',
            token,
            body: { mode: 'self_hosted_process' },
          });
          expect(shDenied.status).toBe(403);
          expect(shDenied.json.error.code).toBe('AUTH_FORBIDDEN');

          const mobWs = new WebSocket(`${server.wsBaseUrl}/mobile/v2/ws`, {
            headers: { authorization: `Bearer ${token}` },
          });
          await waitForWsOpen(mobWs);

          // Pure control-plane RPCs work on Free without launching a cloud sandbox
          const descP = nextWsJson(
            mobWs,
            (m) => m.type === 'dshd.host.rpc.response' && m.payload?.requestId === 'h_desc',
          );
          mobWs.send(
            JSON.stringify({
              type: 'dshd.host.rpc.request',
              requestId: 'h_desc',
              method: 'host.describe',
            }),
          );
          const descResp = await descP;
          expect(descResp.payload.ok).toBe(true);
          expect(descResp.payload.value.runtimeState).toBe('stopped');

          const credDescP = nextWsJson(
            mobWs,
            (m) => m.type === 'dshd.host.rpc.response' && m.payload?.requestId === 'c_desc',
          );
          mobWs.send(
            JSON.stringify({
              type: 'dshd.host.rpc.request',
              requestId: 'c_desc',
              method: 'credentials.describe',
            }),
          );
          expect((await credDescP).payload.ok).toBe(true);

          // Free user cannot subscribeSpaceMux (must NOT leak control-plane mux events)
          const subFailP = nextWsJson(
            mobWs,
            (m) => m.type === 'dshd.host.rpc.response' && m.payload?.requestId === 'mux_free_fail',
          );
          mobWs.send(
            JSON.stringify({
              type: 'dshd.host.mux.subscribe',
              requestId: 'mux_free_fail',
              spaceId,
            }),
          );
          const subFail = await subFailP;
          expect(subFail.payload.ok).toBe(false);
          expect(subFail.payload.code).toBe('SUBSCRIPTION_REQUIRED');

          let leakedFrame = false;
          const leakListener = (raw: WebSocket.RawData) => {
            const msg = JSON.parse(raw.toString('utf8')) as { type?: string };
            if (msg.type === 'dshd.host.mux.frame') leakedFrame = true;
          };
          mobWs.on('message', leakListener);
          server.ctx.services.session.emitMuxPayload(spaceId, { type: 'host/session-added', sessionId: 'ses_leak' });
          await new Promise((r) => setTimeout(r, 40));
          mobWs.off('message', leakListener);
          expect(leakedFrame).toBe(false);

          // Free user blocked on dshd.git.rpc.request when no device is online
          const gitFailP = nextWsJson(
            mobWs,
            (m) => m.type === 'dshd.git.rpc.response' && m.payload?.requestId === 'git_free_fail',
          );
          mobWs.send(
            JSON.stringify({
              type: 'dshd.git.rpc.request',
              requestId: 'git_free_fail',
              action: 'git-status',
              cwd: '.',
            }),
          );
          const gitFail = await gitFailP;
          expect(gitFail.payload.ok).toBe(false);
          expect(gitFail.payload.code).toBe('SUBSCRIPTION_REQUIRED');

          // Grant Pro & start runtime so container is ALREADY running, then downgrade back to Free -> running container cannot bypass MobileGateway
          await apiJson(server.baseUrl, '/api/v1/billing/admin/grants', {
            method: 'POST',
            headers: { 'x-wisle-admin-token': adminToken },
            body: { userId, planId: 'pro', durationDays: 30 },
          });
          const startRes = await apiJson(server.baseUrl, `/api/v1/spaces/${spaceId}/runtime/start`, {
            method: 'POST',
            token,
          });
          expect(startRes.status).toBe(200);

          await apiJson(server.baseUrl, '/api/v1/billing/admin/grants', {
            method: 'POST',
            headers: { 'x-wisle-admin-token': adminToken },
            body: { userId, planId: 'free' },
          });
          const downgradedRpcP = nextWsJson(
            mobWs,
            (m) => m.type === 'dshd.host.rpc.response' && m.payload?.requestId === 'rpc_after_downgrade',
          );
          mobWs.send(
            JSON.stringify({
              type: 'dshd.host.rpc.request',
              requestId: 'rpc_after_downgrade',
              method: 'session.create',
              payload: { title: 'Blocked while running' },
            }),
          );
          const downgradedRpc = await downgradedRpcP;
          expect(downgradedRpc.payload.ok).toBe(false);
          expect(downgradedRpc.payload.code).toBe('SUBSCRIPTION_REQUIRED');

          // host.describe on an already-running downgraded container returns control-plane info WITHOUT upstream summary & never cold-starts
          const descDowngradedP = nextWsJson(
            mobWs,
            (m) => m.type === 'dshd.host.rpc.response' && m.payload?.requestId === 'h_desc_down',
          );
          mobWs.send(
            JSON.stringify({
              type: 'dshd.host.rpc.request',
              requestId: 'h_desc_down',
              method: 'host.describe',
            }),
          );
          const descDowngraded = await descDowngradedP;
          expect(descDowngraded.payload.ok).toBe(true);
          expect(descDowngraded.payload.value.runtimeState).toBe('running');
          expect(descDowngraded.payload.value.upstream).toBeUndefined();

          // Stop running container so Free-with-online-device tests are clean
          await apiJson(server.baseUrl, `/api/v1/spaces/${spaceId}/runtime/stop`, {
            method: 'POST',
            token,
          });

          // Pair & connect an ONLINE device bound to a fresh Space while user is Free
          const devSpaceId = (
            await apiJson(server.baseUrl, '/api/v1/spaces', {
              method: 'POST',
              token,
              body: { name: 'Online Device Space', maxMembers: 3 },
            })
          ).json.data.id as string;

          const devReg = await apiJson(server.baseUrl, '/api/v1/devices/register', {
            method: 'POST',
            token,
            body: {
              spaceId: devSpaceId,
              name: 'Online Laptop',
              platform: 'win32',
              arch: 'x64',
              clientVersion: '0.4.0',
              protocolVersion: '1.0',
              capabilities: ['worktree', 'handoff', 'dev_loop', 'ports', 'fs', 'subprocess'],
            },
          });
          expect(devReg.status).toBe(201);
          const deviceId = devReg.json.data.deviceId as string;
          const deviceSecret = devReg.json.data.deviceSecret as string;

          const devWs = new WebSocket(`${server.wsBaseUrl}/api/v1/devices/tunnel`);
          await waitForWsOpen(devWs);
          const devAck = nextWsJson(devWs, (m) => m.type === 'device.hello_ack');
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
          await devAck;

          devWs.on('message', (raw) => {
            const msg = JSON.parse(raw.toString('utf8'));
            if (msg.type === 'rpc.request') {
              devWs.send(
                JSON.stringify({
                  type: 'rpc.response',
                  rpcId: msg.rpcId,
                  ok: true,
                  result: {
                    source: 'online_device_tunnel',
                    method: msg.method,
                    branch: 'device-branch',
                  },
                }),
              );
            }
          });

          if (server.ctx.dbHandle.dialect !== 'sqlite') throw new Error('Expected sqlite');
          server.ctx.dbHandle.rawSqlite
            .prepare(
              `INSERT OR REPLACE INTO space_runtimes (space_id, execution_mode, execution_owner_id, actor_user_id, state, runner_id, target_device_id, config_json, last_active_at_ms, updated_at_ms)
               VALUES (?, 'cloud_sandbox', ?, ?, 'stopped', '', ?, ?, ?, ?)`,
            )
            .run(
              devSpaceId,
              userId,
              userId,
              deviceId,
              JSON.stringify({
                runnerId: '',
                spaceId: devSpaceId,
                executionMode: 'cloud_sandbox',
                executionOwnerId: userId,
                actorUserId: userId,
                state: 'stopped',
                targetDeviceId: deviceId,
                lastActiveAtMs: 0,
              }),
              Date.now(),
              Date.now(),
            );

          // Online device must NOT exempt cloud session.create / session.list for Free user
          const devSessionCreateP = nextWsJson(
            mobWs,
            (m) => m.type === 'dshd.host.rpc.response' && m.payload?.requestId === 'ses_create_dev',
          );
          mobWs.send(
            JSON.stringify({
              type: 'dshd.host.rpc.request',
              requestId: 'ses_create_dev',
              spaceId: devSpaceId,
              method: 'session.create',
              payload: { title: 'Blocked even with online device' },
            }),
          );
          const devSessionCreate = await devSessionCreateP;
          expect(devSessionCreate.payload.ok).toBe(false);
          expect(devSessionCreate.payload.code).toBe('SUBSCRIPTION_REQUIRED');

          // git-status dispatches cleanly to the ONLINE device on Free plan
          const gitDeviceP = nextWsJson(
            mobWs,
            (m) => m.type === 'dshd.git.rpc.response' && m.payload?.requestId === 'git_on_device',
          );
          mobWs.send(
            JSON.stringify({
              type: 'dshd.git.rpc.request',
              requestId: 'git_on_device',
              spaceId: devSpaceId,
              action: 'git-status',
              cwd: '.',
            }),
          );
          const gitDeviceResp = await gitDeviceP;
          expect(gitDeviceResp.payload.ok).toBe(true);
          expect(gitDeviceResp.payload.value.source).toBe('online_device_tunnel');

          // Free + online device CAN subscribe to control-plane-only mux and receives control-plane frames
          const subDegP = nextWsJson(
            mobWs,
            (m) => m.type === 'dshd.host.rpc.response' && m.payload?.requestId === 'mux_deg_ok',
          );
          mobWs.send(
            JSON.stringify({
              type: 'dshd.host.mux.subscribe',
              requestId: 'mux_deg_ok',
              spaceId: devSpaceId,
            }),
          );
          expect((await subDegP).payload.ok).toBe(true);

          const muxFrameP = nextWsJson(mobWs, (m) => m.type === 'dshd.host.mux.frame');
          server.ctx.services.session.emitMuxPayload(devSpaceId, {
            type: 'host/session-added',
            sessionId: 'ses_ctrl_ok',
          });
          const delivered = await muxFrameP;
          expect(delivered.payload.envelope.payload.sessionId).toBe('ses_ctrl_ok');

          // Rapid mux unsubscribe cleans up cleanly (no leaked frame afterward)
          const unsubAckP = nextWsJson(
            mobWs,
            (m) => m.type === 'dshd.host.rpc.response' && m.payload?.requestId === 'mux_unsub_1',
          );
          mobWs.send(
            JSON.stringify({
              type: 'dshd.host.mux.unsubscribe',
              requestId: 'mux_unsub_1',
            }),
          );
          expect((await unsubAckP).payload.ok).toBe(true);

          // muxEpoch cancellation during async subscribeSpaceMux cleans up subscription without leaking frames
          let releaseEnsure!: () => void;
          const origEnsure = server.ctx.services.runtime.ensureUpstreamForSpace.bind(
            server.ctx.services.runtime,
          );
          server.ctx.services.runtime.ensureUpstreamForSpace = (async (a, s, o) => {
            await new Promise<void>((r) => {
              releaseEnsure = r;
            });
            return origEnsure(a, s, o);
          }) as typeof server.ctx.services.runtime.ensureUpstreamForSpace;

          mobWs.send(
            JSON.stringify({
              type: 'dshd.host.mux.subscribe',
              requestId: 'mux_race_sub',
              spaceId: devSpaceId,
            }),
          );
          await new Promise((r) => setTimeout(r, 20));
          const raceUnsubAckP = nextWsJson(
            mobWs,
            (m) => m.type === 'dshd.host.rpc.response' && m.payload?.requestId === 'mux_race_unsub',
          );
          mobWs.send(
            JSON.stringify({
              type: 'dshd.host.mux.unsubscribe',
              requestId: 'mux_race_unsub',
            }),
          );
          expect((await raceUnsubAckP).payload.ok).toBe(true);
          releaseEnsure?.();
          server.ctx.services.runtime.ensureUpstreamForSpace = origEnsure;
          await new Promise((r) => setTimeout(r, 30));

          let raceLeaked = false;
          const raceListener = (raw: WebSocket.RawData) => {
            const m = JSON.parse(raw.toString('utf8')) as { type?: string };
            if (m.type === 'dshd.host.mux.frame') raceLeaked = true;
          };
          mobWs.on('message', raceListener);
          server.ctx.services.session.emitMuxPayload(devSpaceId, {
            type: 'host/session-added',
            sessionId: 'ses_race_no_leak',
          });
          await new Promise((r) => setTimeout(r, 40));
          mobWs.off('message', raceListener);
          expect(raceLeaked).toBe(false);

          // Once device disconnects, git-status falls back to cloud path -> blocked with SUBSCRIPTION_REQUIRED
          const devClosed = waitForWsClose(devWs);
          devWs.close();
          await devClosed;
          await new Promise((r) => setTimeout(r, 30));

          const gitOfflineP = nextWsJson(
            mobWs,
            (m) => m.type === 'dshd.git.rpc.response' && m.payload?.requestId === 'git_after_offline',
          );
          mobWs.send(
            JSON.stringify({
              type: 'dshd.git.rpc.request',
              requestId: 'git_after_offline',
              spaceId: devSpaceId,
              action: 'git-status',
              cwd: '.',
            }),
          );
          const gitOffline = await gitOfflineP;
          expect(gitOffline.payload.ok).toBe(false);
          expect(gitOffline.payload.code).toBe('SUBSCRIPTION_REQUIRED');

          mobWs.close();
        },
      );
    } finally {
      await new Promise<void>((resolve) => fakeUpstream.close(() => resolve()));
    }
  });

  it('settles continuous ticks, evicts expired/exhausted sandboxes with WS closure, isolates periods, skips crash restarts when exhausted, and reconciles stale rows', async () => {
    const adminToken = 'tick_admin_token';
    const { executor, docker } = createFakeDockerExecutor();
    let failStopOnce = false;
    const wrappedExecutor: DockerCommandExecutor = async (bin, args, opts) => {
      if (args[0] === 'stop' && failStopOnce) {
        failStopOnce = false;
        return { stdout: '', stderr: 'transient stop failure', exitCode: 1 };
      }
      return executor(bin, args, opts);
    };

    let fakeNow = 1_700_200_000_000;
    const fakeUpstream = createHttpServer((_req, res) => {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ ok: true }));
    });
    const fakeUpWss = new WebSocketServer({ server: fakeUpstream });
    fakeUpWss.on('connection', ws => serveMuxBaselines(ws));
    await new Promise<void>((resolve) => fakeUpstream.listen(0, '127.0.0.1', resolve));
    const upstreamPort = (fakeUpstream.address() as AddressInfo).port;

    try {
      await withTempCloudServer(
        {
          now: () => fakeNow,
          config: {
            serverMode: 'official',
            authMethods: ['password', 'pkce'],
            subscriptionEnforce: true,
            adminApiToken: adminToken,
            runnerIdleTimeoutMs: 0,
            sandboxWatchIntervalMs: 0,
            sandboxBillingTickMs: 0,
            runnerCrashBackoffMs: 25,
          },
          dockerDriverOptions: {
            watchIntervalMs: 0,
            billingTickMs: 0,
            now: () => fakeNow,
            portAllocator: async () => upstreamPort,
            executor: wrappedExecutor,
          },
        },
        async ({ server }) => {
          const reg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
            method: 'POST',
            body: { username: 'tick_user', email: 'tick@example.com', password: 'password123' },
          });
          const token = reg.json.data.accessToken as string;
          const userId = reg.json.data.user.id as string;
          const spaceId = reg.json.data.defaultSpace.id as string;

          // Seed stale DB 'running' row for a second team space BEFORE creating/checking concurrent count? Let's test runtime stale reconciliation directly
          const teamRes = await apiJson(server.baseUrl, '/api/v1/spaces', {
            method: 'POST',
            token,
            body: { name: 'Stale Space', maxMembers: 5 },
          });
          const staleSpaceId = teamRes.json.data.id as string;
          if (server.ctx.dbHandle.dialect !== 'sqlite') throw new Error('Expected sqlite');
          server.ctx.dbHandle.rawSqlite
            .prepare(
              `INSERT INTO space_runtimes (space_id, execution_mode, execution_owner_id, actor_user_id, state, runner_id, target_device_id, config_json, last_active_at_ms, updated_at_ms)
               VALUES (?, 'cloud_sandbox', ?, ?, 'running', 'sbx_stale', NULL, ?, ?, ?)`,
            )
            .run(
              staleSpaceId,
              userId,
              userId,
              JSON.stringify({
                runnerId: 'sbx_stale',
                spaceId: staleSpaceId,
                executionMode: 'cloud_sandbox',
                executionOwnerId: userId,
                actorUserId: userId,
                state: 'running',
                lastActiveAtMs: fakeNow,
              }),
              fakeNow,
              fakeNow,
            );
          // Reconcile helper runs on startup; instantiate a second SpaceRuntimeService against same DB or confirm count trusts dockerDriver live descriptors
          expect(server.ctx.services.runtime.countActiveCloudSandboxesForOwner(userId)).toBe(0);

          // Grant Pro with 3 remaining minutes + topup 5 cents + quotaLimitCents = 4 cents (so overage must cap at 4, balance stays >= 1, and mark exhausted!)
          await apiJson(server.baseUrl, '/api/v1/billing/admin/grants', {
            method: 'POST',
            headers: { 'x-wisle-admin-token': adminToken },
            body: { userId, planId: 'pro', durationDays: 30 },
          });
          await apiJson(server.baseUrl, '/api/v1/billing/topup', {
            method: 'POST',
            headers: { 'x-wisle-admin-token': adminToken },
            body: { ownerUserId: userId, amountCents: 5, idempotencyKey: 'tick_topup' },
          });
          await apiJson(server.baseUrl, '/api/v1/billing/quota', {
            method: 'POST',
            headers: { 'x-wisle-admin-token': adminToken },
            body: { ownerUserId: userId, quotaLimitCents: 4 },
          });
          server.ctx.dbHandle.rawSqlite
            .prepare('UPDATE subscriptions SET used_compute_minutes = 17997 WHERE owner_user_id = ?')
            .run(userId);

          // Start runtime (Pro s_1c2g = 1x), open BOTH /spaces/:id/api/remote.mux AND /mobile/v2/ws mux subscription
          const startRes = await apiJson(server.baseUrl, `/api/v1/spaces/${spaceId}/runtime/start`, {
            method: 'POST',
            token,
          });
          expect(startRes.status).toBe(200);

          const spaceWs = new WebSocket(`${server.wsBaseUrl}/spaces/${spaceId}/api/remote.mux`, [
            'wisle.v1',
            `bearer.${token}`,
          ]);
          await waitForWsOpen(spaceWs);
          const spaceWsClosed = waitForWsClose(spaceWs);

          const mobWs = new WebSocket(`${server.wsBaseUrl}/mobile/v2/ws`, {
            headers: { authorization: `Bearer ${token}` },
          });
          await waitForWsOpen(mobWs);
          const mobSubAck = nextWsJson(
            mobWs,
            (m) => m.type === 'dshd.host.rpc.response' && m.payload?.requestId === 'mob_tick_sub',
          );
          mobWs.send(
            JSON.stringify({ type: 'dshd.host.mux.subscribe', requestId: 'mob_tick_sub', spaceId }),
          );
          expect((await mobSubAck).payload.ok).toBe(true);
          const mobWsClosed = waitForWsClose(mobWs);

          // Tick 1: advance +2 min (within 3 included minutes -> usedComputeMinutes = 17999, container stays running!)
          const dockerDriver = server.ctx.services.runtime.getDockerDriver()!;
          fakeNow += 2 * 60_000;
          await dockerDriver.tickSandboxes();
          expect(dockerDriver.getLiveDescriptor(spaceId)?.state).toBe('running');
          const subMid = await apiJson(server.baseUrl, '/api/v1/billing/subscription', { token });
          expect(subMid.json.data.usedComputeMinutes).toBe(17999);
          expect(subMid.json.data.remainingComputeMinutes).toBe(1);

          // Tick 2: advance +61 min -> consumes remaining 1 included min + 60 overage min (= 5 USD cents raw, capped at quotaLimitCents 4!),
          // marks billing account exhausted, immediately evicts container to sleeping, AND closes Space WS & Mobile WS with 4402!
          fakeNow += 61 * 60_000;
          await dockerDriver.tickSandboxes();
          expect(dockerDriver.getLiveDescriptor(spaceId)?.state).toBe('sleeping');
          const [sc, mc] = await Promise.all([spaceWsClosed, mobWsClosed]);
          expect(sc.code).toBe(4402);
          expect(mc.code).toBe(4402);

          const accAfterEvict = await apiJson(server.baseUrl, '/api/v1/billing/account', { token });
          expect(accAfterEvict.json.data.balanceCents).toBe(1); // 5 - capped 4 = 1 (never overdrafted!)
          expect(accAfterEvict.json.data.usedThisPeriodCents).toBe(4);
          expect(accAfterEvict.json.data.status).toBe('exhausted');

          // Idempotency replay & late period isolation in settleSandboxUsage
          const replayRes = server.ctx.services.subscription.settleSandboxUsage({
            ownerUserId: userId,
            actorUserId: userId,
            spaceId,
            runnerId: 'sbx_manual',
            machineSize: 's_1c2g',
            durationSeconds: 120,
            startedAtMs: fakeNow,
            endedAtMs: fakeNow + 120_000,
            reason: 'stop',
            idempotencyKey: 'sbx:manual_replay:1',
          });
          expect(replayRes.replayed).toBe(false);
          const replaySecond = server.ctx.services.subscription.settleSandboxUsage({
            ownerUserId: userId,
            actorUserId: userId,
            spaceId,
            runnerId: 'sbx_manual',
            machineSize: 's_1c2g',
            durationSeconds: 120,
            startedAtMs: fakeNow,
            endedAtMs: fakeNow + 120_000,
            reason: 'stop',
            idempotencyKey: 'sbx:manual_replay:1',
          });
          expect(replaySecond.replayed).toBe(true);

          // Renew Pro (creates new currentPeriodStartMs = fakeNow) -> late slice referencing old periodStartMs MUST NOT deduct new period's minutes
          await apiJson(server.baseUrl, '/api/v1/billing/quota', {
            method: 'POST',
            headers: { 'x-wisle-admin-token': adminToken },
            body: { ownerUserId: userId, status: 'active', quotaLimitCents: null, resetPeriodUsage: true },
          });
          const grantFresh = await apiJson(server.baseUrl, '/api/v1/billing/admin/grants', {
            method: 'POST',
            headers: { 'x-wisle-admin-token': adminToken },
            body: { userId, planId: 'pro', durationDays: 30, resetUsage: true },
          });
          const newPeriodStart = grantFresh.json.data.subscription.currentPeriodStartMs as number;
          const stalePeriodSettle = server.ctx.services.subscription.settleSandboxUsage({
            ownerUserId: userId,
            actorUserId: userId,
            spaceId,
            runnerId: 'sbx_old_period',
            machineSize: 's_1c2g',
            durationSeconds: 300,
            startedAtMs: fakeNow,
            endedAtMs: fakeNow + 300_000,
            reason: 'stop',
            idempotencyKey: 'sbx:old_period_test:1',
            entitlementPeriodStartMs: newPeriodStart - 10_000,
          });
          expect(stalePeriodSettle.deductedIncludedMinutes).toBe(0);
          const freshSub = await apiJson(server.baseUrl, '/api/v1/billing/subscription', { token });
          expect(freshSub.json.data.usedComputeMinutes).toBe(0);

          // Verify transient docker stop failure preserves running slice for retry
          const wakeForStopRetry = await apiJson(
            server.baseUrl,
            `/api/v1/spaces/${spaceId}/runtime/wake`,
            {
              method: 'POST',
              token,
            },
          );
          expect(wakeForStopRetry.status).toBe(200);
          fakeNow += 120_000; // 2 min
          failStopOnce = true;
          const failedStop = await apiJson(server.baseUrl, `/api/v1/spaces/${spaceId}/runtime/stop`, {
            method: 'POST',
            token,
          });
          expect(failedStop.status).toBe(503);
          const subBeforeRetryStop = await apiJson(server.baseUrl, '/api/v1/billing/subscription', {
            token,
          });
          expect(subBeforeRetryStop.json.data.usedComputeMinutes).toBe(0); // not lost or billed prematurely!
          const retryStop = await apiJson(server.baseUrl, `/api/v1/spaces/${spaceId}/runtime/stop`, {
            method: 'POST',
            token,
          });
          expect(retryStop.status).toBe(200);
          const subAfterRetryStop = await apiJson(server.baseUrl, '/api/v1/billing/subscription', {
            token,
          });
          expect(subAfterRetryStop.json.data.usedComputeMinutes).toBe(2);

          // Crash when downgraded/expired -> NO auto-restart; lands in 'sleeping'
          await apiJson(server.baseUrl, `/api/v1/spaces/${spaceId}/runtime/wake`, {
            method: 'POST',
            token,
          });
          await apiJson(server.baseUrl, '/api/v1/billing/admin/grants', {
            method: 'POST',
            headers: { 'x-wisle-admin-token': adminToken },
            body: { userId, planId: 'free' },
          });
          fakeNow += 60_000;
          const crashC2 = docker.containers.get(`wisle-sbx-${spaceId}`)!;
          crashC2.running = false;
          crashC2.status = 'exited';
          await dockerDriver.watchSandboxes();
          await new Promise((r) => setTimeout(r, 80));
          expect(dockerDriver.getLiveDescriptor(spaceId)?.state).toBe('sleeping');
        },
      );
    } finally {
      fakeUpWss.close();
      await new Promise<void>((resolve) => fakeUpstream.close(() => resolve()));
    }
  });

  it('resolves SpaceSummary defaults (Max -> m_2c4g), isolates Team space credentials from personal quota, accounts CAS attachment blobs, and purges released handoff payloads', async () => {
    const adminToken = 'misc_fixes_admin';
    const { executor, docker } = createFakeDockerExecutor();
    const fakeUpstream = createHttpServer((_req, res) => {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ ok: true }));
    });
    await new Promise<void>((resolve) => fakeUpstream.listen(0, '127.0.0.1', resolve));
    const upstreamPort = (fakeUpstream.address() as AddressInfo).port;

    try {
      // Self-hosted buildDockerRunSpec without machineSize still respects custom CPU/Memory/Pids; with storage-opt flag injects --storage-opt
      const shSpec = buildDockerRunSpec(
        createConfig({ sandboxCpuLimit: '1.5', sandboxMemoryLimit: '1536m', sandboxPidsLimit: 128 }),
        {
          spaceId: 'spc_custom_sh',
          runnerId: 'sbx_custom_sh',
          executionOwnerId: 'usr_sh',
          actorUserId: 'usr_sh',
          hostPort: 49999,
        },
      );
      expect(shSpec.args).toContain('--cpus=1.5');
      expect(shSpec.args).toContain('--memory=1536m');
      expect(shSpec.args).toContain('--pids-limit=128');
      expect(shSpec.args.some((a) => a.startsWith('wisle.machine_size='))).toBe(false);

      const diskOptSpec = buildDockerRunSpec(
        createConfig({ sandboxEnforceStorageOpt: true }),
        {
          spaceId: 'spc_disk_opt',
          runnerId: 'sbx_disk_opt',
          executionOwnerId: 'usr_disk',
          actorUserId: 'usr_disk',
          hostPort: 49998,
          machineSize: 'm_2c4g',
          diskLimitGb: 50,
        },
      );
      expect(diskOptSpec.args).toContain('--storage-opt');
      expect(diskOptSpec.args).toContain('size=50G');
      expect(diskOptSpec.args).toContain('wisle.disk_gb=50');

      await withTempCloudServer(
        {
          config: {
            serverMode: 'official',
            authMethods: ['password', 'pkce'],
            subscriptionEnforce: true,
            adminApiToken: adminToken,
            sandboxEnforceStorageOpt: true,
            runnerIdleTimeoutMs: 0,
            sandboxWatchIntervalMs: 0,
            sandboxBillingTickMs: 0,
          },
          dockerDriverOptions: {
            watchIntervalMs: 0,
            billingTickMs: 0,
            portAllocator: async () => upstreamPort,
            executor,
          },
        },
        async ({ server }) => {
          const regOwner = await apiJson(server.baseUrl, '/api/v1/auth/register', {
            method: 'POST',
            body: { username: 'owner_misc', email: 'owner_misc@example.com', password: 'password123' },
          });
          const ownerToken = regOwner.json.data.accessToken as string;
          const ownerId = regOwner.json.data.user.id as string;
          const personalSpaceId = regOwner.json.data.defaultSpace.id as string;

          expect(regOwner.json.data.defaultSpace.sandboxMachineSize).toBe('s_1c2g');
          expect(regOwner.json.data.defaultSpace.sandboxMachineSizeExplicit).toBe(false);
          expect(regOwner.json.data.defaultSpace.sandboxConfigAllowed).toBe(false);

          // Grant Max -> unset Space immediately resolves m_2c4g & sandboxConfigAllowed: true
          await apiJson(server.baseUrl, '/api/v1/billing/admin/grants', {
            method: 'POST',
            headers: { 'x-wisle-admin-token': adminToken },
            body: { userId: ownerId, planId: 'max', durationDays: 30 },
          });
          const spacesAfterMax = await apiJson(server.baseUrl, '/api/v1/spaces', { token: ownerToken });
          const maxSpace = spacesAfterMax.json.data.items.find((s: any) => s.id === personalSpaceId);
          expect(maxSpace.sandboxMachineSize).toBe('m_2c4g');
          expect(maxSpace.sandboxMachineSizeExplicit).toBe(false);
          expect(maxSpace.sandboxConfigAllowed).toBe(true);

          // Launching unset Max space spins up 2C/4G + 50G disk
          const maxStart = await apiJson(server.baseUrl, `/api/v1/spaces/${personalSpaceId}/runtime/start`, {
            method: 'POST',
            token: ownerToken,
          });
          expect(maxStart.status).toBe(200);
          expect(maxStart.json.data.machineSize).toBe('m_2c4g');
          const cArgs = docker.containers.get(`wisle-sbx-${personalSpaceId}`)!.args;
          expect(cArgs).toContain('--cpus=2');
          expect(cArgs).toContain('--memory=4g');
          expect(cArgs).toContain('size=50G');

          // Team space credential created by Free admin B does NOT count toward B's 10 personal credentials
          const regAdminB = await apiJson(server.baseUrl, '/api/v1/auth/register', {
            method: 'POST',
            body: { username: 'admin_b', email: 'admin_b@example.com', password: 'password123' },
          });
          const adminBToken = regAdminB.json.data.accessToken as string;
          const adminBId = regAdminB.json.data.user.id as string;

          const teamSpaceRes = await apiJson(server.baseUrl, '/api/v1/spaces', {
            method: 'POST',
            token: ownerToken,
            body: { name: 'Shared Team', maxMembers: 5 },
          });
          const teamSpaceId = teamSpaceRes.json.data.id as string;
          await apiJson(server.baseUrl, `/api/v1/spaces/${teamSpaceId}/members`, {
            method: 'POST',
            token: ownerToken,
            body: { userId: adminBId, role: 'admin' },
          });

          const teamCredRes = await apiJson(server.baseUrl, '/api/v1/credentials', {
            method: 'POST',
            token: adminBToken,
            body: {
              scope: 'space',
              spaceId: teamSpaceId,
              provider: 'deepseek',
              authKind: 'api_key',
              label: 'Team Shared Key',
              secret: { apiKey: 'sk-team-1' },
            },
          });
          expect(teamCredRes.status).toBe(201);

          for (let i = 0; i < 10; i += 1) {
            const pRes = await apiJson(server.baseUrl, '/api/v1/credentials', {
              method: 'POST',
              token: adminBToken,
              body: {
                scope: 'personal',
                provider: 'deepseek',
                modelPattern: `p-${i}`,
                authKind: 'api_key',
                label: `Personal ${i}`,
                secret: { apiKey: `sk-p-${i}` },
              },
            });
            expect(pRes.status).toBe(201);
          }
          const eleventhPersonal = await apiJson(server.baseUrl, '/api/v1/credentials', {
            method: 'POST',
            token: adminBToken,
            body: {
              scope: 'personal',
              provider: 'deepseek',
              modelPattern: 'p-10',
              authKind: 'api_key',
              label: 'Personal 10',
              secret: { apiKey: 'sk-p-10' },
            },
          });
          expect(eleventhPersonal.status).toBe(403);
          expect(eleventhPersonal.json.error.code).toBe('PLAN_LIMIT_EXCEEDED');

          // Handoff release & expiry sweeps must purge payload bloat
          const staged = await apiJson(server.baseUrl, `/api/v1/spaces/${personalSpaceId}/handoffs`, {
            method: 'POST',
            token: ownerToken,
            body: {
              logicalRepoKey: 'github.com/wisle/repo',
              branch: 'feat/x',
              baseCommitSha: '0123456',
              patchPayload: 'diff --git a/big b/big\n+huge payload content',
              untrackedFiles: [{ path: 'a.txt', contentBase64: Buffer.from('abc').toString('base64') }],
            },
          });
          expect(staged.status).toBe(201);
          const handoffId = staged.json.data.handoffId as string;
          await apiJson(server.baseUrl, `/api/v1/spaces/${personalSpaceId}/handoffs/${handoffId}`, {
            method: 'DELETE',
            token: ownerToken,
          });
          if (server.ctx.dbHandle.dialect !== 'sqlite') throw new Error('Expected sqlite');
          const handoffRow = server.ctx.dbHandle.rawSqlite
            .prepare('SELECT status, patch_payload, untracked_files_json, byte_size FROM handoff_snapshots WHERE id = ?')
            .get(handoffId) as { status: string; patch_payload: string; untracked_files_json: string; byte_size: number };
          expect(handoffRow.status).toBe('released');
          expect(handoffRow.patch_payload).toBe('');
          expect(handoffRow.untracked_files_json).toBe('[]');
          expect(handoffRow.byte_size).toBe(0);

          // CAS attachment blob PUT counts against bundleStorageGb (switch owner to Pro = 5 GB cap, seed 5 GB blob, verify next PUT 403 PLAN_LIMIT_EXCEEDED)
          await apiJson(server.baseUrl, '/api/v1/billing/admin/grants', {
            method: 'POST',
            headers: { 'x-wisle-admin-token': adminToken },
            body: { userId: ownerId, planId: 'pro', durationDays: 30 },
          });
          const fiveGb = 5 * 1024 * 1024 * 1024;
          const seedSha = 'a'.repeat(64);
          server.ctx.dbHandle.rawSqlite
            .prepare(
              'INSERT INTO space_attachment_blobs (space_id, sha256, execution_owner_id, byte_size, created_at_ms) VALUES (?, ?, ?, ?, ?)',
            )
            .run(personalSpaceId, seedSha, ownerId, fiveGb, Date.now());

          const blobBytes = Buffer.from('extra-cas-blob-exceeds-5gb');
          const blobSha = createHash('sha256').update(blobBytes).digest('hex');
          const blobPutBlocked = await fetch(
            `${server.baseUrl}/api/v1/spaces/${personalSpaceId}/attachments/blobs/${blobSha}`,
            {
              method: 'PUT',
              headers: {
                authorization: `Bearer ${ownerToken}`,
                'content-type': 'application/octet-stream',
              },
              body: blobBytes,
            },
          );
          expect(blobPutBlocked.status).toBe(403);
          const blobPutJson = (await blobPutBlocked.json()) as any;
          expect(blobPutJson.error.code).toBe('PLAN_LIMIT_EXCEEDED');
        },
      );
    } finally {
      await new Promise<void>((resolve) => fakeUpstream.close(() => resolve()));
    }
  });

  it('bills 60x1-min slices cumulatively (USD 5c / CNY 35f), checks pre-launch overage headroom, persists pending_sandbox_settlements across failures, and prevents double-charge', async () => {
    const adminToken = 'cumul_overage_admin';
    const { executor } = createFakeDockerExecutor();
    let fakeNow = 1_700_300_000_000;
    const fakeUpstream = createHttpServer((_req, res) => {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ ok: true }));
    });
    await new Promise<void>((resolve) => fakeUpstream.listen(0, '127.0.0.1', resolve));
    const upstreamPort = (fakeUpstream.address() as AddressInfo).port;

    try {
      await withTempCloudServer(
        {
          now: () => fakeNow,
          config: {
            serverMode: 'official',
            authMethods: ['password', 'pkce'],
            subscriptionEnforce: true,
            adminApiToken: adminToken,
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
          },
        },
        async ({ server }) => {
          const regUsd = await apiJson(server.baseUrl, '/api/v1/auth/register', {
            method: 'POST',
            body: { username: 'cumul_usd', email: 'cumul_usd@example.com', password: 'password123' },
          });
          const usdToken = regUsd.json.data.accessToken as string;
          const usdId = regUsd.json.data.user.id as string;
          const usdSpaceId = regUsd.json.data.defaultSpace.id as string;

          await apiJson(server.baseUrl, '/api/v1/billing/admin/grants', {
            method: 'POST',
            headers: { 'x-wisle-admin-token': adminToken },
            body: { userId: usdId, planId: 'pro', durationDays: 30 },
          });
          await apiJson(server.baseUrl, '/api/v1/billing/topup', {
            method: 'POST',
            headers: { 'x-wisle-admin-token': adminToken },
            body: { ownerUserId: usdId, amountCents: 100, idempotencyKey: 'cumul_topup_usd' },
          });
          if (server.ctx.dbHandle.dialect !== 'sqlite') throw new Error('Expected sqlite');
          server.ctx.dbHandle.rawSqlite
            .prepare('UPDATE subscriptions SET used_compute_minutes = 18000 WHERE owner_user_id = ?')
            .run(usdId);

          // 60 x 1-min 1x ticks must bill EXACT 5 USD cents total (never 60 cents)
          expect(
            (await apiJson(server.baseUrl, `/api/v1/spaces/${usdSpaceId}/runtime/start`, {
              method: 'POST',
              token: usdToken,
            })).status,
          ).toBe(200);
          const dockerDriver = server.ctx.services.runtime.getDockerDriver()!;
          for (let i = 0; i < 60; i += 1) {
            fakeNow += 60_000;
            await dockerDriver.tickSandboxes();
          }
          expect(
            (await apiJson(server.baseUrl, `/api/v1/spaces/${usdSpaceId}/runtime/stop`, {
              method: 'POST',
              token: usdToken,
            })).status,
          ).toBe(200);
          const usdAcc = await apiJson(server.baseUrl, '/api/v1/billing/account', { token: usdToken });
          expect(usdAcc.json.data.balanceCents).toBe(95);
          expect(usdAcc.json.data.usedThisPeriodCents).toBe(5);

          // 60 x 1-min 1x CNY slices must bill EXACT 35 CNY fen total
          const regCny = await apiJson(server.baseUrl, '/api/v1/auth/register', {
            method: 'POST',
            body: { username: 'cumul_cny', email: 'cumul_cny@example.com', password: 'password123' },
          });
          const cnyToken = regCny.json.data.accessToken as string;
          const cnyId = regCny.json.data.user.id as string;
          const cnySpaceId = regCny.json.data.defaultSpace.id as string;
          await apiJson(server.baseUrl, '/api/v1/billing/admin/grants', {
            method: 'POST',
            headers: { 'x-wisle-admin-token': adminToken },
            body: { userId: cnyId, planId: 'pro', durationDays: 30 },
          });
          await apiJson(server.baseUrl, '/api/v1/billing/topup', {
            method: 'POST',
            headers: { 'x-wisle-admin-token': adminToken },
            body: { ownerUserId: cnyId, amountCents: 100, idempotencyKey: 'cumul_topup_cny' },
          });
          server.ctx.dbHandle.rawSqlite
            .prepare("UPDATE billing_accounts SET currency = 'CNY' WHERE owner_user_id = ?")
            .run(cnyId);
          server.ctx.dbHandle.rawSqlite
            .prepare('UPDATE subscriptions SET used_compute_minutes = 18000 WHERE owner_user_id = ?')
            .run(cnyId);
          for (let i = 0; i < 60; i += 1) {
            server.ctx.services.subscription.settleSandboxUsage({
              ownerUserId: cnyId,
              actorUserId: cnyId,
              spaceId: cnySpaceId,
              runnerId: 'sbx_cny',
              machineSize: 's_1c2g',
              durationSeconds: 60,
              startedAtMs: fakeNow + i * 60_000,
              endedAtMs: fakeNow + (i + 1) * 60_000,
              reason: 'tick',
              idempotencyKey: `sbx:cny_cumul:${i}`,
            });
          }
          const cnyAcc = await apiJson(server.baseUrl, '/api/v1/billing/account', { token: cnyToken });
          expect(cnyAcc.json.data.currency).toBe('CNY');
          expect(cnyAcc.json.data.balanceCents).toBe(65);
          expect(cnyAcc.json.data.usedThisPeriodCents).toBe(35);

          // Launch pre-check allows within paid bucket (nextDelta === 0) even with 0 balance, blocks at boundary (nextDelta > 0)
          server.ctx.dbHandle.rawSqlite
            .prepare('UPDATE billing_accounts SET balance_cents = 0, status = \'active\' WHERE owner_user_id = ?')
            .run(usdId);
          server.ctx.dbHandle.rawSqlite
            .prepare(
              'UPDATE subscriptions SET used_compute_minutes = 18000, overage_minutes_in_period = 1, overage_billed_cents_in_period = 1 WHERE owner_user_id = ?',
            )
            .run(usdId);
          const launchWithinBucket = await apiJson(
            server.baseUrl,
            `/api/v1/spaces/${usdSpaceId}/runtime/wake`,
            { method: 'POST', token: usdToken },
          );
          expect(launchWithinBucket.status).toBe(200);
          // Stop cleanly (wait <1s? advance 0ms so duration=0 / clean stop)
          await apiJson(server.baseUrl, `/api/v1/spaces/${usdSpaceId}/runtime/stop`, {
            method: 'POST',
            token: usdToken,
          });

          // At minute 12 (next 13th min costs 1 cent > 0 balance), launch is blocked 402 QUOTA_EXCEEDED
          server.ctx.dbHandle.rawSqlite
            .prepare(
              'UPDATE subscriptions SET overage_minutes_in_period = 12, overage_billed_cents_in_period = 1 WHERE owner_user_id = ?',
            )
            .run(usdId);
          const launchBoundaryBlocked = await apiJson(
            server.baseUrl,
            `/api/v1/spaces/${usdSpaceId}/runtime/wake`,
            { method: 'POST', token: usdToken },
          );
          expect(launchBoundaryBlocked.status).toBe(402);
          expect(launchBoundaryBlocked.json.error.code).toBe('QUOTA_EXCEEDED');

          // hitExhaustion: paying 1c for min 13 leaving balance=0 stays active (min 14 costs 0c), while min 13..24 triggers exhausted (min 25 needs 1c > 0)
          server.ctx.dbHandle.rawSqlite
            .prepare('UPDATE billing_accounts SET balance_cents = 1, status = \'active\' WHERE owner_user_id = ?')
            .run(usdId);
          const s13 = server.ctx.services.subscription.settleSandboxUsage({
            ownerUserId: usdId,
            actorUserId: usdId,
            spaceId: usdSpaceId,
            runnerId: 'sbx_exh',
            machineSize: 's_1c2g',
            durationSeconds: 60,
            startedAtMs: fakeNow,
            endedAtMs: fakeNow + 60_000,
            reason: 'tick',
            idempotencyKey: 'sbx:exh_min13',
          });
          expect(s13.overageCostCents).toBe(1);
          expect(s13.exhausted).toBe(false);

          server.ctx.dbHandle.rawSqlite
            .prepare('UPDATE billing_accounts SET balance_cents = 1, status = \'active\' WHERE owner_user_id = ?')
            .run(usdId);
          server.ctx.dbHandle.rawSqlite
            .prepare(
              'UPDATE subscriptions SET overage_minutes_in_period = 12, overage_billed_cents_in_period = 1 WHERE owner_user_id = ?',
            )
            .run(usdId);
          const s24 = server.ctx.services.subscription.settleSandboxUsage({
            ownerUserId: usdId,
            actorUserId: usdId,
            spaceId: usdSpaceId,
            runnerId: 'sbx_exh',
            machineSize: 's_1c2g',
            durationSeconds: 12 * 60,
            startedAtMs: fakeNow,
            endedAtMs: fakeNow + 12 * 60_000,
            reason: 'tick',
            idempotencyKey: 'sbx:exh_min24',
          });
          expect(s24.overageCostCents).toBe(1);
          expect(s24.exhausted).toBe(true);

          // Failed settlement preserves WAL row & holds cursor un-advanced until retry succeeds with zero double charge
          await apiJson(server.baseUrl, '/api/v1/billing/quota', {
            method: 'POST',
            headers: { 'x-wisle-admin-token': adminToken },
            body: { ownerUserId: usdId, status: 'active', quotaLimitCents: null },
          });
          await apiJson(server.baseUrl, '/api/v1/billing/admin/grants', {
            method: 'POST',
            headers: { 'x-wisle-admin-token': adminToken },
            body: { userId: usdId, planId: 'pro', durationDays: 30, resetUsage: true },
          });
          expect(
            (await apiJson(server.baseUrl, `/api/v1/spaces/${usdSpaceId}/runtime/wake`, {
              method: 'POST',
              token: usdToken,
            })).status,
          ).toBe(200);

          const origSettle = server.ctx.services.subscription.settleSandboxUsage.bind(
            server.ctx.services.subscription,
          );
          let failOnce = true;
          server.ctx.services.subscription.settleSandboxUsage = ((input) => {
            if (failOnce) {
              failOnce = false;
              throw new Error('transient_pg_failure');
            }
            return origSettle(input);
          }) as typeof server.ctx.services.subscription.settleSandboxUsage;

          fakeNow += 60_000;
          await dockerDriver.tickSandboxes();
          const pendingAfterFail = server.ctx.services.subscription.listPendingSettlements();
          expect(pendingAfterFail).toHaveLength(1);
          expect(pendingAfterFail[0]!.attempts).toBe(1);
          expect(pendingAfterFail[0]!.lastError).toContain('transient_pg_failure');
          expect(
            (await apiJson(server.baseUrl, '/api/v1/billing/subscription', { token: usdToken })).json
              .data.usedComputeMinutes,
          ).toBe(0);

          // Next tick flushes pending slice + new minute cleanly and clears pending row
          fakeNow += 60_000;
          await dockerDriver.tickSandboxes();
          expect(server.ctx.services.subscription.listPendingSettlements()).toHaveLength(0);
          expect(
            (await apiJson(server.baseUrl, '/api/v1/billing/subscription', { token: usdToken })).json
              .data.usedComputeMinutes,
          ).toBe(2);
          await apiJson(server.baseUrl, `/api/v1/spaces/${usdSpaceId}/runtime/stop`, {
            method: 'POST',
            token: usdToken,
          });
        },
      );
    } finally {
      await new Promise<void>((resolve) => fakeUpstream.close(() => resolve()));
    }
  });

  it('keeps state running & holds slot on failed backend.stop, blocks ensureRunning (503), and retries in watchSandboxes until stopped', async () => {
    const adminToken = 'stop_retry_admin';
    const { executor } = createFakeDockerExecutor();
    let blockStop = false;
    const wrappedExecutor: DockerCommandExecutor = async (bin, args, opts) => {
      if (args[0] === 'stop' && blockStop) {
        return { stdout: '', stderr: 'stop temporarily denied', exitCode: 1 };
      }
      return executor(bin, args, opts);
    };
    let fakeNow = 1_700_400_000_000;
    const fakeUpstream = createHttpServer((_req, res) => {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ ok: true }));
    });
    await new Promise<void>((resolve) => fakeUpstream.listen(0, '127.0.0.1', resolve));
    const upstreamPort = (fakeUpstream.address() as AddressInfo).port;

    try {
      await withTempCloudServer(
        {
          now: () => fakeNow,
          config: {
            serverMode: 'official',
            authMethods: ['password', 'pkce'],
            subscriptionEnforce: true,
            adminApiToken: adminToken,
            runnerIdleTimeoutMs: 0,
            sandboxWatchIntervalMs: 0,
            sandboxBillingTickMs: 0,
          },
          dockerDriverOptions: {
            watchIntervalMs: 0,
            billingTickMs: 0,
            now: () => fakeNow,
            portAllocator: async () => upstreamPort,
            executor: wrappedExecutor,
          },
        },
        async ({ server }) => {
          const reg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
            method: 'POST',
            body: { username: 'stop_retry', email: 'stop_retry@example.com', password: 'password123' },
          });
          const token = reg.json.data.accessToken as string;
          const userId = reg.json.data.user.id as string;
          const space1 = reg.json.data.defaultSpace.id as string;
          const space2 = (
            await apiJson(server.baseUrl, '/api/v1/spaces', {
              method: 'POST',
              token,
              body: { name: 'Second Space', maxMembers: 3 },
            })
          ).json.data.id as string;

          await apiJson(server.baseUrl, '/api/v1/billing/admin/grants', {
            method: 'POST',
            headers: { 'x-wisle-admin-token': adminToken },
            body: { userId, planId: 'pro', durationDays: 30 },
          });
          expect(
            (await apiJson(server.baseUrl, `/api/v1/spaces/${space1}/runtime/start`, {
              method: 'POST',
              token,
            })).status,
          ).toBe(200);

          const dockerDriver = server.ctx.services.runtime.getDockerDriver()!;
          fakeNow += 60_000;
          blockStop = true;
          const failStopRes = await apiJson(
            server.baseUrl,
            `/api/v1/spaces/${space1}/runtime/stop`,
            { method: 'POST', token },
          );
          expect(failStopRes.status).toBe(503);

          // Remains running with upstream revoked, still holds the 1 Pro concurrency slot
          const live = dockerDriver.getLiveDescriptor(space1)!;
          expect(live.state).toBe('running');
          expect(live.upstreamBaseUrl).toBeUndefined();
          expect(server.ctx.services.runtime.countActiveCloudSandboxesForOwner(userId)).toBe(1);

          const startSpace2Blocked = await apiJson(
            server.baseUrl,
            `/api/v1/spaces/${space2}/runtime/start`,
            { method: 'POST', token },
          );
          expect(startSpace2Blocked.status).toBe(403);
          expect(startSpace2Blocked.json.error.code).toBe('PLAN_LIMIT_EXCEEDED');

          await expect(dockerDriver.ensureRunning(space1, userId)).rejects.toMatchObject({
            status: 503,
          });

          // While stop keeps failing, watchSandboxes keeps billing elapsed minutes
          fakeNow += 60_000;
          await dockerDriver.watchSandboxes();
          expect(dockerDriver.getLiveDescriptor(space1)?.state).toBe('running');
          expect(
            (await apiJson(server.baseUrl, '/api/v1/billing/subscription', { token })).json.data
              .usedComputeMinutes,
          ).toBe(2);

          // Once docker stop recovers, watchSandboxes completes stop -> sleeping & frees concurrency slot
          blockStop = false;
          await dockerDriver.watchSandboxes();
          expect(dockerDriver.getLiveDescriptor(space1)?.state).toBe('sleeping');
          expect(server.ctx.services.runtime.countActiveCloudSandboxesForOwner(userId)).toBe(0);
          expect(
            (await apiJson(server.baseUrl, `/api/v1/spaces/${space2}/runtime/start`, {
              method: 'POST',
              token,
            })).status,
          ).toBe(200);
        },
      );
    } finally {
      await new Promise<void>((resolve) => fakeUpstream.close(() => resolve()));
    }
  });

  it('flushes & rebinds running sandbox usage across mid-run Pro->Max upgrade / admin grant and splits natural period expiry mid-slice', async () => {
    const adminToken = 'period_split_admin';
    const { executor } = createFakeDockerExecutor();
    let fakeNow = 1_700_500_000_000;
    const fakeUpstream = createHttpServer((_req, res) => {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ ok: true }));
    });
    await new Promise<void>((resolve) => fakeUpstream.listen(0, '127.0.0.1', resolve));
    const upstreamPort = (fakeUpstream.address() as AddressInfo).port;

    try {
      await withTempCloudServer(
        {
          now: () => fakeNow,
          config: {
            serverMode: 'official',
            authMethods: ['password', 'pkce'],
            subscriptionEnforce: true,
            adminApiToken: adminToken,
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
          },
        },
        async ({ server }) => {
          const reg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
            method: 'POST',
            body: { username: 'split_usr', email: 'split@example.com', password: 'password123' },
          });
          const token = reg.json.data.accessToken as string;
          const userId = reg.json.data.user.id as string;
          const spaceId = reg.json.data.defaultSpace.id as string;

          const maxCodeRes = await apiJson(server.baseUrl, '/api/v1/billing/admin/codes', {
            method: 'POST',
            headers: { 'x-wisle-admin-token': adminToken },
            body: { planId: 'max', durationDays: 30, count: 1 },
          });
          const maxCode = maxCodeRes.json.data.items[0].code as string;

          await apiJson(server.baseUrl, '/api/v1/billing/admin/grants', {
            method: 'POST',
            headers: { 'x-wisle-admin-token': adminToken },
            body: { userId, planId: 'pro', durationDays: 30 },
          });

          // Launch container on Pro (s_1c2g = 1x)
          expect(
            (await apiJson(server.baseUrl, `/api/v1/spaces/${spaceId}/runtime/start`, {
              method: 'POST',
              token,
            })).status,
          ).toBe(200);

          // Advance +2 min on Pro WITHOUT stopping container, then upgrade Pro -> Max mid-run
          fakeNow += 2 * 60_000;
          const upgradeRes = await apiJson(server.baseUrl, '/api/v1/billing/redeem', {
            method: 'POST',
            token,
            body: { code: maxCode },
          });
          expect(upgradeRes.status).toBe(200);
          // 2 min flushed BEFORE carryover: (18000 - 2) + 45000 = 62998, used = 0!
          expect(upgradeRes.json.data.subscription.includedComputeMinutes).toBe(62998);
          expect(upgradeRes.json.data.subscription.usedComputeMinutes).toBe(0);

          // Continue +1 min on running container -> stop settles ONLY the post-upgrade 1 min against NEW Max period!
          fakeNow += 60_000;
          await apiJson(server.baseUrl, `/api/v1/spaces/${spaceId}/runtime/stop`, {
            method: 'POST',
            token,
          });
          const subAfterUpgradeStop = await apiJson(server.baseUrl, '/api/v1/billing/subscription', {
            token,
          });
          expect(subAfterUpgradeStop.json.data.usedComputeMinutes).toBe(1);

          // Also test admin grant mid-run (with resetUsage: true) flushes prior minutes before switching period
          await apiJson(server.baseUrl, `/api/v1/spaces/${spaceId}/runtime/wake`, {
            method: 'POST',
            token,
          });
          fakeNow += 2 * 60_000;
          await apiJson(server.baseUrl, '/api/v1/billing/admin/grants', {
            method: 'POST',
            headers: { 'x-wisle-admin-token': adminToken },
            body: { userId, planId: 'max', durationDays: 30, resetUsage: true },
          });
          fakeNow += 60_000;
          await apiJson(server.baseUrl, `/api/v1/spaces/${spaceId}/runtime/stop`, {
            method: 'POST',
            token,
          });
          const subAfterGrantStop = await apiJson(server.baseUrl, '/api/v1/billing/subscription', {
            token,
          });
          // Max default machineSize m_2c4g has 2x minuteMultiplier -> 1 wall min after reset = 2 normalized minutes!
          expect(subAfterGrantStop.json.data.usedComputeMinutes).toBe(2);

          // Natural period expiry boundary mid-slice: Pro has 1 min remaining, expires at T+60s, slice is [T, T+180s]
          await apiJson(server.baseUrl, '/api/v1/billing/topup', {
            method: 'POST',
            headers: { 'x-wisle-admin-token': adminToken },
            body: { ownerUserId: userId, amountCents: 100, idempotencyKey: 'nat_exp_topup' },
          });
          if (server.ctx.dbHandle.dialect !== 'sqlite') throw new Error('Expected sqlite');
          server.ctx.dbHandle.rawSqlite
            .prepare(
              "UPDATE subscriptions SET plan_id = 'pro', included_compute_minutes = 18000, used_compute_minutes = 17999, overage_minutes_in_period = 0, overage_billed_cents_in_period = 0, current_period_start_ms = ?, current_period_end_ms = ? WHERE owner_user_id = ?",
            )
            .run(fakeNow - 86_400_000, fakeNow + 60_000, userId);

          const splitRes = server.ctx.services.subscription.settleSandboxUsage({
            ownerUserId: userId,
            actorUserId: userId,
            spaceId,
            runnerId: 'sbx_exp_split',
            machineSize: 's_1c2g',
            durationSeconds: 180,
            startedAtMs: fakeNow,
            endedAtMs: fakeNow + 180_000,
            reason: 'tick',
            idempotencyKey: 'sbx:nat_exp_split:1',
          });
          expect(splitRes.deductedIncludedMinutes).toBe(1); // 60s pre-expiry uses remaining 1 Pro min
          expect(splitRes.overageMinutes).toBe(2); // 120s post-expiry charged as overage
          expect(splitRes.overageCostCents).toBe(1); // ceil(2 * 5 / 60) = 1 cent
          const accAfterNat = await apiJson(server.baseUrl, '/api/v1/billing/account', { token });
          expect(accAfterNat.json.data.balanceCents).toBe(99);
        },
      );
    } finally {
      await new Promise<void>((resolve) => fakeUpstream.close(() => resolve()));
    }
  });

  it('rejects unregistered orphan CAS blobs on putAttachmentBlob, rolls back disk files on tx failure, and includes manifest bytes on importSession', async () => {
    const adminToken = 'bundle_atomic_admin';
    const tmpBundleRoot = mkdtempSync(join(tmpdir(), 'wisle-bundle-atomic-'));
    try {
      await withTempCloudServer(
        {
          config: {
            serverMode: 'official',
            authMethods: ['password', 'pkce'],
            subscriptionEnforce: true,
            adminApiToken: adminToken,
            bundleStorageRoot: tmpBundleRoot,
          },
        },
        async ({ server }) => {
          const reg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
            method: 'POST',
            body: { username: 'bnd_atom', email: 'bnd_atom@example.com', password: 'password123' },
          });
          const token = reg.json.data.accessToken as string;
          const userId = reg.json.data.user.id as string;
          const spaceId = reg.json.data.defaultSpace.id as string;

          await apiJson(server.baseUrl, '/api/v1/billing/admin/grants', {
            method: 'POST',
            headers: { 'x-wisle-admin-token': adminToken },
            body: { userId, planId: 'pro', durationDays: 30 },
          });
          if (server.ctx.dbHandle.dialect !== 'sqlite') throw new Error('Expected sqlite');
          const fiveGb = 5 * 1024 * 1024 * 1024;
          server.ctx.dbHandle.rawSqlite
            .prepare(
              'INSERT INTO space_attachment_blobs (space_id, sha256, execution_owner_id, byte_size, created_at_ms) VALUES (?, ?, ?, ?, ?)',
            )
            .run(spaceId, 'b'.repeat(64), userId, fiveGb - 100, Date.now());

          // 1. Orphan blob already on disk (not in DB) cannot bypass 5 GB cap via existingBlob
          const orphanBytes = Buffer.alloc(200, 0x41);
          const orphanSha = createHash('sha256').update(orphanBytes).digest('hex');
          const orphanPath = join(
            tmpBundleRoot,
            'spaces',
            spaceId,
            'attachments',
            'blobs',
            orphanSha.slice(0, 2),
            orphanSha,
          );
          mkdirSync(dirname(orphanPath), { recursive: true });
          writeFileSync(orphanPath, orphanBytes);

          const orphanPut = await fetch(
            `${server.baseUrl}/api/v1/spaces/${spaceId}/attachments/blobs/${orphanSha}`,
            {
              method: 'PUT',
              headers: {
                authorization: `Bearer ${token}`,
                'content-type': 'application/octet-stream',
              },
              body: orphanBytes,
            },
          );
          expect(orphanPut.status).toBe(403);
          expect(((await orphanPut.json()) as any).error.code).toBe('PLAN_LIMIT_EXCEEDED');
          expect(existsSync(orphanPath)).toBe(true); // Pre-existing disk file preserved

          // 2. New blob under cap whose DB tx aborts MUST unlink newly written blob file
          const txFailBytes = Buffer.alloc(50, 0x42);
          const txFailSha = createHash('sha256').update(txFailBytes).digest('hex');
          const txFailPath = join(
            tmpBundleRoot,
            'spaces',
            spaceId,
            'attachments',
            'blobs',
            txFailSha.slice(0, 2),
            txFailSha,
          );
          server.ctx.dbHandle.rawSqlite.exec(
            `CREATE TEMP TRIGGER fail_put_blob BEFORE INSERT ON space_attachment_blobs
             WHEN NEW.sha256 = '${txFailSha}'
             BEGIN SELECT RAISE(ABORT, 'simulated_blob_tx_failure'); END;`,
          );
          const txFailPut = await fetch(
            `${server.baseUrl}/api/v1/spaces/${spaceId}/attachments/blobs/${txFailSha}`,
            {
              method: 'PUT',
              headers: {
                authorization: `Bearer ${token}`,
                'content-type': 'application/octet-stream',
              },
              body: txFailBytes,
            },
          );
          expect(txFailPut.status).toBe(500);
          expect(existsSync(txFailPath)).toBe(false);
          server.ctx.dbHandle.rawSqlite.exec('DROP TRIGGER IF EXISTS fail_put_blob;');

          // 3. importSession counts manifestJsonBytes + rolls back newly written blobs on tx abort
          const bundle = makeSignedTestBundle(spaceId);
          const manifestBytes = Buffer.byteLength(JSON.stringify(bundle.manifest), 'utf8');
          const compressedBytes = Buffer.from(bundle.eventsGzipBase64, 'base64').byteLength;
          // Seed tracked blob so compressed fits, while compressed + manifestJsonBytes exceeds 5 GB cap
          server.ctx.dbHandle.rawSqlite
            .prepare('UPDATE space_attachment_blobs SET byte_size = ? WHERE sha256 = ?')
            .run(fiveGb - compressedBytes - Math.floor(manifestBytes / 2), 'b'.repeat(64));

          const importBlocked = await apiJson(
            server.baseUrl,
            `/api/v1/spaces/${spaceId}/sessions/import`,
            {
              method: 'POST',
              token,
              body: bundle,
            },
          );
          expect(importBlocked.status).toBe(403);
          expect(importBlocked.json.error.code).toBe('PLAN_LIMIT_EXCEEDED');

          // Lower tracked size so import fits, attach a fresh blob, abort session_bundles insert -> blob file unlinked
          server.ctx.dbHandle.rawSqlite
            .prepare('UPDATE space_attachment_blobs SET byte_size = 0 WHERE sha256 = ?')
            .run('b'.repeat(64));
          const impBlob = Buffer.from('import-rollback-blob-content');
          const impBlobSha = createHash('sha256').update(impBlob).digest('hex');
          const impBlobPath = join(
            tmpBundleRoot,
            'spaces',
            spaceId,
            'attachments',
            'blobs',
            impBlobSha.slice(0, 2),
            impBlobSha,
          );
          const bundleWithBlob = makeSignedTestBundle(spaceId, 'ses_imp_rb');
          bundleWithBlob.manifest.attachments = [
            {
              attachmentId: 'att_imp_rollback_1',
              sha256: impBlobSha,
              kind: 'file',
              mediaType: 'text/plain',
              bytes: impBlob.byteLength,
              storageMode: 'bundled',
            },
          ];
          bundleWithBlob.bundleSha256 = computeBundleSha256(bundleWithBlob.manifest);

          server.ctx.dbHandle.rawSqlite.exec(
            `CREATE TEMP TRIGGER fail_import_bundle BEFORE INSERT ON session_bundles
             BEGIN SELECT RAISE(ABORT, 'simulated_import_tx_failure'); END;`,
          );
          const importTxFail = await apiJson(
            server.baseUrl,
            `/api/v1/spaces/${spaceId}/sessions/import`,
            {
              method: 'POST',
              token,
              body: {
                ...bundleWithBlob,
                blobs: { [impBlobSha]: impBlob.toString('base64') },
              },
            },
          );
          expect(importTxFail.status).toBe(500);
          expect(existsSync(impBlobPath)).toBe(false);
          server.ctx.dbHandle.rawSqlite.exec('DROP TRIGGER IF EXISTS fail_import_bundle;');
        },
      );
    } finally {
      rmSync(tmpBundleRoot, { recursive: true, force: true });
    }
  });

  it('reconciles persisted running/starting/sleeping containers and replays pending settlements on server restart', async () => {
    const adminToken = 'restart_reconcile_admin';
    const tmpDir = mkdtempSync(join(tmpdir(), 'wisle-restart-reconcile-'));
    const sqlitePath = join(tmpDir, 'restart.sqlite');
    const { executor, docker } = createFakeDockerExecutor();
    const fakeUpstream = createHttpServer((_req, res) => {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ ok: true }));
    });
    await new Promise<void>((resolve) => fakeUpstream.listen(0, '127.0.0.1', resolve));
    const upstreamPort = (fakeUpstream.address() as AddressInfo).port;

    const baseCfg = {
      host: '127.0.0.1',
      port: 0,
      sqlitePath,
      runnerWorkspaceRoot: join(tmpDir, 'spaces'),
      jwtSecret: 'test-jwt-signing-secret-must-be-at-least-32-chars',
      credentialsMasterKey: Buffer.alloc(32, 0x42),
      serverMode: 'official' as const,
      authMethods: ['password' as const, 'pkce' as const],
      subscriptionEnforce: true,
      adminApiToken: adminToken,
      runnerIdleTimeoutMs: 0,
      sandboxWatchIntervalMs: 0,
      sandboxBillingTickMs: 0,
    };

    try {
      let aliceToken = '';
      let aliceId = '';
      let sEntitled = '';
      let sDead = '';
      let sSleep = '';
      let sUnentitled = '';

      const server1 = await startWisleCloudServer({
        config: baseCfg,
        dockerDriverOptions: {
          watchIntervalMs: 0,
          billingTickMs: 0,
          portAllocator: async () => upstreamPort,
          executor,
        },
      });
      try {
        const regAlice = await apiJson(server1.baseUrl, '/api/v1/auth/register', {
          method: 'POST',
          body: { username: 'rst_alice', email: 'rst_alice@example.com', password: 'password123' },
        });
        aliceToken = regAlice.json.data.accessToken as string;
        aliceId = regAlice.json.data.user.id as string;
        sEntitled = regAlice.json.data.defaultSpace.id as string;

        sDead = (
          await apiJson(server1.baseUrl, '/api/v1/spaces', {
            method: 'POST',
            token: aliceToken,
            body: { name: 'Dead Running', maxMembers: 3 },
          })
        ).json.data.id as string;
        sSleep = (
          await apiJson(server1.baseUrl, '/api/v1/spaces', {
            method: 'POST',
            token: aliceToken,
            body: { name: 'Persisted Sleeping', maxMembers: 3 },
          })
        ).json.data.id as string;

        const regBob = await apiJson(server1.baseUrl, '/api/v1/auth/register', {
          method: 'POST',
          body: { username: 'rst_bob', email: 'rst_bob@example.com', password: 'password123' },
        });
        const bobId = regBob.json.data.user.id as string;
        sUnentitled = regBob.json.data.defaultSpace.id as string;

        await apiJson(server1.baseUrl, '/api/v1/billing/admin/grants', {
          method: 'POST',
          headers: { 'x-wisle-admin-token': adminToken },
          body: { userId: aliceId, planId: 'max', durationDays: 30 },
        });
      } finally {
        await server1.close();
      }

      // Seed DB & fake Docker state representing an abrupt crash before clean shutdown
      const db = new Database(sqlitePath);
      const now = Date.now();
      const seedRuntime = (
        spaceId: string,
        ownerId: string,
        state: 'running' | 'sleeping',
        withUpstream: boolean,
      ) => {
        db.prepare(
          `INSERT OR REPLACE INTO space_runtimes (space_id, execution_mode, execution_owner_id, actor_user_id, state, runner_id, target_device_id, config_json, last_active_at_ms, updated_at_ms)
           VALUES (?, 'cloud_sandbox', ?, ?, ?, ?, NULL, ?, ?, ?)`,
        ).run(
          spaceId,
          ownerId,
          ownerId,
          state,
          `sbx_${spaceId}`,
          JSON.stringify({
            runnerId: `sbx_${spaceId}`,
            spaceId,
            executionMode: 'cloud_sandbox',
            executionOwnerId: ownerId,
            actorUserId: ownerId,
            state,
            machineSize: 's_1c2g',
            targetDeviceId: null,
            port: upstreamPort,
            ...(withUpstream ? { upstreamBaseUrl: `http://127.0.0.1:${upstreamPort}` } : {}),
            containerName: `wisle-sbx-${spaceId}`,
            volumeId: `wisle_space_${spaceId}`,
            lastActiveAtMs: now,
          }),
          now,
          now,
        );
      };

      seedRuntime(sEntitled, aliceId, 'running', true);
      seedRuntime(sDead, aliceId, 'running', true);
      seedRuntime(sSleep, aliceId, 'sleeping', false);

      const bobRow = db
        .prepare("SELECT id FROM users WHERE username = 'rst_bob'")
        .get() as { id: string };
      seedRuntime(sUnentitled, bobRow.id, 'running', true);

      // Pending WAL settlement waiting for replay on restart (ensure Max period covers [now - 120_000, now])
      db.prepare('UPDATE subscriptions SET current_period_start_ms = ? WHERE owner_user_id = ?').run(
        now - 240_000,
        aliceId,
      );
      db.prepare(
        `INSERT INTO pending_sandbox_settlements (idempotency_key, space_id, runner_id, execution_owner_id, actor_user_id, machine_size, started_at_ms, ended_at_ms, duration_seconds, reason, billing_run_id, slice_seq, entitlement_period_start_ms, attempts, last_error, created_at_ms, updated_at_ms)
         VALUES (?, ?, ?, ?, ?, 's_1c2g', ?, ?, 120, 'tick', 'run_wal', 1, NULL, 1, 'old crash', ?, ?)`,
      ).run('sbx:wal_replay:1', sEntitled, `sbx_${sEntitled}`, aliceId, aliceId, now - 120_000, now, now, now);
      db.close();

      // Docker still has running containers for sEntitled & sUnentitled, nothing running for sDead
      docker.containers.set(`wisle-sbx-${sEntitled}`, {
        id: 'cid_entitled',
        running: true,
        status: 'running',
        exitCode: 0,
        hostIp: '127.0.0.1',
        hostPort: upstreamPort,
        volumeName: `wisle_space_${sEntitled}`,
        args: [],
      });
      docker.containers.set(`wisle-sbx-${sUnentitled}`, {
        id: 'cid_unentitled',
        running: true,
        status: 'running',
        exitCode: 0,
        hostIp: '127.0.0.1',
        hostPort: upstreamPort,
        volumeName: `wisle_space_${sUnentitled}`,
        args: [],
      });

      const server2 = await startWisleCloudServer({
        config: baseCfg,
        dockerDriverOptions: {
          watchIntervalMs: 0,
          billingTickMs: 0,
          portAllocator: async () => upstreamPort,
          executor,
        },
      });
      try {
        await server2.ctx.services.runtime.reconcilePersistedCloudRuntimes();

        // 1. WAL replayed & deleted
        expect(server2.ctx.services.subscription.listPendingSettlements()).toHaveLength(0);
        const aliceSub = await apiJson(server2.baseUrl, '/api/v1/billing/subscription', {
          token: aliceToken,
        });
        expect(aliceSub.json.data.usedComputeMinutes).toBe(2);

        // 2. Entitled running container adopted
        expect(
          server2.ctx.services.runtime.getDockerDriver()!.getLiveDescriptor(sEntitled)?.state,
        ).toBe('running');

        // 3. Unentitled (Free Bob) running container stopped & DB converged to sleeping without upstreamBaseUrl
        expect(docker.containers.get(`wisle-sbx-${sUnentitled}`)?.running).toBe(false);
        const unentStatus = server2.ctx.services.runtime.getRuntimeStatus(
          bobRow.id,
          sUnentitled,
        );
        expect(unentStatus.state).toBe('sleeping');
        expect(unentStatus.upstreamBaseUrl).toBeUndefined();

        // 4. Dead container row converged to sleeping without upstreamBaseUrl
        const deadStatus = server2.ctx.services.runtime.getRuntimeStatus(aliceId, sDead);
        expect(deadStatus.state).toBe('sleeping');
        expect(deadStatus.upstreamBaseUrl).toBeUndefined();

        // 5. Persisted sleeping row wakes cleanly after restart (does not 404)
        const wakeSleeping = await apiJson(
          server2.baseUrl,
          `/api/v1/spaces/${sSleep}/runtime/wake`,
          { method: 'POST', token: aliceToken },
        );
        expect(wakeSleeping.status).toBe(200);
        expect(wakeSleeping.json.data.state).toBe('running');
      } finally {
        await server2.close();
      }
    } finally {
      rmSync(tmpDir, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
      await new Promise<void>((resolve) => fakeUpstream.close(() => resolve()));
    }
  });

  it('archives subscription_periods so cross-expiry CNY settlement is identical regardless of getSubscriptionForOwner call order, and blocks period change when flushRunningUsageUpTo fails', async () => {
    const adminToken = 'hist_period_admin';
    const { executor } = createFakeDockerExecutor();
    let fakeNow = 1_700_600_000_000;
    const fakeUpstream = createHttpServer((_req, res) => {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ ok: true }));
    });
    await new Promise<void>((resolve) => fakeUpstream.listen(0, '127.0.0.1', resolve));
    const upstreamPort = (fakeUpstream.address() as AddressInfo).port;

    try {
      await withTempCloudServer(
        {
          now: () => fakeNow,
          config: {
            serverMode: 'official',
            authMethods: ['password', 'pkce'],
            subscriptionEnforce: true,
            adminApiToken: adminToken,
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
          },
        },
        async ({ server }) => {
          if (server.ctx.dbHandle.dialect !== 'sqlite') throw new Error('Expected sqlite');
          const rawSqlite = server.ctx.dbHandle.rawSqlite;
          const setupUser = async (name: string) => {
            const reg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
              method: 'POST',
              body: { username: name, email: `${name}@example.com`, password: 'password123' },
            });
            const token = reg.json.data.accessToken as string;
            const userId = reg.json.data.user.id as string;
            const spaceId = reg.json.data.defaultSpace.id as string;
            await apiJson(server.baseUrl, '/api/v1/billing/admin/grants', {
              method: 'POST',
              headers: { 'x-wisle-admin-token': adminToken },
              body: { userId, planId: 'pro', durationDays: 30 },
            });
            await apiJson(server.baseUrl, '/api/v1/billing/topup', {
              method: 'POST',
              headers: { 'x-wisle-admin-token': adminToken },
              body: { ownerUserId: userId, amountCents: 100, idempotencyKey: `topup_${name}` },
            });
            rawSqlite
              .prepare("UPDATE billing_accounts SET currency = 'CNY' WHERE owner_user_id = ?")
              .run(userId);
            rawSqlite
              .prepare(
                'UPDATE subscriptions SET used_compute_minutes = 17999, current_period_start_ms = ?, current_period_end_ms = ? WHERE owner_user_id = ?',
              )
              .run(fakeNow - 86_400_000, fakeNow + 60_000, userId);
            return { token, userId, spaceId };
          };

          const uDirect = await setupUser('cny_direct');
          const uAfterRead = await setupUser('cny_after_read');
          const startSliceAt = fakeNow;

          // Advance past natural expiry BEFORE settling
          fakeNow += 120_000;

          // User 1: settle directly without prior getSubscriptionForOwner read
          const rDirect = server.ctx.services.subscription.settleSandboxUsage({
            ownerUserId: uDirect.userId,
            actorUserId: uDirect.userId,
            spaceId: uDirect.spaceId,
            runnerId: 'sbx_cny_1',
            machineSize: 's_1c2g',
            durationSeconds: 120,
            startedAtMs: startSliceAt,
            endedAtMs: startSliceAt + 120_000,
            reason: 'stop',
            idempotencyKey: 'sbx:cny_order:1',
          });

          // User 2: read getSubscriptionForOwner FIRST (normalizes subscriptions -> free & archives Pro to subscription_periods!), THEN settle
          const preReadSub = server.ctx.services.subscription.getSubscriptionForOwner(uAfterRead.userId);
          expect(preReadSub.planId).toBe('free');
          const rAfterRead = server.ctx.services.subscription.settleSandboxUsage({
            ownerUserId: uAfterRead.userId,
            actorUserId: uAfterRead.userId,
            spaceId: uAfterRead.spaceId,
            runnerId: 'sbx_cny_2',
            machineSize: 's_1c2g',
            durationSeconds: 120,
            startedAtMs: startSliceAt,
            endedAtMs: startSliceAt + 120_000,
            reason: 'stop',
            idempotencyKey: 'sbx:cny_order:2',
          });

          // Both MUST deduct 1 Pro remaining min + 1 post-expiry overage min = EXACT 1 fen CNY!
          expect(rDirect.deductedIncludedMinutes).toBe(1);
          expect(rDirect.overageMinutes).toBe(1);
          expect(rDirect.overageCostCents).toBe(1);
          expect(rAfterRead.deductedIncludedMinutes).toBe(1);
          expect(rAfterRead.overageMinutes).toBe(1);
          expect(rAfterRead.overageCostCents).toBe(1);
          expect(
            (await apiJson(server.baseUrl, '/api/v1/billing/account', { token: uDirect.token })).json
              .data.balanceCents,
          ).toBe(99);
          expect(
            (await apiJson(server.baseUrl, '/api/v1/billing/account', { token: uAfterRead.token }))
              .json.data.balanceCents,
          ).toBe(99);

          // Fail-closed onBeforeChange: if flushing running usage fails, redeem & admin grant reject 503 and do NOT replace period
          await apiJson(server.baseUrl, '/api/v1/billing/admin/grants', {
            method: 'POST',
            headers: { 'x-wisle-admin-token': adminToken },
            body: { userId: uDirect.userId, planId: 'pro', durationDays: 30 },
          });
          const maxCodeRes = await apiJson(server.baseUrl, '/api/v1/billing/admin/codes', {
            method: 'POST',
            headers: { 'x-wisle-admin-token': adminToken },
            body: { planId: 'max', durationDays: 30, count: 1 },
          });
          const maxCode = maxCodeRes.json.data.items[0].code as string;

          expect(
            (await apiJson(server.baseUrl, `/api/v1/spaces/${uDirect.spaceId}/runtime/start`, {
              method: 'POST',
              token: uDirect.token,
            })).status,
          ).toBe(200);
          fakeNow += 60_000;

          const origSettle = server.ctx.services.subscription.settleSandboxUsage.bind(
            server.ctx.services.subscription,
          );
          server.ctx.services.subscription.settleSandboxUsage = (() => {
            throw new Error('simulated_flush_db_error');
          }) as typeof server.ctx.services.subscription.settleSandboxUsage;

          const redeemBlocked = await apiJson(server.baseUrl, '/api/v1/billing/redeem', {
            method: 'POST',
            token: uDirect.token,
            body: { code: maxCode },
          });
          expect(redeemBlocked.status).toBe(503);
          const grantBlocked = await apiJson(server.baseUrl, '/api/v1/billing/admin/grants', {
            method: 'POST',
            headers: { 'x-wisle-admin-token': adminToken },
            body: { userId: uDirect.userId, planId: 'max', durationDays: 30 },
          });
          expect(grantBlocked.status).toBe(503);
          // Plan stays 'pro' (never swapped mid-failure!)
          expect(
            (await apiJson(server.baseUrl, '/api/v1/billing/subscription', { token: uDirect.token }))
              .json.data.planId,
          ).toBe('pro');

          // Once settlement recovers, flush succeeds cleanly and upgrade proceeds
          server.ctx.services.subscription.settleSandboxUsage = origSettle;
          const redeemOk = await apiJson(server.baseUrl, '/api/v1/billing/redeem', {
            method: 'POST',
            token: uDirect.token,
            body: { code: maxCode },
          });
          expect(redeemOk.status).toBe(200);
          expect(redeemOk.json.data.subscription.planId).toBe('max');
          expect(redeemOk.json.data.subscription.includedComputeMinutes).toBe(17999 + 45000);
        },
      );
    } finally {
      await new Promise<void>((resolve) => fakeUpstream.close(() => resolve()));
    }
  });

  it('handles three-state inspect (unknown daemon errors never converge to sleeping), launchIntoEntry/closeAll stop failures, and pre-Docker starting cursors + managed container orphan recovery + WAL drain', async () => {
    const adminToken = 'three_state_wal_admin';
    const tmpDir = mkdtempSync(join(tmpdir(), 'wisle-three-state-'));
    const sqlitePath = join(tmpDir, 'three_state.sqlite');
    const { executor, docker } = createFakeDockerExecutor();

    let inspectUnknown = false;
    let stopFail = false;
    let startingDbStateSeen: { state: string; config: Record<string, unknown> } | null = null;
    let fakeNow = 1_700_700_000_000;

    const fakeUpstream = createHttpServer((_req, res) => {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ ok: true }));
    });
    await new Promise<void>((resolve) => fakeUpstream.listen(0, '127.0.0.1', resolve));
    const upstreamPort = (fakeUpstream.address() as AddressInfo).port;

    let failHealth = false;
    let onRunCallback: (() => void) | null = null;
    const customExecutor: DockerCommandExecutor = async (bin, args, opts) => {
      const sub = args[0];
      if (sub === 'run') {
        const res = await executor(bin, args, opts);
        onRunCallback?.();
        return res;
      }
      if (sub === 'stop' && stopFail) {
        return { stdout: '', stderr: 'daemon stop timeout', exitCode: 1 };
      }
      if (sub === 'inspect' && inspectUnknown) {
        return { stdout: '', stderr: 'Cannot connect to the Docker daemon', exitCode: 1 };
      }
      if (sub === 'ps') {
        const lines: string[] = [];
        for (const [name, c] of docker.containers.entries()) {
          if (!c.args.includes('wisle.managed=true')) continue;
          const labelParts: string[] = [];
          for (let i = 0; i < c.args.length; i += 1) {
            if (c.args[i] === '--label' && c.args[i + 1]) {
              labelParts.push(c.args[i + 1]!);
            }
          }
          lines.push(
            JSON.stringify({
              ID: c.id,
              Names: name,
              State: c.running ? 'running' : 'exited',
              Labels: labelParts.join(','),
              Ports: `${c.hostIp}:${c.hostPort}->8788/tcp`,
            }),
          );
        }
        return { stdout: lines.join('\n'), stderr: '', exitCode: 0 };
      }
      return executor(bin, args, opts);
    };

    const baseCfg = {
      host: '127.0.0.1',
      port: 0,
      sqlitePath,
      runnerWorkspaceRoot: join(tmpDir, 'spaces'),
      jwtSecret: 'test-jwt-signing-secret-must-be-at-least-32-chars',
      credentialsMasterKey: Buffer.alloc(32, 0x42),
      serverMode: 'official' as const,
      authMethods: ['password' as const, 'pkce' as const],
      subscriptionEnforce: true,
      adminApiToken: adminToken,
      runnerIdleTimeoutMs: 0,
      sandboxWatchIntervalMs: 0,
      sandboxBillingTickMs: 0,
      sandboxHealthTimeoutMs: 120,
      sandboxHealthIntervalMs: 15,
    };

    try {
      let token = '';
      let userId = '';
      let space1 = '';
      let space2 = '';

      const server1 = await startWisleCloudServer({
        now: () => fakeNow,
        config: baseCfg,
        dockerDriverOptions: {
          watchIntervalMs: 0,
          billingTickMs: 0,
          now: () => fakeNow,
          portAllocator: async () => upstreamPort,
          executor: customExecutor,
          healthProbe: async () => !failHealth,
        },
      });
      try {
        const reg = await apiJson(server1.baseUrl, '/api/v1/auth/register', {
          method: 'POST',
          body: { username: 'three_st', email: 'three_st@example.com', password: 'password123' },
        });
        token = reg.json.data.accessToken as string;
        userId = reg.json.data.user.id as string;
        space1 = reg.json.data.defaultSpace.id as string;
        space2 = (
          await apiJson(server1.baseUrl, '/api/v1/spaces', {
            method: 'POST',
            token,
            body: { name: 'Launch Fail Space', maxMembers: 3 },
          })
        ).json.data.id as string;

        await apiJson(server1.baseUrl, '/api/v1/billing/admin/grants', {
          method: 'POST',
          headers: { 'x-wisle-admin-token': adminToken },
          body: { userId, planId: 'pro', durationDays: 30 },
        });

        // 1. Verify 'starting' + initial billing cursors persisted BEFORE docker run executes
        if (server1.ctx.dbHandle.dialect !== 'sqlite') throw new Error('Expected sqlite');
        onRunCallback = () => {
          const row = server1.ctx.dbHandle.dialect === 'sqlite'
            ? (server1.ctx.dbHandle.rawSqlite
                .prepare('SELECT state, config_json FROM space_runtimes WHERE space_id = ?')
                .get(space1) as { state: string; config_json: string } | undefined)
            : undefined;
          if (row) {
            startingDbStateSeen = { state: row.state, config: JSON.parse(row.config_json) };
          }
        };
        expect(
          (await apiJson(server1.baseUrl, `/api/v1/spaces/${space1}/runtime/start`, {
            method: 'POST',
            token,
          })).status,
        ).toBe(200);
        onRunCallback = null;
        expect(startingDbStateSeen).not.toBeNull();
        expect(startingDbStateSeen!.state).toBe('starting');
        expect(typeof startingDbStateSeen!.config.billingRunId).toBe('string');
        expect(startingDbStateSeen!.config.lastBilledAtMs).toBe(fakeNow);
        expect(startingDbStateSeen!.config.sliceSeq).toBe(0);

        // 2. inspect returning 'unknown' on healthy container skips unexpected exit; on stopping container never marks 'sleeping'
        const driver1 = server1.ctx.services.runtime.getDockerDriver()!;
        inspectUnknown = true;
        await driver1.watchSandboxes();
        expect(driver1.getLiveDescriptor(space1)?.state).toBe('running');

        stopFail = true;
        fakeNow += 60_000;
        const failedStop = await apiJson(server1.baseUrl, `/api/v1/spaces/${space1}/runtime/stop`, {
          method: 'POST',
          token,
        });
        expect(failedStop.status).toBe(503);
        await driver1.watchSandboxes(); // inspect is STILL unknown + stop still failing -> keeps running & holds slot!
        expect(driver1.getLiveDescriptor(space1)?.state).toBe('running');
        expect(server1.ctx.services.runtime.countActiveCloudSandboxesForOwner(userId)).toBe(1);

        // Recover inspect & stop -> completes sleeping cleanly
        inspectUnknown = false;
        stopFail = false;
        await driver1.watchSandboxes();
        expect(driver1.getLiveDescriptor(space1)?.state).toBe('sleeping');

        // 3. launchIntoEntry startup failure when backend.stop fails -> stays 'running' (without upstream) and cleans up on recovery
        failHealth = true;
        stopFail = true;
        const failStart = await apiJson(server1.baseUrl, `/api/v1/spaces/${space2}/runtime/start`, {
          method: 'POST',
          token,
        });
        expect(failStart.status).toBe(503);
        const failDesc = driver1.getLiveDescriptor(space2)!;
        expect(failDesc.state).toBe('running');
        expect(failDesc.upstreamBaseUrl).toBeUndefined();
        failHealth = false;
        stopFail = false;
        await driver1.watchSandboxes();
        expect(driver1.getLiveDescriptor(space2)?.state).toBe('sleeping');

        // 4. Restart space1, run +60s, fail backend.stop during closeAll() -> DB MUST stay 'running' with WAL slice!
        expect(
          (await apiJson(server1.baseUrl, `/api/v1/spaces/${space1}/runtime/wake`, {
            method: 'POST',
            token,
          })).status,
        ).toBe(200);
        fakeNow += 60_000;
        stopFail = true;
      } finally {
        await server1.close();
      }

      stopFail = false;
      const dbInspect = new Database(sqlitePath);
      let parsedBefore: Record<string, unknown>;
      try {
        const afterCloseRow = dbInspect
          .prepare('SELECT state, config_json FROM space_runtimes WHERE space_id = ?')
          .get(space1) as { state: string; config_json: string };
        expect(afterCloseRow.state).toBe('running');
        const walRows = dbInspect.prepare('SELECT * FROM pending_sandbox_settlements').all();
        expect(walRows.length).toBeGreaterThanOrEqual(1);

        // Corrupt DB row for space1 to 'sleeping' while keeping container running in Docker + add 2 min elapsed offline time
        // so server2 tests BOTH listManagedContainers orphan discovery + pre-crash lastBilledAtMs recovery + WAL failure retry in tickSandboxes!
        parsedBefore = JSON.parse(afterCloseRow.config_json) as Record<string, unknown>;
        dbInspect
          .prepare("UPDATE space_runtimes SET state = 'sleeping' WHERE space_id = ?")
          .run(space1);
      } finally {
        dbInspect.close();
      }

      fakeNow += 120_000; // +2 min between crash and server2 restart

      const server2 = await startWisleCloudServer({
        now: () => fakeNow,
        config: baseCfg,
        dockerDriverOptions: {
          watchIntervalMs: 0,
          billingTickMs: 0,
          now: () => fakeNow,
          portAllocator: async () => upstreamPort,
          executor: customExecutor,
        },
      });
      try {
        // Inject failure on startup WAL replay first, then verify tickSandboxes drains it cleanly!
        const subSvc = server2.ctx.services.subscription;
        const origSettle = subSvc.settleSandboxUsage.bind(subSvc);
        let failFirstWal = true;
        subSvc.settleSandboxUsage = ((inp) => {
          if (failFirstWal) {
            failFirstWal = false;
            throw new Error('startup_wal_transient_fail');
          }
          return origSettle(inp);
        }) as typeof subSvc.settleSandboxUsage;

        await server2.ctx.services.runtime.reconcilePersistedCloudRuntimes();
        // Orphan running container discovered via listManagedContainers -> adopted!
        const adopted = server2.ctx.services.runtime.getDockerDriver()!.getLiveDescriptor(space1)!;
        expect(adopted.state).toBe('running');
        expect(typeof parsedBefore.billingRunId).toBe('string');

        // tickSandboxes drains remaining WAL & settles catch-up elapsed minutes without double charge!
        subSvc.settleSandboxUsage = origSettle;
        await server2.ctx.services.runtime.getDockerDriver()!.tickSandboxes();
        expect(subSvc.listPendingSettlements()).toHaveLength(0);
        const subAfter = await apiJson(server2.baseUrl, '/api/v1/billing/subscription', { token });
        // 1m before fail-stop + 1m idle-until-closeAll(WAL) + 2m downtime + prior space1 tick(1m) = exact integer used minutes >= 4
        expect(subAfter.json.data.usedComputeMinutes).toBeGreaterThanOrEqual(4);
      } finally {
        await server2.close();
      }
    } finally {
      rmSync(tmpDir, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
      await new Promise<void>((resolve) => fakeUpstream.close(() => resolve()));
    }
  });

  it('hardens MobileGateway against RUNTIME_UNAVAILABLE fallback, legacy self_hosted_process on host.describe, rapid A->B->C space switch muxWanted, and non-AppError 4503 eviction', async () => {
    const adminToken = 'mob_r3_admin';
    const { executor } = createFakeDockerExecutor();
    let fakeNow = 1_700_800_000_000;
    const fakeUpstream = createHttpServer((_req, res) => {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ ok: true }));
    });
    const upstreamMux = new WebSocketServer({ server: fakeUpstream });
    upstreamMux.on('connection', ws => serveMuxBaselines(ws));
    await new Promise<void>((resolve) => fakeUpstream.listen(0, '127.0.0.1', resolve));
    const upstreamPort = (fakeUpstream.address() as AddressInfo).port;

    try {
      await withTempCloudServer(
        {
          now: () => fakeNow,
          config: {
            serverMode: 'official',
            authMethods: ['password', 'pkce'],
            subscriptionEnforce: true,
            adminApiToken: adminToken,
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
          },
        },
        async ({ server }) => {
          const reg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
            method: 'POST',
            body: { username: 'mob_r3', email: 'mob_r3@example.com', password: 'password123' },
          });
          const token = reg.json.data.accessToken as string;
          const userId = reg.json.data.user.id as string;
          const spaceA = reg.json.data.defaultSpace.id as string;
          const spaceB = (
            await apiJson(server.baseUrl, '/api/v1/spaces', {
              method: 'POST',
              token,
              body: { name: 'Space B', maxMembers: 3 },
            })
          ).json.data.id as string;
          const spaceC = (
            await apiJson(server.baseUrl, '/api/v1/spaces', {
              method: 'POST',
              token,
              body: { name: 'Space C', maxMembers: 3 },
            })
          ).json.data.id as string;

          await apiJson(server.baseUrl, '/api/v1/billing/admin/grants', {
            method: 'POST',
            headers: { 'x-wisle-admin-token': adminToken },
            body: { userId, planId: 'max', durationDays: 30 },
          });

          const mobWs = new WebSocket(`${server.wsBaseUrl}/mobile/v2/ws`, {
            headers: { authorization: `Bearer ${token}` },
          });
          await waitForWsOpen(mobWs);

          // 1. Legacy self_hosted_process row in official/enforced mode -> host.describe MUST NOT expose upstream!
          if (server.ctx.dbHandle.dialect !== 'sqlite') throw new Error('Expected sqlite');
          server.ctx.dbHandle.rawSqlite
            .prepare(
              `INSERT OR REPLACE INTO space_runtimes (space_id, execution_mode, execution_owner_id, actor_user_id, state, runner_id, target_device_id, config_json, last_active_at_ms, updated_at_ms)
               VALUES (?, 'self_hosted_process', ?, ?, 'running', 'sh_legacy', NULL, ?, ?, ?)`,
            )
            .run(
              spaceA,
              userId,
              userId,
              JSON.stringify({
                runnerId: 'sh_legacy',
                spaceId: spaceA,
                executionMode: 'self_hosted_process',
                executionOwnerId: userId,
                actorUserId: userId,
                state: 'running',
                port: upstreamPort,
                upstreamBaseUrl: `http://127.0.0.1:${upstreamPort}`,
                lastActiveAtMs: fakeNow,
              }),
              fakeNow,
              fakeNow,
            );
          const descLegacyP = nextWsJson(
            mobWs,
            (m) => m.type === 'dshd.host.rpc.response' && m.payload?.requestId === 'desc_sh_legacy',
          );
          mobWs.send(
            JSON.stringify({
              type: 'dshd.host.rpc.request',
              requestId: 'desc_sh_legacy',
              spaceId: spaceA,
              method: 'host.describe',
            }),
          );
          const descLegacy = await descLegacyP;
          expect(descLegacy.payload.ok).toBe(true);
          expect(descLegacy.payload.value.upstream).toBeUndefined();

          // Clean legacy row back to stopped cloud_sandbox
          server.ctx.dbHandle.rawSqlite
            .prepare('DELETE FROM space_runtimes WHERE space_id = ?')
            .run(spaceA);

          // 2. official/enforced RUNTIME_UNAVAILABLE from ensureUpstreamForSpace MUST throw (never fallback to stale runtime)
          const origEnsure = server.ctx.services.runtime.ensureUpstreamForSpace.bind(
            server.ctx.services.runtime,
          );
          server.ctx.services.runtime.ensureUpstreamForSpace = (async () => {
            const { AppError } = await import('../src/shared/errors.js');
            throw new AppError({
              code: 'RUNTIME_UNAVAILABLE',
              status: 503,
              message: 'sandbox_down_no_fallback',
              retryable: true,
            });
          }) as typeof server.ctx.services.runtime.ensureUpstreamForSpace;

          const noFallbackP = nextWsJson(
            mobWs,
            (m) => m.type === 'dshd.host.rpc.response' && m.payload?.requestId === 'no_fallback_503',
          );
          mobWs.send(
            JSON.stringify({
              type: 'dshd.host.rpc.request',
              requestId: 'no_fallback_503',
              spaceId: spaceA,
              method: 'session.list',
            }),
          );
          const noFallback = await noFallbackP;
          expect(noFallback.payload.ok).toBe(false);
          expect(noFallback.payload.code).toBe('RUNTIME_UNAVAILABLE');
          server.ctx.services.runtime.ensureUpstreamForSpace = origEnsure;

          // 3. B can never become the implicit target before its subscription is ready.
          const subAP = nextWsJson(
            mobWs,
            (m) => m.type === 'dshd.host.rpc.response' && m.payload?.requestId === 'sub_a',
          );
          mobWs.send(
            JSON.stringify({ type: 'dshd.host.mux.subscribe', requestId: 'sub_a', spaceId: spaceA }),
          );
          expect((await subAP).payload.ok).toBe(true);

          let releaseB!: () => void;
          let enteredB!: () => void;
          const bPending = new Promise<void>(resolve => { enteredB = resolve; });
          server.ctx.services.runtime.ensureUpstreamForSpace = (async (a, s, o) => {
            if (s === spaceB) {
              await new Promise<void>((r) => {
                releaseB = r;
                enteredB();
              });
            }
            return origEnsure(a, s, o);
          }) as typeof server.ctx.services.runtime.ensureUpstreamForSpace;

          mobWs.send(
            JSON.stringify({ type: 'mobile.space.select', requestId: 'sel_b', spaceId: spaceB }),
          );
          await bPending;
          const pendingReply = nextWsJson(mobWs, m => m.payload?.requestId === 'during_selection');
          mobWs.send(JSON.stringify({
            type: 'dshd.host.rpc.request', requestId: 'during_selection', method: 'session.create',
          }));
          expect((await pendingReply).payload).toMatchObject({ ok: false, code: 'SPACE_SELECT_PENDING' });
          const canceledB = nextWsJson(mobWs, m => m.payload?.requestId === 'sel_b');
          const ackCP = nextWsJson(mobWs, (m) => m.type === 'mobile.hello_ack' && m.spaceId === spaceC);
          mobWs.send(
            JSON.stringify({ type: 'mobile.space.select', requestId: 'sel_c', spaceId: spaceC }),
          );
          expect((await canceledB).payload).toMatchObject({ ok: false, code: 'SPACE_SELECT_SUPERSEDED' });
          expect(await ackCP).toMatchObject({ spaceId: spaceC, requestId: 'sel_c' });
          releaseB();
          server.ctx.services.runtime.ensureUpstreamForSpace = origEnsure;

          const frameCP = nextWsJson(
            mobWs,
            (m) =>
              m.type === 'dshd.host.mux.frame' &&
              m.payload?.envelope?.payload?.sessionId === 'ses_c_live',
          );
          server.ctx.services.session.emitMuxPayload(spaceC, {
            type: 'host/session-added',
            sessionId: 'ses_c_live',
          });
          expect((await frameCP).spaceId).toBe(spaceC);

          // 4. Non-AppError thrown in checkRunningEntitlement evicts spaceC and closes WS with 4503 (RUNTIME_UNAVAILABLE)
          const dockerDriver = server.ctx.services.runtime.getDockerDriver()!;
          const origCheck = (dockerDriver as any).checkRunningEntitlement;
          const wsClosed = waitForWsClose(mobWs);
          (dockerDriver as any).checkRunningEntitlement = async () => {
            throw new Error('non_app_error_evict_boom');
          };
          await dockerDriver.tickSandboxes();
          const closedInfo = await wsClosed;
          expect(closedInfo.code).toBe(4503);
          expect(closedInfo.reason).toBe('RUNTIME_UNAVAILABLE');
          (dockerDriver as any).checkRunningEntitlement = origCheck;
        },
      );
    } finally {
      upstreamMux.close();
      await new Promise<void>((resolve) => fakeUpstream.close(() => resolve()));
    }
  });

  it('protects committed CAS blobs on concurrent rollback, normalizes Zstd bundles to gzip on import, and unifies quotaLimitCents=1 overage bucket checks', async () => {
    const adminToken = 'cas_zstd_quota_admin';
    const tmpBundleRoot = mkdtempSync(join(tmpdir(), 'wisle-zstd-cas-'));
    const { executor } = createFakeDockerExecutor();
    let fakeNow = 1_700_900_000_000;
    const fakeUpstream = createHttpServer((_req, res) => {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ ok: true }));
    });
    await new Promise<void>((resolve) => fakeUpstream.listen(0, '127.0.0.1', resolve));
    const upstreamPort = (fakeUpstream.address() as AddressInfo).port;

    try {
      await withTempCloudServer(
        {
          now: () => fakeNow,
          config: {
            serverMode: 'official',
            authMethods: ['password', 'pkce'],
            subscriptionEnforce: true,
            adminApiToken: adminToken,
            bundleStorageRoot: tmpBundleRoot,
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
          },
        },
        async ({ server }) => {
          const reg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
            method: 'POST',
            body: { username: 'zstd_u', email: 'zstd_u@example.com', password: 'password123' },
          });
          const token = reg.json.data.accessToken as string;
          const userId = reg.json.data.user.id as string;
          const spaceId = reg.json.data.defaultSpace.id as string;

          await apiJson(server.baseUrl, '/api/v1/billing/admin/grants', {
            method: 'POST',
            headers: { 'x-wisle-admin-token': adminToken },
            body: { userId, planId: 'pro', durationDays: 30 },
          });

          // 1. Committed CAS blob B stays intact when another blob A fails inside transaction
          const blobB = Buffer.from('committed-cas-blob-B');
          const shaB = createHash('sha256').update(blobB).digest('hex');
          const putB = await fetch(
            `${server.baseUrl}/api/v1/spaces/${spaceId}/attachments/blobs/${shaB}`,
            {
              method: 'PUT',
              headers: { authorization: `Bearer ${token}`, 'content-type': 'application/octet-stream' },
              body: blobB,
            },
          );
          expect([200, 201]).toContain(putB.status);
          const pathB = join(tmpBundleRoot, 'spaces', spaceId, 'attachments', 'blobs', shaB.slice(0, 2), shaB);
          expect(existsSync(pathB)).toBe(true);

          if (server.ctx.dbHandle.dialect !== 'sqlite') throw new Error('Expected sqlite');
          const blobA = Buffer.from('failed-cas-blob-A');
          const shaA = createHash('sha256').update(blobA).digest('hex');
          const pathA = join(tmpBundleRoot, 'spaces', spaceId, 'attachments', 'blobs', shaA.slice(0, 2), shaA);
          server.ctx.dbHandle.rawSqlite.exec(
            `CREATE TEMP TRIGGER abort_blob_a BEFORE INSERT ON space_attachment_blobs
             WHEN NEW.sha256 = '${shaA}'
             BEGIN SELECT RAISE(ABORT, 'abort_a'); END;`,
          );
          const putA = await fetch(
            `${server.baseUrl}/api/v1/spaces/${spaceId}/attachments/blobs/${shaA}`,
            {
              method: 'PUT',
              headers: { authorization: `Bearer ${token}`, 'content-type': 'application/octet-stream' },
              body: blobA,
            },
          );
          expect(putA.status).toBe(500);
          expect(existsSync(pathA)).toBe(false);
          expect(existsSync(pathB)).toBe(true);
          server.ctx.dbHandle.rawSqlite.exec('DROP TRIGGER IF EXISTS abort_blob_a;');

          // 2. Zstd import normalizes to self-consistent gzip manifest & decodable payload on getBundle
          const events = [
            { type: 'user/message', seq: 0, time: fakeNow, surfaceOp: 'append', data: { text: 'zstd msg' } },
          ];
          const ndjson = `${JSON.stringify(events[0])}\n`;
          const rawBuf = Buffer.from(ndjson, 'utf8');
          const zstdBuf = zstdCompressSync(rawBuf);
          const zstdManifest: BundleManifestV1 = {
            bundleVersion: '1.0',
            sessionId: 'ses_zstd_in',
            spaceId,
            title: 'Zstd Imported Session',
            createdAtMs: fakeNow,
            exportedAtMs: fakeNow,
            sourceRuntime: {
              kind: 'desktop',
              os: 'win32',
              arch: 'x64',
              harnessFormatVersion: 4,
              clientVersion: '0.4.0',
            },
            workspaceRef: { mode: 'no-directory' },
            lineage: {
              origin: 'primary',
              parentSessionId: null,
              isSeeded: false,
              inheritedEventCount: 0,
              delegationDepth: 0,
              agentPreset: null,
            },
            eventsDigest: {
              codec: 'zstd',
              sha256Uncompressed: createHash('sha256').update(rawBuf).digest('hex'),
              sha256Compressed: createHash('sha256').update(zstdBuf).digest('hex'),
              uncompressedBytes: rawBuf.byteLength,
              compressedBytes: zstdBuf.byteLength,
              eventCount: 1,
              firstSeq: 0,
              lastSeq: 0,
            },
            attachments: [],
          };
          const importZstdRes = await apiJson(
            server.baseUrl,
            `/api/v1/spaces/${spaceId}/sessions/import`,
            {
              method: 'POST',
              token,
              body: {
                bundleSha256: computeBundleSha256(zstdManifest),
                manifest: zstdManifest,
                eventsGzipBase64: zstdBuf.toString('base64'),
              },
            },
          );
          expect(importZstdRes.status).toBe(201);
          expect(importZstdRes.json.data.manifest.eventsDigest.codec).toBe('gzip');

          const fetchedBundle = server.ctx.services.bundle.getBundle(
            userId,
            spaceId,
            importZstdRes.json.data.bundleId,
          );
          expect(fetchedBundle.eventsCodec).toBe('gzip');
          expect(fetchedBundle.manifest.eventsDigest.codec).toBe('gzip');
          expect(fetchedBundle.bundleSha256).toBe(computeBundleSha256(fetchedBundle.manifest));
          const decodedGz = gunzipSync(Buffer.from(fetchedBundle.eventsGzipBase64, 'base64')).toString('utf8');
          expect(decodedGz).toContain('zstd msg');

          // 3. USD quotaLimitCents=1 matches launch pre-check & exhaustion consistently inside bucket!
          await apiJson(server.baseUrl, '/api/v1/billing/topup', {
            method: 'POST',
            headers: { 'x-wisle-admin-token': adminToken },
            body: { ownerUserId: userId, amountCents: 10, idempotencyKey: 'q1_topup' },
          });
          await apiJson(server.baseUrl, '/api/v1/billing/quota', {
            method: 'POST',
            headers: { 'x-wisle-admin-token': adminToken },
            body: { ownerUserId: userId, quotaLimitCents: 1 },
          });
          server.ctx.dbHandle.rawSqlite
            .prepare(
              "UPDATE billing_accounts SET used_this_period_cents = 1, status = 'active' WHERE owner_user_id = ?",
            )
            .run(userId);
          server.ctx.dbHandle.rawSqlite
            .prepare(
              'UPDATE subscriptions SET used_compute_minutes = 18000, overage_minutes_in_period = 1, overage_billed_cents_in_period = 1 WHERE owner_user_id = ?',
            )
            .run(userId);

          // At overageMinutes=1, quotaLimit=1, usedThisPeriod=1: next 1x minute costs 0 -> pre-check & launch SUCCEED!
          const launchAtQuota1 = await apiJson(
            server.baseUrl,
            `/api/v1/spaces/${spaceId}/runtime/start`,
            { method: 'POST', token },
          );
          expect(launchAtQuota1.status).toBe(200);
          fakeNow += 60_000;
          await server.ctx.services.runtime.getDockerDriver()!.tickSandboxes();
          // Settled min 2 (cost 0, still inside bucket [1..12]) -> stays active & running!
          expect(
            server.ctx.services.runtime.getDockerDriver()!.getLiveDescriptor(spaceId)?.state,
          ).toBe('running');
          expect(
            (await apiJson(server.baseUrl, '/api/v1/billing/account', { token })).json.data.status,
          ).toBe('active');
          await apiJson(server.baseUrl, `/api/v1/spaces/${spaceId}/runtime/stop`, {
            method: 'POST',
            token,
          });
        },
      );
    } finally {
      rmSync(tmpBundleRoot, { recursive: true, force: true });
      await new Promise<void>((resolve) => fakeUpstream.close(() => resolve()));
    }
  });

  // ── Round-4 Regression Suite (#55): 11 fixes P1-1..P1-6 & P2-A..P2-E ──

  it('P1-1: atomically persists usage_records.slice_ended_at_ms, deletes WAL, advances space_runtimes cursor, and prevents same-key replay from swallowing unbilled time', async () => {
    const adminToken = 'p1_1_admin';
    const { executor } = createFakeDockerExecutor();
    let fakeNow = 1_796_000_000_000;
    const fakeUpstream = createHttpServer((_req, res) => {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ ok: true }));
    });
    await new Promise<void>((resolve) => fakeUpstream.listen(0, '127.0.0.1', resolve));
    const upstreamPort = (fakeUpstream.address() as AddressInfo).port;

    try {
      await withTempCloudServer(
        {
          now: () => fakeNow,
          config: {
            serverMode: 'official',
            authMethods: ['password', 'pkce'],
            subscriptionEnforce: true,
            adminApiToken: adminToken,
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
          },
        },
        async ({ server }) => {
          const reg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
            method: 'POST',
            body: { username: 'p1_1_user', email: 'p1_1@example.com', password: 'password123' },
          });
          const token = reg.json.data.accessToken as string;
          const userId = reg.json.data.user.id as string;
          const spaceId = reg.json.data.defaultSpace.id as string;

          await apiJson(server.baseUrl, '/api/v1/billing/admin/grants', {
            method: 'POST',
            headers: { 'x-wisle-admin-token': adminToken },
            body: { userId, planId: 'pro', durationDays: 30 },
          });

          const startRes = await apiJson(server.baseUrl, `/api/v1/spaces/${spaceId}/runtime/start`, {
            method: 'POST',
            token,
          });
          expect(startRes.status).toBe(200);
          const billingRunId = server.ctx.services.runtime.getDockerDriver()!.getLiveDescriptor(spaceId)!.billingRunId!;

          // Settle slice 1: [T0, T0 + 60_000]
          fakeNow += 60_000;
          await server.ctx.services.runtime.getDockerDriver()!.tickSandboxes();

          if (server.ctx.dbHandle.dialect !== 'sqlite') throw new Error('Expected sqlite');
          const usageRow = server.ctx.dbHandle.rawSqlite
            .prepare('SELECT slice_ended_at_ms, actor_type FROM usage_records WHERE owner_user_id = ?')
            .get(userId) as { slice_ended_at_ms: number | null; actor_type: string };
          expect(usageRow.slice_ended_at_ms).toBe(1_796_000_060_000);
          expect(usageRow.actor_type).toBe('system');

          const rtRow = server.ctx.dbHandle.rawSqlite
            .prepare('SELECT config_json FROM space_runtimes WHERE space_id = ?')
            .get(spaceId) as { config_json: string };
          const rtCfg = JSON.parse(rtRow.config_json) as { lastBilledAtMs: number; sliceSeq: number };
          expect(rtCfg.lastBilledAtMs).toBe(1_796_000_060_000);
          expect(rtCfg.sliceSeq).toBe(1);
          expect(server.ctx.services.subscription.listPendingSettlements()).toHaveLength(0);

          // Simulate stale retry of key sbx:${billingRunId}:1 claiming endedAtMs = T0 + 180_000
          server.ctx.services.subscription.enqueuePendingSettlement({
            idempotencyKey: `sbx:${billingRunId}:1`,
            spaceId,
            runnerId: 'r1',
            executionOwnerId: userId,
            actorUserId: userId,
            machineSize: 's_1c2g',
            startedAtMs: 1_796_000_000_000,
            endedAtMs: 1_796_000_180_000,
            durationSeconds: 180,
            reason: 'tick',
            billingRunId,
            sliceSeq: 1,
            entitlementPeriodStartMs: 1_796_000_000_000,
          });
          const replay = server.ctx.services.subscription.settleSandboxUsage({
            ownerUserId: userId,
            actorUserId: userId,
            spaceId,
            runnerId: 'r1',
            machineSize: 's_1c2g',
            durationSeconds: 180,
            startedAtMs: 1_796_000_000_000,
            endedAtMs: 1_796_000_180_000,
            reason: 'tick',
            idempotencyKey: `sbx:${billingRunId}:1`,
            billingRunId,
            sliceSeq: 1,
          });
          expect(replay.replayed).toBe(true);
          expect(replay.committedEndedAtMs).toBe(1_796_000_060_000);
          expect(server.ctx.services.subscription.listPendingSettlements()).toHaveLength(0);

          // Simulate crash with stale in-memory pendingTickSlice claiming endedAtMs = T0 + 180_000, then flush + tick at T0 + 180_000
          fakeNow = 1_796_000_180_000;
          const driver = server.ctx.services.runtime.getDockerDriver()!;
          const entry = (driver as any).entries.get(spaceId);
          entry.lastBilledAtMs = 1_796_000_000_000;
          entry.sliceSeq = 0;
          entry.pendingTickSlice = {
            spaceId,
            runnerId: entry.descriptor.runnerId,
            executionOwnerId: userId,
            actorUserId: userId,
            machineSize: 's_1c2g',
            startedAtMs: 1_796_000_000_000,
            endedAtMs: 1_796_000_180_000,
            durationSeconds: 180,
            reason: 'tick',
            idempotencyKey: `sbx:${billingRunId}:1`,
            billingRunId,
            sliceSeq: 1,
            entitlementPeriodStartMs: entry.entitlementPeriodStartMs,
          };
          await driver.tickSandboxes();
          // After flush committed T0+60s, tick immediately billed remaining [T0+60s, T0+180s] = +2 min (total 3 min)!
          expect(entry.lastBilledAtMs).toBe(1_796_000_180_000);
          expect(entry.sliceSeq).toBe(2);
          const subView = (await apiJson(server.baseUrl, '/api/v1/billing/subscription', { token }))
            .json.data;
          expect(subView.usedComputeMinutes).toBe(3);
        },
      );
    } finally {
      await new Promise<void>((resolve) => fakeUpstream.close(() => resolve()));
    }
  });

  it('P2-A: rejects missing or empty Docker State as unknown and parses valid FinishedAt (ignoring Go zero time)', async () => {
    const adminToken = 'p2_a_admin';
    const { executor, docker } = createFakeDockerExecutor();
    let fakeNow = 1_796_100_000_000;

    await withTempCloudServer(
      {
        now: () => fakeNow,
        config: {
          serverMode: 'official',
          authMethods: ['password', 'pkce'],
          subscriptionEnforce: true,
          adminApiToken: adminToken,
          runnerIdleTimeoutMs: 0,
          sandboxWatchIntervalMs: 0,
          sandboxBillingTickMs: 0,
        },
        dockerDriverOptions: {
          watchIntervalMs: 0,
          billingTickMs: 0,
          now: () => fakeNow,
          executor,
        },
      },
      async ({ server }) => {
        const reg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
          method: 'POST',
          body: { username: 'p2a_user', email: 'p2a@example.com', password: 'password123' },
        });
        const userId = reg.json.data.user.id as string;
        const sp1 = reg.json.data.defaultSpace.id as string;
        await apiJson(server.baseUrl, '/api/v1/billing/admin/grants', {
          method: 'POST',
          headers: { 'x-wisle-admin-token': adminToken },
          body: { userId, planId: 'max', durationDays: 30 },
        });

        const driver = server.ctx.services.runtime.getDockerDriver()!;
        const sp2 = (
          await apiJson(server.baseUrl, '/api/v1/spaces', {
            method: 'POST',
            token: reg.json.data.accessToken,
            body: { name: 'P2A Space 2', maxMembers: 3 },
          })
        ).json.data.id as string;
        const sp3 = (
          await apiJson(server.baseUrl, '/api/v1/spaces', {
            method: 'POST',
            token: reg.json.data.accessToken,
            body: { name: 'P2A Space 3', maxMembers: 3 },
          })
        ).json.data.id as string;

        docker.containers.set(`wisle-sbx-${sp1}`, {
          id: 'cid_omit',
          running: false,
          status: 'exited',
          exitCode: 0,
          omitState: true,
          hostIp: '127.0.0.1',
          hostPort: 49101,
          volumeName: `wisle_space_${sp1}`,
          args: [],
        });
        docker.containers.set(`wisle-sbx-${sp2}`, {
          id: 'cid_empty_state',
          running: false,
          status: '',
          exitCode: 0,
          invalidState: true,
          hostIp: '127.0.0.1',
          hostPort: 49102,
          volumeName: `wisle_space_${sp2}`,
          args: [],
        });
        const zeroExitLastActive = fakeNow + 70_000;
        fakeNow += 200_000;
        docker.containers.set(`wisle-sbx-${sp3}`, {
          id: 'cid_zero_finished',
          running: false,
          status: 'exited',
          exitCode: 137,
          finishedAt: '0001-01-01T00:00:00Z',
          hostIp: '127.0.0.1',
          hostPort: 49103,
          volumeName: `wisle_space_${sp3}`,
          args: [],
        });

        const baseDesc = (spaceId: string, extras: Record<string, unknown> = {}) => ({
          runnerId: `sbx_${spaceId}`,
          spaceId,
          executionMode: 'cloud_sandbox' as const,
          executionOwnerId: userId,
          actorUserId: userId,
          state: 'running' as const,
          machineSize: 's_1c2g' as const,
          targetDeviceId: null,
          lastActiveAtMs: fakeNow - 200_000,
          billingRunId: `run_${spaceId}`,
          runningStartedAtMs: fakeNow - 200_000,
          lastBilledAtMs: fakeNow - 200_000,
          sliceSeq: 0,
          ...extras,
        });

        // Omit State & empty State{} must yield 'unknown' (NOT mark sleeping)
        expect(await driver.reconcilePersistedContainer(baseDesc(sp1), () => {})).toBe('unknown');
        expect(await driver.reconcilePersistedContainer(baseDesc(sp2), () => {})).toBe('unknown');

        // Go zero timestamp FinishedAt is ignored -> falls back cleanly instead of clamping to 0
        expect(
          await driver.reconcilePersistedContainer(
            baseDesc(sp3, { lastActiveAtMs: zeroExitLastActive }),
            () => {},
          ),
        ).toBe('sleeping');
        const usedAfterZeroExit = (
          await apiJson(server.baseUrl, '/api/v1/billing/subscription', {
            token: reg.json.data.accessToken,
          })
        ).json.data.usedComputeMinutes;
        expect(usedAfterZeroExit).toBe(2);
      },
    );
  });

  it('P1-2: retains active concurrency slot as placeholder when inspect returns unknown on startup, skips bogus ticks, then evicts/recovers on daemon recovery', async () => {
    const adminToken = 'p1_2_admin';
    let fakeNow = 1_796_200_000_000;
    const tmpDir = mkdtempSync(join(tmpdir(), 'wisle-p1-2-'));
    const sqlitePath = join(tmpDir, 'cloud.sqlite');
    let dockerDown = true;
    const { executor, docker } = createFakeDockerExecutor();
    const wrappedExecutor: DockerCommandExecutor = async (bin, args) => {
      if (dockerDown && args[0] === 'inspect') {
        return { stdout: '', stderr: 'Cannot connect to Docker daemon', exitCode: 1 };
      }
      return executor(bin, args);
    };
    const fakeUpstream = createHttpServer((_req, res) => {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ ok: true }));
    });
    await new Promise<void>((resolve) => fakeUpstream.listen(0, '127.0.0.1', resolve));
    const upstreamPort = (fakeUpstream.address() as AddressInfo).port;
    const baseCfg = {
      serverMode: 'official' as const,
      authMethods: ['password', 'pkce'] as Array<'password' | 'pkce'>,
      subscriptionEnforce: true,
      adminApiToken: adminToken,
      jwtSecret: 'p1_2_stable_jwt_secret_key_for_restart',
      host: '127.0.0.1',
      port: 0,
      sqlitePath,
      runnerIdleTimeoutMs: 0,
      sandboxWatchIntervalMs: 0,
      sandboxBillingTickMs: 0,
    };

    try {
      let token = '';
      let userId = '';
      let sp1 = '';
      let sp2 = '';

      const s1 = await startWisleCloudServer({
        config: baseCfg,
        now: () => fakeNow,
        dockerDriverOptions: { watchIntervalMs: 0, billingTickMs: 0, now: () => fakeNow, portAllocator: async () => upstreamPort, executor: wrappedExecutor },
      });
      try {
        const reg = await apiJson(s1.baseUrl, '/api/v1/auth/register', {
          method: 'POST',
          body: { username: 'p12_u', email: 'p12@example.com', password: 'password123' },
        });
        token = reg.json.data.accessToken;
        userId = reg.json.data.user.id;
        sp1 = reg.json.data.defaultSpace.id;
        sp2 = (
          await apiJson(s1.baseUrl, '/api/v1/spaces', {
            method: 'POST',
            token,
            body: { name: 'P12 Second', maxMembers: 3 },
          })
        ).json.data.id;
        await apiJson(s1.baseUrl, '/api/v1/billing/admin/grants', {
          method: 'POST',
          headers: { 'x-wisle-admin-token': adminToken },
          body: { userId, planId: 'pro', durationDays: 30 },
        });
      } finally {
        await s1.close();
      }

      // Seed DB with sp1 running before crash (on Pro), and container running in Docker (daemon currently unreachable)
      const rawDb = new Database(sqlitePath);
      rawDb
        .prepare(
          `INSERT OR REPLACE INTO space_runtimes (space_id, execution_mode, execution_owner_id, actor_user_id, state, runner_id, target_device_id, config_json, last_active_at_ms, updated_at_ms)
           VALUES (?, 'cloud_sandbox', ?, ?, 'running', 'sbx_p12', NULL, ?, ?, ?)`,
        )
        .run(
          sp1,
          userId,
          userId,
          JSON.stringify({
            runnerId: 'sbx_p12',
            spaceId: sp1,
            executionMode: 'cloud_sandbox',
            executionOwnerId: userId,
            actorUserId: userId,
            state: 'running',
            machineSize: 's_1c2g',
            targetDeviceId: null,
            port: upstreamPort,
            upstreamBaseUrl: `http://127.0.0.1:${upstreamPort}`,
            containerName: `wisle-sbx-${sp1}`,
            volumeId: `wisle_space_${sp1}`,
            billingRunId: 'run_p12',
            runningStartedAtMs: fakeNow,
            lastBilledAtMs: fakeNow,
            sliceSeq: 0,
            entitlementPeriodStartMs: fakeNow,
            lastActiveAtMs: fakeNow,
          }),
          fakeNow,
          fakeNow,
        );
      rawDb.close();

      docker.containers.set(`wisle-sbx-${sp1}`, {
        id: 'cid_p12',
        running: true,
        status: 'running',
        exitCode: 0,
        hostIp: '127.0.0.1',
        hostPort: upstreamPort,
        volumeName: `wisle_space_${sp1}`,
        args: [],
      });

      const s2 = await startWisleCloudServer({
        config: baseCfg,
        now: () => fakeNow,
        dockerDriverOptions: { watchIntervalMs: 0, billingTickMs: 0, now: () => fakeNow, portAllocator: async () => upstreamPort, executor: wrappedExecutor },
      });
      try {
        await s2.ctx.services.runtime.reconcilePersistedCloudRuntimes();
        const driver = s2.ctx.services.runtime.getDockerDriver()!;
        const placeholder = driver.getLiveDescriptor(sp1);
        expect(placeholder?.state).toBe('running');
        expect(placeholder?.upstreamBaseUrl).toBeUndefined();
        expect(s2.ctx.services.runtime.countActiveCloudSandboxesForOwner(userId)).toBe(1);

        // Even while Docker is unknown, sp1 holds Pro concurrency slot -> launching sp2 rejected 403 PLAN_LIMIT_EXCEEDED!
        const sp2Launch = await apiJson(s2.baseUrl, `/api/v1/spaces/${sp2}/runtime/start`, {
          method: 'POST',
          token,
        });
        expect(sp2Launch.status).toBe(403);
        expect(sp2Launch.json.error.code).toBe('PLAN_LIMIT_EXCEEDED');

        // Also attempting plan switch while sp1 is still unknown fails closed with 503 RUNTIME_UNAVAILABLE
        const blockedGrant = await apiJson(s2.baseUrl, '/api/v1/billing/admin/grants', {
          method: 'POST',
          headers: { 'x-wisle-admin-token': adminToken },
          body: { userId, planId: 'max', durationDays: 30 },
        });
        expect(blockedGrant.status).toBe(503);
        expect(blockedGrant.json.error.code).toBe('RUNTIME_UNAVAILABLE');

        // Advance clock while Docker is still unknown: tickSandboxes must NOT fabricate minutes!
        fakeNow += 120_000;
        await driver.tickSandboxes();
        expect(
          (await apiJson(s2.baseUrl, '/api/v1/billing/subscription', { token })).json.data
            .usedComputeMinutes,
        ).toBe(0);

        // Now simulate offline expiry/downgrade via DB & bring Docker daemon back online -> watchSandboxes finishes reconciliation and evicts!
        if (s2.ctx.dbHandle.dialect !== 'sqlite') throw new Error('Expected sqlite');
        s2.ctx.dbHandle.rawSqlite
          .prepare("UPDATE subscriptions SET plan_id = 'free', included_compute_minutes = 0 WHERE owner_user_id = ?")
          .run(userId);
        dockerDown = false;
        const evictedEvents: string[] = [];
        const unsub = s2.ctx.services.runtime.onRuntimeEvicted((ev) => {
          evictedEvents.push(ev.errorCode ?? '');
        });
        await driver.watchSandboxes();
        unsub();

        expect(evictedEvents).toContain('SUBSCRIPTION_REQUIRED');
        expect(docker.containers.get(`wisle-sbx-${sp1}`)?.running).toBe(false);
        expect(driver.getLiveDescriptor(sp1)?.state).toBe('sleeping');
        expect(s2.ctx.services.runtime.countActiveCloudSandboxesForOwner(userId)).toBe(0);
      } finally {
        await s2.close();
      }
    } finally {
      rmSync(tmpDir, { recursive: true, force: true });
      await new Promise<void>((resolve) => fakeUpstream.close(() => resolve()));
    }
  });

  it('P1-3: settles verifiable offline exit tail (via FinishedAt or fallback bound) before marking sleeping, and stays unknown when WAL/settle both fail', async () => {
    const adminToken = 'p1_3_admin';
    let fakeNow = 1_796_300_000_000;
    const { executor, docker } = createFakeDockerExecutor();
    let failPersist = false;

    await withTempCloudServer(
      {
        now: () => fakeNow,
        config: {
          serverMode: 'official',
          authMethods: ['password', 'pkce'],
          subscriptionEnforce: true,
          adminApiToken: adminToken,
          runnerIdleTimeoutMs: 0,
          sandboxWatchIntervalMs: 0,
          sandboxBillingTickMs: 60_000,
        },
        dockerDriverOptions: {
          watchIntervalMs: 0,
          billingTickMs: 0,
          now: () => fakeNow,
          executor,
          persistPendingSettlement: () => {
            if (failPersist) throw new Error('WAL disk full');
          },
        },
      },
      async ({ server }) => {
        const reg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
          method: 'POST',
          body: { username: 'p13_u', email: 'p13@example.com', password: 'password123' },
        });
        const userId = reg.json.data.user.id as string;
        const spFin = reg.json.data.defaultSpace.id as string;
        const spNotFound = (
          await apiJson(server.baseUrl, '/api/v1/spaces', {
            method: 'POST',
            token: reg.json.data.accessToken,
            body: { name: 'NotFound Tail', maxMembers: 3 },
          })
        ).json.data.id as string;
        await apiJson(server.baseUrl, '/api/v1/billing/admin/grants', {
          method: 'POST',
          headers: { 'x-wisle-admin-token': adminToken },
          body: { userId, planId: 'max', durationDays: 30 },
        });

        const t0 = fakeNow;
        fakeNow = t0 + 300_000;

        // Case A: exited container with Docker FinishedAt = t0 + 185s -> bills ceil(185/60)=4 min
        docker.containers.set(`wisle-sbx-${spFin}`, {
          id: 'cid_fin',
          running: false,
          status: 'exited',
          exitCode: 0,
          finishedAt: new Date(t0 + 185_000).toISOString(),
          hostIp: '127.0.0.1',
          hostPort: 49201,
          volumeName: `wisle_space_${spFin}`,
          args: [],
        });

        const descFin = {
          runnerId: 'sbx_fin',
          spaceId: spFin,
          executionMode: 'cloud_sandbox' as const,
          executionOwnerId: userId,
          actorUserId: userId,
          state: 'running' as const,
          machineSize: 's_1c2g' as const,
          targetDeviceId: null,
          lastActiveAtMs: t0,
          billingRunId: 'run_fin',
          runningStartedAtMs: t0,
          lastBilledAtMs: t0,
          sliceSeq: 2,
          entitlementPeriodStartMs: t0,
        };
        if (server.ctx.dbHandle.dialect !== 'sqlite') throw new Error('Expected sqlite');
        server.ctx.dbHandle.rawSqlite
          .prepare(
            `INSERT OR REPLACE INTO space_runtimes (space_id, execution_mode, execution_owner_id, actor_user_id, state, runner_id, target_device_id, config_json, last_active_at_ms, updated_at_ms)
             VALUES (?, 'cloud_sandbox', ?, ?, 'running', 'sbx_fin', NULL, ?, ?, ?)`,
          )
          .run(spFin, userId, userId, JSON.stringify(descFin), t0, t0);

        // Case B: not_found container with lastActiveAtMs = t0 + 75s -> fallback bills ceil(75/60)=2 min
        const descNf = {
          runnerId: 'sbx_nf',
          spaceId: spNotFound,
          executionMode: 'cloud_sandbox' as const,
          executionOwnerId: userId,
          actorUserId: userId,
          state: 'running' as const,
          machineSize: 's_1c2g' as const,
          targetDeviceId: null,
          lastActiveAtMs: t0 + 75_000,
          billingRunId: 'run_nf',
          runningStartedAtMs: t0,
          lastBilledAtMs: t0,
          sliceSeq: 0,
          entitlementPeriodStartMs: t0,
        };
        server.ctx.dbHandle.rawSqlite
          .prepare(
            `INSERT OR REPLACE INTO space_runtimes (space_id, execution_mode, execution_owner_id, actor_user_id, state, runner_id, target_device_id, config_json, last_active_at_ms, updated_at_ms)
             VALUES (?, 'cloud_sandbox', ?, ?, 'running', 'sbx_nf', NULL, ?, ?, ?)`,
          )
          .run(spNotFound, userId, userId, JSON.stringify(descNf), t0 + 75_000, t0 + 75_000);

        const driver = server.ctx.services.runtime.getDockerDriver()!;

        // Case C: when WAL persist throws, reconcile returns 'unknown' without wiping DB cursors!
        failPersist = true;
        expect(await driver.reconcilePersistedContainer(descFin, () => {})).toBe('unknown');
        failPersist = false;

        // Now run full startup reconcile cleanly: bills 4 + 2 = 6 min and cleans DB cursors -> sleeping
        await server.ctx.services.runtime.reconcilePersistedCloudRuntimes();
        const sub = (
          await apiJson(server.baseUrl, '/api/v1/billing/subscription', {
            token: reg.json.data.accessToken,
          })
        ).json.data;
        expect(sub.usedComputeMinutes).toBe(6);

        const rtFin = server.ctx.services.runtime.getRuntimeStatus(userId, spFin);
        expect(rtFin.state).toBe('sleeping');
        expect(rtFin.billingRunId).toBeUndefined();
        expect(rtFin.lastBilledAtMs).toBeUndefined();
      },
    );
  });

  it('P1-4: keeps WAL slices immutable via onConflictDoNothing, sorts numerically, skips failedOwners sequentially in single-flight replay, and uses monotonic maxAllocatedSliceSeq', async () => {
    const adminToken = 'p1_4_admin';
    let fakeNow = 1_796_400_000_000;
    let blockStop = true;
    const { executor } = createFakeDockerExecutor();
    const wrappedExecutor: DockerCommandExecutor = async (bin, args) => {
      if (blockStop && args[0] === 'stop') {
        return { stdout: '', stderr: 'stop blocked', exitCode: 1 };
      }
      return executor(bin, args);
    };
    const fakeUpstream = createHttpServer((_req, res) => {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ ok: true }));
    });
    await new Promise<void>((resolve) => fakeUpstream.listen(0, '127.0.0.1', resolve));
    const upstreamPort = (fakeUpstream.address() as AddressInfo).port;

    try {
      await withTempCloudServer(
        {
          now: () => fakeNow,
          config: {
            serverMode: 'official',
            authMethods: ['password', 'pkce'],
            subscriptionEnforce: true,
            adminApiToken: adminToken,
            runnerIdleTimeoutMs: 0,
            sandboxWatchIntervalMs: 0,
            sandboxBillingTickMs: 0,
          },
          dockerDriverOptions: {
            watchIntervalMs: 0,
            billingTickMs: 0,
            now: () => fakeNow,
            portAllocator: async () => upstreamPort,
            executor: wrappedExecutor,
          },
        },
        async ({ server }) => {
          const regA = await apiJson(server.baseUrl, '/api/v1/auth/register', {
            method: 'POST',
            body: { username: 'p14_a', email: 'p14a@example.com', password: 'password123' },
          });
          const regB = await apiJson(server.baseUrl, '/api/v1/auth/register', {
            method: 'POST',
            body: { username: 'p14_b', email: 'p14b@example.com', password: 'password123' },
          });
          const ownerA = regA.json.data.user.id as string;
          const spA = regA.json.data.defaultSpace.id as string;
          const ownerB = regB.json.data.user.id as string;
          const spB = regB.json.data.defaultSpace.id as string;

          await apiJson(server.baseUrl, '/api/v1/billing/admin/grants', {
            method: 'POST',
            headers: { 'x-wisle-admin-token': adminToken },
            body: { userId: ownerA, planId: 'pro', durationDays: 30 },
          });
          await apiJson(server.baseUrl, '/api/v1/billing/admin/grants', {
            method: 'POST',
            headers: { 'x-wisle-admin-token': adminToken },
            body: { userId: ownerB, planId: 'pro', durationDays: 30 },
          });

          const subSvc = server.ctx.services.subscription;
          // 1. Immutable WAL enqueue (onConflictDoNothing)
          subSvc.enqueuePendingSettlement({
            idempotencyKey: 'sbx:runA:10',
            spaceId: spA,
            runnerId: 'rA',
            executionOwnerId: ownerA,
            actorUserId: ownerA,
            machineSize: 's_1c2g',
            startedAtMs: fakeNow + 600_000,
            endedAtMs: fakeNow + 660_000,
            durationSeconds: 60,
            reason: 'tick',
            billingRunId: 'runA',
            sliceSeq: 10,
            entitlementPeriodStartMs: fakeNow,
          });
          subSvc.enqueuePendingSettlement({
            idempotencyKey: 'sbx:runA:2',
            spaceId: spA,
            runnerId: 'rA',
            executionOwnerId: ownerA,
            actorUserId: ownerA,
            machineSize: 's_1c2g',
            startedAtMs: fakeNow,
            endedAtMs: fakeNow + 60_000,
            durationSeconds: 60,
            reason: 'tick',
            billingRunId: 'runA',
            sliceSeq: 2,
            entitlementPeriodStartMs: fakeNow,
          });
          // Attempt overwrite with different endedAtMs -> ignored!
          subSvc.enqueuePendingSettlement({
            idempotencyKey: 'sbx:runA:2',
            spaceId: spA,
            runnerId: 'rA',
            executionOwnerId: ownerA,
            actorUserId: ownerA,
            machineSize: 's_1c2g',
            startedAtMs: fakeNow,
            endedAtMs: fakeNow + 300_000,
            durationSeconds: 300,
            reason: 'stop',
            billingRunId: 'runA',
            sliceSeq: 2,
            entitlementPeriodStartMs: fakeNow,
          });
          subSvc.enqueuePendingSettlement({
            idempotencyKey: 'sbx:runB:1',
            spaceId: spB,
            runnerId: 'rB',
            executionOwnerId: ownerB,
            actorUserId: ownerB,
            machineSize: 's_1c2g',
            startedAtMs: fakeNow,
            endedAtMs: fakeNow + 120_000,
            durationSeconds: 120,
            reason: 'tick',
            billingRunId: 'runB',
            sliceSeq: 1,
            entitlementPeriodStartMs: fakeNow,
          });

          const listed = subSvc.listPendingSettlements();
          const aListed = listed.filter((x) => x.executionOwnerId === ownerA);
          // Numeric order: 2 BEFORE 10, original endedAtMs preserved!
          expect(aListed.map((x) => x.sliceSeq)).toEqual([2, 10]);
          expect(aListed[0]!.endedAtMs).toBe(fakeNow + 60_000);

          // 2. Single-flight replay: inject transient error ONLY on runA slice 2 -> slice 10 skipped, ownerB settles!
          const origSettle = subSvc.settleSandboxUsage.bind(subSvc);
          let settleCalls = 0;
          (subSvc as any).settleSandboxUsage = (inp: any) => {
            settleCalls += 1;
            if (inp.idempotencyKey === 'sbx:runA:2') {
              throw new Error('transient ownerA slice 2 error');
            }
            return origSettle(inp);
          };
          const [c1, c2] = await Promise.all([
            server.ctx.services.runtime.replayPendingSettlements(),
            server.ctx.services.runtime.replayPendingSettlements(),
          ]);
          // Single-flight returns exact same promise result and only processed once!
          expect(c1).toBe(1);
          expect(c2).toBe(1);
          expect(settleCalls).toBe(2); // runA:2 (failed) + runB:1 (succeeded); runA:10 skipped!
          expect(subSvc.listPendingSettlements().map((x) => x.idempotencyKey)).toEqual([
            'sbx:runA:2',
            'sbx:runA:10',
          ]);
          (subSvc as any).settleSandboxUsage = origSettle;
          await server.ctx.services.runtime.replayPendingSettlements();
          expect(subSvc.listPendingSettlements()).toHaveLength(0);

          // 3. Monotonic maxAllocatedSliceSeq across stalled tick + stop tail + closeAll!
          const startB = await apiJson(server.baseUrl, `/api/v1/spaces/${spB}/runtime/start`, {
            method: 'POST',
            token: regB.json.data.accessToken,
          });
          expect(startB.status).toBe(200);
          fakeNow += 65_000;
          const driver = server.ctx.services.runtime.getDockerDriver()!;
          await driver.tickSandboxes();
          fakeNow += 30_000;
          await driver.closeAll(); // stop fails -> persists seq=2 without resetting maxAllocatedSliceSeq
          const postShutdownPending = subSvc
            .listPendingSettlements()
            .filter((x) => x.spaceId === spB);
          expect(postShutdownPending.length).toBeGreaterThanOrEqual(1);
          expect(postShutdownPending[0]!.sliceSeq).toBe(2);
          blockStop = false;
        },
      );
    } finally {
      await new Promise<void>((resolve) => fakeUpstream.close(() => resolve()));
    }
  });

  it('P1-5: serializes concurrent multi-space ticks/stops against redeemCode period swap via global ownerLock -> spaceLock order without deadlocks or misattributed minutes', async () => {
    const adminToken = 'p1_5_admin';
    let fakeNow = 1_796_500_000_000;
    const { executor } = createFakeDockerExecutor();
    const fakeUpstream = createHttpServer((_req, res) => {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ ok: true }));
    });
    await new Promise<void>((resolve) => fakeUpstream.listen(0, '127.0.0.1', resolve));
    const upstreamPort = (fakeUpstream.address() as AddressInfo).port;

    try {
      await withTempCloudServer(
        {
          now: () => fakeNow,
          config: {
            serverMode: 'official',
            authMethods: ['password', 'pkce'],
            subscriptionEnforce: true,
            adminApiToken: adminToken,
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
          },
        },
        async ({ server }) => {
          const reg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
            method: 'POST',
            body: { username: 'p15_u', email: 'p15@example.com', password: 'password123' },
          });
          const token = reg.json.data.accessToken as string;
          const userId = reg.json.data.user.id as string;
          const spA = reg.json.data.defaultSpace.id as string;
          const spB = (
            await apiJson(server.baseUrl, '/api/v1/spaces', {
              method: 'POST',
              token,
              body: { name: 'P15 B', maxMembers: 3 },
            })
          ).json.data.id as string;

          // Grant Pro-sized Max concurrency via Max code, wait: redeem Pro first, upgrade Max after!
          await apiJson(server.baseUrl, '/api/v1/billing/admin/grants', {
            method: 'POST',
            headers: { 'x-wisle-admin-token': adminToken },
            body: { userId, planId: 'max', durationDays: 30 },
          });
          await apiJson(server.baseUrl, `/api/v1/spaces/${spA}/sandbox-config`, {
            method: 'PATCH',
            token,
            body: { machineSize: 's_1c2g' },
          });
          await apiJson(server.baseUrl, `/api/v1/spaces/${spB}/sandbox-config`, {
            method: 'PATCH',
            token,
            body: { machineSize: 's_1c2g' },
          });
          const genMax = await apiJson(server.baseUrl, '/api/v1/billing/admin/codes', {
            method: 'POST',
            headers: { 'x-wisle-admin-token': adminToken },
            body: { planId: 'max', durationDays: 30, count: 1 },
          });
          const maxCode = genMax.json.data.items[0].code as string;

          expect(
            (await apiJson(server.baseUrl, `/api/v1/spaces/${spA}/runtime/start`, { method: 'POST', token })).status,
          ).toBe(200);
          expect(
            (await apiJson(server.baseUrl, `/api/v1/spaces/${spB}/runtime/start`, { method: 'POST', token })).status,
          ).toBe(200);

          fakeNow += 120_000;
          const driver = server.ctx.services.runtime.getDockerDriver()!;
          await Promise.all([
            driver.tickSandboxes(),
            server.ctx.services.subscription.redeemCode(userId, { code: maxCode }),
            driver.tickSandboxes(),
            driver.stop(spB),
          ]);
          fakeNow += 60_000;
          await driver.stop(spA);

          // Total active time: spA ran 3 min, spB ran 2 min -> total 5 min across archived periods + active subscription and usage_records!
          if (server.ctx.dbHandle.dialect !== 'sqlite') throw new Error('Expected sqlite');
          const archivedSum = server.ctx.dbHandle.rawSqlite
            .prepare(
              'SELECT COALESCE(SUM(used_compute_minutes), 0) AS total FROM subscription_periods WHERE owner_user_id = ?',
            )
            .get(userId) as { total: number };
          const activeSub = (
            await apiJson(server.baseUrl, '/api/v1/billing/subscription', { token })
          ).json.data;
          expect(archivedSum.total + activeSub.usedComputeMinutes).toBe(5);
          const usageSec = server.ctx.dbHandle.rawSqlite
            .prepare(
              'SELECT COALESCE(SUM(sandbox_seconds), 0) AS total_sec FROM usage_records WHERE owner_user_id = ?',
            )
            .get(userId) as { total_sec: number };
          expect(usageSec.total_sec).toBe(300);
        },
      );
    } finally {
      await new Promise<void>((resolve) => fakeUpstream.close(() => resolve()));
    }
  });

  it('P2-C: uses live running container machineSize for pre-check quota validation when Space config changes mid-run', async () => {
    const adminToken = 'p2_c_admin';
    const { executor } = createFakeDockerExecutor();
    let fakeNow = 1_796_600_000_000;
    const fakeUpstream = createHttpServer((_req, res) => {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ ok: true }));
    });
    await new Promise<void>((resolve) => fakeUpstream.listen(0, '127.0.0.1', resolve));
    const upstreamPort = (fakeUpstream.address() as AddressInfo).port;

    try {
      await withTempCloudServer(
        {
          now: () => fakeNow,
          config: {
            serverMode: 'official',
            authMethods: ['password', 'pkce'],
            subscriptionEnforce: true,
            adminApiToken: adminToken,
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
          },
        },
        async ({ server }) => {
          const reg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
            method: 'POST',
            body: { username: 'p2c_u', email: 'p2c@example.com', password: 'password123' },
          });
          const token = reg.json.data.accessToken as string;
          const userId = reg.json.data.user.id as string;
          const spaceId = reg.json.data.defaultSpace.id as string;

          await apiJson(server.baseUrl, '/api/v1/billing/admin/grants', {
            method: 'POST',
            headers: { 'x-wisle-admin-token': adminToken },
            body: { userId, planId: 'max', durationDays: 30 },
          });
          await apiJson(server.baseUrl, '/api/v1/billing/topup', {
            method: 'POST',
            headers: { 'x-wisle-admin-token': adminToken },
            body: { ownerUserId: userId, amountCents: 100, idempotencyKey: 'p2c_top' },
          });
          await apiJson(server.baseUrl, '/api/v1/billing/quota', {
            method: 'POST',
            headers: { 'x-wisle-admin-token': adminToken },
            body: { ownerUserId: userId, quotaLimitCents: 1 },
          });

          // Launch running container on Max default m_2c4g (2x)
          expect(
            (await apiJson(server.baseUrl, `/api/v1/spaces/${spaceId}/runtime/start`, { method: 'POST', token })).status,
          ).toBe(200);

          // User edits Space config mid-run to s_1c2g (1x), while live Docker container STILL runs m_2c4g (2x)
          const patchRes = await apiJson(server.baseUrl, `/api/v1/spaces/${spaceId}/sandbox-config`, {
            method: 'PATCH',
            token,
            body: { machineSize: 's_1c2g' },
          });
          expect(patchRes.status).toBe(200);

          // At overageMinutes=11, overageBilledCents=1, quotaLimit=1, usedThisPeriod=1:
          // s_1c2g (+1) = 12 => ceil(12*5/60)=1 (delta 0, WOULD PASS!), whereas live m_2c4g (+2) = 13 => ceil(13*5/60)=2 (delta 1 > quotaLimit 1 -> 402)!
          if (server.ctx.dbHandle.dialect !== 'sqlite') throw new Error('Expected sqlite');
          server.ctx.dbHandle.rawSqlite
            .prepare("UPDATE billing_accounts SET used_this_period_cents = 1, status = 'active' WHERE owner_user_id = ?")
            .run(userId);
          server.ctx.dbHandle.rawSqlite
            .prepare(
              'UPDATE subscriptions SET used_compute_minutes = 45000, overage_minutes_in_period = 11, overage_billed_cents_in_period = 1 WHERE owner_user_id = ?',
            )
            .run(userId);

          await expect(
            server.ctx.services.runtime.ensureUpstreamForSpace(userId, spaceId),
          ).rejects.toMatchObject({ code: 'QUOTA_EXCEEDED', status: 402 });

          await apiJson(server.baseUrl, `/api/v1/spaces/${spaceId}/runtime/stop`, {
            method: 'POST',
            token,
          });
        },
      );
    } finally {
      await new Promise<void>((resolve) => fakeUpstream.close(() => resolve()));
    }
  });

  it('P2-D: maps reconcile assertEntitled errors directly to 4402/4403/4503 eviction codes without swallowing', async () => {
    const adminToken = 'p2_d_admin';
    const fakeNow = 1_796_700_000_000;
    const { executor, docker } = createFakeDockerExecutor();

    await withTempCloudServer(
      {
        now: () => fakeNow,
        config: {
          serverMode: 'official',
          authMethods: ['password', 'pkce'],
          subscriptionEnforce: true,
          adminApiToken: adminToken,
          runnerIdleTimeoutMs: 0,
          sandboxWatchIntervalMs: 0,
          sandboxBillingTickMs: 0,
        },
        dockerDriverOptions: { watchIntervalMs: 0, billingTickMs: 0, now: () => fakeNow, executor },
      },
      async ({ server }) => {
        const reg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
          method: 'POST',
          body: { username: 'p2d_u', email: 'p2d@example.com', password: 'password123' },
        });
        const userId = reg.json.data.user.id as string;
        const spId = reg.json.data.defaultSpace.id as string;
        const driver = server.ctx.services.runtime.getDockerDriver()!;

        const evictedCodes: string[] = [];
        const unsub = server.ctx.services.runtime.onRuntimeEvicted((ev) => {
          evictedCodes.push(ev.errorCode ?? '');
        });

        const makeDesc = () => ({
          runnerId: 'sbx_p2d',
          spaceId: spId,
          executionMode: 'cloud_sandbox' as const,
          executionOwnerId: userId,
          actorUserId: userId,
          state: 'running' as const,
          machineSize: 's_1c2g' as const,
          targetDeviceId: null,
          port: 49301,
          lastActiveAtMs: fakeNow,
          billingRunId: 'run_p2d',
          runningStartedAtMs: fakeNow,
          lastBilledAtMs: fakeNow,
          sliceSeq: 0,
        });

        const seedLiveContainer = () => {
          docker.containers.set(`wisle-sbx-${spId}`, {
            id: 'cid_p2d',
            running: true,
            status: 'running',
            exitCode: 0,
            hostIp: '127.0.0.1',
            hostPort: 49301,
            volumeName: `wisle_space_${spId}`,
            args: [],
          });
        };

        seedLiveContainer();
        await driver.reconcilePersistedContainer(makeDesc(), () => {
          throw new AppError({ code: 'SUBSCRIPTION_REQUIRED', status: 402, message: 'No paid plan' });
        });
        seedLiveContainer();
        await driver.reconcilePersistedContainer(makeDesc(), () => {
          throw new AppError({ code: 'PLAN_LIMIT_EXCEEDED', status: 403, message: 'Over concurrency' });
        });
        seedLiveContainer();
        await driver.reconcilePersistedContainer(makeDesc(), () => {
          throw new Error('Unexpected database fault');
        });
        unsub();

        expect(evictedCodes).toEqual([
          'SUBSCRIPTION_REQUIRED',
          'PLAN_LIMIT_EXCEEDED',
          'RUNTIME_UNAVAILABLE',
        ]);
      },
    );
  });

  it('P2-E: records actor_type distinctions across user, admin_token, and system in ledger and usage records', async () => {
    const adminToken = 'p2_e_admin';
    let fakeNow = 1_796_800_000_000;
    const { executor } = createFakeDockerExecutor();
    const fakeUpstream = createHttpServer((_req, res) => {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ ok: true }));
    });
    await new Promise<void>((resolve) => fakeUpstream.listen(0, '127.0.0.1', resolve));
    const upstreamPort = (fakeUpstream.address() as AddressInfo).port;

    try {
      await withTempCloudServer(
        {
          now: () => fakeNow,
          config: {
            serverMode: 'official',
            authMethods: ['password', 'pkce'],
            subscriptionEnforce: true,
            adminApiToken: adminToken,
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
          },
        },
        async ({ server }) => {
          const reg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
            method: 'POST',
            body: { username: 'p2e_u', email: 'p2e@example.com', password: 'password123' },
          });
          const token = reg.json.data.accessToken as string;
          const userId = reg.json.data.user.id as string;
          const spaceId = reg.json.data.defaultSpace.id as string;

          // Admin token actions -> actorType = 'admin_token'
          await apiJson(server.baseUrl, '/api/v1/billing/admin/grants', {
            method: 'POST',
            headers: { 'x-wisle-admin-token': adminToken },
            body: { userId, planId: 'pro', durationDays: 30, note: 'audit grant' },
          });
          await apiJson(server.baseUrl, '/api/v1/billing/topup', {
            method: 'POST',
            headers: { 'x-wisle-admin-token': adminToken },
            body: { ownerUserId: userId, amountCents: 500, idempotencyKey: 'p2e_top_1' },
          });
          const adminUsageRes = await apiJson(server.baseUrl, '/api/v1/billing/usage', {
            method: 'POST',
            headers: { 'x-wisle-admin-token': adminToken },
            body: {
              ownerUserId: userId,
              kind: 'llm_tokens',
              costCents: 10,
              idempotencyKey: 'p2e_admin_usg_1',
            },
          });
          expect(adminUsageRes.status).toBe(200);

          // User action (redeem) -> actorType = 'user'
          const codeRes = await apiJson(server.baseUrl, '/api/v1/billing/admin/codes', {
            method: 'POST',
            headers: { 'x-wisle-admin-token': adminToken },
            body: { planId: 'pro', durationDays: 30, count: 1 },
          });
          await apiJson(server.baseUrl, '/api/v1/billing/redeem', {
            method: 'POST',
            token,
            body: { code: codeRes.json.data.items[0].code },
          });

          // System action (sandbox overage tick -> writes usage_records + billing_ledger) -> actorType = 'system'
          if (server.ctx.dbHandle.dialect !== 'sqlite') throw new Error('Expected sqlite');
          server.ctx.dbHandle.rawSqlite
            .prepare('UPDATE subscriptions SET used_compute_minutes = included_compute_minutes WHERE owner_user_id = ?')
            .run(userId);
          await apiJson(server.baseUrl, `/api/v1/spaces/${spaceId}/runtime/start`, {
            method: 'POST',
            token,
          });
          fakeNow += 60_000;
          await server.ctx.services.runtime.getDockerDriver()!.tickSandboxes();
          await apiJson(server.baseUrl, `/api/v1/spaces/${spaceId}/runtime/stop`, {
            method: 'POST',
            token,
          });

          const ledgerRes = await apiJson(server.baseUrl, '/api/v1/billing/ledger?limit=20&offset=0', {
            token,
          });
          expect(ledgerRes.status).toBe(200);
          const ledgerItems = ledgerRes.json.data.items as Array<{
            idempotencyKey: string;
            actorType: string;
            metadata: Record<string, unknown> | null;
          }>;

          const byKey = new Map(ledgerItems.map((item) => [item.idempotencyKey, item]));
          expect(byKey.get('p2e_top_1')?.actorType).toBe('admin_token');
          expect(byKey.get('p2e_top_1')?.metadata?.actorType).toBe('admin_token');
          expect(byKey.get('p2e_admin_usg_1')?.actorType).toBe('admin_token');

          const grantItem = ledgerItems.find((x) => x.idempotencyKey.startsWith('grant:'));
          expect(grantItem?.actorType).toBe('admin_token');
          expect(grantItem?.metadata?.actorType).toBe('admin_token');

          const redeemItem = ledgerItems.find((x) => x.idempotencyKey.startsWith('redeem:'));
          expect(redeemItem?.actorType).toBe('user');

          const sandboxLedgerItem = ledgerItems.find((x) => x.idempotencyKey.startsWith('sbx:'));
          expect(sandboxLedgerItem?.actorType).toBe('system');

          const usageRows = server.ctx.dbHandle.rawSqlite
            .prepare('SELECT idempotency_key, actor_type, slice_ended_at_ms FROM usage_records WHERE owner_user_id = ?')
            .all(userId) as Array<{
            idempotency_key: string;
            actor_type: string;
            slice_ended_at_ms: number | null;
          }>;
          const adminUsageRow = usageRows.find((r) => r.idempotency_key === 'p2e_admin_usg_1');
          const sysUsageRow = usageRows.find((r) => r.idempotency_key.startsWith('sbx:'));
          expect(adminUsageRow?.actor_type).toBe('admin_token');
          expect(sysUsageRow?.actor_type).toBe('system');
          expect(sysUsageRow?.slice_ended_at_ms).toBeTypeOf('number');
        },
      );
    } finally {
      await new Promise<void>((resolve) => fakeUpstream.close(() => resolve()));
    }
  });

  it('P1-6: supports official-mode web browser OAuth PKCE /login callback flow while blocking cross-origin & malformed redirect_uri attacks', async () => {
    const adminToken = 'p1_6_admin';
    const { publicKey, privateKey } = await generateKeyPair('RS256');
    const jwk = await exportJWK(publicKey);
    jwk.kid = 'web-pkce-test-key';
    let lastNonce = '';
    const mockExternalFetch: typeof fetch = async (input) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      if (url === 'https://oidc.wisle.test/.well-known/openid-configuration') {
        return new Response(
          JSON.stringify({
            issuer: 'https://oidc.wisle.test',
            authorization_endpoint: 'https://oidc.wisle.test/authorize',
            token_endpoint: 'https://oidc.wisle.test/token',
            userinfo_endpoint: 'https://oidc.wisle.test/userinfo',
            jwks_uri: 'https://oidc.wisle.test/jwks.json',
          }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );
      }
      if (url === 'https://oidc.wisle.test/jwks.json') {
        return new Response(JSON.stringify({ keys: [jwk] }), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        });
      }
      if (url === 'https://oidc.wisle.test/token') {
        const idToken = await new SignJWT({
          nonce: lastNonce,
          email: 'web_pkce@example.com',
          email_verified: true,
          name: 'Web PKCE User',
        })
          .setProtectedHeader({ alg: 'RS256', kid: 'web-pkce-test-key' })
          .setIssuer('https://oidc.wisle.test')
          .setAudience('web_oidc_client')
          .setSubject('sub_web_pkce_1')
          .setIssuedAt()
          .setExpirationTime('10m')
          .sign(privateKey);
        return new Response(
          JSON.stringify({ access_token: 'ext_at_1', token_type: 'Bearer', id_token: idToken }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );
      }
      if (url === 'https://oidc.wisle.test/userinfo') {
        return new Response(
          JSON.stringify({
            sub: 'sub_web_pkce_1',
            email: 'web_pkce@example.com',
            email_verified: true,
            preferred_username: 'webpkce',
          }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );
      }
      throw new Error(`Unexpected fetch URL: ${url}`);
    };

    await withTempCloudServer(
      {
        externalOAuthFetch: mockExternalFetch,
        config: {
          serverMode: 'official',
          subscriptionEnforce: true,
          adminApiToken: adminToken,
          externalOAuthProviders: [
            {
              id: 'corp-oidc',
              name: 'Corp OIDC',
              kind: 'oidc',
              clientId: 'web_oidc_client',
              clientSecret: 'web_oidc_secret',
              issuer: 'https://oidc.wisle.test',
            },
          ],
        },
      },
      async ({ server }) => {
        // Password disabled in official mode without override
        const regDenied = await apiJson(server.baseUrl, '/api/v1/auth/register', {
          method: 'POST',
          body: { username: 'nope', email: 'nope@example.com', password: 'password123' },
        });
        expect(regDenied.status).toBe(403);

        const { codeVerifier, codeChallenge } = createPkcePair();

        // Reject cross-origin and query/hash/path redirect_uri variants
        for (const badRedirect of [
          'https://evil.example/login',
          `${server.baseUrl}/login?next=https://evil.example`,
          `${server.baseUrl}/login#frag`,
          `${server.baseUrl}/other-path`,
          `http://user:pass@${new URL(server.baseUrl).host}/login`,
        ]) {
          const badStart = await apiJson(
            server.baseUrl,
            `/api/v1/auth/external/corp-oidc/start?client_id=wisle-web&redirect_uri=${encodeURIComponent(badRedirect)}&code_challenge=${codeChallenge}&code_challenge_method=S256&state=st_bad`,
          );
          expect(badStart.status).toBe(400);
          expect(badStart.json.error.code).toBe('AUTH_PKCE_INVALID');
        }

        // Valid same-origin <baseUrl>/login web PKCE launch
        const webRedirectUri = `${server.baseUrl}/login`;
        const startRes = await apiJson(
          server.baseUrl,
          `/api/v1/auth/external/corp-oidc/start?client_id=wisle-web&redirect_uri=${encodeURIComponent(webRedirectUri)}&code_challenge=${codeChallenge}&code_challenge_method=S256&state=web_st_1&format=json`,
        );
        expect(startRes.status).toBe(200);
        const authUrl = new URL(startRes.json.data.authorizeUrl as string);
        lastNonce = authUrl.searchParams.get('nonce') ?? '';
        const extState = startRes.json.data.state as string;

        // Callback issues single-use PKCE authorization code and redirects to <origin>/login?code=...&state=web_st_1
        const cbRaw = await fetch(
          `${server.baseUrl}/api/v1/auth/external/corp-oidc/callback?state=${encodeURIComponent(extState)}&code=upstream_code_1`,
          { redirect: 'manual' },
        );
        expect(cbRaw.status).toBe(302);
        const loc = new URL(cbRaw.headers.get('location')!);
        expect(`${loc.origin}${loc.pathname}`).toBe(webRedirectUri);
        expect(loc.searchParams.get('state')).toBe('web_st_1');
        const pkceCode = loc.searchParams.get('code')!;
        expect(pkceCode.startsWith('ac_')).toBe(true);

        // Exchange at /api/v1/auth/oauth/token -> JWT session usable for /auth/me & /billing/redeem
        const tokenRes = await apiJson(server.baseUrl, '/api/v1/auth/oauth/token', {
          method: 'POST',
          body: {
            grant_type: 'authorization_code',
            code: pkceCode,
            client_id: 'wisle-web',
            redirect_uri: webRedirectUri,
            code_verifier: codeVerifier,
          },
        });
        expect(tokenRes.status).toBe(200);
        const accessToken = tokenRes.json.data.accessToken as string;
        const meRes = await apiJson(server.baseUrl, '/api/v1/auth/me', { token: accessToken });
        expect(meRes.status).toBe(200);
        expect(meRes.json.data.user.email).toBe('web_pkce@example.com');

        // Can redeem a Pro code right after web login!
        const genCode = await apiJson(server.baseUrl, '/api/v1/billing/admin/codes', {
          method: 'POST',
          headers: { 'x-wisle-admin-token': adminToken },
          body: { planId: 'pro', durationDays: 30, count: 1 },
        });
        const redeemRes = await apiJson(server.baseUrl, '/api/v1/billing/redeem', {
          method: 'POST',
          token: accessToken,
          body: { code: genCode.json.data.items[0].code },
        });
        expect(redeemRes.status).toBe(200);
        expect(redeemRes.json.data.subscription.planId).toBe('pro');
      },
    );
  });

  it('P2-B: removes newly written unreferenced CAS blobs when outer SQLite COMMIT fails while preserving already-committed blobs', async () => {
    const adminToken = 'p2_b_admin';
    const tmpBundleRoot = mkdtempSync(join(tmpdir(), 'wisle-p2b-commit-'));

    try {
      await withTempCloudServer(
        {
          config: {
            serverMode: 'official',
            authMethods: ['password', 'pkce'],
            subscriptionEnforce: true,
            adminApiToken: adminToken,
            bundleStorageRoot: tmpBundleRoot,
          },
        },
        async ({ server }) => {
          const reg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
            method: 'POST',
            body: { username: 'p2b_u', email: 'p2b@example.com', password: 'password123' },
          });
          const userId = reg.json.data.user.id as string;
          const spaceId = reg.json.data.defaultSpace.id as string;

          await apiJson(server.baseUrl, '/api/v1/billing/admin/grants', {
            method: 'POST',
            headers: { 'x-wisle-admin-token': adminToken },
            body: { userId, planId: 'pro', durationDays: 30 },
          });

          const committedBuf = Buffer.from('already-committed-blob');
          const committedSha = createHash('sha256').update(committedBuf).digest('hex');
          server.ctx.services.bundle.putAttachmentBlob(userId, spaceId, committedSha, committedBuf);
          const committedBlobPath = join(
            tmpBundleRoot,
            'spaces',
            spaceId,
            'attachments',
            'blobs',
            committedSha.slice(0, 2),
            committedSha,
          );
          expect(existsSync(committedBlobPath)).toBe(true);

          // Fail SQLite COMMIT once for putAttachmentBlob and importSession to verify outer catch cleans newly written CAS files
          if (server.ctx.dbHandle.dialect !== 'sqlite') throw new Error('Expected sqlite');
          const rawSqlite = server.ctx.dbHandle.rawSqlite as any;
          const origRawTx = rawSqlite.transaction.bind(rawSqlite);
          let failNextCommit = false;
          rawSqlite.transaction = (fn: (tx: any) => any) => {
            const makeMode = (mode: 'deferred' | 'immediate' | 'exclusive') => (txArg: any) => {
              if (!failNextCommit) {
                return origRawTx(fn)[mode](txArg);
              }
              failNextCommit = false;
              rawSqlite.exec('BEGIN IMMEDIATE');
              try {
                fn(txArg);
                // Simulate disk/IO error at SQLite COMMIT after tx body wrote CAS files
                rawSqlite.exec('ROLLBACK');
              } catch (err) {
                if (rawSqlite.inTransaction) {
                  rawSqlite.exec('ROLLBACK');
                }
                throw err;
              }
              throw new Error('SQLITE_IOERR simulated COMMIT failure');
            };
            const handler: any = makeMode('deferred');
            handler.default = makeMode('deferred');
            handler.deferred = makeMode('deferred');
            handler.immediate = makeMode('immediate');
            handler.exclusive = makeMode('exclusive');
            return handler;
          };

          const rollbackBuf = Buffer.from('uncommitted-orphan-blob');
          const rollbackSha = createHash('sha256').update(rollbackBuf).digest('hex');
          const rollbackBlobPath = join(
            tmpBundleRoot,
            'spaces',
            spaceId,
            'attachments',
            'blobs',
            rollbackSha.slice(0, 2),
            rollbackSha,
          );

          failNextCommit = true;
          expect(() =>
            server.ctx.services.bundle.putAttachmentBlob(userId, spaceId, rollbackSha, rollbackBuf),
          ).toThrow(/COMMIT failure/);
          expect(existsSync(rollbackBlobPath)).toBe(false);
          expect(existsSync(committedBlobPath)).toBe(true);

          // Same test for importSession with both old committed blob and new orphan blob!
          const impBuf = Buffer.from('import-orphan-blob');
          const impSha = createHash('sha256').update(impBuf).digest('hex');
          const impBlobPath = join(
            tmpBundleRoot,
            'spaces',
            spaceId,
            'attachments',
            'blobs',
            impSha.slice(0, 2),
            impSha,
          );
          const baseSigned = makeSignedTestBundle(spaceId, 'ses_p2b_commit');
          baseSigned.manifest.attachments = [
            {
              attachmentId: 'att_committed_1',
              sha256: committedSha,
              kind: 'image',
              mediaType: 'image/png',
              bytes: committedBuf.byteLength,
              storageMode: 'bundled',
            },
            {
              attachmentId: 'att_import_new_1',
              sha256: impSha,
              kind: 'image',
              mediaType: 'image/png',
              bytes: impBuf.byteLength,
              storageMode: 'bundled',
            },
          ];
          const bundleInput = {
            ...baseSigned,
            bundleSha256: computeBundleSha256(baseSigned.manifest),
            blobs: {
              [committedSha]: committedBuf.toString('base64'),
              [impSha]: impBuf.toString('base64'),
            } as Record<string, string>,
          };

          failNextCommit = true;
          expect(() =>
            server.ctx.services.bundle.importSession(userId, spaceId, bundleInput),
          ).toThrow(/COMMIT failure/);
          expect(existsSync(impBlobPath)).toBe(false);
          expect(existsSync(committedBlobPath)).toBe(true);

          rawSqlite.transaction = origRawTx;
        },
      );
    } finally {
      rmSync(tmpBundleRoot, { recursive: true, force: true });
    }
  });

  it('Round-6 P1-1: enforces pending_sandbox_settlements as canonical WAL source with strict owner FIFO and non-overlapping closeAll failure tail', async () => {
    const adminToken = 'r6_p11_admin';
    const tmpDir = mkdtempSync(join(tmpdir(), 'wisle-r6-p11-'));
    const sqlitePath = join(tmpDir, 'r6_p11.sqlite');
    const { executor } = createFakeDockerExecutor();
    let stopFail = false;
    let fakeNow = 1_700_800_000_000;

    const fakeUpstream = createHttpServer((_req, res) => {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ ok: true }));
    });
    await new Promise<void>((resolve) => fakeUpstream.listen(0, '127.0.0.1', resolve));
    const upstreamPort = (fakeUpstream.address() as AddressInfo).port;

    const customExecutor: DockerCommandExecutor = async (bin, args, opts) => {
      if (args[0] === 'stop' && stopFail) {
        return { stdout: '', stderr: 'stop failure on shutdown', exitCode: 1 };
      }
      return executor(bin, args, opts);
    };

    try {
      let failPersist = false;
      let failSettle = false;
      let token = '';
      let userId = '';
      let spaceId = '';
      const server = await startWisleCloudServer({
        now: () => fakeNow,
        config: {
          host: '127.0.0.1',
          port: 0,
          sqlitePath,
          runnerWorkspaceRoot: join(tmpDir, 'spaces'),
          jwtSecret: 'test-jwt-signing-secret-must-be-at-least-32-chars',
          credentialsMasterKey: Buffer.alloc(32, 0x42),
          serverMode: 'official',
          authMethods: ['password'],
          subscriptionEnforce: true,
          adminApiToken: adminToken,
          runnerIdleTimeoutMs: 0,
          sandboxWatchIntervalMs: 0,
          sandboxBillingTickMs: 0,
        },
        dockerDriverOptions: {
          watchIntervalMs: 0,
          billingTickMs: 0,
          now: () => fakeNow,
          portAllocator: async () => upstreamPort,
          executor: customExecutor,
          persistPendingSettlement: () => {
            if (failPersist) throw new Error('wal_persist_transient_fail');
          },
          onSandboxSessionEnded: () => {
            if (failSettle) throw new Error('settle_transient_fail');
          },
        },
      });

      let closeStartedAt = 0;
      try {
        const reg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
          method: 'POST',
          body: { username: 'r6_p11', email: 'r6_p11@example.com', password: 'password123' },
        });
        token = reg.json.data.accessToken as string;
        userId = reg.json.data.user.id as string;
        spaceId = reg.json.data.defaultSpace.id as string;

        await apiJson(server.baseUrl, '/api/v1/billing/admin/grants', {
          method: 'POST',
          headers: { 'x-wisle-admin-token': adminToken },
          body: { userId, planId: 'pro', durationDays: 30 },
        });

        // Part A: WAL canonical overrides drifted caller inputs + strict owner FIFO throws 503 on slice #2
        const subSvc = server.ctx.services.subscription;
        subSvc.enqueuePendingSettlement({
          idempotencyKey: 'sbx:run_manual:1',
          spaceId,
          runnerId: 'sbx_manual',
          executionOwnerId: userId,
          actorUserId: userId,
          machineSize: 's_1c2g',
          startedAtMs: fakeNow,
          endedAtMs: fakeNow + 60_000,
          durationSeconds: 60,
          reason: 'tick',
          billingRunId: 'run_manual',
          sliceSeq: 1,
          entitlementPeriodStartMs: fakeNow,
        });
        subSvc.enqueuePendingSettlement({
          idempotencyKey: 'sbx:run_manual:2',
          spaceId,
          runnerId: 'sbx_manual',
          executionOwnerId: userId,
          actorUserId: userId,
          machineSize: 's_1c2g',
          startedAtMs: fakeNow + 60_000,
          endedAtMs: fakeNow + 180_000,
          durationSeconds: 120,
          reason: 'stop',
          billingRunId: 'run_manual',
          sliceSeq: 2,
          entitlementPeriodStartMs: fakeNow,
        });

        let fifoErr: unknown;
        try {
          subSvc.settleSandboxUsage({
            ownerUserId: userId,
            actorUserId: userId,
            spaceId,
            runnerId: 'sbx_manual',
            machineSize: 's_1c2g',
            durationSeconds: 120,
            startedAtMs: fakeNow + 60_000,
            endedAtMs: fakeNow + 180_000,
            reason: 'stop',
            idempotencyKey: 'sbx:run_manual:2',
            billingRunId: 'run_manual',
            sliceSeq: 2,
          });
        } catch (err) {
          fifoErr = err;
        }
        expect(fifoErr).toBeInstanceOf(AppError);
        expect((fifoErr as AppError).status).toBe(503);
        expect((fifoErr as AppError).code).toBe('RUNTIME_UNAVAILABLE');
        expect((fifoErr as AppError).message).toContain('Earlier pending sandbox settlement');

        // Pass deliberately drifted caller inputs for slice #1 -> canonical WAL (1 min s_1c2g, endedAtMs fakeNow+60s) wins!
        const res1 = subSvc.settleSandboxUsage({
          ownerUserId: userId,
          actorUserId: userId,
          spaceId,
          runnerId: 'sbx_manual',
          machineSize: 'm_2c4g',
          durationSeconds: 600,
          startedAtMs: fakeNow,
          endedAtMs: fakeNow + 600_000,
          reason: 'stop',
          idempotencyKey: 'sbx:run_manual:1',
          billingRunId: 'run_manual',
          sliceSeq: 99,
        });
        expect(res1.normalizedMinutes).toBe(1);
        expect(res1.committedEndedAtMs).toBe(fakeNow + 60_000);

        const res2 = subSvc.settleSandboxUsage({
          ownerUserId: userId,
          actorUserId: userId,
          spaceId,
          runnerId: 'sbx_manual',
          machineSize: 's_1c2g',
          durationSeconds: 120,
          startedAtMs: fakeNow + 60_000,
          endedAtMs: fakeNow + 180_000,
          reason: 'stop',
          idempotencyKey: 'sbx:run_manual:2',
          billingRunId: 'run_manual',
          sliceSeq: 2,
        });
        expect(res2.normalizedMinutes).toBe(2);
        expect(subSvc.listPendingSettlements()).toHaveLength(0);

        // Part B: Failed closeAll() flushes stalled pendingTickSlice + non-overlapping tail without pre-advancing lastBilledAtMs
        fakeNow += 10_000;
        closeStartedAt = fakeNow;
        expect(
          (await apiJson(server.baseUrl, `/api/v1/spaces/${spaceId}/runtime/start`, {
            method: 'POST',
            token,
          })).status,
        ).toBe(200);

        const driver = server.ctx.services.runtime.getDockerDriver()!;
        const origSubSettle = subSvc.settleSandboxUsage.bind(subSvc);
        subSvc.settleSandboxUsage = ((inp) => {
          if (failSettle) throw new Error('settle_transient_fail');
          return origSubSettle(inp);
        }) as typeof subSvc.settleSandboxUsage;

        fakeNow += 120_000;
        failPersist = true;
        failSettle = true;
        await driver.tickSandboxes(); // leaves [closeStartedAt, closeStartedAt+120s] in pendingTickSlice

        failPersist = false;
        fakeNow += 60_000;
        stopFail = true;
      } finally {
        await server.close();
      }

      const dbInspect = new Database(sqlitePath);
      try {
        const walRows = dbInspect
          .prepare('SELECT slice_seq, started_at_ms, ended_at_ms, duration_seconds, reason FROM pending_sandbox_settlements ORDER BY slice_seq ASC')
          .all() as Array<{
            slice_seq: number;
            started_at_ms: number;
            ended_at_ms: number;
            duration_seconds: number;
            reason: string;
          }>;
        expect(walRows).toHaveLength(2);
        expect(walRows[0]).toMatchObject({
          slice_seq: 1,
          started_at_ms: closeStartedAt,
          ended_at_ms: closeStartedAt + 120_000,
          duration_seconds: 120,
        });
        expect(walRows[1]).toMatchObject({
          slice_seq: 2,
          started_at_ms: closeStartedAt + 120_000,
          ended_at_ms: closeStartedAt + 180_000,
          duration_seconds: 60,
          reason: 'shutdown',
        });

        const runtimeRow = dbInspect
          .prepare('SELECT state, config_json FROM space_runtimes WHERE space_id = ?')
          .get(spaceId) as { state: string; config_json: string };
        expect(runtimeRow.state).toBe('running');
        const parsedCfg = JSON.parse(runtimeRow.config_json) as { lastBilledAtMs: number; sliceSeq: number };
        expect(parsedCfg.lastBilledAtMs).toBe(closeStartedAt);
      } finally {
        dbInspect.close();
      }
    } finally {
      rmSync(tmpDir, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
      await new Promise<void>((resolve) => fakeUpstream.close(() => resolve()));
    }
  });

  it('Round-6 P1-2: resolvePendingReconcileOrThrow blocks start, stop, and redeemCode (503) while unknown and converges to sleeping using FinishedAt without overbilling', async () => {
    const adminToken = 'r6_p12_admin';
    const tmpDir = mkdtempSync(join(tmpdir(), 'wisle-r6-p12-'));
    const sqlitePath = join(tmpDir, 'r6_p12.sqlite');
    const { executor, docker } = createFakeDockerExecutor();
    let fakeNow = 1_700_810_000_000;
    let stopFail = false;
    let inspectUnknown = false;

    const fakeUpstream = createHttpServer((_req, res) => {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ ok: true }));
    });
    await new Promise<void>((resolve) => fakeUpstream.listen(0, '127.0.0.1', resolve));
    const upstreamPort = (fakeUpstream.address() as AddressInfo).port;

    const customExecutor: DockerCommandExecutor = async (bin, args, opts) => {
      if (args[0] === 'stop' && stopFail) {
        return { stdout: '', stderr: 'daemon stop timeout', exitCode: 1 };
      }
      if (args[0] === 'inspect' && inspectUnknown) {
        return { stdout: '', stderr: 'docker daemon unreachable', exitCode: 1 };
      }
      return executor(bin, args, opts);
    };

    try {
      const baseCfg = {
        host: '127.0.0.1',
        port: 0,
        sqlitePath,
        runnerWorkspaceRoot: join(tmpDir, 'spaces'),
        jwtSecret: 'test-jwt-signing-secret-must-be-at-least-32-chars',
        credentialsMasterKey: Buffer.alloc(32, 0x42),
        serverMode: 'official' as const,
        authMethods: ['password' as const],
        subscriptionEnforce: true,
        adminApiToken: adminToken,
        runnerIdleTimeoutMs: 0,
        sandboxWatchIntervalMs: 0,
        sandboxBillingTickMs: 0,
      };

      let token = '';
      let userId = '';
      let spaceId = '';
      let maxCode = '';
      const server1 = await startWisleCloudServer({
        now: () => fakeNow,
        config: baseCfg,
        dockerDriverOptions: {
          watchIntervalMs: 0,
          billingTickMs: 0,
          now: () => fakeNow,
          portAllocator: async () => upstreamPort,
          executor: customExecutor,
        },
      });
      try {
        const reg = await apiJson(server1.baseUrl, '/api/v1/auth/register', {
          method: 'POST',
          body: { username: 'r6_p12', email: 'r6_p12@example.com', password: 'password123' },
        });
        token = reg.json.data.accessToken as string;
        userId = reg.json.data.user.id as string;
        spaceId = reg.json.data.defaultSpace.id as string;

        await apiJson(server1.baseUrl, '/api/v1/billing/admin/grants', {
          method: 'POST',
          headers: { 'x-wisle-admin-token': adminToken },
          body: { userId, planId: 'pro', durationDays: 30 },
        });
        maxCode = (
          await apiJson(server1.baseUrl, '/api/v1/billing/admin/codes', {
            method: 'POST',
            headers: { 'x-wisle-admin-token': adminToken },
            body: { planId: 'max', count: 1 },
          })
        ).json.data.items[0].code as string;

        expect(
          (await apiJson(server1.baseUrl, `/api/v1/spaces/${spaceId}/runtime/start`, {
            method: 'POST',
            token,
          })).status,
        ).toBe(200);
        stopFail = true;
      } finally {
        await server1.close();
      }

      stopFail = false;
      inspectUnknown = true;
      fakeNow += 120_000;

      const server2 = await startWisleCloudServer({
        now: () => fakeNow,
        config: baseCfg,
        dockerDriverOptions: {
          watchIntervalMs: 0,
          billingTickMs: 0,
          now: () => fakeNow,
          portAllocator: async () => upstreamPort,
          executor: customExecutor,
        },
      });
      try {
        await server2.ctx.services.runtime.reconcilePersistedCloudRuntimes();
        expect(server2.ctx.services.runtime.getDockerDriver()!.getLiveDescriptor(spaceId)?.state).toBe(
          'running',
        );

        expect(
          (await apiJson(server2.baseUrl, `/api/v1/spaces/${spaceId}/runtime/start`, {
            method: 'POST',
            token,
          })).status,
        ).toBe(503);
        expect(
          (await apiJson(server2.baseUrl, `/api/v1/spaces/${spaceId}/runtime/stop`, {
            method: 'POST',
            token,
          })).status,
        ).toBe(503);
        expect(
          (await apiJson(server2.baseUrl, '/api/v1/billing/redeem', {
            method: 'POST',
            token,
            body: { code: maxCode },
          })).status,
        ).toBe(503);

        // Container actually exited cleanly 30s after start, and we advance wall clock by +10m before stop recovery
        const cEntry = Array.from(docker.containers.values())[0]!;
        cEntry.running = false;
        cEntry.status = 'exited';
        cEntry.finishedAt = new Date(1_700_810_000_000 + 30_000).toISOString();
        inspectUnknown = false;
        fakeNow += 600_000;

        const stopRecovered = await apiJson(server2.baseUrl, `/api/v1/spaces/${spaceId}/runtime/stop`, {
          method: 'POST',
          token,
        });
        expect(stopRecovered.status).toBe(200);
        expect(stopRecovered.json.data.state).toBe('sleeping');

        const subAfter = await apiJson(server2.baseUrl, '/api/v1/billing/subscription', { token });
        expect(subAfter.json.data.usedComputeMinutes).toBe(1); // capped to 30s FinishedAt, NOT 12m!

        const redeemOk = await apiJson(server2.baseUrl, '/api/v1/billing/redeem', {
          method: 'POST',
          token,
          body: { code: maxCode },
        });
        expect(redeemOk.status).toBe(200);
        expect(redeemOk.json.data.subscription.planId).toBe('max');
      } finally {
        await server2.close();
      }
    } finally {
      rmSync(tmpDir, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
      await new Promise<void>((resolve) => fakeUpstream.close(() => resolve()));
    }
  });

  it('Round-6 P1-3: retains pendingExitFinalize across offline reconcile and unexpected exit settlement failures, caps at FinishedAt, and converges on drain', async () => {
    const adminToken = 'r6_p13_admin';
    const tmpDir = mkdtempSync(join(tmpdir(), 'wisle-r6-p13-'));
    const sqlitePath = join(tmpDir, 'r6_p13.sqlite');
    const { executor, docker } = createFakeDockerExecutor();
    let fakeNow = 1_700_820_000_000;
    let stopFail = false;
    let failSettlement = false;

    const fakeUpstream = createHttpServer((_req, res) => {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ ok: true }));
    });
    await new Promise<void>((resolve) => fakeUpstream.listen(0, '127.0.0.1', resolve));
    const upstreamPort = (fakeUpstream.address() as AddressInfo).port;

    const customExecutor: DockerCommandExecutor = async (bin, args, opts) => {
      if (args[0] === 'stop' && stopFail) {
        return { stdout: '', stderr: 'stop failure', exitCode: 1 };
      }
      return executor(bin, args, opts);
    };

    try {
      const baseCfg = {
        host: '127.0.0.1',
        port: 0,
        sqlitePath,
        runnerWorkspaceRoot: join(tmpDir, 'spaces'),
        jwtSecret: 'test-jwt-signing-secret-must-be-at-least-32-chars',
        credentialsMasterKey: Buffer.alloc(32, 0x42),
        serverMode: 'official' as const,
        authMethods: ['password' as const],
        subscriptionEnforce: true,
        adminApiToken: adminToken,
        runnerIdleTimeoutMs: 0,
        sandboxWatchIntervalMs: 0,
        sandboxBillingTickMs: 0,
      };

      let token = '';
      let userId = '';
      let space1 = '';
      let space2 = '';
      const server1 = await startWisleCloudServer({
        now: () => fakeNow,
        config: baseCfg,
        dockerDriverOptions: {
          watchIntervalMs: 0,
          billingTickMs: 0,
          now: () => fakeNow,
          portAllocator: async () => upstreamPort,
          executor: customExecutor,
        },
      });
      try {
        const reg = await apiJson(server1.baseUrl, '/api/v1/auth/register', {
          method: 'POST',
          body: { username: 'r6_p13', email: 'r6_p13@example.com', password: 'password123' },
        });
        token = reg.json.data.accessToken as string;
        userId = reg.json.data.user.id as string;
        space1 = reg.json.data.defaultSpace.id as string;
        space2 = (
          await apiJson(server1.baseUrl, '/api/v1/spaces', {
            method: 'POST',
            token,
            body: { name: 'Crash P1-3 Space', maxMembers: 3 },
          })
        ).json.data.id as string;

        await apiJson(server1.baseUrl, '/api/v1/billing/admin/grants', {
          method: 'POST',
          headers: { 'x-wisle-admin-token': adminToken },
          body: { userId, planId: 'max', durationDays: 30 },
        });

        expect(
          (await apiJson(server1.baseUrl, `/api/v1/spaces/${space1}/runtime/start`, {
            method: 'POST',
            token,
          })).status,
        ).toBe(200);
        stopFail = true;
      } finally {
        await server1.close();
      }

      stopFail = false;
      const c1 = docker.containers.get(getSandboxContainerName(space1))!;
      c1.running = false;
      c1.status = 'exited';
      c1.finishedAt = new Date(1_700_820_000_000 + 45_000).toISOString();

      fakeNow += 300_000; // +5m offline before server2 restarts
      failSettlement = true;

      const server2 = await startWisleCloudServer({
        now: () => fakeNow,
        config: baseCfg,
        dockerDriverOptions: {
          watchIntervalMs: 0,
          billingTickMs: 0,
          now: () => fakeNow,
          portAllocator: async () => upstreamPort,
          executor: customExecutor,
          persistPendingSettlement: () => {
            if (failSettlement) throw new Error('wal_down');
          },
          onSandboxSessionEnded: () => {
            if (failSettlement) throw new Error('settle_down');
          },
        },
      });
      try {
        await server2.ctx.services.runtime.reconcilePersistedCloudRuntimes();
        const driver2 = server2.ctx.services.runtime.getDockerDriver()!;
        const subSvc2 = server2.ctx.services.subscription;
        const origSubSettle2 = subSvc2.settleSandboxUsage.bind(subSvc2);
        subSvc2.settleSandboxUsage = ((inp) => {
          if (failSettlement) throw new Error('settle_down');
          return origSubSettle2(inp);
        }) as typeof subSvc2.settleSandboxUsage;

        // Part A: Failed WAL+settle on offline exit retains entry as 'running' (without upstream) and blocks start (503)
        const stuckDesc = driver2.getLiveDescriptor(space1)!;
        expect(stuckDesc.state).toBe('running');
        expect(stuckDesc.upstreamBaseUrl).toBeUndefined();
        expect(stuckDesc.lastBilledAtMs).toBe(1_700_820_000_000);
        expect(
          (await apiJson(server2.baseUrl, `/api/v1/spaces/${space1}/runtime/start`, {
            method: 'POST',
            token,
          })).status,
        ).toBe(503);

        // Drain via watchSandboxes once DB recovers -> converges to 'sleeping' billing only 45s FinishedAt on m_2c4g (1 wall min * 2x = 2 mins, NOT 10 mins!)
        failSettlement = false;
        await driver2.watchSandboxes();
        expect(driver2.getLiveDescriptor(space1)?.state).toBe('sleeping');
        expect(
          (await apiJson(server2.baseUrl, '/api/v1/billing/subscription', { token })).json.data
            .usedComputeMinutes,
        ).toBe(2);

        // Part B: Unexpected exit on space2 when settle & WAL fail -> no auto-restart, capped at FinishedAt (+20s)
        expect(
          (await apiJson(server2.baseUrl, `/api/v1/spaces/${space2}/runtime/start`, {
            method: 'POST',
            token,
          })).status,
        ).toBe(200);
        const crashStartMs = fakeNow;
        const c2 = docker.containers.get(getSandboxContainerName(space2))!;
        const runCommandsBefore = docker.commands.filter((cmd) => cmd[0] === 'run').length;
        c2.running = false;
        c2.status = 'exited';
        c2.exitCode = 137;
        c2.finishedAt = new Date(crashStartMs + 20_000).toISOString();

        failSettlement = true;
        fakeNow += 180_000;
        await driver2.watchSandboxes();
        const afterCrashFail = driver2.getLiveDescriptor(space2)!;
        expect(afterCrashFail.state).toBe('running');
        expect(afterCrashFail.upstreamBaseUrl).toBeUndefined();
        expect(docker.commands.filter((cmd) => cmd[0] === 'run').length).toBe(runCommandsBefore);

        failSettlement = false;
        await driver2.watchSandboxes();
        const afterCrashConverged = driver2.getLiveDescriptor(space2)!;
        expect(afterCrashConverged.state).toBe('sleeping');
        expect(typeof afterCrashConverged.lastCrashAtMs).toBe('number');
        expect(
          (await apiJson(server2.baseUrl, '/api/v1/billing/subscription', { token })).json.data
            .usedComputeMinutes,
        ).toBe(4); // +1 wall min * 2x m_2c4g = +2 mins (20s up to FinishedAt, NOT 3m up to fakeNow!)
      } finally {
        await server2.close();
      }
    } finally {
      rmSync(tmpDir, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
      await new Promise<void>((resolve) => fakeUpstream.close(() => resolve()));
    }
  });

  it('Round-6 P1-4: enforces concurrency & fresh launch spec inside ownerLock, joins concurrent same-space starts, and evicts stale running container on reuse', async () => {
    const adminToken = 'r6_p14_admin';
    const tmpDir = mkdtempSync(join(tmpdir(), 'wisle-r6-p14-'));
    const sqlitePath = join(tmpDir, 'r6_p14.sqlite');
    const { executor, docker } = createFakeDockerExecutor();
    let fakeNow = 1_700_830_000_000;
    let slowRunMs = 50;
    let stopGatePromise: Promise<void> | null = null;
    let releaseStopGate: (() => void) | null = null;
    let onStopEntered: (() => void) | null = null;

    const fakeUpstream = createHttpServer((_req, res) => {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ ok: true }));
    });
    await new Promise<void>((resolve) => fakeUpstream.listen(0, '127.0.0.1', resolve));
    const upstreamPort = (fakeUpstream.address() as AddressInfo).port;

    const customExecutor: DockerCommandExecutor = async (bin, args, opts) => {
      if (args[0] === 'run' && slowRunMs > 0) {
        await new Promise((r) => setTimeout(r, slowRunMs));
      }
      if (args[0] === 'stop' && stopGatePromise) {
        onStopEntered?.();
        await stopGatePromise;
      }
      return executor(bin, args, opts);
    };

    try {
      await withTempCloudServer(
        {
          now: () => fakeNow,
          config: {
            sqlitePath,
            serverMode: 'official',
            authMethods: ['password'],
            subscriptionEnforce: true,
            adminApiToken: adminToken,
            runnerIdleTimeoutMs: 0,
            sandboxWatchIntervalMs: 0,
            sandboxBillingTickMs: 0,
          },
          dockerDriverOptions: {
            watchIntervalMs: 0,
            billingTickMs: 0,
            now: () => fakeNow,
            portAllocator: async () => upstreamPort,
            executor: customExecutor,
          },
        },
        async ({ server }) => {
          const reg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
            method: 'POST',
            body: { username: 'r6_p14', email: 'r6_p14@example.com', password: 'password123' },
          });
          const token = reg.json.data.accessToken as string;
          const userId = reg.json.data.user.id as string;
          const spaceA = reg.json.data.defaultSpace.id as string;
          const spaceB = (
            await apiJson(server.baseUrl, '/api/v1/spaces', {
              method: 'POST',
              token,
              body: { name: 'Concurrent Space B', maxMembers: 3 },
            })
          ).json.data.id as string;

          await apiJson(server.baseUrl, '/api/v1/billing/admin/grants', {
            method: 'POST',
            headers: { 'x-wisle-admin-token': adminToken },
            body: { userId, planId: 'pro', durationDays: 30 },
          });

          // (a) Same-space concurrent startRuntime joins cleanly (both 200, 1 docker run)
          const [same1, same2] = await Promise.all([
            apiJson(server.baseUrl, `/api/v1/spaces/${spaceA}/runtime/start`, { method: 'POST', token }),
            apiJson(server.baseUrl, `/api/v1/spaces/${spaceA}/runtime/start`, { method: 'POST', token }),
          ]);
          expect(same1.status).toBe(200);
          expect(same2.status).toBe(200);
          expect(docker.commands.filter((c) => c[0] === 'run')).toHaveLength(1);

          expect(
            (await apiJson(server.baseUrl, `/api/v1/spaces/${spaceA}/runtime/stop`, {
              method: 'POST',
              token,
            })).status,
          ).toBe(200);

          // (b) Cross-space concurrent startRuntime on Pro (maxConcurrentSandboxes: 1): 1 succeeds (200), 1 gets 403 PLAN_LIMIT_EXCEEDED
          const [crossA, crossB] = await Promise.all([
            apiJson(server.baseUrl, `/api/v1/spaces/${spaceA}/runtime/start`, { method: 'POST', token }),
            apiJson(server.baseUrl, `/api/v1/spaces/${spaceB}/runtime/start`, { method: 'POST', token }),
          ]);
          const statuses = [crossA.status, crossB.status].sort((a, b) => a - b);
          expect(statuses).toEqual([200, 403]);
          const failedCross = crossA.status === 403 ? crossA : crossB;
          expect(failedCross.json.error.code).toBe('PLAN_LIMIT_EXCEEDED');

          // Ensure spaceA is sleeping and spaceB stopped
          if (crossA.status === 200) {
            await apiJson(server.baseUrl, `/api/v1/spaces/${spaceA}/runtime/stop`, { method: 'POST', token });
          } else {
            await apiJson(server.baseUrl, `/api/v1/spaces/${spaceB}/runtime/stop`, { method: 'POST', token });
          }

          // (c) Launch branch reads fresh spaces row inside ownerLock: block ownerLock inside spaceA stop, start spaceB while s_1c2g, patch spaceB to m_2c4g before lock releases
          expect(
            (await apiJson(server.baseUrl, `/api/v1/spaces/${spaceA}/runtime/start`, {
              method: 'POST',
              token,
            })).status,
          ).toBe(200);
          slowRunMs = 0;
          let stopPromise: Promise<{ status: number; json: any }> | undefined;
          let startBPromise: Promise<{ status: number; json: any }> | undefined;
          try {
            stopGatePromise = new Promise<void>((resolve) => {
              releaseStopGate = resolve;
            });
            const stopEntered = new Promise<void>((resolve) => {
              onStopEntered = resolve;
            });
            stopPromise = apiJson(server.baseUrl, `/api/v1/spaces/${spaceA}/runtime/stop`, {
              method: 'POST',
              token,
            });
            await stopEntered;
            onStopEntered = null;

            // spaceB starts queuing on ownerLock while DB still says s_1c2g
            startBPromise = apiJson(server.baseUrl, `/api/v1/spaces/${spaceB}/runtime/start`, {
              method: 'POST',
              token,
            });
            await new Promise((r) => setTimeout(r, 30));
            expect(
              (await apiJson(server.baseUrl, `/api/v1/spaces/${spaceB}/sandbox-config`, {
                method: 'PATCH',
                token,
                body: { machineSize: 'm_2c4g' },
              })).status,
            ).toBe(200);
          } finally {
            stopGatePromise = null;
            releaseStopGate?.();
            await Promise.allSettled([stopPromise, startBPromise]);
          }
          expect((await stopPromise!).status).toBe(200);
          const startBRes = await startBPromise!;
          expect(startBRes.status).toBe(200);
          expect(startBRes.json.data.machineSize).toBe('m_2c4g');
          const cB = docker.containers.get(getSandboxContainerName(spaceB))!;
          expect(cB.args).toContain('--cpus=2');
          expect(cB.args).toContain('--memory=4g');

          // (d) Reuse branch evicts live running container when subscription expires offline before rethrowing 402
          fakeNow += 31 * 86_400_000;
          const reuseExpired = await apiJson(server.baseUrl, `/api/v1/spaces/${spaceB}/runtime/start`, {
            method: 'POST',
            token,
          });
          expect(reuseExpired.status).toBe(402);
          expect(reuseExpired.json.error.code).toBe('SUBSCRIPTION_REQUIRED');
          expect(server.ctx.services.runtime.getDockerDriver()!.getLiveDescriptor(spaceB)?.state).toBe(
            'sleeping',
          );
          expect(server.ctx.services.runtime.countActiveCloudSandboxesForOwner(userId)).toBe(0);
        },
      );
    } finally {
      rmSync(tmpDir, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
      await new Promise<void>((resolve) => fakeUpstream.close(() => resolve()));
    }
  });

  it('Round-6 P2-1: enforces strict Docker State.Status allowlist and Running vs Status semantic consistency', async () => {
    const adminToken = 'r6_p21_admin';
    const { executor, docker } = createFakeDockerExecutor();
    let fakeNow = 1_700_840_000_000;
    let rawInspectOverride: string | null = null;

    const fakeUpstream = createHttpServer((_req, res) => {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ ok: true }));
    });
    await new Promise<void>((resolve) => fakeUpstream.listen(0, '127.0.0.1', resolve));
    const upstreamPort = (fakeUpstream.address() as AddressInfo).port;

    const customExecutor: DockerCommandExecutor = async (bin, args, opts) => {
      if (args[0] === 'inspect' && rawInspectOverride !== null) {
        return { stdout: rawInspectOverride, stderr: '', exitCode: 0 };
      }
      return executor(bin, args, opts);
    };

    try {
      await withTempCloudServer(
        {
          now: () => fakeNow,
          config: {
            serverMode: 'official',
            authMethods: ['password'],
            subscriptionEnforce: true,
            adminApiToken: adminToken,
            runnerIdleTimeoutMs: 0,
            runnerMaxCrashRestarts: 0,
            sandboxWatchIntervalMs: 0,
            sandboxBillingTickMs: 0,
          },
          dockerDriverOptions: {
            watchIntervalMs: 0,
            billingTickMs: 0,
            now: () => fakeNow,
            portAllocator: async () => upstreamPort,
            executor: customExecutor,
          },
        },
        async ({ server }) => {
          const reg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
            method: 'POST',
            body: { username: 'r6_p21', email: 'r6_p21@example.com', password: 'password123' },
          });
          const token = reg.json.data.accessToken as string;
          const userId = reg.json.data.user.id as string;
          const spaceId = reg.json.data.defaultSpace.id as string;

          await apiJson(server.baseUrl, '/api/v1/billing/admin/grants', {
            method: 'POST',
            headers: { 'x-wisle-admin-token': adminToken },
            body: { userId, planId: 'pro', durationDays: 30 },
          });
          expect(
            (await apiJson(server.baseUrl, `/api/v1/spaces/${spaceId}/runtime/start`, {
              method: 'POST',
              token,
            })).status,
          ).toBe(200);

          const driver = server.ctx.services.runtime.getDockerDriver()!;

          // Unknown status string, Running:true vs Status:'exited', Running:false vs 'running', Running:false vs 'restarting' -> treated as unknown (never triggers unexpected exit!)
          for (const badPayload of [
            JSON.stringify([{ State: { Running: true, Status: 'healthy' } }]),
            JSON.stringify([{ State: { Running: true, Status: 'exited' } }]),
            JSON.stringify([{ State: { Running: false, Status: 'running' } }]),
            JSON.stringify([{ State: { Running: false, Status: 'restarting' } }]),
          ]) {
            rawInspectOverride = badPayload;
            await driver.watchSandboxes();
            expect(driver.getLiveDescriptor(spaceId)?.state).toBe('running');
            expect(driver.getLiveDescriptor(spaceId)?.upstreamBaseUrl).toBeDefined();
          }

          // Valid running status 'paused' keeps running without triggering unexpected exit
          rawInspectOverride = JSON.stringify([
            {
              State: { Running: true, Status: 'paused' },
              NetworkSettings: { Ports: { '8788/tcp': [{ HostIp: '127.0.0.1', HostPort: String(upstreamPort) }] } },
            },
          ]);
          await driver.watchSandboxes();
          expect(driver.getLiveDescriptor(spaceId)?.state).toBe('running');

          // Valid stopped status 'dead' with FinishedAt triggers clean unexpected exit -> error (runnerMaxCrashRestarts: 0)
          rawInspectOverride = JSON.stringify([
            {
              State: {
                Running: false,
                Status: 'dead',
                ExitCode: 137,
                FinishedAt: new Date(fakeNow + 15_000).toISOString(),
              },
            },
          ]);
          fakeNow += 30_000;
          await driver.watchSandboxes();
          expect(driver.getLiveDescriptor(spaceId)?.state).toBe('error');
          expect(typeof driver.getLiveDescriptor(spaceId)?.lastCrashAtMs).toBe('number');
          expect(
            (await apiJson(server.baseUrl, '/api/v1/billing/subscription', { token })).json.data
              .usedComputeMinutes,
          ).toBe(1);
          expect(docker.containers.has(getSandboxContainerName(spaceId))).toBe(true);
        },
      );
    } finally {
      await new Promise<void>((resolve) => fakeUpstream.close(() => resolve()));
    }
  });

  it('Round-6 P2-2: executes DB reference check and blob rmSync atomically inside a single immediate transaction for cleanupUnreferencedBlobs and deleteBundle', async () => {
    const adminToken = 'r6_p22_admin';
    const tmpBundleRoot = mkdtempSync(join(tmpdir(), 'wisle-r6-p22-'));
    try {
      await withTempCloudServer(
        {
          config: {
            serverMode: 'official',
            authMethods: ['password'],
            subscriptionEnforce: true,
            adminApiToken: adminToken,
            bundleStorageRoot: tmpBundleRoot,
          },
        },
        async ({ server }) => {
          const reg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
            method: 'POST',
            body: { username: 'r6_p22', email: 'r6_p22@example.com', password: 'password123' },
          });
          const token = reg.json.data.accessToken as string;
          const userId = reg.json.data.user.id as string;
          const spaceId = reg.json.data.defaultSpace.id as string;

          await apiJson(server.baseUrl, '/api/v1/billing/admin/grants', {
            method: 'POST',
            headers: { 'x-wisle-admin-token': adminToken },
            body: { userId, planId: 'pro', durationDays: 30 },
          });

          if (server.ctx.dbHandle.dialect !== 'sqlite') throw new Error('Expected sqlite');
          const rawSqlite = server.ctx.dbHandle.rawSqlite;

          const sharedBuf = Buffer.from('p22-shared-blob');
          const sharedSha = createHash('sha256').update(sharedBuf).digest('hex');
          const uniqueBuf = Buffer.from('p22-unique-blob');
          const uniqueSha = createHash('sha256').update(uniqueBuf).digest('hex');

          const b1 = makeSignedTestBundle(spaceId, 'ses_p22_1');
          b1.manifest.attachments = [
            {
              attachmentId: 'att_shared_1',
              sha256: sharedSha,
              kind: 'image',
              mediaType: 'image/png',
              bytes: sharedBuf.byteLength,
              storageMode: 'bundled',
            },
            {
              attachmentId: 'att_unique_1',
              sha256: uniqueSha,
              kind: 'image',
              mediaType: 'image/png',
              bytes: uniqueBuf.byteLength,
              storageMode: 'bundled',
            },
          ];
          const imp1 = server.ctx.services.bundle.importSession(userId, spaceId, {
            ...b1,
            bundleSha256: computeBundleSha256(b1.manifest),
            blobs: {
              [sharedSha]: sharedBuf.toString('base64'),
              [uniqueSha]: uniqueBuf.toString('base64'),
            },
          });

          const b2 = makeSignedTestBundle(spaceId, 'ses_p22_2');
          b2.manifest.attachments = [
            {
              attachmentId: 'att_shared_2',
              sha256: sharedSha,
              kind: 'image',
              mediaType: 'image/png',
              bytes: sharedBuf.byteLength,
              storageMode: 'bundled',
            },
          ];
          server.ctx.services.bundle.importSession(userId, spaceId, {
            ...b2,
            bundleSha256: computeBundleSha256(b2.manifest),
            blobs: {},
          });

          const sharedBlobPath = join(tmpBundleRoot, 'spaces', spaceId, 'attachments', 'blobs', sharedSha.slice(0, 2), sharedSha);
          const uniqueBlobPath = join(tmpBundleRoot, 'spaces', spaceId, 'attachments', 'blobs', uniqueSha.slice(0, 2), uniqueSha);
          expect(existsSync(sharedBlobPath)).toBe(true);
          expect(existsSync(uniqueBlobPath)).toBe(true);

          // Observe deleteBundle executing inside a single SQLite immediate transaction that deletes uniqueBlobPath BEFORE returning from tx
          if (server.ctx.dbHandle.dialect !== 'sqlite') throw new Error('Expected sqlite');
          const dbObj = server.ctx.dbHandle.db as unknown as {
            transaction: (
              fn: (tx: unknown) => unknown,
              config?: { behavior?: string },
            ) => unknown;
          };
          const origDbTx = dbObj.transaction.bind(dbObj);
          const txBehaviors: Array<string | undefined> = [];
          let uniqueMissingInsideTx = false;
          dbObj.transaction = (fn, cfg) => {
            txBehaviors.push(cfg?.behavior);
            return origDbTx((tx) => {
              const out = fn(tx);
              if (!existsSync(uniqueBlobPath)) {
                uniqueMissingInsideTx = rawSqlite.inTransaction;
              }
              return out;
            }, cfg);
          };

          const delRes = await apiJson(
            server.baseUrl,
            `/api/v1/spaces/${spaceId}/bundles/${imp1.bundleId}`,
            { method: 'DELETE', token },
          );
          expect(delRes.status).toBe(200);
          expect(txBehaviors).toEqual(['immediate', 'immediate']); // deleteBundle DB tx + post-commit cleanupUnreferencedBlobs tx
          expect(uniqueMissingInsideTx).toBe(true);
          expect(existsSync(uniqueBlobPath)).toBe(false);
          expect(existsSync(sharedBlobPath)).toBe(true);

          // Rollback cleanupUnreferencedBlobs also checks + deletes inside an immediate tx
          const rbBuf = Buffer.from('p22-rollback-only-blob');
          const rbSha = createHash('sha256').update(rbBuf).digest('hex');
          const rbPath = join(tmpBundleRoot, 'spaces', spaceId, 'attachments', 'blobs', rbSha.slice(0, 2), rbSha);
          const b3 = makeSignedTestBundle(spaceId, 'ses_p22_3');
          b3.manifest.attachments = [
            {
              attachmentId: 'att_rb_1',
              sha256: rbSha,
              kind: 'image',
              mediaType: 'image/png',
              bytes: rbBuf.byteLength,
              storageMode: 'bundled',
            },
          ];
          let failCommit = true;
          txBehaviors.length = 0;
          let rbMissingInsideCleanupTx = false;
          dbObj.transaction = (fn, cfg) => {
            txBehaviors.push(cfg?.behavior);
            return origDbTx((tx) => {
              const res = fn(tx);
              if (failCommit && cfg?.behavior === 'immediate' && existsSync(rbPath)) {
                failCommit = false;
                throw new Error('simulated_commit_fail');
              }
              if (cfg?.behavior === 'immediate' && !existsSync(rbPath) && !failCommit) {
                rbMissingInsideCleanupTx = rawSqlite.inTransaction;
              }
              return res;
            }, cfg);
          };

          expect(() =>
            server.ctx.services.bundle.importSession(userId, spaceId, {
              ...b3,
              bundleSha256: computeBundleSha256(b3.manifest),
              blobs: { [rbSha]: rbBuf.toString('base64') },
            }),
          ).toThrow(/simulated_commit_fail/);
          expect(txBehaviors.slice(-2)).toEqual(['immediate', 'immediate']); // importSession tx + cleanupUnreferencedBlobs tx
          expect(rbMissingInsideCleanupTx).toBe(true);
          expect(existsSync(rbPath)).toBe(false);
          expect(existsSync(sharedBlobPath)).toBe(true);

          dbObj.transaction = origDbTx;
        },
      );
    } finally {
      rmSync(tmpBundleRoot, { recursive: true, force: true });
    }
  });

  it('Round-6 P2-3: strictly rejects whitespace, trailing ?/# delimiters, and non-canonical redirect_uri values across normalizeAllowedRedirectUri and PKCE endpoints', async () => {
    const allowedOrigin = 'https://app.wisle.dev';
    expect(normalizeAllowedRedirectUri(undefined, allowedOrigin)).toBeNull();
    expect(normalizeAllowedRedirectUri('', allowedOrigin)).toBeNull();
    expect(normalizeAllowedRedirectUri(' https://app.wisle.dev/login', allowedOrigin)).toBeNull();
    expect(normalizeAllowedRedirectUri('https://app.wisle.dev/login ', allowedOrigin)).toBeNull();
    expect(normalizeAllowedRedirectUri('https://app.wisle.dev/login?', allowedOrigin)).toBeNull();
    expect(normalizeAllowedRedirectUri('https://app.wisle.dev/login#', allowedOrigin)).toBeNull();
    expect(normalizeAllowedRedirectUri('http://127.0.0.1:4123/auth/callback?', allowedOrigin)).toBeNull();
    expect(normalizeAllowedRedirectUri('http://127.0.0.1:4123/auth/callback#', allowedOrigin)).toBeNull();
    expect(normalizeAllowedRedirectUri('http://127.0.0.1:4123/auth/callback ', allowedOrigin)).toBeNull();
    expect(normalizeAllowedRedirectUri('http://127.0.0.1/auth/callback', allowedOrigin)).toBeNull();
    expect(normalizeAllowedRedirectUri('https://127.0.0.1:4123/auth/callback', allowedOrigin)).toBeNull();
    expect(normalizeAllowedRedirectUri('http://user:pass@127.0.0.1:4123/auth/callback', allowedOrigin)).toBeNull();
    expect(normalizeAllowedRedirectUri('https://evil.example.com/login', allowedOrigin)).toBeNull();

    expect(normalizeAllowedRedirectUri('wisle://auth/callback', allowedOrigin)).toBe(
      'wisle://auth/callback',
    );
    expect(normalizeAllowedRedirectUri('http://127.0.0.1:4123/auth/callback', allowedOrigin)).toBe(
      'http://127.0.0.1:4123/auth/callback',
    );
    expect(normalizeAllowedRedirectUri('https://app.wisle.dev/login', allowedOrigin)).toBe(
      'https://app.wisle.dev/login',
    );

    await withTempCloudServer(
      {
        config: {
          serverMode: 'official',
          authMethods: ['password', 'pkce'],
          subscriptionEnforce: true,
        },
      },
      async ({ server }) => {
        const reg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
          method: 'POST',
          body: { username: 'r6_p23', email: 'r6_p23@example.com', password: 'password123' },
        });
        const token = reg.json.data.accessToken as string;
        const { codeVerifier, codeChallenge } = createPkcePair();

        // Reject trailing '?' and '#' on /auth/oauth/authorize and /api/v1/auth/authorize
        for (const badRedirect of [
          'http://127.0.0.1:4123/auth/callback?',
          'http://127.0.0.1:4123/auth/callback#',
          ` ${server.baseUrl}/login`,
          `${server.baseUrl}/login?`,
          `${server.baseUrl}/login#`,
        ]) {
          const authBad = await apiJson(server.baseUrl, '/api/v1/auth/oauth/authorize', {
            method: 'POST',
            token,
            body: {
              clientId: 'wisle_web',
              redirectUri: badRedirect,
              codeChallenge,
              codeChallengeMethod: 'S256',
              state: 'st_bad',
            },
          });
          expect(authBad.status).toBe(400);

          const getPageBad = await fetch(
            `${server.baseUrl}/api/v1/auth/authorize?response_type=code&client_id=wisle_web&redirect_uri=${encodeURIComponent(
              badRedirect,
            )}&code_challenge=${codeChallenge}&code_challenge_method=S256&state=st_bad`,
          );
          expect(getPageBad.status).toBe(400);
        }

        // Valid canonical same-origin /login succeeds and rejects mismatched '?' on /token
        const canonicalRedirect = `${server.baseUrl}/login`;
        const authOk = await apiJson(server.baseUrl, '/api/v1/auth/oauth/authorize', {
          method: 'POST',
          token,
          body: {
            clientId: 'wisle_web',
            redirectUri: canonicalRedirect,
            codeChallenge,
            codeChallengeMethod: 'S256',
            state: 'st_ok',
          },
        });
        expect(authOk.status).toBe(200);
        const code = authOk.json.data.code as string;

        const tokenBadRedirect = await apiJson(server.baseUrl, '/api/v1/auth/oauth/token', {
          method: 'POST',
          body: {
            grantType: 'authorization_code',
            code,
            redirectUri: `${canonicalRedirect}?`,
            clientId: 'wisle_web',
            codeVerifier,
          },
        });
        expect(tokenBadRedirect.status).toBe(400);

        const tokenOk = await apiJson(server.baseUrl, '/api/v1/auth/oauth/token', {
          method: 'POST',
          body: {
            grantType: 'authorization_code',
            code,
            redirectUri: canonicalRedirect,
            clientId: 'wisle_web',
            codeVerifier,
          },
        });
        expect(tokenOk.status).toBe(200);
        expect(typeof tokenOk.json.data.accessToken).toBe('string');
      },
    );
  });

  it('Round-7 P1-1: routes global replayPendingSettlements through drainOwnerSettlementsUnlocked and handledOwners without bypassing unpersisted memory head slices', async () => {
    const adminToken = 'r7_p11_admin';
    const { executor } = createFakeDockerExecutor();
    let fakeNow = 1_700_900_000_000;
    const fakeUpstream = createHttpServer((_req, res) => {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ ok: true }));
    });
    await new Promise<void>((resolve) => fakeUpstream.listen(0, '127.0.0.1', resolve));
    const upstreamPort = (fakeUpstream.address() as AddressInfo).port;

    let failPersistOwnerA = false;
    const replayExcludedSeen: Array<string[]> = [];
    try {
      await withTempCloudServer(
        {
          now: () => fakeNow,
          config: {
            serverMode: 'official',
            authMethods: ['password'],
            subscriptionEnforce: true,
            adminApiToken: adminToken,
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
            persistPendingSettlement: (ev) => {
              if (failPersistOwnerA && ev.sliceSeq === 1) {
                throw new Error('persist_head_down');
              }
            },
            onReplayPendingSettlements: (handledOwners) => {
              replayExcludedSeen.push(Array.from(handledOwners ?? []));
            },
          },
        },
        async ({ server }) => {
          const regA = await apiJson(server.baseUrl, '/api/v1/auth/register', {
            method: 'POST',
            body: { username: 'r7_p11_a', email: 'r7_p11_a@example.com', password: 'password123' },
          });
          const tokenA = regA.json.data.accessToken as string;
          const userA = regA.json.data.user.id as string;
          const spaceA = regA.json.data.defaultSpace.id as string;

          const regB = await apiJson(server.baseUrl, '/api/v1/auth/register', {
            method: 'POST',
            body: { username: 'r7_p11_b', email: 'r7_p11_b@example.com', password: 'password123' },
          });
          const tokenB = regB.json.data.accessToken as string;
          const userB = regB.json.data.user.id as string;
          const spaceB = regB.json.data.defaultSpace.id as string;

          for (const uid of [userA, userB]) {
            await apiJson(server.baseUrl, '/api/v1/billing/admin/grants', {
              method: 'POST',
              headers: { 'x-wisle-admin-token': adminToken },
              body: { userId: uid, planId: 'pro', durationDays: 30 },
            });
          }

          expect(
            (await apiJson(server.baseUrl, `/api/v1/spaces/${spaceA}/runtime/start`, {
              method: 'POST',
              token: tokenA,
            })).status,
          ).toBe(200);

          const driver = server.ctx.services.runtime.getDockerDriver()!;
          const runIdA = driver.getLiveDescriptor(spaceA)!.billingRunId!;

          // Force sliceSeq=1 for userA into inMemoryPendingQueue (persist fails)
          failPersistOwnerA = true;
          fakeNow += 60_000;
          await driver.tickSandboxes();
          expect(driver.listInMemoryPendingOwners()).toEqual([userA]);

          // Also place a later DB WAL slice (#2) for userA + a DB WAL slice for userB
          const subSvc = server.ctx.services.subscription;
          subSvc.enqueuePendingSettlement({
            idempotencyKey: `sbx:${runIdA}:2`,
            spaceId: spaceA,
            runnerId: 'sbx_a',
            executionOwnerId: userA,
            actorUserId: userA,
            machineSize: 's_1c2g',
            startedAtMs: fakeNow,
            endedAtMs: fakeNow + 120_000,
            durationSeconds: 120,
            reason: 'tick',
            billingRunId: runIdA,
            sliceSeq: 2,
            entitlementPeriodStartMs: fakeNow - 60_000,
          });
          subSvc.enqueuePendingSettlement({
            idempotencyKey: 'sbx:run_b_only:1',
            spaceId: spaceB,
            runnerId: 'sbx_b',
            executionOwnerId: userB,
            actorUserId: userB,
            machineSize: 's_1c2g',
            startedAtMs: fakeNow - 60_000,
            endedAtMs: fakeNow,
            durationSeconds: 60,
            reason: 'stop',
            billingRunId: 'run_b_only',
            sliceSeq: 1,
            entitlementPeriodStartMs: fakeNow - 60_000,
          });

          // Global replay must NOT skip userA's unpersisted in-memory head (#1) to settle DB slice #2; userB settles cleanly!
          await server.ctx.services.runtime.replayPendingSettlements();
          expect(
            (await apiJson(server.baseUrl, '/api/v1/billing/subscription', { token: tokenA })).json
              .data.usedComputeMinutes,
          ).toBe(0);
          expect(
            (await apiJson(server.baseUrl, '/api/v1/billing/subscription', { token: tokenB })).json
              .data.usedComputeMinutes,
          ).toBe(1);
          expect(subSvc.listPendingSettlementsForOwner(userA)).toHaveLength(1);

          // flushPendingSettlements forwards handledOwners containing failed userA to onReplayPendingSettlements
          await driver.flushPendingSettlements();
          expect(replayExcludedSeen.some((list) => list.includes(userA))).toBe(true);
          expect(
            (await apiJson(server.baseUrl, '/api/v1/billing/subscription', { token: tokenA })).json
              .data.usedComputeMinutes,
          ).toBe(0);

          // Once WAL write recovers, replayPendingSettlements drains memory head (#1) then DB slice (#2) strictly FIFO -> 3m total
          failPersistOwnerA = false;
          await server.ctx.services.runtime.replayPendingSettlements();
          expect(driver.listInMemoryPendingOwners()).toEqual([]);
          expect(subSvc.listPendingSettlements()).toHaveLength(0);
          expect(
            (await apiJson(server.baseUrl, '/api/v1/billing/subscription', { token: tokenA })).json
              .data.usedComputeMinutes,
          ).toBe(3);
        },
      );
    } finally {
      await new Promise<void>((resolve) => fakeUpstream.close(() => resolve()));
    }
  });

  it('Round-7 P1-3: inspects FinishedAt on explicit stop/closeAll, converges pendingExitFinalize cleanly in closeAll without now-tail, and blocks startUnlocked/launchIntoEntry', async () => {
    const adminToken = 'r7_p13_admin';
    const tmpDir = mkdtempSync(join(tmpdir(), 'wisle-r7-p13-'));
    const sqlitePath = join(tmpDir, 'r7_p13.sqlite');
    const { executor, docker } = createFakeDockerExecutor();
    let fakeNow = 1_700_910_000_000;
    let failPersist = false;
    let failSettle = false;
    let stopFail = false;

    const fakeUpstream = createHttpServer((_req, res) => {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ ok: true }));
    });
    await new Promise<void>((resolve) => fakeUpstream.listen(0, '127.0.0.1', resolve));
    const upstreamPort = (fakeUpstream.address() as AddressInfo).port;

    const customExecutor: DockerCommandExecutor = async (bin, args, opts) => {
      if (args[0] === 'stop' && stopFail) {
        return { stdout: '', stderr: 'daemon stop timeout', exitCode: 1 };
      }
      return executor(bin, args, opts);
    };

    try {
      const server = await startWisleCloudServer({
        now: () => fakeNow,
        config: {
          host: '127.0.0.1',
          port: 0,
          sqlitePath,
          runnerWorkspaceRoot: join(tmpDir, 'spaces'),
          jwtSecret: 'test-jwt-signing-secret-must-be-at-least-32-chars',
          credentialsMasterKey: Buffer.alloc(32, 0x42),
          serverMode: 'official',
          authMethods: ['password'],
          subscriptionEnforce: true,
          adminApiToken: adminToken,
          runnerIdleTimeoutMs: 0,
          sandboxWatchIntervalMs: 0,
          sandboxBillingTickMs: 0,
        },
        dockerDriverOptions: {
          watchIntervalMs: 0,
          billingTickMs: 0,
          now: () => fakeNow,
          portAllocator: async () => upstreamPort,
          executor: customExecutor,
          persistPendingSettlement: () => {
            if (failPersist) throw new Error('wal_down');
          },
          onSandboxSessionEnded: () => {
            if (failSettle) throw new Error('settle_down');
          },
        },
      });
      let serverClosed = false;
      let userId = '';
      try {
        const reg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
          method: 'POST',
          body: { username: 'r7_p13', email: 'r7_p13@example.com', password: 'password123' },
        });
        const token = reg.json.data.accessToken as string;
        userId = reg.json.data.user.id as string;
        const space1 = reg.json.data.defaultSpace.id as string;
        const space2 = (
          await apiJson(server.baseUrl, '/api/v1/spaces', {
            method: 'POST',
            token,
            body: { name: 'R7 P1-3 Space 2', maxMembers: 3 },
          })
        ).json.data.id as string;

        await apiJson(server.baseUrl, '/api/v1/billing/admin/grants', {
          method: 'POST',
          headers: { 'x-wisle-admin-token': adminToken },
          body: { userId, planId: 'max', durationDays: 30 }, // m_2c4g = 2x
        });

        const subSvc = server.ctx.services.subscription;
        const origSubSettle = subSvc.settleSandboxUsage.bind(subSvc);
        subSvc.settleSandboxUsage = ((inp) => {
          if (failSettle) throw new Error('settle_down');
          return origSubSettle(inp);
        }) as typeof subSvc.settleSandboxUsage;

        // Part A: Explicit stop on already-exited container uses inspectForConfirmedExit FinishedAt (+30s = 2 compute mins), NOT now (+5m = 10 compute mins)
        const t0 = fakeNow;
        expect(
          (await apiJson(server.baseUrl, `/api/v1/spaces/${space1}/runtime/start`, {
            method: 'POST',
            token,
          })).status,
        ).toBe(200);
        const c1 = docker.containers.get(getSandboxContainerName(space1))!;
        c1.running = false;
        c1.status = 'exited';
        c1.finishedAt = new Date(t0 + 30_000).toISOString();
        fakeNow += 300_000;
        expect(
          (await apiJson(server.baseUrl, `/api/v1/spaces/${space1}/runtime/stop`, {
            method: 'POST',
            token,
          })).status,
        ).toBe(200);
        expect(
          (await apiJson(server.baseUrl, '/api/v1/billing/subscription', { token })).json.data
            .usedComputeMinutes,
        ).toBe(2);

        // Part B: startUnlocked runs completePendingStopUnlocked FIRST, then blocks on newly set pendingExitFinalize (503), and launchIntoEntry top guard throws 503
        expect(
          (await apiJson(server.baseUrl, `/api/v1/spaces/${space2}/runtime/start`, {
            method: 'POST',
            token,
          })).status,
        ).toBe(200);
        const c2 = docker.containers.get(getSandboxContainerName(space2))!;
        delete c2.finishedAt;
        stopFail = true;
        fakeNow += 30_000;
        expect(
          (await apiJson(server.baseUrl, `/api/v1/spaces/${space2}/runtime/stop`, {
            method: 'POST',
            token,
          })).status,
        ).toBe(503);
        stopFail = false;

        // Now stop succeeds on Docker side, but billing fails -> completePendingStopUnlocked sets pendingExitFinalize = true, startUnlocked must return 503 (NOT fall through to launch!)
        failPersist = true;
        failSettle = true;
        const runBeforeBlockedStart = docker.commands.filter((c) => c[0] === 'run').length;
        const blockedStart = await apiJson(server.baseUrl, `/api/v1/spaces/${space2}/runtime/start`, {
          method: 'POST',
          token,
        });
        expect(blockedStart.status).toBe(503);
        expect(blockedStart.json.error.code).toBe('RUNTIME_UNAVAILABLE');
        expect(docker.commands.filter((c) => c[0] === 'run').length).toBe(runBeforeBlockedStart);

        const driver = server.ctx.services.runtime.getDockerDriver()!;
        const descBeforeDirect = driver.getLiveDescriptor(space2)!;
        expect(descBeforeDirect.state).toBe('running');
        expect(typeof descBeforeDirect.billingRunId).toBe('string');

        await expect(
          (
            driver as unknown as {
              launchIntoEntry: (
                entry: unknown,
                input: {
                  spaceId: string;
                  executionOwnerId: string;
                  actorUserId: string;
                  preferWakeExisting: boolean;
                },
              ) => Promise<unknown>;
            }
          ).launchIntoEntry(
            (driver as unknown as { entries: Map<string, unknown> }).entries.get(space2),
            {
              spaceId: space2,
              executionOwnerId: userId,
              actorUserId: userId,
              preferWakeExisting: false,
            },
          ),
        ).rejects.toMatchObject({ status: 503, code: 'RUNTIME_UNAVAILABLE' });
        expect(driver.getLiveDescriptor(space2)?.billingRunId).toBe(descBeforeDirect.billingRunId);

        // Part C: Advance fakeNow +5m while pendingExitFinalize=true, restore billing, closeAll() must converge without constructing a new +5m 'shutdown' slice!
        failPersist = false;
        failSettle = false;
        fakeNow += 300_000;
        serverClosed = true;
        await server.close();
      } finally {
        if (!serverClosed) {
          await server.close();
        }
      }

      const dbInspect = new Database(sqlitePath);
      try {
        const subRow = dbInspect
          .prepare('SELECT used_compute_minutes FROM subscriptions WHERE owner_user_id = ?')
          .get(userId) as { used_compute_minutes: number };
        // 2m (space1 FinishedAt 30s) + 2m (space2 first failed stop) = 4m (NO extra +10m shutdown slice during closeAll!)
        expect(subRow.used_compute_minutes).toBe(4);
      } finally {
        dbInspect.close();
      }
    } finally {
      rmSync(tmpDir, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
      await new Promise<void>((resolve) => fakeUpstream.close(() => resolve()));
    }
  });

  it('Round-7 P1-4: drains owner queue before beforeStartInLock (503 on drain failure, 402 on drained exhaustion) and before auto-restart timer', async () => {
    const adminToken = 'r7_p14_admin';
    const { executor, docker } = createFakeDockerExecutor();
    let fakeNow = 1_700_920_000_000;
    let failSettle = false;

    const fakeUpstream = createHttpServer((_req, res) => {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ ok: true }));
    });
    await new Promise<void>((resolve) => fakeUpstream.listen(0, '127.0.0.1', resolve));
    const upstreamPort = (fakeUpstream.address() as AddressInfo).port;

    try {
      await withTempCloudServer(
        {
          now: () => fakeNow,
          config: {
            serverMode: 'official',
            authMethods: ['password'],
            subscriptionEnforce: true,
            adminApiToken: adminToken,
            runnerIdleTimeoutMs: 0,
            runnerCrashBackoffMs: 25,
            runnerMaxCrashRestarts: 2,
            sandboxWatchIntervalMs: 0,
            sandboxBillingTickMs: 0,
          },
          dockerDriverOptions: {
            watchIntervalMs: 0,
            billingTickMs: 0,
            now: () => fakeNow,
            portAllocator: async () => upstreamPort,
            executor,
          },
        },
        async ({ server }) => {
          const reg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
            method: 'POST',
            body: { username: 'r7_p14', email: 'r7_p14@example.com', password: 'password123' },
          });
          const token = reg.json.data.accessToken as string;
          const userId = reg.json.data.user.id as string;
          const spaceA = reg.json.data.defaultSpace.id as string;
          const spaceB = (
            await apiJson(server.baseUrl, '/api/v1/spaces', {
              method: 'POST',
              token,
              body: { name: 'R7 P1-4 Space B', maxMembers: 3 },
            })
          ).json.data.id as string;

          await apiJson(server.baseUrl, '/api/v1/billing/admin/grants', {
            method: 'POST',
            headers: { 'x-wisle-admin-token': adminToken },
            body: { userId, planId: 'pro', durationDays: 30 },
          });
          const periodStartMs = fakeNow;
          fakeNow += 120_000;

          const subSvc = server.ctx.services.subscription;
          const origSettle = subSvc.settleSandboxUsage.bind(subSvc);
          subSvc.settleSandboxUsage = ((inp) => {
            if (failSettle) throw new Error('owner_wal_drain_fail');
            return origSettle(inp);
          }) as typeof subSvc.settleSandboxUsage;

          // (a) Unsettled pending WAL slice from spaceA with failing settle blocks launching spaceB with 503
          subSvc.enqueuePendingSettlement({
            idempotencyKey: 'sbx:run_p14_a:1',
            spaceId: spaceA,
            runnerId: 'sbx_a',
            executionOwnerId: userId,
            actorUserId: userId,
            machineSize: 's_1c2g',
            startedAtMs: periodStartMs,
            endedAtMs: periodStartMs + 120_000,
            durationSeconds: 120,
            reason: 'stop',
            billingRunId: 'run_p14_a',
            sliceSeq: 1,
            entitlementPeriodStartMs: periodStartMs,
          });

          failSettle = true;
          const blockedByWal = await apiJson(server.baseUrl, `/api/v1/spaces/${spaceB}/runtime/start`, {
            method: 'POST',
            token,
          });
          expect(blockedByWal.status).toBe(503);
          expect(blockedByWal.json.error.code).toBe('RUNTIME_UNAVAILABLE');
          expect(docker.commands.filter((c) => c[0] === 'run')).toHaveLength(0);

          // (b) When used_compute_minutes = 17999 and WAL has 2m slice, drain pushes used past 18000 (overage 1m -> 1c needed) BEFORE beforeStartInLock checks quota -> 402 QUOTA_EXCEEDED!
          if (server.ctx.dbHandle.dialect !== 'sqlite') throw new Error('Expected sqlite');
          server.ctx.dbHandle.rawSqlite
            .prepare('UPDATE subscriptions SET used_compute_minutes = 17999 WHERE owner_user_id = ?')
            .run(userId);
          failSettle = false;
          const blockedAfterDrain = await apiJson(server.baseUrl, `/api/v1/spaces/${spaceB}/runtime/start`, {
            method: 'POST',
            token,
          });
          expect(blockedAfterDrain.status).toBe(402);
          expect(blockedAfterDrain.json.error.code).toBe('QUOTA_EXCEEDED');
          expect(docker.commands.filter((c) => c[0] === 'run')).toHaveLength(0);

          // (c) Auto-restart branch also drains owner queue first; if !allSettled, stays fail-closed sleeping without restarting
          server.ctx.dbHandle.rawSqlite
            .prepare(
              'UPDATE subscriptions SET used_compute_minutes = 0, overage_minutes_in_period = 0, overage_billed_cents_in_period = 0 WHERE owner_user_id = ?',
            )
            .run(userId);
          expect(
            (await apiJson(server.baseUrl, `/api/v1/spaces/${spaceA}/runtime/start`, {
              method: 'POST',
              token,
            })).status,
          ).toBe(200);
          const driver = server.ctx.services.runtime.getDockerDriver()!;
          const cA = docker.containers.get(getSandboxContainerName(spaceA))!;
          cA.running = false;
          cA.status = 'exited';
          cA.exitCode = 137;
          cA.finishedAt = new Date(fakeNow + 10_000).toISOString();
          fakeNow += 20_000;
          await driver.watchSandboxes(); // settles crash slice cleanly & schedules 25ms restartTimer

          const runsBeforeTimer = docker.commands.filter((c) => c[0] === 'run').length;
          // Inject failing WAL slice right before 25ms auto-restart timer executes
          subSvc.enqueuePendingSettlement({
            idempotencyKey: 'sbx:run_p14_block_restart:1',
            spaceId: spaceB,
            runnerId: 'sbx_b',
            executionOwnerId: userId,
            actorUserId: userId,
            machineSize: 's_1c2g',
            startedAtMs: fakeNow - 60_000,
            endedAtMs: fakeNow,
            durationSeconds: 60,
            reason: 'stop',
            billingRunId: 'run_p14_block_restart',
            sliceSeq: 1,
            entitlementPeriodStartMs: fakeNow - 60_000,
          });
          failSettle = true;
          await new Promise((r) => setTimeout(r, 80));
          expect(docker.commands.filter((c) => c[0] === 'run').length).toBe(runsBeforeTimer);
          expect(driver.getLiveDescriptor(spaceA)?.state).toBe('sleeping');
        },
      );
    } finally {
      await new Promise<void>((resolve) => fakeUpstream.close(() => resolve()));
    }
  });

  it('Round-7 P2-1: distinguishes missing vs malformed/non-boolean Running and non-string/whitespace Status in parseDockerInspectPayload', async () => {
    const adminToken = 'r7_p21_admin';
    const { executor } = createFakeDockerExecutor();
    let fakeNow = 1_700_930_000_000;
    let rawInspectOverride: string | null = null;

    const fakeUpstream = createHttpServer((_req, res) => {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ ok: true }));
    });
    await new Promise<void>((resolve) => fakeUpstream.listen(0, '127.0.0.1', resolve));
    const upstreamPort = (fakeUpstream.address() as AddressInfo).port;

    const customExecutor: DockerCommandExecutor = async (bin, args, opts) => {
      if (args[0] === 'inspect' && rawInspectOverride !== null) {
        return { stdout: rawInspectOverride, stderr: '', exitCode: 0 };
      }
      return executor(bin, args, opts);
    };

    try {
      await withTempCloudServer(
        {
          now: () => fakeNow,
          config: {
            serverMode: 'official',
            authMethods: ['password'],
            subscriptionEnforce: true,
            adminApiToken: adminToken,
            runnerIdleTimeoutMs: 0,
            runnerMaxCrashRestarts: 0,
            sandboxWatchIntervalMs: 0,
            sandboxBillingTickMs: 0,
          },
          dockerDriverOptions: {
            watchIntervalMs: 0,
            billingTickMs: 0,
            now: () => fakeNow,
            portAllocator: async () => upstreamPort,
            executor: customExecutor,
          },
        },
        async ({ server }) => {
          const reg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
            method: 'POST',
            body: { username: 'r7_p21', email: 'r7_p21@example.com', password: 'password123' },
          });
          const token = reg.json.data.accessToken as string;
          const userId = reg.json.data.user.id as string;
          const spaceId = reg.json.data.defaultSpace.id as string;

          await apiJson(server.baseUrl, '/api/v1/billing/admin/grants', {
            method: 'POST',
            headers: { 'x-wisle-admin-token': adminToken },
            body: { userId, planId: 'pro', durationDays: 30 },
          });
          expect(
            (await apiJson(server.baseUrl, `/api/v1/spaces/${spaceId}/runtime/start`, {
              method: 'POST',
              token,
            })).status,
          ).toBe(200);

          const driver = server.ctx.services.runtime.getDockerDriver()!;

          // Non-boolean Running ("false"), whitespace Status ("   "), non-string Status (123), and empty State ({}) -> all unknown (keep running!)
          for (const badPayload of [
            JSON.stringify([{ State: { Running: 'false', Status: 'exited' } }]),
            JSON.stringify([{ State: { Running: true, Status: '   ' } }]),
            JSON.stringify([{ State: { Running: false, Status: 123 } }]),
            JSON.stringify([{ State: {} }]),
          ]) {
            rawInspectOverride = badPayload;
            await driver.watchSandboxes();
            expect(driver.getLiveDescriptor(spaceId)?.state).toBe('running');
            expect(driver.getLiveDescriptor(spaceId)?.upstreamBaseUrl).toBeDefined();
          }

          // Omitted Running with valid Status: "paused" -> valid running state
          rawInspectOverride = JSON.stringify([{ State: { Status: 'paused' } }]);
          await driver.watchSandboxes();
          expect(driver.getLiveDescriptor(spaceId)?.state).toBe('running');

          // Omitted Status with valid Running: false -> valid stopped state -> unexpected exit -> error (runnerMaxCrashRestarts: 0)
          rawInspectOverride = JSON.stringify([
            {
              State: {
                Running: false,
                FinishedAt: new Date(fakeNow + 10_000).toISOString(),
              },
            },
          ]);
          fakeNow += 20_000;
          await driver.watchSandboxes();
          expect(driver.getLiveDescriptor(spaceId)?.state).toBe('error');
        },
      );
    } finally {
      await new Promise<void>((resolve) => fakeUpstream.close(() => resolve()));
    }
  });

  it('Round-7 P2-2: preserves physical CAS blobs on deleteBundle tx rollback and removes them only after commit via cleanupUnreferencedBlobs', async () => {
    const adminToken = 'r7_p22_admin';
    const tmpBundleRoot = mkdtempSync(join(tmpdir(), 'wisle-r7-p22-'));
    try {
      await withTempCloudServer(
        {
          config: {
            serverMode: 'official',
            authMethods: ['password'],
            subscriptionEnforce: true,
            adminApiToken: adminToken,
            bundleStorageRoot: tmpBundleRoot,
          },
        },
        async ({ server }) => {
          const reg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
            method: 'POST',
            body: { username: 'r7_p22', email: 'r7_p22@example.com', password: 'password123' },
          });
          const token = reg.json.data.accessToken as string;
          const userId = reg.json.data.user.id as string;
          const spaceId = reg.json.data.defaultSpace.id as string;

          await apiJson(server.baseUrl, '/api/v1/billing/admin/grants', {
            method: 'POST',
            headers: { 'x-wisle-admin-token': adminToken },
            body: { userId, planId: 'pro', durationDays: 30 },
          });

          const blobBuf = Buffer.from('r7-p22-precious-blob');
          const blobSha = createHash('sha256').update(blobBuf).digest('hex');
          const b1 = makeSignedTestBundle(spaceId, 'ses_r7_p22');
          b1.manifest.attachments = [
            {
              attachmentId: 'att_r7_1',
              sha256: blobSha,
              kind: 'image',
              mediaType: 'image/png',
              bytes: blobBuf.byteLength,
              storageMode: 'bundled',
            },
          ];
          const imp = server.ctx.services.bundle.importSession(userId, spaceId, {
            ...b1,
            bundleSha256: computeBundleSha256(b1.manifest),
            blobs: { [blobSha]: blobBuf.toString('base64') },
          });
          const blobPath = join(
            tmpBundleRoot,
            'spaces',
            spaceId,
            'attachments',
            'blobs',
            blobSha.slice(0, 2),
            blobSha,
          );
          expect(existsSync(blobPath)).toBe(true);

          // Fail deleteBundle's immediate tx right before commit -> DB rolls back AND physical CAS blob MUST NOT have been unlinked!
          if (server.ctx.dbHandle.dialect !== 'sqlite') throw new Error('Expected sqlite');
          const dbObj = server.ctx.dbHandle.db as unknown as {
            transaction: (
              fn: (tx: unknown) => unknown,
              config?: { behavior?: string },
            ) => unknown;
          };
          const origDbTx = dbObj.transaction.bind(dbObj);
          let failDeleteCommit = true;
          const observed: Array<{ behavior?: string; blobExistsAtTxEnd: boolean }> = [];
          dbObj.transaction = (fn, cfg) =>
            origDbTx((tx) => {
              const res = fn(tx);
              observed.push({ behavior: cfg?.behavior, blobExistsAtTxEnd: existsSync(blobPath) });
              if (failDeleteCommit) {
                failDeleteCommit = false;
                throw new Error('simulated_delete_rollback');
              }
              return res;
            }, cfg);

          expect(() =>
            server.ctx.services.bundle.deleteBundle(userId, spaceId, imp.bundleId),
          ).toThrow(/simulated_delete_rollback/);
          // Physical file MUST still exist during & after rolled-back deleteBundle transaction!
          expect(observed).toEqual([{ behavior: 'immediate', blobExistsAtTxEnd: true }]);
          expect(existsSync(blobPath)).toBe(true);

          // Now allow commit -> first tx leaves blob intact on disk, post-commit cleanupUnreferencedBlobs deletes inside second immediate tx!
          observed.length = 0;
          const delOk = await apiJson(
            server.baseUrl,
            `/api/v1/spaces/${spaceId}/bundles/${imp.bundleId}`,
            { method: 'DELETE', token },
          );
          expect(delOk.status).toBe(200);
          expect(observed).toEqual([
            { behavior: 'immediate', blobExistsAtTxEnd: true },
            { behavior: 'immediate', blobExistsAtTxEnd: false },
          ]);
          expect(existsSync(blobPath)).toBe(false);

          dbObj.transaction = origDbTx;
        },
      );
    } finally {
      rmSync(tmpBundleRoot, { recursive: true, force: true });
    }
  });

  it('Round-7 P2-3: rejects explicit empty redirect_uri and redirectUri on external OAuth and /auth/github/start with 400 AUTH_PKCE_INVALID', async () => {
    const mockFetch: typeof fetch = async () => new Response('{}', { status: 200 });
    await withTempCloudServer(
      {
        externalOAuthFetch: mockFetch,
        config: {
          serverMode: 'official',
          authMethods: ['password', 'pkce', 'github'],
          githubClientId: 'gh_r7_client',
          githubClientSecret: 'gh_r7_secret',
          subscriptionEnforce: true,
        },
      },
      async ({ server }) => {
        // Explicit empty redirect_uri triggers strict PKCE validation -> 400 AUTH_PKCE_INVALID
        const extEmpty = await apiJson(
          server.baseUrl,
          '/api/v1/auth/external/github/start?redirect_uri=',
        );
        expect(extEmpty.status).toBe(400);
        expect(extEmpty.json.error.code).toBe('AUTH_PKCE_INVALID');

        // Explicit empty redirectUri on /auth/github/start must NOT fall back to wisle://auth/callback -> 400 AUTH_PKCE_INVALID
        const ghEmpty = await apiJson(
          server.baseUrl,
          '/api/v1/auth/github/start?redirectUri=',
        );
        expect(ghEmpty.status).toBe(400);
        expect(ghEmpty.json.error.code).toBe('AUTH_PKCE_INVALID');

        const ghDelimiter = await apiJson(
          server.baseUrl,
          `/api/v1/auth/github/start?redirectUri=${encodeURIComponent('http://127.0.0.1:4123/auth/callback?')}`,
        );
        expect(ghDelimiter.status).toBe(400);
        expect(ghDelimiter.json.error.code).toBe('AUTH_PKCE_INVALID');

        // Omitting redirectUri cleanly defaults to wisle://auth/callback
        const ghDefault = await apiJson(server.baseUrl, '/api/v1/auth/github/start?state=s1');
        expect(ghDefault.status).toBe(200);
        expect(ghDefault.json.data.authorizeUrl).toContain(
          encodeURIComponent('wisle://auth/callback'),
        );
      },
    );
  });

  it('Round-7 P2-4: closeAll waits for all Promise.allSettled tasks/drivers, clears entries, aggregates failures, and always runs dbHandle.close', async () => {
    const adminToken = 'r7_p24_admin';
    const { executor } = createFakeDockerExecutor();
    let fakeNow = 1_700_940_000_000;
    const fakeUpstream = createHttpServer((_req, res) => {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ ok: true }));
    });
    await new Promise<void>((resolve) => fakeUpstream.listen(0, '127.0.0.1', resolve));
    const upstreamPort = (fakeUpstream.address() as AddressInfo).port;

    try {
      await withTempCloudServer(
        {
          now: () => fakeNow,
          config: {
            serverMode: 'official',
            authMethods: ['password'],
            subscriptionEnforce: true,
            adminApiToken: adminToken,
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
          },
        },
        async ({ server }) => {
          const reg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
            method: 'POST',
            body: { username: 'r7_p24', email: 'r7_p24@example.com', password: 'password123' },
          });
          const token = reg.json.data.accessToken as string;
          const userId = reg.json.data.user.id as string;
          const space1 = reg.json.data.defaultSpace.id as string;
          const space2 = (
            await apiJson(server.baseUrl, '/api/v1/spaces', {
              method: 'POST',
              token,
              body: { name: 'R7 P2-4 Space 2', maxMembers: 3 },
            })
          ).json.data.id as string;

          await apiJson(server.baseUrl, '/api/v1/billing/admin/grants', {
            method: 'POST',
            headers: { 'x-wisle-admin-token': adminToken },
            body: { userId, planId: 'max', durationDays: 30 },
          });

          expect(
            (await apiJson(server.baseUrl, `/api/v1/spaces/${space1}/runtime/start`, {
              method: 'POST',
              token,
            })).status,
          ).toBe(200);
          expect(
            (await apiJson(server.baseUrl, `/api/v1/spaces/${space2}/runtime/start`, {
              method: 'POST',
              token,
            })).status,
          ).toBe(200);

          const driver = server.ctx.services.runtime.getDockerDriver()!;
          const runtimeInternal = server.ctx.services.runtime as unknown as {
            drivers: {
              self_hosted_process: { closeAll?: () => Promise<void> };
              cloud_sandbox: { closeAll?: () => Promise<void> };
            };
          };

          // Reject inside both stop tasks via drainOwnerQueueUnlocked while delaying self_hosted_process.closeAll -> Promise.allSettled must await all tasks/drivers, clear entries, throw AggregateError, and withTempCloudServer cleanup still closes DB!
          const driverInternal = driver as unknown as {
            drainOwnerQueueUnlocked: () => Promise<unknown>;
            entries: Map<string, unknown>;
          };
          driverInternal.drainOwnerQueueUnlocked = async () => {
            throw new Error('closeAll_stop_task_boom');
          };

          let selfHostedDone = false;
          const origSelfHostedClose = runtimeInternal.drivers.self_hosted_process.closeAll?.bind(
            runtimeInternal.drivers.self_hosted_process,
          );
          runtimeInternal.drivers.self_hosted_process.closeAll = async () => {
            await new Promise((r) => setTimeout(r, 30));
            selfHostedDone = true;
            await origSelfHostedClose?.();
          };

          let caughtCloseErr: unknown;
          try {
            await server.ctx.services.runtime.closeAll();
          } catch (err) {
            caughtCloseErr = err;
          }
          expect(selfHostedDone).toBe(true);
          expect(driverInternal.entries.size).toBe(0);
          expect(caughtCloseErr).toBeInstanceOf(AggregateError);
          expect((caughtCloseErr as AggregateError).errors).toHaveLength(2);
        },
      );
    } finally {
      await new Promise<void>((resolve) => fakeUpstream.close(() => resolve()));
    }
  });
});
