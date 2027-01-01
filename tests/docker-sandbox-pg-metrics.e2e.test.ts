import { execFile } from 'node:child_process';
import { existsSync } from 'node:fs';
import { createServer as createHttpServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import { promisify } from 'node:util';
import { eq } from 'drizzle-orm';
import { describe, expect, it } from 'vitest';
import WebSocket from 'ws';
import { executePgMigrateCli } from '../scripts/db-migrate-pg.js';
import { createWisleCloudApp, createWisleCloudAppAsync } from '../src/app.js';
import { createConfig } from '../src/config.js';
import {
  createDatabaseFromConfig,
  initializeDatabaseFromConfig,
  pgSchema,
  PG_CORE_DDL_STATEMENTS,
  PG_CORE_MIGRATIONS,
  runPgMigrations,
  type PgPoolClientLike,
  type PgPoolLike,
  type PgQueryResult,
} from '../src/db/index.js';
import {
  buildDockerRunSpec,
  DockerSandboxDriver,
  type DockerCommandExecutor,
} from '../src/modules/runtime/docker-sandbox-driver.js';
import {
  apiJson,
  waitForWsClose,
  waitForWsOpen,
  withTempCloudServer,
} from './helpers.js';

const execFileAsync = promisify(execFile);

interface MockPgState {
  tables: Map<string, Array<Record<string, unknown>>>;
  indexes: Set<string>;
  executedDdl: string[];
  queryLog: string[];
  failSelect1: boolean;
  closed: boolean;
}

function createMockPgPool(): { pool: PgPoolLike; state: MockPgState } {
  const state: MockPgState = {
    tables: new Map(),
    indexes: new Set(),
    executedDdl: [],
    queryLog: [],
    failSelect1: false,
    closed: false,
  };

  let txSnapshot: {
    tables: Map<string, Array<Record<string, unknown>>>;
    indexes: Set<string>;
  } | null = null;

  const execQuery = async <R = Record<string, unknown>>(
    sqlOrConfig: string | { text: string; rowMode?: string },
    params: unknown[] = [],
  ): Promise<PgQueryResult<R>> => {
    if (state.closed) {
      throw new Error('PostgreSQL pool has already ended');
    }
    const rawSql = typeof sqlOrConfig === 'string' ? sqlOrConfig : sqlOrConfig.text;
    const rowMode = typeof sqlOrConfig === 'object' ? sqlOrConfig.rowMode : undefined;
    const sql = rawSql.trim();
    state.queryLog.push(sql);

    if (sql === 'BEGIN') {
      txSnapshot = {
        tables: new Map(
          Array.from(state.tables.entries()).map(([k, rows]) => [k, rows.map((r) => ({ ...r }))]),
        ),
        indexes: new Set(state.indexes),
      };
      return { rows: [] };
    }
    if (sql === 'COMMIT') {
      txSnapshot = null;
      return { rows: [] };
    }
    if (sql === 'ROLLBACK') {
      if (txSnapshot) {
        state.tables = txSnapshot.tables;
        state.indexes = txSnapshot.indexes;
        txSnapshot = null;
      }
      return { rows: [] };
    }

    if (/^SELECT\s+1(?:\s+AS\s+ok)?$/i.test(sql)) {
      if (state.failSelect1) {
        throw new Error('ECONNREFUSED 127.0.0.1:5432');
      }
      return { rows: [{ ok: 1 } as unknown as R], rowCount: 1 };
    }

    const createTableMatch = /^CREATE\s+TABLE\s+IF\s+NOT\s+EXISTS\s+([a-z0-9_]+)/i.exec(sql);
    if (createTableMatch) {
      const tableName = createTableMatch[1]!;
      if (!state.tables.has(tableName)) {
        state.tables.set(tableName, []);
      }
      state.executedDdl.push(sql);
      return { rows: [] };
    }

    const createIdxMatch = /^CREATE\s+(?:UNIQUE\s+)?INDEX\s+IF\s+NOT\s+EXISTS\s+([a-z0-9_]+)/i.exec(
      sql,
    );
    if (createIdxMatch) {
      state.indexes.add(createIdxMatch[1]!);
      state.executedDdl.push(sql);
      return { rows: [] };
    }
    if (/^CREATE\s+(?:OR\s+REPLACE\s+)?FUNCTION\s+/i.test(sql) || /^(?:DROP|CREATE)\s+TRIGGER\s+/i.test(sql)) {
      state.executedDdl.push(sql);
      return { rows: [] };
    }

    if (/^ALTER\s+TABLE\s+/i.test(sql)) {
      state.executedDdl.push(sql);
      return { rows: [], rowCount: 0 };
    }

    if (sql.startsWith('SELECT id, checksum FROM wisle_schema_migrations')) {
      const rows = (state.tables.get('wisle_schema_migrations') ?? []).map((r) => ({
        id: r.id,
        checksum: r.checksum,
      }));
      return { rows: rows as R[], rowCount: rows.length };
    }

    if (sql.startsWith('INSERT INTO wisle_schema_migrations')) {
      const rows = state.tables.get('wisle_schema_migrations') ?? [];
      const [id, name, checksum, appliedAtMs] = params;
      if (!rows.some((r) => r.id === id)) {
        rows.push({ id, name, checksum, applied_at_ms: appliedAtMs });
      }
      state.tables.set('wisle_schema_migrations', rows);
      return { rows: [], rowCount: 1 };
    }

    const insertUsersMatch = /^insert\s+into\s+"users"\s+\(([^)]+)\)\s+values\s+\(([^)]+)\)/i.exec(
      sql,
    );
    if (insertUsersMatch) {
      const cols = insertUsersMatch[1]!.split(',').map((c) => c.trim().replace(/^"|"$/g, ''));
      const table = state.tables.get('users');
      if (!table) throw new Error('relation "users" does not exist');
      const row: Record<string, unknown> = {};
      cols.forEach((col, idx) => {
        row[col] = params[idx] ?? null;
      });
      table.push(row);
      return { rows: [], rowCount: 1 };
    }

    const selectUsersMatch = /^select\s+(.+?)\s+from\s+"users"(?:\s+where\s+"users"\."id"\s*=\s*\$1)?/i.exec(
      sql,
    );
    if (selectUsersMatch) {
      const table = state.tables.get('users');
      if (!table) throw new Error('relation "users" does not exist');
      const cols = selectUsersMatch[1]!
        .split(',')
        .map((c) => c.trim().replace(/^"|"$/g, ''));
      const filtered = params.length > 0 ? table.filter((r) => r.id === params[0]) : table;
      if (rowMode === 'array') {
        const arrayRows = filtered.map((row) => cols.map((c) => row[c] ?? null));
        return { rows: arrayRows as unknown as R[], rowCount: arrayRows.length };
      }
      return { rows: filtered as unknown as R[], rowCount: filtered.length };
    }

    throw new Error(`Unhandled mock PG SQL: ${sql}`);
  };

  const pool: PgPoolLike = {
    query: execQuery,
    async connect(): Promise<PgPoolClientLike> {
      return {
        query: execQuery,
        release() {},
      };
    },
    async end() {
      state.closed = true;
    },
  };

  return { pool, state };
}

interface FakeDockerState {
  commands: string[][];
  containers: Map<
    string,
    {
      id: string;
      running: boolean;
      status: string;
      exitCode: number;
      hostIp: string;
      hostPort: number;
      volumeName: string;
      args: string[];
    }
  >;
  volumes: Set<string>;
  failNextStartCount: number;
  forceHostIp?: string;
}

function createFakeDockerExecutor(initialState: Partial<FakeDockerState> = {}): {
  executor: DockerCommandExecutor;
  docker: FakeDockerState;
} {
  const docker: FakeDockerState = {
    commands: [],
    containers: new Map(),
    volumes: new Set(),
    failNextStartCount: 0,
    ...initialState,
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

      const id = `cid_${containerName}`;
      docker.containers.set(containerName, {
        id,
        running: true,
        status: 'running',
        exitCode: 0,
        hostIp: docker.forceHostIp ?? hostIp ?? '127.0.0.1',
        hostPort: Number(hostPortStr),
        volumeName,
        args: [...args],
      });
      return { stdout: `${id}\n`, stderr: '', exitCode: 0 };
    }

    if (sub === 'start') {
      const containerName = args[1] ?? '';
      if (docker.failNextStartCount > 0) {
        docker.failNextStartCount -= 1;
        return { stdout: '', stderr: `Error starting ${containerName}`, exitCode: 1 };
      }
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

    if (sub === 'rm') {
      const containerName = args[args.length - 1] ?? '';
      docker.containers.delete(containerName);
      return { stdout: `${containerName}\n`, stderr: '', exitCode: 0 };
    }

    return { stdout: '', stderr: `Unsupported subcommand: ${sub}`, exitCode: 1 };
  };

  return { executor, docker };
}

describe('Wisle-Cloud Docker Sandbox, PostgreSQL Dual-Engine & Observability E2E', () => {
  it('constructs hardened Docker CLI commands, gates readiness on /healthz, preserves volumes on sleep/wake, and self-heals crashes', async () => {
    const config = createConfig({
      serverMode: 'official',
      jwtSecret: 'jwt-super-secret-must-never-leak-to-sandbox-container',
      credentialsMasterKey: Buffer.alloc(32, 0x55),
      sandboxMemoryLimit: '1536m',
      sandboxCpuLimit: '1.5',
      sandboxPidsLimit: 128,
      sandboxUser: '10001:10001',
      runnerIdleTimeoutMs: 250,
      runnerCrashBackoffMs: 20,
      runnerMaxCrashRestarts: 2,
      sandboxHealthTimeoutMs: 1500,
      sandboxHealthIntervalMs: 15,
      sandboxWatchIntervalMs: 0,
    });

    // Pure CLI spec validation
    const spec = buildDockerRunSpec(config, {
      spaceId: 'spc_alpha_1',
      runnerId: 'sbx_01',
      executionOwnerId: 'usr_owner',
      actorUserId: 'usr_actor',
      hostPort: 49201,
    });
    expect(spec.args).toContain('--cap-drop=ALL');
    expect(spec.args).toContain('--security-opt=no-new-privileges:true');
    expect(spec.args).toContain('--memory=1536m');
    expect(spec.args).toContain('--cpus=1.5');
    expect(spec.args).toContain('--pids-limit=128');
    expect(spec.args).toContain('--user');
    expect(spec.args).toContain('10001:10001');
    expect(spec.args).toContain('127.0.0.1:49201:8788');
    expect(spec.args).toContain('wisle_space_spc_alpha_1:/home/wisle/.dsh');
    expect(spec.args).toContain('--add-host=host.docker.internal:host-gateway');
    expect(spec.args).toContain('DSH_CLOUD_ISOLATED_HOME=1');
    expect(spec.args).toContain('WISLE_RUNNER_ISOLATED=1');
    expect(spec.args).toContain('WISLE_SPACE_ID=spc_alpha_1');
    expect(spec.args).toContain(`WISLE_CLOUD_CONTROL_URL=${config.sandboxControlUrl}`);
    expect(spec.args).toContain(`DSH_DESKTOP_INSTALL_URL=${config.sandboxControlUrl}/api/v1/runner`);
    expect(spec.args.join(' ')).not.toContain('WISLE_CLOUD_CONTROL_TOKEN');
    expect(spec.args.join(' ')).not.toContain('DSH_DESKTOP_INSTALL_TOKEN');
    expect(spec.args.join(' ')).not.toContain(config.jwtSecret);
    expect(spec.args.join(' ')).not.toContain(config.credentialsMasterKey.toString('hex'));

    // Reject path-traversal spaceId
    expect(() =>
      buildDockerRunSpec(config, {
        spaceId: '../escape',
        runnerId: 'sbx_bad',
        executionOwnerId: 'u1',
        actorUserId: 'u1',
        hostPort: 49202,
      }),
    ).toThrow(/Invalid spaceId/);

    // Lifecycle with health probe retries (false x2, then true) + idle sleep + wake reuse
    let healthChecks = 0;
    let nextPort = 49300;
    const { executor, docker } = createFakeDockerExecutor();
    const driver = new DockerSandboxDriver(config, {
      executor,
      watchIntervalMs: 0,
      portAllocator: async () => {
        nextPort += 1;
        return nextPort;
      },
      healthProbe: async () => {
        healthChecks += 1;
        return healthChecks >= 3;
      },
    });

    try {
      const started = await driver.start({
        spaceId: 'spc_alpha_1',
        executionOwnerId: 'usr_owner',
        actorUserId: 'usr_actor',
      });
      expect(started.state).toBe('running');
      expect(started.volumeId).toBe('wisle_space_spc_alpha_1');
      expect(started.upstreamBaseUrl).toBe('http://127.0.0.1:49301');
      expect(healthChecks).toBe(3);
      expect(docker.volumes.has('wisle_space_spc_alpha_1')).toBe(true);

      // Active stream prevents idle eviction
      const release = driver.acquireStream('spc_alpha_1');
      expect(await driver.sweepIdleSandboxes(Date.now() + 10_000)).toBe(0);
      release();

      // Idle sweep puts sandbox into sleeping without removing volume or container
      expect(await driver.sweepIdleSandboxes(Date.now() + 10_000)).toBe(1);
      expect(driver.getLiveDescriptor('spc_alpha_1')?.state).toBe('sleeping');
      expect(docker.volumes.has('wisle_space_spc_alpha_1')).toBe(true);
      expect(docker.containers.has('wisle-sbx-spc_alpha_1')).toBe(true);

      // Wake reuses existing container via `docker start` + same persistent volume
      const cmdCountBeforeWake = docker.commands.length;
      const woken = await driver.wake('spc_alpha_1', 'usr_member');
      expect(woken.state).toBe('running');
      expect(woken.port).toBe(49301);
      expect(docker.commands.slice(cmdCountBeforeWake).some((c) => c[0] === 'start')).toBe(true);

      // Unexpected container exit triggers bounded self-healing restart
      const c1 = docker.containers.get('wisle-sbx-spc_alpha_1')!;
      c1.running = false;
      c1.status = 'exited';
      c1.exitCode = 137;
      await driver.watchSandboxes();
      expect(driver.getLiveDescriptor('spc_alpha_1')?.state).toBe('starting');

      await new Promise((r) => setTimeout(r, 80));
      const healed = driver.getLiveDescriptor('spc_alpha_1')!;
      expect(healed.state).toBe('running');
      expect(healed.restartCount).toBe(1);

      // Exceeding maxCrashRestarts (2) moves permanently to error
      const c2 = docker.containers.get('wisle-sbx-spc_alpha_1')!;
      c2.running = false;
      c2.status = 'exited';
      await driver.watchSandboxes();
      await new Promise((r) => setTimeout(r, 70));
      const c3 = docker.containers.get('wisle-sbx-spc_alpha_1')!;
      c3.running = false;
      c3.status = 'exited';
      await driver.watchSandboxes();
      expect(driver.getLiveDescriptor('spc_alpha_1')?.state).toBe('error');
    } finally {
      await driver.closeAll();
    }

    // Fail-closed when container exposes non-loopback 0.0.0.0
    const badBinding = createFakeDockerExecutor({ forceHostIp: '0.0.0.0' });
    const badDriver = new DockerSandboxDriver(config, {
      executor: badBinding.executor,
      watchIntervalMs: 0,
      portAllocator: async () => 49401,
      healthProbe: async () => true,
    });
    try {
      await expect(
        badDriver.start({
          spaceId: 'spc_bad_net',
          executionOwnerId: 'u1',
          actorUserId: 'u1',
        }),
      ).rejects.toThrow(/non-loopback HostIp 0\.0\.0\.0/);
    } finally {
      await badDriver.closeAll();
    }
  });

  it('preserves an adopted sandbox until sleep, then switches images on the same volume', async () => {
    const { executor, docker } = createFakeDockerExecutor();
    let port = 49480;
    const driverFor = (sandboxImage: string) => new DockerSandboxDriver(
      createConfig({ sandboxImage, sandboxWatchIntervalMs: 0 }),
      { executor, watchIntervalMs: 0, portAllocator: async () => ++port, healthProbe: async () => true },
    );
    const oldDriver = driverFor('wisle:old');
    const next = driverFor('wisle:next');
    const spaceId = 'spc_upgrade';
    try {
      const prior = await oldDriver.start({ spaceId, executionOwnerId: 'usr_owner', actorUserId: 'usr_owner' });
      const start = docker.commands.length;
      expect(await next.reconcilePersistedContainer(prior, () => {})).toBe('running');
      expect(docker.commands.slice(start).some(([op]) => ['stop', 'rm', 'run'].includes(op!))).toBe(false);
      await next.stop(spaceId);
      const beforeWake = docker.commands.length;
      const resumed = await next.wake(spaceId, 'usr_owner');
      const commands = docker.commands.slice(beforeWake);
      expect(commands.some(([op]) => op === 'start')).toBe(false);
      expect(commands.find(([op]) => op === 'run')?.at(-1)).toBe('wisle:next');
      expect(resumed.containerImage).toBe('wisle:next');
      expect(resumed.volumeId).toBe(prior.volumeId);
      expect(docker.volumes.size).toBe(1);
    } finally {
      await next.closeAll();
      await oldDriver.closeAll();
    }
  });

  it('supports Docker HTTP Engine API mode and validates Dockerfile.sandbox & build-sandbox-image.mjs --dry-run', async () => {
    const engineRequests: Array<{ method: string; path: string; body: any }> = [];
    let engineRunning = false;
    const engineServer = createHttpServer((req, res) => {
      const url = new URL(req.url || '/', 'http://127.0.0.1');
      const chunks: Buffer[] = [];
      req.on('data', (c: Buffer) => chunks.push(c));
      req.on('end', () => {
        const raw = Buffer.concat(chunks).toString('utf8');
        const body = raw ? JSON.parse(raw) : undefined;
        engineRequests.push({ method: req.method || 'GET', path: url.pathname + url.search, body });

        if (req.method === 'POST' && url.pathname === '/containers/create') {
          engineRunning = false;
          res.writeHead(201, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ Id: 'cid_engine_001' }));
          return;
        }
        if (req.method === 'POST' && url.pathname.endsWith('/start')) {
          engineRunning = true;
          res.writeHead(204);
          res.end();
          return;
        }
        if (req.method === 'POST' && url.pathname.endsWith('/stop')) {
          engineRunning = false;
          res.writeHead(204);
          res.end();
          return;
        }
        if (req.method === 'GET' && url.pathname.endsWith('/json')) {
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(
            JSON.stringify({
              Id: 'cid_engine_001',
              State: {
                Running: engineRunning,
                Status: engineRunning ? 'running' : 'exited',
                ExitCode: 0,
              },
              NetworkSettings: {
                Ports: { '8788/tcp': [{ HostIp: '127.0.0.1', HostPort: '49501' }] },
              },
            }),
          );
          return;
        }
        if (req.method === 'DELETE') {
          res.writeHead(404);
          res.end();
          return;
        }
        res.writeHead(404);
        res.end();
      });
    });

    await new Promise<void>((resolve) => engineServer.listen(0, '127.0.0.1', resolve));
    const addr = engineServer.address() as AddressInfo;
    const engineUrl = `http://127.0.0.1:${addr.port}`;

    const config = createConfig({
      dockerEngineUrl: engineUrl,
      runnerIdleTimeoutMs: 0,
      sandboxWatchIntervalMs: 0,
      sandboxHealthTimeoutMs: 1000,
    });
    const driver = new DockerSandboxDriver(config, {
      watchIntervalMs: 0,
      portAllocator: async () => 49501,
      healthProbe: async () => true,
    });

    try {
      const started = await driver.start({
        spaceId: 'spc_engine_1',
        executionOwnerId: 'usr_1',
        actorUserId: 'usr_1',
      });
      expect(started.state).toBe('running');
      expect(started.containerId).toBe('cid_engine_001');
      expect(started.volumeId).toBe('wisle_space_spc_engine_1');

      const createCall = engineRequests.find((r) => r.path.startsWith('/containers/create'));
      expect(createCall?.body.HostConfig.CapDrop).toEqual(['ALL']);
      expect(createCall?.body.HostConfig.SecurityOpt).toEqual(['no-new-privileges:true']);
      expect(createCall?.body.HostConfig.Binds).toEqual([
        'wisle_space_spc_engine_1:/home/wisle/.dsh',
      ]);
      expect(createCall?.body.HostConfig.PortBindings['8788/tcp']).toEqual([
        { HostIp: '127.0.0.1', HostPort: '49501' },
      ]);

      const stopped = await driver.stop('spc_engine_1');
      expect(stopped.state).toBe('sleeping');
    } finally {
      await driver.closeAll();
      await new Promise<void>((resolve) => engineServer.close(() => resolve()));
    }

    // Dockerfile & dry-run image build CLI validation
    const { stdout } = await execFileAsync(process.execPath, [
      'scripts/build-sandbox-image.mjs',
      '--dry-run',
      '--tag',
      'wisle-local/sandbox:test',
      '--platform',
      'linux/amd64',
    ]);
    const plan = JSON.parse(stdout) as {
      dryRun: boolean;
      dockerfile: string;
      entrypoint: string;
      checks: Record<string, boolean>;
      args: string[];
    };
    expect(plan.dryRun).toBe(true);
    expect(existsSync(plan.dockerfile)).toBe(true);
    expect(existsSync(plan.entrypoint)).toBe(true);
    expect(plan.checks).toEqual({
      nodeRuntime: true,
      gitInstalled: true,
      harnessInstalled: true,
      runtimeMethodsVerified: true,
      sandboxPluginPresent: true,
      nonRootUser: true,
      isolatedHomeEnv: true,
      entrypointPresent: true,
    });
    expect(plan.args).toEqual([
      'build',
      '-f',
      'docker/Dockerfile.sandbox',
      '-t',
      'wisle-local/sandbox:test',
      '--platform',
      'linux/amd64',
      '.',
    ]);

    // Health check timeout -> transitions to error and rejects 503
    const unhealthyMock = createFakeDockerExecutor();
    const unhealthyDriver = new DockerSandboxDriver(
      createConfig({
        sandboxHealthTimeoutMs: 40,
        sandboxHealthIntervalMs: 10,
        sandboxWatchIntervalMs: 0,
      }),
      {
        executor: unhealthyMock.executor,
        watchIntervalMs: 0,
        portAllocator: async () => 49510,
        healthProbe: async () => false,
      },
    );
    try {
      await expect(
        unhealthyDriver.start({
          spaceId: 'spc_unhealthy',
          executionOwnerId: 'u1',
          actorUserId: 'u1',
        }),
      ).rejects.toThrow(/failed \/healthz readiness check/);
      expect(unhealthyDriver.getLiveDescriptor('spc_unhealthy')?.state).toBe('error');
    } finally {
      await unhealthyDriver.closeAll();
    }

    // Wake fallback: if `docker start` fails, recreates container mounting the SAME persistent volume
    const fallbackMock = createFakeDockerExecutor();
    let fallbackPort = 49520;
    const fallbackDriver = new DockerSandboxDriver(
      createConfig({
        runnerIdleTimeoutMs: 0,
        sandboxWatchIntervalMs: 0,
        sandboxHealthTimeoutMs: 500,
      }),
      {
        executor: fallbackMock.executor,
        watchIntervalMs: 0,
        portAllocator: async () => {
          fallbackPort += 1;
          return fallbackPort;
        },
        healthProbe: async () => true,
      },
    );
    try {
      await fallbackDriver.start({
        spaceId: 'spc_wake_fb',
        executionOwnerId: 'u1',
        actorUserId: 'u1',
      });
      await fallbackDriver.stop('spc_wake_fb');
      fallbackMock.docker.failNextStartCount = 1;
      const rewoken = await fallbackDriver.wake('spc_wake_fb', 'u2');
      expect(rewoken.state).toBe('running');
      expect(rewoken.volumeId).toBe('wisle_space_spc_wake_fb');
      expect(rewoken.port).toBe(49522);
    } finally {
      await fallbackDriver.closeAll();
    }
  });

  it('runs idempotent PostgreSQL DDL migrations, Drizzle PG read/write via Mock Pool, and db:migrate:pg CLI', async () => {
    const { pool, state } = createMockPgPool();
    expect(PG_CORE_DDL_STATEMENTS.length).toBeGreaterThanOrEqual(20);

    // Verify all 21 core + Phase 2 tables exist in DDL
    for (const tableName of [
      'users',
      'spaces',
      'space_members',
      'auth_pkce_codes',
      'auth_sessions',
      'credentials',
      'devices',
      'space_runtimes',
      'handoff_snapshots',
      'space_sessions',
      'space_session_events',
      'confirmation_requests',
      'standing_grants',
      'handoff_packs',
      'mcp_oauth_states',
      'external_identities',
      'external_oauth_states',
      'billing_accounts',
      'billing_ledger',
      'usage_records',
      'session_bundles',
    ]) {
      expect(PG_CORE_DDL_STATEMENTS.some((s) => s.includes(`CREATE TABLE IF NOT EXISTS ${tableName}`))).toBe(
        true,
      );
    }

    // First run applies all migrations
    const first = await runPgMigrations(pool);
    expect(first.applied).toEqual(PG_CORE_MIGRATIONS.map((m) => m.id));
    expect(first.skipped).toEqual([]);
    expect(state.tables.has('wisle_schema_migrations')).toBe(true);
    expect(state.indexes.has('users_username_uq')).toBe(true);
    expect(state.indexes.has('session_events_session_seq_uq')).toBe(true);

    // Second run is strictly idempotent
    const second = await runPgMigrations(pool);
    expect(second.applied).toEqual([]);
    expect(second.skipped).toEqual(PG_CORE_MIGRATIONS.map((m) => m.id));

    // Checksum mismatch fails closed
    await expect(
      runPgMigrations(pool, {
        extraMigrations: [],
      }),
    ).resolves.toMatchObject({ applied: [] });
    const migRows = state.tables.get('wisle_schema_migrations')!;
    const savedChecksum = migRows[0]!.checksum;
    migRows[0]!.checksum = 'tampered_checksum';
    await expect(runPgMigrations(pool)).rejects.toThrow(/checksum mismatch/);
    migRows[0]!.checksum = savedChecksum;

    // createDatabaseFromConfig & initializeDatabaseFromConfig support dialect: 'postgresql'
    const pgConfig = createConfig({
      dbDialect: 'postgresql',
      databaseUrl: 'postgresql://wisle:secret@127.0.0.1:5432/wisle_cloud',
    });
    const syncHandle = createDatabaseFromConfig(pgConfig, { pgPool: pool });
    expect(syncHandle.dialect).toBe('postgresql');

    const initHandle = await initializeDatabaseFromConfig(pgConfig, { pgPool: pool });
    expect(initHandle.dialect).toBe('postgresql');
    if (initHandle.dialect !== 'postgresql') throw new Error('Expected postgresql handle');

    // Drizzle ORM PG insert + select against Mock Pool
    const now = Date.now();
    await initHandle.db.insert(pgSchema.pgUsers).values({
      id: 'usr_pg_1',
      username: 'pg_alice',
      email: 'pg_alice@example.com',
      displayName: 'PG Alice',
      passwordHash: null,
      authProvider: 'github',
      externalSubject: 'gh_1',
      createdAtMs: now,
      updatedAtMs: now,
    });
    const fetched = await initHandle.db
      .select()
      .from(pgSchema.pgUsers)
      .where(eq(pgSchema.pgUsers.id, 'usr_pg_1'));
    expect(fetched).toHaveLength(1);
    expect(fetched[0]!.username).toBe('pg_alice');
    expect(fetched[0]!.email).toBe('pg_alice@example.com');

    // CLI dry-run and real migrate invocation
    const cliDry = await executePgMigrateCli(['--dry-run']);
    expect(cliDry.dryRun).toBe(true);
    if (cliDry.dryRun) {
      expect(cliDry.migrations.length).toBe(PG_CORE_MIGRATIONS.length);
    }

    const cliRun = await executePgMigrateCli(
      ['--database-url', 'postgresql://wisle:secret@127.0.0.1:5432/wisle_cloud'],
      { pool },
    );
    expect(cliRun.dryRun).toBe(false);
    expect(state.closed).toBe(true);
  });

  it('exposes /readyz (200 & 503 on DB/secret failure) and /metrics (Prometheus text/plain & JSON)', async () => {
    // 1. PostgreSQL /readyz 200 & 503 via Mock Pool
    const { pool, state } = createMockPgPool();
    const pgCtx = await createWisleCloudAppAsync({
      config: {
        dbDialect: 'postgresql',
        databaseUrl: 'postgresql://wisle:secret@127.0.0.1:5432/wisle_cloud',
        jwtSecret: 'pg-readyz-jwt-secret-at-least-32-characters-long',
        credentialsMasterKey: Buffer.alloc(32, 0x33),
      },
      pgPool: pool,
    });
    try {
      const okReady = await pgCtx.app.request('/readyz');
      expect(okReady.status).toBe(200);
      const okBody = (await okReady.json()) as any;
      expect(okBody.ok).toBe(true);
      expect(okBody.dialect).toBe('postgresql');
      expect(okBody.checks.database.ok).toBe(true);
      expect(okBody.checks.config.ok).toBe(true);

      // DB outage -> 503
      state.failSelect1 = true;
      const downReady = await pgCtx.app.request('/readyz');
      expect(downReady.status).toBe(503);
      const downBody = (await downReady.json()) as any;
      expect(downBody.ok).toBe(false);
      expect(downBody.status).toBe('not_ready');
      expect(downBody.checks.database.ok).toBe(false);
      state.failSelect1 = false;

      // Secret unreadiness -> 503 without leaking secrets
      const origJwt = pgCtx.config.jwtSecret;
      pgCtx.config.jwtSecret = 'short';
      const badKeyReady = await pgCtx.app.request('/readyz');
      expect(badKeyReady.status).toBe(503);
      const badKeyBody = (await badKeyReady.json()) as any;
      expect(badKeyBody.checks.config.jwtSecretReady).toBe(false);
      expect(JSON.stringify(badKeyBody)).not.toContain(origJwt);
      pgCtx.config.jwtSecret = origJwt;
    } finally {
      await pgCtx.close();
    }

    // 2. Full live server /readyz + /metrics with active tunnel device & running Docker sandbox
    const { executor } = createFakeDockerExecutor();
    let portCounter = 49600;
    await withTempCloudServer(
      {
        dockerDriverOptions: {
          watchIntervalMs: 0,
          portAllocator: async () => {
            portCounter += 1;
            return portCounter;
          },
          healthProbe: async () => true,
          executor,
        },
      },
      async ({ server }) => {
        const ready = await fetch(`${server.baseUrl}/readyz`);
        expect(ready.status).toBe(200);
        const readyJson = (await ready.json()) as any;
        expect(readyJson.ok).toBe(true);
        expect(readyJson.dialect).toBe('sqlite');

        // Register user, connect device tunnel, and start cloud_sandbox
        const reg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
          method: 'POST',
          body: { username: 'obsuser', email: 'obs@example.com', password: 'password123' },
        });
        const token = reg.json.data.accessToken as string;
        const spaceId = reg.json.data.defaultSpace.id as string;

        const dev = await apiJson(server.baseUrl, '/api/v1/devices/register', {
          method: 'POST',
          token,
          body: {
            spaceId,
            name: 'Obs-Box',
            platform: 'win32',
            arch: 'x64',
            clientVersion: '0.4.0',
            protocolVersion: '1.0',
          },
        });
        const ws = new WebSocket(`${server.wsBaseUrl}/api/v1/devices/tunnel`);
        await waitForWsOpen(ws);
        ws.send(
          JSON.stringify({
            type: 'device.hello',
            deviceId: dev.json.data.deviceId,
            deviceSecret: dev.json.data.deviceSecret,
            clientVersion: '0.4.0',
            protocolVersion: '1.0',
          }),
        );
        await new Promise((r) => setTimeout(r, 40));

        const sbx = await apiJson(server.baseUrl, `/api/v1/spaces/${spaceId}/runtime/start`, {
          method: 'POST',
          token,
          body: { mode: 'cloud_sandbox' },
        });
        expect(sbx.status).toBe(200);
        expect(sbx.json.data.state).toBe('running');

        // Prometheus text/plain scrape
        const promRes = await fetch(`${server.baseUrl}/metrics`);
        expect(promRes.status).toBe(200);
        expect(promRes.headers.get('content-type')).toContain('text/plain');
        const promText = await promRes.text();
        expect(promText).toContain('wisle_http_requests_total');
        expect(promText).toContain('wisle_http_request_duration_seconds_bucket{le="+Inf"}');
        expect(promText).toContain('wisle_active_tunnel_devices 1');
        expect(promText).toContain('wisle_running_sandboxes{mode="cloud_sandbox"} 1');
        expect(promText).toContain('wisle_running_sandboxes_total 1');
        expect(promText).toContain('wisle_process_memory_rss_bytes');

        // JSON Accept scrape
        const jsonRes = await fetch(`${server.baseUrl}/metrics`, {
          headers: { accept: 'application/json' },
        });
        expect(jsonRes.status).toBe(200);
        const jsonMetrics = (await jsonRes.json()) as any;
        expect(jsonMetrics.ok).toBe(true);
        expect(jsonMetrics.http.totalRequests).toBeGreaterThanOrEqual(4);
        expect(jsonMetrics.http.durationSeconds.buckets.length).toBeGreaterThan(5);
        expect(jsonMetrics.activeTunnelDevices).toBe(1);
        expect(jsonMetrics.runningSandboxes).toEqual({
          total: 1,
          selfHostedProcess: 0,
          cloudSandbox: 1,
        });
        expect(jsonMetrics.processMemoryBytes.rss).toBeGreaterThan(0);

        // Close tunnel & stop sandbox -> gauges drop to 0
        ws.close();
        await waitForWsClose(ws);
        await apiJson(server.baseUrl, `/api/v1/spaces/${spaceId}/runtime/stop`, {
          method: 'POST',
          token,
        });

        const afterRes = await fetch(`${server.baseUrl}/metrics`, {
          headers: { accept: 'application/json' },
        });
        const afterMetrics = (await afterRes.json()) as any;
        expect(afterMetrics.activeTunnelDevices).toBe(0);
        expect(afterMetrics.runningSandboxes.total).toBe(0);
      },
    );

    // Closed SQLite handle -> /readyz returns 503
    const sqliteCtx = createWisleCloudApp({
      config: { sqlitePath: ':memory:' },
    });
    await sqliteCtx.close();
    const closedReady = await sqliteCtx.app.request('/readyz');
    expect(closedReady.status).toBe(503);
  });

  it('does not crash persistDescriptor when sweeping an idle sandbox after its parent space was cascade-deleted', async () => {
    const { executor } = createFakeDockerExecutor();
    let sweepPort = 49700;
    const ctx = createWisleCloudApp({
      config: {
        sqlitePath: ':memory:',
        jwtSecret: 'sweep-fk-test-secret-must-be-at-least-32-chars',
        credentialsMasterKey: Buffer.alloc(32, 0x55),
        runnerIdleTimeoutMs: 100,
      },
      dockerDriverOptions: {
        watchIntervalMs: 0,
        portAllocator: async () => {
          sweepPort += 1;
          return sweepPort;
        },
        healthProbe: async () => true,
        executor,
      },
    });
    try {
      const regRes = await ctx.app.request('/api/v1/auth/register', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          username: 'sweepfkuser',
          email: 'sweepfk@example.com',
          password: 'password123',
        }),
      });
      expect(regRes.status).toBe(201);
      const regBody = (await regRes.json()) as any;
      const token = regBody.data.accessToken as string;
      const userId = regBody.data.user.id as string;
      const spaceId = regBody.data.defaultSpace.id as string;

      const startRes = await ctx.app.request(`/api/v1/spaces/${spaceId}/runtime/start`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          authorization: `Bearer ${token}`,
        },
        body: JSON.stringify({ mode: 'cloud_sandbox' }),
      });
      expect(startRes.status).toBe(200);

      // Delete the owning user cleanly via cascade while the sandbox container remains tracked in memory.
      if (ctx.dbHandle.dialect !== 'sqlite') {
        throw new Error('Expected sqlite dialect');
      }
      ctx.dbHandle.rawSqlite.pragma('foreign_keys = ON');
      ctx.dbHandle.rawSqlite.prepare('DELETE FROM users WHERE id = ?').run(userId);

      const dockerDriver = ctx.services.runtime.getDockerDriver()!;
      const swept = await dockerDriver.sweepIdleSandboxes(Date.now() + 60_000);
      expect(swept).toBe(1);
    } finally {
      await ctx.close();
    }
  });
});
