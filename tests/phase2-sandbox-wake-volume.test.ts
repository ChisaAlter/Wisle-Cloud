import { createHash } from 'node:crypto';
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { createServer as createHttpServer, type IncomingMessage, type ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { describe, expect, it } from 'vitest';
import {
  SANDBOX_INTERNAL_TOKEN_HEADER,
  SANDBOX_SPACE_ID_HEADER,
} from '../src/modules/runtime/docker-sandbox-driver.js';

const THIS_DIR = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(THIS_DIR, '..');
const PLUGIN_URL = pathToFileURL(join(REPO_ROOT, 'docker', 'wisle-sandbox-plugin', 'index.mjs')).href;
const BUILD_SCRIPT_URL = pathToFileURL(join(REPO_ROOT, 'scripts', 'build-sandbox-image.mjs')).href;
const VOLUME_SNAPSHOT_URL = pathToFileURL(join(REPO_ROOT, 'docker', 'sandbox-volume-snapshot.mjs')).href;
const WHALE_PRESET_URL = pathToFileURL(
  join(REPO_ROOT, 'docker', 'vendor', 'dsh-whale', 'lib', 'preset.js'),
).href;

function sha256Hex(data: Buffer | string): string {
  return createHash('sha256').update(data).digest('hex');
}

interface MountedPhase2PluginServer {
  baseUrl: string;
  dshHome: string;
  wakeExecutions: Array<Record<string, unknown>>;
  close: (opts?: { keepTempDir?: boolean }) => Promise<void>;
}

async function startPhase2PluginServer(options: {
  spaceId: string;
  internalToken: string;
  existingDshHome?: string;
}): Promise<MountedPhase2PluginServer> {
  const ownsTempRoot = !options.existingDshHome;
  const tempRoot = ownsTempRoot ? mkdtempSync(join(tmpdir(), 'wisle-phase2-sandbox-e2e-')) : '';
  const dshHome = options.existingDshHome ?? join(tempRoot, 'dsh-home');
  mkdirSync(dshHome, { recursive: true });

  const envBackup: Record<string, string | undefined> = {
    WISLE_VENDOR_DIR: process.env.WISLE_VENDOR_DIR,
    DSH_HOME: process.env.DSH_HOME,
    WISLE_SPACE_ID: process.env.WISLE_SPACE_ID,
    WISLE_SANDBOX_INTERNAL_TOKEN: process.env.WISLE_SANDBOX_INTERNAL_TOKEN,
    WISLE_ALLOW_INSECURE_INTERNAL_AUTH: process.env.WISLE_ALLOW_INSECURE_INTERNAL_AUTH,
    WISLE_RUNNER_ID: process.env.WISLE_RUNNER_ID,
  };

  process.env.WISLE_VENDOR_DIR = join(REPO_ROOT, 'docker', 'vendor');
  process.env.DSH_HOME = dshHome;
  process.env.WISLE_SPACE_ID = options.spaceId;
  process.env.WISLE_RUNNER_ID = `sbx_${options.spaceId}`;
  process.env.WISLE_SANDBOX_INTERNAL_TOKEN = options.internalToken;
  delete process.env.WISLE_ALLOW_INSECURE_INTERNAL_AUTH;

  const routes = new Map<string, (req: IncomingMessage, res: ServerResponse) => void | Promise<void>>();
  const disposeCallbacks: Array<() => void | Promise<void>> = [];
  const wakeExecutions: Array<Record<string, unknown>> = [];

  const services = new Map<string, unknown>([
    ['tools', { visible: () => new Map<string, unknown>() }],
    ['credentials', {}],
    ['sessionController', {}],
    ['workspaceController', {}],
    ['credentialsController', {}],
    ['typertGateway', {}],
    [
      'sessionQuery',
      {
        async observeSession(sessionId: string) {
          return { sessionId, dispose() {} };
        },
      },
    ],
    [
      'wisleWakeRunner',
      {
        async runWake(payload: Record<string, unknown>) {
          wakeExecutions.push(payload);
          return { ran: true, seq: wakeExecutions.length };
        },
      },
    ],
  ]);

  const fakeCtx = {
    webServer: {
      register(entry: { path: string; handler: (req: IncomingMessage, res: ServerResponse) => void | Promise<void> }) {
        routes.set(entry.path, entry.handler);
        return () => {
          routes.delete(entry.path);
        };
      },
    },
    connection: {
      createPeer(info: unknown) {
        return { info, dispose() {} };
      },
      authentication: {
        register() {
          return () => {};
        },
      },
      fetch: {
        register() {
          return () => {};
        },
      },
    },
    get(key: string) {
      return services.get(key);
    },
    effect(fn: () => () => void | Promise<void>) {
      const cleanup = fn();
      if (typeof cleanup === 'function') {
        disposeCallbacks.push(cleanup);
      }
    },
  };

  const pluginMod = await import(PLUGIN_URL);
  try {
    await pluginMod.apply(fakeCtx);
  } finally {
    for (const [key, val] of Object.entries(envBackup)) {
      if (val === undefined) delete process.env[key];
      else process.env[key] = val;
    }
  }

  const server = createHttpServer((req, res) => {
    const url = new URL(req.url || '/', 'http://127.0.0.1');
    const handler = routes.get(url.pathname);
    if (!handler) {
      res.writeHead(404, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ ok: false, error: 'Not Found' }));
      return;
    }
    void Promise.resolve(handler(req, res)).catch((err) => {
      if (!res.headersSent) {
        res.writeHead(500, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ ok: false, error: err instanceof Error ? err.message : String(err) }));
      }
    });
  });

  await new Promise<void>((resolveListen) => {
    server.listen(0, '127.0.0.1', () => resolveListen());
  });
  const addr = server.address() as AddressInfo;

  return {
    baseUrl: `http://127.0.0.1:${addr.port}`,
    dshHome,
    wakeExecutions,
    async close(opts = {}) {
      for (const cb of disposeCallbacks) {
        await Promise.resolve(cb()).catch(() => {});
      }
      await new Promise<void>((resolveClose) => server.close(() => resolveClose()));
      if (ownsTempRoot && !opts.keepTempDir) {
        rmSync(tempRoot, { recursive: true, force: true });
      }
    },
  };
}

async function postJson(
  baseUrl: string,
  path: string,
  body: unknown,
  headers: Record<string, string> = {},
): Promise<{ status: number; json: any }> {
  const res = await fetch(`${baseUrl}${path}`, {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      ...headers,
    },
    body: JSON.stringify(body),
  });
  const text = await res.text();
  return {
    status: res.status,
    json: text ? JSON.parse(text) : null,
  };
}

describe('Phase 2 Sandbox Wake Execution, Bot State Staging/Activation, Cordis dsh-whale Closure & Volume Rebuild Recovery', () => {
  it('enforces auth, monotonic leaseEpoch (409 STALE_LEASE_EPOCH), and cross-epoch slot deduplication on /_wisle/bots/wake-run', async () => {
    const spaceId = 'spc_phase2_wake_01';
    const token = '1'.repeat(64);
    const authHeaders = {
      [SANDBOX_INTERNAL_TOKEN_HEADER]: token,
      [SANDBOX_SPACE_ID_HEADER]: spaceId,
    };

    const srv = await startPhase2PluginServer({ spaceId, internalToken: token });
    try {
      // 1. Auth checks on all 3 Phase 2 bot endpoints
      for (const ep of ['/_wisle/bots/wake-run', '/_wisle/bots/state-stage', '/_wisle/bots/state-activate']) {
        const unauth = await postJson(srv.baseUrl, ep, {}, { [SANDBOX_SPACE_ID_HEADER]: spaceId });
        expect(unauth.status).toBe(401);
        expect(unauth.json.code).toBe('INTERNAL_AUTH_REQUIRED');

        const badSpace = await postJson(
          srv.baseUrl,
          ep,
          {},
          { [SANDBOX_INTERNAL_TOKEN_HEADER]: token, [SANDBOX_SPACE_ID_HEADER]: 'spc_wrong' },
        );
        expect(badSpace.status).toBe(403);
      }

      // 2. Concurrent dual wake delivery for the same (botId, automationId, slotAt) executes strictly once
      const wakeBody = {
        botId: 'bot_whale_01',
        automationId: 'auto_daily_brief',
        slotAt: '2026-12-17T09:00:00Z',
        leaseEpoch: 3,
        triggerKind: 'cron',
      };
      const [r1, r2] = await Promise.all([
        postJson(srv.baseUrl, '/_wisle/bots/wake-run', wakeBody, authHeaders),
        postJson(srv.baseUrl, '/_wisle/bots/wake-run', wakeBody, authHeaders),
      ]);
      expect(r1.status).toBe(200);
      expect(r2.status).toBe(200);
      const executedCount = [r1.json, r2.json].filter((x) => x.executed === true).length;
      const duplicateCount = [r1.json, r2.json].filter((x) => x.duplicate === true).length;
      expect(executedCount).toBe(1);
      expect(duplicateCount).toBe(1);
      expect(srv.wakeExecutions.length).toBe(1);

      // 3. Replay of same slot under a newer epoch (4) still deduplicates without re-executing
      const crossEpochReplay = await postJson(
        srv.baseUrl,
        '/_wisle/bots/wake-run',
        { ...wakeBody, leaseEpoch: 4 },
        authHeaders,
      );
      expect(crossEpochReplay.status).toBe(200);
      expect(crossEpochReplay.json.duplicate).toBe(true);
      expect(crossEpochReplay.json.executed).toBe(false);
      expect(crossEpochReplay.json.claimedByEpoch).toBe(3);
      expect(srv.wakeExecutions.length).toBe(1);

      // 4. Stale leaseEpoch (2 < 3) on a brand-new slot returns 409 STALE_LEASE_EPOCH
      const staleRes = await postJson(
        srv.baseUrl,
        '/_wisle/bots/wake-run',
        {
          botId: 'bot_whale_01',
          automationId: 'auto_daily_brief',
          slotAt: '2026-12-17T10:00:00Z',
          leaseEpoch: 2,
          triggerKind: 'cron',
        },
        authHeaders,
      );
      expect(staleRes.status).toBe(409);
      expect(staleRes.json.code).toBe('STALE_LEASE_EPOCH');
      expect(srv.wakeExecutions.length).toBe(1);

      // 5. Same new slot with current valid epoch (3) succeeds
      const freshSlot = await postJson(
        srv.baseUrl,
        '/_wisle/bots/wake-run',
        {
          botId: 'bot_whale_01',
          automationId: 'auto_daily_brief',
          slotAt: '2026-12-17T10:00:00Z',
          leaseEpoch: 3,
          triggerKind: 'cron',
        },
        authHeaders,
      );
      expect(freshSlot.status).toBe(200);
      expect(freshSlot.json.executed).toBe(true);
      expect(freshSlot.json.duplicate).toBe(false);
      expect(srv.wakeExecutions.length).toBe(2);
    } finally {
      await srv.close();
    }
  });

  it('stages and activates bot files with strict containment, SHA-256 verification, and tamper rejection', async () => {
    const spaceId = 'spc_phase2_state_01';
    const token = '2'.repeat(64);
    const authHeaders = {
      [SANDBOX_INTERNAL_TOKEN_HEADER]: token,
      [SANDBOX_SPACE_ID_HEADER]: spaceId,
    };

    const srv = await startPhase2PluginServer({ spaceId, internalToken: token });
    try {
      const soulBytes = Buffer.from('# Whale Soul v2\nAlways verify before commit.\n', 'utf8');
      const soulSha = sha256Hex(soulBytes);
      const memBytes = Buffer.from('## Memory\n- Prefers concise answers.\n', 'utf8');
      const memSha = sha256Hex(memBytes);

      // Reject path escape & forbidden transfer files
      const badHome = await postJson(
        srv.baseUrl,
        '/_wisle/bots/state-stage',
        {
          operationId: 'sw_bot_bad_home',
          botId: 'bot_01',
          botHomeRel: 'data/bots/../../escape',
          files: [],
        },
        authHeaders,
      );
      expect(badHome.status).toBe(400);

      const badFile = await postJson(
        srv.baseUrl,
        '/_wisle/bots/state-stage',
        {
          operationId: 'sw_bot_bad_db',
          botId: 'bot_01',
          botHomeRel: 'data/bots/chaojiao',
          files: [{ relPath: 'bots.db', sha256: soulSha, contentBase64: soulBytes.toString('base64') }],
        },
        authHeaders,
      );
      expect(badFile.status).toBe(400);

      // Reject mismatched SHA-256
      const badSha = await postJson(
        srv.baseUrl,
        '/_wisle/bots/state-stage',
        {
          operationId: 'sw_bot_bad_sha',
          botId: 'bot_01',
          botHomeRel: 'data/bots/chaojiao',
          files: [
            {
              relPath: 'SOUL.md',
              sha256: soulSha,
              contentBase64: Buffer.from('TAMPERED', 'utf8').toString('base64'),
            },
          ],
        },
        authHeaders,
      );
      expect(badSha.status).toBe(422);
      expect(badSha.json.code).toBe('VERIFICATION_FAILED');

      // Stage cleanly into isolated .wisle-bot-staging without creating live data/bots/chaojiao
      const opId = 'sw_bot_stage_01';
      const stagePayload = {
        operationId: opId,
        botId: 'bot_01',
        botHomeRel: 'data/bots/chaojiao',
        files: [
          { relPath: 'SOUL.md', sha256: soulSha, contentBase64: soulBytes.toString('base64') },
          { relPath: 'memory/core.md', sha256: memSha, contentBase64: memBytes.toString('base64') },
        ],
      };
      const staged = await postJson(srv.baseUrl, '/_wisle/bots/state-stage', stagePayload, authHeaders);
      expect(staged.status).toBe(200);
      expect(staged.json.verified).toBe(true);
      expect(staged.json.staged).toBe(true);
      expect(staged.json.fileCount).toBe(2);
      expect(existsSync(join(srv.dshHome, 'data', 'bots', 'chaojiao'))).toBe(false);

      // Idempotent replay + digest conflict
      const replay = await postJson(
        srv.baseUrl,
        '/_wisle/bots/state-stage',
        { ...stagePayload, rootDigest: staged.json.rootDigest },
        authHeaders,
      );
      expect(replay.status).toBe(200);
      expect(replay.json.idempotentReplay).toBe(true);

      const conflict = await postJson(
        srv.baseUrl,
        '/_wisle/bots/state-stage',
        { ...stagePayload, rootDigest: 'f'.repeat(64) },
        authHeaders,
      );
      expect(conflict.status).toBe(409);
      expect(conflict.json.code).toBe('IDEMPOTENCY_DIGEST_MISMATCH');

      // Activate atomically into data/bots/chaojiao
      const activated = await postJson(
        srv.baseUrl,
        '/_wisle/bots/state-activate',
        {
          operationId: opId,
          botId: 'bot_01',
          rootDigest: staged.json.rootDigest,
          leaseEpoch: 5,
        },
        authHeaders,
      );
      expect(activated.status).toBe(200);
      expect(activated.json.activated).toBe(true);
      expect(activated.json.verified).toBe(true);
      expect(existsSync(join(srv.dshHome, '.wisle-bot-staging', opId))).toBe(false);
      expect(readFileSync(join(srv.dshHome, 'data', 'bots', 'chaojiao', 'SOUL.md'), 'utf8')).toBe(
        soulBytes.toString('utf8'),
      );
      expect(readFileSync(join(srv.dshHome, 'data', 'bots', 'chaojiao', 'memory', 'core.md'), 'utf8')).toBe(
        memBytes.toString('utf8'),
      );

      // Tampering a second staged payload on disk before activate is caught
      const opTamper = 'sw_bot_tamper_02';
      const stage2 = await postJson(
        srv.baseUrl,
        '/_wisle/bots/state-stage',
        { ...stagePayload, operationId: opTamper },
        authHeaders,
      );
      expect(stage2.status).toBe(200);
      writeFileSync(
        join(srv.dshHome, '.wisle-bot-staging', opTamper, 'payload', 'SOUL.md'),
        '# CORRUPTED ON DISK\n',
        'utf8',
      );
      const tamperAct = await postJson(
        srv.baseUrl,
        '/_wisle/bots/state-activate',
        {
          operationId: opTamper,
          botId: 'bot_01',
          rootDigest: stage2.json.rootDigest,
          leaseEpoch: 6,
        },
        authHeaders,
      );
      expect(tamperAct.status).toBe(422);
      expect(tamperAct.json.code).toBe('VERIFICATION_FAILED');
    } finally {
      await srv.close();
    }
  });

  it('snapshots quiesced /home/wisle/.dsh volume (SQLite DB + bot files + sessions + wake claims) and restores cleanly after simulated image rebuild', async () => {
    const spaceId = 'spc_phase2_rebuild_01';
    const token = '3'.repeat(64);
    const authHeaders = {
      [SANDBOX_INTERNAL_TOKEN_HEADER]: token,
      [SANDBOX_SPACE_ID_HEADER]: spaceId,
    };

    const tempOuter = mkdtempSync(join(tmpdir(), 'wisle-phase2-vol-rebuild-'));
    const dshHome = join(tempOuter, 'volume-dsh-home');
    const snapRoot = join(tempOuter, 'snapshots');
    mkdirSync(dshHome, { recursive: true });

    const snapMod = await import(VOLUME_SNAPSHOT_URL);
    const srv1 = await startPhase2PluginServer({
      spaceId,
      internalToken: token,
      existingDshHome: dshHome,
    });

    try {
      // 1. Populate active session via materialize + activate
      const attBytes = Buffer.from('ATTACHMENT-FOR-REBUILD-TEST', 'utf8');
      const attSha = sha256Hex(attBytes);
      const stageSes = await postJson(
        srv1.baseUrl,
        '/_wisle/sessions/materialize',
        {
          staging: true,
          operationId: 'sw_rebuild_ses_1',
          targetInstanceId: 'sbx_rebuild_1',
          sessionId: 'ses_rebuild_1',
          title: 'Persistent Rebuild Session',
          events: [
            {
              seq: 0,
              type: 'message/user',
              time: 1700000001000,
              data: {
                text: 'Keep me across image rebuild',
                attachments: [{ attachmentId: `sha256:${attSha}`, kind: 'image', mediaType: 'image/png' }],
              },
            },
          ],
          attachments: [{ sha256: attSha, kind: 'image' }],
          blobs: { [attSha]: attBytes.toString('base64') },
        },
        authHeaders,
      );
      expect(stageSes.status).toBe(200);
      const actSes = await postJson(
        srv1.baseUrl,
        '/_wisle/sessions/activate',
        {
          operationId: 'sw_rebuild_ses_1',
          rootDigest: stageSes.json.rootDigest,
          leaseEpoch: 2,
          targetInstanceId: 'sbx_rebuild_1',
        },
        authHeaders,
      );
      expect(actSes.status).toBe(200);

      // 2. Populate managed bot files via state-stage + state-activate
      const soulBytes = Buffer.from('# Persistent Bot Soul\n', 'utf8');
      const soulSha = sha256Hex(soulBytes);
      const stageBot = await postJson(
        srv1.baseUrl,
        '/_wisle/bots/state-stage',
        {
          operationId: 'sw_rebuild_bot_1',
          botId: 'bot_rebuild_1',
          botHomeRel: 'data/bots/rebuild_bot',
          files: [{ relPath: 'SOUL.md', sha256: soulSha, contentBase64: soulBytes.toString('base64') }],
        },
        authHeaders,
      );
      expect(stageBot.status).toBe(200);
      const actBot = await postJson(
        srv1.baseUrl,
        '/_wisle/bots/state-activate',
        {
          operationId: 'sw_rebuild_bot_1',
          botId: 'bot_rebuild_1',
          rootDigest: stageBot.json.rootDigest,
          leaseEpoch: 4,
        },
        authHeaders,
      );
      expect(actBot.status).toBe(200);

      // 3. Execute a wake slot so claim & fence exist on volume
      const wake1 = await postJson(
        srv1.baseUrl,
        '/_wisle/bots/wake-run',
        {
          botId: 'bot_rebuild_1',
          automationId: 'auto_hourly',
          slotAt: '2026-12-17T12:00:00Z',
          leaseEpoch: 4,
          triggerKind: 'cron',
        },
        authHeaders,
      );
      expect(wake1.status).toBe(200);
      expect(wake1.json.executed).toBe(true);

      // 4. Populate a real Node 24 node:sqlite bots.db and quiesce via WAL checkpoint
      const dbPath = join(dshHome, 'data', 'bots', 'bots.db');
      mkdirSync(dirname(dbPath), { recursive: true });
      const db = new DatabaseSync(dbPath);
      db.exec('PRAGMA journal_mode = WAL;');
      db.exec('CREATE TABLE bots_meta (id TEXT PRIMARY KEY, name TEXT NOT NULL, epoch INTEGER NOT NULL);');
      db.prepare('INSERT INTO bots_meta (id, name, epoch) VALUES (?, ?, ?)').run(
        'bot_rebuild_1',
        'Rebuild Whale',
        4,
      );
      db.exec('PRAGMA wal_checkpoint(TRUNCATE);');
      db.close();

      // 5. Quiesce server 1 and take volume snapshot
      await srv1.close({ keepTempDir: true });

      const snap = snapMod.createQuiescedVolumeSnapshot({
        dshHome,
        snapshotRoot: snapRoot,
        label: 'image-upgrade',
      });
      expect(snap.ok).toBe(true);
      expect(snap.manifest.fileCount).toBeGreaterThanOrEqual(5);
      const verified = snapMod.verifyVolumeSnapshot(snap.snapshotDir);
      expect(verified.verified).toBe(true);

      // 6. Simulate destructive image rebuild wiping/corrupting container volume contents
      rmSync(join(dshHome, 'sessions'), { recursive: true, force: true });
      rmSync(join(dshHome, 'attachments'), { recursive: true, force: true });
      rmSync(join(dshHome, 'data'), { recursive: true, force: true });
      rmSync(join(dshHome, '.wisle-wake-claims'), { recursive: true, force: true });
      rmSync(join(dshHome, '.wisle-bot-fences'), { recursive: true, force: true });

      // 7. Restore atomically from verified snapshot
      const restored = snapMod.restoreVolumeSnapshot({ snapshotDir: snap.snapshotDir, dshHome });
      expect(restored.restored).toBe(true);

      // 8. Verify real SQLite DB, bot files, active session export, and wake deduplication after rebuild
      const dbAfter = new DatabaseSync(dbPath, { readOnly: true });
      const row = dbAfter.prepare('SELECT id, name, epoch FROM bots_meta WHERE id = ?').get('bot_rebuild_1') as {
        id: string;
        name: string;
        epoch: number;
      };
      dbAfter.close();
      expect(row).toEqual({ id: 'bot_rebuild_1', name: 'Rebuild Whale', epoch: 4 });
      expect(readFileSync(join(dshHome, 'data', 'bots', 'rebuild_bot', 'SOUL.md'), 'utf8')).toBe(
        '# Persistent Bot Soul\n',
      );

      // Start fresh "rebuilt container" plugin server against restored volume
      const srv2 = await startPhase2PluginServer({
        spaceId,
        internalToken: token,
        existingDshHome: dshHome,
      });
      try {
        const exported = await postJson(
          srv2.baseUrl,
          '/_wisle/sessions/export-active',
          { sessionId: 'ses_rebuild_1' },
          authHeaders,
        );
        expect(exported.status).toBe(200);
        expect(exported.json.title).toBe('Persistent Rebuild Session');
        expect(exported.json.blobs[attSha]).toBe(attBytes.toString('base64'));

        // Re-delivering previously executed wake slot after rebuild MUST deduplicate (no double execution)
        const dupWake = await postJson(
          srv2.baseUrl,
          '/_wisle/bots/wake-run',
          {
            botId: 'bot_rebuild_1',
            automationId: 'auto_hourly',
            slotAt: '2026-12-17T12:00:00Z',
            leaseEpoch: 4,
            triggerKind: 'cron',
          },
          authHeaders,
        );
        expect(dupWake.status).toBe(200);
        expect(dupWake.json.duplicate).toBe(true);
        expect(dupWake.json.executed).toBe(false);
        expect(srv2.wakeExecutions.length).toBe(0);

        // Stale epoch after rebuild MUST still be rejected with 409 STALE_LEASE_EPOCH
        const staleAfterRebuild = await postJson(
          srv2.baseUrl,
          '/_wisle/bots/wake-run',
          {
            botId: 'bot_rebuild_1',
            automationId: 'auto_hourly',
            slotAt: '2026-12-17T13:00:00Z',
            leaseEpoch: 3,
            triggerKind: 'cron',
          },
          authHeaders,
        );
        expect(staleAfterRebuild.status).toBe(409);
        expect(staleAfterRebuild.json.code).toBe('STALE_LEASE_EPOCH');
      } finally {
        await srv2.close({ keepTempDir: true });
      }
    } finally {
      await srv1.close({ keepTempDir: true }).catch(() => {});
      rmSync(tempOuter, { recursive: true, force: true });
    }
  });

  it('blocks a bootable sandbox without the desktop model, creation and workspace contracts', async () => {
    const verifier = await import(new URL('verify-runtime.mjs', PLUGIN_URL).href);
    await expect(verifier.verifySandboxRuntime(async () => ({}))).rejects.toThrow(
      /models\/catalog.*session\/create.*workspace\/follow/,
    );
  });

  it('verifies Cordis single-mount dsh-whale patch, dsh-shared exports closure, and dsh-bot preset integrity', async () => {
    const buildMod = await import(BUILD_SCRIPT_URL);
    const plan = buildMod.buildDockerImagePlan(['--dry-run'], REPO_ROOT);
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
    expect(plan.securityChecks).toEqual({
      tiniInit: true,
      volumeDeclared: true,
      volumeSnapshotHelperPresent: true,
      noHardcodedInternalToken: true,
      cordisPatchSingleMount: true,
      pluginNoDuplicateWhaleMount: true,
      pluginInternalAuthGuard: true,
      pluginSwitchEndpointsPresent: true,
      pluginWakeAndBotEndpointsPresent: true,
      dockerfileInstallsWhaleAndShared: true,
      dshSharedExportsComplete: true,
      dshWhalePresetAndExportsComplete: true,
      whalePeersSupportDockerfileDsh: true,
    });

    const closure = buildMod.verifyWhaleSandboxClosure(REPO_ROOT);
    expect(closure.dshSharedExportsComplete).toBe(true);
    expect(closure.dshWhalePresetAndExportsComplete).toBe(true);
    expect(closure.missingSharedExports).toEqual([]);
    expect(closure.missingWhaleExports).toEqual([]);

    // Dynamically import staged preset module to confirm Node 24 ESM loading succeeds
    const presetMod = await import(WHALE_PRESET_URL);
    expect(presetMod.BOT_PRESET_ID).toBe('dsh-bot');
    expect(presetMod.BOT_WORKER_PRESET_ID).toBe('dsh-bot-worker');
    const botPreset = presetMod.botPresetDefinition('/home/wisle/.dsh');
    expect(botPreset.id).toBe('dsh-bot');
    expect(botPreset.plugins.some((p: { name?: string }) => p.name === 'dsh-whale/bot-tools')).toBe(true);
  });

  it('completes state-stage -> state-activate -> live cloud NOTES.md update -> /_wisle/bots/state-export with strict G1 whitelist filtering', async () => {
    const spaceId = 'spc_phase2_state_export_01';
    const token = '4'.repeat(64);
    const authHeaders = {
      [SANDBOX_INTERNAL_TOKEN_HEADER]: token,
      [SANDBOX_SPACE_ID_HEADER]: spaceId,
    };

    const srv = await startPhase2PluginServer({ spaceId, internalToken: token });
    try {
      // 1. Auth enforcement on /_wisle/bots/state-export
      const unauth = await postJson(
        srv.baseUrl,
        '/_wisle/bots/state-export',
        { botId: 'bot_exp_1', botHomeRel: 'data/bots/exp_bot' },
        { [SANDBOX_SPACE_ID_HEADER]: spaceId },
      );
      expect(unauth.status).toBe(401);
      expect(unauth.json.code).toBe('INTERNAL_AUTH_REQUIRED');

      const wrongSpace = await postJson(
        srv.baseUrl,
        '/_wisle/bots/state-export',
        { botId: 'bot_exp_1', botHomeRel: 'data/bots/exp_bot' },
        { [SANDBOX_INTERNAL_TOKEN_HEADER]: token, [SANDBOX_SPACE_ID_HEADER]: 'spc_wrong' },
      );
      expect(wrongSpace.status).toBe(403);

      // 2. Stage & activate initial bot files
      const soulBytes = Buffer.from('# Export Bot Soul\n', 'utf8');
      const notesV1 = Buffer.from('# Notes v1\nInitial note.\n', 'utf8');
      const opId = 'sw_bot_exp_stage_01';
      const staged = await postJson(
        srv.baseUrl,
        '/_wisle/bots/state-stage',
        {
          operationId: opId,
          botId: 'bot_exp_1',
          botHomeRel: 'data/bots/exp_bot',
          files: [
            { relPath: 'SOUL.md', sha256: sha256Hex(soulBytes), contentBase64: soulBytes.toString('base64') },
            { relPath: 'NOTES.md', sha256: sha256Hex(notesV1), contentBase64: notesV1.toString('base64') },
          ],
        },
        authHeaders,
      );
      expect(staged.status).toBe(200);

      const activated = await postJson(
        srv.baseUrl,
        '/_wisle/bots/state-activate',
        {
          operationId: opId,
          botId: 'bot_exp_1',
          rootDigest: staged.json.rootDigest,
          leaseEpoch: 3,
        },
        authHeaders,
      );
      expect(activated.status).toBe(200);

      // 3. Simulate live cloud edits: modify NOTES.md + add allowed journal/report/decision/skill files + forbidden files
      const botHomeDir = join(srv.dshHome, 'data', 'bots', 'exp_bot');
      const notesV2 = Buffer.from('# Notes v2 (Cloud)\nUpdated while running in cloud sandbox.\n', 'utf8');
      const journalBytes = Buffer.from('## 2026-12-17\nCloud journal entry.\n', 'utf8');
      const reportBytes = Buffer.from('weekly summary\n', 'utf8');
      const decisionBytes = Buffer.from('ts\tdecision\n1\tok\n', 'utf8');
      const skillBytes = Buffer.from('# Skill A\n', 'utf8');

      writeFileSync(join(botHomeDir, 'NOTES.md'), notesV2);
      mkdirSync(join(botHomeDir, 'memory', 'journal'), { recursive: true });
      writeFileSync(join(botHomeDir, 'memory', 'journal', '2026-12-17.md'), journalBytes);
      mkdirSync(join(botHomeDir, 'reports', 'weekly'), { recursive: true });
      writeFileSync(join(botHomeDir, 'reports', 'weekly', 'r1.md'), reportBytes);
      mkdirSync(join(botHomeDir, 'decisions'), { recursive: true });
      writeFileSync(join(botHomeDir, 'decisions', 'log.tsv'), decisionBytes);
      mkdirSync(join(botHomeDir, 'skills', 'coder'), { recursive: true });
      writeFileSync(join(botHomeDir, 'skills', 'coder', 'SKILL.md'), skillBytes);

      // Forbidden files that MUST NEVER be exported
      writeFileSync(join(botHomeDir, 'bots.db'), Buffer.from('sqlite-binary'));
      writeFileSync(join(botHomeDir, 'bots.db-wal'), Buffer.from('sqlite-wal'));
      writeFileSync(join(botHomeDir, 'bot.json'), JSON.stringify({ hostId: 'cloud' }));
      writeFileSync(join(botHomeDir, 'AGENTS.md'), '# host projected');
      writeFileSync(join(botHomeDir, 'CLAUDE.md'), '# host projected');
      mkdirSync(join(botHomeDir, 'bot-credentials'), { recursive: true });
      writeFileSync(join(botHomeDir, 'bot-credentials', 'token.json'), '{"secret":"never-export"}');

      // Stale expectedLeaseEpoch rejected with 409 STALE_LEASE_EPOCH
      const staleExport = await postJson(
        srv.baseUrl,
        '/_wisle/bots/state-export',
        {
          botId: 'bot_exp_1',
          botHomeRel: 'data/bots/exp_bot',
          operationId: 'sw_bot_exp_back_02',
          expectedLeaseEpoch: 2,
        },
        authHeaders,
      );
      expect(staleExport.status).toBe(409);
      expect(staleExport.json.code).toBe('STALE_LEASE_EPOCH');

      // 4. Valid state-export returns latest cloud NOTES.md + all whitelisted files and excludes forbidden ones
      const exported = await postJson(
        srv.baseUrl,
        '/_wisle/bots/state-export',
        {
          botId: 'bot_exp_1',
          botHomeRel: 'data/bots/exp_bot',
          operationId: 'sw_bot_exp_back_02',
          expectedLeaseEpoch: 3,
        },
        authHeaders,
      );
      expect(exported.status).toBe(200);
      expect(exported.json.ok).toBe(true);
      expect(exported.json.botId).toBe('bot_exp_1');
      expect(exported.json.botHomeRel).toBe('data/bots/exp_bot');
      expect(exported.json.botStateDigest).toMatch(/^[0-9a-f]{64}$/);
      expect(exported.json.botStateDigest).not.toBe(staged.json.contentDigest);

      const relPaths = (exported.json.files as Array<{ relPath: string }>).map((f) => f.relPath);
      expect(relPaths).toEqual([
        'NOTES.md',
        'SOUL.md',
        'decisions/log.tsv',
        'memory/journal/2026-12-17.md',
        'reports/weekly/r1.md',
        'skills/coder/SKILL.md',
      ]);

      const notesExported = (exported.json.files as Array<any>).find((f) => f.relPath === 'NOTES.md');
      expect(notesExported.sha256).toBe(sha256Hex(notesV2));
      expect(notesExported.bytes).toBe(notesV2.byteLength);
      expect(Buffer.from(notesExported.contentBase64, 'base64').toString('utf8')).toBe(
        notesV2.toString('utf8'),
      );
    } finally {
      await srv.close();
    }
  });
});
