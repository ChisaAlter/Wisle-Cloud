import { createHash } from 'node:crypto';
import { mkdtempSync } from 'node:fs';
import { rm } from 'node:fs/promises';
import http from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import Database from 'better-sqlite3';
import { describe, expect, it } from 'vitest';
import {
  createSqliteDatabase,
  PG_CORE_DDL_STATEMENTS,
  pgSchema,
} from '../src/db/index.js';
import { BotWakeScheduler } from '../src/modules/bots/wake-scheduler.js';
import type { SandboxDriver, SandboxInstanceDescriptor } from '../src/modules/runtime/sandbox-driver.js';
import {
  deriveSandboxInternalToken,
  SANDBOX_INTERNAL_TOKEN_HEADER,
  SANDBOX_SPACE_ID_HEADER,
} from '../src/modules/runtime/session-materializer.js';
import { apiJson, withTempCloudServer } from './helpers.js';

function sha256Hex(raw: string): string {
  return createHash('sha256').update(raw, 'utf8').digest('hex');
}

interface SleepingWakeSandboxHarness {
  baseUrl: string;
  driver: SandboxDriver;
  setSleeping(spaceId: string): void;
  wakeCalls: number;
  wakeRunCalls: Array<{
    headers: http.IncomingHttpHeaders;
    body: Record<string, unknown>;
  }>;
  close(): Promise<void>;
}

async function createSleepingWakeSandboxHarness(
  jwtSecret: string,
): Promise<SleepingWakeSandboxHarness> {
  const wakeRunCalls: SleepingWakeSandboxHarness['wakeRunCalls'] = [];
  const stateBySpace = new Map<string, 'stopped' | 'sleeping' | 'running'>();
  let wakeCalls = 0;

  const server = http.createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on('data', (c) => chunks.push(Buffer.isBuffer(c) ? c : Buffer.from(c)));
    req.on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8').trim();
      let body: Record<string, unknown> = {};
      if (raw) {
        try {
          body = JSON.parse(raw) as Record<string, unknown>;
        } catch {
          body = {};
        }
      }
      const urlPath = (req.url || '/').split('?')[0] ?? '/';
      if (req.method === 'POST' && urlPath === '/_wisle/bots/wake-run') {
        const spaceId = String(req.headers[SANDBOX_SPACE_ID_HEADER] || '');
        const expectedToken = spaceId ? deriveSandboxInternalToken({ jwtSecret }, spaceId) : '';
        if (!spaceId || req.headers[SANDBOX_INTERNAL_TOKEN_HEADER] !== expectedToken) {
          res.writeHead(401, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ ok: false, code: 'INTERNAL_AUTH_REQUIRED' }));
          return;
        }
        wakeRunCalls.push({ headers: req.headers, body });
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(
          JSON.stringify({
            ok: true,
            executed: true,
            duplicate: false,
            botId: body.botId,
            automationId: body.automationId,
            slotAt: body.slotAt,
            leaseEpoch: body.leaseEpoch,
          }),
        );
        return;
      }
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ ok: true }));
    });
  });

  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const addr = server.address();
  const port = typeof addr === 'object' && addr ? addr.port : 0;
  const baseUrl = `http://127.0.0.1:${port}`;

  const makeDescriptor = (
    spaceId: string,
    executionOwnerId: string,
    actorUserId: string,
    state: 'stopped' | 'sleeping' | 'running',
  ): SandboxInstanceDescriptor => ({
    runnerId: 'sbx_p2_wake_1',
    spaceId,
    executionMode: 'self_hosted_process',
    executionOwnerId,
    actorUserId,
    state,
    targetDeviceId: null,
    port: state === 'running' ? port : undefined,
    upstreamBaseUrl: state === 'running' ? baseUrl : undefined,
    lastActiveAtMs: Date.now(),
  });

  const ownerBySpace = new Map<string, { executionOwnerId: string; actorUserId: string }>();

  const driver: SandboxDriver = {
    mode: 'self_hosted_process',
    async start(input) {
      ownerBySpace.set(input.spaceId, {
        executionOwnerId: input.executionOwnerId,
        actorUserId: input.actorUserId,
      });
      stateBySpace.set(input.spaceId, 'running');
      return makeDescriptor(input.spaceId, input.executionOwnerId, input.actorUserId, 'running');
    },
    async stop(spaceId) {
      stateBySpace.set(spaceId, 'sleeping');
      const owners = ownerBySpace.get(spaceId) ?? { executionOwnerId: '', actorUserId: '' };
      return makeDescriptor(spaceId, owners.executionOwnerId, owners.actorUserId, 'sleeping');
    },
    async wake(spaceId, actorUserId) {
      wakeCalls += 1;
      stateBySpace.set(spaceId, 'running');
      const owners = ownerBySpace.get(spaceId) ?? {
        executionOwnerId: actorUserId,
        actorUserId,
      };
      return makeDescriptor(spaceId, owners.executionOwnerId, actorUserId, 'running');
    },
  };

  return {
    baseUrl,
    driver,
    setSleeping(spaceId: string) {
      stateBySpace.set(spaceId, 'sleeping');
    },
    get wakeCalls() {
      return wakeCalls;
    },
    wakeRunCalls,
    async close() {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    },
  };
}

describe('Phase 2 Cloud Resident: Wake Scheduler, Atomic Approval Consume, Worker Receipts & Cross-Host Groups E2E', () => {
  const TEST_JWT_SECRET = 'test-jwt-signing-secret-must-be-at-least-32-chars';

  it('wakes sleeping sandbox on due schedule and executes each cron slot at most once across concurrent scheduler instances', async () => {
    const sandbox = await createSleepingWakeSandboxHarness(TEST_JWT_SECRET);
    let fakeNow = 1_760_000_000_000;

    try {
      await withTempCloudServer(
        {
          config: { subscriptionEnforce: false, jwtSecret: TEST_JWT_SECRET },
          customDrivers: { self_hosted_process: sandbox.driver },
          now: () => fakeNow,
        },
        async ({ server }) => {
          const reg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
            method: 'POST',
            body: { username: 'wakeuser', email: 'wakeuser@example.com', password: 'password123' },
          });
          expect(reg.status).toBe(201);
          const token = reg.json.data.accessToken as string;
          const actorUserId = reg.json.data.user.id as string;
          const spacesRes = await apiJson(server.baseUrl, '/api/v1/spaces', { token });
          const spaceId = spacesRes.json.data.items[0].id as string;

          // Register Bot placement active on cloud-sandbox at leaseEpoch=2
          const putBot = await apiJson(
            server.baseUrl,
            `/api/v1/spaces/${spaceId}/bots/bot_resident_1/placement`,
            {
              method: 'PUT',
              token,
              body: {
                folder: 'resident1',
                name: '常驻剁椒',
                activeHostKind: 'cloud-sandbox',
                activeHostId: spaceId,
                targetInstanceId: 'sbx_p2_wake_1',
                leaseEpoch: 2,
              },
            },
          );
          expect(putBot.status).toBe(201);

          // Start runtime then put it into real sleeping state via stop -> sleeping transition
          await apiJson(server.baseUrl, `/api/v1/spaces/${spaceId}/runtime/start`, {
            method: 'POST',
            token,
            body: {},
          });
          const sleepRes = await apiJson(server.baseUrl, `/api/v1/spaces/${spaceId}/runtime/stop`, {
            method: 'POST',
            token,
          });
          expect(sleepRes.status).toBe(200);
          expect(sleepRes.json.data.state).toBe('sleeping');

          // Sync disposable wake schedules via REST
          const dueAt = fakeNow + 60_000;
          const futureAt = fakeNow + 3600_000;
          const syncRes = await apiJson(
            server.baseUrl,
            `/api/v1/spaces/${spaceId}/bots/bot_resident_1/wake-schedules`,
            {
              method: 'PUT',
              token,
              body: {
                schedules: [
                  { automationId: 'auto_hourly', nextRunAtMs: dueAt, enabled: true, definitionVersion: 3 },
                  { automationId: 'auto_later', nextRunAtMs: futureAt, enabled: true, definitionVersion: 1 },
                ],
              },
            },
          );
          expect(syncRes.status).toBe(200);
          expect(syncRes.json.data.items.length).toBe(2);

          const listSched = await apiJson(
            server.baseUrl,
            `/api/v1/spaces/${spaceId}/bots/bot_resident_1/wake-schedules`,
            { token },
          );
          expect(listSched.status).toBe(200);
          expect(listSched.json.data.items[0].automationId).toBe('auto_hourly');

          // Advance server clock past dueAt
          fakeNow = dueAt + 5_000;

          // Race TWO independent BotWakeScheduler instances against the SAME SQLite DB!
          const secondScheduler = new BotWakeScheduler(
            server.ctx.config,
            server.ctx.dbHandle.dialect === 'sqlite' ? server.ctx.dbHandle.db : (null as never),
            server.ctx.services.identity,
            server.ctx.services.runtime,
            server.ctx.services.botPlacements,
            { now: () => fakeNow },
          );

          const [tickA, tickB] = await Promise.all([
            server.ctx.services.botWakeScheduler.tickDueSchedules({
              actorUserId,
              spaceId,
              nowMs: fakeNow,
            }),
            secondScheduler.tickDueSchedules({
              actorUserId,
              spaceId,
              nowMs: fakeNow,
            }),
          ]);

          // Exactly ONE scheduler executed the slot; sandbox woke up and received internal auth!
          expect(tickA.executed + tickB.executed).toBe(1);
          expect(sandbox.wakeCalls).toBe(1);
          expect(sandbox.wakeRunCalls.length).toBe(1);
          expect(sandbox.wakeRunCalls[0]!.headers[SANDBOX_INTERNAL_TOKEN_HEADER]).toBe(
            deriveSandboxInternalToken({ jwtSecret: TEST_JWT_SECRET }, spaceId),
          );
          expect(sandbox.wakeRunCalls[0]!.body).toMatchObject({
            botId: 'bot_resident_1',
            automationId: 'auto_hourly',
            slotAt: String(dueAt),
            leaseEpoch: 2,
            triggerKind: 'cron',
          });

          // Even if Whale re-syncs the SAME slotAt and HTTP tick endpoint is called again,
          // cross-epoch bot_cron_slot_claims prevents double execution!
          await apiJson(
            server.baseUrl,
            `/api/v1/spaces/${spaceId}/bots/bot_resident_1/wake-schedules`,
            {
              method: 'PUT',
              token,
              body: {
                schedules: [{ automationId: 'auto_hourly', nextRunAtMs: dueAt, enabled: true }],
              },
            },
          );
          const replayTick = await apiJson(
            server.baseUrl,
            `/api/v1/spaces/${spaceId}/bots/wake-scheduler/tick`,
            { method: 'POST', token, body: { nowMs: fakeNow } },
          );
          expect(replayTick.status).toBe(200);
          expect(replayTick.json.data.executed).toBe(0);
          expect(replayTick.json.data.duplicates).toBe(1);
          expect(sandbox.wakeRunCalls.length).toBe(1);
        },
      );
    } finally {
      await sandbox.close();
    }
  });

  it('enforces atomic one-time approval consumption, rejects expired/mismatched/stale-epoch approvals, enforces instant standing_grant revocation, and fences worker receipts & cross-host groups', async () => {
    let fakeNow = 1_760_100_000_000;

    await withTempCloudServer(
      {
        config: { subscriptionEnforce: false, jwtSecret: TEST_JWT_SECRET },
        now: () => fakeNow,
      },
      async ({ server }) => {
        const reg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
          method: 'POST',
          body: { username: 'p2guard', email: 'p2guard@example.com', password: 'password123' },
        });
        const token = reg.json.data.accessToken as string;
        const spacesRes = await apiJson(server.baseUrl, '/api/v1/spaces', { token });
        const spaceId = spacesRes.json.data.items[0].id as string;

        // Register two bots at leaseEpoch = 2
        for (const [botId, folder] of [
          ['bot_alpha', 'alpha'],
          ['bot_beta', 'beta'],
        ] as const) {
          await apiJson(server.baseUrl, `/api/v1/spaces/${spaceId}/bots/${botId}/placement`, {
            method: 'PUT',
            token,
            body: {
              folder,
              name: botId,
              activeHostKind: 'cloud-sandbox',
              activeHostId: spaceId,
              leaseEpoch: 2,
            },
          });
        }

        // Create a session for confirmations FK
        const ses = await apiJson(server.baseUrl, `/api/v1/spaces/${spaceId}/sessions`, {
          method: 'POST',
          token,
          body: { title: 'Approval Session' },
        });
        const sessionId = ses.json.data.sessionId as string;

        // ==================== 1. ATOMIC APPROVAL CONSUME ====================
        const actionDigest = sha256Hex('git push origin main');
        const createdApproval = await apiJson(
          server.baseUrl,
          `/api/v1/spaces/${spaceId}/confirmations`,
          {
            method: 'POST',
            token,
            body: {
              sessionId,
              botId: 'bot_alpha',
              kind: 'tool_approval',
              permissionTier: 'run',
              toolName: 'bash',
              title: 'Run git push',
              reason: 'Publish feature branch',
              actionDigest,
              leaseEpoch: 2,
              ttlSec: 300,
            },
          },
        );
        expect(createdApproval.status).toBe(201);
        const approvalId = createdApproval.json.data.approvalId as string;

        // Concurrent respond from desktop & mobile -> exactly one accepted
        const [resp1, resp2] = await Promise.all([
          apiJson(server.baseUrl, `/api/v1/spaces/${spaceId}/confirmations/${approvalId}/respond`, {
            method: 'POST',
            token,
            body: { decision: 'allowed-once', via: 'desktop' },
          }),
          apiJson(server.baseUrl, `/api/v1/spaces/${spaceId}/confirmations/${approvalId}/respond`, {
            method: 'POST',
            token,
            body: { decision: 'allowed-once', via: 'mobile' },
          }),
        ]);
        const statuses = [resp1.json.data.status, resp2.json.data.status].sort();
        expect(statuses).toEqual(['accepted', 'already-resolved']);

        // Wrong actionDigest rejected
        const wrongDigest = await apiJson(
          server.baseUrl,
          `/api/v1/spaces/${spaceId}/confirmations/${approvalId}/consume`,
          {
            method: 'POST',
            token,
            body: { actionDigest: sha256Hex('rm -rf /'), leaseEpoch: 2, hostId: spaceId },
          },
        );
        expect(wrongDigest.status).toBe(409);
        expect(wrongDigest.json.error.code).toBe('APPROVAL_ACTION_DIGEST_MISMATCH');

        // Stale leaseEpoch rejected
        const wrongEpoch = await apiJson(
          server.baseUrl,
          `/api/v1/spaces/${spaceId}/confirmations/${approvalId}/consume`,
          {
            method: 'POST',
            token,
            body: { actionDigest, leaseEpoch: 1, hostId: spaceId },
          },
        );
        expect(wrongEpoch.status).toBe(409);
        expect(wrongEpoch.json.error.code).toBe('STALE_LEASE_EPOCH');

        // Concurrent consume attempts -> ONLY ONE succeeds, second gets 409 APPROVAL_ALREADY_CONSUMED!
        const [consumeA, consumeB] = await Promise.all([
          apiJson(server.baseUrl, `/api/v1/spaces/${spaceId}/confirmations/${approvalId}/consume`, {
            method: 'POST',
            token,
            body: { actionDigest, leaseEpoch: 2, hostId: spaceId },
          }),
          apiJson(server.baseUrl, `/api/v1/spaces/${spaceId}/confirmations/${approvalId}/consume`, {
            method: 'POST',
            token,
            body: { actionDigest, leaseEpoch: 2, hostId: spaceId },
          }),
        ]);
        const consumeHttpStatuses = [consumeA.status, consumeB.status].sort((a, b) => a - b);
        expect(consumeHttpStatuses).toEqual([200, 409]);
        const failedConsume = consumeA.status === 409 ? consumeA : consumeB;
        expect(failedConsume.json.error.code).toBe('APPROVAL_ALREADY_CONSUMED');

        // Expired approval cannot be consumed after reconnect
        const expApproval = await apiJson(
          server.baseUrl,
          `/api/v1/spaces/${spaceId}/confirmations`,
          {
            method: 'POST',
            token,
            body: {
              sessionId,
              botId: 'bot_alpha',
              kind: 'tool_approval',
              permissionTier: 'run',
              toolName: 'bash',
              title: 'Short TTL approval',
              reason: 'Test expiry',
              actionDigest,
              leaseEpoch: 2,
              ttlSec: 30,
            },
          },
        );
        const expId = expApproval.json.data.approvalId as string;
        await apiJson(server.baseUrl, `/api/v1/spaces/${spaceId}/confirmations/${expId}/respond`, {
          method: 'POST',
          token,
          body: { decision: 'allowed-once', via: 'im' },
        });
        fakeNow += 60_000;
        const expiredConsume = await apiJson(
          server.baseUrl,
          `/api/v1/spaces/${spaceId}/confirmations/${expId}/consume`,
          {
            method: 'POST',
            token,
            body: { actionDigest, leaseEpoch: 2, hostId: spaceId },
          },
        );
        expect(expiredConsume.status).toBe(409);
        expect(expiredConsume.json.error.code).toBe('APPROVAL_EXPIRED');

        // ==================== 2. STANDING GRANT VERIFY & INSTANT REVOCATION ====================
        const grantRes = await apiJson(
          server.baseUrl,
          `/api/v1/spaces/${spaceId}/standing-grants`,
          {
            method: 'POST',
            token,
            body: {
              botId: 'bot_alpha',
              allowedTier: 'run',
              toolAllowlist: ['bash', 'read_file'],
              pathPrefixes: ['/workspace/app'],
              commandPrefixes: ['npm test'],
              ttlDays: 7,
            },
          },
        );
        expect(grantRes.status).toBe(201);
        const grantId = grantRes.json.data.grantId as string;

        const verifyOk = await apiJson(
          server.baseUrl,
          `/api/v1/spaces/${spaceId}/standing-grants/${grantId}/verify`,
          {
            method: 'POST',
            token,
            body: {
              botId: 'bot_alpha',
              toolName: 'bash',
              requiredTier: 'run',
              path: '/workspace/app/index.ts',
              command: 'npm test -- --run',
            },
          },
        );
        expect(verifyOk.status).toBe(200);
        expect(verifyOk.json.data.allowed).toBe(true);

        const verifyOutOfScope = await apiJson(
          server.baseUrl,
          `/api/v1/spaces/${spaceId}/standing-grants/${grantId}/verify`,
          {
            method: 'POST',
            token,
            body: {
              botId: 'bot_alpha',
              toolName: 'bash',
              requiredTier: 'run',
              path: '/etc/passwd',
              command: 'npm test',
            },
          },
        );
        expect(verifyOutOfScope.status).toBe(403);

        // Revoke standing grant -> immediate 403 STANDING_GRANT_REVOKED
        await apiJson(server.baseUrl, `/api/v1/spaces/${spaceId}/standing-grants/${grantId}`, {
          method: 'DELETE',
          token,
        });
        const verifyRevoked = await apiJson(
          server.baseUrl,
          `/api/v1/spaces/${spaceId}/standing-grants/${grantId}/verify`,
          {
            method: 'POST',
            token,
            body: {
              botId: 'bot_alpha',
              toolName: 'bash',
              requiredTier: 'run',
              path: '/workspace/app/index.ts',
              command: 'npm test',
            },
          },
        );
        expect(verifyRevoked.status).toBe(403);
        expect(verifyRevoked.json.error.code).toBe('STANDING_GRANT_REVOKED');

        // ==================== 3. WORKER RECEIPT EPOCH FENCING ====================
        const staleWorker = await apiJson(
          server.baseUrl,
          `/api/v1/spaces/${spaceId}/bots/bot_alpha/worker-receipts`,
          {
            method: 'POST',
            token,
            body: {
              dispatchId: 'wrk_stale_1',
              leaseEpoch: 1,
              outcome: 'done',
              result: { summary: 'old epoch work' },
            },
          },
        );
        expect(staleWorker.status).toBe(409);
        expect(staleWorker.json.error.code).toBe('STALE_LEASE_EPOCH');

        const okWorker = await apiJson(
          server.baseUrl,
          `/api/v1/spaces/${spaceId}/bots/bot_alpha/worker-receipts`,
          {
            method: 'POST',
            token,
            body: {
              dispatchId: 'wrk_cur_1',
              leaseEpoch: 2,
              outcome: 'done',
              result: { summary: 'authoritative work' },
            },
          },
        );
        expect(okWorker.status).toBe(201);
        expect(okWorker.json.data.replayed).toBe(false);

        const replayWorker = await apiJson(
          server.baseUrl,
          `/api/v1/spaces/${spaceId}/bots/bot_alpha/worker-receipts`,
          {
            method: 'POST',
            token,
            body: {
              dispatchId: 'wrk_cur_1',
              leaseEpoch: 2,
              outcome: 'done',
              result: { summary: 'authoritative work' },
            },
          },
        );
        expect(replayWorker.status).toBe(200);
        expect(replayWorker.json.data.replayed).toBe(true);

        // ==================== 4. SINGLE-WRITER CROSS-HOST GROUP DELIVERY ====================
        const payload1Digest = sha256Hex('group-msg-1');
        const del1 = await apiJson(
          server.baseUrl,
          `/api/v1/spaces/${spaceId}/bot-groups/grp_team_1/deliver`,
          {
            method: 'POST',
            token,
            body: {
              deliveryId: 'del_001',
              senderBotId: 'bot_alpha',
              targetBotId: 'bot_beta',
              targetEpoch: 2,
              payloadDigest: payload1Digest,
              payload: { text: 'Please review PR #42' },
            },
          },
        );
        expect(del1.status).toBe(201);
        expect(del1.json.data.duplicate).toBe(false);
        expect(del1.json.data.delivery.seq).toBe(1);

        // Duplicate deliveryId -> idempotent 200 duplicate:true with same seq=1
        const del1Dup = await apiJson(
          server.baseUrl,
          `/api/v1/spaces/${spaceId}/bot-groups/grp_team_1/deliver`,
          {
            method: 'POST',
            token,
            body: {
              deliveryId: 'del_001',
              senderBotId: 'bot_alpha',
              targetBotId: 'bot_beta',
              targetEpoch: 2,
              payloadDigest: payload1Digest,
              payload: { text: 'Please review PR #42' },
            },
          },
        );
        expect(del1Dup.status).toBe(200);
        expect(del1Dup.json.data.duplicate).toBe(true);
        expect(del1Dup.json.data.delivery.seq).toBe(1);

        // Stale targetEpoch -> 409 STALE_LEASE_EPOCH
        const delStale = await apiJson(
          server.baseUrl,
          `/api/v1/spaces/${spaceId}/bot-groups/grp_team_1/deliver`,
          {
            method: 'POST',
            token,
            body: {
              deliveryId: 'del_stale_1',
              senderBotId: 'bot_alpha',
              targetBotId: 'bot_beta',
              targetEpoch: 1,
              payloadDigest: sha256Hex('stale'),
              payload: { text: 'stale epoch' },
            },
          },
        );
        expect(delStale.status).toBe(409);
        expect(delStale.json.error.code).toBe('STALE_LEASE_EPOCH');

        // Next valid delivery receives strict monotonic seq=2
        const del2 = await apiJson(
          server.baseUrl,
          `/api/v1/spaces/${spaceId}/bot-groups/grp_team_1/deliver`,
          {
            method: 'POST',
            token,
            body: {
              deliveryId: 'del_002',
              senderBotId: 'bot_beta',
              targetBotId: 'bot_alpha',
              targetEpoch: 2,
              payloadDigest: sha256Hex('group-msg-2'),
              payload: { text: 'LGTM!' },
            },
          },
        );
        expect(del2.status).toBe(201);
        expect(del2.json.data.delivery.seq).toBe(2);

        const listDel = await apiJson(
          server.baseUrl,
          `/api/v1/spaces/${spaceId}/bot-groups/grp_team_1/deliveries`,
          { token },
        );
        expect(listDel.status).toBe(200);
        expect(
          (listDel.json.data.items as Array<{ seq: number; deliveryId: string }>).map((d) => ({
            seq: d.seq,
            deliveryId: d.deliveryId,
          })),
        ).toEqual([
          { seq: 1, deliveryId: 'del_001' },
          { seq: 2, deliveryId: 'del_002' },
        ]);
      },
    );
  });

  it('upgrades legacy SQLite confirmation_requests idempotently and maintains PG migration 0013 parity', async () => {
    const tmpDir = mkdtempSync(join(tmpdir(), 'wisle-p2-mig-'));
    try {
      const dbPath = join(tmpDir, 'legacy-p2.sqlite');
      const legacy = new Database(dbPath);
      legacy.exec(`
        CREATE TABLE users (id TEXT PRIMARY KEY NOT NULL, username TEXT NOT NULL, email TEXT NOT NULL, display_name TEXT NOT NULL, password_hash TEXT, auth_provider TEXT NOT NULL, external_subject TEXT, created_at_ms INTEGER NOT NULL, updated_at_ms INTEGER NOT NULL);
        CREATE TABLE spaces (id TEXT PRIMARY KEY NOT NULL, name TEXT NOT NULL, kind TEXT NOT NULL, owner_user_id TEXT NOT NULL, max_members INTEGER NOT NULL DEFAULT 10, block_server_fallback INTEGER NOT NULL DEFAULT 0, created_at_ms INTEGER NOT NULL, updated_at_ms INTEGER NOT NULL);
        CREATE TABLE space_sessions (id TEXT PRIMARY KEY NOT NULL, space_id TEXT NOT NULL, actor_user_id TEXT NOT NULL, execution_owner_id TEXT NOT NULL, title TEXT NOT NULL, workspace_id TEXT, logical_repo_key TEXT, branch TEXT, archived INTEGER NOT NULL DEFAULT 0, running INTEGER NOT NULL DEFAULT 0, created_at_ms INTEGER NOT NULL, updated_at_ms INTEGER NOT NULL);
        CREATE TABLE confirmation_requests (id TEXT PRIMARY KEY NOT NULL, space_id TEXT NOT NULL, session_id TEXT NOT NULL, bot_id TEXT, kind TEXT NOT NULL, permission_tier TEXT NOT NULL, tool_name TEXT NOT NULL, call_id TEXT, target_device_id TEXT, actor_user_id TEXT NOT NULL, execution_owner_id TEXT NOT NULL, title TEXT NOT NULL, reason TEXT NOT NULL, target_summary_json TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'pending', decided_by_user_id TEXT, decided_via TEXT, decided_at_ms INTEGER, created_at_ms INTEGER NOT NULL, expires_at_ms INTEGER NOT NULL);
      `);
      legacy.close();

      const handle = createSqliteDatabase(dbPath);
      try {
        await handle.migrate();
        const cols = handle.rawSqlite
          .prepare('PRAGMA table_info(confirmation_requests)')
          .all() as Array<{ name: string }>;
        const colNames = new Set(cols.map((c) => c.name));
        for (const reqCol of ['action_digest', 'lease_epoch', 'consumed_at_ms', 'consumed_by_host']) {
          expect(colNames.has(reqCol)).toBe(true);
        }
        const tables = handle.rawSqlite
          .prepare("SELECT name FROM sqlite_master WHERE type='table'")
          .all() as Array<{ name: string }>;
        const tableNames = new Set(tables.map((t) => t.name));
        expect(tableNames.has('bot_wake_schedules')).toBe(true);
        expect(tableNames.has('bot_worker_receipts')).toBe(true);
        expect(tableNames.has('bot_group_deliveries')).toBe(true);
      } finally {
        try {
          handle.rawSqlite.pragma('wal_checkpoint(TRUNCATE)');
        } catch {
          // Ignore checkpoint error
        }
        await handle.close();
      }
    } finally {
      await rm(tmpDir, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
    }

    expect(pgSchema.pgBotWakeSchedules).toBeDefined();
    expect(pgSchema.pgBotWorkerReceipts).toBeDefined();
    expect(pgSchema.pgBotGroupDeliveries).toBeDefined();
    expect(
      PG_CORE_DDL_STATEMENTS.some((s) => s.includes('CREATE TABLE IF NOT EXISTS bot_wake_schedules')),
    ).toBe(true);
    expect(
      PG_CORE_DDL_STATEMENTS.some((s) => s.includes('CREATE TABLE IF NOT EXISTS bot_worker_receipts')),
    ).toBe(true);
    expect(
      PG_CORE_DDL_STATEMENTS.some((s) => s.includes('CREATE TABLE IF NOT EXISTS bot_group_deliveries')),
    ).toBe(true);
  });
});
