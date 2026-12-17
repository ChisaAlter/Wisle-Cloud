import { createHash } from 'node:crypto';
import http from 'node:http';
import { describe, expect, it } from 'vitest';
import WebSocket, { WebSocketServer } from 'ws';
import { PG_CORE_DDL_STATEMENTS, pgSchema } from '../src/db/index.js';
import type { SandboxDriver, SandboxInstanceDescriptor } from '../src/modules/runtime/sandbox-driver.js';
import {
  deriveSandboxInternalToken,
  SANDBOX_INTERNAL_TOKEN_HEADER,
  SANDBOX_SPACE_ID_HEADER,
} from '../src/modules/runtime/session-materializer.js';
import {
  assertAuthoritativeBotCwd,
  deriveAuthoritativeCloudBotHome,
  G1_WHALE_CONTRACT,
} from '../src/modules/switches/contract.js';
import { apiJson, waitForWsOpen, withTempCloudServer } from './helpers.js';

function sha256Hex(raw: string): string {
  return createHash('sha256').update(raw, 'utf8').digest('hex');
}

function waitForMatchingWsFrame(
  ws: WebSocket,
  predicate: (msg: Record<string, unknown>) => boolean,
  timeoutMs = 5000,
): Promise<Record<string, unknown>> {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      cleanup();
      reject(new Error('Timed out waiting for matching WS frame'));
    }, timeoutMs);
    const onMessage = (data: WebSocket.RawData) => {
      try {
        const parsed = JSON.parse(data.toString()) as Record<string, unknown>;
        if (predicate(parsed)) {
          cleanup();
          resolve(parsed);
        }
      } catch {
        // Ignore non-JSON frames
      }
    };
    const onError = (err: Error) => {
      cleanup();
      reject(err);
    };
    const cleanup = () => {
      clearTimeout(timer);
      ws.off('message', onMessage);
      ws.off('error', onError);
    };
    ws.on('message', onMessage);
    ws.on('error', onError);
  });
}

interface Wave1BMockUpstream {
  baseUrl: string;
  driver: SandboxDriver;
  botRpcCalls: Array<{ headers: http.IncomingHttpHeaders; body: Record<string, unknown> }>;
  botSseCalls: Array<{ headers: http.IncomingHttpHeaders; url: string }>;
  upstreamSessions: Map<
    string,
    {
      sessionId: string;
      title: string;
      ownerTag?: string;
      botId?: string;
      cwd: string;
      events: Array<{ seq: number; type: string; time: number; data: unknown }>;
    }
  >;
  close(): Promise<void>;
}

async function createWave1BMockUpstream(jwtSecret: string): Promise<Wave1BMockUpstream> {
  const botRpcCalls: Wave1BMockUpstream['botRpcCalls'] = [];
  const botSseCalls: Wave1BMockUpstream['botSseCalls'] = [];
  const upstreamSessions = new Map<
    string,
    {
      sessionId: string;
      title: string;
      ownerTag?: string;
      botId?: string;
      cwd: string;
      events: Array<{ seq: number; type: string; time: number; data: unknown }>;
    }
  >();

  const server = http.createServer((req, res) => {
    const urlPath = (req.url || '/').split('?')[0] ?? '/';

    if (req.method === 'GET' && urlPath === '/dsh-bots/events') {
      botSseCalls.push({ headers: req.headers, url: req.url || '/' });
      res.writeHead(200, {
        'content-type': 'text/event-stream; charset=utf-8',
        'cache-control': 'no-store',
        connection: 'keep-alive',
      });
      res.write('event: bots:changed\ndata: {"kinds":["bot"],"botIds":["bot_duojiao"]}\n\n');
      const timer = setTimeout(() => {
        res.write('event: bots:changed\ndata: {"kinds":["status"],"botIds":["bot_duojiao"]}\n\n');
        res.end();
      }, 30);
      req.on('close', () => clearTimeout(timer));
      return;
    }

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

      if (req.method === 'POST' && urlPath === '/dsh-bots/rpc') {
        botRpcCalls.push({ headers: req.headers, body });
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(
          JSON.stringify({
            ok: true,
            method: body.method,
            receivedTrustedActor: req.headers[G1_WHALE_CONTRACT.botProxyRoutes.trustedActorHeader],
            receivedEpoch: req.headers[G1_WHALE_CONTRACT.botProxyRoutes.placementEpochHeader],
            receivedRevision: req.headers[G1_WHALE_CONTRACT.botProxyRoutes.snapshotRevisionHeader],
          }),
        );
        return;
      }

      if (urlPath === '/_wisle/sessions/materialize' || urlPath === '/_wisle/sessions/activate') {
        const spaceId = String(req.headers[SANDBOX_SPACE_ID_HEADER] || '');
        const expected = deriveSandboxInternalToken({ jwtSecret }, spaceId);
        if (req.headers[SANDBOX_INTERNAL_TOKEN_HEADER] !== expected) {
          res.writeHead(401, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ ok: false, code: 'INTERNAL_AUTH_REQUIRED' }));
          return;
        }
        const sid = String(body.sessionId || body.rawSessionId || 'ses_bot_mock');
        const cwd = String(body.cwd || '/home/wisle/.dsh/data/bots/duojiao');
        if (urlPath === '/_wisle/sessions/activate') {
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(
            JSON.stringify({
              ok: true,
              verified: true,
              activated: true,
              operationId: body.operationId,
              rawSessionId: sid,
              sessionId: sid,
              cwd,
              leaseEpoch: Number(body.leaseEpoch || 2),
              rootDigest: String(body.rootDigest || ''),
            }),
          );
          return;
        }
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(
          JSON.stringify({
            ok: true,
            verified: true,
            staged: body.staging === true,
            operationId: body.operationId,
            rawSessionId: sid,
            sessionId: sid,
            rootDigest: body.rootDigest,
            targetMode: body.targetMode || 'cloud-sandbox',
            targetInstanceId: body.targetInstanceId || 'sbx_w1b_1',
            cwd,
            eventCount: Array.isArray(body.events) ? body.events.length : 0,
            attachmentCount: 0,
          }),
        );
        return;
      }

      if (urlPath === '/api/session/list') {
        const items = Array.from(upstreamSessions.values()).map((s) => ({
          sessionId: s.sessionId,
          updatedAt: Date.now(),
          running: false,
          blank: false,
          ...(s.ownerTag ? { ownerTag: s.ownerTag } : {}),
          ...(s.botId ? { botId: s.botId } : {}),
          presentation: { ...(s.ownerTag ? { owner: s.ownerTag } : {}), title: s.title },
          projections: {
            kind: 'sequenced',
            asOfSeq: s.events.length,
            values: {
              title: s.title,
              sessionListMetadata: { blank: false },
              presentation: { ...(s.ownerTag ? { owner: s.ownerTag } : {}), title: s.title },
            },
          },
        }));
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(
          JSON.stringify({
            type: 'server-response',
            rpcId: body.rpcId || 'rpc_list',
            result: { ok: true, value: { items } },
          }),
        );
        return;
      }

      if (urlPath === '/api/session/search') {
        const items = Array.from(upstreamSessions.values()).map((s) => ({
          sessionId: s.sessionId,
          snippet: s.title,
          ...(s.ownerTag ? { ownerTag: s.ownerTag } : {}),
          ...(s.botId ? { botId: s.botId } : {}),
        }));
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(
          JSON.stringify({
            type: 'server-response',
            rpcId: body.rpcId || 'rpc_search',
            result: { ok: true, value: { items, hasMore: false } },
          }),
        );
        return;
      }

      if (urlPath === '/api/session/projections') {
        const payload = (body.payload as Record<string, unknown> | undefined) ?? {};
        const sid = String(payload.sessionId || '');
        const found = upstreamSessions.get(sid);
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(
          JSON.stringify({
            type: 'server-response',
            rpcId: body.rpcId || 'rpc_proj',
            result: {
              ok: true,
              value: found
                ? {
                    kind: 'sequenced',
                    asOfSeq: found.events.length,
                    values: {
                      title: found.title,
                      sessionListMetadata: { blank: false },
                      presentation: {
                        ...(found.ownerTag ? { owner: found.ownerTag } : {}),
                        title: found.title,
                      },
                    },
                  }
                : null,
            },
          }),
        );
        return;
      }

      if (urlPath === '/api/session/events') {
        const payload = (body.payload as Record<string, unknown> | undefined) ?? {};
        const sid = String(payload.sessionId || '');
        const found = upstreamSessions.get(sid);
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(
          JSON.stringify({
            type: 'server-response',
            rpcId: body.rpcId || 'rpc_ev',
            result: found
              ? { ok: true, value: { sessionId: sid, cwd: found.cwd, items: found.events } }
              : { ok: false, error: { code: 'session/not-found', message: 'not found', data: {} } },
          }),
        );
        return;
      }

      if (urlPath === '/api/workspace/list') {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(
          JSON.stringify({
            type: 'server-response',
            rpcId: body.rpcId || 'rpc_ws',
            result: {
              ok: true,
              value: {
                items: [
                  {
                    workspaceId: 'ws_upstream_1',
                    path: '/home/wisle/.dsh/workspace',
                    title: 'Workspace',
                    sessionIds: Array.from(upstreamSessions.keys()),
                    createdAt: new Date().toISOString(),
                    updatedAt: new Date().toISOString(),
                  },
                ],
              },
            },
          }),
        );
        return;
      }

      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ ok: true }));
    });
  });

  const wss = new WebSocketServer({ server, path: '/api/remote.mux' });
  wss.on('connection', (ws) => {
    ws.on('message', (raw) => {
      const msg = JSON.parse(raw.toString()) as {
        type?: string;
        streamId?: string;
        endpoint?: string;
        payload?: Record<string, unknown>;
      };
      if (msg.type !== 'open' || !msg.streamId) return;

      if (msg.endpoint === 'workspace/follow') {
        ws.send(
          JSON.stringify({
            type: 'item',
            streamId: msg.streamId,
            value: {
              type: 'baseline',
              value: {
                items: [
                  {
                    workspaceId: 'ws_upstream_1',
                    path: '/home/wisle/.dsh/workspace',
                    title: 'Workspace',
                    sessionIds: Array.from(upstreamSessions.keys()),
                  },
                ],
                archivedSessionIds: [],
              },
            },
          }),
        );
      } else if (msg.endpoint === 'session/control') {
        const projections: Record<string, unknown> = {};
        for (const s of upstreamSessions.values()) {
          projections[s.sessionId] = {
            asOfSeq: s.events.length,
            values: {
              title: s.title,
              sessionListMetadata: { blank: false },
              presentation: { ...(s.ownerTag ? { owner: s.ownerTag } : {}), title: s.title },
            },
          };
        }
        ws.send(
          JSON.stringify({
            type: 'item',
            streamId: msg.streamId,
            value: { type: 'baseline', value: { projections } },
          }),
        );
      } else if (msg.endpoint === 'sessionStatus/follow') {
        for (const s of upstreamSessions.values()) {
          ws.send(
            JSON.stringify({
              type: 'item',
              streamId: msg.streamId,
              value: {
                type: 'status',
                sessionId: s.sessionId,
                running: false,
              },
            }),
          );
        }
      } else if (msg.endpoint === 'session/follow') {
        const p = msg.payload ?? {};
        const addr = (p.address as Record<string, unknown> | undefined) ?? {};
        const sid = String(addr.sessionId || p.sessionId || '');
        const found = upstreamSessions.get(sid);
        if (!found) {
          ws.send(
            JSON.stringify({
              type: 'error',
              streamId: msg.streamId,
              error: { code: 'session/not-found', message: 'not found', data: {} },
            }),
          );
        } else {
          ws.send(
            JSON.stringify({
              type: 'item',
              streamId: msg.streamId,
              value: {
                type: 'snapshot',
                header: { type: 'session', version: 4, id: found.sessionId, cwd: found.cwd },
                records: found.events,
              },
            }),
          );
        }
      }
    });
  });

  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const addr = server.address();
  const port = typeof addr === 'object' && addr ? addr.port : 0;
  const baseUrl = `http://127.0.0.1:${port}`;

  const driver: SandboxDriver = {
    mode: 'self_hosted_process',
    async start(input): Promise<SandboxInstanceDescriptor> {
      return {
        runnerId: 'sbx_w1b_1',
        spaceId: input.spaceId,
        executionMode: 'self_hosted_process',
        executionOwnerId: input.executionOwnerId,
        actorUserId: input.actorUserId,
        state: 'running',
        targetDeviceId: null,
        port,
        upstreamBaseUrl: baseUrl,
        lastActiveAtMs: Date.now(),
      };
    },
    async stop(spaceId): Promise<SandboxInstanceDescriptor> {
      return {
        runnerId: 'sbx_w1b_1',
        spaceId,
        executionMode: 'self_hosted_process',
        executionOwnerId: '',
        actorUserId: '',
        state: 'stopped',
        targetDeviceId: null,
        lastActiveAtMs: Date.now(),
      };
    },
    async wake(spaceId, actorUserId): Promise<SandboxInstanceDescriptor> {
      return {
        runnerId: 'sbx_w1b_1',
        spaceId,
        executionMode: 'self_hosted_process',
        executionOwnerId: actorUserId,
        actorUserId,
        state: 'running',
        targetDeviceId: null,
        port,
        upstreamBaseUrl: baseUrl,
        lastActiveAtMs: Date.now(),
      };
    },
  };

  return {
    baseUrl,
    driver,
    botRpcCalls,
    botSseCalls,
    upstreamSessions,
    async close() {
      await new Promise<void>((resolve) => wss.close(() => resolve()));
      await new Promise<void>((resolve) => server.close(() => resolve()));
    },
  };
}

describe('Wave 1B Bot Placement Control Plane, 7-Surface ACL & Trusted Bot Proxy E2E', () => {
  const TEST_JWT_SECRET = 'test-jwt-signing-secret-must-be-at-least-32-chars';

  it('supports bot_placements CRUD, server-clock lease renew, STALE_LEASE_EPOCH fencing, and cross-epoch cron slot deduplication', async () => {
    let fakeServerNow = 1_750_000_000_000;
    await withTempCloudServer(
      {
        config: { subscriptionEnforce: false, jwtSecret: TEST_JWT_SECRET },
        now: () => fakeServerNow,
      },
      async ({ server }) => {
        const reg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
          method: 'POST',
          body: { username: 'botctl', email: 'botctl@example.com', password: 'password123' },
        });
        expect(reg.status).toBe(201);
        const token = reg.json.data.accessToken as string;
        const spacesRes = await apiJson(server.baseUrl, '/api/v1/spaces', { token });
        const spaceId = spacesRes.json.data.items[0].id as string;

        // 1. PUT initial local placement
        const upsert1 = await apiJson(
          server.baseUrl,
          `/api/v1/spaces/${spaceId}/bots/bot_duojiao/placement`,
          {
            method: 'PUT',
            token,
            body: {
              folder: 'duojiao',
              name: '剁椒',
              activeHostKind: 'local',
              activeHostId: 'dev_desktop_1',
              leaseEpoch: 1,
              homeLogicalChatId: 'lchat_duojiao_home',
              activeRawSessionId: 'ses_local_dj_1',
            },
          },
        );
        expect(upsert1.status).toBe(201);
        expect(upsert1.json.data.placement).toMatchObject({
          botId: 'bot_duojiao',
          folder: 'duojiao',
          name: '剁椒',
          activeHostKind: 'local',
          activeHostId: 'dev_desktop_1',
          leaseEpoch: 1,
          snapshotRevision: 1,
          leaseExpiresAtMs: fakeServerNow + 90_000,
        });

        // GET list & single
        const listRes = await apiJson(server.baseUrl, `/api/v1/spaces/${spaceId}/bots`, { token });
        expect(listRes.status).toBe(200);
        expect(listRes.json.data.items.length).toBe(1);

        const getRes = await apiJson(
          server.baseUrl,
          `/api/v1/spaces/${spaceId}/bots/bot_duojiao`,
          { token },
        );
        expect(getRes.status).toBe(200);
        expect(getRes.json.data.placement.botId).toBe('bot_duojiao');

        // 2. Server-clock lease renewal
        fakeServerNow += 30_000;
        const renewOk = await apiJson(
          server.baseUrl,
          `/api/v1/spaces/${spaceId}/bots/bot_duojiao/lease/renew`,
          {
            method: 'POST',
            token,
            body: { leaseEpoch: 1, hostId: 'dev_desktop_1', ttlMs: 120_000 },
          },
        );
        expect(renewOk.status).toBe(200);
        expect(renewOk.json.data.serverNowMs).toBe(fakeServerNow);
        expect(renewOk.json.data.leaseExpiresAtMs).toBe(fakeServerNow + 120_000);

        // 3. Cron slot fencing claim at epoch 1 -> allowed: true
        const claim1 = await apiJson(
          server.baseUrl,
          `/api/v1/spaces/${spaceId}/bots/bot_duojiao/fencing/check`,
          {
            method: 'POST',
            token,
            body: {
              leaseEpoch: 1,
              actionKind: 'cron',
              hostId: 'dev_desktop_1',
              automationId: 'auto_daily_brief',
              slotAt: '2026-12-17T09:00:00Z',
            },
          },
        );
        expect(claim1.status).toBe(200);
        expect(claim1.json.data).toMatchObject({
          allowed: true,
          duplicate: false,
          leaseEpoch: 1,
        });

        // 4. Advance placement to epoch 2 on cloud-sandbox (snapshotRevision increments to 2)
        const upsert2 = await apiJson(
          server.baseUrl,
          `/api/v1/spaces/${spaceId}/bots/bot_duojiao/placement`,
          {
            method: 'PUT',
            token,
            body: {
              folder: 'duojiao',
              name: '剁椒',
              activeHostKind: 'cloud-sandbox',
              activeHostId: spaceId,
              targetInstanceId: 'sbx_w1b_1',
              leaseEpoch: 2,
            },
          },
        );
        expect(upsert2.status).toBe(200);
        expect(upsert2.json.data.placement.leaseEpoch).toBe(2);
        expect(upsert2.json.data.placement.snapshotRevision).toBe(2);

        // Epoch rollback rejected
        const rollbackAttempt = await apiJson(
          server.baseUrl,
          `/api/v1/spaces/${spaceId}/bots/bot_duojiao/placement`,
          {
            method: 'PUT',
            token,
            body: { folder: 'duojiao', leaseEpoch: 1 },
          },
        );
        expect(rollbackAttempt.status).toBe(409);
        expect(rollbackAttempt.json.error.code).toBe('STALE_LEASE_EPOCH');

        // Stale epoch 1 renew rejected
        const renewStale = await apiJson(
          server.baseUrl,
          `/api/v1/spaces/${spaceId}/bots/bot_duojiao/lease/renew`,
          {
            method: 'POST',
            token,
            body: { leaseEpoch: 1 },
          },
        );
        expect(renewStale.status).toBe(409);
        expect(renewStale.json.error.code).toBe('STALE_LEASE_EPOCH');

        // Stale epoch 1 fencing check rejected
        const fenceStale = await apiJson(
          server.baseUrl,
          `/api/v1/spaces/${spaceId}/bots/bot_duojiao/fencing/check`,
          {
            method: 'POST',
            token,
            body: { leaseEpoch: 1, actionKind: 'turn' },
          },
        );
        expect(fenceStale.status).toBe(409);
        expect(fenceStale.json.error.code).toBe('STALE_LEASE_EPOCH');

        // Cross-epoch Cron slot deduplication: epoch 2 claiming SAME slot returns allowed:false, duplicate:true!
        const claimDupCrossEpoch = await apiJson(
          server.baseUrl,
          `/api/v1/spaces/${spaceId}/bots/bot_duojiao/fencing/check`,
          {
            method: 'POST',
            token,
            body: {
              leaseEpoch: 2,
              actionKind: 'cron',
              hostId: spaceId,
              automationId: 'auto_daily_brief',
              slotAt: '2026-12-17T09:00:00Z',
            },
          },
        );
        expect(claimDupCrossEpoch.status).toBe(200);
        expect(claimDupCrossEpoch.json.data).toMatchObject({
          allowed: false,
          duplicate: true,
          leaseEpoch: 2,
          claimedByEpoch: 1,
        });
      },
    );

    // PG schema & migration parity check
    expect(pgSchema.pgBotCronSlotClaims).toBeDefined();
    expect(
      PG_CORE_DDL_STATEMENTS.some((s) => s.includes('CREATE TABLE IF NOT EXISTS bot_cron_slot_claims')),
    ).toBe(true);
    expect(
      PG_CORE_DDL_STATEMENTS.some((s) => s.includes('snapshot_revision')),
    ).toBe(true);
  });

  it('derives authoritative botHome/ownerTag on switch, blocks escaped cwd, enforces 7-surface ACL isolation, and proxies /dsh-bots/rpc & /events securely', async () => {
    const upstream = await createWave1BMockUpstream(TEST_JWT_SECRET);
    try {
      await withTempCloudServer(
        {
          config: { subscriptionEnforce: false, jwtSecret: TEST_JWT_SECRET },
          customDrivers: { self_hosted_process: upstream.driver },
        },
        async ({ server }) => {
          const reg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
            method: 'POST',
            body: { username: 'acluser', email: 'acluser@example.com', password: 'password123' },
          });
          const token = reg.json.data.accessToken as string;
          const spacesRes = await apiJson(server.baseUrl, '/api/v1/spaces', { token });
          const spaceId = spacesRes.json.data.items[0].id as string;

          await apiJson(server.baseUrl, `/api/v1/spaces/${spaceId}/runtime/start`, {
            method: 'POST',
            token,
            body: {},
          });

          // Register authoritative bot placement (folder = 'duojiao')
          await apiJson(server.baseUrl, `/api/v1/spaces/${spaceId}/bots/bot_duojiao/placement`, {
            method: 'PUT',
            token,
            body: {
              folder: 'duojiao',
              name: '剁椒',
              activeHostKind: 'local',
              activeHostId: 'dev_1',
              leaseEpoch: 1,
            },
          });

          // Create one ordinary user chat session
          const normalCreated = await apiJson(
            server.baseUrl,
            `/api/v1/spaces/${spaceId}/sessions`,
            { method: 'POST', token, body: { title: '普通对话' } },
          );
          const normalSessionId = normalCreated.json.data.sessionId as string;
          upstream.upstreamSessions.set(normalSessionId, {
            sessionId: normalSessionId,
            title: '普通对话',
            cwd: '/home/wisle/.dsh/workspace',
            events: [{ seq: 0, type: 'user/message', time: Date.now(), data: { text: 'hello' } }],
          });

          // Start Bot switch local -> cloud-sandbox
          const opId = 'sw_bot_acl_01';
          const rootDigest = sha256Hex('duojiao-root-v1');
          const botSessionId = 'ses_duojiao_home_cloud_1';
          await apiJson(server.baseUrl, `/api/v1/spaces/${spaceId}/switches`, {
            method: 'POST',
            token,
            body: {
              operationId: opId,
              resourceKind: 'bot',
              resourceId: 'bot_duojiao',
              sourceHost: { kind: 'local', hostId: 'dev_1' },
              sourceEpoch: 1,
              targetHost: { kind: 'cloud-sandbox', spaceId, instanceId: 'sbx_w1b_1' },
              preallocatedTargetIds: { rawSessionId: botSessionId, botFolder: 'duojiao' },
            },
          });
          await apiJson(server.baseUrl, `/api/v1/spaces/${spaceId}/switches/${opId}/seal`, {
            method: 'POST',
            token,
            body: { rootDigest },
          });

          // 1. Escaped cwd MUST be rejected with 403 AUTH_FORBIDDEN!
          const escapedPrepare = await apiJson(
            server.baseUrl,
            `/api/v1/spaces/${spaceId}/switches/${opId}/prepare`,
            {
              method: 'POST',
              token,
              body: {
                verifiedReceipt: {
                  ok: true,
                  verified: true,
                  operationId: opId,
                  rawSessionId: botSessionId,
                  rootDigest,
                  targetMode: 'cloud-sandbox',
                  targetInstanceId: 'sbx_w1b_1',
                  cwd: '/home/wisle/.dsh/workspace', // not /home/wisle/.dsh/data/bots/duojiao!
                },
              },
            },
          );
          expect(escapedPrepare.status).toBe(403);
          expect(escapedPrepare.json.error.code).toBe('AUTH_FORBIDDEN');

          const traversalPrepare = await apiJson(
            server.baseUrl,
            `/api/v1/spaces/${spaceId}/switches/${opId}/prepare`,
            {
              method: 'POST',
              token,
              body: {
                verifiedReceipt: {
                  ok: true,
                  verified: true,
                  operationId: opId,
                  rawSessionId: botSessionId,
                  rootDigest,
                  targetMode: 'cloud-sandbox',
                  targetInstanceId: 'sbx_w1b_1',
                  cwd: '/home/wisle/.dsh/data/bots/../sessions',
                },
              },
            },
          );
          expect([403, 422]).toContain(traversalPrepare.status);

          // 2. Valid authoritative botHome prepares cleanly; client omitting ownerTag STILL gets authoritative 'dsh-bots:home'
          const validPrepare = await apiJson(
            server.baseUrl,
            `/api/v1/spaces/${spaceId}/switches/${opId}/prepare`,
            {
              method: 'POST',
              token,
              body: {
                verifiedReceipt: {
                  ok: true,
                  verified: true,
                  operationId: opId,
                  rawSessionId: botSessionId,
                  rootDigest,
                  targetMode: 'cloud-sandbox',
                  targetInstanceId: 'sbx_w1b_1',
                  cwd: '/home/wisle/.dsh/data/bots/duojiao',
                },
                sessionMetadata: {
                  title: '剁椒 · 你刚刚加入团队',
                  // Deliberately spoof empty/ordinary ownerTag -> server must override to dsh-bots:home!
                  ownerTag: 'user:ordinary',
                },
              },
            },
          );
          expect(validPrepare.status).toBe(200);

          // Commit bot switch (leaseEpoch 1 -> 2, snapshotRevision 1 -> 2)
          const commitRes = await apiJson(
            server.baseUrl,
            `/api/v1/spaces/${spaceId}/switches/${opId}/commit`,
            { method: 'POST', token },
          );
          expect(commitRes.status).toBe(200);
          expect(commitRes.json.data.leaseEpoch).toBe(2);
          expect(commitRes.json.data.placement.snapshotRevision).toBe(2);

          // Register bot session in mock upstream as well to test upstream merge filtering!
          upstream.upstreamSessions.set(botSessionId, {
            sessionId: botSessionId,
            title: '剁椒 · 你刚刚加入团队',
            ownerTag: 'dsh-bots:home',
            botId: 'bot_duojiao',
            cwd: '/home/wisle/.dsh/data/bots/duojiao',
            events: [{ seq: 0, type: 'assistant/message', time: Date.now(), data: { text: '剁椒已就位' } }],
          });

          // ==================== 7 ACCESS SURFACES ACL VERIFICATION ====================
          // Surface 1: session/list (REST + Proxy)
          const restSessionsPlain = await apiJson(
            server.baseUrl,
            `/api/v1/spaces/${spaceId}/sessions`,
            { token },
          );
          expect(
            (restSessionsPlain.json.data.items as Array<{ sessionId: string }>).map(
              (s) => s.sessionId,
            ),
          ).toEqual([normalSessionId]);

          const restSessionsManaged = await apiJson(
            server.baseUrl,
            `/api/v1/spaces/${spaceId}/sessions?includeManagedOwners=true`,
            { token },
          );
          const managedBotRow = (
            restSessionsManaged.json.data.items as Array<Record<string, unknown>>
          ).find((s) => s.sessionId === botSessionId);
          expect(managedBotRow).toMatchObject({
            sessionId: botSessionId,
            ownerTag: 'dsh-bots:home',
            botId: 'bot_duojiao',
            placementEpoch: 2,
            rootDigest,
            presentation: { owner: 'dsh-bots:home', title: '剁椒 · 你刚刚加入团队' },
          });

          const proxyListPlain = await apiJson(
            server.baseUrl,
            `/spaces/${spaceId}/api/session/list`,
            {
              method: 'POST',
              token,
              body: { type: 'client-request', rpcId: 'l1', method: 'session/list', payload: {} },
            },
          );
          const plainListIds = (
            proxyListPlain.json as unknown as {
              result: { value: { items: Array<{ sessionId: string }> } };
            }
          ).result.value.items.map((i) => i.sessionId);
          expect(plainListIds).toContain(normalSessionId);
          expect(plainListIds).not.toContain(botSessionId);

          const proxyListManaged = await apiJson(
            server.baseUrl,
            `/spaces/${spaceId}/api/session/list`,
            {
              method: 'POST',
              token,
              headers: { 'x-wisle-include-managed-owners': '1' },
              body: { type: 'client-request', rpcId: 'l2', method: 'session/list', payload: {} },
            },
          );
          const managedListItems = (
            proxyListManaged.json as unknown as {
              result: { value: { items: Array<Record<string, unknown>> } };
            }
          ).result.value.items;
          expect(managedListItems.some((i) => i.sessionId === botSessionId)).toBe(true);

          // Surface 4: session/search
          const searchPlain = await apiJson(
            server.baseUrl,
            `/spaces/${spaceId}/api/session/search`,
            {
              method: 'POST',
              token,
              body: {
                type: 'client-request',
                rpcId: 's1',
                method: 'session/search',
                payload: { query: '剁椒' },
              },
            },
          );
          expect(
            (
              searchPlain.json as unknown as {
                result: { value: { items: Array<{ sessionId: string }> } };
              }
            ).result.value.items.some((i) => i.sessionId === botSessionId),
          ).toBe(false);

          const searchManaged = await apiJson(
            server.baseUrl,
            `/spaces/${spaceId}/api/session/search`,
            {
              method: 'POST',
              token,
              body: {
                type: 'client-request',
                rpcId: 's2',
                method: 'session/search',
                payload: { query: '剁椒', includeManagedOwners: true },
              },
            },
          );
          expect(
            (
              searchManaged.json as unknown as {
                result: { value: { items: Array<{ sessionId: string }> } };
              }
            ).result.value.items.some((i) => i.sessionId === botSessionId),
          ).toBe(true);

          // Surface 5: session/projections
          const projPlain = await apiJson(
            server.baseUrl,
            `/spaces/${spaceId}/api/session/projections`,
            {
              method: 'POST',
              token,
              body: {
                type: 'client-request',
                rpcId: 'p1',
                method: 'session/projections',
                payload: { sessionId: botSessionId },
              },
            },
          );
          expect(
            (projPlain.json as unknown as { result: { value: unknown } }).result.value,
          ).toBeNull();

          const projManaged = await apiJson(
            server.baseUrl,
            `/spaces/${spaceId}/api/session/projections`,
            {
              method: 'POST',
              token,
              body: {
                type: 'client-request',
                rpcId: 'p2',
                method: 'session/projections',
                payload: { sessionId: botSessionId, includeManagedOwners: true },
              },
            },
          );
          expect(
            (
              projManaged.json as unknown as {
                result: { value: { values: { presentation: { owner: string } } } };
              }
            ).result.value.values.presentation.owner,
          ).toBe('dsh-bots:home');

          // Surface 7: Direct HTTP read/write
          const directPlain = await apiJson(
            server.baseUrl,
            `/spaces/${spaceId}/api/session/events`,
            {
              method: 'POST',
              token,
              body: {
                type: 'client-request',
                rpcId: 'd1',
                method: 'session/events',
                payload: { sessionId: botSessionId },
              },
            },
          );
          expect(
            (directPlain.json as unknown as { result: { ok: boolean; error: { code: string } } })
              .result,
          ).toMatchObject({ ok: false, error: { code: 'session/not-found' } });

          const directManaged = await apiJson(
            server.baseUrl,
            `/spaces/${spaceId}/api/session/events`,
            {
              method: 'POST',
              token,
              headers: { 'x-wisle-include-managed-owners': '1' },
              body: {
                type: 'client-request',
                rpcId: 'd2',
                method: 'session/events',
                payload: { sessionId: botSessionId },
              },
            },
          );
          expect(
            (directManaged.json as unknown as { result: { ok: boolean; value: { sessionId: string } } })
              .result,
          ).toMatchObject({ ok: true, value: { sessionId: botSessionId } });

          // Surfaces 2, 3, 6, 7 over WebSocket Mux: workspace/follow, session/control, sessionStatus/follow, session/follow
          const wsUrl = `${server.baseUrl.replace(/^http/, 'ws')}/spaces/${spaceId}/api/remote.mux`;
          const ws = new WebSocket(wsUrl, ['wisle.v1', `bearer.${token}`]);
          try {
            await waitForWsOpen(ws);

            // Surface 2: workspace/follow (plain hides botSessionId, managed includes it)
            ws.send(JSON.stringify({ type: 'open', streamId: 'ws_plain', endpoint: 'workspace/follow', payload: {} }));
            const wsPlainFrame = await waitForMatchingWsFrame(ws, (m) => m.streamId === 'ws_plain');
            const wsPlainAllIds = (
              (wsPlainFrame.value as { value: { items: Array<{ sessionIds: string[] }> } }).value.items
            ).flatMap((w) => w.sessionIds);
            expect(wsPlainAllIds).toContain(normalSessionId);
            expect(wsPlainAllIds).not.toContain(botSessionId);

            ws.send(
              JSON.stringify({
                type: 'open',
                streamId: 'ws_managed',
                endpoint: 'workspace/follow',
                payload: { includeManagedOwners: true },
              }),
            );
            const wsManagedFrame = await waitForMatchingWsFrame(ws, (m) => m.streamId === 'ws_managed');
            const wsManagedAllIds = (
              (wsManagedFrame.value as { value: { items: Array<{ sessionIds: string[] }> } }).value.items
            ).flatMap((w) => w.sessionIds);
            expect(wsManagedAllIds).toContain(botSessionId);

            // Surface 3: session/control (plain hides botSessionId, managed includes it)
            ws.send(JSON.stringify({ type: 'open', streamId: 'ctrl_plain', endpoint: 'session/control', payload: {} }));
            const ctrlPlainFrame = await waitForMatchingWsFrame(ws, (m) => m.streamId === 'ctrl_plain');
            const ctrlPlainKeys = Object.keys(
              (ctrlPlainFrame.value as { value: { projections: Record<string, unknown> } }).value
                .projections,
            );
            expect(ctrlPlainKeys).toContain(normalSessionId);
            expect(ctrlPlainKeys).not.toContain(botSessionId);

            ws.send(
              JSON.stringify({
                type: 'open',
                streamId: 'ctrl_managed',
                endpoint: 'session/control',
                payload: { includeManagedOwners: true },
              }),
            );
            const ctrlManagedFrame = await waitForMatchingWsFrame(ws, (m) => m.streamId === 'ctrl_managed');
            const ctrlManagedKeys = Object.keys(
              (ctrlManagedFrame.value as { value: { projections: Record<string, unknown> } }).value
                .projections,
            );
            expect(ctrlManagedKeys).toContain(botSessionId);

            // Surface 6: sessionStatus/follow (plain only receives normalSessionId, NOT botSessionId)
            ws.send(JSON.stringify({ type: 'open', streamId: 'stat_plain', endpoint: 'sessionStatus/follow', payload: {} }));
            const statFrame = await waitForMatchingWsFrame(ws, (m) => m.streamId === 'stat_plain');
            expect((statFrame.value as { sessionId: string }).sessionId).toBe(normalSessionId);

            // Surface 7 (WS): session/follow plain rejects botSessionId, managed succeeds
            ws.send(
              JSON.stringify({
                type: 'open',
                streamId: 'follow_plain',
                endpoint: 'session/follow',
                payload: { address: { sessionId: botSessionId } },
              }),
            );
            const followPlainErr = await waitForMatchingWsFrame(ws, (m) => m.streamId === 'follow_plain');
            expect(followPlainErr).toMatchObject({
              type: 'error',
              error: { code: 'session/not-found' },
            });

            ws.send(
              JSON.stringify({
                type: 'open',
                streamId: 'follow_managed',
                endpoint: 'session/follow',
                payload: { address: { sessionId: botSessionId }, includeManagedOwners: true },
              }),
            );
            const followManagedSnap = await waitForMatchingWsFrame(
              ws,
              (m) => m.streamId === 'follow_managed',
            );
            expect(followManagedSnap).toMatchObject({
              type: 'item',
              value: { type: 'snapshot', header: { id: botSessionId } },
            });
          } finally {
            ws.close();
          }

          // ==================== TRUSTED BOT PROXY (/spaces/:spaceId/dsh-bots/*) ====================
          // 1. Unauthenticated rejected with 401
          const unauthRpc = await fetch(`${server.baseUrl}/spaces/${spaceId}/dsh-bots/rpc`, {
            method: 'POST',
            headers: { 'content-type': 'application/json' },
            body: JSON.stringify({ method: 'bots.list', params: {} }),
          });
          expect(unauthRpc.status).toBe(401);

          // 2. Non-allowlisted dangerous method rejected with 403 AUTH_FORBIDDEN
          const deniedRpc = await apiJson(server.baseUrl, `/spaces/${spaceId}/dsh-bots/rpc`, {
            method: 'POST',
            token,
            body: { method: 'internal.execShell', params: { cmd: 'id' } },
          });
          expect(deniedRpc.status).toBe(403);
          expect(deniedRpc.json.error.code).toBe('AUTH_FORBIDDEN');
          expect(upstream.botRpcCalls.length).toBe(0);

          // 3. Allowlisted RPC strips external JWT/Cookie & forged headers, injects trusted internal identity + placement epoch/revision
          const allowedRpcRes = await fetch(`${server.baseUrl}/spaces/${spaceId}/dsh-bots/rpc`, {
            method: 'POST',
            headers: {
              'content-type': 'application/json',
              authorization: `Bearer ${token}`,
              cookie: 'session=secret-cookie-must-never-leak',
              'x-wisle-trusted-actor-id': 'spoofed_attacker',
              'x-wisle-internal-token': 'spoofed_token',
            },
            body: JSON.stringify({ method: 'bots.list', params: { botId: 'bot_duojiao' } }),
          });
          expect(allowedRpcRes.status).toBe(200);
          const allowedRpcJson = (await allowedRpcRes.json()) as Record<string, unknown>;
          expect(allowedRpcJson.ok).toBe(true);
          expect(allowedRpcJson.receivedEpoch).toBe('2');
          expect(allowedRpcJson.receivedRevision).toBe('2');
          expect(upstream.botRpcCalls.length).toBe(1);

          const forwardedHeaders = upstream.botRpcCalls[0]!.headers;
          expect(forwardedHeaders.authorization).toBeUndefined();
          expect(forwardedHeaders.cookie).toBeUndefined();
          expect(forwardedHeaders[SANDBOX_INTERNAL_TOKEN_HEADER]).toBe(
            deriveSandboxInternalToken({ jwtSecret: TEST_JWT_SECRET }, spaceId),
          );
          expect(forwardedHeaders[SANDBOX_SPACE_ID_HEADER]).toBe(spaceId);
          expect(forwardedHeaders[G1_WHALE_CONTRACT.botProxyRoutes.trustedActorHeader]).toBe(
            reg.json.data.user.id,
          );
          expect(forwardedHeaders[G1_WHALE_CONTRACT.botProxyRoutes.trustedOwnerHeader]).toBe(
            reg.json.data.user.id,
          );
          expect(forwardedHeaders[G1_WHALE_CONTRACT.botProxyRoutes.placementEpochHeader]).toBe('2');
          expect(forwardedHeaders[G1_WHALE_CONTRACT.botProxyRoutes.snapshotRevisionHeader]).toBe('2');

          // 4. GET /spaces/:spaceId/dsh-bots/events streams SSE unbuffered with stripped cookies/JWT and trusted headers
          const sseRes = await fetch(
            `${server.baseUrl}/spaces/${spaceId}/dsh-bots/events?botId=bot_duojiao`,
            {
              method: 'GET',
              headers: {
                authorization: `Bearer ${token}`,
                cookie: 'session=secret-cookie-must-never-leak',
              },
            },
          );
          expect(sseRes.status).toBe(200);
          expect(sseRes.headers.get('content-type')).toContain('text/event-stream');
          expect(sseRes.headers.get('x-accel-buffering')).toBe('no');
          expect(sseRes.headers.get('cache-control')).toBe('no-store');
          const sseBody = await sseRes.text();
          expect(sseBody).toContain('event: bots:changed');
          expect(sseBody).toContain('"bot_duojiao"');

          expect(upstream.botSseCalls.length).toBe(1);
          const sseHeaders = upstream.botSseCalls[0]!.headers;
          expect(sseHeaders.authorization).toBeUndefined();
          expect(sseHeaders.cookie).toBeUndefined();
          expect(sseHeaders[SANDBOX_INTERNAL_TOKEN_HEADER]).toBe(
            deriveSandboxInternalToken({ jwtSecret: TEST_JWT_SECRET }, spaceId),
          );
          expect(sseHeaders[G1_WHALE_CONTRACT.botProxyRoutes.placementEpochHeader]).toBe('2');
          expect(sseHeaders[G1_WHALE_CONTRACT.botProxyRoutes.snapshotRevisionHeader]).toBe('2');
        },
      );
    } finally {
      await upstream.close();
    }
  });

  it('completes Bot state-stage -> state-activate -> export-active (with whaleDomain) loop and symmetrically filters incremental session/control projection frames', async () => {
    const stateStageCalls: Array<{
      headers: http.IncomingHttpHeaders;
      body: Record<string, unknown>;
    }> = [];
    const stateActivateCalls: Array<{
      headers: http.IncomingHttpHeaders;
      body: Record<string, unknown>;
    }> = [];
    const stateExportCalls: Array<{
      headers: http.IncomingHttpHeaders;
      body: Record<string, unknown>;
    }> = [];

    const stagedBotFiles = new Map<
      string,
      { botId: string; botHomeRel: string; rootDigest: string; files: Array<{ relPath: string; sha256: string; bytes: number; contentBase64: string }> }
    >();
    const activeBotFiles = new Map<
      string,
      { botId: string; botHomeRel: string; files: Map<string, { relPath: string; sha256: string; bytes: number; contentBase64: string }> }
    >();
    const stagedSessions = new Map<
      string,
      { sessionId: string; cwd: string; rootDigest: string; events: Array<Record<string, unknown>> }
    >();
    const liveSessions = new Map<
      string,
      { sessionId: string; cwd: string; title: string; events: Array<Record<string, unknown>> }
    >();

    const checkInternalAuth = (req: http.IncomingMessage, res: http.ServerResponse): boolean => {
      const spaceId = String(req.headers[SANDBOX_SPACE_ID_HEADER] || '');
      const expected = spaceId
        ? deriveSandboxInternalToken({ jwtSecret: TEST_JWT_SECRET }, spaceId)
        : '';
      if (!spaceId || req.headers[SANDBOX_INTERNAL_TOKEN_HEADER] !== expected) {
        res.writeHead(401, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ ok: false, code: 'INTERNAL_AUTH_REQUIRED' }));
        return false;
      }
      return true;
    };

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

        if (req.method === 'POST' && urlPath === '/_wisle/sessions/materialize') {
          if (!checkInternalAuth(req, res)) return;
          const opId = String(body.operationId || '');
          const sid = String(body.sessionId || '');
          const cwd = String(body.cwd || '/home/wisle/.dsh/data/bots/duojiao');
          const rootDigest = String(body.rootDigest || '');
          stagedSessions.set(opId, {
            sessionId: sid,
            cwd,
            rootDigest,
            events: Array.isArray(body.events) ? (body.events as Array<Record<string, unknown>>) : [],
          });
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(
            JSON.stringify({
              ok: true,
              verified: true,
              staged: true,
              operationId: opId,
              rawSessionId: sid,
              sessionId: sid,
              rootDigest,
              targetMode: String(body.targetMode || 'cloud-sandbox'),
              targetInstanceId: String(body.targetInstanceId || 'sbx_bot_e2e_1'),
              cwd,
              eventCount: Array.isArray(body.events) ? body.events.length : 0,
              attachmentCount: 0,
            }),
          );
          return;
        }

        if (req.method === 'POST' && urlPath === '/_wisle/sessions/activate') {
          if (!checkInternalAuth(req, res)) return;
          const opId = String(body.operationId || '');
          const staged = stagedSessions.get(opId);
          if (!staged) {
            res.writeHead(404, { 'content-type': 'application/json' });
            res.end(JSON.stringify({ ok: false, error: 'staging not found' }));
            return;
          }
          liveSessions.set(staged.sessionId, {
            sessionId: staged.sessionId,
            cwd: staged.cwd,
            title: '剁椒 Home',
            events: [...staged.events],
          });
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(
            JSON.stringify({
              ok: true,
              verified: true,
              activated: true,
              operationId: opId,
              rawSessionId: staged.sessionId,
              sessionId: staged.sessionId,
              cwd: staged.cwd,
              leaseEpoch: Number(body.leaseEpoch || 2),
              rootDigest: staged.rootDigest,
            }),
          );
          return;
        }

        if (req.method === 'POST' && urlPath === '/_wisle/bots/state-stage') {
          if (!checkInternalAuth(req, res)) return;
          stateStageCalls.push({ headers: req.headers, body });
          const opId = String(body.operationId || '');
          const botId = String(body.botId || '');
          const botHomeRel = String(body.botHomeRel || '');
          const rootDigest = String(body.rootDigest || '');
          const files = (Array.isArray(body.files) ? body.files : []).map((f) => {
            const rec = f as Record<string, unknown>;
            const contentBase64 = String(rec.contentBase64 || '');
            const buf = Buffer.from(contentBase64, 'base64');
            return {
              relPath: String(rec.relPath || ''),
              sha256: String(rec.sha256 || '').toLowerCase(),
              bytes: buf.byteLength,
              contentBase64,
            };
          });
          stagedBotFiles.set(opId, { botId, botHomeRel, rootDigest, files });
          const contentDigest = sha256Hex(
            JSON.stringify(files.map((f) => `${f.relPath}:${f.sha256}`).sort()),
          );
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(
            JSON.stringify({
              ok: true,
              verified: true,
              staged: true,
              operationId: opId,
              botId,
              botHomeRel,
              botHomeDir: `/home/wisle/.dsh/${botHomeRel}`,
              rootDigest,
              contentDigest,
              fileCount: files.length,
            }),
          );
          return;
        }

        if (req.method === 'POST' && urlPath === '/_wisle/bots/state-activate') {
          if (!checkInternalAuth(req, res)) return;
          stateActivateCalls.push({ headers: req.headers, body });
          const opId = String(body.operationId || '');
          const staged = stagedBotFiles.get(opId);
          if (!staged) {
            res.writeHead(404, { 'content-type': 'application/json' });
            res.end(JSON.stringify({ ok: false, error: 'bot staging not found' }));
            return;
          }
          const fileMap = new Map<
            string,
            { relPath: string; sha256: string; bytes: number; contentBase64: string }
          >();
          for (const f of staged.files) {
            fileMap.set(f.relPath, f);
          }
          activeBotFiles.set(staged.botId, {
            botId: staged.botId,
            botHomeRel: staged.botHomeRel,
            files: fileMap,
          });
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(
            JSON.stringify({
              ok: true,
              verified: true,
              activated: true,
              operationId: opId,
              botId: staged.botId,
              botHomeRel: staged.botHomeRel,
              botHomeDir: `/home/wisle/.dsh/${staged.botHomeRel}`,
              leaseEpoch: Number(body.leaseEpoch || 2),
              rootDigest: staged.rootDigest,
              fileCount: staged.files.length,
            }),
          );
          return;
        }

        if (req.method === 'POST' && urlPath === '/_wisle/sessions/export-active') {
          if (!checkInternalAuth(req, res)) return;
          const sid = String(body.sessionId || '');
          const live = liveSessions.get(sid);
          if (!live) {
            res.writeHead(404, { 'content-type': 'application/json' });
            res.end(JSON.stringify({ ok: false, code: 'SESSION_NOT_FOUND' }));
            return;
          }
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(
            JSON.stringify({
              ok: true,
              sessionId: live.sessionId,
              rawSessionId: live.sessionId,
              cwd: live.cwd,
              title: live.title,
              createdAtMs: 1_750_000_000_000,
              updatedAtMs: 1_750_000_005_000,
              tailSeq: live.events.length - 1,
              eventCount: live.events.length,
              attachmentCount: 0,
              rootDigest: sha256Hex(JSON.stringify(live.events)),
              frozen: Boolean(body.freezeOperationId),
              events: live.events,
              attachments: [],
              blobs: {},
            }),
          );
          return;
        }

        if (req.method === 'POST' && urlPath === '/_wisle/bots/state-export') {
          if (!checkInternalAuth(req, res)) return;
          stateExportCalls.push({ headers: req.headers, body });
          const botId = String(body.botId || '');
          const active = activeBotFiles.get(botId);
          if (!active) {
            res.writeHead(404, { 'content-type': 'application/json' });
            res.end(JSON.stringify({ ok: false, code: 'BOT_NOT_FOUND' }));
            return;
          }
          const files = Array.from(active.files.values());
          const botStateDigest = sha256Hex(
            JSON.stringify(files.map((f) => `${f.relPath}:${f.sha256}`).sort()),
          );
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(
            JSON.stringify({
              ok: true,
              botId: active.botId,
              botHomeRel: active.botHomeRel,
              botStateDigest,
              files,
            }),
          );
          return;
        }

        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ ok: true }));
      });
    });

    const wss = new WebSocketServer({ server, path: '/api/remote.mux' });
    wss.on('connection', (ws) => {
      ws.on('message', (raw) => {
        const msg = JSON.parse(raw.toString()) as {
          type?: string;
          streamId?: string;
          endpoint?: string;
        };
        if (msg.type === 'open' && msg.endpoint === 'session/control' && msg.streamId) {
          // 1. Send baseline
          ws.send(
            JSON.stringify({
              type: 'item',
              streamId: msg.streamId,
              value: { type: 'baseline', value: { projections: {} } },
            }),
          );
          // 2. Push incremental projection for an UNREGISTERED managed Bot session (not in DB blockedIds!)
          ws.send(
            JSON.stringify({
              type: 'item',
              streamId: msg.streamId,
              value: {
                type: 'projection',
                sessionId: 'ses_stealth_managed_bot_inc',
                changes: {
                  title: 'Stealth Bot Incremental',
                  presentation: { owner: 'dsh-bots:home', title: 'Stealth Bot Incremental' },
                },
              },
            }),
          );
          // 3. Push incremental projection for a plain user session
          ws.send(
            JSON.stringify({
              type: 'item',
              streamId: msg.streamId,
              value: {
                type: 'projection',
                sessionId: 'ses_plain_user_inc',
                changes: {
                  title: 'Plain User Incremental',
                  presentation: { title: 'Plain User Incremental' },
                },
              },
            }),
          );
        }
      });
    });

    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const addr = server.address();
    const port = typeof addr === 'object' && addr ? addr.port : 0;
    const upstreamBaseUrl = `http://127.0.0.1:${port}`;

    const customDriver: SandboxDriver = {
      mode: 'self_hosted_process',
      async start(input) {
        return {
          runnerId: 'sbx_bot_e2e_1',
          spaceId: input.spaceId,
          executionMode: 'self_hosted_process',
          executionOwnerId: input.executionOwnerId,
          actorUserId: input.actorUserId,
          state: 'running',
          targetDeviceId: null,
          port,
          upstreamBaseUrl,
          lastActiveAtMs: Date.now(),
        };
      },
      async stop(spaceId) {
        return {
          runnerId: 'sbx_bot_e2e_1',
          spaceId,
          executionMode: 'self_hosted_process',
          executionOwnerId: '',
          actorUserId: '',
          state: 'stopped',
          targetDeviceId: null,
          lastActiveAtMs: Date.now(),
        };
      },
      async wake(spaceId, actorUserId) {
        return {
          runnerId: 'sbx_bot_e2e_1',
          spaceId,
          executionMode: 'self_hosted_process',
          executionOwnerId: actorUserId,
          actorUserId,
          state: 'running',
          targetDeviceId: null,
          port,
          upstreamBaseUrl,
          lastActiveAtMs: Date.now(),
        };
      },
    };

    try {
      await withTempCloudServer(
        {
          config: { subscriptionEnforce: false, jwtSecret: TEST_JWT_SECRET },
          customDrivers: { self_hosted_process: customDriver },
        },
        async ({ server: cloudServer }) => {
          const reg = await apiJson(cloudServer.baseUrl, '/api/v1/auth/register', {
            method: 'POST',
            body: {
              username: 'botloopuser',
              email: 'botloop@example.com',
              password: 'password123',
            },
          });
          expect(reg.status).toBe(201);
          const token = reg.json.data.accessToken as string;
          const spacesRes = await apiJson(cloudServer.baseUrl, '/api/v1/spaces', { token });
          const spaceId = spacesRes.json.data.items[0].id as string;

          // Seed Bot placement on local at epoch 1
          const putBot = await apiJson(
            cloudServer.baseUrl,
            `/api/v1/spaces/${spaceId}/bots/bot_duojiao/placement`,
            {
              method: 'PUT',
              token,
              body: {
                folder: 'duojiao',
                name: '剁椒',
                activeHostKind: 'local',
                activeHostId: 'dev_local_1',
                leaseEpoch: 1,
                homeLogicalChatId: 'lchat_dj_1',
              },
            },
          );
          expect(putBot.status).toBe(201);

          // Start cloud sandbox runtime
          const rtStart = await apiJson(
            cloudServer.baseUrl,
            `/api/v1/spaces/${spaceId}/runtime/start`,
            { method: 'POST', token, body: {} },
          );
          expect(rtStart.status).toBe(200);

          // 1. Create -> Seal -> Prepare (with whaleDomain files) -> Commit
          const opId = 'sw_bot_state_loop_1';
          const rawSessionId = 'ses_cloud_dj_loop_1';
          const rootDigest = sha256Hex('bot-duojiao-root-v1');

          const soulText = '# SOUL\nAlways verify before commit.\n';
          const notesV1Text = '# NOTES\nInitial note from local.\n';
          const soulBuf = Buffer.from(soulText, 'utf8');
          const notesV1Buf = Buffer.from(notesV1Text, 'utf8');

          const createSw = await apiJson(cloudServer.baseUrl, `/api/v1/spaces/${spaceId}/switches`, {
            method: 'POST',
            token,
            body: {
              operationId: opId,
              resourceKind: 'bot',
              resourceId: 'bot_duojiao',
              sourceHost: { kind: 'local', hostId: 'dev_local_1' },
              sourceEpoch: 1,
              targetHost: { kind: 'cloud-sandbox', spaceId, instanceId: 'sbx_bot_e2e_1' },
              targetInstanceId: 'sbx_bot_e2e_1',
              preallocatedTargetIds: { rawSessionId, botFolder: 'duojiao', logicalChatId: 'lchat_dj_1' },
            },
          });
          expect(createSw.status).toBe(201);

          const sealSw = await apiJson(
            cloudServer.baseUrl,
            `/api/v1/spaces/${spaceId}/switches/${opId}/seal`,
            {
              method: 'POST',
              token,
              body: { rootDigest, tailSeq: 0 },
            },
          );
          expect(sealSw.status).toBe(200);

          const prepareSw = await apiJson(
            cloudServer.baseUrl,
            `/api/v1/spaces/${spaceId}/switches/${opId}/prepare`,
            {
              method: 'POST',
              token,
              body: {
                materializeOnSandbox: true,
                staging: true,
                rootDigest,
                rootManifest: {
                  specVersion: 1,
                  whaleDomain: {
                    files: [
                      {
                        relPath: 'SOUL.md',
                        sha256: createHash('sha256').update(soulBuf).digest('hex'),
                        contentBase64: soulBuf.toString('base64'),
                      },
                      {
                        relPath: 'NOTES.md',
                        sha256: createHash('sha256').update(notesV1Buf).digest('hex'),
                        contentBase64: notesV1Buf.toString('base64'),
                      },
                    ],
                  },
                },
                materializePayload: {
                  title: '剁椒 Home',
                  events: [
                    { seq: 0, type: 'message/user', time: 1_750_000_000_100, data: { text: 'hello' } },
                  ],
                },
                sessionMetadata: {
                  title: '剁椒 Home',
                  botId: 'bot_duojiao',
                  botFolder: 'duojiao',
                  logicalChatId: 'lchat_dj_1',
                },
              },
            },
          );
          expect(prepareSw.status).toBe(200);
          expect(stateStageCalls).toHaveLength(1);
          expect(stateStageCalls[0]!.body.botId).toBe('bot_duojiao');
          expect(stateStageCalls[0]!.body.botHomeRel).toBe('data/bots/duojiao');
          expect(stateStageCalls[0]!.headers[SANDBOX_INTERNAL_TOKEN_HEADER]).toBe(
            deriveSandboxInternalToken({ jwtSecret: TEST_JWT_SECRET }, spaceId),
          );

          const commitSw = await apiJson(
            cloudServer.baseUrl,
            `/api/v1/spaces/${spaceId}/switches/${opId}/commit`,
            { method: 'POST', token, body: {} },
          );
          expect(commitSw.status).toBe(200);
          expect(commitSw.json.data.activation.status).toBe('activated');
          expect(commitSw.json.data.activation.botStateStatus).toBe('activated');
          expect(stateActivateCalls).toHaveLength(1);
          expect(stateActivateCalls[0]!.body.botId).toBe('bot_duojiao');
          expect(stateActivateCalls[0]!.body.leaseEpoch).toBe(2);

          // 2. Simulate cloud-side mutation to NOTES.md and new conversation turn
          const notesV2Text = '# NOTES\nInitial note from local.\nCloud appended insight.\n';
          const notesV2Buf = Buffer.from(notesV2Text, 'utf8');
          const notesV2Sha = createHash('sha256').update(notesV2Buf).digest('hex');
          activeBotFiles.get('bot_duojiao')!.files.set('NOTES.md', {
            relPath: 'NOTES.md',
            sha256: notesV2Sha,
            bytes: notesV2Buf.byteLength,
            contentBase64: notesV2Buf.toString('base64'),
          });
          liveSessions.get(rawSessionId)!.events.push({
            seq: 1,
            type: 'message/assistant',
            time: 1_750_000_004_000,
            data: { text: 'cloud reply after updating NOTES.md' },
          });

          // 3. Call export-active and verify whaleDomain is attached with latest cloud NOTES.md
          const exportActiveRes = await apiJson(
            cloudServer.baseUrl,
            `/api/v1/spaces/${spaceId}/sessions/${rawSessionId}/export-active`,
            { method: 'POST', token, body: {} },
          );
          expect(exportActiveRes.status).toBe(200);
          expect(stateExportCalls).toHaveLength(1);
          expect(stateExportCalls[0]!.body.botId).toBe('bot_duojiao');
          expect(stateExportCalls[0]!.body.botHomeRel).toBe('data/bots/duojiao');
          const whaleDomain = exportActiveRes.json.data.whaleDomain as {
            schemaVersion: number;
            botId: string;
            folder: string;
            name: string;
            homeLogicalChatId: string | null;
            sourceEpoch: number;
            botHomeRel: string;
            botStateDigest: string;
            files: Array<{ relPath: string; sha256: string; contentBase64: string }>;
          };
          expect(whaleDomain).toBeDefined();
          expect(whaleDomain.schemaVersion).toBe(1);
          expect(whaleDomain.botId).toBe('bot_duojiao');
          expect(whaleDomain.folder).toBe('duojiao');
          expect(whaleDomain.name).toBe('剁椒');
          expect(whaleDomain.homeLogicalChatId).toBe('lchat_dj_1');
          expect(whaleDomain.sourceEpoch).toBe(2);
          expect(whaleDomain.botHomeRel).toBe('data/bots/duojiao');
          const exportedNotes = whaleDomain.files.find((f) => f.relPath === 'NOTES.md');
          expect(exportedNotes?.sha256).toBe(notesV2Sha);
          expect(Buffer.from(exportedNotes!.contentBase64, 'base64').toString('utf8')).toBe(
            notesV2Text,
          );

          // 4. Verify incremental session/control projection frames filter managed Bot presentation.owner
          const wsUrl = `${cloudServer.baseUrl.replace(/^http/, 'ws')}/spaces/${spaceId}/api/remote.mux`;
          const ws = new WebSocket(wsUrl, ['wisle.v1', `bearer.${token}`]);
          await waitForWsOpen(ws);
          try {
            const receivedProjections: Array<{ sessionId: string }> = [];
            const gotPlain = new Promise<void>((resolve, reject) => {
              const timer = setTimeout(
                () => reject(new Error('Timed out waiting for plain incremental projection')),
                5000,
              );
              ws.on('message', (rawData) => {
                const parsed = JSON.parse(rawData.toString()) as {
                  streamId?: string;
                  value?: { type?: string; sessionId?: string };
                };
                if (parsed.streamId === 'ctrl_inc_plain' && parsed.value?.type === 'projection') {
                  receivedProjections.push({ sessionId: String(parsed.value.sessionId || '') });
                  if (parsed.value.sessionId === 'ses_plain_user_inc') {
                    clearTimeout(timer);
                    resolve();
                  }
                }
              });
            });

            ws.send(
              JSON.stringify({
                type: 'open',
                streamId: 'ctrl_inc_plain',
                endpoint: 'session/control',
                payload: {},
              }),
            );
            await gotPlain;
            expect(receivedProjections.map((p) => p.sessionId)).toEqual(['ses_plain_user_inc']);
            expect(receivedProjections.map((p) => p.sessionId)).not.toContain(
              'ses_stealth_managed_bot_inc',
            );
          } finally {
            ws.close();
          }
        },
      );
    } finally {
      await new Promise<void>((resolve) => {
        wss.close(() => {
          server.close(() => resolve());
        });
      });
    }
  });

  it('derives and strictly enforces authoritative botHome cwd against runtimeDescriptor.dshHomeDir (including Windows self-hosted paths)', () => {
    // Default container dshHome fallback
    expect(deriveAuthoritativeCloudBotHome('duojiao')).toBe('/home/wisle/.dsh/data/bots/duojiao');
    expect(
      assertAuthoritativeBotCwd('/home/wisle/.dsh/data/bots/duojiao', 'duojiao', 'cloud-sandbox'),
    ).toBe('/home/wisle/.dsh/data/bots/duojiao');
    expect(() =>
      assertAuthoritativeBotCwd('/home/wisle/.dsh/data/bots/other', 'duojiao', 'cloud-sandbox'),
    ).toThrow(/does not match authoritative cloud bot home/);

    // Custom self-hosted Windows dshHomeDir: exact match passes (with drive letter/slash normalization),
    // any other directory or mismatched default container path is strictly forbidden.
    const customWinHome = 'C:\\Users\\tester\\AppData\\Local\\Temp\\wisle-rt-home';
    expect(deriveAuthoritativeCloudBotHome('duojiao', customWinHome)).toBe(
      'C:/Users/tester/AppData/Local/Temp/wisle-rt-home/data/bots/duojiao',
    );
    expect(
      assertAuthoritativeBotCwd(
        'c:\\Users\\tester\\AppData\\Local\\Temp\\wisle-rt-home\\data\\bots\\duojiao',
        'duojiao',
        'cloud-sandbox',
        customWinHome,
      ),
    ).toBe('C:/Users/tester/AppData/Local/Temp/wisle-rt-home/data/bots/duojiao');

    expect(() =>
      assertAuthoritativeBotCwd(
        'C:\\Users\\tester\\AppData\\Local\\Temp\\wisle-rt-home\\workspace',
        'duojiao',
        'cloud-sandbox',
        customWinHome,
      ),
    ).toThrow(/does not match authoritative cloud bot home/);
    expect(() =>
      assertAuthoritativeBotCwd(
        '/home/wisle/.dsh/data/bots/duojiao',
        'duojiao',
        'cloud-sandbox',
        customWinHome,
      ),
    ).toThrow(/does not match authoritative cloud bot home/);
    expect(() =>
      assertAuthoritativeBotCwd(
        'C:\\Users\\tester\\AppData\\Local\\Temp\\wisle-rt-home\\data\\bots\\..\\duojiao',
        'duojiao',
        'cloud-sandbox',
        customWinHome,
      ),
    ).toThrow(/path traversal/);
  });
});
