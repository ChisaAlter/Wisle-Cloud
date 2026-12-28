import { createHash } from 'node:crypto';
import { createServer, type Server as HttpServer } from 'node:http';
import { gzipSync } from 'node:zlib';
import { describe, expect, it } from 'vitest';
import type { SandboxDriver, SandboxInstanceDescriptor } from '../src/modules/runtime/sandbox-driver.js';
import { apiJson, withTempCloudServer } from './helpers.js';

async function startMockSandboxUpstream(opts: {
  failBotActivate?: () => boolean;
  failSessionActivate?: () => boolean;
} = {}): Promise<{
  baseUrl: string;
  calls: string[];
  close(): Promise<void>;
}> {
  const calls: string[] = [];
  const server: HttpServer = createServer(async (req, res) => {
    const url = req.url || '/';
    calls.push(`${req.method} ${url}`);
    const chunks: Buffer[] = [];
    for await (const chunk of req) {
      chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
    }
    const rawBody = Buffer.concat(chunks).toString('utf8');
    const body = rawBody ? (JSON.parse(rawBody) as Record<string, unknown>) : {};

    if (url === '/api/models/catalog') {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(
        JSON.stringify({
          models: [
            { id: 'deepseek/deepseek-reasoner', provider: 'deepseek', model: 'deepseek-reasoner' },
          ],
        }),
      );
      return;
    }

    if (url === '/_wisle/sessions/materialize') {
      const cwd = (typeof body.cwd === 'string' && body.cwd) || '/home/wisle/.dsh/data/bots/yuyu';
      const targetInstanceId =
        (typeof body.targetInstanceId === 'string' && body.targetInstanceId) || 'inst_mock_1';
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(
        JSON.stringify({
          ok: true,
          verified: true,
          staged: body.staging === true,
          targetMode: body.targetMode,
          operationId: body.operationId,
          sessionId: body.sessionId,
          rawSessionId: body.sessionId,
          targetInstanceId,
          rootDigest: body.rootDigest,
          tailSeq: 0,
          cwd,
          verifiedAtMs: Date.now(),
        }),
      );
      return;
    }

    if (url === '/_wisle/bots/state-stage') {
      const botHomeRel =
        (typeof body.botHomeRel === 'string' && body.botHomeRel) || 'data/bots/yuyu';
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(
        JSON.stringify({
          ok: true,
          verified: true,
          staged: true,
          operationId: body.operationId,
          botId: body.botId,
          botHomeRel,
          botHomeDir: `/home/wisle/.dsh/${botHomeRel}`,
          rootDigest: body.rootDigest,
          contentDigest: body.rootDigest,
          fileCount: Array.isArray(body.files) ? body.files.length : 1,
        }),
      );
      return;
    }

    if (url === '/_wisle/sessions/activate') {
      if (opts.failSessionActivate?.()) {
        res.writeHead(409, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ ok: false, error: 'staging_already_promoted' }));
        return;
      }
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(
        JSON.stringify({
          ok: true,
          verified: true,
          activated: true,
          operationId: body.operationId,
          leaseEpoch: body.leaseEpoch,
          rawSessionId: 'ses_bot_yuyu_1',
          sessionId: 'ses_bot_yuyu_1',
          cwd: '/home/wisle/.dsh/data/bots/yuyu',
          rootDigest: body.rootDigest,
          targetInstanceId: body.targetInstanceId || 'inst_mock_1',
        }),
      );
      return;
    }

    if (url === '/_wisle/bots/state-activate') {
      if (opts.failBotActivate?.()) {
        res.writeHead(503, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ ok: false, error: 'bot_daemon_booting' }));
        return;
      }
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(
        JSON.stringify({
          ok: true,
          verified: true,
          activated: true,
          operationId: body.operationId,
          botId: body.botId,
          botHomeRel: 'data/bots/yuyu',
          botHomeDir: '/home/wisle/.dsh/data/bots/yuyu',
          leaseEpoch: body.leaseEpoch,
          rootDigest: body.rootDigest,
          fileCount: 1,
        }),
      );
      return;
    }

    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ ok: true }));
  });

  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
  const addr = server.address();
  const port = typeof addr === 'object' && addr ? addr.port : 0;
  return {
    baseUrl: `http://127.0.0.1:${port}`,
    calls,
    close: () => new Promise<void>((resolve) => server.close(() => resolve())),
  };
}

function createControllableDriver(
  mode: 'cloud_sandbox' | 'self_hosted_process',
  upstreamBaseUrl: string,
  stateRef: { state: SandboxInstanceDescriptor['state'] },
): SandboxDriver {
  return {
    mode,
    async start(input) {
      return {
        runnerId: `run_${input.spaceId}`,
        spaceId: input.spaceId,
        executionMode: mode,
        executionOwnerId: input.executionOwnerId,
        actorUserId: input.actorUserId,
        state: stateRef.state,
        targetDeviceId: input.targetDeviceId ?? null,
        upstreamBaseUrl,
        dshHomeDir: '/home/wisle/.dsh',
        lastActiveAtMs: Date.now(),
      };
    },
    async stop(spaceId) {
      return {
        runnerId: `run_${spaceId}`,
        spaceId,
        executionMode: mode,
        executionOwnerId: 'usr_none',
        actorUserId: 'usr_none',
        state: 'stopped',
        targetDeviceId: null,
        lastActiveAtMs: Date.now(),
      };
    },
    async wake(spaceId, actorUserId) {
      return {
        runnerId: `run_${spaceId}`,
        spaceId,
        executionMode: mode,
        executionOwnerId: actorUserId,
        actorUserId,
        state: stateRef.state,
        targetDeviceId: null,
        upstreamBaseUrl,
        dshHomeDir: '/home/wisle/.dsh',
        lastActiveAtMs: Date.now(),
      };
    },
  };
}

describe('Wisle-Cloud v2: capabilities, runtime/probe, sessions/ready & switch activation persistence', () => {
  it('exposes GET /api/v1/capabilities with protocolVersion 2.0 and all commercial features', async () => {
    await withTempCloudServer(
      {
        config: {
          serverMode: 'self-hosted',
          defaultExecutionMode: 'cloud_sandbox',
          cloudSandboxEnabled: true,
        },
      },
      async ({ server }) => {
        const res = await apiJson(server.baseUrl, '/api/v1/capabilities');
        expect(res.status).toBe(200);
        expect(res.json.ok).toBe(true);
        expect(res.json.data.protocolVersion).toBe('2.0');
        expect(res.json.data.isolationClass).toBe('docker');
        expect(res.json.data.supportedFeatures).not.toContain('readOpen');
        expect(res.json.data.sessionReadMode).toBe('legacyFollow');
        expect(res.json.data.features).toEqual({
          stagedRead: true,
          readOpen: false,
          executionSwitches: true,
          bots: true,
          worktrees: true,
          coldSnapshotExport: true,
          creditHold: true,
          scopedDataPlaneToken: true,
          tenantIsolation: true,
        });
        expect(res.json.data.supportedFeatures).toEqual(
          expect.arrayContaining([
            'stagedRead',
            'executionSwitches',
            'bots',
            'worktrees',
            'coldSnapshotExport',
            'creditHold',
            'scopedDataPlaneToken',
            'tenantIsolation',
          ]),
        );
      },
    );
  });

  it('supports OpenCode-style GET /runtime/probe across waiting, ready, and failed states', async () => {
    const mockUpstream = await startMockSandboxUpstream();
    const stateRef: { state: SandboxInstanceDescriptor['state'] } = { state: 'running' };
    try {
      await withTempCloudServer(
        {
          config: {
            serverMode: 'self-hosted',
            defaultExecutionMode: 'cloud_sandbox',
            cloudSandboxEnabled: true,
          },
          customDrivers: {
            cloud_sandbox: createControllableDriver('cloud_sandbox', mockUpstream.baseUrl, stateRef),
          },
        },
        async ({ server }) => {
          const reg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
            method: 'POST',
            body: {
              username: 'probe_user',
              email: 'probe@example.com',
              password: 'Password123!',
            },
          });
          expect(reg.status).toBe(201);
          const token = reg.json.data.accessToken as string;
          const spaceId = reg.json.data.defaultSpace.id as string;

          const signed = await apiJson(server.baseUrl, '/api/v1/capabilities', { token });
          expect(signed.status).toBe(200);
          expect(signed.json.data.features.executionSwitches).toBe(true);
          expect(signed.json.data.supportedFeatures).toContain('executionSwitches');

          // 1. Before start -> waiting
          const waitingProbe = await apiJson(
            server.baseUrl,
            `/api/v1/spaces/${spaceId}/runtime/probe`,
            { token },
          );
          expect(waitingProbe.status).toBe(200);
          expect(waitingProbe.json.data.state).toBe('waiting');
          expect(waitingProbe.json.data.protocolVersion).toBe('2.0');
          expect(waitingProbe.json.data.compatible).toBe(true);
          expect(waitingProbe.json.data.capabilities.stagedRead).toBe(true);
          expect(waitingProbe.json.data.capabilities.executionSwitches).toBe(true);
          expect(waitingProbe.json.data.modelCatalogReady).toBe(false);

          // 2. Start runtime -> ready with upstream catalog
          const started = await apiJson(
            server.baseUrl,
            `/api/v1/spaces/${spaceId}/runtime/start`,
            { method: 'POST', token, body: { mode: 'cloud_sandbox' } },
          );
          expect(started.status).toBe(200);

          const readyProbe = await apiJson(
            server.baseUrl,
            `/api/v1/spaces/${spaceId}/runtime/probe`,
            { token },
          );
          expect(readyProbe.status).toBe(200);
          expect(readyProbe.json.data.state).toBe('ready');
          expect(readyProbe.json.data.capabilities.executionSwitches).toBe(true);
          expect(readyProbe.json.data.modelCatalogReady).toBe(true);
          expect(readyProbe.json.data.defaultModelId).toBe('deepseek/deepseek-reasoner');
          expect(readyProbe.json.data.isolationClass).toBe('docker');

          // 3. Error state -> failed
          stateRef.state = 'error';
          await apiJson(server.baseUrl, `/api/v1/spaces/${spaceId}/runtime/stop`, {
            method: 'POST',
            token,
          });
          await apiJson(server.baseUrl, `/api/v1/spaces/${spaceId}/runtime/start`, {
            method: 'POST',
            token,
            body: { mode: 'cloud_sandbox' },
          });
          const failedProbe = await apiJson(
            server.baseUrl,
            `/api/v1/spaces/${spaceId}/runtime/probe`,
            { token },
          );
          expect(failedProbe.status).toBe(200);
          expect(failedProbe.json.data.state).toBe('failed');
          expect(failedProbe.json.data.capabilities.executionSwitches).toBe(true);
          expect(failedProbe.json.data.reasonCode).toBe('RUNTIME_ERROR');
        },
      );
    } finally {
      await mockUpstream.close();
    }
  });

  it('verifies GET /sessions/:sid/ready with stagedRead and non-null modelSelection projection', async () => {
    await withTempCloudServer(
      {
        config: {
          serverMode: 'self-hosted',
          cloudSandboxEnabled: true,
        },
      },
      async ({ server }) => {
        const reg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
          method: 'POST',
          body: {
            username: 'ready_user',
            email: 'ready@example.com',
            password: 'Password123!',
          },
        });
        const token = reg.json.data.accessToken as string;
        const spaceId = reg.json.data.defaultSpace.id as string;

        const created = await apiJson(server.baseUrl, `/api/v1/spaces/${spaceId}/sessions`, {
          method: 'POST',
          token,
          body: { title: 'Hydration Session' },
        });
        expect(created.status).toBe(201);
        const sessionId = created.json.data.sessionId as string;

        // 0. Session with ZERO model/selection events MUST NOT fabricate modelSelection from config.defaultModels
        const noModelReady = await apiJson(
          server.baseUrl,
          `/api/v1/spaces/${spaceId}/sessions/${sessionId}/ready`,
          { token },
        );
        expect(noModelReady.status).toBe(200);
        expect(noModelReady.json.data.ready).toBe(false);
        expect(noModelReady.json.data.state).toBe('waiting');
        expect(noModelReady.json.data.modelSelection).toBeNull();
        expect(noModelReady.json.data.reasonCode).toBe('MODEL_SELECTION_UNAVAILABLE');

        // Append user message (seq 0) + model/selection event (seq 1)
        const msg0 = await apiJson(
          server.baseUrl,
          `/api/v1/spaces/${spaceId}/sessions/${sessionId}/events`,
          {
            method: 'POST',
            token,
            body: {
              type: 'user/message',
              data: { text: 'hello' },
            },
          },
        );
        expect(msg0.status).toBe(201);

        const appended = await apiJson(
          server.baseUrl,
          `/api/v1/spaces/${spaceId}/sessions/${sessionId}/events`,
          {
            method: 'POST',
            token,
            body: {
              type: 'model/selection',
              data: { next: { provider: 'anthropic', model: 'claude-sonnet-4' } },
            },
          },
        );
        expect(appended.status).toBe(201);

        const readyRes = await apiJson(
          server.baseUrl,
          `/api/v1/spaces/${spaceId}/sessions/${sessionId}/ready`,
          { token },
        );
        expect(readyRes.status).toBe(200);
        expect(readyRes.json.data.ready).toBe(true);
        expect(readyRes.json.data.state).toBe('ready');
        expect(readyRes.json.data.modelCatalogReady).toBe(true);
        expect(readyRes.json.data.modelSelection).toEqual({
          provider: 'anthropic',
          model: 'claude-sonnet-4',
        });
        expect(readyRes.json.data.appliedSeq).toBeGreaterThanOrEqual(1);

        // Simulate a staging session (invisible to normal ready check, readable via ?stagedRead=true)
        if (server.ctx.dbHandle.dialect === 'sqlite') {
          server.ctx.dbHandle.rawSqlite
            .prepare(`UPDATE space_sessions SET visibility_state = 'staging' WHERE id = ?`)
            .run(sessionId);
        }

        const normalReady = await apiJson(
          server.baseUrl,
          `/api/v1/spaces/${spaceId}/sessions/${sessionId}/ready`,
          { token },
        );
        expect(normalReady.status).toBe(200);
        expect(normalReady.json.data.ready).toBe(false);
        expect(normalReady.json.data.state).toBe('waiting');
        expect(normalReady.json.data.reasonCode).toBe('SESSION_STAGING_ONLY');

        const stagedReady = await apiJson(
          server.baseUrl,
          `/api/v1/spaces/${spaceId}/sessions/${sessionId}/ready?stagedRead=true`,
          { token },
        );
        expect(stagedReady.status).toBe(200);
        expect(stagedReady.json.data.ready).toBe(true);
        expect(stagedReady.json.data.stagedRead).toBe(true);
        expect(stagedReady.json.data.stagedReadVerified).toBe(true);
        expect(stagedReady.json.data.modelSelection).toEqual({
          provider: 'anthropic',
          model: 'claude-sonnet-4',
        });

        // Restoring active state + appending a null model/selection ({ next: null, lastUsed: null })
        // MUST report MODEL_SELECTION_UNAVAILABLE and NOT fall back to older model/selection events!
        if (server.ctx.dbHandle.dialect === 'sqlite') {
          server.ctx.dbHandle.rawSqlite
            .prepare(`UPDATE space_sessions SET visibility_state = 'active' WHERE id = ?`)
            .run(sessionId);
        }
        const nullModelEvt = await apiJson(
          server.baseUrl,
          `/api/v1/spaces/${spaceId}/sessions/${sessionId}/events`,
          {
            method: 'POST',
            token,
            body: {
              type: 'model/selection',
              data: { next: null, lastUsed: null },
            },
          },
        );
        expect(nullModelEvt.status).toBe(201);
        const nullModelReady = await apiJson(
          server.baseUrl,
          `/api/v1/spaces/${spaceId}/sessions/${sessionId}/ready`,
          { token },
        );
        expect(nullModelReady.status).toBe(200);
        expect(nullModelReady.json.data.ready).toBe(false);
        expect(nullModelReady.json.data.state).toBe('waiting');
        expect(nullModelReady.json.data.modelSelection).toBeNull();
        expect(nullModelReady.json.data.reasonCode).toBe('MODEL_SELECTION_UNAVAILABLE');
      },
    );
  });

  it('persists activationStatus & botStateStatus on execution_switches, supports idempotent commit replay without downgrading activated sub-states & monotonic serverEpoch', async () => {
    let failBot = true;
    let failSessionActivate = false;
    const mockUpstream = await startMockSandboxUpstream({
      failBotActivate: () => failBot,
      failSessionActivate: () => failSessionActivate,
    });
    const stateRef: { state: SandboxInstanceDescriptor['state'] } = { state: 'running' };
    try {
      await withTempCloudServer(
        {
          config: {
            serverMode: 'self-hosted',
            defaultExecutionMode: 'cloud_sandbox',
            cloudSandboxEnabled: true,
          },
          customDrivers: {
            cloud_sandbox: createControllableDriver('cloud_sandbox', mockUpstream.baseUrl, stateRef),
          },
        },
        async ({ server }) => {
          const reg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
            method: 'POST',
            body: {
              username: 'switch_v2_user',
              email: 'switchv2@example.com',
              password: 'Password123!',
            },
          });
          const token = reg.json.data.accessToken as string;
          const spaceId = reg.json.data.defaultSpace.id as string;

          // Start mock cloud sandbox
          const started = await apiJson(
            server.baseUrl,
            `/api/v1/spaces/${spaceId}/runtime/start`,
            { method: 'POST', token, body: { mode: 'cloud_sandbox' } },
          );
          expect(started.status).toBe(200);

          const op1 = 'op_bot_switch_v2_1';
          const rawSessionId = 'ses_bot_yuyu_1';
          const botId = 'bot_yuyu';
          const rootDigest = createHash('sha256').update('yuyu-snapshot-v1').digest('hex');

          // 1. Create -> Seal -> Prepare bot switch (local -> cloud-sandbox)
          const created = await apiJson(server.baseUrl, `/api/v1/spaces/${spaceId}/switches`, {
            method: 'POST',
            token,
            body: {
              operationId: op1,
              resourceKind: 'bot',
              resourceId: botId,
              sourceHost: { kind: 'local', hostId: 'desktop-1' },
              sourceEpoch: 1,
              targetHost: { kind: 'cloud-sandbox', spaceId },
              targetInstanceId: 'inst_mock_1',
              preallocatedTargetIds: {
                rawSessionId,
                botFolder: 'yuyu',
                logicalChatId: 'chat_yuyu',
              },
            },
          });
          expect(created.status).toBe(201);

          const whaleManifest = {
            whaleDomain: {
              schemaVersion: 1,
              files: [
                {
                  relPath: 'SOUL.md',
                  contentBase64: Buffer.from('# Yuyu\n', 'utf8').toString('base64'),
                },
              ],
            },
          };

          const sealed = await apiJson(
            server.baseUrl,
            `/api/v1/spaces/${spaceId}/switches/${op1}/seal`,
            {
              method: 'POST',
              token,
              body: { rootDigest, rootManifest: whaleManifest },
            },
          );
          expect(sealed.status).toBe(200);

          const evBuf = Buffer.from(
            `${JSON.stringify({ seq: 0, type: 'user/message', time: Date.now(), data: { text: 'hi' } })}\n`,
            'utf8',
          );
          const gzBuf = gzipSync(evBuf);
          const prepared = await apiJson(
            server.baseUrl,
            `/api/v1/spaces/${spaceId}/switches/${op1}/prepare`,
            {
              method: 'POST',
              token,
              body: {
                materializeOnSandbox: true,
                staging: true,
                rootDigest,
                rootManifest: whaleManifest,
                materializePayload: {
                  title: 'Yuyu Home',
                  cwd: '/home/wisle/.dsh/data/bots/yuyu',
                  events: [
                    { seq: 0, type: 'user/message', time: Date.now(), data: { text: 'hi' } },
                    { seq: 1, type: 'model/selection', time: Date.now(),
                      data: { next: { provider: 'deepseek', model: 'deepseek-reasoner' } } },
                  ],
                  expectedOwnerTag: 'bot:yuyu',
                  botHomeRel: 'data/bots/yuyu',
                },
                sessionMetadata: {
                  title: 'Yuyu Home',
                  ownerTag: 'bot:yuyu',
                  botId,
                  botFolder: 'yuyu',
                  botName: 'Yuyu',
                  logicalChatId: 'chat_yuyu',
                },
              },
            },
          );
          expect(prepared.status).toBe(200);
          expect(gzBuf.byteLength).toBeGreaterThan(0);

          // 2. First commit: session activates, botState fails -> persisted as activated / pending!
          const commit1 = await apiJson(
            server.baseUrl,
            `/api/v1/spaces/${spaceId}/switches/${op1}/commit`,
            { method: 'POST', token },
          );
          expect(commit1.status).toBe(200);
          expect(commit1.json.data.replayed).toBe(false);
          expect(commit1.json.data.serverEpoch).toBe(2);
          expect(commit1.json.data.activation.status).toBe('activated');
          expect(commit1.json.data.activation.botStateStatus).toBe('pending');
          expect(commit1.json.data.switch.activationStatus).toBe('activated');
          expect(commit1.json.data.switch.botStateStatus).toBe('pending');
          expect(commit1.json.data.switch.activatedAtMs).toBeNull();
          expect(commit1.json.data.switch.serverEpoch).toBe(2);

          // Verify GET /switches/:opId returns persisted activationStatus & botStateStatus!
          const fetched1 = await apiJson(
            server.baseUrl,
            `/api/v1/spaces/${spaceId}/switches/${op1}`,
            { token },
          );
          expect(fetched1.status).toBe(200);
          expect(fetched1.json.data.switch.activationStatus).toBe('activated');
          expect(fetched1.json.data.switch.botStateStatus).toBe('pending');
          expect(fetched1.json.data.switch.serverEpoch).toBe(2);

          // Once a runtime owns the session, direct appends would fork its log.
          const bypass = await apiJson(
            server.baseUrl,
            `/api/v1/spaces/${spaceId}/sessions/${rawSessionId}/events?includeManagedOwners=true`,
            {
              method: 'POST',
              token,
              body: {
                type: 'model/selection',
                data: { next: { provider: 'deepseek', model: 'deepseek-reasoner' } },
              },
            },
          );
          expect(bypass.status).toBe(409);
          // Omitting operationId must still report the latest pending bot state.
          const pendingBotReady = await apiJson(
            server.baseUrl,
            `/api/v1/spaces/${spaceId}/sessions/${rawSessionId}/ready`,
            { token },
          );
          expect(pendingBotReady.status).toBe(200);
          expect(pendingBotReady.json.data.ready).toBe(false);
          expect(pendingBotReady.json.data.botStateReady).toBe(false);
          expect(pendingBotReady.json.data.reasonCode).toBe('BOT_STATE_PENDING');

          // 3. Heal bot activation, while making session activate FAIL (simulating staging already promoted).
          // Idempotent commit replay MUST preserve activationStatus='activated' (never re-call or downgrade!),
          // retry ONLY bot state activation, and persist activated/activated with same serverEpoch!
          const sessionActivateCountBeforeReplay = mockUpstream.calls.filter(
            (c) => c === 'POST /_wisle/sessions/activate',
          ).length;
          failSessionActivate = true;
          failBot = false;
          const commitReplay = await apiJson(
            server.baseUrl,
            `/api/v1/spaces/${spaceId}/switches/${op1}/commit`,
            { method: 'POST', token },
          );
          expect(commitReplay.status).toBe(200);
          expect(commitReplay.json.data.replayed).toBe(true);
          expect(commitReplay.json.data.serverEpoch).toBe(2);
          expect(commitReplay.json.data.activation.status).toBe('activated');
          expect(commitReplay.json.data.activation.botStateStatus).toBe('activated');
          expect(commitReplay.json.data.switch.activationStatus).toBe('activated');
          expect(commitReplay.json.data.switch.botStateStatus).toBe('activated');
          expect(typeof commitReplay.json.data.switch.activatedAtMs).toBe('number');
          const sessionActivateCountAfterReplay = mockUpstream.calls.filter(
            (c) => c === 'POST /_wisle/sessions/activate',
          ).length;
          expect(sessionActivateCountAfterReplay).toBe(sessionActivateCountBeforeReplay);

          // Now GET /sessions/:sid/ready (without operationId) reports ready: true!
          const healedBotReady = await apiJson(
            server.baseUrl,
            `/api/v1/spaces/${spaceId}/sessions/${rawSessionId}/ready`,
            { token },
          );
          expect(healedBotReady.status).toBe(200);
          expect(healedBotReady.json.data.ready).toBe(true);
          expect(healedBotReady.json.data.appliedSeq).toBe(1);
          expect(healedBotReady.json.data.modelSelection.model).toBe('deepseek-reasoner');
          expect(healedBotReady.json.data.botStateReady).toBe(true);

          const fetched2 = await apiJson(
            server.baseUrl,
            `/api/v1/spaces/${spaceId}/switches/${op1}`,
            { token },
          );
          expect(fetched2.json.data.switch.activationStatus).toBe('activated');
          expect(fetched2.json.data.switch.botStateStatus).toBe('activated');
          expect(fetched2.json.data.switch.activatedAtMs).toBe(
            commitReplay.json.data.switch.activatedAtMs,
          );

          // 4. Second switch (cloud-to-local) verifies strictly monotonic serverEpoch (3 > 2)
          const op2 = 'op_bot_switch_v2_2';
          const rootDigest2 = createHash('sha256').update('yuyu-snapshot-v2').digest('hex');
          const create2 = await apiJson(server.baseUrl, `/api/v1/spaces/${spaceId}/switches`, {
            method: 'POST',
            token,
            body: {
              operationId: op2,
              resourceKind: 'bot',
              resourceId: botId,
              sourceHost: { kind: 'cloud-sandbox', spaceId },
              sourceEpoch: 2,
              targetHost: { kind: 'local', hostId: 'desktop-1' },
              targetInstanceId: 'local_inst_1',
              preallocatedTargetIds: {
                rawSessionId: 'ses_bot_yuyu_local_2',
                botFolder: 'yuyu',
                logicalChatId: 'chat_yuyu',
              },
            },
          });
          expect(create2.status).toBe(201);

          const seal2 = await apiJson(
            server.baseUrl,
            `/api/v1/spaces/${spaceId}/switches/${op2}/seal`,
            {
              method: 'POST',
              token,
              body: { rootDigest: rootDigest2 },
            },
          );
          expect(seal2.status).toBe(200);

          const prepare2 = await apiJson(
            server.baseUrl,
            `/api/v1/spaces/${spaceId}/switches/${op2}/prepare`,
            {
              method: 'POST',
              token,
              body: {
                verifiedReceipt: {
                  ok: true,
                  verified: true,
                  operationId: op2,
                  rawSessionId: 'ses_bot_yuyu_local_2',
                  targetMode: 'local',
                  targetInstanceId: 'local_inst_1',
                  rootDigest: rootDigest2,
                  cwd: '/Users/dev/.dsh/data/bots/yuyu',
                },
              },
            },
          );
          expect(prepare2.status).toBe(200);
          const commit2 = await apiJson(
            server.baseUrl,
            `/api/v1/spaces/${spaceId}/switches/${op2}/commit`,
            { method: 'POST', token },
          );
          expect(commit2.status).toBe(200);
          expect(commit2.json.data.serverEpoch).toBe(3);
          expect(commit2.json.data.serverEpoch).toBeGreaterThan(commit1.json.data.serverEpoch);
          expect(commit2.json.data.switch.activationStatus).toBe('not-required');
          expect(commit2.json.data.switch.botStateStatus).toBe('not-required');
        },
      );
    } finally {
      await mockUpstream.close();
    }
  });
});
