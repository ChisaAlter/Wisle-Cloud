import { createHash } from 'node:crypto';
import http from 'node:http';
import { describe, expect, it } from 'vitest';
import { PG_CORE_DDL_STATEMENTS, pgSchema } from '../src/db/index.js';
import type {
  SandboxDriver,
  SandboxInstanceDescriptor,
} from '../src/modules/runtime/sandbox-driver.js';
import { apiJson, withTempCloudServer } from './helpers.js';

function sha256Hex(raw: string): string {
  return createHash('sha256').update(raw, 'utf8').digest('hex');
}

interface FailoverSandboxHarness {
  baseUrl: string;
  driver: SandboxDriver;
  getWakeCalls(): number;
  close(): Promise<void>;
}

async function createFailoverSandboxHarness(): Promise<FailoverSandboxHarness> {
  const stateBySpace = new Map<string, 'stopped' | 'sleeping' | 'running'>();
  const ownerBySpace = new Map<string, { executionOwnerId: string; actorUserId: string }>();
  let wakeCalls = 0;

  const server = http.createServer((_req, res) => {
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ ok: true }));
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
    runnerId: 'sbx_p3_failover_1',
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
    getWakeCalls: () => wakeCalls,
    async close() {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    },
  };
}

describe('Phase 3 (G3): Failover Takeover, Controlled IM Gateway & Offline Reconcile', () => {
  it('enforces confirmed checkpoint watermarks, failover safety gates, half-open fencing, IM dedup/pending_reconcile, and offline reconcile conflicts', async () => {
    let clockMs = 1_780_000_000_000;
    const harness = await createFailoverSandboxHarness();

    try {
      await withTempCloudServer(
        {
          config: { subscriptionEnforce: false },
          now: () => clockMs,
          customDrivers: {
            self_hosted_process: harness.driver,
          },
        },
        async ({ server }) => {
          const { baseUrl } = server;
          // 1. Register user + bootstrap personal space
          const reg = await apiJson<{
            accessToken: string;
          }>(baseUrl, '/api/v1/auth/register', {
            method: 'POST',
            body: {
              username: 'phase3owner',
              email: 'phase3-owner@example.com',
              password: 'Password123!',
            },
          });
          expect(reg.status).toBe(201);
          const token = reg.json.data!.accessToken;
          const spacesRes = await apiJson<{ items: Array<{ id: string }> }>(
            baseUrl,
            '/api/v1/spaces',
            { token },
          );
          expect(spacesRes.status).toBe(200);
          const spaceId = spacesRes.json.data!.items[0]!.id;

          // Start then stop runtime so sandbox is in `sleeping` state prior to takeover.
          const startRt = await apiJson<{ state: string }>(
            baseUrl,
            `/api/v1/spaces/${spaceId}/runtime/start`,
            { method: 'POST', token, body: {} },
          );
          expect(startRt.status).toBe(200);
          expect(startRt.json.data?.state).toBe('running');

          const stopRt = await apiJson<{ state: string }>(
            baseUrl,
            `/api/v1/spaces/${spaceId}/runtime/stop`,
            { method: 'POST', token },
          );
          expect(stopRt.status).toBe(200);
          expect(stopRt.json.data?.state).toBe('sleeping');

          // 2. Register a local-hosted Bot (autoFailoverEnabled = false initially)
          const botId = 'bot_alpha';
          const putPlacement = await apiJson<{
            placement: {
              leaseEpoch: number;
              leaseExpiresAtMs: number;
              autoFailoverEnabled: boolean;
              activeHostKind: string;
            };
          }>(baseUrl, `/api/v1/spaces/${spaceId}/bots/${botId}/placement`, {
            method: 'PUT',
            token,
            body: {
              folder: 'alpha',
              name: 'Alpha Bot',
              activeHostKind: 'local',
              activeHostId: 'dev_local_mac_1',
              targetInstanceId: 'inst_local_1',
              leaseEpoch: 1,
              leaseTtlMs: 30_000,
              autoFailoverEnabled: false,
            },
          });
          expect(putPlacement.status).toBe(201);
          const initialLeaseExpiresAtMs = putPlacement.json.data!.placement.leaseExpiresAtMs;
          expect(initialLeaseExpiresAtMs).toBe(clockMs + 30_000);

          // 3. Record confirmed checkpoint (replicatedToCloud=true) then an unconfirmed local watermark
          const confirmedDigest = `sha256:${sha256Hex('confirmed-state-v1')}`;
          const unconfirmedDigest = `sha256:${sha256Hex('local-unreplicated-v2')}`;

          const chkConfirmed = await apiJson<{
            checkpoint: { id: string; rootDigest: string; replicatedToCloud: boolean };
          }>(baseUrl, `/api/v1/spaces/${spaceId}/bots/${botId}/checkpoints`, {
            method: 'POST',
            token,
            body: {
              leaseEpoch: 1,
              rootDigest: confirmedDigest,
              watermarks: { sessionSeq: 42, imCursor: 'ev_100' },
              replicatedToCloud: true,
            },
          });
          expect(chkConfirmed.status).toBe(201);
          expect(chkConfirmed.json.data?.checkpoint.replicatedToCloud).toBe(true);

          clockMs += 1_000;
          const chkUnconfirmed = await apiJson<{
            checkpoint: { id: string; rootDigest: string; replicatedToCloud: boolean };
          }>(baseUrl, `/api/v1/spaces/${spaceId}/bots/${botId}/checkpoints`, {
            method: 'POST',
            token,
            body: {
              leaseEpoch: 1,
              rootDigest: unconfirmedDigest,
              watermarks: { sessionSeq: 43 },
              replicatedToCloud: false,
            },
          });
          expect(chkUnconfirmed.status).toBe(201);

          // Stale epoch checkpoint must be rejected
          const chkStale = await apiJson(
            baseUrl,
            `/api/v1/spaces/${spaceId}/bots/${botId}/checkpoints`,
            {
              method: 'POST',
              token,
              body: {
                leaseEpoch: 99,
                rootDigest: confirmedDigest,
                replicatedToCloud: true,
              },
            },
          );
          expect(chkStale.status).toBe(409);
          expect(chkStale.json.error?.code).toBe('STALE_LEASE_EPOCH');

          // Latest confirmed checkpoint MUST ignore unconfirmed local watermark
          const latestConfirmed = await apiJson<{
            checkpoint: { rootDigest: string; replicatedToCloud: boolean } | null;
          }>(baseUrl, `/api/v1/spaces/${spaceId}/bots/${botId}/checkpoints/latest`, {
            token,
          });
          expect(latestConfirmed.status).toBe(200);
          expect(latestConfirmed.json.data?.checkpoint?.rootDigest).toBe(confirmedDigest);
          expect(latestConfirmed.json.data?.checkpoint?.replicatedToCloud).toBe(true);

          const latestAll = await apiJson<{
            checkpoint: { rootDigest: string; replicatedToCloud: boolean } | null;
          }>(
            baseUrl,
            `/api/v1/spaces/${spaceId}/bots/${botId}/checkpoints/latest?includeUnconfirmed=true`,
            { token },
          );
          expect(latestAll.status).toBe(200);
          expect(latestAll.json.data?.checkpoint?.rootDigest).toBe(unconfirmedDigest);

          // 4. Failover safety gates
          // 4a. Disabled auto-failover -> 409 FAILOVER_DISABLED
          const disabledRes = await apiJson(
            baseUrl,
            `/api/v1/spaces/${spaceId}/bots/${botId}/failover/takeover`,
            { method: 'POST', token, body: {} },
          );
          expect(disabledRes.status).toBe(409);
          expect(disabledRes.json.error?.code).toBe('FAILOVER_DISABLED');

          // Enable autoFailoverEnabled
          const enableFailover = await apiJson<{
            placement: { leaseExpiresAtMs: number; autoFailoverEnabled: boolean };
          }>(baseUrl, `/api/v1/spaces/${spaceId}/bots/${botId}/placement`, {
            method: 'PUT',
            token,
            body: {
              folder: 'alpha',
              name: 'Alpha Bot',
              activeHostKind: 'local',
              activeHostId: 'dev_local_mac_1',
              targetInstanceId: 'inst_local_1',
              leaseTtlMs: 30_000,
              autoFailoverEnabled: true,
            },
          });
          expect(enableFailover.status).toBe(200);
          const leaseExpiresAtMs = enableFailover.json.data!.placement.leaseExpiresAtMs;

          // 4b. Offline authoritative execution policy conflict -> 409 FAILOVER_POLICY_CONFLICT
          const policyConflictRes = await apiJson(
            baseUrl,
            `/api/v1/spaces/${spaceId}/bots/${botId}/failover/takeover`,
            {
              method: 'POST',
              token,
              body: { allowOfflineAuthoritativeExecution: true },
            },
          );
          expect(policyConflictRes.status).toBe(409);
          expect(policyConflictRes.json.error?.code).toBe('FAILOVER_POLICY_CONFLICT');

          // 4c. Long-connection channel without control-plane gateway or exclusive consumer -> 409 CHANNEL_NOT_TAKEOVER_ELIGIBLE
          const channelBlockedRes = await apiJson(
            baseUrl,
            `/api/v1/spaces/${spaceId}/bots/${botId}/failover/takeover`,
            {
              method: 'POST',
              token,
              body: {
                channels: [
                  {
                    channel: 'wechat_long_ws',
                    transport: 'long_connection',
                    managedByControlPlane: false,
                    exclusiveConsumerSupported: false,
                  },
                ],
              },
            },
          );
          expect(channelBlockedRes.status).toBe(409);
          expect(channelBlockedRes.json.error?.code).toBe('CHANNEL_NOT_TAKEOVER_ELIGIBLE');

          // 4d. Server-clock grace period not yet elapsed (1ms short of leaseExpiresAtMs + 90_000) -> 409 FAILOVER_GRACE_NOT_ELAPSED
          clockMs = leaseExpiresAtMs + 89_999;
          const graceNotElapsedRes = await apiJson(
            baseUrl,
            `/api/v1/spaces/${spaceId}/bots/${botId}/failover/takeover`,
            { method: 'POST', token, body: {} },
          );
          expect(graceNotElapsedRes.status).toBe(409);
          expect(graceNotElapsedRes.json.error?.code).toBe('FAILOVER_GRACE_NOT_ELAPSED');

          // 5. Advance server clock past grace period and execute CAS takeover with eligible channel
          clockMs = leaseExpiresAtMs + 90_000;
          const takeoverOpId = 'sw_failover_phase3_001';
          const takeoverRes = await apiJson<{
            operationId: string;
            replayed: boolean;
            previousEpoch: number;
            leaseEpoch: number;
            confirmedRootDigest: string;
            wokeSandbox: boolean;
            runtimeState: string;
            placement: {
              activeHostKind: string;
              leaseEpoch: number;
              currentRootDigest: string;
              hostState: string;
              snapshotRevision: number;
            };
          }>(baseUrl, `/api/v1/spaces/${spaceId}/bots/${botId}/failover/takeover`, {
            method: 'POST',
            token,
            body: {
              operationId: takeoverOpId,
              targetInstanceId: 'sbx_cloud_takeover_1',
              channels: [
                {
                  channel: 'feishu_ws',
                  transport: 'long_connection',
                  managedByControlPlane: true,
                },
              ],
              reason: 'local_host_offline_grace_elapsed',
            },
          });
          expect(takeoverRes.status).toBe(200);
          expect(takeoverRes.json.data?.operationId).toBe(takeoverOpId);
          expect(takeoverRes.json.data?.replayed).toBe(false);
          expect(takeoverRes.json.data?.previousEpoch).toBe(1);
          expect(takeoverRes.json.data?.leaseEpoch).toBe(2);
          // Zero-loss invariant: recovers from latest confirmed checkpoint, never unconfirmed local draft
          expect(takeoverRes.json.data?.confirmedRootDigest).toBe(confirmedDigest);
          expect(takeoverRes.json.data?.placement.activeHostKind).toBe('cloud-sandbox');
          expect(takeoverRes.json.data?.placement.currentRootDigest).toBe(confirmedDigest);
          expect(takeoverRes.json.data?.placement.hostState).toBe('taken_over');
          expect(takeoverRes.json.data?.wokeSandbox).toBe(true);
          expect(takeoverRes.json.data?.runtimeState).toBe('running');
          expect(harness.getWakeCalls()).toBe(1);

          // Verify execution_switches audit record exists and is COMMITTED
          const switchAudit = await apiJson<{
            switch: {
              operationId: string;
              state: string;
              resourceKind: string;
              resourceId: string;
              sourceEpoch: number;
              rootDigest: string;
            };
          }>(baseUrl, `/api/v1/spaces/${spaceId}/switches/${takeoverOpId}`, { token });
          expect(switchAudit.status).toBe(200);
          expect(switchAudit.json.data?.switch.state).toBe('COMMITTED');
          expect(switchAudit.json.data?.switch.resourceKind).toBe('bot');
          expect(switchAudit.json.data?.switch.sourceEpoch).toBe(1);
          expect(switchAudit.json.data?.switch.rootDigest).toBe(confirmedDigest);

          // Idempotent replay with same operationId + same parameters must NOT bump epoch
          const takeoverReplay = await apiJson<{
            replayed: boolean;
            leaseEpoch: number;
          }>(baseUrl, `/api/v1/spaces/${spaceId}/bots/${botId}/failover/takeover`, {
            method: 'POST',
            token,
            body: {
              operationId: takeoverOpId,
              targetInstanceId: 'sbx_cloud_takeover_1',
            },
          });
          expect(takeoverReplay.status).toBe(200);
          expect(takeoverReplay.json.data?.replayed).toBe(true);
          expect(takeoverReplay.json.data?.leaseEpoch).toBe(2);

          // 6. Half-open network fencing: stale local host (epoch 1) blocked on ALL write boundaries
          const staleRenew = await apiJson(
            baseUrl,
            `/api/v1/spaces/${spaceId}/bots/${botId}/lease/renew`,
            {
              method: 'POST',
              token,
              body: { leaseEpoch: 1, hostId: 'dev_local_mac_1' },
            },
          );
          expect(staleRenew.status).toBe(409);
          expect(staleRenew.json.error?.code).toBe('STALE_LEASE_EPOCH');

          const staleFencing = await apiJson(
            baseUrl,
            `/api/v1/spaces/${spaceId}/bots/${botId}/fencing/check`,
            {
              method: 'POST',
              token,
              body: { leaseEpoch: 1, actionKind: 'im_send' },
            },
          );
          expect(staleFencing.status).toBe(409);
          expect(staleFencing.json.error?.code).toBe('STALE_LEASE_EPOCH');

          const staleOutbound = await apiJson(
            baseUrl,
            `/api/v1/spaces/${spaceId}/im/outbound`,
            {
              method: 'POST',
              token,
              body: {
                botId,
                leaseEpoch: 1,
                channel: 'feishu',
                businessKey: 'msg_half_open_stale_001',
                payloadDigest: sha256Hex('stale-reply'),
              },
            },
          );
          expect(staleOutbound.status).toBe(409);
          expect(staleOutbound.json.error?.code).toBe('STALE_LEASE_EPOCH');

          // 7. Controlled IM Gateway: inbound dedup + outbound unknown -> pending_reconcile
          const inboundFirst = await apiJson<{
            event: { id: string; deliveredEpoch: number };
            duplicate: boolean;
            deliveredEpoch: number;
            activeHostKind: string;
          }>(baseUrl, `/api/v1/spaces/${spaceId}/im/inbound`, {
            method: 'POST',
            token,
            body: {
              botId,
              channel: 'feishu',
              accountId: 'acc_01',
              conversationId: 'conv_99',
              eventId: 'ev_101',
              payload: { text: 'hello from user' },
            },
          });
          expect(inboundFirst.status).toBe(201);
          expect(inboundFirst.json.data?.duplicate).toBe(false);
          expect(inboundFirst.json.data?.deliveredEpoch).toBe(2);
          expect(inboundFirst.json.data?.activeHostKind).toBe('cloud-sandbox');

          const inboundDup = await apiJson<{
            event: { id: string };
            duplicate: boolean;
          }>(baseUrl, `/api/v1/spaces/${spaceId}/im/inbound`, {
            method: 'POST',
            token,
            body: {
              botId,
              channel: 'feishu',
              accountId: 'acc_01',
              conversationId: 'conv_99',
              eventId: 'ev_101',
              payload: { text: 'hello from user (duplicate webhook)' },
            },
          });
          expect(inboundDup.status).toBe(200);
          expect(inboundDup.json.data?.duplicate).toBe(true);
          expect(inboundDup.json.data?.event.id).toBe(inboundFirst.json.data?.event.id);

          // Outbound unknown provider outcome -> pending_reconcile & pause auto-resend
          const unknownDigest = sha256Hex('reply-unknown-timeout');
          const outboundUnknown = await apiJson<{
            receipt: { id: string; status: string };
            replayed: boolean;
            pausedAutoRetry: boolean;
          }>(baseUrl, `/api/v1/spaces/${spaceId}/im/outbound`, {
            method: 'POST',
            token,
            body: {
              botId,
              leaseEpoch: 2,
              channel: 'feishu',
              businessKey: 'biz_reply_101',
              payloadDigest: unknownDigest,
              providerOutcome: 'unknown',
              errorMessage: 'upstream gateway timeout after write',
            },
          });
          expect(outboundUnknown.status).toBe(201);
          expect(outboundUnknown.json.data?.receipt.status).toBe('pending_reconcile');
          expect(outboundUnknown.json.data?.pausedAutoRetry).toBe(true);
          const pendingReceiptId = outboundUnknown.json.data!.receipt.id;

          // Any automatic resend attempt for the same businessKey MUST be blocked with 409 OUTBOUND_PENDING_RECONCILE
          const outboundAutoRetryBlocked = await apiJson(
            baseUrl,
            `/api/v1/spaces/${spaceId}/im/outbound`,
            {
              method: 'POST',
              token,
              body: {
                botId,
                leaseEpoch: 2,
                channel: 'feishu',
                businessKey: 'biz_reply_101',
                payloadDigest: unknownDigest,
                providerOutcome: 'sent',
              },
            },
          );
          expect(outboundAutoRetryBlocked.status).toBe(409);
          expect(outboundAutoRetryBlocked.json.error?.code).toBe('OUTBOUND_PENDING_RECONCILE');

          // List pending_reconcile receipts
          const pendingList = await apiJson<{
            items: Array<{ id: string; businessKey: string; status: string }>;
          }>(
            baseUrl,
            `/api/v1/spaces/${spaceId}/im/outbound/pending-reconcile?botId=${botId}`,
            { token },
          );
          expect(pendingList.status).toBe(200);
          expect(pendingList.json.data?.items).toHaveLength(1);
          expect(pendingList.json.data?.items[0]?.id).toBe(pendingReceiptId);

          // Resolve pending_reconcile receipt after checking provider side
          const resolvedReceipt = await apiJson<{
            receipt: { id: string; status: string; providerReceiptId: string | null };
          }>(baseUrl, `/api/v1/spaces/${spaceId}/im/outbound/${pendingReceiptId}/resolve`, {
            method: 'POST',
            token,
            body: {
              resolution: 'reconciled',
              providerReceiptId: 'feishu_msg_confirmed_888',
            },
          });
          expect(resolvedReceipt.status).toBe(200);
          expect(resolvedReceipt.json.data?.receipt.status).toBe('reconciled');
          expect(resolvedReceipt.json.data?.receipt.providerReceiptId).toBe(
            'feishu_msg_confirmed_888',
          );

          // Once reconciled, replaying the same businessKey + payloadDigest returns idempotent replay
          const outboundReplayed = await apiJson<{
            receipt: { id: string; status: string };
            replayed: boolean;
          }>(baseUrl, `/api/v1/spaces/${spaceId}/im/outbound`, {
            method: 'POST',
            token,
            body: {
              botId,
              leaseEpoch: 2,
              channel: 'feishu',
              businessKey: 'biz_reply_101',
              payloadDigest: unknownDigest,
            },
          });
          expect(outboundReplayed.status).toBe(200);
          expect(outboundReplayed.json.data?.replayed).toBe(true);
          expect(outboundReplayed.json.data?.receipt.status).toBe('reconciled');

          // 8. Returning offline host probes stale status & uploads reconcile drafts/conflicts
          const probeStale = await apiJson<{
            stale: boolean;
            authoritativeEpoch: number;
            activeHostKind: string;
          }>(baseUrl, `/api/v1/spaces/${spaceId}/bots/${botId}?clientEpoch=1`, { token });
          expect(probeStale.status).toBe(200);
          expect(probeStale.json.data?.stale).toBe(true);
          expect(probeStale.json.data?.authoritativeEpoch).toBe(2);
          expect(probeStale.json.data?.activeHostKind).toBe('cloud-sandbox');

          const probeCurrent = await apiJson<{
            stale: boolean;
            authoritativeEpoch: number;
          }>(baseUrl, `/api/v1/spaces/${spaceId}/bots/${botId}?clientEpoch=2`, { token });
          expect(probeCurrent.status).toBe(200);
          expect(probeCurrent.json.data?.stale).toBe(false);

          const reconcileSubmit = await apiJson<{
            stale: boolean;
            authoritativeEpoch: number;
            activeHostKind: string;
            createdConflicts: Array<{ id: string; dataType: string; status: string }>;
            openConflictCount: number;
          }>(baseUrl, `/api/v1/spaces/${spaceId}/bots/${botId}/reconcile`, {
            method: 'POST',
            token,
            body: {
              clientLeaseEpoch: 1,
              baseRootDigest: confirmedDigest,
              items: [
                {
                  dataType: 'messages_draft',
                  payload: {
                    draftId: 'draft_offline_1',
                    content: 'Offline reply captured locally',
                  },
                },
                {
                  dataType: 'soul_notes_three_way',
                  payload: {
                    file: 'SOUL.md',
                    baseContent: 'v1',
                    localContent: 'v1 + local edit',
                    remoteContent: 'v1 + cloud edit',
                  },
                },
              ],
            },
          });
          expect(reconcileSubmit.status).toBe(200);
          expect(reconcileSubmit.json.data?.stale).toBe(true);
          expect(reconcileSubmit.json.data?.authoritativeEpoch).toBe(2);
          expect(reconcileSubmit.json.data?.activeHostKind).toBe('cloud-sandbox');
          expect(reconcileSubmit.json.data?.createdConflicts).toHaveLength(2);
          expect(reconcileSubmit.json.data?.openConflictCount).toBe(2);

          const conflictsList = await apiJson<{
            stale: boolean;
            authoritativeEpoch: number;
            items: Array<{ dataType: string; status: string; baseRootDigest: string | null }>;
          }>(
            baseUrl,
            `/api/v1/spaces/${spaceId}/bots/${botId}/reconcile/conflicts?status=open&clientEpoch=1`,
            { token },
          );
          expect(conflictsList.status).toBe(200);
          expect(conflictsList.json.data?.stale).toBe(true);
          expect(conflictsList.json.data?.authoritativeEpoch).toBe(2);
          expect(conflictsList.json.data?.items).toHaveLength(2);
          expect(conflictsList.json.data?.items.map((i) => i.dataType).sort()).toEqual([
            'messages_draft',
            'soul_notes_three_way',
          ]);
        },
      );
    } finally {
      await harness.close();
    }
  });

  it('maintains PostgreSQL schema & migration 0014 parity for Phase 3 failover, IM gateway, and reconcile tables', () => {
    expect(pgSchema.pgBotCheckpoints).toBeDefined();
    expect(pgSchema.pgImInboxEvents).toBeDefined();
    expect(pgSchema.pgImOutboundReceipts).toBeDefined();
    expect(pgSchema.pgBotReconcileConflicts).toBeDefined();

    const ddlAll = PG_CORE_DDL_STATEMENTS.join('\n');
    expect(ddlAll).toContain('CREATE TABLE IF NOT EXISTS bot_checkpoints');
    expect(ddlAll).toContain('CREATE TABLE IF NOT EXISTS im_inbox_events');
    expect(ddlAll).toContain('CREATE TABLE IF NOT EXISTS im_outbound_receipts');
    expect(ddlAll).toContain('CREATE TABLE IF NOT EXISTS bot_reconcile_conflicts');
    expect(ddlAll).toContain('im_inbox_events_scope_uq');
    expect(ddlAll).toContain('im_outbound_receipts_biz_uq');
  });
});
