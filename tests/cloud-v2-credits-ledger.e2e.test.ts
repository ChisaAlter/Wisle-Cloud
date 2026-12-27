import { createHash } from 'node:crypto';
import { mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import type { SandboxDriver } from '../src/modules/runtime/sandbox-driver.js';
import { apiJson, withTempCloudServer } from './helpers.js';

describe('Wisle-Cloud v2: Capy/Amp double-entry milliCredits ledger & 0-credit cold-snapshot escape hatch', () => {
  it('enforces 50-concurrent overdraft race safety (available >= 0, SUM(postings) === 0 across every entry)', async () => {
    await withTempCloudServer({}, async ({ server }) => {
      const reg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
        method: 'POST',
        body: { username: 'race_user', email: 'race@example.com', password: 'Password123!' },
      });
      const token = reg.json.data.accessToken as string;
      const tenantId = reg.json.data.user.tenantId as string;

      // Fund 6,000 cycle + 4,000 prepaid = 10,000 milliCredits (10 credits total)
      server.ctx.services.credits.grantCycleCredits(tenantId, { amountMilliCredits: 6_000 });
      server.ctx.services.credits.topupPrepaidCredits(tenantId, { amountMilliCredits: 4_000 });

      // Fire 50 concurrent hold requests of 1,000 milliCredits each (50,000 requested vs 10,000 available)
      const results = await Promise.all(
        Array.from({ length: 50 }, (_, idx) =>
          apiJson(server.baseUrl, '/api/v1/credits/holds', {
            method: 'POST',
            token,
            headers: { 'idempotency-key': `race-hold-${idx}` },
            body: { amountMilliCredits: 1_000, reason: `race-${idx}` },
          }),
        ),
      );

      const succeeded = results.filter((r) => r.status === 201);
      const insufficient = results.filter((r) => r.status === 402);

      expect(succeeded.length).toBe(10);
      expect(insufficient.length).toBe(40);
      for (const fail of insufficient) {
        expect(fail.json.error.code).toBe('INSUFFICIENT_CREDITS');
        expect(fail.json.error.details.requiredCredits).toBe(1);
        expect(fail.json.error.details.availableCredits).toBe(0);
        expect(fail.json.error.details.unmeteredFallbackAllowed).toBe(true);
      }

      const bal = await apiJson(server.baseUrl, '/api/v1/credits/balance', { token });
      expect(bal.status).toBe(200);
      expect(bal.json.data.availableMilliCredits).toBe(0);
      expect(bal.json.data.availableCredits).toBe(0);
      expect(bal.json.data.heldMilliCredits).toBe(10_000);
      expect(bal.json.data.cycleRemainingMilliCredits).toBe(0);
      expect(bal.json.data.prepaidMilliCredits).toBe(0);

      // Verify SUM(amount_signed) === 0 across EVERY journal entry and >= 0 on all spendable buckets
      const inv = server.ctx.services.credits.verifyLedgerInvariants();
      expect(inv.ok).toBe(true);
      expect(inv.unbalancedEntries).toEqual([]);
      expect(inv.negativeSpendableAccounts).toEqual([]);
      expect(inv.journalCount).toBe(12); // 1 grant + 1 topup + 10 holds
    });
  });

  it('enforces bucket priority, idempotency replay & 409 conflict, 100% bucket-fidelity refund, expired cycle forfeit, overrun handling & orphan sweeper', async () => {
    let fakeNow = Date.UTC(2026, 11, 1, 0, 0, 0);
    const cycleDurationMs = 10_000;
    const graceMs = 2_000;

    await withTempCloudServer(
      {
        now: () => fakeNow,
        config: {
          creditsCycleDurationMs: cycleDurationMs,
          creditsCycleRefundGraceMs: graceMs,
          creditsHoldTtlMs: 3_000,
        },
      },
      async ({ server }) => {
        const reg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
          method: 'POST',
          body: { username: 'ledger_user', email: 'ledger@example.com', password: 'Password123!' },
        });
        const token = reg.json.data.accessToken as string;
        const tenantId = reg.json.data.user.tenantId as string;

        // 1. Grant 3,000 cycle + topup 5,000 prepaid
        server.ctx.services.credits.grantCycleCredits(tenantId, { amountMilliCredits: 3_000 });
        server.ctx.services.credits.topupPrepaidCredits(tenantId, { amountMilliCredits: 5_000 });

        // Reject floating-point amountMilliCredits
        const floatAttempt = await apiJson(server.baseUrl, '/api/v1/credits/holds', {
          method: 'POST',
          token,
          body: { amountMilliCredits: 12.5 },
        });
        expect(floatAttempt.status).toBe(400);

        // 2. Hold 4,500 -> debits 3,000 cycle FIRST, 1,500 prepaid SECOND
        const h1 = await apiJson(server.baseUrl, '/api/v1/credits/holds', {
          method: 'POST',
          token,
          headers: { 'idempotency-key': 'idem-hold-1' },
          body: { amountMilliCredits: 4_500, reason: 'switch-compute' },
        });
        expect(h1.status).toBe(201);
        expect(h1.json.data.replayed).toBe(false);
        expect(h1.json.data.hold.holdSources).toEqual([
          expect.objectContaining({ accountKind: 'cycle_grant', amountMilliCredits: 3_000 }),
          expect.objectContaining({ accountKind: 'prepaid_wallet', amountMilliCredits: 1_500 }),
        ]);

        // 3. Idempotent replay with same key & same payload -> 200 replayed: true, no double deduction
        const h1Replay = await apiJson(server.baseUrl, '/api/v1/credits/holds', {
          method: 'POST',
          token,
          headers: { 'idempotency-key': 'idem-hold-1' },
          body: { amountMilliCredits: 4_500, reason: 'switch-compute' },
        });
        expect(h1Replay.status).toBe(200);
        expect(h1Replay.json.data.replayed).toBe(true);
        expect(h1Replay.json.data.hold.holdId).toBe(h1.json.data.hold.holdId);

        // 4. Tampered request_hash with same Idempotency-Key -> 409 IDEMPOTENCY_CONFLICT
        const h1Tampered = await apiJson(server.baseUrl, '/api/v1/credits/holds', {
          method: 'POST',
          token,
          headers: { 'idempotency-key': 'idem-hold-1' },
          body: { amountMilliCredits: 4_000, reason: 'switch-compute' },
        });
        expect(h1Tampered.status).toBe(409);
        expect(h1Tampered.json.error.code).toBe('IDEMPOTENCY_CONFLICT');

        // 5. 100% rollback refund within cycle restores EXACT original buckets (3,000 cycle + 5,000 prepaid)
        const ref1 = await apiJson(
          server.baseUrl,
          `/api/v1/credits/holds/${h1.json.data.hold.holdId}/refund`,
          { method: 'POST', token, headers: { 'idempotency-key': 'idem-refund-1' } },
        );
        expect(ref1.status).toBe(200);
        expect(ref1.json.data.refundReceiptId).toMatch(/^rfd_/);
        expect(ref1.json.data.hold.status).toBe('REFUNDED');

        const balAfterRefund = await apiJson(server.baseUrl, '/api/v1/credits/balance', { token });
        expect(balAfterRefund.json.data.cycleRemainingMilliCredits).toBe(3_000);
        expect(balAfterRefund.json.data.prepaidMilliCredits).toBe(5_000);
        expect(balAfterRefund.json.data.heldMilliCredits).toBe(0);

        // 6. Partial settle restores prepaid_wallet FIRST before cycle_grant!
        // Hold 4,500 (3,000 cycle + 1,500 prepaid), settle actual 2,500 -> refund 2,000:
        // prepaid gets back 1,500 (back to 5,000), cycle gets back 500 (remaining 500)!
        const h2 = await apiJson(server.baseUrl, '/api/v1/credits/holds', {
          method: 'POST',
          token,
          body: { amountMilliCredits: 4_500 },
        });
        const settlePartial = await apiJson(
          server.baseUrl,
          `/api/v1/credits/holds/${h2.json.data.hold.holdId}/settle`,
          { method: 'POST', token, body: { actualMilliCredits: 2_500 } },
        );
        expect(settlePartial.status).toBe(200);
        expect(settlePartial.json.data.hold.settledMilliCredits).toBe(2_500);
        expect(settlePartial.json.data.hold.refundedMilliCredits).toBe(2_000);

        const balAfterPartial = await apiJson(server.baseUrl, '/api/v1/credits/balance', { token });
        expect(balAfterPartial.json.data.prepaidMilliCredits).toBe(5_000);
        expect(balAfterPartial.json.data.cycleRemainingMilliCredits).toBe(500);

        // 7. Cross-cycle refund anti-arbitrage + orphan hold expiry sweeper:
        // Hold 1,000 (500 remaining cycle + 500 prepaid) with ttlMs = 3,000
        const h3 = await apiJson(server.baseUrl, '/api/v1/credits/holds', {
          method: 'POST',
          token,
          body: { amountMilliCredits: 1_000, ttlMs: 3_000 },
        });
        expect(h3.status).toBe(201);
        // Advance clock past cycle reset + graceMs
        fakeNow += cycleDurationMs + graceMs + 500;
        const swept = server.ctx.services.credits.sweepExpiredHolds(fakeNow);
        expect(swept.expiredCount).toBe(1);
        expect(swept.expiredHoldIds).toContain(h3.json.data.hold.holdId);

        // Prepaid 500 restored to 5,000; expired cycle 500 routed to expired_forfeit:platform (NOT resurrected!)
        const balAfterExpire = await apiJson(server.baseUrl, '/api/v1/credits/balance', { token });
        expect(balAfterExpire.json.data.prepaidMilliCredits).toBe(5_000);
        expect(balAfterExpire.json.data.cycleRemainingMilliCredits).toBe(0);
        expect(balAfterExpire.json.data.heldMilliCredits).toBe(0);

        // 8. Overrun settlement (actual > held): settles cleanly into overrun_receivable without negative deadlock!
        const h4 = await apiJson(server.baseUrl, '/api/v1/credits/holds', {
          method: 'POST',
          token,
          body: { amountMilliCredits: 1_000 },
        });
        const settleOverrun = await apiJson(
          server.baseUrl,
          `/api/v1/credits/holds/${h4.json.data.hold.holdId}/settle`,
          { method: 'POST', token, body: { actualMilliCredits: 1_450 } },
        );
        expect(settleOverrun.status).toBe(200);
        expect(settleOverrun.json.data.hold.overrunMilliCredits).toBe(450);

        const balAfterOverrun = await apiJson(server.baseUrl, '/api/v1/credits/balance', { token });
        expect(balAfterOverrun.json.data.overrunMilliCredits).toBe(450);
        expect(balAfterOverrun.json.data.availableMilliCredits).toBe(4_000);

        // New hold blocked while unpaid overrun exists (402 INSUFFICIENT_CREDITS + unmeteredFallbackAllowed: true)
        const frozenHold = await apiJson(server.baseUrl, '/api/v1/credits/holds', {
          method: 'POST',
          token,
          body: { amountMilliCredits: 100 },
        });
        expect(frozenHold.status).toBe(402);
        expect(frozenHold.json.error.code).toBe('INSUFFICIENT_CREDITS');
        expect(frozenHold.json.error.details.overrunFrozen).toBe(true);
        expect(frozenHold.json.error.details.unmeteredFallbackAllowed).toBe(true);

        // 9. Single-use atomic credit code redemption race ALSO auto-offsets the 450 overrun_receivable
        //    and lifts the overrun freeze cleanly (2,500 redeemed -> 450 repays overrun, 2,050 to prepaid)!
        const codeObj = server.ctx.services.credits.createRedemptionCode({
          amountMilliCredits: 2_500,
          bucketKind: 'prepaid_wallet',
        });
        const redeemRaces = await Promise.all(
          Array.from({ length: 10 }, () =>
            apiJson(server.baseUrl, '/api/v1/credits/redeem', {
              method: 'POST',
              token,
              body: { code: codeObj.code },
            }),
          ),
        );
        const redeemWinner = redeemRaces.find((r) => r.status === 200)!;
        expect(redeemRaces.filter((r) => r.status === 200).length).toBe(1);
        expect(redeemRaces.filter((r) => r.status === 409).length).toBe(9);
        expect(redeemWinner.json.data.overrunRepaidMilliCredits).toBe(450);

        const balAfterRepay = await apiJson(server.baseUrl, '/api/v1/credits/balance', { token });
        expect(balAfterRepay.json.data.overrunMilliCredits).toBe(0);
        expect(balAfterRepay.json.data.prepaidMilliCredits).toBe(6_050); // 4,000 + 2,050

        // Overrun freeze is lifted -> new hold MUST now succeed!
        const postRepayHold = await apiJson(server.baseUrl, '/api/v1/credits/holds', {
          method: 'POST',
          token,
          body: { amountMilliCredits: 500, reason: 'post-overrun-recovery' },
        });
        expect(postRepayHold.status).toBe(201);

        // 9b. Team-space viewer RBAC: viewer can read balance, MUST NOT hold/settle/refund/redeem owner credits!
        const viewerReg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
          method: 'POST',
          body: {
            username: 'credits_viewer',
            email: 'credits_viewer@example.com',
            password: 'Password123!',
          },
        });
        const viewerToken = viewerReg.json.data.accessToken as string;
        const teamSpace = server.ctx.services.identity.createTeamSpace(reg.json.data.user.id, {
          name: 'Credits Team',
        });
        server.ctx.services.identity.upsertSpaceMember(
          reg.json.data.user.id,
          teamSpace.id,
          viewerReg.json.data.user.id,
          'viewer',
        );
        const ownerTeamHold = await apiJson(server.baseUrl, '/api/v1/credits/holds', {
          method: 'POST',
          token,
          body: { amountMilliCredits: 200, spaceId: teamSpace.id },
        });
        expect(ownerTeamHold.status).toBe(201);

        const viewerReadBal = await apiJson(
          server.baseUrl,
          `/api/v1/credits/balance?spaceId=${teamSpace.id}`,
          { token: viewerToken },
        );
        expect(viewerReadBal.status).toBe(200);

        const viewerHold = await apiJson(server.baseUrl, '/api/v1/credits/holds', {
          method: 'POST',
          token: viewerToken,
          body: { amountMilliCredits: 100, spaceId: teamSpace.id },
        });
        expect(viewerHold.status).toBe(403);
        expect(viewerHold.json.error.code).toBe('RBAC_SPACE_ACCESS_DENIED');

        const viewerSettle = await apiJson(
          server.baseUrl,
          `/api/v1/credits/holds/${ownerTeamHold.json.data.hold.holdId}/settle`,
          { method: 'POST', token: viewerToken, body: { actualMilliCredits: 100 } },
        );
        expect(viewerSettle.status).toBe(403);
        expect(viewerSettle.json.error.code).toBe('RBAC_SPACE_ACCESS_DENIED');

        const viewerRefund = await apiJson(
          server.baseUrl,
          `/api/v1/credits/holds/${ownerTeamHold.json.data.hold.holdId}/refund`,
          { method: 'POST', token: viewerToken },
        );
        expect(viewerRefund.status).toBe(403);
        expect(viewerRefund.json.error.code).toBe('RBAC_SPACE_ACCESS_DENIED');

        const viewerCode = server.ctx.services.credits.createRedemptionCode({
          amountMilliCredits: 1_000,
        });
        const viewerRedeem = await apiJson(server.baseUrl, '/api/v1/credits/redeem', {
          method: 'POST',
          token: viewerToken,
          body: { code: viewerCode.code, spaceId: teamSpace.id },
        });
        expect(viewerRedeem.status).toBe(403);
        expect(viewerRedeem.json.error.code).toBe('RBAC_SPACE_ACCESS_DENIED');

        // 10. Ledger inspection + global double-entry zero-sum invariant check
        const ledger = await apiJson(server.baseUrl, '/api/v1/credits/ledger', { token });
        expect(ledger.status).toBe(200);
        expect(ledger.json.data.items.length).toBeGreaterThan(5);
        for (const entry of ledger.json.data.items) {
          const sum = (entry.postings as Array<{ amountSigned: number }>).reduce(
            (acc, p) => acc + p.amountSigned,
            0,
          );
          expect(sum).toBe(0);
        }

        const inv = server.ctx.services.credits.verifyLedgerInvariants();
        expect(inv.ok).toBe(true);
        expect(inv.unbalancedEntries).toEqual([]);
        expect(inv.negativeSpendableAccounts).toEqual([]);
      },
    );
  });

  it('provides 0-credit cold-snapshot export escape hatch (exempted from 402, never wakes sandbox, DoS rate-limited)', async () => {
    let wakeOrStartCalls = 0;
    const spyDriver: SandboxDriver = {
      mode: 'cloud_sandbox',
      async start(input) {
        wakeOrStartCalls += 1;
        return {
          runnerId: `run_${input.spaceId}`,
          spaceId: input.spaceId,
          executionMode: 'cloud_sandbox',
          executionOwnerId: input.executionOwnerId,
          actorUserId: input.actorUserId,
          state: 'running',
          targetDeviceId: null,
          lastActiveAtMs: Date.now(),
        };
      },
      async stop(spaceId) {
        return {
          runnerId: `run_${spaceId}`,
          spaceId,
          executionMode: 'cloud_sandbox',
          executionOwnerId: 'usr',
          actorUserId: 'usr',
          state: 'stopped',
          targetDeviceId: null,
          lastActiveAtMs: Date.now(),
        };
      },
      async wake(spaceId, actorUserId) {
        wakeOrStartCalls += 1;
        return {
          runnerId: `run_${spaceId}`,
          spaceId,
          executionMode: 'cloud_sandbox',
          executionOwnerId: actorUserId,
          actorUserId,
          state: 'running',
          targetDeviceId: null,
          lastActiveAtMs: Date.now(),
        };
      },
    };

    await withTempCloudServer(
      {
        config: {
          serverMode: 'self-hosted',
          defaultExecutionMode: 'cloud_sandbox',
          cloudSandboxEnabled: true,
          billingEnabled: true,
          paidBillingEnabled: true,
          subscriptionEnforce: true,
          freeCloudSandboxMinutes: 0,
          coldExportMaxRequestsPerWindow: 2,
          coldExportWindowMs: 60_000,
        },
        customDrivers: {
          cloud_sandbox: spyDriver,
        },
      },
      async ({ server }) => {
        const reg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
          method: 'POST',
          body: { username: 'zero_user', email: 'zero@example.com', password: 'Password123!' },
        });
        const token = reg.json.data.accessToken as string;
        const spaceId = reg.json.data.defaultSpace.id as string;

        // Verify user has 0 credits (holds fail with 402!)
        const bal = await apiJson(server.baseUrl, '/api/v1/credits/balance', { token });
        expect(bal.json.data.availableMilliCredits).toBe(0);
        const holdFail = await apiJson(server.baseUrl, '/api/v1/credits/holds', {
          method: 'POST',
          token,
          body: { amountMilliCredits: 100 },
        });
        expect(holdFail.status).toBe(402);
        expect(holdFail.json.error.code).toBe('INSUFFICIENT_CREDITS');
        expect(holdFail.json.error.details.unmeteredFallbackAllowed).toBe(true);

        // Seed a session + CAS attachment blob directly in cold storage (as if user had prior cloud session before hitting 0 balance)
        const now = Date.now();
        const sid = 'ses_cold_escape_1';
        const attachmentBytes = Buffer.from('important-cold-attachment-payload', 'utf8');
        const attachmentSha = createHash('sha256').update(attachmentBytes).digest('hex');
        const blobDir = join(
          server.ctx.config.bundleStorageRoot,
          'spaces',
          spaceId,
          'attachments',
          'blobs',
          attachmentSha.slice(0, 2),
        );
        mkdirSync(blobDir, { recursive: true });
        writeFileSync(join(blobDir, attachmentSha), attachmentBytes);

        if (server.ctx.dbHandle.dialect === 'sqlite') {
          server.ctx.dbHandle.rawSqlite
            .prepare(
              `INSERT INTO space_sessions (id, space_id, actor_user_id, execution_owner_id, title, created_at_ms, updated_at_ms)
               VALUES (?, ?, ?, ?, ?, ?, ?)`,
            )
            .run(sid, spaceId, reg.json.data.user.id, reg.json.data.user.id, 'My Precious Work', now, now);
          server.ctx.dbHandle.rawSqlite
            .prepare(
              `INSERT INTO space_attachment_blobs (space_id, sha256, execution_owner_id, byte_size, created_at_ms)
               VALUES (?, ?, ?, ?, ?)`,
            )
            .run(spaceId, attachmentSha, reg.json.data.user.id, attachmentBytes.byteLength, now);
          server.ctx.dbHandle.rawSqlite
            .prepare(
              `INSERT INTO space_session_events (id, session_id, seq, type, data_json, created_at_ms)
               VALUES (?, ?, ?, ?, ?, ?)`,
            )
            .run(
              'evt_1',
              sid,
              0,
              'user/message',
              JSON.stringify({
                text: 'save my work!',
                attachments: [
                  {
                    attachmentId: `sha256:${attachmentSha}`,
                    sha256: attachmentSha,
                    kind: 'file',
                    mediaType: 'text/plain',
                    originalName: 'notes.txt',
                  },
                ],
              }),
              now,
            );
        }

        // Standard export is blocked under 0-quota subscription enforcement,
        // while export-cold MUST SUCCEED at 0 credits without waking any sandbox and preserve attachments/blobs!
        const cold1 = await apiJson(
          server.baseUrl,
          `/api/v1/spaces/${spaceId}/sessions/${sid}/export-cold`,
          { method: 'POST', token },
        );
        expect(cold1.status).toBe(200);
        expect(cold1.json.data.coldSnapshot).toBe(true);
        expect(cold1.json.data.wakeAvoided).toBe(true);
        expect(cold1.json.data.billedMilliCredits).toBe(0);
        expect(cold1.json.data.bundle.sessionId).toBe(sid);
        expect(cold1.json.data.bundle.manifest.eventsDigest.eventCount).toBe(1);
        expect(cold1.json.data.bundle.manifest.attachments).toHaveLength(1);
        expect(cold1.json.data.bundle.manifest.attachments[0].sha256).toBe(attachmentSha);
        expect(cold1.json.data.bundle.blobs[attachmentSha]).toBe(
          attachmentBytes.toString('base64'),
        );
        expect(wakeOrStartCalls).toBe(0);

        // 2nd call within limit succeeds
        const cold2 = await apiJson(
          server.baseUrl,
          `/api/v1/spaces/${spaceId}/sessions/${sid}/export-cold`,
          { method: 'POST', token },
        );
        expect(cold2.status).toBe(200);
        expect(wakeOrStartCalls).toBe(0);

        // 3rd call exceeds DoS rate limit -> 429 RATE_LIMITED
        const cold3 = await apiJson(
          server.baseUrl,
          `/api/v1/spaces/${spaceId}/sessions/${sid}/export-cold`,
          { method: 'POST', token },
        );
        expect(cold3.status).toBe(429);
        expect(cold3.json.error.code).toBe('RATE_LIMITED');
        expect(wakeOrStartCalls).toBe(0);
      },
    );
  });
});
