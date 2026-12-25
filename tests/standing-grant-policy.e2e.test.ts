import { eq } from 'drizzle-orm';
import { describe, expect, it } from 'vitest';
import WebSocket from 'ws';
import { confirmationRequests, devices, standingGrants } from '../src/db/schema.js';
import {
  apiJson,
  nextWsJson,
  waitForWsOpen,
  withTempCloudServer,
} from './helpers.js';

const TWENTY_FOUR_HOURS_MS = 24 * 60 * 60 * 1000;

function makeAttestation(
  nowMs: number,
  overrides: Record<string, unknown> = {},
): string {
  return JSON.stringify({
    scheme: 'wisle-seal-attestation-v1',
    trustMode: 'enforce',
    nonce: 'nonce_valid_attestation_00001',
    issuedAtMs: nowMs,
    digest: Buffer.alloc(32, 0xab).toString('base64url'),
    ...overrides,
  });
}

async function registerUser(
  baseUrl: string,
  username: string,
): Promise<{ token: string; userId: string; spaceId: string }> {
  const res = await apiJson(baseUrl, '/api/v1/auth/register', {
    method: 'POST',
    body: {
      username,
      email: `${username}@example.com`,
      password: 'password123',
    },
  });
  expect(res.status).toBe(201);
  return {
    token: res.json.data.accessToken as string,
    userId: res.json.data.user.id as string,
    spaceId: res.json.data.defaultSpace.id as string,
  };
}

async function registerDevice(
  baseUrl: string,
  token: string,
  spaceId: string,
  name: string,
): Promise<{ deviceId: string; deviceSecret: string }> {
  const res = await apiJson(baseUrl, '/api/v1/devices/register', {
    method: 'POST',
    token,
    body: {
      spaceId,
      name,
      platform: 'win32',
      arch: 'x64',
      clientVersion: '0.4.0',
      protocolVersion: '1.0',
      capabilities: ['worktree', 'handoff', 'dev_loop', 'ports', 'fs', 'subprocess'],
    },
  });
  expect(res.status).toBe(201);
  return {
    deviceId: res.json.data.deviceId as string,
    deviceSecret: res.json.data.deviceSecret as string,
  };
}

async function connectDeviceTunnel(
  wsBaseUrl: string,
  deviceId: string,
  deviceSecret: string,
  opts: { sealIntact?: boolean; trustMode?: 'enforce' | 'observe' | 'off' } = {},
): Promise<{
  ws: WebSocket;
  frames: Array<Record<string, unknown>>;
}> {
  const ws = new WebSocket(`${wsBaseUrl}/api/v1/devices/tunnel`);
  await waitForWsOpen(ws);

  const frames: Array<Record<string, unknown>> = [];
  ws.on('message', (raw) => {
    try {
      frames.push(JSON.parse(raw.toString('utf8')) as Record<string, unknown>);
    } catch {
      // ignore
    }
  });

  const ackPromise = nextWsJson(ws, (m) => m.type === 'device.hello_ack');
  ws.send(
    JSON.stringify({
      type: 'device.hello',
      deviceId,
      deviceSecret,
      clientVersion: '0.4.0',
      protocolVersion: '1.0',
      trustMode: opts.trustMode ?? 'enforce',
      sealIntact: opts.sealIntact ?? true,
    }),
  );
  await ackPromise;
  return { ws, frames };
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

describe('Confirmation & Standing Grant Protocol Validation E2E', () => {
  it('1. expires overdue pending confirmations on listPending and emits approval/resolved once', async () => {
    let fakeNow = 1_800_000_000_000;
    await withTempCloudServer({ now: () => fakeNow }, async ({ server }) => {
      const user = await registerUser(server.baseUrl, 'exp_list_user');
      const session = server.ctx.services.session.createSession(user.userId, user.spaceId, {
        title: 'Expiry List Session',
      });

      const resolvedEvents: Array<{ approvalId: string; outcome: string }> = [];
      server.ctx.services.session.subscribeMux(user.spaceId, (frame) => {
        const payload = frame.envelope.payload;
        if (payload.type === 'approval/resolved') {
          resolvedEvents.push({
            approvalId: String(payload.approvalId),
            outcome: String(payload.outcome),
          });
        }
      });

      const shortReq = server.ctx.services.confirmation.createConfirmationRequest(
        user.userId,
        user.spaceId,
        {
          sessionId: session.sessionId,
          kind: 'tool_approval',
          permissionTier: 'run',
          toolName: 'subprocess.exec',
          title: 'Short TTL',
          reason: 'Expires soon',
          ttlSec: 30,
        },
      );
      const longReq = server.ctx.services.confirmation.createConfirmationRequest(
        user.userId,
        user.spaceId,
        {
          sessionId: session.sessionId,
          kind: 'tool_approval',
          permissionTier: 'run',
          toolName: 'subprocess.exec',
          title: 'Long TTL',
          reason: 'Stays pending',
          ttlSec: 300,
        },
      );

      // Advance exactly to shortReq.expiresAtMs (inclusive boundary)
      fakeNow += 30_000;

      const list1 = await apiJson(
        server.baseUrl,
        `/api/v1/spaces/${user.spaceId}/confirmations/pending`,
        { token: user.token },
      );
      expect(list1.status).toBe(200);
      expect(list1.json.data.items.map((i: any) => i.approvalId)).toEqual([longReq.approvalId]);

      // DB row transitioned to unavailable with decidedVia = 'expired' and decidedByUserId = null
      const db = server.ctx.dbHandle.dialect === 'sqlite' ? server.ctx.dbHandle.db : null!;
      const row = db
        .select()
        .from(confirmationRequests)
        .where(eq(confirmationRequests.id, shortReq.approvalId))
        .get()!;
      expect(row.status).toBe('unavailable');
      expect(row.decidedVia).toBe('expired');
      expect(row.decidedByUserId).toBeNull();
      expect(row.decidedAtMs).toBe(fakeNow);

      // Calling listPending a second time does not emit another approval/resolved
      const list2 = await apiJson(
        server.baseUrl,
        `/api/v1/spaces/${user.spaceId}/confirmations/pending`,
        { token: user.token },
      );
      expect(list2.status).toBe(200);
      expect(list2.json.data.items.map((i: any) => i.approvalId)).toEqual([longReq.approvalId]);

      expect(resolvedEvents).toEqual([
        { approvalId: shortReq.approvalId, outcome: 'unavailable' },
      ]);
    });
  });

  it('2. returns not-pending for expired confirmation on respond whether or not listPending ran first', async () => {
    let fakeNow = 1_800_000_000_000;
    await withTempCloudServer({ now: () => fakeNow }, async ({ server }) => {
      const user = await registerUser(server.baseUrl, 'exp_resp_user');
      const session = server.ctx.services.session.createSession(user.userId, user.spaceId, {
        title: 'Expiry Respond Session',
      });

      const directReq = server.ctx.services.confirmation.createConfirmationRequest(
        user.userId,
        user.spaceId,
        {
          sessionId: session.sessionId,
          kind: 'tool_approval',
          permissionTier: 'run',
          toolName: 'subprocess.exec',
          title: 'Direct respond expiry',
          reason: 'Test direct respond',
          ttlSec: 10,
        },
      );
      const afterListReq = server.ctx.services.confirmation.createConfirmationRequest(
        user.userId,
        user.spaceId,
        {
          sessionId: session.sessionId,
          kind: 'tool_approval',
          permissionTier: 'run',
          toolName: 'subprocess.exec',
          title: 'After list expiry',
          reason: 'Test list then respond',
          ttlSec: 10,
        },
      );

      fakeNow += 10_000;

      // Direct respond without listPending
      const directRes = await apiJson(
        server.baseUrl,
        `/api/v1/spaces/${user.spaceId}/confirmations/${directReq.approvalId}/respond`,
        {
          method: 'POST',
          token: user.token,
          body: { decision: 'allowed-once' },
        },
      );
      expect(directRes.status).toBe(200);
      expect(directRes.json.data).toEqual({ status: 'not-pending' });

      const db = server.ctx.dbHandle.dialect === 'sqlite' ? server.ctx.dbHandle.db : null!;
      const directRow = db
        .select()
        .from(confirmationRequests)
        .where(eq(confirmationRequests.id, directReq.approvalId))
        .get()!;
      expect(directRow.status).toBe('unavailable');
      expect(directRow.decidedVia).toBe('expired');
      expect(directRow.decidedByUserId).toBeNull();

      // List first, then respond -> identical not-pending result
      await apiJson(server.baseUrl, `/api/v1/spaces/${user.spaceId}/confirmations/pending`, {
        token: user.token,
      });
      const afterListRes = await apiJson(
        server.baseUrl,
        `/api/v1/spaces/${user.spaceId}/confirmations/${afterListReq.approvalId}/respond`,
        {
          method: 'POST',
          token: user.token,
          body: { decision: 'allowed-once' },
        },
      );
      expect(afterListRes.status).toBe(200);
      expect(afterListRes.json.data).toEqual({ status: 'not-pending' });
    });
  });

  it('3. enforces responder authorization in team spaces (initiator, admin, owner allowed; other member and viewer denied)', async () => {
    await withTempCloudServer({}, async ({ server }) => {
      const owner = await registerUser(server.baseUrl, 'team_owner');
      const admin = await registerUser(server.baseUrl, 'team_admin');
      const memberA = await registerUser(server.baseUrl, 'team_member_a');
      const memberB = await registerUser(server.baseUrl, 'team_member_b');
      const viewer = await registerUser(server.baseUrl, 'team_viewer');

      const teamRes = await apiJson(server.baseUrl, '/api/v1/spaces', {
        method: 'POST',
        token: owner.token,
        body: { name: 'Approval Auth Team', maxMembers: 10 },
      });
      expect(teamRes.status).toBe(201);
      const teamSpaceId = teamRes.json.data.id as string;

      for (const [u, role] of [
        [admin, 'admin'],
        [memberA, 'member'],
        [memberB, 'member'],
        [viewer, 'viewer'],
      ] as const) {
        const addRes = await apiJson(server.baseUrl, `/api/v1/spaces/${teamSpaceId}/members`, {
          method: 'POST',
          token: owner.token,
          body: { userId: u.userId, role },
        });
        expect(addRes.status).toBe(200);
      }

      const session = server.ctx.services.session.createSession(memberA.userId, teamSpaceId, {
        title: 'Member A Session',
      });

      const createReq = () =>
        server.ctx.services.confirmation.createConfirmationRequest(memberA.userId, teamSpaceId, {
          sessionId: session.sessionId,
          kind: 'tool_approval',
          permissionTier: 'run',
          toolName: 'subprocess.exec',
          title: 'Member A request',
          reason: 'Needs decision',
        });

      const req1 = createReq();

      // Another member is denied and request stays pending
      const memberBRes = await apiJson(
        server.baseUrl,
        `/api/v1/spaces/${teamSpaceId}/confirmations/${req1.approvalId}/respond`,
        {
          method: 'POST',
          token: memberB.token,
          body: { decision: 'allowed-once' },
        },
      );
      expect(memberBRes.status).toBe(403);
      expect(memberBRes.json.error.code).toBe('RBAC_SPACE_ACCESS_DENIED');

      // Viewer is denied
      const viewerRes = await apiJson(
        server.baseUrl,
        `/api/v1/spaces/${teamSpaceId}/confirmations/${req1.approvalId}/respond`,
        {
          method: 'POST',
          token: viewer.token,
          body: { decision: 'allowed-once' },
        },
      );
      expect(viewerRes.status).toBe(403);
      expect(viewerRes.json.error.code).toBe('RBAC_SPACE_ACCESS_DENIED');

      // Still pending -> initiator (memberA) can respond
      const pendingBefore = await apiJson(
        server.baseUrl,
        `/api/v1/spaces/${teamSpaceId}/confirmations/pending`,
        { token: owner.token },
      );
      expect(pendingBefore.json.data.items.some((i: any) => i.approvalId === req1.approvalId)).toBe(
        true,
      );

      const memberARes = await apiJson(
        server.baseUrl,
        `/api/v1/spaces/${teamSpaceId}/confirmations/${req1.approvalId}/respond`,
        {
          method: 'POST',
          token: memberA.token,
          body: { decision: 'allowed-once' },
        },
      );
      expect(memberARes.status).toBe(200);
      expect(memberARes.json.data.status).toBe('accepted');

      // Admin can respond to memberA's request
      const req2 = createReq();
      const adminRes = await apiJson(
        server.baseUrl,
        `/api/v1/spaces/${teamSpaceId}/confirmations/${req2.approvalId}/respond`,
        {
          method: 'POST',
          token: admin.token,
          body: { decision: 'rejected' },
        },
      );
      expect(adminRes.status).toBe(200);
      expect(adminRes.json.data.status).toBe('accepted');

      // Owner can respond to memberA's request
      const req3 = createReq();
      const ownerRes = await apiJson(
        server.baseUrl,
        `/api/v1/spaces/${teamSpaceId}/confirmations/${req3.approvalId}/respond`,
        {
          method: 'POST',
          token: owner.token,
          body: { decision: 'allowed-once' },
        },
      );
      expect(ownerRes.status).toBe(200);
      expect(ownerRes.json.data.status).toBe('accepted');
    });
  });

  it('4. rejects snooze on tool_approval via REST and mobile gateway while allowing snooze on needs_you_ask and plan_approval', async () => {
    await withTempCloudServer({}, async ({ server }) => {
      const user = await registerUser(server.baseUrl, 'snooze_user');
      const session = server.ctx.services.session.createSession(user.userId, user.spaceId, {
        title: 'Snooze Session',
      });

      const toolReq = server.ctx.services.confirmation.createConfirmationRequest(
        user.userId,
        user.spaceId,
        {
          sessionId: session.sessionId,
          kind: 'tool_approval',
          permissionTier: 'run',
          toolName: 'subprocess.exec',
          title: 'Tool approval',
          reason: 'Run build',
        },
      );

      // REST snooze on tool_approval -> 400 VALIDATION_ERROR and stays pending
      const restSnooze = await apiJson(
        server.baseUrl,
        `/api/v1/spaces/${user.spaceId}/confirmations/${toolReq.approvalId}/respond`,
        {
          method: 'POST',
          token: user.token,
          body: { decision: 'snooze' },
        },
      );
      expect(restSnooze.status).toBe(400);
      expect(restSnooze.json.error.code).toBe('VALIDATION_ERROR');

      // Mobile gateway snooze on tool_approval -> ok: false, VALIDATION_ERROR
      const mobileWs = new WebSocket(`${server.wsBaseUrl}/mobile/v2/ws`, {
        headers: { authorization: `Bearer ${user.token}` },
      });
      const helloPromise = nextWsJson(mobileWs, (m) => m.type === 'mobile.hello_ack');
      await waitForWsOpen(mobileWs);
      await helloPromise;

      const respPromise = nextWsJson(
        mobileWs,
        (m) => m.type === 'dshd.host.rpc.response' && m.payload?.requestId === 'mob_snooze_tool',
      );
      mobileWs.send(
        JSON.stringify({
          type: 'dshd.host.rpc.request',
          requestId: 'mob_snooze_tool',
          method: 'respond',
          payload: { approvalId: toolReq.approvalId, decision: 'snooze' },
        }),
      );
      const mobResp = await respPromise;
      expect(mobResp.payload.ok).toBe(false);
      expect(mobResp.payload.code).toBe('VALIDATION_ERROR');
      mobileWs.close();

      // tool_approval is still pending
      const pending = await apiJson(
        server.baseUrl,
        `/api/v1/spaces/${user.spaceId}/confirmations/pending`,
        { token: user.token },
      );
      expect(pending.json.data.items.some((i: any) => i.approvalId === toolReq.approvalId)).toBe(
        true,
      );

      // needs_you_ask and plan_approval allow snooze
      for (const kind of ['needs_you_ask', 'plan_approval'] as const) {
        const req = server.ctx.services.confirmation.createConfirmationRequest(
          user.userId,
          user.spaceId,
          {
            sessionId: session.sessionId,
            kind,
            permissionTier: 'read-only',
            toolName: 'ask_user',
            title: `Snooze ${kind}`,
            reason: 'Question',
          },
        );
        const res = await apiJson(
          server.baseUrl,
          `/api/v1/spaces/${user.spaceId}/confirmations/${req.approvalId}/respond`,
          {
            method: 'POST',
            token: user.token,
            body: { decision: 'snooze' },
          },
        );
        expect(res.status).toBe(200);
        expect(res.json.data.status).toBe('accepted');
        expect(res.json.data.outcome).toBe('snoozed');
      }
    });
  });

  it('5. accepts desktop default standing-grant payload (19 tools, ["."], JSON attestation)', async () => {
    const fakeNow = 1_800_000_000_000;
    await withTempCloudServer({ now: () => fakeNow }, async ({ server }) => {
      const user = await registerUser(server.baseUrl, 'desktop_default_user');
      const dev = await registerDevice(server.baseUrl, user.token, user.spaceId, 'Desktop-PC');

      const desktopDefault19Tools = [
        'fs.stat',
        'fs.list',
        'fs.read',
        'fs.write',
        'fs.delete',
        'git.status',
        'git.diff',
        'git.log',
        'git.branch_list',
        'git.commit',
        'git.checkout',
        'git.stage_patch',
        'git.unstage_patch',
        'worktree_list',
        'worktree_ensure',
        'worktree_archive',
        'worktree_restore',
        'handoff_probe',
        'handoff_capture',
      ];
      expect(desktopDefault19Tools).toHaveLength(19);

      const res = await apiJson(
        server.baseUrl,
        `/api/v1/spaces/${user.spaceId}/standing-grants`,
        {
          method: 'POST',
          token: user.token,
          body: {
            botId: 'bot_desktop_default',
            deviceId: dev.deviceId,
            allowedTier: 'run',
            toolAllowlist: desktopDefault19Tools,
            pathPrefixes: ['.'],
            ttlDays: 14,
            localAttestation: makeAttestation(fakeNow, { extraField: 'future-compatible' }),
          },
        },
      );
      expect(res.status).toBe(201);
      expect(res.json.data.pathPrefixes).toEqual(['.']);
    });
  });

  it('6. validates localAttestation issuedAtMs within exact +/- 24h boundary', async () => {
    const fakeNow = 1_800_000_000_000;
    await withTempCloudServer({ now: () => fakeNow }, async ({ server }) => {
      const user = await registerUser(server.baseUrl, 'skew_user');
      const dev = await registerDevice(server.baseUrl, user.token, user.spaceId, 'Skew-PC');

      const tryIssue = (issuedAtMs: number) =>
        apiJson(server.baseUrl, `/api/v1/spaces/${user.spaceId}/standing-grants`, {
          method: 'POST',
          token: user.token,
          body: {
            botId: 'bot_skew',
            deviceId: dev.deviceId,
            allowedTier: 'run',
            toolAllowlist: ['fs.write'],
            pathPrefixes: ['.'],
            ttlDays: 7,
            localAttestation: makeAttestation(issuedAtMs),
          },
        });

      expect((await tryIssue(fakeNow - TWENTY_FOUR_HOURS_MS)).status).toBe(201);
      expect((await tryIssue(fakeNow + TWENTY_FOUR_HOURS_MS)).status).toBe(201);

      const tooOld = await tryIssue(fakeNow - TWENTY_FOUR_HOURS_MS - 1);
      expect(tooOld.status).toBe(403);
      expect(tooOld.json.error.code).toBe('DEVICE_TRUST_DENIED');

      const tooFuture = await tryIssue(fakeNow + TWENTY_FOUR_HOURS_MS + 1);
      expect(tooFuture.status).toBe(403);
      expect(tooFuture.json.error.code).toBe('DEVICE_TRUST_DENIED');
    });
  });

  it('7. rejects each invalid localAttestation variant with 403 DEVICE_TRUST_DENIED', async () => {
    const fakeNow = 1_800_000_000_000;
    await withTempCloudServer({ now: () => fakeNow }, async ({ server }) => {
      const user = await registerUser(server.baseUrl, 'att_invalid_user');
      const dev = await registerDevice(server.baseUrl, user.token, user.spaceId, 'Att-PC');

      const invalidAttestations: Array<string | null> = [
        'plain-string-not-json',
        null,
        'null',
        '[]',
        makeAttestation(fakeNow, { scheme: 'other-scheme-v1' }),
        makeAttestation(fakeNow, { trustMode: 'permissive' }),
        makeAttestation(fakeNow, { nonce: 'short' }),
        makeAttestation(fakeNow, { nonce: 'invalid!chars$here_123456' }),
        makeAttestation(fakeNow, { digest: 'not-43-chars' }),
        makeAttestation(fakeNow, { digest: `${'a'.repeat(42)}=` }),
        makeAttestation(fakeNow, { issuedAtMs: String(fakeNow) }),
        makeAttestation(fakeNow, { issuedAtMs: 0 }),
        makeAttestation(fakeNow, { issuedAtMs: fakeNow + 0.5 }),
      ];

      for (const localAttestation of invalidAttestations) {
        const res = await apiJson(
          server.baseUrl,
          `/api/v1/spaces/${user.spaceId}/standing-grants`,
          {
            method: 'POST',
            token: user.token,
            body: {
              botId: 'bot_att',
              deviceId: dev.deviceId,
              allowedTier: 'run',
              toolAllowlist: ['fs.write'],
              pathPrefixes: ['.'],
              ttlDays: 7,
              localAttestation,
            },
          },
        );
        expect(res.status).toBe(403);
        expect(res.json.error.code).toBe('DEVICE_TRUST_DENIED');
      }
    });
  });

  it('8. verifies device existence, space binding, ownership, revocation, and sealIntact for admin issuers', async () => {
    const fakeNow = 1_800_000_000_000;
    await withTempCloudServer({ now: () => fakeNow }, async ({ server }) => {
      const owner = await registerUser(server.baseUrl, 'dev_check_owner');
      const admin = await registerUser(server.baseUrl, 'dev_check_admin');
      const other = await registerUser(server.baseUrl, 'dev_check_other');

      const teamRes = await apiJson(server.baseUrl, '/api/v1/spaces', {
        method: 'POST',
        token: owner.token,
        body: { name: 'Device Check Team', maxMembers: 5 },
      });
      const teamSpaceId = teamRes.json.data.id as string;
      await apiJson(server.baseUrl, `/api/v1/spaces/${teamSpaceId}/members`, {
        method: 'POST',
        token: owner.token,
        body: { userId: admin.userId, role: 'admin' },
      });

      const ownerDevInTeam = await registerDevice(
        server.baseUrl,
        owner.token,
        teamSpaceId,
        'Owner-Team-PC',
      );
      const otherDevInOtherSpace = await registerDevice(
        server.baseUrl,
        other.token,
        other.spaceId,
        'Other-Space-PC',
      );
      const revokedDev = await registerDevice(
        server.baseUrl,
        owner.token,
        teamSpaceId,
        'Revoked-PC',
      );
      await apiJson(server.baseUrl, `/api/v1/devices/${revokedDev.deviceId}`, {
        method: 'DELETE',
        token: owner.token,
        body: { reason: 'Retired' },
      });

      const brokenSealDev = await registerDevice(
        server.baseUrl,
        owner.token,
        teamSpaceId,
        'Broken-Seal-PC',
      );
      const db = server.ctx.dbHandle.dialect === 'sqlite' ? server.ctx.dbHandle.db : null!;
      db.update(devices)
        .set({ sealIntact: false })
        .where(eq(devices.id, brokenSealDev.deviceId))
        .run();

      const issue = (token: string, deviceId: string, allowedTier: 'read-only' | 'run' = 'run') =>
        apiJson(server.baseUrl, `/api/v1/spaces/${teamSpaceId}/standing-grants`, {
          method: 'POST',
          token,
          body: {
            botId: 'bot_dev_check',
            deviceId,
            allowedTier,
            toolAllowlist: allowedTier === 'run' ? ['fs.write'] : ['fs.read'],
            pathPrefixes: ['.'],
            ttlDays: 7,
            ...(allowedTier === 'run' ? { localAttestation: makeAttestation(fakeNow) } : {}),
          },
        });

      // Non-existent device -> 404 DEVICE_NOT_FOUND
      const missingRes = await issue(owner.token, 'dev_nonexistent_123');
      expect(missingRes.status).toBe(404);
      expect(missingRes.json.error.code).toBe('DEVICE_NOT_FOUND');

      // Device belonging to another space -> 404 DEVICE_NOT_FOUND (same status/code)
      const crossSpaceRes = await issue(owner.token, otherDevInOtherSpace.deviceId);
      expect(crossSpaceRes.status).toBe(404);
      expect(crossSpaceRes.json.error.code).toBe('DEVICE_NOT_FOUND');

      // Device owned by owner, issued by another admin -> 403 DEVICE_TRUST_DENIED (both run & read-only)
      const foreignOwnerRun = await issue(admin.token, ownerDevInTeam.deviceId, 'run');
      expect(foreignOwnerRun.status).toBe(403);
      expect(foreignOwnerRun.json.error.code).toBe('DEVICE_TRUST_DENIED');

      const foreignOwnerRo = await issue(admin.token, ownerDevInTeam.deviceId, 'read-only');
      expect(foreignOwnerRo.status).toBe(403);
      expect(foreignOwnerRo.json.error.code).toBe('DEVICE_TRUST_DENIED');

      // Revoked device -> 403 DEVICE_TRUST_DENIED
      const revokedRes = await issue(owner.token, revokedDev.deviceId);
      expect(revokedRes.status).toBe(403);
      expect(revokedRes.json.error.code).toBe('DEVICE_TRUST_DENIED');

      // sealIntact = false -> 403 DEVICE_TRUST_DENIED
      const brokenSealRes = await issue(owner.token, brokenSealDev.deviceId);
      expect(brokenSealRes.status).toBe(403);
      expect(brokenSealRes.json.error.code).toBe('DEVICE_TRUST_DENIED');
    });
  });

  it('9. validates tool names (wildcards 400, device unregistered/over-tier 403, sandbox bash 201)', async () => {
    const fakeNow = 1_800_000_000_000;
    await withTempCloudServer({ now: () => fakeNow }, async ({ server }) => {
      const user = await registerUser(server.baseUrl, 'tool_policy_user');
      const dev = await registerDevice(server.baseUrl, user.token, user.spaceId, 'Tool-PC');

      // Wildcards / whitespace -> 400
      for (const badTool of ['subprocess.*', 'fs.?', 'fs.[a]', ' fs.read', 'fs.read ']) {
        const res = await apiJson(
          server.baseUrl,
          `/api/v1/spaces/${user.spaceId}/standing-grants`,
          {
            method: 'POST',
            token: user.token,
            body: {
              botId: 'bot_tool',
              allowedTier: 'read-only',
              toolAllowlist: [badTool],
              ttlDays: 7,
            },
          },
        );
        expect(res.status).toBe(400);
        expect(res.json.error.code).toBe('VALIDATION_ERROR');
      }

      // Device-scoped unregistered tool -> 403 DEVICE_TRUST_DENIED
      const unregistered = await apiJson(
        server.baseUrl,
        `/api/v1/spaces/${user.spaceId}/standing-grants`,
        {
          method: 'POST',
          token: user.token,
          body: {
            botId: 'bot_tool',
            deviceId: dev.deviceId,
            allowedTier: 'run',
            toolAllowlist: ['bash'],
            pathPrefixes: ['.'],
            ttlDays: 7,
            localAttestation: makeAttestation(fakeNow),
          },
        },
      );
      expect(unregistered.status).toBe(403);
      expect(unregistered.json.error.code).toBe('DEVICE_TRUST_DENIED');

      // Device-scoped tool exceeding allowedTier -> 403 DEVICE_TRUST_DENIED
      const overTier = await apiJson(
        server.baseUrl,
        `/api/v1/spaces/${user.spaceId}/standing-grants`,
        {
          method: 'POST',
          token: user.token,
          body: {
            botId: 'bot_tool',
            deviceId: dev.deviceId,
            allowedTier: 'read-only',
            toolAllowlist: ['fs.write'],
            pathPrefixes: ['.'],
            ttlDays: 7,
          },
        },
      );
      expect(overTier.status).toBe(403);
      expect(overTier.json.error.code).toBe('DEVICE_TRUST_DENIED');

      // Sandbox grant (no deviceId) with bash -> 201
      const sandboxBash = await apiJson(
        server.baseUrl,
        `/api/v1/spaces/${user.spaceId}/standing-grants`,
        {
          method: 'POST',
          token: user.token,
          body: {
            botId: 'bot_sandbox',
            allowedTier: 'run',
            toolAllowlist: ['bash'],
            pathPrefixes: ['/workspace/app'],
            commandPrefixes: ['npm test'],
            ttlDays: 7,
          },
        },
      );
      expect(sandboxBash.status).toBe(201);
    });
  });

  it('10. validates standing-grant scope constraints with 400 VALIDATION_ERROR', async () => {
    await withTempCloudServer({}, async ({ server }) => {
      const user = await registerUser(server.baseUrl, 'scope_user');

      const invalidBodies: Array<Record<string, unknown>> = [
        // run without any scope
        {
          botId: 'bot_1',
          allowedTier: 'run',
          toolAllowlist: ['fs.write'],
          ttlDays: 7,
        },
        // subprocess.exec without commandPrefixes
        {
          botId: 'bot_1',
          allowedTier: 'run',
          toolAllowlist: ['subprocess.exec'],
          pathPrefixes: ['.'],
          ttlDays: 7,
        },
        // dev_loop_start without commandPrefixes
        {
          botId: 'bot_1',
          allowedTier: 'run',
          toolAllowlist: ['dev_loop_start'],
          logicalRepoKey: 'github.com/acme/repo',
          ttlDays: 7,
        },
        // empty pathPrefix
        {
          botId: 'bot_1',
          allowedTier: 'run',
          toolAllowlist: ['fs.write'],
          pathPrefixes: [''],
          ttlDays: 7,
        },
        // wildcard pathPrefix
        {
          botId: 'bot_1',
          allowedTier: 'run',
          toolAllowlist: ['fs.write'],
          pathPrefixes: ['src/*'],
          ttlDays: 7,
        },
        // traversal pathPrefix
        {
          botId: 'bot_1',
          allowedTier: 'run',
          toolAllowlist: ['fs.write'],
          pathPrefixes: ['src/../etc'],
          ttlDays: 7,
        },
        // empty commandPrefix
        {
          botId: 'bot_1',
          allowedTier: 'run',
          toolAllowlist: ['subprocess.exec'],
          commandPrefixes: ['   '],
          ttlDays: 7,
        },
        // wildcard commandPrefix
        {
          botId: 'bot_1',
          allowedTier: 'run',
          toolAllowlist: ['subprocess.exec'],
          commandPrefixes: ['npm *'],
          ttlDays: 7,
        },
        // shell chaining characters in commandPrefix
        {
          botId: 'bot_1',
          allowedTier: 'run',
          toolAllowlist: ['subprocess.exec'],
          commandPrefixes: ['npm test && echo hi'],
          ttlDays: 7,
        },
        {
          botId: 'bot_1',
          allowedTier: 'run',
          toolAllowlist: ['subprocess.exec'],
          commandPrefixes: ['npm test; ls'],
          ttlDays: 7,
        },
      ];

      for (const body of invalidBodies) {
        const res = await apiJson(
          server.baseUrl,
          `/api/v1/spaces/${user.spaceId}/standing-grants`,
          {
            method: 'POST',
            token: user.token,
            body,
          },
        );
        expect(res.status).toBe(400);
        expect(res.json.error.code).toBe('VALIDATION_ERROR');
      }
    });
  });

  it('11. enforces path and command prefix matching rules and rejects conflicting path fields', async () => {
    const fakeNow = 1_800_000_000_000;
    await withTempCloudServer({ now: () => fakeNow }, async ({ server }) => {
      const user = await registerUser(server.baseUrl, 'match_user');
      const dev = await registerDevice(server.baseUrl, user.token, user.spaceId, 'Match-PC');
      const tunnel = await connectDeviceTunnel(server.wsBaseUrl, dev.deviceId, dev.deviceSecret);
      tunnel.ws.on('message', (raw) => {
        const frame = JSON.parse(raw.toString('utf8'));
        if (frame.type === 'rpc.request') {
          tunnel.ws.send(
            JSON.stringify({ type: 'rpc.response', rpcId: frame.rpcId, ok: true, result: { ok: true } }),
          );
        }
      });

      // Grant with pathPrefixes: ['.']
      const dotGrant = await apiJson(
        server.baseUrl,
        `/api/v1/spaces/${user.spaceId}/standing-grants`,
        {
          method: 'POST',
          token: user.token,
          body: {
            botId: 'bot_m',
            deviceId: dev.deviceId,
            allowedTier: 'run',
            toolAllowlist: ['fs.write'],
            pathPrefixes: ['.'],
            ttlDays: 7,
            localAttestation: makeAttestation(fakeNow),
          },
        },
      );
      expect(dotGrant.status).toBe(201);
      const dotGrantId = dotGrant.json.data.grantId as string;

      // '.' matches relative 'a/b.txt', rejects absolute '/etc/passwd'
      const dotOk = await apiJson(
        server.baseUrl,
        `/api/v1/spaces/${user.spaceId}/standing-grants/${dotGrantId}/verify`,
        {
          method: 'POST',
          token: user.token,
          body: { toolName: 'fs.write', requiredTier: 'run', deviceId: dev.deviceId, path: 'a/b.txt' },
        },
      );
      expect(dotOk.status).toBe(200);

      const dotAbs = await apiJson(
        server.baseUrl,
        `/api/v1/spaces/${user.spaceId}/standing-grants/${dotGrantId}/verify`,
        {
          method: 'POST',
          token: user.token,
          body: { toolName: 'fs.write', requiredTier: 'run', deviceId: dev.deviceId, path: '/etc/passwd' },
        },
      );
      expect(dotAbs.status).toBe(403);

      // Grant with pathPrefixes: ['src'] and commandPrefixes: ['npm test']
      const scopedGrant = await apiJson(
        server.baseUrl,
        `/api/v1/spaces/${user.spaceId}/standing-grants`,
        {
          method: 'POST',
          token: user.token,
          body: {
            botId: 'bot_m',
            deviceId: dev.deviceId,
            allowedTier: 'run',
            toolAllowlist: ['subprocess.exec'],
            pathPrefixes: ['src'],
            commandPrefixes: ['npm test'],
            ttlDays: 7,
            localAttestation: makeAttestation(fakeNow),
          },
        },
      );
      expect(scopedGrant.status).toBe(201);
      const scopedGrantId = scopedGrant.json.data.grantId as string;

      // 'src' matches './src/a' and 'npm test' matches 'npm test -- --run'
      const scopedOk = await apiJson(
        server.baseUrl,
        `/api/v1/spaces/${user.spaceId}/standing-grants/${scopedGrantId}/verify`,
        {
          method: 'POST',
          token: user.token,
          body: {
            toolName: 'subprocess.exec',
            requiredTier: 'run',
            deviceId: dev.deviceId,
            path: './src/a',
            command: 'npm test -- --run',
          },
        },
      );
      expect(scopedOk.status).toBe(200);

      // 'src' does NOT match 'src-other/a'
      const siblingPath = await apiJson(
        server.baseUrl,
        `/api/v1/spaces/${user.spaceId}/standing-grants/${scopedGrantId}/verify`,
        {
          method: 'POST',
          token: user.token,
          body: {
            toolName: 'subprocess.exec',
            requiredTier: 'run',
            deviceId: dev.deviceId,
            path: 'src-other/a',
            command: 'npm test',
          },
        },
      );
      expect(siblingPath.status).toBe(403);

      // 'npm test' does NOT match 'npm testing'
      const cmdPrefixCollision = await apiJson(
        server.baseUrl,
        `/api/v1/spaces/${user.spaceId}/standing-grants/${scopedGrantId}/verify`,
        {
          method: 'POST',
          token: user.token,
          body: {
            toolName: 'subprocess.exec',
            requiredTier: 'run',
            deviceId: dev.deviceId,
            path: 'src/a',
            command: 'npm testing',
          },
        },
      );
      expect(cmdPrefixCollision.status).toBe(403);

      // 'npm test' does NOT match command with chaining characters
      const cmdChaining = await apiJson(
        server.baseUrl,
        `/api/v1/spaces/${user.spaceId}/standing-grants/${scopedGrantId}/verify`,
        {
          method: 'POST',
          token: user.token,
          body: {
            toolName: 'subprocess.exec',
            requiredTier: 'run',
            deviceId: dev.deviceId,
            path: 'src/a',
            command: 'npm test && whoami',
          },
        },
      );
      expect(cmdChaining.status).toBe(403);

      // Conflicting path fields on device RPC rejected
      const conflictRpc = await apiJson(
        server.baseUrl,
        `/api/v1/devices/${dev.deviceId}/rpc`,
        {
          method: 'POST',
          token: user.token,
          body: {
            method: 'fs.write',
            params: { path: 'src/a.ts', targetPath: 'other/b.ts' },
            standingGrantId: dotGrantId,
          },
        },
      );
      expect(conflictRpc.status).toBe(403);
      expect(conflictRpc.json.error.code).toBe('DEVICE_TRUST_DENIED');

      tunnel.ws.close();
    });
  });

  it('12. verifies standingGrantId before dispatching device RPC and leaves calls without standingGrantId unchanged', async () => {
    let fakeNow = 1_800_000_000_000;
    await withTempCloudServer({ now: () => fakeNow }, async ({ server }) => {
      const user = await registerUser(server.baseUrl, 'dispatch_user');
      const dev1 = await registerDevice(server.baseUrl, user.token, user.spaceId, 'Dispatch-PC-1');
      const dev2 = await registerDevice(server.baseUrl, user.token, user.spaceId, 'Dispatch-PC-2');

      const tunnel1 = await connectDeviceTunnel(server.wsBaseUrl, dev1.deviceId, dev1.deviceSecret);
      const receivedRpcFrames: Array<Record<string, unknown>> = [];
      tunnel1.ws.on('message', (raw) => {
        const frame = JSON.parse(raw.toString('utf8')) as Record<string, unknown>;
        if (frame.type === 'rpc.request') {
          receivedRpcFrames.push(frame);
          tunnel1.ws.send(
            JSON.stringify({
              type: 'rpc.response',
              rpcId: frame.rpcId,
              ok: true,
              result: { standingGrantIdSeen: frame.standingGrantId },
            }),
          );
        }
      });

      // Valid device-bound grant for dev1
      const validGrantRes = await apiJson(
        server.baseUrl,
        `/api/v1/spaces/${user.spaceId}/standing-grants`,
        {
          method: 'POST',
          token: user.token,
          body: {
            botId: 'bot_d',
            deviceId: dev1.deviceId,
            allowedTier: 'run',
            toolAllowlist: ['fs.write'],
            pathPrefixes: ['.'],
            ttlDays: 1,
            localAttestation: makeAttestation(fakeNow),
          },
        },
      );
      const validGrantId = validGrantRes.json.data.grantId as string;

      // Grant without deviceId (sandbox grant)
      const unboundGrantRes = await apiJson(
        server.baseUrl,
        `/api/v1/spaces/${user.spaceId}/standing-grants`,
        {
          method: 'POST',
          token: user.token,
          body: {
            botId: 'bot_d',
            allowedTier: 'run',
            toolAllowlist: ['fs.write'],
            pathPrefixes: ['.'],
            ttlDays: 1,
          },
        },
      );
      const unboundGrantId = unboundGrantRes.json.data.grantId as string;

      // Grant bound to dev2
      const otherDevGrantRes = await apiJson(
        server.baseUrl,
        `/api/v1/spaces/${user.spaceId}/standing-grants`,
        {
          method: 'POST',
          token: user.token,
          body: {
            botId: 'bot_d',
            deviceId: dev2.deviceId,
            allowedTier: 'run',
            toolAllowlist: ['fs.write'],
            pathPrefixes: ['.'],
            ttlDays: 1,
            localAttestation: makeAttestation(fakeNow),
          },
        },
      );
      const otherDevGrantId = otherDevGrantRes.json.data.grantId as string;

      // Valid grant reaches device with cloud grantId
      const okRpc = await apiJson(server.baseUrl, `/api/v1/devices/${dev1.deviceId}/rpc`, {
        method: 'POST',
        token: user.token,
        body: {
          method: 'fs.write',
          params: { path: 'src/index.ts', content: 'hi' },
          standingGrantId: validGrantId,
        },
      });
      expect(okRpc.status).toBe(200);
      expect(okRpc.json.data.result.standingGrantIdSeen).toBe(validGrantId);
      expect(receivedRpcFrames).toHaveLength(1);

      // Without standingGrantId still reaches device normally
      const noGrantRpc = await apiJson(server.baseUrl, `/api/v1/devices/${dev1.deviceId}/rpc`, {
        method: 'POST',
        token: user.token,
        body: {
          method: 'fs.write',
          params: { path: 'src/index.ts', content: 'hi' },
        },
      });
      expect(noGrantRpc.status).toBe(200);
      expect(noGrantRpc.json.data.result.standingGrantIdSeen).toBeNull();
      expect(receivedRpcFrames).toHaveLength(2);

      // Unknown grant -> 403 DEVICE_TRUST_DENIED, device does NOT receive rpc.request
      const unknownRpc = await apiJson(server.baseUrl, `/api/v1/devices/${dev1.deviceId}/rpc`, {
        method: 'POST',
        token: user.token,
        body: { method: 'fs.write', params: { path: 'a.txt' }, standingGrantId: 'sg_unknown' },
      });
      expect(unknownRpc.status).toBe(403);
      expect(unknownRpc.json.error.code).toBe('DEVICE_TRUST_DENIED');

      // Unbound grant -> 403 DEVICE_TRUST_DENIED
      const unboundRpc = await apiJson(server.baseUrl, `/api/v1/devices/${dev1.deviceId}/rpc`, {
        method: 'POST',
        token: user.token,
        body: { method: 'fs.write', params: { path: 'a.txt' }, standingGrantId: unboundGrantId },
      });
      expect(unboundRpc.status).toBe(403);
      expect(unboundRpc.json.error.code).toBe('DEVICE_TRUST_DENIED');

      // Other device grant -> 403 DEVICE_TRUST_DENIED
      const otherDevRpc = await apiJson(server.baseUrl, `/api/v1/devices/${dev1.deviceId}/rpc`, {
        method: 'POST',
        token: user.token,
        body: { method: 'fs.write', params: { path: 'a.txt' }, standingGrantId: otherDevGrantId },
      });
      expect(otherDevRpc.status).toBe(403);
      expect(otherDevRpc.json.error.code).toBe('DEVICE_TRUST_DENIED');

      // Tool not in allowlist -> 403 DEVICE_TRUST_DENIED
      const wrongToolRpc = await apiJson(server.baseUrl, `/api/v1/devices/${dev1.deviceId}/rpc`, {
        method: 'POST',
        token: user.token,
        body: { method: 'fs.delete', params: { path: 'a.txt' }, standingGrantId: validGrantId },
      });
      expect(wrongToolRpc.status).toBe(403);
      expect(wrongToolRpc.json.error.code).toBe('DEVICE_TRUST_DENIED');

      // Expired grant -> 403 DEVICE_TRUST_DENIED with details.reason === 'APPROVAL_EXPIRED'
      fakeNow += TWENTY_FOUR_HOURS_MS;
      const expiredRpc = await apiJson(server.baseUrl, `/api/v1/devices/${dev1.deviceId}/rpc`, {
        method: 'POST',
        token: user.token,
        body: { method: 'fs.write', params: { path: 'a.txt' }, standingGrantId: validGrantId },
      });
      expect(expiredRpc.status).toBe(403);
      expect(expiredRpc.json.error.code).toBe('DEVICE_TRUST_DENIED');
      expect(expiredRpc.json.error.details.reason).toBe('APPROVAL_EXPIRED');

      // None of the rejected RPCs reached the device
      await sleep(30);
      expect(receivedRpcFrames).toHaveLength(2);

      tunnel1.ws.close();
    });
  });

  it('13. returns accurate revocation outcomes (404, revoked: true, alreadyRevoked: true) and blocks subsequent device RPC', async () => {
    let fakeNow = 1_800_000_000_000;
    await withTempCloudServer({ now: () => fakeNow }, async ({ server }) => {
      const user = await registerUser(server.baseUrl, 'revoke_user');
      const dev = await registerDevice(server.baseUrl, user.token, user.spaceId, 'Revoke-PC');
      const tunnel = await connectDeviceTunnel(server.wsBaseUrl, dev.deviceId, dev.deviceSecret);

      // Missing grant -> 404 VALIDATION_ERROR
      const missingRevoke = await apiJson(
        server.baseUrl,
        `/api/v1/spaces/${user.spaceId}/standing-grants/sg_missing_999`,
        { method: 'DELETE', token: user.token },
      );
      expect(missingRevoke.status).toBe(404);
      expect(missingRevoke.json.error.code).toBe('VALIDATION_ERROR');

      const grantRes = await apiJson(
        server.baseUrl,
        `/api/v1/spaces/${user.spaceId}/standing-grants`,
        {
          method: 'POST',
          token: user.token,
          body: {
            botId: 'bot_r',
            deviceId: dev.deviceId,
            allowedTier: 'run',
            toolAllowlist: ['fs.write'],
            pathPrefixes: ['.'],
            ttlDays: 7,
            localAttestation: makeAttestation(fakeNow),
          },
        },
      );
      const grantId = grantRes.json.data.grantId as string;

      // First revoke -> 200 { revoked: true }
      fakeNow += 5_000;
      const firstRevokeAt = fakeNow;
      const firstRevoke = await apiJson(
        server.baseUrl,
        `/api/v1/spaces/${user.spaceId}/standing-grants/${grantId}`,
        { method: 'DELETE', token: user.token },
      );
      expect(firstRevoke.status).toBe(200);
      expect(firstRevoke.json.data).toEqual({ revoked: true });

      // Second revoke -> 200 { revoked: false, alreadyRevoked: true }, revokedAtMs unchanged
      fakeNow += 5_000;
      const secondRevoke = await apiJson(
        server.baseUrl,
        `/api/v1/spaces/${user.spaceId}/standing-grants/${grantId}`,
        { method: 'DELETE', token: user.token },
      );
      expect(secondRevoke.status).toBe(200);
      expect(secondRevoke.json.data).toEqual({ revoked: false, alreadyRevoked: true });

      const db = server.ctx.dbHandle.dialect === 'sqlite' ? server.ctx.dbHandle.db : null!;
      const row = db.select().from(standingGrants).where(eq(standingGrants.id, grantId)).get()!;
      expect(row.revokedAtMs).toBe(firstRevokeAt);

      // Dispatching with revoked grantId -> 403 DEVICE_TRUST_DENIED with details.reason === 'STANDING_GRANT_REVOKED'
      const rpcAfterRevoke = await apiJson(
        server.baseUrl,
        `/api/v1/devices/${dev.deviceId}/rpc`,
        {
          method: 'POST',
          token: user.token,
          body: {
            method: 'fs.write',
            params: { path: 'a.txt' },
            standingGrantId: grantId,
          },
        },
      );
      expect(rpcAfterRevoke.status).toBe(403);
      expect(rpcAfterRevoke.json.error.code).toBe('DEVICE_TRUST_DENIED');
      expect(rpcAfterRevoke.json.error.details.reason).toBe('STANDING_GRANT_REVOKED');

      tunnel.ws.close();
    });
  });

  it('14. broadcasts standing_grant.revoked to targeted or same-space online devices only, never across spaces or on duplicate revoke', async () => {
    let fakeNow = 1_800_000_000_000;
    await withTempCloudServer({ now: () => fakeNow }, async ({ server }) => {
      const userA = await registerUser(server.baseUrl, 'notify_user_a');
      const userB = await registerUser(server.baseUrl, 'notify_user_b');

      const devA1 = await registerDevice(server.baseUrl, userA.token, userA.spaceId, 'SpaceA-Dev1');
      const devA2 = await registerDevice(server.baseUrl, userA.token, userA.spaceId, 'SpaceA-Dev2');
      const devB1 = await registerDevice(server.baseUrl, userB.token, userB.spaceId, 'SpaceB-Dev1');

      const tA1 = await connectDeviceTunnel(server.wsBaseUrl, devA1.deviceId, devA1.deviceSecret);
      const tA2 = await connectDeviceTunnel(server.wsBaseUrl, devA2.deviceId, devA2.deviceSecret);
      const tB1 = await connectDeviceTunnel(server.wsBaseUrl, devB1.deviceId, devB1.deviceSecret);

      // Device-bound grant for devA1
      const boundGrantRes = await apiJson(
        server.baseUrl,
        `/api/v1/spaces/${userA.spaceId}/standing-grants`,
        {
          method: 'POST',
          token: userA.token,
          body: {
            botId: 'bot_n',
            deviceId: devA1.deviceId,
            allowedTier: 'run',
            toolAllowlist: ['fs.write'],
            pathPrefixes: ['.'],
            ttlDays: 7,
            localAttestation: makeAttestation(fakeNow),
          },
        },
      );
      const boundGrantId = boundGrantRes.json.data.grantId as string;

      // Space-wide (unbound) grant in spaceA
      const unboundGrantRes = await apiJson(
        server.baseUrl,
        `/api/v1/spaces/${userA.spaceId}/standing-grants`,
        {
          method: 'POST',
          token: userA.token,
          body: {
            botId: 'bot_n',
            allowedTier: 'run',
            toolAllowlist: ['bash'],
            pathPrefixes: ['/workspace/app'],
            ttlDays: 7,
          },
        },
      );
      const unboundGrantId = unboundGrantRes.json.data.grantId as string;

      // Revoke bound grant -> only devA1 receives standing_grant.revoked
      fakeNow += 1_000;
      const boundRevokeAt = fakeNow;
      const boundNotifyPromise = nextWsJson(
        tA1.ws,
        (m) => m.type === 'standing_grant.revoked' && m.grantId === boundGrantId,
      );
      const r1 = await apiJson(
        server.baseUrl,
        `/api/v1/spaces/${userA.spaceId}/standing-grants/${boundGrantId}`,
        { method: 'DELETE', token: userA.token },
      );
      expect(r1.status).toBe(200);
      const boundNotify = await boundNotifyPromise;
      expect(boundNotify).toEqual({
        type: 'standing_grant.revoked',
        spaceId: userA.spaceId,
        grantId: boundGrantId,
        deviceId: devA1.deviceId,
        revokedAtMs: boundRevokeAt,
      });

      // Duplicate revoke does NOT re-notify
      fakeNow += 1_000;
      const r1Dup = await apiJson(
        server.baseUrl,
        `/api/v1/spaces/${userA.spaceId}/standing-grants/${boundGrantId}`,
        { method: 'DELETE', token: userA.token },
      );
      expect(r1Dup.status).toBe(200);
      expect(r1Dup.json.data).toEqual({ revoked: false, alreadyRevoked: true });

      // Revoke unbound grant -> both devA1 and devA2 receive standing_grant.revoked, devB1 does NOT
      fakeNow += 1_000;
      const unboundRevokeAt = fakeNow;
      const a1UnboundPromise = nextWsJson(
        tA1.ws,
        (m) => m.type === 'standing_grant.revoked' && m.grantId === unboundGrantId,
      );
      const a2UnboundPromise = nextWsJson(
        tA2.ws,
        (m) => m.type === 'standing_grant.revoked' && m.grantId === unboundGrantId,
      );
      const r2 = await apiJson(
        server.baseUrl,
        `/api/v1/spaces/${userA.spaceId}/standing-grants/${unboundGrantId}`,
        { method: 'DELETE', token: userA.token },
      );
      expect(r2.status).toBe(200);

      expect(await a1UnboundPromise).toEqual({
        type: 'standing_grant.revoked',
        spaceId: userA.spaceId,
        grantId: unboundGrantId,
        deviceId: null,
        revokedAtMs: unboundRevokeAt,
      });
      expect(await a2UnboundPromise).toEqual({
        type: 'standing_grant.revoked',
        spaceId: userA.spaceId,
        grantId: unboundGrantId,
        deviceId: null,
        revokedAtMs: unboundRevokeAt,
      });

      await sleep(50);

      const revokedFramesA1 = tA1.frames.filter((f) => f.type === 'standing_grant.revoked');
      const revokedFramesA2 = tA2.frames.filter((f) => f.type === 'standing_grant.revoked');
      const revokedFramesB1 = tB1.frames.filter((f) => f.type === 'standing_grant.revoked');

      expect(revokedFramesA1).toHaveLength(2);
      expect(revokedFramesA2).toHaveLength(1);
      expect(revokedFramesA2[0]!.grantId).toBe(unboundGrantId);
      expect(revokedFramesB1).toHaveLength(0);

      tA1.ws.close();
      tA2.ws.close();
      tB1.ws.close();
    });
  });
});
