import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { decodeJwt } from 'jose';
import { describe, expect, it } from 'vitest';
import WebSocket from 'ws';
import { computePkceS256Challenge, signAccessJwt } from '../src/modules/auth/crypto.js';
import { DeviceTunnelRegistry } from '../src/modules/devices/registry.js';
import { apiJson, withTempCloudServer } from './helpers.js';

const TINY_PNG = Buffer.from(
  'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==',
  'base64',
);
const TINY_JPEG = Buffer.from([0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 0x4a, 0x46, 0x49, 0x46, 0x00, 0x01]);

function nextJsonFrame(ws: WebSocket, predicate?: (msg: Record<string, unknown>) => boolean, timeoutMs = 4000) {
  return new Promise<Record<string, unknown>>((resolve, reject) => {
    const timer = setTimeout(() => {
      cleanup();
      reject(new Error('Timed out waiting for WebSocket frame'));
    }, timeoutMs);
    const onMessage = (raw: WebSocket.RawData) => {
      const parsed = JSON.parse(raw.toString('utf8')) as Record<string, unknown>;
      if (!predicate || predicate(parsed)) {
        cleanup();
        resolve(parsed);
      }
    };
    const onClose = (code: number, reason: Buffer) => {
      cleanup();
      reject(new Error(`Socket closed (${code}: ${reason.toString('utf8')}) while waiting for frame`));
    };
    const cleanup = () => {
      clearTimeout(timer);
      ws.off('message', onMessage);
      ws.off('close', onClose);
    };
    ws.on('message', onMessage);
    ws.on('close', onClose);
  });
}

function waitForClose(ws: WebSocket, timeoutMs = 4000) {
  return new Promise<{ code: number; reason: string }>((resolve, reject) => {
    if (ws.readyState === WebSocket.CLOSED) {
      resolve({ code: 1000, reason: '' });
      return;
    }
    const timer = setTimeout(() => {
      reject(new Error('Timed out waiting for WebSocket close'));
    }, timeoutMs);
    ws.once('close', (code, reason) => {
      clearTimeout(timer);
      resolve({ code, reason: reason.toString('utf8') });
    });
  });
}

describe('Account Sync, Portal Routing, Session Security, Billing RBAC & Realtime Push E2E', () => {
  it('routes /login, /register, /account to portal.html with strict security headers while keeping / on index.html', async () => {
    const tmpRoot = mkdtempSync(join(tmpdir(), 'wisle-portal-static-'));
    try {
      const siteWithPortal = join(tmpRoot, 'with-portal');
      mkdirSync(siteWithPortal, { recursive: true });
      writeFileSync(join(siteWithPortal, 'index.html'), '<!doctype html><title>HomePage</title>', 'utf8');
      writeFileSync(join(siteWithPortal, 'portal.html'), '<!doctype html><title>PortalPage</title>', 'utf8');

      await withTempCloudServer({ config: { siteDir: siteWithPortal } }, async ({ server }) => {
        const home = await fetch(`${server.baseUrl}/`);
        expect(home.status).toBe(200);
        expect(await home.text()).toContain('HomePage');

        for (const path of ['/login', '/login/', '/register', '/register/', '/account', '/account/', '/portal.html']) {
          const res = await fetch(`${server.baseUrl}${path}`);
          expect(res.status, path).toBe(200);
          expect(await res.text(), path).toContain('PortalPage');
          expect(res.headers.get('x-frame-options'), path).toBe('DENY');
          expect(res.headers.get('referrer-policy'), path).toBe('same-origin');
          expect(res.headers.get('x-content-type-options'), path).toBe('nosniff');
          expect(res.headers.get('cache-control'), path).toBe('no-cache');

          const head = await fetch(`${server.baseUrl}${path}`, { method: 'HEAD' });
          expect(head.status, `HEAD ${path}`).toBe(200);
          expect(head.headers.get('x-frame-options'), `HEAD ${path}`).toBe('DENY');
          expect(await head.text()).toBe('');
        }
      });

      const siteWithoutPortal = join(tmpRoot, 'without-portal');
      mkdirSync(siteWithoutPortal, { recursive: true });
      writeFileSync(join(siteWithoutPortal, 'index.html'), '<!doctype html><title>FallbackIndex</title>', 'utf8');

      await withTempCloudServer({ config: { siteDir: siteWithoutPortal } }, async ({ server }) => {
        const fallback = await fetch(`${server.baseUrl}/account`);
        expect(fallback.status).toBe(200);
        expect(await fallback.text()).toContain('FallbackIndex');
        expect(fallback.headers.get('x-frame-options')).toBe('DENY');
        expect(fallback.headers.get('referrer-policy')).toBe('same-origin');
      });
    } finally {
      rmSync(tmpRoot, { recursive: true, force: true });
    }
  });

  it('enforces UserSummary fields, listUserSpaces ordering, Pre-Account-Takeover 409 CONFLICT, and displayName backfill', async () => {
    await withTempCloudServer({}, async ({ server }) => {
      const reg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
        method: 'POST',
        body: {
          username: 'carol',
          email: 'carol@example.com',
          password: 'Password123!',
          displayName: 'Carol',
        },
      });
      expect(reg.status).toBe(201);
      expect(reg.json.data.user.hasPassword).toBe(true);
      expect(typeof reg.json.data.user.updatedAtMs).toBe('number');
      const token = reg.json.data.accessToken as string;
      const initialUpdatedAtMs = reg.json.data.user.updatedAtMs as number;

      // Create two team spaces and verify listUserSpaces always puts personal first, then team by createdAtMs ASC
      const team1 = await apiJson(server.baseUrl, '/api/v1/spaces', {
        method: 'POST',
        token,
        body: { name: 'Team Alpha' },
      });
      expect(team1.status).toBe(201);
      await new Promise((r) => setTimeout(r, 5));
      const team2 = await apiJson(server.baseUrl, '/api/v1/spaces', {
        method: 'POST',
        token,
        body: { name: 'Team Beta' },
      });
      expect(team2.status).toBe(201);

      const me = await apiJson(server.baseUrl, '/api/v1/auth/me', { token });
      expect(me.status).toBe(200);
      expect(me.json.data.user.hasPassword).toBe(true);
      expect(me.json.data.user.updatedAtMs).toBe(initialUpdatedAtMs);
      expect(me.json.data.externalIdentities).toEqual([]);
      expect(me.json.data.spaces[0].kind).toBe('personal');
      expect(me.json.data.spaces[1].id).toBe(team1.json.data.id);
      expect(me.json.data.spaces[2].id).toBe(team2.json.data.id);

      // PATCH /auth/me advances updatedAtMs
      const patched = await apiJson(server.baseUrl, '/api/v1/auth/me', {
        method: 'PATCH',
        token,
        body: { displayName: 'Carol V2' },
      });
      expect(patched.status).toBe(200);
      expect(patched.json.data.user.updatedAtMs).toBeGreaterThan(initialUpdatedAtMs);

      // Pre-Account-Takeover: pure password user cannot be silently merged via verified external OAuth
      expect(() =>
        server.ctx.services.identity.resolveOrCreateExternalUser({
          providerId: 'github',
          kind: 'github',
          subject: 'gh_carol_999',
          email: 'carol@example.com',
          emailVerified: true,
          usernameHint: 'carol_gh',
          displayName: 'Carol GH',
        }),
      ).toThrowError(/refusing automatic OAuth account merge/i);

      // External user with empty displayName gets backfilled on subsequent login
      const ext1 = server.ctx.services.identity.resolveOrCreateExternalUser({
        providerId: 'github',
        kind: 'github',
        subject: 'gh_dave_1',
        email: 'dave@example.com',
        emailVerified: true,
        usernameHint: 'dave',
        displayName: '   ',
      });
      // Force blank displayName in DB to verify backfill on re-login
      if (server.ctx.dbHandle.dialect === 'sqlite') {
        server.ctx.dbHandle.rawSqlite
          .prepare('UPDATE users SET display_name = ? WHERE id = ?')
          .run('', ext1.user.id);
      }

      const ext2 = server.ctx.services.identity.resolveOrCreateExternalUser({
        providerId: 'github',
        kind: 'github',
        subject: 'gh_dave_1',
        email: 'dave@example.com',
        emailVerified: true,
        usernameHint: 'dave',
        displayName: 'Dave Restored',
      });
      expect(ext2.user.id).toBe(ext1.user.id);
      expect(ext2.user.displayName).toBe('Dave Restored');

      const daveTokens = await server.ctx.services.auth.issueSessionTokensForUser(ext2.user.id);
      const daveMe = await apiJson(server.baseUrl, '/api/v1/auth/me', {
        token: daveTokens.accessToken,
      });
      expect(daveMe.status).toBe(200);
      expect(daveMe.json.data.user.hasPassword).toBe(false);
      expect(daveMe.json.data.externalIdentities).toHaveLength(1);
      expect(daveMe.json.data.externalIdentities[0]).toMatchObject({
        providerId: 'github',
        email: 'dave@example.com',
        emailVerified: true,
      });
    });
  });

  it('enforces avatar body-limit pre-check (413), write-before-delete, and CORS/CORP headers', async () => {
    const tmpRoot = mkdtempSync(join(tmpdir(), 'wisle-avatar-hardening-'));
    try {
      await withTempCloudServer(
        { config: { avatarStorageRoot: join(tmpRoot, 'avatars') } },
        async ({ server }) => {
          const reg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
            method: 'POST',
            body: { username: 'ava', email: 'ava@example.com', password: 'Password123!' },
          });
          const token = reg.json.data.accessToken as string;

          // JSON body > 2 MiB rejected with 413 before full buffering
          const hugeJsonRes = await fetch(`${server.baseUrl}/api/v1/auth/me/avatar`, {
            method: 'POST',
            headers: {
              authorization: `Bearer ${token}`,
              'content-type': 'application/json',
            },
            body: JSON.stringify({ contentBase64: 'A'.repeat(2_200_000) }),
          });
          expect(hugeJsonRes.status).toBe(413);

          // Multipart body > 1.5 MiB rejected with 413
          const hugeForm = new FormData();
          hugeForm.set('file', new Blob([Buffer.alloc(1_700_000)], { type: 'image/png' }), 'huge.png');
          const hugeMultipartRes = await fetch(`${server.baseUrl}/api/v1/auth/me/avatar`, {
            method: 'POST',
            headers: { authorization: `Bearer ${token}` },
            body: hugeForm,
          });
          expect(hugeMultipartRes.status).toBe(413);

          // Valid PNG upload
          const up1 = await apiJson(server.baseUrl, '/api/v1/auth/me/avatar', {
            method: 'POST',
            token,
            body: { dataUrl: `data:image/png;base64,${TINY_PNG.toString('base64')}` },
          });
          expect(up1.status).toBe(201);
          expect(up1.json.data.user.hasPassword).toBe(true);
          expect(typeof up1.json.data.user.updatedAtMs).toBe('number');
          const url1 = up1.json.data.avatarUrl as string;

          // Verify CORS + CORP + immutable cache headers
          const imgRes = await fetch(`${server.baseUrl}${url1}`);
          expect(imgRes.status).toBe(200);
          expect(imgRes.headers.get('cross-origin-resource-policy')).toBe('cross-origin');
          expect(imgRes.headers.get('access-control-allow-origin')).toBe('*');
          expect(imgRes.headers.get('cache-control')).toBe('public, max-age=31536000, immutable');
          expect(imgRes.headers.get('x-content-type-options')).toBe('nosniff');

          // Replacing with JPEG deletes old PNG cleanly
          const up2 = await apiJson(server.baseUrl, '/api/v1/auth/me/avatar', {
            method: 'POST',
            token,
            body: { contentBase64: TINY_JPEG.toString('base64') },
          });
          expect(up2.status).toBe(201);
          expect(up2.json.data.user.updatedAtMs).toBeGreaterThan(up1.json.data.user.updatedAtMs);
          expect((await fetch(`${server.baseUrl}${url1}`)).status).toBe(404);
          expect((await fetch(`${server.baseUrl}${up2.json.data.avatarUrl}`)).status).toBe(200);
        },
      );
    } finally {
      rmSync(tmpRoot, { recursive: true, force: true });
    }
  });

  it('revokes other sessions & disconnects Mobile WS on password change, exposes session APIs, and supports expired-JWT logout via refreshToken', async () => {
    // 1. Password change blocked when password authMethod is disabled
    await withTempCloudServer(
      { config: { serverMode: 'official', authMethods: ['github', 'pkce'] } },
      async ({ server }) => {
        const ext = server.ctx.services.identity.resolveOrCreateExternalUser({
          providerId: 'github',
          kind: 'github',
          subject: 'gh_nopwd_1',
          email: 'nopwd@example.com',
          emailVerified: true,
        });
        const tok = await server.ctx.services.auth.issueSessionTokensForUser(ext.user.id);
        const res = await apiJson(server.baseUrl, '/api/v1/auth/password', {
          method: 'POST',
          token: tok.accessToken,
          body: { newPassword: 'NewPassword123!' },
        });
        expect(res.status).toBe(403);
        expect(res.json.error.code).toBe('AUTH_FORBIDDEN');
      },
    );

    // 2. Full session management, password kick, runner preservation, and expired-JWT logout
    await withTempCloudServer({}, async ({ server }) => {
      const reg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
        method: 'POST',
        body: { username: 'eve', email: 'eve@example.com', password: 'Password123!' },
      });
      const userId = reg.json.data.user.id as string;
      const spaceId = reg.json.data.defaultSpace.id as string;
      const tokenA = reg.json.data.accessToken as string;

      const loginB = await apiJson(server.baseUrl, '/api/v1/auth/login', {
        method: 'POST',
        body: { usernameOrEmail: 'eve@example.com', password: 'Password123!' },
      });
      const tokenB = loginB.json.data.accessToken as string;
      const refreshB = loginB.json.data.refreshToken as string;

      const loginC = await apiJson(server.baseUrl, '/api/v1/auth/login', {
        method: 'POST',
        body: { usernameOrEmail: 'eve@example.com', password: 'Password123!' },
      });
      const tokenC = loginC.json.data.accessToken as string;
      const refreshC = loginC.json.data.refreshToken as string;

      // Mint a sandbox runner session (must NOT be listed or revoked by user password change / logout-all)
      const runnerTok = await server.ctx.services.auth.mintRunnerAccessToken({ userId, spaceId });

      // Connect Mobile WS with Session C
      const mobileWsC = new WebSocket(`${server.wsBaseUrl}/mobile/v2/ws`, ['wisle.v1'], {
        headers: { authorization: `Bearer ${tokenC}` },
      });
      const mobileAckC = await nextJsonFrame(mobileWsC, (m) => m.type === 'mobile.hello_ack');
      expect(mobileAckC.userId).toBe(userId);
      const mobileClosePromise = waitForClose(mobileWsC);

      // GET /auth/sessions returns 3 user sessions (excluding runner session)
      const listRes = await apiJson(server.baseUrl, '/api/v1/auth/sessions', { token: tokenA });
      expect(listRes.status).toBe(200);
      const items = listRes.json.data.items as Array<{
        id: string;
        isCurrent: boolean;
        createdAtMs: number;
        expiresAtMs: number;
        authProvider: string;
      }>;
      expect(items).toHaveLength(3);
      expect(items.filter((i) => i.isCurrent)).toHaveLength(1);
      expect(items.every((i) => !i.id.startsWith('rses_'))).toBe(true);
      expect(items.every((i) => i.authProvider === 'password')).toBe(true);

      // DELETE /auth/sessions/:id revokes Session B
      const verifiedB = await server.ctx.services.auth.verifyBearerToken(tokenB);
      const delB = await apiJson(server.baseUrl, `/api/v1/auth/sessions/${verifiedB.sessionId}`, {
        method: 'DELETE',
        token: tokenA,
      });
      expect(delB.status).toBe(200);
      expect((await apiJson(server.baseUrl, '/api/v1/auth/me', { token: tokenB })).status).toBe(401);
      expect(
        (
          await apiJson(server.baseUrl, '/api/v1/auth/oauth/token', {
            method: 'POST',
            body: { grantType: 'refresh_token', refreshToken: refreshB },
          })
        ).status,
      ).toBe(401);

      // POST /auth/password from Session A kicks Session C (including Mobile WS) while keeping Session A & runner alive
      const pwRes = await apiJson(server.baseUrl, '/api/v1/auth/password', {
        method: 'POST',
        token: tokenA,
        body: { currentPassword: 'Password123!', newPassword: 'NewPassword456!' },
      });
      expect(pwRes.status).toBe(200);
      expect(pwRes.json.data.changed).toBe(true);
      expect(pwRes.json.data.revokedOtherSessions).toBe(1);

      const closeEv = await mobileClosePromise;
      expect(closeEv.code).toBe(4001);
      expect(closeEv.reason).toBe('SESSION_REVOKED');

      expect((await apiJson(server.baseUrl, '/api/v1/auth/me', { token: tokenA })).status).toBe(200);
      expect((await apiJson(server.baseUrl, '/api/v1/auth/me', { token: tokenC })).status).toBe(401);
      expect(
        (
          await apiJson(server.baseUrl, '/api/v1/auth/oauth/token', {
            method: 'POST',
            body: { grantType: 'refresh_token', refreshToken: refreshC },
          })
        ).status,
      ).toBe(401);
      expect(server.ctx.services.auth.isSessionActive(runnerTok.sessionId)).toBe(true);

      // POST /auth/logout-all revokes newly created other session while preserving current session
      const loginD = await apiJson(server.baseUrl, '/api/v1/auth/login', {
        method: 'POST',
        body: { usernameOrEmail: 'eve@example.com', password: 'NewPassword456!' },
      });
      const tokenD = loginD.json.data.accessToken as string;
      const logoutAllRes = await apiJson(server.baseUrl, '/api/v1/auth/logout-all', {
        method: 'POST',
        token: tokenA,
      });
      expect(logoutAllRes.status).toBe(200);
      expect(logoutAllRes.json.data.revokedOtherSessions).toBe(1);
      expect((await apiJson(server.baseUrl, '/api/v1/auth/me', { token: tokenD })).status).toBe(401);
      expect((await apiJson(server.baseUrl, '/api/v1/auth/me', { token: tokenA })).status).toBe(200);
      expect(server.ctx.services.auth.isSessionActive(runnerTok.sessionId)).toBe(true);

      // POST /auth/logout with an EXPIRED access token + valid refreshToken succeeds and revokes session
      const loginE = await apiJson(server.baseUrl, '/api/v1/auth/login', {
        method: 'POST',
        body: { usernameOrEmail: 'eve@example.com', password: 'NewPassword456!' },
      });
      const refreshE = loginE.json.data.refreshToken as string;
      const verifiedE = await server.ctx.services.auth.verifyBearerToken(loginE.json.data.accessToken);
      const expiredJwtE = await signAccessJwt(
        { userId, sessionId: verifiedE.sessionId, spaceId },
        {
          secret: server.ctx.config.jwtSecret,
          issuer: server.ctx.config.jwtIssuer,
          ttlSec: -10,
        },
      );
      const expiredLogout = await apiJson(server.baseUrl, '/api/v1/auth/logout', {
        method: 'POST',
        token: expiredJwtE,
        body: { refreshToken: refreshE },
      });
      expect(expiredLogout.status).toBe(200);
      expect(expiredLogout.json.data.loggedOut).toBe(true);
      expect(server.ctx.services.auth.isSessionActive(verifiedE.sessionId)).toBe(false);
    });
  });

  it('blocks non-admin team members from billing endpoints and scopes team admin ledger to spaceId without leaking owner private entries', async () => {
    await withTempCloudServer({ config: { billingEnabled: true } }, async ({ server }) => {
      const ownerReg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
        method: 'POST',
        body: { username: 'bill_owner', email: 'bill_owner@example.com', password: 'Password123!' },
      });
      const adminReg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
        method: 'POST',
        body: { username: 'bill_admin', email: 'bill_admin@example.com', password: 'Password123!' },
      });
      const memberReg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
        method: 'POST',
        body: { username: 'bill_member', email: 'bill_member@example.com', password: 'Password123!' },
      });
      const viewerReg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
        method: 'POST',
        body: { username: 'bill_viewer', email: 'bill_viewer@example.com', password: 'Password123!' },
      });

      const ownerToken = ownerReg.json.data.accessToken as string;
      const adminToken = adminReg.json.data.accessToken as string;
      const memberToken = memberReg.json.data.accessToken as string;
      const viewerToken = viewerReg.json.data.accessToken as string;

      const teamSpace = await apiJson(server.baseUrl, '/api/v1/spaces', {
        method: 'POST',
        token: ownerToken,
        body: { name: 'Billing Team' },
      });
      const teamSpaceId = teamSpace.json.data.id as string;

      for (const [uid, role] of [
        [adminReg.json.data.user.id, 'admin'],
        [memberReg.json.data.user.id, 'member'],
        [viewerReg.json.data.user.id, 'viewer'],
      ] as const) {
        const addRes = await apiJson(server.baseUrl, `/api/v1/spaces/${teamSpaceId}/members`, {
          method: 'POST',
          token: ownerToken,
          body: { userId: uid, role },
        });
        expect(addRes.status).toBe(200);
      }

      // Owner personal topup + personal usage + team usage
      expect(
        (
          await apiJson(server.baseUrl, '/api/v1/billing/topup', {
            method: 'POST',
            token: ownerToken,
            body: { amountCents: 1000, idempotencyKey: 'topup_owner_private_1', description: 'Private topup' },
          })
        ).status,
      ).toBe(200);
      expect(
        (
          await apiJson(server.baseUrl, '/api/v1/billing/usage', {
            method: 'POST',
            token: ownerToken,
            body: { costCents: 50, idempotencyKey: 'usage_owner_private_1', description: 'Private usage' },
          })
        ).status,
      ).toBe(200);
      expect(
        (
          await apiJson(server.baseUrl, '/api/v1/billing/usage', {
            method: 'POST',
            token: ownerToken,
            body: {
              spaceId: teamSpaceId,
              costCents: 80,
              idempotencyKey: 'usage_team_1',
              description: 'Team usage',
            },
          })
        ).status,
      ).toBe(200);

      // Member & Viewer MUST be blocked with 403 RBAC_SPACE_ACCESS_DENIED on /account & /ledger
      for (const tok of [memberToken, viewerToken]) {
        const accRes = await apiJson(server.baseUrl, `/api/v1/billing/account?spaceId=${teamSpaceId}`, {
          token: tok,
        });
        expect(accRes.status).toBe(403);
        expect(accRes.json.error.code).toBe('RBAC_SPACE_ACCESS_DENIED');

        const ledRes = await apiJson(server.baseUrl, `/api/v1/billing/ledger?spaceId=${teamSpaceId}`, {
          token: tok,
        });
        expect(ledRes.status).toBe(403);
        expect(ledRes.json.error.code).toBe('RBAC_SPACE_ACCESS_DENIED');
      }

      // Team admin CAN view /account and /ledger, but /ledger MUST only contain teamSpaceId entries (zero owner private leakage!)
      const adminAcc = await apiJson(server.baseUrl, `/api/v1/billing/account?spaceId=${teamSpaceId}`, {
        token: adminToken,
      });
      expect(adminAcc.status).toBe(200);

      const adminLedger = await apiJson(server.baseUrl, `/api/v1/billing/ledger?spaceId=${teamSpaceId}`, {
        token: adminToken,
      });
      expect(adminLedger.status).toBe(200);
      expect(adminLedger.json.data.total).toBe(1);
      expect(adminLedger.json.data.items).toHaveLength(1);
      expect(adminLedger.json.data.items[0].spaceId).toBe(teamSpaceId);
      expect(adminLedger.json.data.items[0].description).toBe('Team usage');

      // Owner sees all 3 entries ordered newest first with SQL LIMIT/OFFSET
      const ownerPage1 = await apiJson(server.baseUrl, '/api/v1/billing/ledger?limit=2&offset=0', {
        token: ownerToken,
      });
      const ownerPage2 = await apiJson(server.baseUrl, '/api/v1/billing/ledger?limit=2&offset=2', {
        token: ownerToken,
      });
      expect(ownerPage1.json.data.total).toBe(3);
      expect(ownerPage1.json.data.items.map((x: { description: string }) => x.description)).toEqual([
        'Team usage',
        'Private usage',
      ]);
      expect(ownerPage2.json.data.items.map((x: { description: string }) => x.description)).toEqual([
        'Private topup',
      ]);
    });
  });

  it('supports multi-space devices, reregister kick, heartbeat sweep, realtime WS pushes, /admin/me profile, and OIDC picture claim', async () => {
    const tmpRoot = mkdtempSync(join(tmpdir(), 'wisle-realtime-sync-'));
    const adminTokenSecret = 'test-admin-secret-token-for-sync-suite';
    try {
      await withTempCloudServer(
        {
          config: {
            avatarStorageRoot: join(tmpRoot, 'avatars'),
            adminApiToken: adminTokenSecret,
            oidcIdpEnabled: true,
            billingEnabled: true,
          },
        },
        async ({ server }) => {
          const reg = await apiJson(server.baseUrl, '/api/v1/auth/register', {
            method: 'POST',
            body: {
              username: 'sync_user',
              email: 'sync@example.com',
              password: 'Password123!',
              displayName: 'Sync Initial',
            },
          });
          const userId = reg.json.data.user.id as string;
          const token = reg.json.data.accessToken as string;
          const personalSpaceId = reg.json.data.defaultSpace.id as string;
          server.ctx.config.adminUserIds.push(userId);

          const teamSpaceRes = await apiJson(server.baseUrl, '/api/v1/spaces', {
            method: 'POST',
            token,
            body: { name: 'Sync Team Space' },
          });
          const teamSpaceId = teamSpaceRes.json.data.id as string;

          // Register devices across spaces + one revoked device
          const d1 = await apiJson(server.baseUrl, '/api/v1/devices/register', {
            method: 'POST',
            token,
            body: {
              spaceId: personalSpaceId,
              name: 'Laptop Personal',
              platform: 'win32',
              arch: 'x64',
              clientVersion: '0.3.20',
              protocolVersion: '1.0',
            },
          });
          await new Promise((r) => setTimeout(r, 5));
          const d2 = await apiJson(server.baseUrl, '/api/v1/devices/register', {
            method: 'POST',
            token,
            body: {
              spaceId: teamSpaceId,
              name: 'Workstation Team',
              platform: 'linux',
              arch: 'x64',
              clientVersion: '0.3.20',
              protocolVersion: '1.0',
            },
          });
          await new Promise((r) => setTimeout(r, 5));
          const d3 = await apiJson(server.baseUrl, '/api/v1/devices/register', {
            method: 'POST',
            token,
            body: {
              spaceId: personalSpaceId,
              name: 'Old Revoked Device',
              platform: 'darwin',
              arch: 'arm64',
              clientVersion: '0.3.20',
              protocolVersion: '1.0',
            },
          });
          await apiJson(server.baseUrl, `/api/v1/devices/${d3.json.data.deviceId}`, {
            method: 'DELETE',
            token,
          });

          // GET /devices?scope=all defaults to includeRevoked=false (excludes revoked tombstone d3)
          const allDevs = await apiJson(server.baseUrl, '/api/v1/devices?scope=all', { token });
          expect(allDevs.status).toBe(200);
          expect(allDevs.json.data.items.map((x: { deviceId: string }) => x.deviceId)).toEqual([
            d2.json.data.deviceId,
            d1.json.data.deviceId,
          ]);
          expect(allDevs.json.data.items[0].spaceName).toBe('Sync Team Space');

          // Explicit includeRevoked=true returns devices across all spaces including revoked tombstone
          const allDevsWithRevoked = await apiJson(
            server.baseUrl,
            '/api/v1/devices?scope=all&includeRevoked=true',
            { token },
          );
          expect(allDevsWithRevoked.status).toBe(200);
          expect(
            allDevsWithRevoked.json.data.items.map((x: { deviceId: string }) => x.deviceId),
          ).toEqual([d3.json.data.deviceId, d2.json.data.deviceId, d1.json.data.deviceId]);
          expect(allDevsWithRevoked.json.data.items[1].spaceName).toBe('Sync Team Space');

          // Explicit includeRevoked=false excludes revoked tombstone
          const activeAllDevs = await apiJson(
            server.baseUrl,
            '/api/v1/devices?scope=all&includeRevoked=false',
            { token },
          );
          expect(activeAllDevs.json.data.items.map((x: { deviceId: string }) => x.deviceId)).toEqual([
            d2.json.data.deviceId,
            d1.json.data.deviceId,
          ]);

          // Connect Device D1 WSS tunnel & verify hello_ack carries userProfileUpdatedAtMs
          const tunnelWs = new WebSocket(`${server.wsBaseUrl}/api/v1/devices/tunnel`);
          await new Promise<void>((resolve, reject) => {
            tunnelWs.once('open', () => resolve());
            tunnelWs.once('error', reject);
          });
          tunnelWs.send(
            JSON.stringify({
              type: 'device.hello',
              deviceId: d1.json.data.deviceId,
              deviceSecret: d1.json.data.deviceSecret,
              clientVersion: '0.3.20',
              protocolVersion: '1.0',
            }),
          );
          const helloAck = await nextJsonFrame(tunnelWs, (m) => m.type === 'device.hello_ack');
          expect(helloAck.userProfileUpdatedAtMs).toBe(reg.json.data.user.updatedAtMs);

          // Connect Mobile WS
          const mobileWs = new WebSocket(`${server.wsBaseUrl}/mobile/v2/ws`, ['wisle.v1'], {
            headers: { authorization: `Bearer ${token}` },
          });
          await nextJsonFrame(mobileWs, (m) => m.type === 'mobile.hello_ack');

          // 1. Profile update pushes account.profile_updated to BOTH device tunnel and mobile gateway (no tokens/secrets!)
          const devProfilePromise = nextJsonFrame(tunnelWs, (m) => m.type === 'account.profile_updated');
          const mobProfilePromise = nextJsonFrame(mobileWs, (m) => m.type === 'account.profile_updated');
          const patchRes = await apiJson(server.baseUrl, '/api/v1/auth/me', {
            method: 'PATCH',
            token,
            body: { displayName: 'Sync Renamed' },
          });
          expect(patchRes.status).toBe(200);
          const [devProfFrame, mobProfFrame] = await Promise.all([devProfilePromise, mobProfilePromise]);
          expect(devProfFrame).toMatchObject({
            type: 'account.profile_updated',
            userId,
            updatedAtMs: patchRes.json.data.user.updatedAtMs,
          });
          expect((devProfFrame.user as Record<string, unknown>).displayName).toBe('Sync Renamed');
          expect(JSON.stringify(devProfFrame)).not.toContain('passwordHash');
          expect(JSON.stringify(devProfFrame)).not.toContain('accessToken');
          expect(mobProfFrame).toEqual(devProfFrame);

          // 2. Avatar upload also pushes account.profile_updated
          const devAvatarPromise = nextJsonFrame(tunnelWs, (m) => m.type === 'account.profile_updated');
          const avatarRes = await apiJson(server.baseUrl, '/api/v1/auth/me/avatar', {
            method: 'POST',
            token,
            body: { dataUrl: `data:image/png;base64,${TINY_PNG.toString('base64')}` },
          });
          expect(avatarRes.status).toBe(201);
          const avatarUrl = avatarRes.json.data.avatarUrl as string;
          const devAvatarFrame = await devAvatarPromise;
          expect((devAvatarFrame.user as Record<string, unknown>).avatarUrl).toBe(avatarUrl);

          // 3. Redemption code & admin grant push account.subscription_updated to BOTH device tunnel & mobile WS
          const codeRes = await apiJson(server.baseUrl, '/api/v1/billing/admin/codes', {
            method: 'POST',
            headers: { 'x-wisle-admin-token': adminTokenSecret },
            body: { planId: 'pro', durationDays: 30, count: 1 },
          });
          const redeemCode = codeRes.json.data.items[0].code as string;
          const devSubPromise1 = nextJsonFrame(tunnelWs, (m) => m.type === 'account.subscription_updated');
          const mobSubPromise1 = nextJsonFrame(mobileWs, (m) => m.type === 'account.subscription_updated');
          const redeemRes = await apiJson(server.baseUrl, '/api/v1/billing/redeem', {
            method: 'POST',
            token,
            body: { code: redeemCode },
          });
          expect(redeemRes.status).toBe(200);
          const [devSub1, mobSub1] = await Promise.all([devSubPromise1, mobSubPromise1]);
          expect(devSub1.userId).toBe(userId);
          expect(typeof devSub1.updatedAtMs).toBe('number');
          expect(mobSub1.userId).toBe(userId);

          const devSubPromise2 = nextJsonFrame(tunnelWs, (m) => m.type === 'account.subscription_updated');
          const grantRes = await apiJson(server.baseUrl, '/api/v1/admin/grants', {
            method: 'POST',
            headers: { 'x-wisle-admin-token': adminTokenSecret },
            body: { userId, planId: 'max', durationDays: 30 },
          });
          expect(grantRes.status).toBe(200);
          const devSub2 = await devSubPromise2;
          expect(devSub2.userId).toBe(userId);

          // 4. Revoking D2 pushes devices.updated to mobile WS
          const mobDevUpdatedPromise = nextJsonFrame(mobileWs, (m) => m.type === 'devices.updated');
          const revokeD2 = await apiJson(server.baseUrl, `/api/v1/devices/${d2.json.data.deviceId}`, {
            method: 'DELETE',
            token,
          });
          expect(revokeD2.status).toBe(200);
          const mobDevUpdated = await mobDevUpdatedPromise;
          expect(mobDevUpdated).toMatchObject({
            type: 'devices.updated',
            spaceId: teamSpaceId,
            deviceId: d2.json.data.deviceId,
            action: 'revoked',
          });

          // 5. Re-registering D1 immediately closes old active tunnel (4008 DEVICE_REREGISTERED)
          const oldTunnelClosed = waitForClose(tunnelWs);
          const reregD1 = await apiJson(server.baseUrl, '/api/v1/devices/register', {
            method: 'POST',
            token,
            body: {
              deviceId: d1.json.data.deviceId,
              spaceId: personalSpaceId,
              name: 'Laptop Personal Re-registered',
              platform: 'win32',
              arch: 'x64',
              clientVersion: '0.3.20',
              protocolVersion: '1.0',
            },
          });
          expect(reregD1.status).toBe(201);
          const closedEv = await oldTunnelClosed;
          expect(closedEv.code).toBe(4008);
          expect(closedEv.reason).toBe('DEVICE_REREGISTERED');

          // 6. Admin /api/v1/admin/me and /api/v1/admin/session include displayName & avatarUrl
          const adminMe = await apiJson(server.baseUrl, '/api/v1/admin/me', { token });
          expect(adminMe.status).toBe(200);
          expect(adminMe.json.data.displayName).toBe('Sync Renamed');
          expect(adminMe.json.data.avatarUrl).toBe(avatarUrl);
          expect(adminMe.json.data.actor.displayName).toBe('Sync Renamed');
          expect(adminMe.json.data.actor.avatarUrl).toBe(avatarUrl);

          const adminSession = await apiJson(server.baseUrl, '/api/v1/admin/session', { token });
          expect(adminSession.status).toBe(200);
          expect(adminSession.json.data.actor.displayName).toBe('Sync Renamed');
          expect(adminSession.json.data.actor.avatarUrl).toBe(avatarUrl);

          // 7. OIDC id_token & userinfo include full absolute picture claim
          const discovery = await fetch(`${server.baseUrl}/.well-known/openid-configuration`);
          const discoveryJson = (await discovery.json()) as { claims_supported: string[] };
          expect(discoveryJson.claims_supported).toContain('picture');

          const linked = await apiJson(server.baseUrl, '/api/v1/linked-servers', {
            method: 'POST',
            token,
            body: {
              name: 'My Node',
              serverOrigin: 'https://node.example.com',
              oidcProviderId: 'wisle',
            },
          });
          expect(linked.status).toBe(201);
          const oidcClientId = linked.json.data.server.oidcClientId as string;
          const oidcClientSecret = linked.json.data.oidcClientSecret as string;
          const oidcRedirectUri = linked.json.data.server.redirectUri as string;

          const verifier = 'oidc_picture_claim_verifier_0123456789abcdefghijklmnopqrstuvwxyz';
          const challenge = computePkceS256Challenge(verifier);
          const oidcAuthz = await apiJson(server.baseUrl, '/oidc/authorize', {
            method: 'POST',
            token,
            body: {
              response_type: 'code',
              client_id: oidcClientId,
              redirect_uri: oidcRedirectUri,
              code_challenge: challenge,
              code_challenge_method: 'S256',
              state: 'st_pic_1',
              nonce: 'nonce_pic_1',
              scope: 'openid profile email',
            },
          });
          expect(oidcAuthz.status).toBe(200);

          const oidcTokRes = await fetch(`${server.baseUrl}/oidc/token`, {
            method: 'POST',
            headers: { 'content-type': 'application/json' },
            body: JSON.stringify({
              grant_type: 'authorization_code',
              code: oidcAuthz.json.data.code,
              redirect_uri: oidcRedirectUri,
              client_id: oidcClientId,
              client_secret: oidcClientSecret,
              code_verifier: verifier,
            }),
          });
          expect(oidcTokRes.status).toBe(200);
          const oidcTokJson = (await oidcTokRes.json()) as {
            access_token: string;
            id_token: string;
          };
          const expectedPicture = `${server.baseUrl}${avatarUrl}`;
          const idClaims = decodeJwt(oidcTokJson.id_token);
          expect(idClaims.picture).toBe(expectedPicture);

          const userInfoRes = await fetch(`${server.baseUrl}/oidc/userinfo`, {
            headers: { authorization: `Bearer ${oidcTokJson.access_token}` },
          });
          expect(userInfoRes.status).toBe(200);
          const userInfoJson = (await userInfoRes.json()) as { picture?: string };
          expect(userInfoJson.picture).toBe(expectedPicture);

          mobileWs.close();
        },
      );
    } finally {
      rmSync(tmpRoot, { recursive: true, force: true });
    }
  });

  it('sweeps stale heartbeat zombie device connections and isolates per-socket broadcast failures', () => {
    const registry = new DeviceTunnelRegistry({
      heartbeatTimeoutMs: 1000,
      sweepIntervalMs: 60_000,
    });
    const closed: Array<{ id: string; code: number; reason: string }> = [];
    const received: string[] = [];

    const makeMockSocket = (id: string, opts?: { throwOnSend?: boolean }) => {
      const sock = {
        readyState: 1,
        send(data: string) {
          if (opts?.throwOnSend) {
            throw new Error('broken pipe');
          }
          received.push(`${id}:${data}`);
        },
        close(code: number, reason: string) {
          closed.push({ id, code, reason });
          sock.readyState = 3;
        },
      };
      return sock as unknown as WebSocket;
    };

    const now = 10_000;
    registry.registerConnection({
      deviceId: 'dev_stale',
      spaceId: 'spc_1',
      ownerUserId: 'usr_1',
      clientVersion: '0.3.20',
      trustMode: 'enforce',
      sealIntact: true,
      socket: makeMockSocket('dev_stale', { throwOnSend: true }),
      connectedAtMs: now,
      lastHeartbeatMs: now - 2000,
      activeJobs: 0,
    });
    registry.registerConnection({
      deviceId: 'dev_fresh',
      spaceId: 'spc_2',
      ownerUserId: 'usr_1',
      clientVersion: '0.3.20',
      trustMode: 'enforce',
      sealIntact: true,
      socket: makeMockSocket('dev_fresh'),
      connectedAtMs: now,
      lastHeartbeatMs: now,
      activeJobs: 0,
    });

    // broadcastToUser isolates dev_stale's throw and still delivers to dev_fresh across spaces
    const sent = registry.broadcastToUser('usr_1', { type: 'account.profile_updated', userId: 'usr_1' });
    expect(sent).toBe(1);
    expect(received).toHaveLength(1);
    expect(received[0]).toContain('dev_fresh:');

    // sweepStaleConnections closes dev_stale with 4000 HEARTBEAT_TIMEOUT while keeping dev_fresh alive
    const swept = registry.sweepStaleConnections(now);
    expect(swept).toEqual(['dev_stale']);
    expect(closed).toEqual([{ id: 'dev_stale', code: 4000, reason: 'HEARTBEAT_TIMEOUT' }]);
    expect(registry.getConnection('dev_stale')).toBeUndefined();
    expect(registry.getConnection('dev_fresh')).toBeDefined();

    registry.closeAll();
    expect(registry.getActiveDeviceCount()).toBe(0);
  });
});
