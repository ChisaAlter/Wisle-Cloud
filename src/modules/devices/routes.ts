import { Hono, type MiddlewareHandler } from 'hono';
import { z } from 'zod';
import { AppError } from '../../shared/errors.js';
import { okJson, parseJsonBody, type AppEnv } from '../../shared/http.js';
import { isRunnerSessionId } from '../auth/service.js';
import type { DevicesService } from './service.js';

const RegisterDeviceSchema = z.object({
  deviceId: z.string().min(1).optional(),
  spaceId: z.string().min(1).optional(),
  name: z.string().min(1).max(120),
  platform: z.string().min(1),
  arch: z.string().min(1),
  clientVersion: z.string().min(1),
  protocolVersion: z.string().min(1).default('1.0'),
  capabilities: z.array(z.string()).optional(),
  machineId: z.string().min(1).optional(),
  hostname: z.string().min(1).max(200).optional(),
  alias: z.string().min(1).max(120).optional(),
  ed25519PublicKey: z.string().min(32).max(2048).optional(),
});

const VerifyDeviceChallengeSchema = z.object({
  challengeId: z.string().min(1).max(128),
  signature: z.string().min(32).max(512),
});

const RevokeDeviceSchema = z.object({
  reason: z.string().min(1).max(200).optional(),
});

const DeviceRpcSchema = z.object({
  rpcId: z.string().min(1).optional(),
  method: z.string().min(1),
  params: z.unknown().optional(),
  sessionId: z.string().min(1).optional(),
  timeoutMs: z.number().int().min(50).max(120_000).optional(),
  standingGrantId: z.string().min(1).nullable().optional(),
});

const CancelRpcSchema = z.object({
  reason: z.string().min(1).max(200).optional(),
});

const AccountRemoteActionSchema = z
  .object({
    action: z.enum(['open', 'renew', 'close']),
    leaseId: z.string().regex(/^[0-9a-f-]{36}$/),
    publicKey: z.string().regex(/^[A-Za-z0-9_-]{342}$/).optional(),
  })
  .superRefine((val, ctx) => {
    if (val.action === 'open' && !val.publicKey) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ['publicKey'],
        message: 'publicKey is required when opening an account remote lease',
      });
    }
  });

const CreateRemoteInvitationSchema = z.object({
  deviceId: z.string().min(1).max(128).nullable().optional(),
  targetIdentifier: z.string().min(1).max(160).nullable().optional(),
  note: z.string().max(200).nullable().optional(),
  expiresInHours: z.number().int().min(1).max(720).optional(),
  grantExpiresInDays: z.number().int().min(1).max(365).nullable().optional(),
});

const AcceptRemoteInvitationSchema = z.object({
  code: z.string().min(8).max(200),
});

const RevokeGrantSchema = z.object({
  reason: z.string().min(1).max(200).optional(),
});

function assertUserSessionNotRunner(auth: { sessionId: string; sessionKind?: string }): void {
  if (isRunnerSessionId(auth.sessionId) || auth.sessionKind === 'runner') {
    throw new AppError({
      code: 'AUTH_FORBIDDEN',
      status: 403,
      message: 'Runner control tokens cannot access account remote interconnection',
    });
  }
}

export function createDeviceRoutes(
  devicesService: DevicesService,
  requireAuth: MiddlewareHandler<AppEnv>,
): Hono<AppEnv> {
  const router = new Hono<AppEnv>();
  router.use('*', requireAuth);

  router.post('/register', async (c) => {
    const auth = c.get('auth');
    const body = await parseJsonBody(c, RegisterDeviceSchema);
    const created = devicesService.registerDevice(auth.actorUserId, {
      ...body,
      spaceId: body.spaceId ?? auth.activeSpaceId,
    });
    return okJson(c, created, 201);
  });

  router.get('/', (c) => {
    const auth = c.get('auth');
    const scope = c.req.query('scope')?.trim().toLowerCase();
    const includeRevokedRaw = c.req.query('includeRevoked')?.trim().toLowerCase();
    const includeRevoked = includeRevokedRaw === 'true' || includeRevokedRaw === '1';

    if (scope === 'all') {
      const items = devicesService.listAllUserDevices(auth.actorUserId, { includeRevoked });
      return okJson(c, { items, devices: items });
    }

    const spaceId = c.req.query('spaceId') || auth.activeSpaceId;
    const items = devicesService.listDevices(auth.actorUserId, spaceId, { includeRevoked });
    return okJson(c, { items, devices: items });
  });

  // Account-to-account remote interconnection routes MUST precede `/:id`!
  router.get('/account-remote', (c) => {
    const auth = c.get('auth');
    assertUserSessionNotRunner(auth);
    const items = devicesService.accountRemote.listAccountRemoteComputers(auth.actorUserId);
    return okJson(c, { items });
  });

  router.get('/account-remote/access', (c) => {
    const auth = c.get('auth');
    assertUserSessionNotRunner(auth);
    const snapshot = devicesService.accountRemote.listAccess(auth.actorUserId);
    return okJson(c, snapshot);
  });

  router.post('/account-remote/invitations', async (c) => {
    const auth = c.get('auth');
    assertUserSessionNotRunner(auth);
    const rawText = await c.req.text();
    const body = rawText.trim()
      ? CreateRemoteInvitationSchema.parse(JSON.parse(rawText))
      : {};
    const created = devicesService.accountRemote.createInvitation(auth.actorUserId, body);
    return okJson(c, created, 201);
  });

  router.delete('/account-remote/invitations/:invitationId', (c) => {
    const auth = c.get('auth');
    assertUserSessionNotRunner(auth);
    const res = devicesService.accountRemote.revokeInvitation(
      auth.actorUserId,
      c.req.param('invitationId'),
    );
    return okJson(c, res);
  });

  router.post('/account-remote/invitations/accept', async (c) => {
    const auth = c.get('auth');
    assertUserSessionNotRunner(auth);
    const body = await parseJsonBody(c, AcceptRemoteInvitationSchema);
    const accepted = devicesService.accountRemote.acceptInvitation(auth.actorUserId, body.code);
    return okJson(c, accepted, 201);
  });

  router.delete('/account-remote/grants/:grantId', async (c) => {
    const auth = c.get('auth');
    assertUserSessionNotRunner(auth);
    const rawText = await c.req.text();
    const body = rawText.trim() ? RevokeGrantSchema.parse(JSON.parse(rawText)) : {};
    const res = devicesService.accountRemote.revokeGrant(
      auth.actorUserId,
      c.req.param('grantId'),
      body.reason,
    );
    return okJson(c, res);
  });

  router.post('/:id/account-remote', async (c) => {
    const auth = c.get('auth');
    assertUserSessionNotRunner(auth);
    const body = await parseJsonBody(c, AccountRemoteActionSchema);
    const abortController = new AbortController();
    c.req.raw.signal?.addEventListener(
      'abort',
      () => abortController.abort('HTTP_CLIENT_DISCONNECTED'),
      { once: true },
    );
    const result = await devicesService.accountRemote.dispatchAccountRemoteAction({
      actorUserId: auth.actorUserId,
      deviceId: c.req.param('id'),
      action: body.action,
      leaseId: body.leaseId,
      publicKey: body.publicKey,
      signal: abortController.signal,
    });
    return okJson(c, result);
  });

  router.post('/:id/challenge', (c) => {
    const auth = c.get('auth');
    const challenge = devicesService.createDeviceChallenge(auth.actorUserId, c.req.param('id'));
    return okJson(c, challenge, 201);
  });

  router.post('/:id/challenge/verify', async (c) => {
    const auth = c.get('auth');
    const body = await parseJsonBody(c, VerifyDeviceChallengeSchema);
    const verified = devicesService.verifyDeviceChallengeSignature(
      c.req.param('id'),
      body.challengeId,
      body.signature,
      { expectedOwnerUserId: auth.actorUserId },
    );
    return okJson(c, verified, 200);
  });

  router.get('/:id', (c) => {
    const auth = c.get('auth');
    return okJson(c, devicesService.getDevice(auth.actorUserId, c.req.param('id')));
  });

  router.delete('/:id', async (c) => {
    const auth = c.get('auth');
    const rawText = await c.req.text();
    const body = rawText.trim() ? RevokeDeviceSchema.parse(JSON.parse(rawText)) : {};
    const revoked = devicesService.revokeDevice(auth.actorUserId, c.req.param('id'), body.reason);
    return okJson(c, revoked);
  });

  router.post('/:id/revoke', async (c) => {
    const auth = c.get('auth');
    const rawText = await c.req.text();
    const body = rawText.trim() ? RevokeDeviceSchema.parse(JSON.parse(rawText)) : {};
    const revoked = devicesService.revokeDevice(auth.actorUserId, c.req.param('id'), body.reason);
    return okJson(c, revoked);
  });

  router.get('/:id/rpc/active', (c) => {
    const auth = c.get('auth');
    const items = devicesService.listActiveDeviceRpcs(auth.actorUserId, c.req.param('id'));
    return okJson(c, { items });
  });

  router.post('/:id/rpc', async (c) => {
    const auth = c.get('auth');
    const body = await parseJsonBody(c, DeviceRpcSchema);
    const abortController = new AbortController();
    c.req.raw.signal?.addEventListener(
      'abort',
      () => abortController.abort('HTTP_CLIENT_DISCONNECTED'),
      { once: true },
    );
    const result = await devicesService.dispatchDeviceRpc({
      rpcId: body.rpcId,
      actorUserId: auth.actorUserId,
      deviceId: c.req.param('id'),
      sessionId: body.sessionId,
      method: body.method,
      params: body.params,
      timeoutMs: body.timeoutMs,
      standingGrantId: body.standingGrantId,
      signal: abortController.signal,
    });
    return okJson(c, { result });
  });

  router.post('/:id/rpc/:rpcId/cancel', async (c) => {
    const auth = c.get('auth');
    const rawText = await c.req.text();
    const body = rawText.trim() ? CancelRpcSchema.parse(JSON.parse(rawText)) : {};
    const res = devicesService.cancelDeviceRpc(
      auth.actorUserId,
      c.req.param('id'),
      c.req.param('rpcId'),
      body.reason,
    );
    return okJson(c, res);
  });

  return router;
}
