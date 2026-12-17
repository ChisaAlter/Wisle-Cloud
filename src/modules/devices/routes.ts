import { Hono, type MiddlewareHandler } from 'hono';
import { z } from 'zod';
import { okJson, parseJsonBody, type AppEnv } from '../../shared/http.js';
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
    const includeRevoked =
      includeRevokedRaw === undefined
        ? true
        : includeRevokedRaw !== 'false' && includeRevokedRaw !== '0';

    if (scope === 'all') {
      const items = devicesService.listAllUserDevices(auth.actorUserId, { includeRevoked });
      return okJson(c, { items });
    }

    const spaceId = c.req.query('spaceId') || auth.activeSpaceId;
    const items = devicesService.listDevices(auth.actorUserId, spaceId, { includeRevoked });
    return okJson(c, { items });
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
