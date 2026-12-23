/**
 * Space-scoped Cloud Share & Device Convenience Routes mounted at `/api/v1/spaces`:
 * - `PUT /:spaceId/devices/:deviceId/cloud-share` (Contract §3.7)
 * - `GET /:spaceId/devices` (convenience route matching remote-device-tools.js)
 */

import { Hono, type MiddlewareHandler } from 'hono';
import { z } from 'zod';
import { okJson, parseJsonBody, type AppEnv } from '../../shared/http.js';
import type { DevicesService } from '../devices/service.js';

const ToggleCloudShareSchema = z.object({
  enabled: z.boolean(),
  machineId: z.string().nullable().optional(),
  shareCapabilities: z.array(z.string()).optional(),
});

export interface CloudShareRoutesDeps {
  devicesService: DevicesService;
  requireAuth: MiddlewareHandler<AppEnv>;
}

export function createCloudShareRoutes(deps: CloudShareRoutesDeps): Hono<AppEnv> {
  const router = new Hono<AppEnv>();
  router.use('*', deps.requireAuth);

  router.put('/:spaceId/devices/:deviceId/cloud-share', async (c) => {
    const auth = c.get('auth');
    const body = await parseJsonBody(c, ToggleCloudShareSchema);
    const result = deps.devicesService.setDeviceCloudShare(auth.actorUserId, {
      spaceId: c.req.param('spaceId'),
      deviceId: c.req.param('deviceId'),
      enabled: body.enabled,
      machineId: body.machineId,
      shareCapabilities: body.shareCapabilities,
    });
    return okJson(c, result);
  });

  router.get('/:spaceId/devices', (c) => {
    const auth = c.get('auth');
    const includeRevokedRaw = c.req.query('includeRevoked')?.trim().toLowerCase();
    const includeRevoked = includeRevokedRaw === 'true' || includeRevokedRaw === '1';
    const items = deps.devicesService.listDevices(auth.actorUserId, c.req.param('spaceId'), {
      includeRevoked,
    });
    return okJson(c, { items, devices: items });
  });

  return router;
}
