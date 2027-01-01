import { Hono, type MiddlewareHandler } from 'hono';
import { z } from 'zod';
import { AppError } from '../../shared/errors.js';
import { okJson, parseJsonBody, type AppEnv } from '../../shared/http.js';
import type { DeviceAgentService } from './device-agent-service.js';

const DispatchSchema = z
  .object({
    deviceId: z.string().trim().min(1).max(128).optional(),
    machineId: z.string().trim().min(1).max(128).optional(),
    cwd: z.string().trim().min(1).max(4096).optional(),
    workspaceId: z.string().trim().min(1).max(256).optional(),
    task: z.string().trim().min(1).max(32_000),
    model: z.string().trim().min(1).max(512).optional(),
    provider: z.string().trim().min(1).max(256).optional(),
    sessionId: z.string().trim().min(1).max(256).optional(),
    clientRequestId: z.string().trim().min(1).max(128).optional(),
    waitTimeoutMs: z.number().int().min(0).max(600_000).optional(),
    includeLogs: z.boolean().optional(),
  })
  .strict()
  .refine((v) => Boolean(v.deviceId || v.machineId), { message: 'deviceId or machineId is required' })
  .refine((v) => Boolean(!v.provider || v.model), { message: 'model is required when provider is supplied' });

const StatusSchema = z
  .object({
    taskId: z.string().trim().min(1).max(128).optional(),
    deviceId: z.string().trim().min(1).max(128).optional(),
    sessionId: z.string().trim().min(1).max(256).optional(),
    waitTimeoutMs: z.number().int().min(0).max(600_000).optional(),
    includeLogs: z.boolean().optional(),
  })
  .strict()
  .refine((v) => Boolean(v.taskId || v.sessionId), { message: 'taskId or sessionId is required' });

const CancelSchema = z
  .object({
    taskId: z.string().trim().min(1).max(128).optional(),
    deviceId: z.string().trim().min(1).max(128).optional(),
    sessionId: z.string().trim().min(1).max(256).optional(),
  })
  .strict()
  .refine((v) => Boolean(v.taskId || (v.deviceId && v.sessionId)), {
    message: 'taskId or (deviceId and sessionId) is required',
  });

export interface DeviceAgentRunnerRoutesDeps {
  deviceAgent: DeviceAgentService;
  requireAuth: MiddlewareHandler<AppEnv>;
}

export function createDeviceAgentRunnerRoutes(deps: DeviceAgentRunnerRoutesDeps): Hono<AppEnv> {
  const router = new Hono<AppEnv>();
  router.use('*', deps.requireAuth);

  router.get('/device-agent/devices', async (c) => {
    const auth = c.get('auth');
    if (auth.sessionKind !== 'runner') {
      throw new AppError({ code: 'AUTH_FORBIDDEN', status: 403, message: 'Runner session required' });
    }
    const includeModels = c.req.query('includeModels')?.trim().toLowerCase() !== 'false';
    const result = await deps.deviceAgent.listDevices(
      { actorUserId: auth.actorUserId, spaceId: auth.activeSpaceId },
      { includeModels },
    );
    return okJson(c, result);
  });

  router.post('/device-agent/dispatch', async (c) => {
    const auth = c.get('auth');
    if (auth.sessionKind !== 'runner') {
      throw new AppError({ code: 'AUTH_FORBIDDEN', status: 403, message: 'Runner session required' });
    }
    const body = await parseJsonBody(c, DispatchSchema);
    const result = await deps.deviceAgent.dispatch(
      { actorUserId: auth.actorUserId, spaceId: auth.activeSpaceId },
      body,
      { signal: c.req.raw.signal },
    );
    return okJson(c, result);
  });

  router.post('/device-agent/status', async (c) => {
    const auth = c.get('auth');
    if (auth.sessionKind !== 'runner') {
      throw new AppError({ code: 'AUTH_FORBIDDEN', status: 403, message: 'Runner session required' });
    }
    const body = await parseJsonBody(c, StatusSchema);
    const result = await deps.deviceAgent.status(
      { actorUserId: auth.actorUserId, spaceId: auth.activeSpaceId },
      body,
      { signal: c.req.raw.signal },
    );
    return okJson(c, result);
  });

  router.post('/device-agent/cancel', async (c) => {
    const auth = c.get('auth');
    if (auth.sessionKind !== 'runner') {
      throw new AppError({ code: 'AUTH_FORBIDDEN', status: 403, message: 'Runner session required' });
    }
    const body = await parseJsonBody(c, CancelSchema);
    const result = await deps.deviceAgent.cancel(
      { actorUserId: auth.actorUserId, spaceId: auth.activeSpaceId },
      body,
    );
    return okJson(c, result);
  });

  return router;
}
