import { Hono, type MiddlewareHandler } from 'hono';
import { z } from 'zod';
import { okJson, parseJsonBody, type AppEnv } from '../../shared/http.js';
import type { ExecutionSwitchState, SwitchResourceKind } from './contract.js';
import type { ExecutionSwitchService } from './service.js';

const HostDescriptorSchema = z.object({
  kind: z.enum(['local', 'cloud-sandbox', 'cloud-local-target']),
  hostId: z.string().min(1).max(128).optional(),
  spaceId: z.string().min(1).max(128).optional(),
  instanceId: z.string().min(1).max(128).optional(),
  deviceId: z.string().min(1).max(128).optional(),
});

const CreateSwitchSchema = z.object({
  transferProtocol: z.literal('wisle-portable/1').optional(),
  operationId: z.string().min(1).max(128),
  resourceKind: z.enum(['session', 'bot']),
  resourceId: z.string().min(1).max(128),
  requestDigest: z.string().min(1).max(128).optional(),
  sourceHost: HostDescriptorSchema,
  sourceEpoch: z.number().int().min(1).optional(),
  targetHost: HostDescriptorSchema,
  targetInstanceId: z.string().min(1).max(128).nullable().optional(),
  preallocatedTargetIds: z.record(z.string(), z.string().min(1).max(128)).optional(),
});

const SealSwitchSchema = z.object({
  rootDigest: z.string().min(1).max(128).optional(),
  tailSeq: z.number().int().min(0).nullable().optional(),
  rootManifest: z.unknown().optional(),
  watermarks: z.record(z.string(), z.unknown()).optional(),
  freezeFromActiveUpstream: z.boolean().optional(),
  sourceSessionId: z.string().min(1).max(128).optional(),
  upToSeq: z.number().int().min(0).optional(),
});

const WorkspaceSnapshotSchema = z.object({
  specVersion: z.literal(1),
  projectName: z.string().min(1).max(200),
  workspaceSlug: z
    .string()
    .min(1)
    .max(64)
    .regex(/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/)
    .refine((v) => !v.includes('..'), 'workspaceSlug must not contain ..'),
  excludedRules: z.array(z.string().min(1).max(128)).max(256),
  fileCount: z.number().int().min(0).max(5000),
  totalBytes: z.number().int().min(0).max(32 * 1024 * 1024),
  workspaceDigest: z.string().regex(/^[0-9a-fA-F]{64}$/),
  codec: z.literal('gzip'),
  archiveSha256: z.string().regex(/^[0-9a-fA-F]{64}$/),
  archiveBase64: z.string().min(1),
});

const PrepareSwitchSchema = z.object({
  verifiedReceipt: z.unknown().optional(),
  materializeOnSandbox: z.boolean().optional(),
  staging: z.boolean().optional(),
  rootDigest: z.string().min(1).max(128).optional(),
  rootManifest: z.unknown().optional(),
  preallocatedTargetIds: z.record(z.string(), z.string().min(1).max(128)).optional(),
  targetMode: z.string().min(1).max(64).optional(),
  targetInstanceId: z.string().min(1).max(128).nullable().optional(),
  bundle: z
    .object({
      bundleSha256: z.string().min(1),
      manifest: z.unknown(),
      eventsGzipBase64: z.string().optional(),
      eventsBase64: z.string().optional(),
      blobs: z.record(z.string(), z.string()).optional(),
      attachments: z
        .array(z.object({ sha256: z.string().min(1), contentBase64: z.string() }))
        .optional(),
    })
    .optional(),
  materializePayload: z
    .object({
      title: z.string().min(1).max(200),
      cwd: z.string().max(4096).nullable().optional(),
      createdAtMs: z.number().int().min(0).optional(),
      updatedAtMs: z.number().int().min(0).optional(),
      lineage: z
        .object({
          origin: z.string().optional(),
          parentSessionId: z.string().nullable().optional(),
          isSeeded: z.boolean().optional(),
          inheritedEventCount: z.number().int().min(0).optional(),
          delegationDepth: z.number().int().min(0).optional(),
          agentPreset: z.string().nullable().optional(),
        })
        .optional(),
      events: z.array(
        z.object({
          seq: z.number().int().min(0),
          type: z.string().min(1),
          time: z.number().finite(),
          data: z.unknown(),
          surfaceOp: z.unknown().optional(),
          sourceEventSeqs: z.array(z.number().int().nonnegative()).min(1).optional(),
          ignorable: z.boolean().optional(),
        }),
      ),
      attachments: z
        .array(
          z.object({
            attachmentId: z.string().min(1),
            sha256: z.string().min(1),
            kind: z.enum(['image', 'file']),
            mediaType: z.string().min(1),
            bytes: z.number().int().min(0),
            originalName: z.string().optional(),
          }),
        )
        .optional(),
      blobs: z.record(z.string(), z.string()).optional(),
      expectedOwnerTag: z.string().optional(),
      botHomeRel: z.string().optional(),
      workspaceSnapshot: WorkspaceSnapshotSchema.optional(),
    })
    .optional(),
  workspaceSnapshot: WorkspaceSnapshotSchema.optional(),
  sessionMetadata: z
    .object({
      title: z.string().min(1).max(200).optional(),
      logicalRepoKey: z.string().nullable().optional(),
      branch: z.string().nullable().optional(),
      ownerTag: z.string().nullable().optional(),
      botId: z.string().nullable().optional(),
      logicalChatId: z.string().nullable().optional(),
      botFolder: z.string().nullable().optional(),
      botName: z.string().nullable().optional(),
    })
    .optional(),
  cwd: z.string().max(4096).nullable().optional(),
});

const AbortSwitchSchema = z.object({
  reason: z.string().max(500).optional(),
  errorCode: z.string().max(128).optional(),
  errorMessage: z.string().max(500).optional(),
  unfreezeSessionId: z.string().min(1).max(128).optional(),
});

export function createSwitchRoutes(deps: {
  switchService: ExecutionSwitchService;
  requireAuth: MiddlewareHandler<AppEnv>;
}): Hono<AppEnv> {
  const router = new Hono<AppEnv>();
  router.use('*', deps.requireAuth);

  router.post('/:spaceId/switches', async (c) => {
    const auth = c.get('auth');
    const body = await parseJsonBody(c, CreateSwitchSchema);
    const expectedTenantId = c.req.header('x-wisle-tenant-id')?.trim() || undefined;
    const result = deps.switchService.createOrReplaySwitch(
      auth.actorUserId,
      c.req.param('spaceId'),
      body,
      { expectedTenantId },
    );
    return okJson(c, result, result.replayed ? 200 : 201);
  });

  router.get('/:spaceId/switches', (c) => {
    const auth = c.get('auth');
    const state = c.req.query('state') as ExecutionSwitchState | undefined;
    const resourceKind = c.req.query('resourceKind') as SwitchResourceKind | undefined;
    const resourceId = c.req.query('resourceId') || undefined;
    const pendingOnly = c.req.query('pendingOnly') === 'true' || c.req.query('pendingOnly') === '1';
    const expectedTenantId = c.req.header('x-wisle-tenant-id')?.trim() || undefined;
    const items = deps.switchService.listSwitches(auth.actorUserId, c.req.param('spaceId'), {
      ...(state ? { state } : {}),
      ...(resourceKind ? { resourceKind } : {}),
      ...(resourceId ? { resourceId } : {}),
      ...(pendingOnly ? { pendingOnly: true } : {}),
      ...(expectedTenantId ? { expectedTenantId } : {}),
    });
    return okJson(c, { items });
  });

  router.get('/:spaceId/switches/:operationId', (c) => {
    const auth = c.get('auth');
    const expectedTenantId = c.req.header('x-wisle-tenant-id')?.trim() || undefined;
    const item = deps.switchService.getSwitch(
      auth.actorUserId,
      c.req.param('spaceId'),
      c.req.param('operationId'),
      { expectedTenantId },
    );
    return okJson(c, { switch: item });
  });

  router.post('/:spaceId/switches/:operationId/seal', async (c) => {
    const auth = c.get('auth');
    const rawText = await c.req.text();
    const body = rawText.trim() ? SealSwitchSchema.parse(JSON.parse(rawText)) : {};
    const expectedTenantId = c.req.header('x-wisle-tenant-id')?.trim() || undefined;
    const item = await deps.switchService.sealSwitch(
      auth.actorUserId,
      c.req.param('spaceId'),
      c.req.param('operationId'),
      body,
      { expectedTenantId },
    );
    return okJson(c, { switch: item });
  });

  router.post('/:spaceId/switches/:operationId/prepare', async (c) => {
    const auth = c.get('auth');
    const body = await parseJsonBody(c, PrepareSwitchSchema);
    const expectedTenantId = c.req.header('x-wisle-tenant-id')?.trim() || undefined;
    const item = await deps.switchService.prepareSwitch(
      auth.actorUserId,
      c.req.param('spaceId'),
      c.req.param('operationId'),
      body,
      { expectedTenantId },
    );
    return okJson(c, { switch: item });
  });

  router.post('/:spaceId/switches/:operationId/commit', async (c) => {
    const auth = c.get('auth');
    const expectedTenantId = c.req.header('x-wisle-tenant-id')?.trim() || undefined;
    const result = await deps.switchService.commitSwitch(
      auth.actorUserId,
      c.req.param('spaceId'),
      c.req.param('operationId'),
      { expectedTenantId },
    );
    return okJson(c, result);
  });

  router.post('/:spaceId/switches/:operationId/abort', async (c) => {
    const auth = c.get('auth');
    const rawText = await c.req.text();
    const body = rawText.trim() ? AbortSwitchSchema.parse(JSON.parse(rawText)) : {};
    const expectedTenantId = c.req.header('x-wisle-tenant-id')?.trim() || undefined;
    const result = await deps.switchService.abortSwitch(
      auth.actorUserId,
      c.req.param('spaceId'),
      c.req.param('operationId'),
      body,
      { expectedTenantId },
    );
    return okJson(c, result);
  });

  return router;
}
