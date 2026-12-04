import { Hono, type Context, type MiddlewareHandler } from 'hono';
import { z } from 'zod';
import type { WisleCloudConfig } from '../../config.js';
import { AppError } from '../../shared/errors.js';
import { okJson, parseJsonBody, readBodyWithLimit, type AppEnv } from '../../shared/http.js';
import type { BillingService } from '../billing/service.js';
import type { SubscriptionService } from '../billing/subscription-service.js';
import type { BundleService } from './bundle-service.js';
import type { ConfirmationService } from './confirmation-service.js';
import type { HandoffService } from './handoff-service.js';
import type { SpaceRuntimeService } from './sandbox-driver.js';
import type { SpaceSessionService } from './session-service.js';
export { createSpaceProxyRoutes } from './space-proxy.js';

const StartRuntimeSchema = z.object({
  mode: z.enum(['self_hosted_process', 'cloud_sandbox']).optional(),
  targetDeviceId: z.string().min(1).nullable().optional(),
});

const StageHandoffSchema = z.object({
  logicalRepoKey: z.string().min(1),
  branch: z.string().min(1),
  baseCommitSha: z.string().min(1),
  patchPayload: z.string(),
  untrackedFiles: z
    .array(z.object({ path: z.string().min(1), contentBase64: z.string() }))
    .optional(),
  bundleSha256: z.string().min(1).optional(),
  ttlSec: z.number().int().positive().max(86400).optional(),
});

const CreateSessionSchema = z.object({
  title: z.string().min(1).max(200).optional(),
  workspaceId: z.string().min(1).nullable().optional(),
  logicalRepoKey: z.string().min(1).nullable().optional(),
  branch: z.string().min(1).nullable().optional(),
});

const AppendEventSchema = z.object({
  type: z.string().min(1),
  data: z.unknown(),
  surfaceOp: z.unknown().optional(),
  ignorable: z.boolean().optional(),
});

const RespondConfirmationSchema = z.object({
  decision: z.enum(['allowed-once', 'rejected', 'snooze']),
  via: z.string().min(1).optional(),
});

const CreateStandingGrantSchema = z.object({
  botId: z.string().min(1),
  deviceId: z.string().min(1).nullable().optional(),
  logicalRepoKey: z.string().min(1).nullable().optional(),
  allowedTier: z.enum(['read-only', 'run', 'computer-use']),
  toolAllowlist: z.array(z.string().min(1)).min(1),
  pathPrefixes: z.array(z.string()).optional(),
  commandPrefixes: z.array(z.string()).optional(),
  ttlDays: z.number().int().min(1).max(30),
  localAttestation: z.string().min(1).nullable().optional(),
});

const ExportSessionBundleSchema = z.object({
  workspaceRef: z
    .object({
      mode: z.enum(['git-repo', 'logical-folder', 'no-directory']).optional(),
      logicalRepoKey: z.string().min(1).max(500).optional(),
      gitRemoteUrl: z.string().min(1).max(500).optional(),
      branch: z.string().min(1).max(255).optional(),
      baseCommitSha: z.string().min(1).max(128).optional(),
      relativeSubdir: z.string().min(1).max(500).optional(),
      legacyCwdHint: z.string().max(500).optional(),
    })
    .optional(),
  modelContext: z
    .object({
      provider: z.string().min(1).max(120).optional(),
      model: z.string().min(1).max(160).optional(),
      reasoningEffort: z.string().min(1).max(64).optional(),
    })
    .optional(),
  attachments: z
    .array(
      z.object({
        attachmentId: z.string().min(1).optional(),
        sha256: z.string().min(1).optional(),
        kind: z.enum(['image', 'file']),
        mediaType: z.string().min(1).max(120),
        width: z.number().int().positive().optional(),
        height: z.number().int().positive().optional(),
        originalName: z.string().min(1).max(255).optional(),
        contentBase64: z.string().optional(),
      }),
    )
    .optional(),
});

const ImportSessionBundleSchema = z.object({
  bundleSha256: z.string().min(1),
  manifest: z.unknown(),
  eventsGzipBase64: z.string().optional(),
  eventsBase64: z.string().optional(),
  blobs: z.record(z.string(), z.string()).optional(),
  attachments: z
    .array(
      z.object({
        sha256: z.string().min(1),
        contentBase64: z.string(),
      }),
    )
    .optional(),
});

const ProbeAttachmentsSchema = z.object({
  items: z.array(
    z.object({
      sha256: z.string().min(1),
      bytes: z.number().int().min(0),
    }),
  ),
});

export function createRuntimeRoutes(deps: {
  runtimeService: SpaceRuntimeService;
  handoffService: HandoffService;
  confirmationService: ConfirmationService;
  sessionService: SpaceSessionService;
  bundleService?: BundleService;
  billingService?: BillingService;
  subscriptionService?: SubscriptionService;
  config?: WisleCloudConfig;
  maxBundleBytes?: number;
  requireAuth: MiddlewareHandler<AppEnv>;
}): Hono<AppEnv> {
  const router = new Hono<AppEnv>();
  router.use('*', deps.requireAuth);

  // Space Runtime lifecycle
  router.post('/:spaceId/runtime/start', async (c) => {
    const auth = c.get('auth');
    const spaceId = c.req.param('spaceId');
    const rawText = await c.req.text();
    const body = rawText.trim() ? StartRuntimeSchema.parse(JSON.parse(rawText)) : {};
    const effectiveMode = body.mode ?? deps.config?.defaultExecutionMode ?? 'self_hosted_process';
    deps.runtimeService.assertExecutionModeAllowed(effectiveMode);
    if (
      effectiveMode !== 'cloud_sandbox' ||
      !deps.subscriptionService ||
      !deps.config?.subscriptionEnforce
    ) {
      deps.billingService?.assertSpaceQuotaForActor(auth.actorUserId, spaceId);
    }
    const descriptor = await deps.runtimeService.startRuntime(auth.actorUserId, spaceId, body);
    return okJson(c, descriptor);
  });

  router.post('/:spaceId/runtime/stop', async (c) => {
    const auth = c.get('auth');
    const descriptor = await deps.runtimeService.stopRuntime(
      auth.actorUserId,
      c.req.param('spaceId'),
    );
    return okJson(c, descriptor);
  });

  router.post('/:spaceId/runtime/wake', async (c) => {
    const auth = c.get('auth');
    const spaceId = c.req.param('spaceId');
    if (!deps.subscriptionService || !deps.config?.subscriptionEnforce) {
      deps.billingService?.assertSpaceQuotaForActor(auth.actorUserId, spaceId);
    }
    const descriptor = await deps.runtimeService.wakeRuntime(auth.actorUserId, spaceId);
    return okJson(c, descriptor);
  });

  router.get('/:spaceId/runtime/status', (c) => {
    const auth = c.get('auth');
    const descriptor = deps.runtimeService.getRuntimeStatus(
      auth.actorUserId,
      c.req.param('spaceId'),
    );
    return okJson(c, descriptor);
  });

  // Handoff Snapshots
  router.post('/:spaceId/handoffs', async (c) => {
    const auth = c.get('auth');
    const body = await parseJsonBody(c, StageHandoffSchema);
    const staged = deps.handoffService.stageHandoff(
      auth.actorUserId,
      c.req.param('spaceId'),
      body,
    );
    return okJson(c, staged, 201);
  });

  router.get('/:spaceId/handoffs/:handoffId', (c) => {
    const auth = c.get('auth');
    const snapshot = deps.handoffService.getHandoff(
      auth.actorUserId,
      c.req.param('spaceId'),
      c.req.param('handoffId'),
    );
    return okJson(c, snapshot);
  });

  router.delete('/:spaceId/handoffs/:handoffId', (c) => {
    const auth = c.get('auth');
    const res = deps.handoffService.releaseHandoff(
      auth.actorUserId,
      c.req.param('spaceId'),
      c.req.param('handoffId'),
    );
    return okJson(c, res);
  });

  // Sessions & Events
  router.get('/:spaceId/sessions', (c) => {
    const auth = c.get('auth');
    const items = deps.sessionService.listSessions(auth.actorUserId, c.req.param('spaceId'));
    return okJson(c, { items });
  });

  router.post('/:spaceId/sessions', async (c) => {
    const auth = c.get('auth');
    const rawText = await c.req.text();
    const body = rawText.trim() ? CreateSessionSchema.parse(JSON.parse(rawText)) : {};
    const created = deps.sessionService.createSession(
      auth.actorUserId,
      c.req.param('spaceId'),
      body,
    );
    return okJson(c, created, 201);
  });

  router.get('/:spaceId/sessions/:sessionId/events', (c) => {
    const auth = c.get('auth');
    const afterSeqParam = c.req.query('afterSeq');
    const afterSeq = afterSeqParam !== undefined ? Number(afterSeqParam) : undefined;
    const items = deps.sessionService.getHistory(
      auth.actorUserId,
      c.req.param('spaceId'),
      c.req.param('sessionId'),
      afterSeq,
    );
    return okJson(c, { items });
  });

  router.post('/:spaceId/sessions/:sessionId/events', async (c) => {
    const auth = c.get('auth');
    const body = await parseJsonBody(c, AppendEventSchema);
    const evt = deps.sessionService.appendEvent(
      auth.actorUserId,
      c.req.param('spaceId'),
      c.req.param('sessionId'),
      body,
    );
    return okJson(c, evt, 201);
  });

  // Portable Session Bundle v1 export / import / manage & CAS attachment blobs
  const exportSessionHandler = async (
    c: Context<AppEnv, '/:spaceId/sessions/:sessionId/export'>,
  ) => {
    if (!deps.bundleService) {
      throw new AppError({
        code: 'RUNTIME_UNAVAILABLE',
        status: 501,
        message: 'Portable session bundle service is not enabled',
      });
    }
    const auth = c.get('auth');
    let body: z.infer<typeof ExportSessionBundleSchema> = {};
    if (c.req.method === 'POST') {
      const rawText = await c.req.text();
      if (rawText.trim()) {
        body = ExportSessionBundleSchema.parse(JSON.parse(rawText));
      }
    }
    const exported = deps.bundleService.exportSession(
      auth.actorUserId,
      c.req.param('spaceId'),
      c.req.param('sessionId'),
      body,
    );
    return okJson(c, exported);
  };

  router.post('/:spaceId/sessions/:sessionId/export', exportSessionHandler);
  router.get('/:spaceId/sessions/:sessionId/export', exportSessionHandler);

  router.post('/:spaceId/sessions/import', async (c) => {
    if (!deps.bundleService) {
      throw new AppError({
        code: 'RUNTIME_UNAVAILABLE',
        status: 501,
        message: 'Portable session bundle service is not enabled',
      });
    }
    const auth = c.get('auth');
    const maxJsonBytes = Math.ceil(((deps.maxBundleBytes ?? 50 * 1024 * 1024) * 4) / 3) + 65536;
    const rawBuf = await readBodyWithLimit(c.req.raw, maxJsonBytes, 'Portable session bundle');
    let rawParsed: unknown;
    try {
      rawParsed = JSON.parse(rawBuf.toString('utf8'));
    } catch {
      throw new AppError({
        code: 'VALIDATION_ERROR',
        status: 400,
        message: 'Malformed JSON body',
      });
    }
    const body = ImportSessionBundleSchema.parse(rawParsed);
    const imported = deps.bundleService.importSession(
      auth.actorUserId,
      c.req.param('spaceId'),
      body,
    );
    return okJson(c, imported, 201);
  });

  router.get('/:spaceId/bundles/:bundleId', (c) => {
    if (!deps.bundleService) {
      throw new AppError({
        code: 'RUNTIME_UNAVAILABLE',
        status: 501,
        message: 'Portable session bundle service is not enabled',
      });
    }
    const auth = c.get('auth');
    const bundle = deps.bundleService.getBundle(
      auth.actorUserId,
      c.req.param('spaceId'),
      c.req.param('bundleId'),
    );
    return okJson(c, bundle);
  });

  router.delete('/:spaceId/bundles/:bundleId', (c) => {
    if (!deps.bundleService) {
      throw new AppError({
        code: 'RUNTIME_UNAVAILABLE',
        status: 501,
        message: 'Portable session bundle service is not enabled',
      });
    }
    const auth = c.get('auth');
    const res = deps.bundleService.deleteBundle(
      auth.actorUserId,
      c.req.param('spaceId'),
      c.req.param('bundleId'),
    );
    return okJson(c, res);
  });

  router.post('/:spaceId/attachments/probe', async (c) => {
    if (!deps.bundleService) {
      throw new AppError({
        code: 'RUNTIME_UNAVAILABLE',
        status: 501,
        message: 'Portable session bundle service is not enabled',
      });
    }
    const auth = c.get('auth');
    const body = await parseJsonBody(c, ProbeAttachmentsSchema);
    const result = deps.bundleService.probeAttachments(
      auth.actorUserId,
      c.req.param('spaceId'),
      body.items,
    );
    return okJson(c, result);
  });

  router.put('/:spaceId/attachments/blobs/:sha256', async (c) => {
    if (!deps.bundleService) {
      throw new AppError({
        code: 'RUNTIME_UNAVAILABLE',
        status: 501,
        message: 'Portable session bundle service is not enabled',
      });
    }
    const auth = c.get('auth');
    const bytes = await readBodyWithLimit(
      c.req.raw,
      deps.maxBundleBytes ?? 50 * 1024 * 1024,
      'Attachment blob',
    );
    const result = deps.bundleService.putAttachmentBlob(
      auth.actorUserId,
      c.req.param('spaceId'),
      c.req.param('sha256'),
      bytes,
    );
    return okJson(c, result, 201);
  });

  router.get('/:spaceId/attachments/blobs/:sha256', (c) => {
    if (!deps.bundleService) {
      throw new AppError({
        code: 'RUNTIME_UNAVAILABLE',
        status: 501,
        message: 'Portable session bundle service is not enabled',
      });
    }
    const auth = c.get('auth');
    const sha256 = c.req.param('sha256');
    const bytes = deps.bundleService.getAttachmentBlob(
      auth.actorUserId,
      c.req.param('spaceId'),
      sha256,
    );
    return new Response(new Uint8Array(bytes), {
      status: 200,
      headers: {
        'content-type': 'application/octet-stream',
        'content-length': String(bytes.byteLength),
        etag: `"${sha256.toLowerCase()}"`,
        'cache-control': 'no-store',
      },
    });
  });

  // Confirmations & Standing Grants
  router.get('/:spaceId/confirmations/pending', (c) => {
    const auth = c.get('auth');
    const items = deps.confirmationService.listPending(
      auth.actorUserId,
      c.req.param('spaceId'),
    );
    return okJson(c, { items });
  });

  router.post('/:spaceId/confirmations/:approvalId/respond', async (c) => {
    const auth = c.get('auth');
    const body = await parseJsonBody(c, RespondConfirmationSchema);
    const res = deps.confirmationService.respond(
      auth.actorUserId,
      c.req.param('spaceId'),
      c.req.param('approvalId'),
      body,
    );
    return okJson(c, res);
  });

  router.get('/:spaceId/standing-grants', (c) => {
    const auth = c.get('auth');
    const items = deps.confirmationService.listStandingGrants(
      auth.actorUserId,
      c.req.param('spaceId'),
    );
    return okJson(c, { items });
  });

  router.post('/:spaceId/standing-grants', async (c) => {
    const auth = c.get('auth');
    const body = await parseJsonBody(c, CreateStandingGrantSchema);
    const created = deps.confirmationService.createStandingGrant(
      auth.actorUserId,
      c.req.param('spaceId'),
      body,
    );
    return okJson(c, created, 201);
  });

  router.delete('/:spaceId/standing-grants/:grantId', (c) => {
    const auth = c.get('auth');
    const res = deps.confirmationService.revokeStandingGrant(
      auth.actorUserId,
      c.req.param('spaceId'),
      c.req.param('grantId'),
    );
    return okJson(c, res);
  });

  return router;
}

const STRICT_BASE64_RE = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;
const MAX_HANDOFF_TTL_SEC = 86400;

const JsonPackUploadSchema = z.object({
  packBase64: z.string().min(1),
  sha256: z.string().min(1).optional(),
  ttlSec: z.number().int().min(1).max(MAX_HANDOFF_TTL_SEC).optional(),
  spaceId: z.string().min(1).optional(),
});

function parseValidTtlSec(raw: string | undefined): number | undefined {
  if (raw === undefined) return undefined;
  const trimmed = raw.trim();
  if (!/^\d+$/.test(trimmed)) {
    throw new AppError({
      code: 'VALIDATION_ERROR',
      status: 400,
      message: 'ttlSec must be an integer between 1 and 86400',
    });
  }
  const value = Number(trimmed);
  if (!Number.isInteger(value) || value < 1 || value > MAX_HANDOFF_TTL_SEC) {
    throw new AppError({
      code: 'VALIDATION_ERROR',
      status: 400,
      message: 'ttlSec must be between 1 and 86400',
    });
  }
  return value;
}

function decodeStrictBase64(raw: string): Buffer {
  const cleaned = raw.replace(/\s+/g, '');
  if (!cleaned || cleaned.length % 4 !== 0 || !STRICT_BASE64_RE.test(cleaned)) {
    throw new AppError({
      code: 'VALIDATION_ERROR',
      status: 400,
      message: 'packBase64 must be valid Base64',
    });
  }
  return Buffer.from(cleaned, 'base64');
}

export function createHandoffPackRoutes(deps: {
  handoffService: HandoffService;
  maxHandoffPackBytes: number;
  requireAuth: MiddlewareHandler<AppEnv>;
}): Hono<AppEnv> {
  const router = new Hono<AppEnv>();
  router.use('*', deps.requireAuth);

  router.post('/:id/pack', async (c) => {
    const auth = c.get('auth');
    const handoffId = c.req.param('id');

    const contentType = (c.req.header('content-type') || '').toLowerCase();
    let spaceId = c.req.query('spaceId')?.trim() || auth.activeSpaceId;
    let expectedSha256 =
      c.req.header('x-wisle-pack-sha256')?.trim() ||
      c.req.header('x-handoff-sha256')?.trim() ||
      c.req.header('x-content-sha256')?.trim() ||
      c.req.query('sha256')?.trim() ||
      undefined;
    let ttlSec = parseValidTtlSec(c.req.query('ttlSec') ?? c.req.header('x-wisle-ttl-sec'));

    let bytes: Buffer;
    if (contentType.includes('application/json')) {
      const maxJsonBytes = Math.ceil((deps.maxHandoffPackBytes * 4) / 3) + 8192;
      const rawBuf = await readBodyWithLimit(c.req.raw, maxJsonBytes, 'Handoff packfile JSON');
      let rawParsed: unknown;
      try {
        rawParsed = JSON.parse(rawBuf.toString('utf8'));
      } catch {
        throw new AppError({
          code: 'VALIDATION_ERROR',
          status: 400,
          message: 'Malformed JSON body',
        });
      }
      const body = JsonPackUploadSchema.parse(rawParsed);
      bytes = decodeStrictBase64(body.packBase64);
      expectedSha256 = body.sha256 ?? expectedSha256;
      ttlSec = body.ttlSec ?? ttlSec;
      spaceId = body.spaceId ?? spaceId;
    } else {
      bytes = await readBodyWithLimit(c.req.raw, deps.maxHandoffPackBytes, 'Handoff packfile');
    }

    const meta = deps.handoffService.uploadPack(auth.actorUserId, spaceId, handoffId, bytes, {
      expectedSha256,
      ttlSec,
    });
    return okJson(c, meta, 201);
  });

  router.get('/:id/pack', (c) => {
    const auth = c.get('auth');
    const handoffId = c.req.param('id');
    const requestedSpaceId =
      c.req.query('spaceId')?.trim() || c.req.header('x-wisle-space-id')?.trim() || undefined;
    const pack = deps.handoffService.downloadPack(auth.actorUserId, handoffId, requestedSpaceId);

    return new Response(new Uint8Array(pack.bytes), {
      status: 200,
      headers: {
        'content-type': 'application/octet-stream',
        'content-length': String(pack.bytes.byteLength),
        'x-wisle-pack-sha256': pack.sha256,
        'x-wisle-space-id': pack.spaceId,
        etag: `"${pack.sha256}"`,
        'cache-control': 'no-store',
      },
    });
  });

  router.delete('/:id/pack', (c) => {
    const auth = c.get('auth');
    const handoffId = c.req.param('id');
    const requestedSpaceId =
      c.req.query('spaceId')?.trim() || c.req.header('x-wisle-space-id')?.trim() || undefined;
    const res = deps.handoffService.deletePack(auth.actorUserId, handoffId, requestedSpaceId);
    return okJson(c, res);
  });

  return router;
}
