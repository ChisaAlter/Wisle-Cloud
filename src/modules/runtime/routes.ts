import type { ExecutionSwitchService } from '../switches/service.js';
import { browseStopped } from './offline-reader.js';
import { cloudFeatures, probeCatalog } from './capabilities.js';
import { createHash } from 'node:crypto';
import { and, asc, desc, eq, inArray } from 'drizzle-orm';
import { projectModel } from '../../../docker/wisle-sandbox-plugin/session-projection.mjs';
import { Hono, type Context, type MiddlewareHandler } from 'hono';
import { z } from 'zod';
import type { WisleCloudConfig } from '../../config.js';
import type { SqliteDb } from '../../db/index.js';
import {
  botPlacements,
  botWorkerReceipts,
  executionSwitches,
  spaceSessionEvents,
  spaceSessions,
} from '../../db/schema.js';
import { AppError } from '../../shared/errors.js';
import { getRequestId, okJson, parseJsonBody, readBodyWithLimit, type AppEnv } from '../../shared/http.js';
import { isStrictBase64 } from '../../shared/base64.js';
import type { DataPlaneTokenService } from '../auth/data-plane-token.js';
import type { BillingService } from '../billing/service.js';
import type { BotPlacementService } from '../bots/placement-service.js';
import type { SubscriptionService } from '../billing/subscription-service.js';
import type { IdentityService } from '../identity/service.js';
import type { BundleService } from './bundle-service.js';
import type { ConfirmationService } from './confirmation-service.js';
import type { HandoffService } from './handoff-service.js';
import type { SpaceRuntimeService } from './sandbox-driver.js';
import {
  deriveSandboxInternalToken,
  exportBotStateFromSandbox,
  materializeSessionIntoUpstream,
  resolveCloudExecutionTarget,
  SANDBOX_INTERNAL_TOKEN_HEADER,
  SANDBOX_SPACE_ID_HEADER,
} from './session-materializer.js';
import type { SpaceSessionService } from './session-service.js';
import { markSessionMaterializedOnUpstream } from './space-proxy.js';
import type {
  WorkspaceLocationCasOutcome,
  WorkspaceLocationService,
} from './workspace-location-service.js';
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
  sourceEventSeqs: z.array(z.number().int().nonnegative()).min(1).optional(),
  ignorable: z.boolean().optional(),
});

const RespondConfirmationSchema = z.object({
  decision: z.enum(['allowed-once', 'rejected', 'snooze']),
  via: z.string().min(1).optional(),
});

const CreateConfirmationSchema = z.object({
  sessionId: z.string().min(1),
  botId: z.string().min(1).nullable().optional(),
  kind: z.enum(['tool_approval', 'needs_you_ask', 'plan_approval']),
  permissionTier: z.enum(['read-only', 'run', 'computer-use']),
  toolName: z.string().min(1),
  callId: z.string().min(1).nullable().optional(),
  targetDeviceId: z.string().min(1).nullable().optional(),
  title: z.string().min(1),
  reason: z.string().min(1),
  targetSummary: z.record(z.string(), z.unknown()).optional(),
  actionDigest: z.string().min(1).max(128).nullable().optional(),
  leaseEpoch: z.number().int().min(1).nullable().optional(),
  ttlSec: z.number().int().min(1).max(86400).optional(),
});

const ConsumeConfirmationSchema = z.object({
  actionDigest: z.string().min(1).max(128),
  leaseEpoch: z.number().int().min(1),
  hostId: z.string().min(1).max(128).optional(),
});

const VerifyStandingGrantSchema = z.object({
  botId: z.string().min(1).optional(),
  deviceId: z.string().min(1).nullable().optional(),
  logicalRepoKey: z.string().min(1).nullable().optional(),
  toolName: z.string().min(1),
  requiredTier: z.enum(['read-only', 'run', 'computer-use']).optional(),
  path: z.string().optional(),
  command: z.string().optional(),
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

const ExportActiveSessionSchema = ExportSessionBundleSchema.extend({
  switchOperationId: z.string().min(1).max(128).optional(),
  upToSeq: z.number().int().min(0).optional(),
  freezeOperationId: z.string().min(1).max(128).optional(),
  includeWorkspace: z.boolean().optional(),
});

const MintDataPlaneTokenSchema = z.object({
  audience: z.string().min(1).max(128).optional(),
  endpoint: z.string().min(1).max(256).optional(),
  ttlSec: z.number().int().min(1).max(300).optional(),
  singleUse: z.boolean().optional(),
  operationId: z.string().min(1).max(128).optional(),
});

const RevokeDataPlaneTokenSchema = z.object({
  jti: z.string().min(1).max(128),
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
  materialize: z.boolean().optional(),
  cwd: z.string().max(4096).optional(),
});

const ProbeAttachmentsSchema = z.object({
  items: z.array(
    z.object({
      sha256: z.string().min(1),
      bytes: z.number().int().min(0),
    }),
  ),
});

const WorkspaceLocationCasSchema = z.object({
  spaceId: z.string().min(1).max(128).optional(),
  workspaceKey: z.string().min(1).max(512).optional(),
  workspaceRef: z.unknown().optional(),
  targetWorkspaceRef: z.unknown().optional(),
  moveId: z.string().min(1).max(128).optional(),
  requestId: z.string().min(1).max(128).optional(),
  sourceMachineRef: z.string().min(1).max(160).optional(),
  targetMachineRef: z.string().min(1).max(160).optional(),
  expectedHostId: z.string().max(160).nullable().optional(),
  targetHostId: z.string().min(1).max(160),
  expectedGeneration: z.number().int().min(0).optional(),
  nextGeneration: z.number().int().min(1).optional(),
  authEpoch: z.number().int().min(0).optional(),
  manifestSha256: z.string().min(1).max(128).optional(),
});

const WorkerStopBodySchema = z.object({
  dispatchId: z.string().min(1).max(128).optional(),
  sessionId: z.string().min(1).max(160).nullable().optional(),
  spaceId: z.string().min(1).max(128).optional(),
  machineRef: z.string().min(1).max(160).nullable().optional(),
  reason: z.string().min(1).max(256).optional(),
  actualUsd: z.number().finite().min(0).optional(),
  hardCapUsd: z.number().finite().min(0).optional(),
  usageEventId: z.string().min(1).max(128).optional(),
});

interface StopIdempotencyEntry {
  requestHash: string;
  data: Record<string, unknown>;
}

const MAX_STOP_IDEMPOTENCY_ENTRIES = 4096;

class StopIdempotencyCache {
  private readonly entries = new Map<string, StopIdempotencyEntry>();

  get(key: string): StopIdempotencyEntry | undefined {
    return this.entries.get(key);
  }

  set(key: string, entry: StopIdempotencyEntry): void {
    if (this.entries.size >= MAX_STOP_IDEMPOTENCY_ENTRIES && !this.entries.has(key)) {
      const oldestKey = this.entries.keys().next().value;
      if (oldestKey !== undefined) {
        this.entries.delete(oldestKey);
      }
    }
    this.entries.set(key, entry);
  }
}

function hashStopRequest(payload: Record<string, unknown>): string {
  return createHash('sha256').update(JSON.stringify(payload), 'utf8').digest('hex');
}

async function parseOptionalStopBody(
  c: Context<AppEnv>,
): Promise<z.infer<typeof WorkerStopBodySchema>> {
  const rawText = await c.req.text();
  if (!rawText.trim()) return {};
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawText);
  } catch {
    throw new AppError({
      code: 'VALIDATION_ERROR',
      status: 400,
      message: 'Malformed JSON body',
    });
  }
  return WorkerStopBodySchema.parse(parsed);
}

function readTokenAuthEpoch(auth: AppEnv['Variables']['auth']): number | undefined {
  const candidate = (auth as { authEpoch?: unknown }).authEpoch;
  return typeof candidate === 'number' && Number.isInteger(candidate) ? candidate : undefined;
}

function formatLocationCasResponse(
  c: Context<AppEnv>,
  outcome: WorkspaceLocationCasOutcome,
) {
  if (outcome.ok) {
    return okJson(c, outcome.data, 200);
  }
  return c.json(
    {
      ok: false as const,
      error: {
        code: outcome.code,
        message: outcome.message,
        retryable: false,
        details: outcome.currentLocation ?? { currentLocation: null },
        requestId: getRequestId(c),
      },
      currentLocation: outcome.currentLocation,
    },
    409,
  );
}

async function cancelUpstreamSessionBestEffort(params: {
  runtimeService: SpaceRuntimeService;
  actorUserId: string;
  spaceId: string;
  sessionId?: string | null;
  dispatchId?: string;
  reason?: string;
  config?: WisleCloudConfig;
  fetchImpl?: typeof fetch;
}): Promise<boolean> {
  if (!params.sessionId) return false;
  let runtimeStatus: ReturnType<SpaceRuntimeService['getRuntimeStatus']>;
  try {
    runtimeStatus = params.runtimeService.getRuntimeStatus(params.actorUserId, params.spaceId);
  } catch {
    return false;
  }
  if (runtimeStatus.state !== 'running' || !runtimeStatus.upstreamBaseUrl) {
    return false;
  }

  const fetchImpl = params.fetchImpl ?? fetch;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 5_000);
  try {
    const headers: Record<string, string> = {
      'content-type': 'application/json; charset=utf-8',
      [SANDBOX_SPACE_ID_HEADER]: params.spaceId,
      'x-wisle-actor-user-id': params.actorUserId,
      'x-wisle-execution-owner-id': runtimeStatus.executionOwnerId,
    };
    if (params.config) {
      headers[SANDBOX_INTERNAL_TOKEN_HEADER] = deriveSandboxInternalToken(
        params.config,
        params.spaceId,
      );
    }
    const endpoint = `${runtimeStatus.upstreamBaseUrl.replace(/\/+$/, '')}/api/session/cancel`;
    const res = await fetchImpl(endpoint, {
      method: 'POST',
      headers,
      body: JSON.stringify({
        sessionId: params.sessionId,
        ...(params.dispatchId ? { dispatchId: params.dispatchId } : {}),
        reason: params.reason ?? 'hard_stop',
      }),
      signal: controller.signal,
    });
    return res.ok;
  } catch {
    // Best-effort upstream cancellation: safe when upstream session is already idle/stopped.
    return false;
  } finally {
    clearTimeout(timer);
  }
}

function assertWriteAccessToSpace(
  deps: { identityService?: IdentityService; runtimeService: SpaceRuntimeService },
  actorUserId: string,
  spaceId: string,
): void {
  if (deps.identityService) {
    deps.identityService.resolveExecutionContext(actorUserId, spaceId, { requireWrite: true });
  } else {
    deps.runtimeService.resolveWakeExecutionMode(actorUserId, spaceId);
  }
}

export function createRuntimeRoutes(deps: {
  switchService?: ExecutionSwitchService;
  runtimeService: SpaceRuntimeService;
  handoffService: HandoffService;
  confirmationService: ConfirmationService;
  sessionService: SpaceSessionService;
  bundleService?: BundleService;
  billingService?: BillingService;
  subscriptionService?: SubscriptionService;
  botPlacements?: BotPlacementService;
  workspaceLocationService?: WorkspaceLocationService;
  identityService?: IdentityService;
  dataPlaneTokens?: DataPlaneTokenService;
  db?: SqliteDb;
  fetchImpl?: typeof fetch;
  now?: () => number;
  config?: WisleCloudConfig;
  maxBundleBytes?: number;
  requireAuth: MiddlewareHandler<AppEnv>;
}): Hono<AppEnv> {
  const router = new Hono<AppEnv>();
  const stopIdempotencyCache = new StopIdempotencyCache();
  const coldExportHitsByTenant = new Map<string, number[]>();
  const nowFn = deps.now ?? (() => Date.now());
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
      deps.config?.billingEnabled === true &&
      (effectiveMode !== 'cloud_sandbox' ||
        !deps.subscriptionService ||
        !deps.config?.subscriptionEnforce)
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
    const effectiveMode = deps.runtimeService.resolveWakeExecutionMode(auth.actorUserId, spaceId);
    deps.runtimeService.assertExecutionModeAllowed(effectiveMode);
    if (
      deps.config?.billingEnabled === true &&
      (effectiveMode !== 'cloud_sandbox' ||
        !deps.subscriptionService ||
        !deps.config?.subscriptionEnforce)
    ) {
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

  router.get('/:spaceId/runtime/offline', async (c) => {
    const spaceId = c.req.param('spaceId');
    const sessionId = z.string().min(1).max(128).optional().parse(c.req.query('sessionId'));
    const context = deps.identityService?.resolveExecutionContext(c.get('auth').actorUserId, spaceId, {
      expectedTenantId: c.req.header('x-wisle-tenant-id')?.trim() || undefined,
    });
    if (!context) throw new AppError({ code: 'RUNTIME_UNAVAILABLE', status: 503, message: 'Directory unavailable' });
    c.header('Cache-Control', 'no-store');
    return okJson(c, await browseStopped(deps, context, spaceId, sessionId));
  });

  // OpenCode-style runtime readiness probe (Cloud v2)
  router.get('/:spaceId/runtime/probe', async (c) => {
    const auth = c.get('auth');
    const spaceId = c.req.param('spaceId');
    const headerTenantId = c.req.header('x-wisle-tenant-id')?.trim() || undefined;
    const execCtx = deps.identityService?.resolveExecutionContext(auth.actorUserId, spaceId, {
      expectedTenantId: headerTenantId,
    });
    const descriptor = deps.runtimeService.getRuntimeStatus(auth.actorUserId, spaceId);

    let probeState: 'ready' | 'waiting' | 'failed';
    let reasonCode: string | null = null;
    const catalog = descriptor.state === 'running' && descriptor.upstreamBaseUrl
      ? await probeCatalog(`${descriptor.upstreamBaseUrl.replace(/\/+$/, '')}/api/models/catalog`, {
          [SANDBOX_SPACE_ID_HEADER]: spaceId,
          ...(deps.config
            ? { [SANDBOX_INTERNAL_TOKEN_HEADER]: deriveSandboxInternalToken(deps.config, spaceId) }
            : {}),
        }, deps.fetchImpl ?? fetch)
      : null;
    if (descriptor.state === 'error') {
      probeState = 'failed';
      reasonCode = 'RUNTIME_ERROR';
    } else if (descriptor.state !== 'running') {
      probeState = 'waiting';
      reasonCode = 'RUNTIME_NOT_RUNNING';
    } else {
      probeState = catalog ? 'ready' : 'waiting';
      if (!catalog) reasonCode = 'MODEL_CATALOG_NOT_READY';
    }

    const isolationClass =
      descriptor.executionMode === 'cloud_sandbox' ? 'docker' : 'process';

    return okJson(c, {
      spaceId,
      tenantId: execCtx?.tenantId ?? auth.tenantId ?? null,
      state: probeState,
      runtimeState: descriptor.state,
      protocolVersion: '2.0',
      compatible: true,
      capabilities: {
        ...cloudFeatures(catalog?.readOpen),
        sessionReadMode: catalog?.readOpen ? 'readOpen' : 'legacyFollow',
      },
      modelCatalogReady: Boolean(catalog),
      defaultModelId: catalog?.defaultModelId ?? null,
      modelIds: catalog?.modelIds ?? [],
      isolationClass,
      reasonCode,
    });
  });

  // Scoped data-plane capability token minting (<= 300s, tenant/space/audience/endpoint bound, jti replay protection)
  router.post('/:spaceId/data-plane-token', async (c) => {
    if (!deps.dataPlaneTokens) {
      throw new AppError({
        code: 'RUNTIME_UNAVAILABLE',
        status: 501,
        message: 'Scoped data-plane token service is not enabled',
      });
    }
    const auth = c.get('auth');
    const spaceId = c.req.param('spaceId');
    const rawText = await c.req.text();
    const body = rawText.trim() ? MintDataPlaneTokenSchema.parse(JSON.parse(rawText)) : {};
    const headerTenantId = c.req.header('x-wisle-tenant-id')?.trim() || undefined;
    const minted = await deps.dataPlaneTokens.mintToken(
      auth.actorUserId,
      auth.sessionId,
      spaceId,
      body,
      {
        expectedTenantId: headerTenantId,
        authEpoch: auth.authEpoch,
      },
    );
    return okJson(c, minted, 201);
  });

  router.post('/:spaceId/data-plane-token/revoke', async (c) => {
    if (!deps.dataPlaneTokens) {
      throw new AppError({
        code: 'RUNTIME_UNAVAILABLE',
        status: 501,
        message: 'Scoped data-plane token service is not enabled',
      });
    }
    const auth = c.get('auth');
    const spaceId = c.req.param('spaceId');
    const body = await parseJsonBody(c, RevokeDataPlaneTokenSchema);
    const headerTenantId = c.req.header('x-wisle-tenant-id')?.trim() || undefined;
    const result = deps.dataPlaneTokens.revokeJti(auth.actorUserId, spaceId, body.jti, {
      expectedTenantId: headerTenantId,
    });
    return okJson(c, result, 200);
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

  const isManagedScopeRequested = (c: Context<AppEnv>): boolean => {
    const q = c.req.query('includeManagedOwners') ?? c.req.query('scope');
    if (q === 'true' || q === '1' || q === 'managed') return true;
    const h = (c.req.header('x-wisle-include-managed-owners') ?? '').trim().toLowerCase();
    return h === '1' || h === 'true';
  };

  // Sessions & Events
  router.get('/:spaceId/sessions', (c) => {
    const auth = c.get('auth');
    const items = deps.sessionService.listSessions(auth.actorUserId, c.req.param('spaceId'), {
      includeManagedBots: isManagedScopeRequested(c),
    });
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
      { includeManagedBots: isManagedScopeRequested(c) },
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
      { includeManagedBots: isManagedScopeRequested(c) },
    );
    return okJson(c, evt, 201);
  });

  // Cloud worker & session hard-stop (idempotent, safe when already idle/stopped)
  router.post('/:spaceId/sessions/:sessionId/stop', async (c) => {
    const auth = c.get('auth');
    const spaceId = c.req.param('spaceId');
    const sessionId = c.req.param('sessionId');
    assertWriteAccessToSpace(deps, auth.actorUserId, spaceId);

    const body = await parseOptionalStopBody(c);
    if (body.sessionId && body.sessionId !== sessionId) {
      throw new AppError({
        code: 'VALIDATION_ERROR',
        status: 400,
        message: 'Body sessionId does not match route sessionId',
      });
    }

    const idempotencyKey = c.req.header('idempotency-key')?.trim() || undefined;
    const cacheKey = idempotencyKey
      ? `session:${auth.actorUserId}:${spaceId}:${idempotencyKey}`
      : undefined;
    const requestHash = hashStopRequest({
      kind: 'session_stop',
      spaceId,
      sessionId,
      dispatchId: body.dispatchId ?? null,
      reason: body.reason ?? null,
    });

    if (cacheKey) {
      const cached = stopIdempotencyCache.get(cacheKey);
      if (cached) {
        if (cached.requestHash !== requestHash) {
          throw new AppError({
            code: 'IDEMPOTENCY_DIGEST_MISMATCH',
            status: 409,
            message: 'Idempotency-Key was already used with a different session stop payload',
          });
        }
        return okJson(c, { ...cached.data, idempotentReplay: true }, 200);
      }
    }

    const upstreamCancelled = await cancelUpstreamSessionBestEffort({
      runtimeService: deps.runtimeService,
      actorUserId: auth.actorUserId,
      spaceId,
      sessionId,
      dispatchId: body.dispatchId,
      reason: body.reason,
      config: deps.config,
      fetchImpl: deps.fetchImpl,
    });

    if (deps.db) {
      try {
        deps.db
          .update(spaceSessions)
          .set({ running: false, updatedAtMs: Date.now() })
          .where(and(eq(spaceSessions.id, sessionId), eq(spaceSessions.spaceId, spaceId)))
          .run();
      } catch {
        // Best-effort state sync; session may exist only in upstream runtime or already be stopped.
      }
    }

    deps.sessionService.emitMuxPayload(spaceId, {
      type: 'session/stopped',
      sessionId,
      ...(body.dispatchId ? { dispatchId: body.dispatchId } : {}),
      reason: body.reason ?? 'hard_stop',
    });

    const responseData: Record<string, unknown> = {
      ok: true,
      stopped: true,
      state: 'stopped',
      sessionId,
      spaceId,
      ...(body.dispatchId ? { dispatchId: body.dispatchId } : {}),
      upstreamCancelled,
      idempotentReplay: false,
    };

    if (cacheKey) {
      stopIdempotencyCache.set(cacheKey, { requestHash, data: responseData });
    }

    return okJson(c, responseData, 200);
  });

  // Multi-host workspace move location CAS (Space-scoped route)
  router.post('/:spaceId/workspaces/location-cas', async (c) => {
    if (!deps.workspaceLocationService) {
      throw new AppError({
        code: 'RUNTIME_UNAVAILABLE',
        status: 501,
        message: 'Workspace location CAS service is not enabled',
      });
    }
    const auth = c.get('auth');
    const spaceId = c.req.param('spaceId');
    const body = await parseJsonBody(c, WorkspaceLocationCasSchema);
    if (body.spaceId && body.spaceId !== spaceId) {
      throw new AppError({
        code: 'SPACE_MISMATCH',
        status: 403,
        message: 'Body spaceId does not match route spaceId',
      });
    }

    const idempotencyKey = c.req.header('idempotency-key')?.trim() || undefined;
    const outcome = deps.workspaceLocationService.commitLocationCas({
      actorUserId: auth.actorUserId,
      spaceId,
      workspaceRef: body.workspaceRef,
      workspaceKey: body.workspaceKey,
      targetWorkspaceRef: body.targetWorkspaceRef,
      moveId: body.moveId,
      requestId: body.requestId,
      sourceMachineRef: body.sourceMachineRef,
      targetMachineRef: body.targetMachineRef,
      expectedHostId: body.expectedHostId,
      targetHostId: body.targetHostId,
      expectedGeneration: body.expectedGeneration,
      nextGeneration: body.nextGeneration,
      authEpoch: body.authEpoch,
      tokenAuthEpoch: readTokenAuthEpoch(auth),
      manifestSha256: body.manifestSha256,
      idempotencyKey,
    });

    return formatLocationCasResponse(c, outcome);
  });

  const maybeAttachBotWhaleDomain = async <T extends object>(params: {
    actorUserId: string;
    spaceId: string;
    sessionId: string;
    upstreamBaseUrl: string;
    internalToken?: string;
    freezeOperationId?: string;
    exported: T;
  }): Promise<T & { whaleDomain?: Record<string, unknown> }> => {
    if (!deps.botPlacements) return params.exported;
    const aclState = deps.sessionService.getSessionAclState(params.spaceId, params.sessionId);
    let placement = aclState.botId
      ? deps.botPlacements.getAuthoritativePlacementInternal(params.spaceId, aclState.botId)
      : null;
    if (!placement) {
      const allPlacements = deps.botPlacements.listPlacements(params.actorUserId, params.spaceId);
      placement =
        allPlacements.find((p) => p.activeRawSessionId === params.sessionId) ?? null;
    }
    if (!placement) return params.exported;

    const botStateRes = await exportBotStateFromSandbox({
      upstreamBaseUrl: params.upstreamBaseUrl,
      spaceId: params.spaceId,
      actorUserId: params.actorUserId,
      internalToken: params.internalToken,
      botId: placement.botId,
      botHomeRel: `data/bots/${placement.folder}`,
      operationId: params.freezeOperationId,
      expectedLeaseEpoch: placement.leaseEpoch,
    });
    if (botStateRes.outcome !== 'exported') {
      return params.exported;
    }
    return {
      ...params.exported,
      whaleDomain: {
        schemaVersion: 1,
        botId: placement.botId,
        folder: placement.folder,
        name: placement.name,
        homeLogicalChatId: placement.homeLogicalChatId,
        sourceEpoch: placement.leaseEpoch,
        leaseEpoch: placement.leaseEpoch,
        botHomeRel: botStateRes.data.botHomeRel,
        botStateDigest: botStateRes.data.botStateDigest,
        files: botStateRes.data.files,
      },
    };
  };

  const exportForTransfer = (
    actorUserId: string, spaceId: string, sessionId: string,
    body: z.infer<typeof ExportActiveSessionSchema>, cold: boolean, expectedTenantId?: string,
  ) => {
    if (!deps.switchService || !body.switchOperationId || body.switchOperationId !== body.freezeOperationId ||
        body.upToSeq !== undefined || body.includeWorkspace !== true) {
      throw new AppError({ code: 'VALIDATION_ERROR', status: 400, message: 'A complete switch export is required' });
    }
    return deps.switchService.exportSource(actorUserId, spaceId, body.switchOperationId, sessionId, {
      cold, expectedTenantId: expectedTenantId?.trim() || undefined,
    });
  };

  // Portable Session Bundle v1 export / export-active / import / manage & CAS attachment blobs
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
    const spaceId = c.req.param('spaceId');
    const sessionId = c.req.param('sessionId');
    let body: z.infer<typeof ExportActiveSessionSchema> = {};
    if (c.req.method === 'POST') {
      const rawText = await c.req.text();
      if (rawText.trim()) {
        body = ExportActiveSessionSchema.parse(JSON.parse(rawText));
      }
    }

    if (body.switchOperationId) {
      const bundle = await exportForTransfer(auth.actorUserId, spaceId, sessionId, body, false,
        c.req.header('x-wisle-tenant-id'));
      return okJson(c, bundle);
    }

    // P0-1 fix: prefer exporting live turns + attachments directly from the running upstream sandbox
    // rather than blindly reading stale control-plane space_session_events rows.
    const runtimeStatus = deps.runtimeService.getRuntimeStatus(auth.actorUserId, spaceId);
    if (runtimeStatus.state === 'running' && runtimeStatus.upstreamBaseUrl) {
      const internalToken = deps.config
        ? deriveSandboxInternalToken(deps.config, spaceId)
        : undefined;
      const liveExported = await deps.bundleService.exportActiveSessionFromUpstream({
        actorUserId: auth.actorUserId,
        spaceId,
        sessionId,
        upstreamBaseUrl: runtimeStatus.upstreamBaseUrl,
        internalToken,
        options: body,
        requireUpstreamSupport: false,
      });
      if (liveExported) {
        deps.runtimeService.touchRuntime(spaceId);
        const enriched = await maybeAttachBotWhaleDomain({
          actorUserId: auth.actorUserId,
          spaceId,
          sessionId,
          upstreamBaseUrl: runtimeStatus.upstreamBaseUrl,
          internalToken,
          freezeOperationId: body.freezeOperationId,
          exported: liveExported,
        });
        return okJson(c, enriched);
      }
    }

    const exported = deps.bundleService.exportSession(
      auth.actorUserId,
      spaceId,
      sessionId,
      body,
    );
    return okJson(c, exported);
  };

  // Target session readiness probe (verifies session, optional stagedRead, and non-null modelSelection projection)
  router.get('/:spaceId/sessions/:sessionId/ready', (c) => {
    const auth = c.get('auth');
    const spaceId = c.req.param('spaceId');
    const sessionId = c.req.param('sessionId');
    const headerTenantId = c.req.header('x-wisle-tenant-id')?.trim() || undefined;
    const execCtx = deps.identityService?.resolveExecutionContext(auth.actorUserId, spaceId, {
      expectedTenantId: headerTenantId,
    });

    const stagedReadRequested =
      c.req.query('stagedRead') === 'true' || c.req.query('stagedRead') === '1';
    const operationId = c.req.query('operationId')?.trim() || undefined;

    if (!deps.db) {
      throw new AppError({
        code: 'RUNTIME_UNAVAILABLE',
        status: 501,
        message: 'Database handle unavailable for session readiness check',
      });
    }

    const sessionRow = deps.db
      .select()
      .from(spaceSessions)
      .where(and(eq(spaceSessions.id, sessionId), eq(spaceSessions.spaceId, spaceId)))
      .get();

    if (!sessionRow) {
      throw new AppError({
        code: 'SESSION_NOT_FOUND',
        status: 404,
        message: `Session ${sessionId} not found in space ${spaceId}`,
      });
    }

    const { db } = deps;
    const tail = db.select({ seq: spaceSessionEvents.seq }).from(spaceSessionEvents)
      .where(eq(spaceSessionEvents.sessionId, sessionId)).orderBy(desc(spaceSessionEvents.seq)).get();
    const appliedSeq = tail?.seq ?? -1;
    const operation = operationId ? db.select().from(executionSwitches).where(and(
      eq(executionSwitches.spaceId, spaceId), eq(executionSwitches.operationId, operationId),
    )).get() : undefined;
    const target = operation?.verifiedReceiptJson ? JSON.parse(operation.verifiedReceiptJson) : null;
    const operationMatches = !operationId || Boolean(operation &&
      operation.actorUserId === auth.actorUserId && operation.rootDigest === sessionRow.currentRootDigest &&
      target?.verified === true && target.rawSessionId === sessionId && target.operationId === operationId &&
      target.rootDigest === operation.rootDigest && target.eventCount === appliedSeq + 1 &&
      (stagedReadRequested
        ? operation.state === 'PREPARED' && target.staged === true && sessionRow.visibilityState === 'staging'
        : operation.state === 'COMMITTED' && operation.activationStatus === 'activated' &&
          sessionRow.leaseEpoch === operation.sourceEpoch + 1));
    const selections = db.select({ type: spaceSessionEvents.type, dataJson: spaceSessionEvents.dataJson })
      .from(spaceSessionEvents).where(and(eq(spaceSessionEvents.sessionId, sessionId),
        inArray(spaceSessionEvents.type, ['request/header', 'model/selection'])))
      .orderBy(asc(spaceSessionEvents.seq)).all();
    const { next: modelSelection } = projectModel(selections.map(({ type, dataJson }) => ({
      type, data: JSON.parse(dataJson) as unknown,
    })));

    const modelCatalogReady =
      Boolean(modelSelection) || (deps.config?.defaultModels?.length ?? 0) > 0;
    let botStateReady = true;
    if (sessionRow.botId) {
      const botPlacement = deps.db
        .select()
        .from(botPlacements)
        .where(and(eq(botPlacements.spaceId, spaceId), eq(botPlacements.botId, sessionRow.botId)))
        .get();
      if (botPlacement && botPlacement.hostState === 'switching' && !stagedReadRequested) {
        botStateReady = false;
      }
      const relevantSwitch = operationId
        ? operation
        : deps.db
            .select()
            .from(executionSwitches)
            .where(
              and(
                eq(executionSwitches.spaceId, spaceId),
                eq(executionSwitches.resourceKind, 'bot'),
                eq(executionSwitches.resourceId, sessionRow.botId),
                eq(executionSwitches.state, 'COMMITTED'),
              ),
            )
            .orderBy(desc(executionSwitches.serverEpoch), desc(executionSwitches.updatedAtMs))
            .get();
      if (
        relevantSwitch &&
        (relevantSwitch.botStateStatus === 'pending' ||
          relevantSwitch.activationStatus === 'pending') &&
        !stagedReadRequested
      ) {
        botStateReady = false;
      }
    }

    const isStaging = sessionRow.visibilityState === 'staging';
    const isRetired = sessionRow.visibilityState === 'retired';
    const stagedReadVerified = stagedReadRequested && operationMatches &&
      (isStaging || sessionRow.visibilityState === 'active');

    let ready = false;
    let state: 'ready' | 'waiting' | 'failed' = 'waiting';
    let reasonCode: string | null = null;

    if (isRetired) {
      ready = false;
      state = 'failed';
      reasonCode = 'SESSION_RETIRED';
    } else if (!operationMatches || deps.sessionService.isTransferFenced(spaceId, sessionId)) {
      reasonCode = operationMatches ? 'SESSION_FROZEN' : 'SWITCH_TARGET_MISMATCH';
    } else if (isStaging && !stagedReadRequested) {
      ready = false;
      state = 'waiting';
      reasonCode = 'SESSION_STAGING_ONLY';
    } else if (!modelSelection) {
      ready = false;
      state = 'waiting';
      reasonCode = 'MODEL_SELECTION_UNAVAILABLE';
    } else if (!botStateReady) {
      ready = false;
      state = 'waiting';
      reasonCode = 'BOT_STATE_PENDING';
    } else {
      ready = true;
      state = 'ready';
    }

    return okJson(c, {
      ready,
      state,
      spaceId,
      tenantId: execCtx?.tenantId ?? auth.tenantId ?? null,
      sessionId: sessionRow.id,
      visibilityState: sessionRow.visibilityState,
      stagedRead: stagedReadRequested,
      stagedReadVerified,
      appliedSeq,
      modelCatalogReady,
      modelSelection,
      botId: sessionRow.botId ?? null,
      botStateReady,
      leaseEpoch: sessionRow.leaseEpoch ?? 1,
      rootDigest: sessionRow.currentRootDigest ?? null,
      reasonCode,
    });
  });

  // 0-Credit Cold-Snapshot Escape Hatch (explicitly exempted from 402 INSUFFICIENT_CREDITS; DoS rate-limited only)
  router.post('/:spaceId/sessions/:sessionId/export-cold', async (c) => {
    if (!deps.bundleService) {
      throw new AppError({
        code: 'RUNTIME_UNAVAILABLE',
        status: 501,
        message: 'Portable session bundle service is not enabled',
      });
    }
    const auth = c.get('auth');
    const spaceId = c.req.param('spaceId');
    const sessionId = c.req.param('sessionId');
    const headerTenantId = c.req.header('x-wisle-tenant-id')?.trim() || undefined;
    const execCtx = deps.identityService?.resolveExecutionContext(auth.actorUserId, spaceId, {
      expectedTenantId: headerTenantId,
    });
    const rateLimitTenantKey = execCtx?.tenantId ?? auth.tenantId ?? auth.actorUserId;

    const maxRequests = deps.config?.coldExportMaxRequestsPerWindow ?? 10;
    const windowMs = deps.config?.coldExportWindowMs ?? 60_000;
    const nowMs = nowFn();
    const prevHits = coldExportHitsByTenant.get(rateLimitTenantKey) ?? [];
    const recentHits = prevHits.filter((ts) => nowMs - ts < windowMs);
    if (recentHits.length >= maxRequests) {
      throw new AppError({
        code: 'RATE_LIMITED',
        status: 429,
        retryable: true,
        message: `Cold-snapshot export rate limit exceeded (${maxRequests} requests per ${windowMs}ms)`,
        details: {
          limit: maxRequests,
          windowMs,
        },
      });
    }
    recentHits.push(nowMs);
    coldExportHitsByTenant.set(rateLimitTenantKey, recentHits);

    const rawText = await c.req.text();
    const body = rawText.trim() ? ExportActiveSessionSchema.parse(JSON.parse(rawText)) : {};
    if (body.switchOperationId) {
      const bundle = await exportForTransfer(auth.actorUserId, spaceId, sessionId, body, true, headerTenantId);
      return okJson(c, {
        bundle, tenantId: rateLimitTenantKey, coldSnapshot: true, wakeAvoided: true, billedMilliCredits: 0,
      });
    }

    const exported = deps.bundleService.exportColdSessionSnapshot(
      auth.actorUserId,
      spaceId,
      sessionId,
      { ...body, expectedTenantId: headerTenantId },
    );
    return okJson(c, exported, 200);
  });

  router.post('/:spaceId/sessions/:sessionId/export', exportSessionHandler);
  router.get('/:spaceId/sessions/:sessionId/export', exportSessionHandler);

  router.post('/:spaceId/sessions/:sessionId/export-active', async (c) => {
    if (!deps.bundleService) {
      throw new AppError({
        code: 'RUNTIME_UNAVAILABLE',
        status: 501,
        message: 'Portable session bundle service is not enabled',
      });
    }
    const auth = c.get('auth');
    const spaceId = c.req.param('spaceId');
    const sessionId = c.req.param('sessionId');
    const rawText = await c.req.text();
    const body = rawText.trim() ? ExportActiveSessionSchema.parse(JSON.parse(rawText)) : {};

    const runtimeStatus = deps.runtimeService.getRuntimeStatus(auth.actorUserId, spaceId);
    if (runtimeStatus.state !== 'running' || !runtimeStatus.upstreamBaseUrl) {
      throw new AppError({
        code: 'RUNTIME_UNAVAILABLE',
        status: 503,
        retryable: true,
        message: `Space ${spaceId} upstream runtime is not running for active session export`,
      });
    }

    const internalToken = deps.config
      ? deriveSandboxInternalToken(deps.config, spaceId)
      : undefined;
    const exported = await deps.bundleService.exportActiveSessionFromUpstream({
      actorUserId: auth.actorUserId,
      spaceId,
      sessionId,
      upstreamBaseUrl: runtimeStatus.upstreamBaseUrl,
      internalToken,
      options: body,
      requireUpstreamSupport: true,
    });
    deps.runtimeService.touchRuntime(spaceId);
    const enriched = await maybeAttachBotWhaleDomain({
      actorUserId: auth.actorUserId,
      spaceId,
      sessionId,
      upstreamBaseUrl: runtimeStatus.upstreamBaseUrl,
      internalToken,
      freezeOperationId: body.freezeOperationId,
      exported: exported!,
    });
    return okJson(c, enriched);
  });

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
    const spaceId = c.req.param('spaceId');
    const mustMaterialize = body.materialize === true;
    const allowAutoMaterialize = body.materialize !== false;

    let runtimeDescriptor:
      | Awaited<ReturnType<SpaceRuntimeService['ensureUpstreamForSpace']>>
      | null = null;
    if (mustMaterialize) {
      runtimeDescriptor = await deps.runtimeService.ensureUpstreamForSpace(
        auth.actorUserId,
        spaceId,
        { requireWrite: true },
      );
      if (runtimeDescriptor.state !== 'running' || !runtimeDescriptor.upstreamBaseUrl) {
        throw new AppError({
          code: 'RUNTIME_UNAVAILABLE',
          status: 503,
          retryable: true,
          message: `Space ${spaceId} runtime is not ready to materialize imported session`,
        });
      }
    } else if (allowAutoMaterialize) {
      const currentStatus = deps.runtimeService.getRuntimeStatus(auth.actorUserId, spaceId);
      if (currentStatus.state === 'running' && currentStatus.upstreamBaseUrl) {
        runtimeDescriptor = currentStatus;
      }
    }

    const targetMeta = resolveCloudExecutionTarget(runtimeDescriptor);
    const imported = deps.bundleService.importSession(auth.actorUserId, spaceId, body, {
      suppressMuxEmit: true,
      targetMeta,
    });

    let materialized = false;
    let materializedCwd: string | undefined;

    if (runtimeDescriptor?.upstreamBaseUrl) {
      try {
        const matPayload = deps.bundleService.loadSessionMaterializationPayload(
          auth.actorUserId,
          spaceId,
          imported.sessionId,
          body.cwd,
        );
        if (!matPayload) {
          throw new AppError({
            code: 'SESSION_MATERIALIZE_FAILED',
            status: 502,
            retryable: true,
            message: `Failed to load imported session ${imported.sessionId} for materialization`,
          });
        }
        const matResult = await materializeSessionIntoUpstream({
          upstreamBaseUrl: runtimeDescriptor.upstreamBaseUrl,
          spaceId,
          actorUserId: auth.actorUserId,
          executionOwnerId: imported.session.executionOwnerId,
          dshHomeDir: runtimeDescriptor.dshHomeDir,
          internalToken: deps.config
            ? deriveSandboxInternalToken(deps.config, spaceId)
            : undefined,
          payload: matPayload,
        });
        materialized = matResult.ok;
        materializedCwd = matResult.cwd;
        markSessionMaterializedOnUpstream(
          spaceId,
          runtimeDescriptor.upstreamBaseUrl,
          imported.sessionId,
        );
        deps.runtimeService.touchRuntime(spaceId);
      } catch (err) {
        deps.bundleService.rollbackImportedSession(spaceId, imported.sessionId, imported.bundleId);
        throw err;
      }
    }

    deps.bundleService.emitImportedSessionAdded(spaceId, imported.session);

    return okJson(
      c,
      {
        ...imported,
        materialized,
        ...(materializedCwd ? { cwd: materializedCwd } : {}),
        targetMode: targetMeta.targetMode,
        executionTarget: targetMeta.executionTarget,
        ...(targetMeta.targetDeviceId ? { targetDeviceId: targetMeta.targetDeviceId } : {}),
      },
      201,
    );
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
  router.post('/:spaceId/confirmations', async (c) => {
    const auth = c.get('auth');
    const body = await parseJsonBody(c, CreateConfirmationSchema);
    const created = deps.confirmationService.createConfirmationRequest(
      auth.actorUserId,
      c.req.param('spaceId'),
      body,
    );
    return okJson(c, created, 201);
  });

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

  router.post('/:spaceId/confirmations/:requestId/consume', async (c) => {
    const auth = c.get('auth');
    const body = await parseJsonBody(c, ConsumeConfirmationSchema);
    const res = deps.confirmationService.consumeConfirmation(
      auth.actorUserId,
      c.req.param('spaceId'),
      c.req.param('requestId'),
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

  router.post('/:spaceId/standing-grants/:grantId/verify', async (c) => {
    const auth = c.get('auth');
    const body = await parseJsonBody(c, VerifyStandingGrantSchema);
    const res = deps.confirmationService.verifyStandingGrant(
      auth.actorUserId,
      c.req.param('spaceId'),
      c.req.param('grantId'),
      body,
    );
    return okJson(c, res);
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
  if (!cleaned || cleaned.length % 4 !== 0 || !isStrictBase64(cleaned)) {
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

export function createWorkspaceLocationRoutes(deps: {
  workspaceLocationService: WorkspaceLocationService;
  requireAuth: MiddlewareHandler<AppEnv>;
}): Hono<AppEnv> {
  const router = new Hono<AppEnv>();
  router.use('*', deps.requireAuth);

  router.post('/location-cas', async (c) => {
    const auth = c.get('auth');
    const body = await parseJsonBody(c, WorkspaceLocationCasSchema);
    const spaceId =
      body.spaceId?.trim() || c.req.header('x-wisle-space-id')?.trim() || auth.activeSpaceId;
    if (!spaceId) {
      throw new AppError({
        code: 'VALIDATION_ERROR',
        status: 400,
        message: 'spaceId is required for workspace location CAS',
      });
    }

    const idempotencyKey = c.req.header('idempotency-key')?.trim() || undefined;
    const outcome = deps.workspaceLocationService.commitLocationCas({
      actorUserId: auth.actorUserId,
      spaceId,
      workspaceRef: body.workspaceRef,
      workspaceKey: body.workspaceKey,
      targetWorkspaceRef: body.targetWorkspaceRef,
      moveId: body.moveId,
      requestId: body.requestId,
      sourceMachineRef: body.sourceMachineRef,
      targetMachineRef: body.targetMachineRef,
      expectedHostId: body.expectedHostId,
      targetHostId: body.targetHostId,
      expectedGeneration: body.expectedGeneration,
      nextGeneration: body.nextGeneration,
      authEpoch: body.authEpoch,
      tokenAuthEpoch: readTokenAuthEpoch(auth),
      manifestSha256: body.manifestSha256,
      idempotencyKey,
    });

    return formatLocationCasResponse(c, outcome);
  });

  return router;
}

export interface WorkerStopRoutesDeps {
  runtimeService: SpaceRuntimeService;
  sessionService?: SpaceSessionService;
  identityService?: IdentityService;
  db?: SqliteDb;
  config?: WisleCloudConfig;
  fetchImpl?: typeof fetch;
  requireAuth: MiddlewareHandler<AppEnv>;
}

export function createWorkerStopRoutes(deps: WorkerStopRoutesDeps): Hono<AppEnv> {
  const router = new Hono<AppEnv>();
  const stopIdempotencyCache = new StopIdempotencyCache();
  router.use('*', deps.requireAuth);

  router.post('/:dispatchId/stop', async (c) => {
    const auth = c.get('auth');
    const dispatchId = c.req.param('dispatchId').trim();
    if (!dispatchId) {
      throw new AppError({
        code: 'VALIDATION_ERROR',
        status: 400,
        message: 'dispatchId is required',
      });
    }

    const body = await parseOptionalStopBody(c);
    if (body.dispatchId && body.dispatchId !== dispatchId) {
      throw new AppError({
        code: 'VALIDATION_ERROR',
        status: 400,
        message: 'Body dispatchId does not match route dispatchId',
      });
    }

    const requestedSpaceId =
      body.spaceId?.trim() || c.req.header('x-wisle-space-id')?.trim() || undefined;
    let resolvedSpaceId: string | undefined;
    let resolvedSessionId: string | undefined = body.sessionId ?? undefined;

    if (deps.db) {
      const receiptRows = deps.db
        .select()
        .from(botWorkerReceipts)
        .where(eq(botWorkerReceipts.dispatchId, dispatchId))
        .all();

      if (receiptRows.length > 0) {
        const candidates = requestedSpaceId
          ? receiptRows.filter((row) => row.spaceId === requestedSpaceId)
          : receiptRows;
        let authorizedRow: (typeof receiptRows)[number] | undefined;
        let lastAuthError: unknown;
        for (const row of candidates) {
          try {
            assertWriteAccessToSpace(deps, auth.actorUserId, row.spaceId);
            authorizedRow = row;
            break;
          } catch (err) {
            lastAuthError = err;
          }
        }
        if (!authorizedRow) {
          if (lastAuthError instanceof AppError) {
            throw lastAuthError;
          }
          throw new AppError({
            code: 'RBAC_SPACE_ACCESS_DENIED',
            status: 403,
            message: `Actor ${auth.actorUserId} cannot stop dispatch ${dispatchId}`,
          });
        }
        resolvedSpaceId = authorizedRow.spaceId;
        if (!resolvedSessionId) {
          const placement = deps.db
            .select({ activeRawSessionId: botPlacements.activeRawSessionId })
            .from(botPlacements)
            .where(
              and(
                eq(botPlacements.spaceId, authorizedRow.spaceId),
                eq(botPlacements.botId, authorizedRow.botId),
              ),
            )
            .get();
          if (placement?.activeRawSessionId) {
            resolvedSessionId = placement.activeRawSessionId;
          }
        }
      }
    }

    if (!resolvedSpaceId) {
      const machineSpace =
        typeof body.machineRef === 'string' && body.machineRef.startsWith('cloud:')
          ? body.machineRef.slice('cloud:'.length).trim()
          : undefined;
      resolvedSpaceId = requestedSpaceId || auth.activeSpaceId || machineSpace;
      if (!resolvedSpaceId) {
        throw new AppError({
          code: 'VALIDATION_ERROR',
          status: 400,
          message: 'Unable to resolve target spaceId for worker stop',
        });
      }
      assertWriteAccessToSpace(deps, auth.actorUserId, resolvedSpaceId);
    }

    const idempotencyKey = c.req.header('idempotency-key')?.trim() || undefined;
    const cacheKey = idempotencyKey
      ? `worker:${auth.actorUserId}:${resolvedSpaceId}:${idempotencyKey}`
      : undefined;
    const requestHash = hashStopRequest({
      kind: 'worker_stop',
      dispatchId,
      spaceId: resolvedSpaceId,
      sessionId: resolvedSessionId ?? null,
      reason: body.reason ?? null,
    });

    if (cacheKey) {
      const cached = stopIdempotencyCache.get(cacheKey);
      if (cached) {
        if (cached.requestHash !== requestHash) {
          throw new AppError({
            code: 'IDEMPOTENCY_DIGEST_MISMATCH',
            status: 409,
            message: 'Idempotency-Key was already used with a different worker stop payload',
          });
        }
        return okJson(c, { ...cached.data, idempotentReplay: true }, 200);
      }
    }

    const upstreamCancelled = await cancelUpstreamSessionBestEffort({
      runtimeService: deps.runtimeService,
      actorUserId: auth.actorUserId,
      spaceId: resolvedSpaceId,
      sessionId: resolvedSessionId,
      dispatchId,
      reason: body.reason,
      config: deps.config,
      fetchImpl: deps.fetchImpl,
    });

    if (deps.db && resolvedSessionId) {
      try {
        deps.db
          .update(spaceSessions)
          .set({ running: false, updatedAtMs: Date.now() })
          .where(
            and(
              eq(spaceSessions.id, resolvedSessionId),
              eq(spaceSessions.spaceId, resolvedSpaceId),
            ),
          )
          .run();
      } catch {
        // Best-effort state sync; session may exist only in upstream runtime or already be stopped.
      }
    }

    deps.sessionService?.emitMuxPayload(resolvedSpaceId, {
      type: 'worker/stopped',
      dispatchId,
      ...(resolvedSessionId ? { sessionId: resolvedSessionId } : {}),
      reason: body.reason ?? 'hard_stop',
    });

    const responseData: Record<string, unknown> = {
      ok: true,
      stopped: true,
      state: 'stopped',
      dispatchId,
      ...(resolvedSessionId ? { sessionId: resolvedSessionId } : {}),
      spaceId: resolvedSpaceId,
      upstreamCancelled,
      idempotentReplay: false,
    };

    if (cacheKey) {
      stopIdempotencyCache.set(cacheKey, { requestHash, data: responseData });
    }

    return okJson(c, responseData, 200);
  });

  return router;
}
