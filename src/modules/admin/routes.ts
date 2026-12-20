import { Hono, type Context, type MiddlewareHandler } from 'hono';
import { z } from 'zod';
import type { WisleCloudConfig } from '../../config.js';
import { AppError } from '../../shared/errors.js';
import { getRequestId, okJson, parseJsonBody, type AppEnv } from '../../shared/http.js';
import type { BillingService } from '../billing/service.js';
import type { SubscriptionService } from '../billing/subscription-service.js';
import type { DevicesService } from '../devices/service.js';
import type { SpaceRuntimeService } from '../runtime/sandbox-driver.js';
import type { AdminAuditService } from './audit.js';
import type { AdminQueryService } from './queries.js';
import type { SiteConfigService } from './site-config.js';
import type { AdminActor } from './types.js';

const CreateCodesSchema = z.object({
  planId: z.enum(['pro', 'max']),
  durationDays: z.number().int().min(1).max(3650).optional(),
  count: z.number().int().min(1).max(100).optional(),
  maxRedemptions: z.number().int().min(1).max(100_000).optional(),
  expiresInDays: z.number().int().min(1).max(3650).optional(),
  note: z.string().max(240).optional(),
});

const AdminGrantSchema = z
  .object({
    userId: z.string().min(1).optional(),
    usernameOrEmail: z.string().min(1).optional(),
    planId: z.enum(['free', 'pro', 'max']),
    durationDays: z.number().int().min(1).max(3650).optional(),
    resetUsage: z.boolean().optional(),
    note: z.string().max(240).optional(),
  })
  .refine((v) => Boolean(v.userId?.trim() || v.usernameOrEmail?.trim()), {
    message: 'Either userId or usernameOrEmail is required',
  });

const AdminWalletTopupSchema = z.object({
  amountCents: z.number().int().positive(),
  idempotencyKey: z.string().min(1).max(128).optional(),
  currency: z.string().min(3).max(10).optional(),
  description: z.string().max(240).optional(),
  spaceId: z.string().min(1).optional(),
});

const AdminWalletUsageSchema = z.object({
  spaceId: z.string().min(1).optional(),
  sessionId: z.string().min(1).optional(),
  kind: z.enum(['llm_tokens', 'sandbox_time', 'mixed', 'custom']).optional(),
  provider: z.string().min(1).max(120).optional(),
  model: z.string().min(1).max(160).optional(),
  inputTokens: z.number().int().min(0).optional(),
  outputTokens: z.number().int().min(0).optional(),
  sandboxSeconds: z.number().int().min(0).optional(),
  costCents: z.number().int().min(0).optional(),
  idempotencyKey: z.string().min(1).max(128).optional(),
  description: z.string().max(240).optional(),
});

const AdminWalletQuotaSchema = z.object({
  spaceId: z.string().min(1).optional(),
  quotaLimitCents: z.number().int().min(0).nullable().optional(),
  status: z.enum(['active', 'suspended', 'exhausted']).optional(),
  resetPeriodUsage: z.boolean().optional(),
  reason: z.string().max(240).optional(),
});

const OptionalReasonSchema = z.object({
  reason: z.string().trim().max(240).optional(),
});

const UpdateSiteConfigSchema = z.object({
  config: z.unknown(),
  expectedVersion: z.number().int().min(0).optional(),
});

async function executeAuditedExternalOperation<T extends object>(input: {
  c: Context<AppEnv>;
  audit: AdminAuditService;
  actor: AdminActor;
  operationType: 'sandbox.evict' | 'wal.replay';
  targetType: 'space' | 'wal';
  targetId: string;
  requestedSummary: string;
  reason?: string;
  requestedPayload?: Record<string, unknown>;
  execute: () => Promise<T>;
  formatSuccess: (res: T) => { summary: string; payload: Record<string, unknown> };
  failedSummary: string;
}): Promise<T & { operationId: string; auditFinalized: boolean }> {
  const requestId = getRequestId(input.c);
  const operationId = input.audit.beginExternalOperation({
    actor: input.actor,
    operationType: input.operationType,
    targetType: input.targetType,
    targetId: input.targetId,
    summary: input.requestedSummary,
    reason: input.reason,
    payload: input.requestedPayload,
    requestId,
  });

  let result!: T;
  let execErr: unknown = undefined;
  let hasExecError = false;
  try {
    result = await input.execute();
  } catch (err) {
    execErr = err;
    hasExecError = true;
  }

  if (hasExecError) {
    try {
      input.audit.completeExternalOperation({
        operationId,
        actor: input.actor,
        operationType: input.operationType,
        targetType: input.targetType,
        targetId: input.targetId,
        status: 'failed',
        summary: input.failedSummary,
        payload: input.requestedPayload,
        errorCode: execErr instanceof AppError ? execErr.code : 'INTERNAL_ERROR',
        errorMessage: execErr instanceof Error ? execErr.message : String(execErr),
        requestId,
      });
    } catch {
      // Preserve primary execution error
    }
    throw execErr;
  }

  const formatted = input.formatSuccess(result);
  const rec = input.audit.completeExternalOperation({
    operationId,
    actor: input.actor,
    operationType: input.operationType,
    targetType: input.targetType,
    targetId: input.targetId,
    status: 'succeeded',
    summary: formatted.summary,
    payload: formatted.payload,
    requestId,
  });

  return {
    ...result,
    operationId,
    auditFinalized: rec.finalized,
  };
}

function parseOptionalIntQuery(raw: string | undefined, name: string): number | undefined {
  if (raw === undefined || raw.trim() === '') return undefined;
  const trimmed = raw.trim();
  if (!/^\d+$/.test(trimmed)) {
    throw new AppError({
      code: 'VALIDATION_ERROR',
      status: 400,
      message: `${name} must be a non-negative integer`,
    });
  }
  return Number(trimmed);
}

function parseOptionalBoolQuery(raw: string | undefined): boolean | undefined {
  if (raw === undefined || raw.trim() === '') return undefined;
  const normalized = raw.trim().toLowerCase();
  if (normalized === 'true' || normalized === '1') return true;
  if (normalized === 'false' || normalized === '0') return false;
  throw new AppError({
    code: 'VALIDATION_ERROR',
    status: 400,
    message: 'Invalid boolean query parameter',
  });
}

async function parseOptionalJsonObject<T>(
  c: Parameters<typeof parseJsonBody>[0],
  parser: { parse: (input: unknown) => T },
): Promise<T> {
  const rawText = await c.req.text();
  if (!rawText.trim()) {
    return parser.parse({});
  }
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
  return parser.parse(parsed);
}

function requireAdminActor(c: { get: (key: 'adminActor') => AdminActor | undefined }): AdminActor {
  const actor = c.get('adminActor');
  if (!actor) {
    throw new AppError({
      code: 'AUTH_FORBIDDEN',
      status: 403,
      message: 'Administrator access required',
    });
  }
  return actor;
}

function resolveRequiredIdempotencyKey(
  bodyKey: string | undefined,
  headerKey: string | undefined,
): string {
  const key = bodyKey?.trim() || headerKey?.trim() || '';
  if (!key) {
    throw new AppError({
      code: 'VALIDATION_ERROR',
      status: 400,
      message: 'idempotencyKey is required (provide body.idempotencyKey or Idempotency-Key header)',
    });
  }
  return key;
}

export function createPublicSiteRoutes(siteConfig: SiteConfigService): Hono<AppEnv> {
  const router = new Hono<AppEnv>();

  router.get('/config', (c) => {
    c.header('Cache-Control', 'no-store');
    return okJson(c, siteConfig.getPublicConfig());
  });

  return router;
}

export function createAdminRoutes(deps: {
  config: WisleCloudConfig;
  requireAdmin: MiddlewareHandler<AppEnv>;
  queries: AdminQueryService;
  audit: AdminAuditService;
  siteConfig: SiteConfigService;
  billing: BillingService;
  subscription: SubscriptionService;
  devices: DevicesService;
  runtime: SpaceRuntimeService;
  onSubscriptionUpdated?: (event: { userId: string; updatedAtMs: number }) => void;
}): Hono<AppEnv> {
  const router = new Hono<AppEnv>();
  router.use('*', deps.requireAdmin);

  const assertBillingEnabled = () => {
    if (!deps.config.billingEnabled) {
      throw new AppError({
        code: 'BILLING_DISABLED',
        status: 404,
        message: 'Billing and paid subscriptions are disabled on this server',
      });
    }
  };

  router.get('/session', (c) => {
    const actor = requireAdminActor(c);
    return okJson(c, {
      actor,
      serverId: deps.config.serverId,
      serverMode: deps.config.serverMode,
      billingEnabled: deps.config.billingEnabled,
      cloudSandboxEnabled: deps.config.cloudSandboxEnabled,
      subscriptionEnforce: deps.config.subscriptionEnforce,
    });
  });

  router.get('/me', (c) => {
    const actor = requireAdminActor(c);
    return okJson(c, {
      actor,
      displayName: actor.kind === 'admin_user' ? actor.displayName : actor.label,
      avatarUrl: actor.kind === 'admin_user' ? actor.avatarUrl : null,
      serverId: deps.config.serverId,
      serverMode: deps.config.serverMode,
      billingEnabled: deps.config.billingEnabled,
      cloudSandboxEnabled: deps.config.cloudSandboxEnabled,
      subscriptionEnforce: deps.config.subscriptionEnforce,
    });
  });

  router.get('/overview', (c) => {
    return okJson(c, deps.queries.getOverview());
  });

  router.get('/audit-logs', (c) => {
    const limit = parseOptionalIntQuery(c.req.query('limit'), 'limit');
    const offset = parseOptionalIntQuery(c.req.query('offset'), 'offset');
    const result = deps.audit.listLogs({
      action: c.req.query('action')?.trim() || undefined,
      actorLabel: c.req.query('actorLabel')?.trim() || undefined,
      targetType: c.req.query('targetType')?.trim() || undefined,
      targetId: c.req.query('targetId')?.trim() || undefined,
      limit,
      offset,
    });
    return okJson(c, result);
  });

  router.get('/codes', (c) => {
    assertBillingEnabled();
    const planRaw = c.req.query('planId')?.trim();
    const planId = planRaw ? z.enum(['pro', 'max']).parse(planRaw) : undefined;
    const statusRaw = c.req.query('status')?.trim();
    const status = statusRaw
      ? z.enum(['active', 'disabled', 'expired', 'exhausted']).parse(statusRaw)
      : undefined;
    const includeDisabled = parseOptionalBoolQuery(c.req.query('includeDisabled'));
    const limit = parseOptionalIntQuery(c.req.query('limit'), 'limit');
    const offset = parseOptionalIntQuery(c.req.query('offset'), 'offset');
    const q = c.req.query('q')?.trim() || undefined;
    return okJson(
      c,
      deps.subscription.listRedemptionCodes({
        planId,
        includeDisabled,
        status,
        q,
        limit,
        offset,
      }),
    );
  });

  router.post('/codes', async (c) => {
    assertBillingEnabled();
    const actor = requireAdminActor(c);
    const body = await parseJsonBody(c, CreateCodesSchema);
    const result = deps.subscription.generateRedemptionCodes(body, (tx, items) => {
      deps.audit.recordInTx(tx, {
        actor,
        action: 'redemption_codes.create',
        targetType: 'redemption_code',
        targetId: items[0]?.id ?? null,
        summary: `Generated ${items.length} ${body.planId} code(s)`,
        payload: {
          planId: body.planId,
          count: items.length,
          durationDays: body.durationDays ?? 30,
          maxRedemptions: body.maxRedemptions ?? 1,
          expiresInDays: body.expiresInDays ?? null,
          note: body.note ?? null,
          codeIds: items.map((item) => item.id),
          codeHints: items.map((item) => item.codeHint),
        },
        requestId: getRequestId(c),
      });
    });
    return okJson(c, result, 201);
  });

  router.post('/codes/:codeHash/disable', (c) => {
    assertBillingEnabled();
    const actor = requireAdminActor(c);
    const codeHash = c.req.param('codeHash');
    const result = deps.subscription.disableRedemptionCode(codeHash, (tx, item) => {
      deps.audit.recordInTx(tx, {
        actor,
        action: 'redemption_codes.disable',
        targetType: 'redemption_code',
        targetId: item.id,
        summary: `Disabled redemption code ${item.codeHint}`,
        payload: {
          codeId: item.id,
          codeHash: item.codeHash,
          codeHint: item.codeHint,
          planId: item.planId,
        },
        requestId: getRequestId(c),
      });
    });
    return okJson(c, result);
  });

  router.post('/grants', async (c) => {
    assertBillingEnabled();
    const actor = requireAdminActor(c);
    const body = await parseJsonBody(c, AdminGrantSchema);
    const result = await deps.subscription.adminGrantSubscription(body, actor, (tx, subscription) => {
      deps.audit.recordInTx(tx, {
        actor,
        action: 'subscription.grant',
        targetType: 'subscription',
        targetId: subscription.ownerUserId,
        summary: `Granted ${subscription.planId} to ${subscription.ownerUserId}`,
        payload: {
          ownerUserId: subscription.ownerUserId,
          planId: subscription.planId,
          durationDays: body.durationDays ?? null,
          resetUsage: body.resetUsage ?? true,
          note: body.note ?? null,
        },
        requestId: getRequestId(c),
      });
    });
    try {
      deps.onSubscriptionUpdated?.({
        userId: result.subscription.ownerUserId,
        updatedAtMs: Date.now(),
      });
    } catch {
      // Ignore broadcast error during admin grant
    }
    return okJson(c, result);
  });

  router.get('/users', (c) => {
    const planRaw = c.req.query('planId')?.trim();
    const planId = planRaw ? z.enum(['free', 'pro', 'max']).parse(planRaw) : undefined;
    const walletStatusRaw = c.req.query('walletStatus')?.trim();
    const walletStatus = walletStatusRaw
      ? z.enum(['active', 'suspended', 'exhausted']).parse(walletStatusRaw)
      : undefined;
    const limit = parseOptionalIntQuery(c.req.query('limit'), 'limit');
    const offset = parseOptionalIntQuery(c.req.query('offset'), 'offset');
    const q = c.req.query('q')?.trim() || undefined;
    return okJson(
      c,
      deps.queries.listUsers({
        q,
        planId,
        walletStatus,
        limit,
        offset,
      }),
    );
  });

  router.get('/users/:userId', async (c) => {
    const userId = c.req.param('userId');
    const detail = await deps.queries.getUserDetail(userId);
    return okJson(c, detail);
  });

  router.post('/users/:userId/wallet/topup', async (c) => {
    assertBillingEnabled();
    const actor = requireAdminActor(c);
    const userId = c.req.param('userId');
    const body = await parseJsonBody(c, AdminWalletTopupSchema);
    const idempotencyKey = resolveRequiredIdempotencyKey(
      body.idempotencyKey,
      c.req.header('idempotency-key'),
    );
    const result = deps.billing.adminTopup(
      {
        ownerUserId: userId,
        spaceId: body.spaceId,
        amountCents: body.amountCents,
        idempotencyKey,
        currency: body.currency,
        description: body.description,
      },
      actor,
      (tx, committed) => {
        deps.audit.recordInTx(tx, {
          actor,
          action: 'wallet.topup',
          targetType: 'billing_account',
          targetId: userId,
          summary: `Topped up ${body.amountCents} cents for ${userId}`,
          payload: {
            ownerUserId: userId,
            amountCents: body.amountCents,
            currency: committed.currency,
            balanceAfterCents: committed.balanceCents,
            idempotencyKey,
            replayed: committed.replayed,
          },
          requestId: getRequestId(c),
        });
      },
    );
    return okJson(c, result);
  });

  router.post('/users/:userId/wallet/usage', async (c) => {
    assertBillingEnabled();
    const actor = requireAdminActor(c);
    const userId = c.req.param('userId');
    const body = await parseJsonBody(c, AdminWalletUsageSchema);
    const idempotencyKey = resolveRequiredIdempotencyKey(
      body.idempotencyKey,
      c.req.header('idempotency-key'),
    );
    const result = deps.billing.adminRecordUsage(
      {
        ownerUserId: userId,
        spaceId: body.spaceId,
        sessionId: body.sessionId,
        kind: body.kind,
        provider: body.provider,
        model: body.model,
        inputTokens: body.inputTokens,
        outputTokens: body.outputTokens,
        sandboxSeconds: body.sandboxSeconds,
        costCents: body.costCents,
        idempotencyKey,
        description: body.description,
      },
      actor,
      (tx, committed) => {
        deps.audit.recordInTx(tx, {
          actor,
          action: 'wallet.usage',
          targetType: 'billing_account',
          targetId: userId,
          summary: `Recorded ${committed.usageRecord.costCents} cents usage for ${userId}`,
          payload: {
            ownerUserId: userId,
            costCents: committed.usageRecord.costCents,
            balanceAfterCents: committed.balanceCents,
            idempotencyKey,
            replayed: committed.replayed,
          },
          requestId: getRequestId(c),
        });
      },
    );
    return okJson(c, result);
  });

  router.post('/users/:userId/wallet/quota', async (c) => {
    assertBillingEnabled();
    const actor = requireAdminActor(c);
    const userId = c.req.param('userId');
    const body = await parseJsonBody(c, AdminWalletQuotaSchema);
    const account = deps.billing.adminUpdateQuota(
      {
        ownerUserId: userId,
        spaceId: body.spaceId,
        quotaLimitCents: body.quotaLimitCents,
        status: body.status,
        resetPeriodUsage: body.resetPeriodUsage,
        reason: body.reason,
      },
      actor,
      (tx, updatedAccount) => {
        deps.audit.recordInTx(tx, {
          actor,
          action: 'wallet.quota',
          targetType: 'billing_account',
          targetId: userId,
          summary: `Updated wallet status=${updatedAccount.status} quota=${updatedAccount.quotaLimitCents ?? 'unlimited'} for ${userId}`,
          payload: {
            ownerUserId: userId,
            quotaLimitCents: updatedAccount.quotaLimitCents,
            status: updatedAccount.status,
            resetPeriodUsage: Boolean(body.resetPeriodUsage),
            reason: body.reason ?? null,
          },
          requestId: getRequestId(c),
        });
      },
    );
    return okJson(c, { account });
  });

  router.get('/ledger', (c) => {
    assertBillingEnabled();
    const kindRaw = c.req.query('kind')?.trim();
    const kind = kindRaw ? z.enum(['topup', 'usage', 'adjustment', 'refund']).parse(kindRaw) : undefined;
    const actorTypeRaw = c.req.query('actorType')?.trim();
    const actorType = actorTypeRaw
      ? z.enum(['user', 'admin_token', 'admin_user', 'system']).parse(actorTypeRaw)
      : undefined;
    const limit = parseOptionalIntQuery(c.req.query('limit'), 'limit');
    const offset = parseOptionalIntQuery(c.req.query('offset'), 'offset');
    return okJson(
      c,
      deps.queries.listBillingLedger({
        ownerUserId: c.req.query('ownerUserId')?.trim() || undefined,
        spaceId: c.req.query('spaceId')?.trim() || undefined,
        kind,
        actorType,
        q: c.req.query('q')?.trim() || undefined,
        limit,
        offset,
      }),
    );
  });

  router.get('/usage', (c) => {
    assertBillingEnabled();
    const kindRaw = c.req.query('kind')?.trim();
    const kind = kindRaw
      ? z.enum(['llm_tokens', 'sandbox_time', 'mixed', 'custom']).parse(kindRaw)
      : undefined;
    const actorTypeRaw = c.req.query('actorType')?.trim();
    const actorType = actorTypeRaw
      ? z.enum(['user', 'admin_token', 'admin_user', 'system']).parse(actorTypeRaw)
      : undefined;
    const limit = parseOptionalIntQuery(c.req.query('limit'), 'limit');
    const offset = parseOptionalIntQuery(c.req.query('offset'), 'offset');
    return okJson(
      c,
      deps.queries.listUsageRecords({
        ownerUserId: c.req.query('ownerUserId')?.trim() || undefined,
        spaceId: c.req.query('spaceId')?.trim() || undefined,
        kind,
        actorType,
        q: c.req.query('q')?.trim() || undefined,
        limit,
        offset,
      }),
    );
  });

  router.get('/sandboxes', async (c) => {
    const stateRaw = c.req.query('state')?.trim();
    const state = stateRaw
      ? z.enum(['stopped', 'starting', 'running', 'sleeping', 'error']).parse(stateRaw)
      : undefined;
    const modeRaw = c.req.query('mode')?.trim();
    const mode = modeRaw
      ? z.enum(['self_hosted_process', 'cloud_sandbox']).parse(modeRaw)
      : undefined;
    const includeOrphans = parseOptionalBoolQuery(c.req.query('includeOrphans')) ?? false;
    const q = c.req.query('q')?.trim() || undefined;
    return okJson(
      c,
      await deps.queries.listSandboxes({
        state,
        mode,
        q,
        includeOrphans,
      }),
    );
  });

  router.post('/sandboxes/:spaceId/evict', async (c) => {
    const actor = requireAdminActor(c);
    const spaceId = c.req.param('spaceId');
    const body = await parseOptionalJsonObject(c, OptionalReasonSchema);
    const reason = body.reason || 'Stopped by administrator';
    const outcome = await executeAuditedExternalOperation({
      c,
      audit: deps.audit,
      actor,
      operationType: 'sandbox.evict',
      targetType: 'space',
      targetId: spaceId,
      requestedSummary: `Requested sandbox eviction for ${spaceId}`,
      reason,
      requestedPayload: { spaceId, reason },
      execute: () => deps.runtime.adminEvictRuntime(spaceId, reason),
      formatSuccess: (res) => ({
        summary: `Force-stopped sandbox for ${spaceId}`,
        payload: {
          spaceId,
          stopped: res.stopped,
          evictedStreams: res.evictedStreams,
          previousState: res.previousState,
          nextState: res.descriptor?.state ?? 'stopped',
          reason,
        },
      }),
      failedSummary: `Sandbox eviction failed for ${spaceId}`,
    });
    return okJson(c, outcome);
  });

  router.get('/devices', (c) => {
    const statusRaw = c.req.query('status')?.trim();
    const status = statusRaw
      ? z.enum(['online_idle', 'busy', 'paired_offline', 'revoked']).parse(statusRaw)
      : undefined;
    const limit = parseOptionalIntQuery(c.req.query('limit'), 'limit');
    const offset = parseOptionalIntQuery(c.req.query('offset'), 'offset');
    return okJson(
      c,
      deps.queries.listDevices({
        q: c.req.query('q')?.trim() || undefined,
        status,
        platform: c.req.query('platform')?.trim() || undefined,
        spaceId: c.req.query('spaceId')?.trim() || undefined,
        ownerUserId: c.req.query('ownerUserId')?.trim() || undefined,
        limit,
        offset,
      }),
    );
  });

  router.post('/devices/:deviceId/revoke', async (c) => {
    const actor = requireAdminActor(c);
    const deviceId = c.req.param('deviceId');
    const body = await parseOptionalJsonObject(c, OptionalReasonSchema);
    const reason = body.reason || 'Revoked by administrator';
    const result = deps.devices.adminRevokeDevice(deviceId, reason, (tx, committed) => {
      deps.audit.recordInTx(tx, {
        actor,
        action: 'device.revoke',
        targetType: 'device',
        targetId: deviceId,
        summary: `Revoked device ${deviceId}`,
        payload: {
          deviceId,
          spaceId: committed.device.spaceId,
          ownerUserId: committed.device.ownerUserId,
          closedActiveTunnel: committed.closedActiveTunnel,
          reason,
        },
        requestId: getRequestId(c),
      });
    });
    return okJson(c, result);
  });

  router.get('/wal', (c) => {
    assertBillingEnabled();
    return okJson(c, deps.queries.inspectWal());
  });

  router.post('/wal/replay', async (c) => {
    assertBillingEnabled();
    const actor = requireAdminActor(c);
    const outcome = await executeAuditedExternalOperation({
      c,
      audit: deps.audit,
      actor,
      operationType: 'wal.replay',
      targetType: 'wal',
      targetId: 'pending_sandbox_settlements',
      requestedSummary: 'Requested WAL replay',
      execute: () => deps.runtime.adminReplayWal(),
      formatSuccess: (res) => ({
        summary: `Replayed WAL: settled=${res.settledCount}, remaining=${res.remainingCount}`,
        payload: {
          beforeCount: res.beforeCount,
          settledCount: res.settledCount,
          remainingCount: res.remainingCount,
          remainingInMemoryCount: res.remainingInMemoryCount,
          coalesced: res.coalesced,
        },
      }),
      failedSummary: 'WAL replay failed',
    });
    return okJson(c, outcome);
  });

  router.get('/site-config', (c) => {
    return okJson(c, deps.siteConfig.getAdminConfig());
  });

  router.put('/site-config', async (c) => {
    const actor = requireAdminActor(c);
    const body = await parseJsonBody(c, UpdateSiteConfigSchema);
    const updated = deps.siteConfig.updateConfig(
      {
        actor,
        config: body.config,
        expectedVersion: body.expectedVersion,
      },
      (tx, committed) => {
        deps.audit.recordInTx(tx, {
          actor,
          action: 'site_config.update',
          targetType: 'site_config',
          targetId: 'official_site',
          summary: `Updated site config to v${committed.version}`,
          payload: {
            version: committed.version,
            announcementEnabled: committed.config.announcement.enabled,
            announcementLevel: committed.config.announcement.level,
            windowsVersion: committed.config.downloads.windows.version,
            macosVersion: committed.config.downloads.macos.version,
            androidVersion: committed.config.downloads.android.version,
          },
          requestId: getRequestId(c),
        });
      },
    );
    return okJson(c, updated);
  });

  router.get('/site-config/revisions', (c) => {
    const limit = parseOptionalIntQuery(c.req.query('limit'), 'limit');
    return okJson(c, { items: deps.siteConfig.listRevisions(limit) });
  });

  return router;
}
