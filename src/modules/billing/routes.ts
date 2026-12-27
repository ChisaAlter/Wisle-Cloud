import { Hono, type MiddlewareHandler } from 'hono';
import { z } from 'zod';
import type { WisleCloudConfig } from '../../config.js';
import { AppError } from '../../shared/errors.js';
import { getRequestId, okJson, parseJsonBody, type AppEnv } from '../../shared/http.js';
import {
  createRateLimitError,
  RATE_LIMIT_RULES,
  type FixedWindowRateLimiter,
} from '../../shared/rate-limit.js';
import { createRequireAdminMiddleware } from '../admin/auth.js';
import type { AdminAuditTx } from '../admin/audit.js';
import type {
  AdminActor,
  AdminAuditAction,
  AdminAuditTargetType,
} from '../admin/types.js';
import type { AuthService } from '../auth/service.js';
import type { IdentityService } from '../identity/service.js';
import { listMachineSpecs, listPublicPlans } from './plans.js';
import type { BillingLedgerKind, BillingService } from './service.js';
import type { SubscriptionService } from './subscription-service.js';

const TopupSchema = z.object({
  ownerUserId: z.string().min(1).optional(),
  amountCents: z.number().int().positive(),
  idempotencyKey: z.string().min(1).max(128),
  currency: z.string().min(3).max(10).optional(),
  description: z.string().max(240).optional(),
  spaceId: z.string().min(1).optional(),
  metadata: z.record(z.string(), z.unknown()).optional(),
});

const UsageSchema = z.object({
  ownerUserId: z.string().min(1).optional(),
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

const QuotaSchema = z.object({
  ownerUserId: z.string().min(1).optional(),
  spaceId: z.string().min(1).optional(),
  quotaLimitCents: z.number().int().min(0).nullable().optional(),
  status: z.enum(['active', 'suspended', 'exhausted']).optional(),
  resetPeriodUsage: z.boolean().optional(),
});

const RedeemSchema = z.object({
  code: z.string().min(1).max(128),
  spaceId: z.string().min(1).optional(),
});

const AdminCreateCodesSchema = z.object({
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

function parseOptionalIntQuery(raw: string | undefined, name: string): number | undefined {
  if (raw === undefined) return undefined;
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

export interface BillingRoutesAdminAuditInput {
  actor: AdminActor;
  action: AdminAuditAction | string;
  targetType: AdminAuditTargetType | string;
  targetId?: string | null;
  summary?: string;
  payload?: Record<string, unknown>;
  requestId?: string | null;
}

export function createBillingRoutes(
  billingService: BillingService,
  requireAuth: MiddlewareHandler<AppEnv>,
  options: {
    subscriptionService?: SubscriptionService;
    config?: WisleCloudConfig;
    authService?: AuthService;
    identityService?: IdentityService;
    requireAdmin?: MiddlewareHandler<AppEnv>;
    rateLimiter?: FixedWindowRateLimiter;
    onAdminAudit?: (entry: BillingRoutesAdminAuditInput) => void;
    onAdminAuditInTx?: (tx: AdminAuditTx, entry: BillingRoutesAdminAuditInput) => void;
    onSubscriptionUpdated?: (event: { userId: string; updatedAtMs: number }) => void;
  } = {},
): Hono<AppEnv> {
  const router = new Hono<AppEnv>();
  const requireAdmin =
    options.requireAdmin ??
    createRequireAdminMiddleware({
      config: options.config,
      authService: options.authService,
      identityService: options.identityService,
      rateLimiter: options.rateLimiter,
    });
  const subService = options.subscriptionService;
  const billingEnabled = options.config ? options.config.billingEnabled : false;
  const enforceSubscriptions = options.config?.subscriptionEnforce ?? false;
  const requireAdminWalletMutation =
    enforceSubscriptions || options.config?.serverMode === 'official';
  const requireWalletMutationAuth = requireAdminWalletMutation ? requireAdmin : requireAuth;

  router.use('*', async (_c, next) => {
    if (!billingEnabled) {
      throw new AppError({
        code: 'BILLING_DISABLED',
        status: 404,
        message: 'Billing and paid subscriptions are disabled on this server',
      });
    }
    await next();
  });

  // Public subscription catalog (no auth required)
  router.get('/plans', (c) => {
    if (subService) {
      return okJson(c, subService.getPublicCatalog());
    }
    return okJson(c, {
      plans: listPublicPlans(),
      machineSizes: listMachineSpecs(),
      enforcementEnabled: options.config?.subscriptionEnforce ?? false,
      paidBillingEnabled: options.config?.paidBillingEnabled ?? false,
    });
  });

  // User-authenticated billing & subscription endpoints
  router.get('/account', requireAuth, (c) => {
    const auth = c.get('auth');
    const spaceId = c.req.query('spaceId')?.trim() || undefined;
    const account = billingService.getAccount(auth.actorUserId, spaceId);
    return okJson(c, account);
  });

  router.get('/subscription', requireAuth, (c) => {
    if (!subService) {
      throw new AppError({
        code: 'RUNTIME_UNAVAILABLE',
        status: 501,
        message: 'Subscription service is not enabled',
      });
    }
    const auth = c.get('auth');
    const spaceId = c.req.query('spaceId')?.trim() || undefined;
    const subscription = subService.getSubscription(auth.actorUserId, spaceId);
    return okJson(c, subscription);
  });

  router.post('/redeem', requireAuth, async (c) => {
    if (options.config && !options.config.paidBillingEnabled) {
      throw new AppError({
        code: 'PAID_BILLING_DISABLED',
        status: 403,
        message: 'Paid plans and redemption codes are disabled during beta testing',
      });
    }
    if (!subService) {
      throw new AppError({
        code: 'RUNTIME_UNAVAILABLE',
        status: 501,
        message: 'Subscription service is not enabled',
      });
    }
    const auth = c.get('auth');
    const body = await parseJsonBody(c, RedeemSchema);
    const consumed = options.rateLimiter?.consume({
      key: `redeem:user:${auth.actorUserId}`,
      limit: RATE_LIMIT_RULES.redeemUser.limit,
      windowMs: RATE_LIMIT_RULES.redeemUser.windowMs,
      scope: 'redeem',
    });
    if (consumed && !consumed.allowed) {
      throw createRateLimitError(consumed.retryAfterSec, consumed.scope);
    }

    let result: Awaited<ReturnType<SubscriptionService['redeemCode']>>;
    try {
      result = await subService.redeemCode(auth.actorUserId, body);
      if (consumed?.allowed) {
        options.rateLimiter?.refundAll(consumed.reservations);
      }
    } catch (err) {
      if (consumed?.allowed && !(err instanceof AppError && err.status < 500)) {
        options.rateLimiter?.refundAll(consumed.reservations);
      }
      throw err;
    }

    try {
      options.onSubscriptionUpdated?.({
        userId: result.subscription.ownerUserId,
        updatedAtMs: Date.now(),
      });
    } catch {
      // Never fail redemption if push broadcast fails
    }
    return okJson(c, result);
  });

  router.get('/ledger', requireAuth, (c) => {
    const auth = c.get('auth');
    const spaceId = c.req.query('spaceId')?.trim() || undefined;
    const limit = parseOptionalIntQuery(c.req.query('limit'), 'limit');
    const offset = parseOptionalIntQuery(c.req.query('offset'), 'offset');
    const kindRaw = c.req.query('kind')?.trim();
    const kind = kindRaw
      ? (z.enum(['topup', 'usage', 'adjustment', 'refund']).parse(kindRaw) as BillingLedgerKind)
      : undefined;

    const result = billingService.listLedger(auth.actorUserId, {
      spaceId,
      kind,
      limit,
      offset,
    });
    return okJson(c, result);
  });

  router.post('/topup', requireWalletMutationAuth, async (c) => {
    const body = await parseJsonBody(c, TopupSchema);
    if (requireAdminWalletMutation) {
      const actor = c.get('adminActor');
      const result = billingService.adminTopup(
        body,
        actor,
        actor && options.onAdminAuditInTx
          ? (tx, committed) => {
              options.onAdminAuditInTx!(tx, {
                actor,
                action: 'wallet.topup',
                targetType: 'billing_account',
                targetId: committed.ownerUserId,
                summary: `Topped up ${body.amountCents} cents for ${committed.ownerUserId}`,
                payload: {
                  ownerUserId: committed.ownerUserId,
                  amountCents: body.amountCents,
                  currency: committed.currency,
                  balanceAfterCents: committed.balanceCents,
                  idempotencyKey: body.idempotencyKey,
                  replayed: committed.replayed,
                },
                requestId: getRequestId(c),
              });
            }
          : undefined,
      );
      if (actor && !options.onAdminAuditInTx && !result.replayed) {
        options.onAdminAudit?.({
          actor,
          action: 'wallet.topup',
          targetType: 'billing_account',
          targetId: result.ownerUserId,
          summary: `Topped up ${body.amountCents} cents for ${result.ownerUserId}`,
          payload: {
            ownerUserId: result.ownerUserId,
            amountCents: body.amountCents,
            currency: result.currency,
            balanceAfterCents: result.balanceCents,
            idempotencyKey: body.idempotencyKey,
            replayed: result.replayed,
          },
          requestId: getRequestId(c),
        });
      }
      return okJson(c, result);
    }
    const result = billingService.topup(c.get('auth').actorUserId, body);
    return okJson(c, result);
  });

  router.post('/usage', requireWalletMutationAuth, async (c) => {
    const body = await parseJsonBody(c, UsageSchema);
    if (requireAdminWalletMutation) {
      const actor = c.get('adminActor');
      const result = billingService.adminRecordUsage(
        body,
        actor,
        actor && options.onAdminAuditInTx
          ? (tx, committed) => {
              options.onAdminAuditInTx!(tx, {
                actor,
                action: 'wallet.usage',
                targetType: 'billing_account',
                targetId: committed.ownerUserId,
                summary: `Recorded ${committed.usageRecord.costCents} cents usage for ${committed.ownerUserId}`,
                payload: {
                  ownerUserId: committed.ownerUserId,
                  costCents: committed.usageRecord.costCents,
                  balanceAfterCents: committed.balanceCents,
                  idempotencyKey: body.idempotencyKey ?? null,
                  replayed: committed.replayed,
                },
                requestId: getRequestId(c),
              });
            }
          : undefined,
      );
      if (actor && !options.onAdminAuditInTx && !result.replayed) {
        options.onAdminAudit?.({
          actor,
          action: 'wallet.usage',
          targetType: 'billing_account',
          targetId: result.ownerUserId,
          summary: `Recorded ${result.usageRecord.costCents} cents usage for ${result.ownerUserId}`,
          payload: {
            ownerUserId: result.ownerUserId,
            costCents: result.usageRecord.costCents,
            balanceAfterCents: result.balanceCents,
            idempotencyKey: body.idempotencyKey ?? null,
            replayed: result.replayed,
          },
          requestId: getRequestId(c),
        });
      }
      return okJson(c, result);
    }
    const result = billingService.recordUsage(c.get('auth').actorUserId, body);
    return okJson(c, result);
  });

  router.post('/quota', requireWalletMutationAuth, async (c) => {
    const body = await parseJsonBody(c, QuotaSchema);
    if (requireAdminWalletMutation) {
      const actor = c.get('adminActor');
      const result = billingService.adminUpdateQuota(
        body,
        actor,
        actor && options.onAdminAuditInTx
          ? (tx, account) => {
              options.onAdminAuditInTx!(tx, {
                actor,
                action: 'wallet.quota',
                targetType: 'billing_account',
                targetId: account.ownerUserId,
                summary: `Updated wallet status=${account.status} quota=${account.quotaLimitCents ?? 'unlimited'} for ${account.ownerUserId}`,
                payload: {
                  ownerUserId: account.ownerUserId,
                  quotaLimitCents: account.quotaLimitCents,
                  status: account.status,
                  resetPeriodUsage: Boolean(body.resetPeriodUsage),
                },
                requestId: getRequestId(c),
              });
            }
          : undefined,
      );
      if (actor && !options.onAdminAuditInTx) {
        options.onAdminAudit?.({
          actor,
          action: 'wallet.quota',
          targetType: 'billing_account',
          targetId: result.ownerUserId,
          summary: `Updated wallet status=${result.status} quota=${result.quotaLimitCents ?? 'unlimited'} for ${result.ownerUserId}`,
          payload: {
            ownerUserId: result.ownerUserId,
            quotaLimitCents: result.quotaLimitCents,
            status: result.status,
            resetPeriodUsage: Boolean(body.resetPeriodUsage),
          },
          requestId: getRequestId(c),
        });
      }
      return okJson(c, result);
    }
    const result = billingService.updateQuota(c.get('auth').actorUserId, body);
    return okJson(c, result);
  });

  // Admin endpoints (dual-track AdminActor: X-Wisle-Admin-Token / Bearer token / trusted allowlisted JWT, fail-closed 403)
  router.post('/admin/codes', requireAdmin, async (c) => {
    if (!subService) {
      throw new AppError({
        code: 'RUNTIME_UNAVAILABLE',
        status: 501,
        message: 'Subscription service is not enabled',
      });
    }
    const body = await parseJsonBody(c, AdminCreateCodesSchema);
    const actor = c.get('adminActor');
    const result = subService.generateRedemptionCodes(
      body,
      actor && options.onAdminAuditInTx
        ? (tx, items) => {
            options.onAdminAuditInTx!(tx, {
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
          }
        : undefined,
    );
    if (actor && !options.onAdminAuditInTx) {
      options.onAdminAudit?.({
        actor,
        action: 'redemption_codes.create',
        targetType: 'redemption_code',
        targetId: result.items[0]?.id ?? null,
        summary: `Generated ${result.items.length} ${body.planId} code(s)`,
        payload: {
          planId: body.planId,
          count: result.items.length,
          durationDays: body.durationDays ?? 30,
          maxRedemptions: body.maxRedemptions ?? 1,
          expiresInDays: body.expiresInDays ?? null,
          note: body.note ?? null,
          codeIds: result.items.map((item) => item.id),
          codeHints: result.items.map((item) => item.codeHint),
        },
        requestId: getRequestId(c),
      });
    }
    return okJson(c, result, 201);
  });

  router.get('/admin/codes', requireAdmin, (c) => {
    if (!subService) {
      throw new AppError({
        code: 'RUNTIME_UNAVAILABLE',
        status: 501,
        message: 'Subscription service is not enabled',
      });
    }
    const planRaw = c.req.query('planId')?.trim();
    const planId = planRaw ? z.enum(['pro', 'max']).parse(planRaw) : undefined;
    const statusRaw = c.req.query('status')?.trim();
    const status = statusRaw
      ? z.enum(['active', 'disabled', 'expired', 'exhausted']).parse(statusRaw)
      : undefined;
    const includeDisabledRaw = c.req.query('includeDisabled')?.trim().toLowerCase();
    const includeDisabled =
      includeDisabledRaw === undefined
        ? true
        : includeDisabledRaw === 'true' || includeDisabledRaw === '1';
    const q = c.req.query('q')?.trim() || undefined;
    const limit = parseOptionalIntQuery(c.req.query('limit'), 'limit');
    const offset = parseOptionalIntQuery(c.req.query('offset'), 'offset');

    const result = subService.listRedemptionCodes({
      planId,
      includeDisabled,
      status,
      q,
      limit,
      offset,
    });
    return okJson(c, result);
  });

  router.post('/admin/codes/:codeHash/disable', requireAdmin, (c) => {
    if (!subService) {
      throw new AppError({
        code: 'RUNTIME_UNAVAILABLE',
        status: 501,
        message: 'Subscription service is not enabled',
      });
    }
    const actor = c.get('adminActor');
    const result = subService.disableRedemptionCode(
      c.req.param('codeHash'),
      actor && options.onAdminAuditInTx
        ? (tx, item) => {
            options.onAdminAuditInTx!(tx, {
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
          }
        : undefined,
    );
    if (actor && !options.onAdminAuditInTx) {
      options.onAdminAudit?.({
        actor,
        action: 'redemption_codes.disable',
        targetType: 'redemption_code',
        targetId: result.item.id,
        summary: `Disabled redemption code ${result.item.codeHint}`,
        payload: {
          codeId: result.item.id,
          codeHash: result.item.codeHash,
          codeHint: result.item.codeHint,
          planId: result.item.planId,
        },
        requestId: getRequestId(c),
      });
    }
    return okJson(c, result);
  });

  router.post('/admin/grants', requireAdmin, async (c) => {
    if (!subService) {
      throw new AppError({
        code: 'RUNTIME_UNAVAILABLE',
        status: 501,
        message: 'Subscription service is not enabled',
      });
    }
    const body = await parseJsonBody(c, AdminGrantSchema);
    const actor = c.get('adminActor');
    const result = await subService.adminGrantSubscription(
      body,
      actor,
      actor && options.onAdminAuditInTx
        ? (tx, subscription) => {
            options.onAdminAuditInTx!(tx, {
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
          }
        : undefined,
    );
    if (actor && !options.onAdminAuditInTx) {
      options.onAdminAudit?.({
        actor,
        action: 'subscription.grant',
        targetType: 'subscription',
        targetId: result.subscription.ownerUserId,
        summary: `Granted ${result.subscription.planId} to ${result.subscription.ownerUserId}`,
        payload: {
          ownerUserId: result.subscription.ownerUserId,
          planId: result.subscription.planId,
          durationDays: body.durationDays ?? null,
          resetUsage: body.resetUsage ?? true,
          note: body.note ?? null,
        },
        requestId: getRequestId(c),
      });
    }
    try {
      options.onSubscriptionUpdated?.({
        userId: result.subscription.ownerUserId,
        updatedAtMs: Date.now(),
      });
    } catch {
      // Never fail admin grant if push broadcast fails
    }
    return okJson(c, result);
  });

  return router;
}
