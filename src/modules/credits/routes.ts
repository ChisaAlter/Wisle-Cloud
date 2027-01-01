import { Hono, type MiddlewareHandler } from 'hono';
import { z } from 'zod';
import { AppError } from '../../shared/errors.js';
import { okJson, parseJsonBody, type AppEnv } from '../../shared/http.js';
import {
  parseExactCreditsToMilliCredits,
  type CreditEntryKind,
  type CreditsService,
} from './service.js';

const CreateHoldSchema = z
  .object({
    amountMilliCredits: z.number().int().positive().optional(),
    amountCredits: z.union([z.number().int().positive(), z.string().min(1)]).optional(),
    spaceId: z.string().min(1).max(128).optional(),
    operationId: z.string().min(1).max(128).optional(),
    reason: z.string().max(256).optional(),
    ttlMs: z.number().int().min(1_000).max(86_400_000).optional(),
    idempotencyKey: z.string().min(1).max(128).optional(),
  })
  .refine(
    (v) => v.amountMilliCredits !== undefined || v.amountCredits !== undefined,
    { message: 'Either amountMilliCredits or amountCredits is required' },
  );

const SettleHoldSchema = z
  .object({
    actualMilliCredits: z.number().int().min(0).optional(),
    actualCredits: z.union([z.number().int().min(0), z.string().min(1)]).optional(),
    reason: z.string().max(256).optional(),
    idempotencyKey: z.string().min(1).max(128).optional(),
  })
  .refine(
    (v) => v.actualMilliCredits !== undefined || v.actualCredits !== undefined,
    { message: 'Either actualMilliCredits or actualCredits is required' },
  );

const RefundHoldSchema = z.object({
  reason: z.string().max(256).optional(),
  idempotencyKey: z.string().min(1).max(128).optional(),
});

const RedeemCreditsSchema = z.object({
  code: z.string().min(1).max(128),
  spaceId: z.string().min(1).max(128).optional(),
  idempotencyKey: z.string().min(1).max(128).optional(),
});

function parseOptionalInt(raw: string | undefined, label: string): number | undefined {
  if (raw === undefined) return undefined;
  const trimmed = raw.trim();
  if (!/^\d+$/.test(trimmed) || !Number.isSafeInteger(Number(trimmed))) {
    throw new AppError({
      code: 'VALIDATION_ERROR',
      status: 400,
      message: `${label} must be a non-negative integer`,
    });
  }
  return Number(trimmed);
}

export function createCreditsRoutes(deps: {
  creditsService: CreditsService;
  requireAuth: MiddlewareHandler<AppEnv>;
}): Hono<AppEnv> {
  const router = new Hono<AppEnv>();
  router.use('*', deps.requireAuth);

  router.get('/balance', (c) => {
    const auth = c.get('auth');
    const spaceId = c.req.query('spaceId')?.trim() || undefined;
    const expectedTenantId = c.req.header('x-wisle-tenant-id')?.trim() || undefined;
    const balance = deps.creditsService.getBalance(auth.actorUserId, {
      spaceId,
      expectedTenantId,
    });
    return okJson(c, balance);
  });

  router.get('/ledger', (c) => {
    const auth = c.get('auth');
    const spaceId = c.req.query('spaceId')?.trim() || undefined;
    const expectedTenantId = c.req.header('x-wisle-tenant-id')?.trim() || undefined;
    const limit = parseOptionalInt(c.req.query('limit'), 'limit');
    const offset = parseOptionalInt(c.req.query('offset'), 'offset');
    const kindRaw = c.req.query('entryKind')?.trim() || c.req.query('kind')?.trim();
    const entryKind = kindRaw
      ? (z
          .enum([
            'cycle_grant',
            'prepaid_topup',
            'redeem',
            'hold',
            'settle',
            'refund',
            'overrun',
            'expire',
            'adjustment',
          ])
          .parse(kindRaw) as CreditEntryKind)
      : undefined;

    const ledger = deps.creditsService.listLedger(auth.actorUserId, {
      spaceId,
      expectedTenantId,
      limit,
      offset,
      cursor: c.req.query('cursor'),
      entryKind,
    });
    return okJson(c, ledger);
  });

  router.post('/holds', async (c) => {
    const auth = c.get('auth');
    const body = await parseJsonBody(c, CreateHoldSchema);
    const idempotencyKey =
      c.req.header('idempotency-key')?.trim() || body.idempotencyKey || undefined;
    const expectedTenantId = c.req.header('x-wisle-tenant-id')?.trim() || undefined;
    const amountMilliCredits =
      body.amountMilliCredits !== undefined
        ? body.amountMilliCredits
        : parseExactCreditsToMilliCredits(body.amountCredits!, 'amountCredits');

    const result = deps.creditsService.createHold(auth.actorUserId, {
      amountMilliCredits,
      spaceId: body.spaceId,
      operationId: body.operationId,
      reason: body.reason,
      ttlMs: body.ttlMs,
      idempotencyKey,
      expectedTenantId,
    });
    return okJson(c, result, result.replayed ? 200 : 201);
  });

  router.get('/holds/:holdId', (c) => {
    const hold = deps.creditsService.readHold(
      c.get('auth').actorUserId, c.req.param('holdId'), c.req.header('x-wisle-tenant-id')?.trim() || undefined,
    );
    return okJson(c, { hold });
  });

  router.post('/holds/:holdId/settle', async (c) => {
    const auth = c.get('auth');
    const body = await parseJsonBody(c, SettleHoldSchema);
    const idempotencyKey =
      c.req.header('idempotency-key')?.trim() || body.idempotencyKey || undefined;
    const expectedTenantId = c.req.header('x-wisle-tenant-id')?.trim() || undefined;
    const actualMilliCredits =
      body.actualMilliCredits !== undefined
        ? body.actualMilliCredits
        : parseExactCreditsToMilliCredits(body.actualCredits!, 'actualCredits');

    const result = deps.creditsService.settleHold(auth.actorUserId, c.req.param('holdId'), {
      actualMilliCredits,
      reason: body.reason,
      idempotencyKey,
      expectedTenantId,
    });
    return okJson(c, result, 200);
  });

  router.post('/holds/:holdId/refund', async (c) => {
    const auth = c.get('auth');
    const rawText = await c.req.text();
    const body = rawText.trim() ? RefundHoldSchema.parse(JSON.parse(rawText)) : {};
    const idempotencyKey =
      c.req.header('idempotency-key')?.trim() || body.idempotencyKey || undefined;
    const expectedTenantId = c.req.header('x-wisle-tenant-id')?.trim() || undefined;

    const result = deps.creditsService.refundHold(auth.actorUserId, c.req.param('holdId'), {
      reason: body.reason,
      idempotencyKey,
      expectedTenantId,
    });
    return okJson(c, result, 200);
  });

  router.post('/redeem', async (c) => {
    const auth = c.get('auth');
    const body = await parseJsonBody(c, RedeemCreditsSchema);
    const idempotencyKey =
      c.req.header('idempotency-key')?.trim() || body.idempotencyKey || undefined;
    const expectedTenantId = c.req.header('x-wisle-tenant-id')?.trim() || undefined;

    const result = deps.creditsService.redeemCode(auth.actorUserId, {
      code: body.code,
      spaceId: body.spaceId,
      idempotencyKey,
      expectedTenantId,
    });
    return okJson(c, result, 200);
  });

  return router;
}
