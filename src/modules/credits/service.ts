import { createHash } from 'node:crypto';
import { and, desc, eq, inArray, isNull, lt, lte, or, sql } from 'drizzle-orm';
import type { WisleCloudConfig } from '../../config.js';
import type { SqliteDb } from '../../db/index.js';
import {
  creditAccounts,
  creditHolds,
  creditIdempotencyKeys,
  creditJournalEntries,
  creditPostings,
  creditRedemptionCodes,
} from '../../db/schema.js';
import { AppError } from '../../shared/errors.js';
import type { SubscriptionService } from '../billing/subscription-service.js';
import { IdentityService, newId } from '../identity/service.js';

export const MILLI_CREDITS_PER_CREDIT = 1_000;
const PLATFORM_TENANT_ID = 'platform';

export type CreditAccountKind =
  | 'cycle_grant'
  | 'prepaid_wallet'
  | 'escrow_hold'
  | 'overrun_receivable'
  | 'grant_issuance'
  | 'payment_clearing'
  | 'revenue_settled'
  | 'expired_forfeit'
  | 'adjustment';

export type CreditEntryKind =
  | 'cycle_grant'
  | 'prepaid_topup'
  | 'redeem'
  | 'hold'
  | 'settle'
  | 'refund'
  | 'overrun'
  | 'expire'
  | 'adjustment';

export type CreditHoldStatus = 'HELD' | 'SETTLED' | 'REFUNDED' | 'EXPIRED';

export interface HoldSourceAllocation {
  accountId: string;
  accountKind: 'cycle_grant' | 'prepaid_wallet';
  cycleId: string | null;
  cycleResetAtMs: number | null;
  amountMilliCredits: number;
}

export interface CreditRateCard {
  unit: 'milliCredits';
  milliCreditsPerCredit: number;
  computePerMinuteMilliCredits: Record<string, number>;
  modelProxyDefaultPer1kTokensMilliCredits: number;
  byokModelMilliCredits: number;
  localComputeMilliCredits: number;
  coldSnapshotExportMilliCredits: number;
}

export interface CreditBalanceView {
  tenantId: string;
  spaceId: string | null;
  planId: string;
  cycleId: string;
  cycleResetAtMs: number;
  availableMilliCredits: number;
  availableCredits: number;
  heldMilliCredits: number;
  heldCredits: number;
  cycleGrantedMilliCredits: number;
  cycleUsedMilliCredits: number;
  cycleRemainingMilliCredits: number;
  cycleGranted: number;
  cycleUsed: number;
  prepaidMilliCredits: number;
  prepaidCredits: number;
  overrunMilliCredits: number;
  overrunCredits: number;
  unmeteredFallbackAllowed: boolean;
  rateCard: CreditRateCard;
}

export interface CreditHoldView {
  holdId: string;
  tenantId: string;
  actorUserId: string;
  spaceId: string | null;
  operationId: string | null;
  cycleId: string;
  cycleResetAtMs: number;
  amountMilliCredits: number;
  amountCredits: number;
  settledMilliCredits: number;
  refundedMilliCredits: number;
  overrunMilliCredits: number;
  holdSources: HoldSourceAllocation[];
  status: CreditHoldStatus;
  version: number;
  refundReceiptId: string | null;
  reason: string | null;
  expiresAtMs: number;
  createdAtMs: number;
  updatedAtMs: number;
  finalizedAtMs: number | null;
}

export interface CreditLedgerEntryView {
  availableDeltaMilliCredits: number;
  entryId: string;
  tenantId: string;
  spaceId: string | null;
  entryKind: CreditEntryKind;
  holdId: string | null;
  idempotencyKey: string | null;
  description: string;
  metadata: Record<string, unknown>;
  createdAtMs: number;
  postings: Array<{
    postingId: string;
    accountKind: string;
    accountId: string;
    tenantId: string;
    amountSigned: number;
    balanceAfter: number;
  }>;
}

const SPENDABLE_ACCOUNT_KINDS = new Set<CreditAccountKind>([
  'cycle_grant',
  'prepaid_wallet',
  'escrow_hold',
]);

export const DEFAULT_CREDIT_RATE_CARD: CreditRateCard = Object.freeze({
  unit: 'milliCredits',
  milliCreditsPerCredit: MILLI_CREDITS_PER_CREDIT,
  computePerMinuteMilliCredits: {
    s_1c2g: 1_000,
    s_2c2g: 2_000,
    s_2c4g: 3_000,
    s_4c8g: 6_000,
  },
  modelProxyDefaultPer1kTokensMilliCredits: 500,
  byokModelMilliCredits: 0,
  localComputeMilliCredits: 0,
  coldSnapshotExportMilliCredits: 0,
});

function assertSafeInteger(value: number, label: string): number {
  if (typeof value !== 'number' || !Number.isSafeInteger(value)) {
    throw new AppError({
      code: 'VALIDATION_ERROR',
      status: 400,
      message: `${label} must be an exact safe integer (milliCredits; floating-point arithmetic is forbidden)`,
    });
  }
  return value;
}

function assertPositiveMilliCredits(value: number, label: string): number {
  const n = assertSafeInteger(value, label);
  if (n <= 0) {
    throw new AppError({
      code: 'VALIDATION_ERROR',
      status: 400,
      message: `${label} must be a positive integer in milliCredits`,
    });
  }
  return n;
}

function assertNonNegativeMilliCredits(value: number, label: string): number {
  const n = assertSafeInteger(value, label);
  if (n < 0) {
    throw new AppError({
      code: 'VALIDATION_ERROR',
      status: 400,
      message: `${label} must be a non-negative integer in milliCredits`,
    });
  }
  return n;
}

/**
 * Convert milliCredits integer to credits presentation number without using float math in ledger ops.
 */
export function milliCreditsToCreditsDisplay(milliCredits: number): number {
  return milliCredits / MILLI_CREDITS_PER_CREDIT;
}

/**
 * Parse an exact decimal string or integer credits value into exact integer milliCredits
 * purely via string manipulation (zero floating-point multiplication).
 */
export function parseExactCreditsToMilliCredits(raw: string | number, label: string): number {
  if (typeof raw === 'number') {
    if (!Number.isSafeInteger(raw)) {
      throw new AppError({
        code: 'VALIDATION_ERROR',
        status: 400,
        message: `${label} numeric credits must be an integer; use amountMilliCredits or a decimal string for fractional credits`,
      });
    }
    const result = raw * MILLI_CREDITS_PER_CREDIT;
    return assertSafeInteger(result, label);
  }
  const trimmed = raw.trim();
  const match = /^(\d+)(?:\.(\d{1,3}))?$/.exec(trimmed);
  if (!match) {
    throw new AppError({
      code: 'VALIDATION_ERROR',
      status: 400,
      message: `${label} must be a non-negative decimal with at most 3 fractional digits`,
    });
  }
  const whole = Number(match[1]);
  const fracPadded = (match[2] ?? '').padEnd(3, '0');
  const frac = Number(fracPadded);
  const total = whole * MILLI_CREDITS_PER_CREDIT + frac;
  return assertSafeInteger(total, label);
}

function canonicalHash(payload: unknown): string {
  const stringify = (val: unknown): string => {
    if (val === null || typeof val !== 'object') return JSON.stringify(val);
    if (Array.isArray(val)) return `[${val.map(stringify).join(',')}]`;
    const entries = Object.entries(val as Record<string, unknown>)
      .filter(([, v]) => v !== undefined)
      .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
    return `{${entries.map(([k, v]) => `${JSON.stringify(k)}:${stringify(v)}`).join(',')}}`;
  };
  return createHash('sha256').update(stringify(payload), 'utf8').digest('hex');
}

function hashRedemptionCode(code: string): string {
  return createHash('sha256').update(code.trim().toUpperCase(), 'utf8').digest('hex');
}

export function cycleGrantAccountId(tenantId: string, cycleId: string): string {
  return `cycle_grant:${tenantId}:${cycleId}`;
}

export function prepaidWalletAccountId(tenantId: string): string {
  return `prepaid_wallet:${tenantId}`;
}

export function escrowHoldAccountId(tenantId: string): string {
  return `escrow_hold:${tenantId}`;
}

export function overrunReceivableAccountId(tenantId: string): string {
  return `overrun_receivable:${tenantId}`;
}

export const PLATFORM_ACCOUNTS = Object.freeze({
  grantIssuance: 'grant_issuance:platform',
  paymentClearing: 'payment_clearing:platform',
  revenueSettled: 'revenue_settled:platform',
  expiredForfeit: 'expired_forfeit:platform',
  adjustment: 'adjustment:platform',
});

type CreditsTx = Parameters<Parameters<SqliteDb['transaction']>[0]>[0];

export class CreditsService {
  private readonly now: () => number;

  constructor(
    private readonly config: Pick<
      WisleCloudConfig,
      | 'creditsDefaultCycleGrantMilliCredits'
      | 'creditsCycleDurationMs'
      | 'creditsHoldTtlMs'
      | 'creditsCycleRefundGraceMs'
    >,
    private readonly db: SqliteDb,
    private readonly identity: IdentityService,
    private readonly subscriptionService?: SubscriptionService,
    options: { now?: () => number } = {},
  ) {
    this.now = options.now ?? (() => Date.now());
  }

  private resolveCurrentCycle(nowMs: number): { cycleId: string; cycleResetAtMs: number } {
    const duration = this.config.creditsCycleDurationMs;
    const cycleIndex = Math.floor(nowMs / duration);
    const cycleStartMs = cycleIndex * duration;
    const cycleResetAtMs = cycleStartMs + duration;
    return {
      cycleId: `cyc_${cycleIndex}`,
      cycleResetAtMs,
    };
  }

  private resolveTenantContext(
    actorUserId: string,
    spaceId?: string | null,
    expectedTenantId?: string,
    opts: { requireWrite?: boolean } = {},
  ): { tenantId: string; ownerUserId: string; spaceId: string | null } {
    if (spaceId) {
      const execCtx = this.identity.resolveExecutionContext(actorUserId, spaceId, {
        requireWrite: opts.requireWrite,
        expectedTenantId,
      });
      return {
        tenantId: execCtx.tenantId,
        ownerUserId: execCtx.executionOwnerId,
        spaceId: execCtx.spaceId,
      };
    }
    const tenantId = this.identity.resolveTenantIdForUser(actorUserId);
    if (expectedTenantId && expectedTenantId !== tenantId) {
      throw new AppError({
        code: 'RBAC_SPACE_ACCESS_DENIED',
        status: 403,
        message: 'Cross-tenant credits access denied',
      });
    }
    return { tenantId, ownerUserId: actorUserId, spaceId: null };
  }

  private ensureAccountInTx(
    tx: CreditsTx,
    input: {
      id: string;
      tenantId: string;
      accountKind: CreditAccountKind;
      cycleId?: string | null;
      cycleResetAtMs?: number | null;
      nowMs: number;
    },
  ): typeof creditAccounts.$inferSelect {
    const existing = tx
      .select()
      .from(creditAccounts)
      .where(eq(creditAccounts.id, input.id))
      .get();
    if (existing) return existing;

    tx.insert(creditAccounts)
      .values({
        id: input.id,
        tenantId: input.tenantId,
        accountKind: input.accountKind,
        cycleId: input.cycleId ?? null,
        cycleResetAtMs: input.cycleResetAtMs ?? null,
        balanceMilliCredits: 0,
        version: 1,
        createdAtMs: input.nowMs,
        updatedAtMs: input.nowMs,
      })
      .run();

    return tx.select().from(creditAccounts).where(eq(creditAccounts.id, input.id)).get()!;
  }

  private ensureTenantCoreAccountsInTx(
    tx: CreditsTx,
    tenantId: string,
    nowMs: number,
  ): {
    cycleId: string;
    cycleResetAtMs: number;
    cycleGrant: typeof creditAccounts.$inferSelect;
    prepaidWallet: typeof creditAccounts.$inferSelect;
    escrowHold: typeof creditAccounts.$inferSelect;
    overrunReceivable: typeof creditAccounts.$inferSelect;
  } {
    const { cycleId, cycleResetAtMs } = this.resolveCurrentCycle(nowMs);
    const cycleAccId = cycleGrantAccountId(tenantId, cycleId);
    const hadCycleAcc = Boolean(
      tx.select({ id: creditAccounts.id }).from(creditAccounts).where(eq(creditAccounts.id, cycleAccId)).get(),
    );

    const cycleGrant = this.ensureAccountInTx(tx, {
      id: cycleAccId,
      tenantId,
      accountKind: 'cycle_grant',
      cycleId,
      cycleResetAtMs,
      nowMs,
    });
    const prepaidWallet = this.ensureAccountInTx(tx, {
      id: prepaidWalletAccountId(tenantId),
      tenantId,
      accountKind: 'prepaid_wallet',
      nowMs,
    });
    const escrowHold = this.ensureAccountInTx(tx, {
      id: escrowHoldAccountId(tenantId),
      tenantId,
      accountKind: 'escrow_hold',
      nowMs,
    });
    const overrunReceivable = this.ensureAccountInTx(tx, {
      id: overrunReceivableAccountId(tenantId),
      tenantId,
      accountKind: 'overrun_receivable',
      nowMs,
    });

    // Optional initial default cycle grant if configured > 0 and newly initialized
    if (!hadCycleAcc && this.config.creditsDefaultCycleGrantMilliCredits > 0) {
      const grantAmt = assertPositiveMilliCredits(
        this.config.creditsDefaultCycleGrantMilliCredits,
        'creditsDefaultCycleGrantMilliCredits',
      );
      this.postBalancedEntryInTx(tx, {
        tenantId,
        spaceId: null,
        entryKind: 'cycle_grant',
        description: `Initial cycle grant for ${cycleId}`,
        metadata: { cycleId, cycleResetAtMs },
        nowMs,
        postings: [
          {
            accountId: PLATFORM_ACCOUNTS.grantIssuance,
            tenantId: PLATFORM_TENANT_ID,
            accountKind: 'grant_issuance',
            amountSigned: -grantAmt,
          },
          {
            accountId: cycleAccId,
            tenantId,
            accountKind: 'cycle_grant',
            cycleId,
            cycleResetAtMs,
            amountSigned: grantAmt,
          },
        ],
      });
    }

    return {
      cycleId,
      cycleResetAtMs,
      cycleGrant: tx.select().from(creditAccounts).where(eq(creditAccounts.id, cycleAccId)).get()!,
      prepaidWallet: tx
        .select()
        .from(creditAccounts)
        .where(eq(creditAccounts.id, prepaidWallet.id))
        .get()!,
      escrowHold: tx.select().from(creditAccounts).where(eq(creditAccounts.id, escrowHold.id)).get()!,
      overrunReceivable: tx
        .select()
        .from(creditAccounts)
        .where(eq(creditAccounts.id, overrunReceivable.id))
        .get()!,
    };
  }

  /**
   * Core double-entry posting engine. Strictly enforces:
   * 1. At least 2 postings
   * 2. Every amountSigned is a non-zero safe integer
   * 3. SUM(amountSigned) === 0
   * 4. Spendable buckets (cycle_grant, prepaid_wallet, escrow_hold) NEVER go below 0
   */
  private postBalancedEntryInTx(
    tx: CreditsTx,
    input: {
      tenantId: string;
      spaceId?: string | null;
      entryKind: CreditEntryKind;
      holdId?: string | null;
      idempotencyKey?: string | null;
      description?: string;
      metadata?: Record<string, unknown>;
      nowMs: number;
      postings: Array<{
        accountId: string;
        tenantId: string;
        accountKind: CreditAccountKind;
        cycleId?: string | null;
        cycleResetAtMs?: number | null;
        amountSigned: number;
      }>;
    },
  ): { entryId: string } {
    if (input.postings.length < 2) {
      throw new AppError({
        code: 'INTERNAL_ERROR',
        status: 500,
        message: 'Double-entry journal requires at least 2 postings',
      });
    }

    let sum = 0;
    for (const p of input.postings) {
      const amt = assertSafeInteger(p.amountSigned, 'posting.amountSigned');
      if (amt === 0) {
        throw new AppError({
          code: 'INTERNAL_ERROR',
          status: 500,
          message: 'Zero-amount credit posting is forbidden',
        });
      }
      sum += amt;
    }
    if (sum !== 0) {
      throw new AppError({
        code: 'INTERNAL_ERROR',
        status: 500,
        message: `Double-entry zero-sum invariant violated: SUM(amount_signed) = ${sum}`,
      });
    }

    const entryId = newId('cje');
    tx.insert(creditJournalEntries)
      .values({
        id: entryId,
        tenantId: input.tenantId,
        spaceId: input.spaceId ?? null,
        entryKind: input.entryKind,
        holdId: input.holdId ?? null,
        idempotencyKey: input.idempotencyKey ?? null,
        description: input.description ?? '',
        metadataJson: JSON.stringify(input.metadata ?? {}),
        createdAtMs: input.nowMs,
      })
      .run();

    for (const p of input.postings) {
      const acc = this.ensureAccountInTx(tx, {
        id: p.accountId,
        tenantId: p.tenantId,
        accountKind: p.accountKind,
        cycleId: p.cycleId,
        cycleResetAtMs: p.cycleResetAtMs,
        nowMs: input.nowMs,
      });
      const nextBalance = assertSafeInteger(
        acc.balanceMilliCredits + p.amountSigned,
        `nextBalance(${acc.id})`,
      );
      if (SPENDABLE_ACCOUNT_KINDS.has(p.accountKind) && nextBalance < 0) {
        throw new AppError({
          code: 'INSUFFICIENT_CREDITS',
          status: 402,
          message: `Account ${acc.id} cannot become negative (${nextBalance})`,
        });
      }

      const upd = tx
        .update(creditAccounts)
        .set({
          balanceMilliCredits: nextBalance,
          version: acc.version + 1,
          updatedAtMs: input.nowMs,
        })
        .where(and(eq(creditAccounts.id, acc.id), eq(creditAccounts.version, acc.version)))
        .run();
      if (upd.changes !== 1) {
        throw new AppError({
          code: 'CONFLICT',
          status: 409,
          message: `Concurrent balance mutation conflict on account ${acc.id}`,
        });
      }

      tx.insert(creditPostings)
        .values({
          id: newId('cpst'),
          journalEntryId: entryId,
          accountId: acc.id,
          tenantId: p.tenantId,
          amountSigned: p.amountSigned,
          balanceAfter: nextBalance,
          createdAtMs: input.nowMs,
        })
        .run();
    }

    // Re-verify persisted zero-sum invariant in DB before transaction commits
    const sumRow = tx
      .select({ total: sql<number>`COALESCE(SUM(${creditPostings.amountSigned}), 0)` })
      .from(creditPostings)
      .where(eq(creditPostings.journalEntryId, entryId))
      .get();
    if (!sumRow || sumRow.total !== 0) {
      throw new AppError({
        code: 'INTERNAL_ERROR',
        status: 500,
        message: `Persisted double-entry invariant check failed for entry ${entryId}`,
      });
    }

    return { entryId };
  }

  private checkIdempotencyInTx<T>(
    tx: CreditsTx,
    scope: string,
    tenantId: string,
    idempotencyKey: string | undefined,
    requestHash: string,
  ): { hit: true; response: T; statusCode: number } | { hit: false } {
    if (!idempotencyKey) return { hit: false };
    const existing = tx
      .select()
      .from(creditIdempotencyKeys)
      .where(
        and(
          eq(creditIdempotencyKeys.scope, scope),
          eq(creditIdempotencyKeys.tenantId, tenantId),
          eq(creditIdempotencyKeys.idempotencyKey, idempotencyKey),
        ),
      )
      .get();
    if (!existing) return { hit: false };
    if (existing.requestHash !== requestHash) {
      throw new AppError({
        code: 'IDEMPOTENCY_CONFLICT',
        status: 409,
        message: `Idempotency-Key '${idempotencyKey}' was already used with a different request payload`,
        details: { scope, idempotencyKey },
      });
    }
    return {
      hit: true,
      response: JSON.parse(existing.responseJson) as T,
      statusCode: existing.statusCode,
    };
  }

  private saveIdempotencyInTx(
    tx: CreditsTx,
    scope: string,
    tenantId: string,
    idempotencyKey: string | undefined,
    requestHash: string,
    statusCode: number,
    response: unknown,
    nowMs: number,
  ): void {
    if (!idempotencyKey) return;
    tx.insert(creditIdempotencyKeys)
      .values({
        scope,
        tenantId,
        idempotencyKey,
        requestHash,
        statusCode,
        responseJson: JSON.stringify(response),
        createdAtMs: nowMs,
      })
      .run();
  }

  private toHoldView(row: typeof creditHolds.$inferSelect): CreditHoldView {
    return {
      holdId: row.id,
      tenantId: row.tenantId,
      actorUserId: row.actorUserId,
      spaceId: row.spaceId ?? null,
      operationId: row.operationId ?? null,
      cycleId: row.cycleId,
      cycleResetAtMs: row.cycleResetAtMs,
      amountMilliCredits: row.amountMilliCredits,
      amountCredits: milliCreditsToCreditsDisplay(row.amountMilliCredits),
      settledMilliCredits: row.settledMilliCredits,
      refundedMilliCredits: row.refundedMilliCredits,
      overrunMilliCredits: row.overrunMilliCredits,
      holdSources: JSON.parse(row.holdSourcesJson) as HoldSourceAllocation[],
      status: row.status as CreditHoldStatus,
      version: row.version,
      refundReceiptId: row.refundReceiptId ?? null,
      reason: row.reason ?? null,
      expiresAtMs: row.expiresAtMs,
      createdAtMs: row.createdAtMs,
      updatedAtMs: row.updatedAtMs,
      finalizedAtMs: row.finalizedAtMs ?? null,
    };
  }

  private computeCycleStatsInTx(
    tx: CreditsTx,
    cycleAccountId: string,
  ): { grantedMilliCredits: number; usedMilliCredits: number } {
    const rows = tx
      .select({
        entryKind: creditJournalEntries.entryKind,
        amountSigned: creditPostings.amountSigned,
      })
      .from(creditPostings)
      .innerJoin(
        creditJournalEntries,
        eq(creditPostings.journalEntryId, creditJournalEntries.id),
      )
      .where(eq(creditPostings.accountId, cycleAccountId))
      .all();

    let granted = 0;
    let netUsed = 0;
    for (const r of rows) {
      if (r.entryKind === 'cycle_grant' || (r.entryKind === 'redeem' && r.amountSigned > 0)) {
        granted += r.amountSigned;
      } else {
        netUsed -= r.amountSigned;
      }
    }
    return {
      grantedMilliCredits: Math.max(0, granted),
      usedMilliCredits: Math.max(0, netUsed),
    };
  }

  getBalance(
    actorUserId: string,
    opts: { spaceId?: string; expectedTenantId?: string } = {},
  ): CreditBalanceView {
    const ctx = this.resolveTenantContext(actorUserId, opts.spaceId, opts.expectedTenantId);
    const nowMs = this.now();
    const planId =
      this.subscriptionService?.projectSubscriptionSnapshot(ctx.ownerUserId).planId ?? 'free';

    return this.db.transaction(
      (tx) => {
        const accounts = this.ensureTenantCoreAccountsInTx(tx, ctx.tenantId, nowMs);
        const cycleRemaining = accounts.cycleGrant.balanceMilliCredits;
        const prepaid = accounts.prepaidWallet.balanceMilliCredits;
        const held = accounts.escrowHold.balanceMilliCredits;
        const overrun = Math.max(0, -accounts.overrunReceivable.balanceMilliCredits);
        const available = cycleRemaining + prepaid;
        const cycleStats = this.computeCycleStatsInTx(tx, accounts.cycleGrant.id);

        return {
          tenantId: ctx.tenantId,
          spaceId: ctx.spaceId,
          planId,
          cycleId: accounts.cycleId,
          cycleResetAtMs: accounts.cycleResetAtMs,
          availableMilliCredits: available,
          availableCredits: milliCreditsToCreditsDisplay(available),
          heldMilliCredits: held,
          heldCredits: milliCreditsToCreditsDisplay(held),
          cycleGrantedMilliCredits: cycleStats.grantedMilliCredits,
          cycleUsedMilliCredits: cycleStats.usedMilliCredits,
          cycleRemainingMilliCredits: cycleRemaining,
          cycleGranted: milliCreditsToCreditsDisplay(cycleStats.grantedMilliCredits),
          cycleUsed: milliCreditsToCreditsDisplay(cycleStats.usedMilliCredits),
          prepaidMilliCredits: prepaid,
          prepaidCredits: milliCreditsToCreditsDisplay(prepaid),
          overrunMilliCredits: overrun,
          overrunCredits: milliCreditsToCreditsDisplay(overrun),
          unmeteredFallbackAllowed: true,
          rateCard: DEFAULT_CREDIT_RATE_CARD,
        };
      },
      { behavior: 'immediate' },
    );
  }

  listLedger(
    actorUserId: string,
    opts: {
      spaceId?: string;
      expectedTenantId?: string;
      limit?: number;
      offset?: number;
      cursor?: string;
      entryKind?: CreditEntryKind;
    } = {},
  ): { tenantId: string; items: CreditLedgerEntryView[]; total: number; nextCursor: string | null } {
    const ctx = this.resolveTenantContext(actorUserId, opts.spaceId, opts.expectedTenantId);
    const limit = Math.min(Math.max(opts.limit ?? 50, 1), 200);
    const offset = Math.max(opts.offset ?? 0, 0);

    const conditions = [eq(creditJournalEntries.tenantId, ctx.tenantId)];
    if (opts.spaceId) {
      conditions.push(eq(creditJournalEntries.spaceId, opts.spaceId));
    }
    if (opts.entryKind) {
      conditions.push(eq(creditJournalEntries.entryKind, opts.entryKind));
    }

    const total = this.db.select({ n: sql<number>`count(*)` })
      .from(creditJournalEntries).where(and(...conditions)).get()!.n;
    if (opts.cursor !== undefined) {
      const match = /^(\d{1,16}):([\w-]{1,128})$/.exec(opts.cursor);
      if (!match || !Number.isSafeInteger(Number(match[1])) || offset > 0) {
        throw new AppError({ code: 'VALIDATION_ERROR', status: 400, message: 'Invalid ledger cursor or offset' });
      }
      const time = Number(match[1]);
      conditions.push(or(
        lt(creditJournalEntries.createdAtMs, time),
        and(eq(creditJournalEntries.createdAtMs, time), lt(creditJournalEntries.id, match[2]!)),
      )!);
    }
    const page = this.db.select().from(creditJournalEntries)
      .where(and(...conditions))
      .orderBy(desc(creditJournalEntries.createdAtMs), desc(creditJournalEntries.id))
      .limit(limit + 1).offset(offset).all();
    const hasMore = page.length > limit;
    if (hasMore) page.pop();
    const last = page.at(-1);
    const entryIds = page.map((e) => e.id);
    const postingsRows =
      entryIds.length > 0
        ? this.db
            .select({
              id: creditPostings.id,
              accountId: creditPostings.accountId,
              journalEntryId: creditPostings.journalEntryId,
              tenantId: creditPostings.tenantId,
              amountSigned: creditPostings.amountSigned,
              balanceAfter: creditPostings.balanceAfter,
              accountKind: creditAccounts.accountKind,
            })
            .from(creditPostings)
            .innerJoin(creditAccounts, eq(creditPostings.accountId, creditAccounts.id))
            .where(inArray(creditPostings.journalEntryId, entryIds))
            .all()
        : [];
    const postingsByEntry = new Map<string, typeof postingsRows>();
    for (const p of postingsRows) {
      const list = postingsByEntry.get(p.journalEntryId) ?? [];
      list.push(p);
      postingsByEntry.set(p.journalEntryId, list);
    }

    return {
      tenantId: ctx.tenantId,
      total,
      nextCursor: hasMore && last ? `${last.createdAtMs}:${last.id}` : null,
      items: page.map((e) => ({
        entryId: e.id,
        availableDeltaMilliCredits: (postingsByEntry.get(e.id) ?? []).reduce(
          (sum, p) => p.tenantId === ctx.tenantId && (p.accountKind === 'cycle_grant' || p.accountKind === 'prepaid_wallet')
            ? sum + p.amountSigned : sum, 0,
        ),
        tenantId: e.tenantId,
        spaceId: e.spaceId ?? null,
        entryKind: e.entryKind as CreditEntryKind,
        holdId: e.holdId ?? null,
        idempotencyKey: e.idempotencyKey ?? null,
        description: e.description,
        metadata: JSON.parse(e.metadataJson) as Record<string, unknown>,
        createdAtMs: e.createdAtMs,
        postings: (postingsByEntry.get(e.id) ?? []).map((p) => ({
          postingId: p.id,
          accountKind: p.accountKind,
          accountId: p.accountId,
          tenantId: p.tenantId,
          amountSigned: p.amountSigned,
          balanceAfter: p.balanceAfter,
        })),
      })),
    };
  }

  grantCycleCredits(
    tenantId: string,
    input: {
      amountMilliCredits: number;
      description?: string;
      idempotencyKey?: string;
      cycleId?: string;
      cycleResetAtMs?: number;
    },
  ): { entryId: string; tenantId: string; cycleId: string; amountMilliCredits: number; replayed: boolean } {
    const amount = assertPositiveMilliCredits(input.amountMilliCredits, 'amountMilliCredits');
    const nowMs = this.now();
    const requestHash = canonicalHash({
      tenantId,
      amountMilliCredits: amount,
      cycleId: input.cycleId ?? null,
      description: input.description ?? null,
    });

    return this.db.transaction(
      (tx) => {
        const idem = this.checkIdempotencyInTx<{
          entryId: string;
          tenantId: string;
          cycleId: string;
          amountMilliCredits: number;
        }>(tx, 'grant', tenantId, input.idempotencyKey, requestHash);
        if (idem.hit) {
          return { ...idem.response, replayed: true };
        }

        const resolved = this.resolveCurrentCycle(nowMs);
        const cycleId = input.cycleId ?? resolved.cycleId;
        const cycleResetAtMs = input.cycleResetAtMs ?? resolved.cycleResetAtMs;
        const cycleAccId = cycleGrantAccountId(tenantId, cycleId);

        const { entryId } = this.postBalancedEntryInTx(tx, {
          tenantId,
          entryKind: 'cycle_grant',
          idempotencyKey: input.idempotencyKey,
          description: input.description ?? `Cycle grant (${cycleId})`,
          metadata: { cycleId, cycleResetAtMs },
          nowMs,
          postings: [
            {
              accountId: PLATFORM_ACCOUNTS.grantIssuance,
              tenantId: PLATFORM_TENANT_ID,
              accountKind: 'grant_issuance',
              amountSigned: -amount,
            },
            {
              accountId: cycleAccId,
              tenantId,
              accountKind: 'cycle_grant',
              cycleId,
              cycleResetAtMs,
              amountSigned: amount,
            },
          ],
        });

        const payload = { entryId, tenantId, cycleId, amountMilliCredits: amount };
        this.saveIdempotencyInTx(tx, 'grant', tenantId, input.idempotencyKey, requestHash, 200, payload, nowMs);
        return { ...payload, replayed: false };
      },
      { behavior: 'immediate' },
    );
  }

  topupPrepaidCredits(
    tenantId: string,
    input: {
      amountMilliCredits: number;
      description?: string;
      idempotencyKey?: string;
    },
  ): {
    entryId: string;
    tenantId: string;
    amountMilliCredits: number;
    overrunRepaidMilliCredits: number;
    creditedToPrepaidMilliCredits: number;
    replayed: boolean;
  } {
    const amount = assertPositiveMilliCredits(input.amountMilliCredits, 'amountMilliCredits');
    const nowMs = this.now();
    const requestHash = canonicalHash({
      tenantId,
      amountMilliCredits: amount,
      description: input.description ?? null,
    });

    return this.db.transaction(
      (tx) => {
        const idem = this.checkIdempotencyInTx<{
          entryId: string;
          tenantId: string;
          amountMilliCredits: number;
          overrunRepaidMilliCredits: number;
          creditedToPrepaidMilliCredits: number;
        }>(tx, 'topup', tenantId, input.idempotencyKey, requestHash);
        if (idem.hit) {
          return { ...idem.response, replayed: true };
        }

        const accounts = this.ensureTenantCoreAccountsInTx(tx, tenantId, nowMs);
        const overrunOwed = Math.max(0, -accounts.overrunReceivable.balanceMilliCredits);
        const overrunRepaid = Math.min(amount, overrunOwed);
        const toPrepaid = amount - overrunRepaid;

        const postings: Array<{
          accountId: string;
          tenantId: string;
          accountKind: CreditAccountKind;
          amountSigned: number;
        }> = [
          {
            accountId: PLATFORM_ACCOUNTS.paymentClearing,
            tenantId: PLATFORM_TENANT_ID,
            accountKind: 'payment_clearing',
            amountSigned: -amount,
          },
        ];
        if (overrunRepaid > 0) {
          postings.push({
            accountId: overrunReceivableAccountId(tenantId),
            tenantId,
            accountKind: 'overrun_receivable',
            amountSigned: overrunRepaid,
          });
        }
        if (toPrepaid > 0) {
          postings.push({
            accountId: prepaidWalletAccountId(tenantId),
            tenantId,
            accountKind: 'prepaid_wallet',
            amountSigned: toPrepaid,
          });
        }

        const { entryId } = this.postBalancedEntryInTx(tx, {
          tenantId,
          entryKind: 'prepaid_topup',
          idempotencyKey: input.idempotencyKey,
          description: input.description ?? 'Prepaid credits top-up',
          metadata: {
            overrunRepaidMilliCredits: overrunRepaid,
            creditedToPrepaidMilliCredits: toPrepaid,
          },
          nowMs,
          postings,
        });

        const payload = {
          entryId,
          tenantId,
          amountMilliCredits: amount,
          overrunRepaidMilliCredits: overrunRepaid,
          creditedToPrepaidMilliCredits: toPrepaid,
        };
        this.saveIdempotencyInTx(tx, 'topup', tenantId, input.idempotencyKey, requestHash, 200, payload, nowMs);
        return { ...payload, replayed: false };
      },
      { behavior: 'immediate' },
    );
  }

  createRedemptionCode(input: {
    code?: string;
    amountMilliCredits: number;
    bucketKind?: 'prepaid_wallet' | 'cycle_grant';
    planId?: string;
    expiresAtMs?: number | null;
  }): {
    id: string;
    code: string;
    codeHint: string;
    amountMilliCredits: number;
    bucketKind: 'prepaid_wallet' | 'cycle_grant';
    expiresAtMs: number | null;
  } {
    const amount = assertPositiveMilliCredits(input.amountMilliCredits, 'amountMilliCredits');
    const bucketKind = input.bucketKind ?? 'prepaid_wallet';
    const rawCode = (
      input.code?.trim() ||
      `WCRD-${createHash('sha256').update(newId('rcd')).digest('hex').slice(0, 12).toUpperCase()}`
    ).toUpperCase();
    const codeHash = hashRedemptionCode(rawCode);
    const codeHint = `${rawCode.slice(0, 6)}...${rawCode.slice(-4)}`;
    const id = newId('crc');
    const nowMs = this.now();

    this.db
      .insert(creditRedemptionCodes)
      .values({
        id,
        codeHash,
        codeHint,
        amountMilliCredits: amount,
        bucketKind,
        planId: input.planId ?? null,
        redeemedByTenantId: null,
        redeemedByUserId: null,
        redeemedAtMs: null,
        expiresAtMs: input.expiresAtMs ?? null,
        disabled: false,
        createdAtMs: nowMs,
      })
      .run();

    return {
      id,
      code: rawCode,
      codeHint,
      amountMilliCredits: amount,
      bucketKind,
      expiresAtMs: input.expiresAtMs ?? null,
    };
  }

  redeemCode(
    actorUserId: string,
    input: { code: string; spaceId?: string; idempotencyKey?: string; expectedTenantId?: string },
  ): {
    entryId: string;
    codeId: string;
    tenantId: string;
    amountMilliCredits: number;
    amountCredits: number;
    overrunRepaidMilliCredits: number;
    bucketKind: 'prepaid_wallet' | 'cycle_grant';
    replayed: boolean;
  } {
    const ctx = this.resolveTenantContext(actorUserId, input.spaceId, input.expectedTenantId, {
      requireWrite: true,
    });
    const normalizedCode = input.code.trim().toUpperCase();
    if (!normalizedCode) {
      throw new AppError({
        code: 'VALIDATION_ERROR',
        status: 400,
        message: 'Redemption code is required',
      });
    }
    const codeHash = hashRedemptionCode(normalizedCode);
    const nowMs = this.now();
    const requestHash = canonicalHash({
      tenantId: ctx.tenantId,
      codeHash,
      spaceId: ctx.spaceId,
    });

    return this.db.transaction(
      (tx) => {
        const idem = this.checkIdempotencyInTx<{
          entryId: string;
          codeId: string;
          tenantId: string;
          amountMilliCredits: number;
          amountCredits: number;
          overrunRepaidMilliCredits: number;
          bucketKind: 'prepaid_wallet' | 'cycle_grant';
        }>(tx, 'redeem', ctx.tenantId, input.idempotencyKey, requestHash);
        if (idem.hit) {
          return { ...idem.response, replayed: true };
        }

        const codeRow = tx
          .select()
          .from(creditRedemptionCodes)
          .where(eq(creditRedemptionCodes.codeHash, codeHash))
          .get();
        if (!codeRow) {
          throw new AppError({
            code: 'CREDIT_CODE_INVALID',
            status: 404,
            message: 'Credit redemption code is invalid',
          });
        }
        if (codeRow.disabled) {
          throw new AppError({
            code: 'CREDIT_CODE_INVALID',
            status: 403,
            message: 'Credit redemption code is disabled',
          });
        }
        if (codeRow.expiresAtMs !== null && codeRow.expiresAtMs <= nowMs) {
          throw new AppError({
            code: 'CREDIT_CODE_INVALID',
            status: 410,
            message: 'Credit redemption code has expired',
          });
        }

        // Single-use atomic redemption claim
        const claimed = tx
          .update(creditRedemptionCodes)
          .set({
            redeemedByTenantId: ctx.tenantId,
            redeemedByUserId: actorUserId,
            redeemedAtMs: nowMs,
          })
          .where(
            and(
              eq(creditRedemptionCodes.id, codeRow.id),
              isNull(creditRedemptionCodes.redeemedAtMs),
              eq(creditRedemptionCodes.disabled, false),
            ),
          )
          .run();
        if (claimed.changes !== 1) {
          throw new AppError({
            code: 'CREDIT_CODE_REDEEMED',
            status: 409,
            message: 'Credit redemption code has already been redeemed',
          });
        }

        const accounts = this.ensureTenantCoreAccountsInTx(tx, ctx.tenantId, nowMs);
        const bucketKind =
          codeRow.bucketKind === 'cycle_grant' ? 'cycle_grant' : 'prepaid_wallet';
        const counterpartyId =
          bucketKind === 'cycle_grant'
            ? PLATFORM_ACCOUNTS.grantIssuance
            : PLATFORM_ACCOUNTS.paymentClearing;
        const counterpartyKind: CreditAccountKind =
          bucketKind === 'cycle_grant' ? 'grant_issuance' : 'payment_clearing';

        const overrunOwed = Math.max(0, -accounts.overrunReceivable.balanceMilliCredits);
        const overrunRepaid =
          bucketKind === 'prepaid_wallet' ? Math.min(codeRow.amountMilliCredits, overrunOwed) : 0;
        const remainder = codeRow.amountMilliCredits - overrunRepaid;

        const postings: Array<{
          accountId: string;
          tenantId: string;
          accountKind: CreditAccountKind;
          cycleId?: string | null;
          cycleResetAtMs?: number | null;
          amountSigned: number;
        }> = [
          {
            accountId: counterpartyId,
            tenantId: PLATFORM_TENANT_ID,
            accountKind: counterpartyKind,
            amountSigned: -codeRow.amountMilliCredits,
          },
        ];

        if (overrunRepaid > 0) {
          postings.push({
            accountId: accounts.overrunReceivable.id,
            tenantId: ctx.tenantId,
            accountKind: 'overrun_receivable',
            amountSigned: overrunRepaid,
          });
        }

        if (remainder > 0) {
          postings.push({
            accountId:
              bucketKind === 'cycle_grant'
                ? accounts.cycleGrant.id
                : accounts.prepaidWallet.id,
            tenantId: ctx.tenantId,
            accountKind: bucketKind,
            ...(bucketKind === 'cycle_grant'
              ? { cycleId: accounts.cycleId, cycleResetAtMs: accounts.cycleResetAtMs }
              : {}),
            amountSigned: remainder,
          });
        }

        const { entryId } = this.postBalancedEntryInTx(tx, {
          tenantId: ctx.tenantId,
          spaceId: ctx.spaceId,
          entryKind: 'redeem',
          idempotencyKey: input.idempotencyKey,
          description: `Redeemed code ${codeRow.codeHint}`,
          metadata: { codeId: codeRow.id, bucketKind, overrunRepaidMilliCredits: overrunRepaid },
          nowMs,
          postings,
        });

        const payload = {
          entryId,
          codeId: codeRow.id,
          tenantId: ctx.tenantId,
          amountMilliCredits: codeRow.amountMilliCredits,
          amountCredits: milliCreditsToCreditsDisplay(codeRow.amountMilliCredits),
          overrunRepaidMilliCredits: overrunRepaid,
          bucketKind: bucketKind as 'prepaid_wallet' | 'cycle_grant',
        };
        this.saveIdempotencyInTx(
          tx,
          'redeem',
          ctx.tenantId,
          input.idempotencyKey,
          requestHash,
          200,
          payload,
          nowMs,
        );
        return { ...payload, replayed: false };
      },
      { behavior: 'immediate' },
    );
  }

  /**
   * Atomically reserve milliCredits in strict priority order:
   *   1. cycle_grant:<tenantId>:<cycleId>
   *   2. prepaid_wallet:<tenantId>
   *   -> escrow_hold:<tenantId>
   * Enforces Idempotency-Key + request_hash (409 IDEMPOTENCY_CONFLICT) and atomic
   * non-overdraft check (402 INSUFFICIENT_CREDITS with unmeteredFallbackAllowed: true).
   */
  createHold(
    actorUserId: string,
    input: {
      amountMilliCredits: number;
      spaceId?: string;
      operationId?: string;
      reason?: string;
      ttlMs?: number;
      idempotencyKey?: string;
      expectedTenantId?: string;
    },
  ): { hold: CreditHoldView; entryId: string; replayed: boolean } {
    const amount = assertPositiveMilliCredits(input.amountMilliCredits, 'amountMilliCredits');
    const ctx = this.resolveTenantContext(actorUserId, input.spaceId, input.expectedTenantId, {
      requireWrite: true,
    });
    const nowMs = this.now();
    const ttlMs = input.ttlMs ?? this.config.creditsHoldTtlMs;
    if (!Number.isSafeInteger(ttlMs) || ttlMs < 1_000 || ttlMs > 24 * 60 * 60 * 1000) {
      throw new AppError({
        code: 'VALIDATION_ERROR',
        status: 400,
        message: 'Hold ttlMs must be an integer between 1000 and 86400000',
      });
    }

    const requestHash = canonicalHash({
      tenantId: ctx.tenantId,
      spaceId: ctx.spaceId,
      operationId: input.operationId ?? null,
      amountMilliCredits: amount,
      reason: input.reason ?? null,
    });

    return this.db.transaction(
      (tx) => {
        const idem = this.checkIdempotencyInTx<{ hold: CreditHoldView; entryId: string }>(
          tx,
          'hold',
          ctx.tenantId,
          input.idempotencyKey,
          requestHash,
        );
        if (idem.hit) {
          return { ...idem.response, replayed: true };
        }

        const accounts = this.ensureTenantCoreAccountsInTx(tx, ctx.tenantId, nowMs);
        const cycleAvailable = accounts.cycleGrant.balanceMilliCredits;
        const prepaidAvailable = accounts.prepaidWallet.balanceMilliCredits;
        const totalAvailable = cycleAvailable + prepaidAvailable;
        const overrunOwed = Math.max(0, -accounts.overrunReceivable.balanceMilliCredits);

        if (overrunOwed > 0) {
          throw new AppError({
            code: 'INSUFFICIENT_CREDITS',
            status: 402,
            message: `Account frozen due to unpaid overrun receivable of ${overrunOwed} milliCredits`,
            details: {
              requiredMilliCredits: amount,
              availableMilliCredits: totalAvailable,
              requiredCredits: milliCreditsToCreditsDisplay(amount),
              availableCredits: milliCreditsToCreditsDisplay(totalAvailable),
              overrunMilliCredits: overrunOwed,
              overrunFrozen: true,
              unmeteredFallbackAllowed: true,
            },
          });
        }

        if (totalAvailable < amount) {
          throw new AppError({
            code: 'INSUFFICIENT_CREDITS',
            status: 402,
            message: `Insufficient credits: required ${amount} milliCredits, available ${totalAvailable} milliCredits`,
            details: {
              requiredMilliCredits: amount,
              availableMilliCredits: totalAvailable,
              requiredCredits: milliCreditsToCreditsDisplay(amount),
              availableCredits: milliCreditsToCreditsDisplay(totalAvailable),
              unmeteredFallbackAllowed: true,
            },
          });
        }

        // Strict debit priority: cycle_grant FIRST, then prepaid_wallet SECOND
        const fromCycle = Math.min(cycleAvailable, amount);
        const fromPrepaid = amount - fromCycle;
        const holdSources: HoldSourceAllocation[] = [];
        const postings: Array<{
          accountId: string;
          tenantId: string;
          accountKind: CreditAccountKind;
          cycleId?: string | null;
          cycleResetAtMs?: number | null;
          amountSigned: number;
        }> = [];

        if (fromCycle > 0) {
          holdSources.push({
            accountId: accounts.cycleGrant.id,
            accountKind: 'cycle_grant',
            cycleId: accounts.cycleId,
            cycleResetAtMs: accounts.cycleResetAtMs,
            amountMilliCredits: fromCycle,
          });
          postings.push({
            accountId: accounts.cycleGrant.id,
            tenantId: ctx.tenantId,
            accountKind: 'cycle_grant',
            cycleId: accounts.cycleId,
            cycleResetAtMs: accounts.cycleResetAtMs,
            amountSigned: -fromCycle,
          });
        }

        if (fromPrepaid > 0) {
          holdSources.push({
            accountId: accounts.prepaidWallet.id,
            accountKind: 'prepaid_wallet',
            cycleId: null,
            cycleResetAtMs: null,
            amountMilliCredits: fromPrepaid,
          });
          postings.push({
            accountId: accounts.prepaidWallet.id,
            tenantId: ctx.tenantId,
            accountKind: 'prepaid_wallet',
            amountSigned: -fromPrepaid,
          });
        }

        postings.push({
          accountId: accounts.escrowHold.id,
          tenantId: ctx.tenantId,
          accountKind: 'escrow_hold',
          amountSigned: amount,
        });

        const holdId = newId('chld');
        const { entryId } = this.postBalancedEntryInTx(tx, {
          tenantId: ctx.tenantId,
          spaceId: ctx.spaceId,
          entryKind: 'hold',
          holdId,
          idempotencyKey: input.idempotencyKey,
          description: input.reason ?? 'Credit hold allocation',
          metadata: {
            operationId: input.operationId ?? null,
            holdSources,
          },
          nowMs,
          postings,
        });

        tx.insert(creditHolds)
          .values({
            id: holdId,
            tenantId: ctx.tenantId,
            actorUserId,
            spaceId: ctx.spaceId,
            operationId: input.operationId ?? null,
            cycleId: accounts.cycleId,
            cycleResetAtMs: accounts.cycleResetAtMs,
            amountMilliCredits: amount,
            settledMilliCredits: 0,
            refundedMilliCredits: 0,
            overrunMilliCredits: 0,
            holdSourcesJson: JSON.stringify(holdSources),
            status: 'HELD',
            version: 1,
            refundReceiptId: null,
            reason: input.reason ?? null,
            expiresAtMs: nowMs + ttlMs,
            createdAtMs: nowMs,
            updatedAtMs: nowMs,
            finalizedAtMs: null,
          })
          .run();

        const created = tx.select().from(creditHolds).where(eq(creditHolds.id, holdId)).get()!;
        const payload = { hold: this.toHoldView(created), entryId };
        this.saveIdempotencyInTx(
          tx,
          'hold',
          ctx.tenantId,
          input.idempotencyKey,
          requestHash,
          201,
          payload,
          nowMs,
        );
        return { ...payload, replayed: false };
      },
      { behavior: 'immediate' },
    );
  }

  /**
   * Build bucket-faithful refund postings restoring prepaid_wallet FIRST before cycle_grant.
   * Expired cycle grants (past cycleResetAtMs + grace) route to expired_forfeit:platform to prevent arbitrage.
   */
  private buildBucketRefundPostings(
    tenantId: string,
    holdSources: HoldSourceAllocation[],
    refundAmountMilliCredits: number,
    nowMs: number,
  ): Array<{
    accountId: string;
    tenantId: string;
    accountKind: CreditAccountKind;
    cycleId?: string | null;
    cycleResetAtMs?: number | null;
    amountSigned: number;
  }> {
    if (refundAmountMilliCredits <= 0) return [];
    const graceMs = this.config.creditsCycleRefundGraceMs;
    // Restore prepaid_wallet BEFORE cycle_grant (most valuable bucket first!)
    const orderedSources = [...holdSources].sort((a, b) => {
      if (a.accountKind === b.accountKind) return 0;
      return a.accountKind === 'prepaid_wallet' ? -1 : 1;
    });

    const postings: Array<{
      accountId: string;
      tenantId: string;
      accountKind: CreditAccountKind;
      cycleId?: string | null;
      cycleResetAtMs?: number | null;
      amountSigned: number;
    }> = [];

    let remaining = refundAmountMilliCredits;
    for (const src of orderedSources) {
      if (remaining <= 0) break;
      const restoreAmt = Math.min(remaining, src.amountMilliCredits);
      if (restoreAmt <= 0) continue;
      remaining -= restoreAmt;

      if (src.accountKind === 'prepaid_wallet') {
        postings.push({
          accountId: src.accountId,
          tenantId,
          accountKind: 'prepaid_wallet',
          amountSigned: restoreAmt,
        });
      } else {
        const isExpiredCycle =
          typeof src.cycleResetAtMs === 'number' && nowMs > src.cycleResetAtMs + graceMs;
        if (isExpiredCycle) {
          postings.push({
            accountId: PLATFORM_ACCOUNTS.expiredForfeit,
            tenantId: PLATFORM_TENANT_ID,
            accountKind: 'expired_forfeit',
            amountSigned: restoreAmt,
          });
        } else {
          postings.push({
            accountId: src.accountId,
            tenantId,
            accountKind: 'cycle_grant',
            cycleId: src.cycleId,
            cycleResetAtMs: src.cycleResetAtMs,
            amountSigned: restoreAmt,
          });
        }
      }
    }

    if (remaining !== 0) {
      throw new AppError({
        code: 'INTERNAL_ERROR',
        status: 500,
        message: `Refund amount (${refundAmountMilliCredits}) exceeds hold_sources capacity`,
      });
    }
    return postings;
  }

  /**
   * Settle an active hold with exact integer actualMilliCredits:
   * - actual === held: escrow_hold -> revenue_settled
   * - actual < held: escrow_hold -> revenue_settled (actual) + bucket-faithful refund (held - actual)
   * - actual > held: escrow_hold (held) + overrun_receivable (actual - held) -> revenue_settled (actual)
   */
  settleHold(
    actorUserId: string,
    holdId: string,
    input: {
      actualMilliCredits: number;
      reason?: string;
      idempotencyKey?: string;
      expectedTenantId?: string;
    },
  ): { hold: CreditHoldView; entryId: string; replayed: boolean } {
    const actual = assertNonNegativeMilliCredits(input.actualMilliCredits, 'actualMilliCredits');
    const result = this.db.transaction(
      (tx) => {
        const nowMs = this.now();
        const holdRow = tx.select().from(creditHolds).where(eq(creditHolds.id, holdId)).get();
        if (!holdRow) {
          throw new AppError({
            code: 'CREDIT_HOLD_NOT_FOUND',
            status: 404,
            message: `Credit hold ${holdId} not found`,
          });
        }
        const ctx = this.resolveTenantContext(actorUserId, holdRow.spaceId, input.expectedTenantId, {
          requireWrite: true,
        });
        if (holdRow.tenantId !== ctx.tenantId) {
          throw new AppError({
            code: 'RBAC_SPACE_ACCESS_DENIED',
            status: 403,
            message: `Cross-tenant settlement denied for hold ${holdId}`,
          });
        }

        const requestHash = canonicalHash({
          holdId,
          tenantId: ctx.tenantId,
          actualMilliCredits: actual,
          reason: input.reason ?? null,
        });
        const idem = this.checkIdempotencyInTx<{ hold: CreditHoldView; entryId: string }>(
          tx,
          'settle',
          ctx.tenantId,
          input.idempotencyKey,
          requestHash,
        );
        if (idem.hit) {
          return { ...idem.response, replayed: true };
        }

        if (holdRow.status === 'EXPIRED' || this.expireHoldInTx(tx, holdRow, nowMs)) return null;
        if (holdRow.status !== 'HELD') {
          throw new AppError({
            code: 'CREDIT_HOLD_CONFLICT',
            status: 409,
            message: `Credit hold ${holdId} is already in terminal state '${holdRow.status}'`,
          });
        }

        const heldAmt = holdRow.amountMilliCredits;
        const holdSources = JSON.parse(holdRow.holdSourcesJson) as HoldSourceAllocation[];
        const refundAmt = actual < heldAmt ? heldAmt - actual : 0;
        const overrunAmt = actual > heldAmt ? actual - heldAmt : 0;
        const refundReceiptId = refundAmt > 0 ? newId('rfd') : null;

        const cas = tx
          .update(creditHolds)
          .set({
            status: 'SETTLED',
            version: holdRow.version + 1,
            settledMilliCredits: actual,
            refundedMilliCredits: refundAmt,
            overrunMilliCredits: overrunAmt,
            refundReceiptId,
            reason: input.reason ?? holdRow.reason,
            updatedAtMs: nowMs,
            finalizedAtMs: nowMs,
          })
          .where(
            and(
              eq(creditHolds.id, holdId),
              eq(creditHolds.tenantId, ctx.tenantId),
              eq(creditHolds.status, 'HELD'),
              eq(creditHolds.version, holdRow.version),
            ),
          )
          .run();
        if (cas.changes !== 1) {
          throw new AppError({
            code: 'CREDIT_HOLD_CONFLICT',
            status: 409,
            message: `Concurrent state change prevented settling hold ${holdId}`,
          });
        }

        const postings: Array<{
          accountId: string;
          tenantId: string;
          accountKind: CreditAccountKind;
          cycleId?: string | null;
          cycleResetAtMs?: number | null;
          amountSigned: number;
        }> = [
          {
            accountId: escrowHoldAccountId(ctx.tenantId),
            tenantId: ctx.tenantId,
            accountKind: 'escrow_hold',
            amountSigned: -heldAmt,
          },
        ];

        if (actual > 0) {
          postings.push({
            accountId: PLATFORM_ACCOUNTS.revenueSettled,
            tenantId: PLATFORM_TENANT_ID,
            accountKind: 'revenue_settled',
            amountSigned: actual,
          });
        }

        if (overrunAmt > 0) {
          postings.push({
            accountId: overrunReceivableAccountId(ctx.tenantId),
            tenantId: ctx.tenantId,
            accountKind: 'overrun_receivable',
            amountSigned: -overrunAmt,
          });
        }

        if (refundAmt > 0) {
          postings.push(
            ...this.buildBucketRefundPostings(ctx.tenantId, holdSources, refundAmt, nowMs),
          );
        }

        const { entryId } = this.postBalancedEntryInTx(tx, {
          tenantId: ctx.tenantId,
          spaceId: holdRow.spaceId,
          entryKind: overrunAmt > 0 ? 'overrun' : 'settle',
          holdId,
          idempotencyKey: input.idempotencyKey,
          description: input.reason ?? `Settled hold ${holdId}`,
          metadata: {
            heldMilliCredits: heldAmt,
            actualMilliCredits: actual,
            refundedMilliCredits: refundAmt,
            overrunMilliCredits: overrunAmt,
            refundReceiptId,
          },
          nowMs,
          postings,
        });

        const updated = tx.select().from(creditHolds).where(eq(creditHolds.id, holdId)).get()!;
        const payload = { hold: this.toHoldView(updated), entryId };
        this.saveIdempotencyInTx(
          tx,
          'settle',
          ctx.tenantId,
          input.idempotencyKey,
          requestHash,
          200,
          payload,
          nowMs,
        );
        return { ...payload, replayed: false };
      },
      { behavior: 'immediate' },
    );
    // Report the conflict only after committing the expiry and its balanced journal entry.
    if (!result) throw this.expiredHoldError(holdId);
    return result;
  }

  /**
   * 100% rollback refund of an active hold, restoring original hold_sources[] buckets
   * (prepaid first, expired cycle grants routed to expired_forfeit:platform).
   */
  refundHold(
    actorUserId: string,
    holdId: string,
    input: {
      reason?: string;
      idempotencyKey?: string;
      expectedTenantId?: string;
    } = {},
  ): { hold: CreditHoldView; entryId: string; refundReceiptId: string; replayed: boolean } {
    const result = this.db.transaction(
      (tx) => {
        const nowMs = this.now();
        const holdRow = tx.select().from(creditHolds).where(eq(creditHolds.id, holdId)).get();
        if (!holdRow) {
          throw new AppError({
            code: 'CREDIT_HOLD_NOT_FOUND',
            status: 404,
            message: `Credit hold ${holdId} not found`,
          });
        }
        const ctx = this.resolveTenantContext(actorUserId, holdRow.spaceId, input.expectedTenantId, {
          requireWrite: true,
        });
        if (holdRow.tenantId !== ctx.tenantId) {
          throw new AppError({
            code: 'RBAC_SPACE_ACCESS_DENIED',
            status: 403,
            message: `Cross-tenant refund denied for hold ${holdId}`,
          });
        }

        const requestHash = canonicalHash({
          holdId,
          tenantId: ctx.tenantId,
          reason: input.reason ?? null,
        });
        const idem = this.checkIdempotencyInTx<{
          hold: CreditHoldView;
          entryId: string;
          refundReceiptId: string;
        }>(tx, 'refund', ctx.tenantId, input.idempotencyKey, requestHash);
        if (idem.hit) {
          return { ...idem.response, replayed: true };
        }

        if (holdRow.status === 'EXPIRED' || this.expireHoldInTx(tx, holdRow, nowMs)) return null;
        if (holdRow.status !== 'HELD') {
          throw new AppError({
            code: 'CREDIT_HOLD_CONFLICT',
            status: 409,
            message: `Credit hold ${holdId} is already in terminal state '${holdRow.status}'`,
          });
        }

        const heldAmt = holdRow.amountMilliCredits;
        const holdSources = JSON.parse(holdRow.holdSourcesJson) as HoldSourceAllocation[];
        const refundReceiptId = newId('rfd');

        const cas = tx
          .update(creditHolds)
          .set({
            status: 'REFUNDED',
            version: holdRow.version + 1,
            refundedMilliCredits: heldAmt,
            refundReceiptId,
            reason: input.reason ?? holdRow.reason,
            updatedAtMs: nowMs,
            finalizedAtMs: nowMs,
          })
          .where(
            and(
              eq(creditHolds.id, holdId),
              eq(creditHolds.tenantId, ctx.tenantId),
              eq(creditHolds.status, 'HELD'),
              eq(creditHolds.version, holdRow.version),
            ),
          )
          .run();
        if (cas.changes !== 1) {
          throw new AppError({
            code: 'CREDIT_HOLD_CONFLICT',
            status: 409,
            message: `Concurrent state change prevented refunding hold ${holdId}`,
          });
        }

        const refundPostings = this.buildBucketRefundPostings(
          ctx.tenantId,
          holdSources,
          heldAmt,
          nowMs,
        );
        const { entryId } = this.postBalancedEntryInTx(tx, {
          tenantId: ctx.tenantId,
          spaceId: holdRow.spaceId,
          entryKind: 'refund',
          holdId,
          idempotencyKey: input.idempotencyKey,
          description: input.reason ?? `Full rollback refund for hold ${holdId}`,
          metadata: { refundReceiptId, holdSources },
          nowMs,
          postings: [
            {
              accountId: escrowHoldAccountId(ctx.tenantId),
              tenantId: ctx.tenantId,
              accountKind: 'escrow_hold',
              amountSigned: -heldAmt,
            },
            ...refundPostings,
          ],
        });

        const updated = tx.select().from(creditHolds).where(eq(creditHolds.id, holdId)).get()!;
        const payload = { hold: this.toHoldView(updated), entryId, refundReceiptId };
        this.saveIdempotencyInTx(
          tx,
          'refund',
          ctx.tenantId,
          input.idempotencyKey,
          requestHash,
          200,
          payload,
          nowMs,
        );
        return { ...payload, replayed: false };
      },
      { behavior: 'immediate' },
    );
    // Report the conflict only after committing the expiry and its balanced journal entry.
    if (!result) throw this.expiredHoldError(holdId);
    return result;
  }

  private expiredHoldError(holdId: string): AppError {
    return new AppError({
      code: 'CREDIT_HOLD_CONFLICT', status: 409, message: `Credit hold ${holdId} expired`,
      details: { holdId, status: 'EXPIRED' },
    });
  }

  private expireHoldInTx(tx: CreditsTx, row: typeof creditHolds.$inferSelect, nowMs: number): boolean {
    if (row.status !== 'HELD' || row.expiresAtMs > nowMs) return false;
    const refundReceiptId = newId('rfd');
    const cas = tx
      .update(creditHolds)
      .set({
        status: 'EXPIRED',
        version: row.version + 1,
        refundedMilliCredits: row.amountMilliCredits,
        refundReceiptId,
        updatedAtMs: nowMs,
        finalizedAtMs: nowMs,
      })
      .where(
        and(
          eq(creditHolds.id, row.id),
          eq(creditHolds.status, 'HELD'),
          eq(creditHolds.version, row.version),
        ),
      )
      .run();
    if (cas.changes !== 1) return false;

    const holdSources = JSON.parse(row.holdSourcesJson) as HoldSourceAllocation[];
    const refundPostings = this.buildBucketRefundPostings(
      row.tenantId,
      holdSources,
      row.amountMilliCredits,
      nowMs,
    );
    this.postBalancedEntryInTx(tx, {
      tenantId: row.tenantId,
      spaceId: row.spaceId,
      entryKind: 'expire',
      holdId: row.id,
      description: `Orphan hold ${row.id} expired and refunded`,
      metadata: { refundReceiptId, expiresAtMs: row.expiresAtMs },
      nowMs,
      postings: [
        {
          accountId: escrowHoldAccountId(row.tenantId),
          tenantId: row.tenantId,
          accountKind: 'escrow_hold',
          amountSigned: -row.amountMilliCredits,
        },
        ...refundPostings,
      ],
    });
    return true;
  }

  readHold(actorUserId: string, holdId: string, expectedTenantId?: string): CreditHoldView {
    return this.db.transaction((tx) => {
      const row = tx.select().from(creditHolds).where(eq(creditHolds.id, holdId)).get();
      if (!row) throw new AppError({ code: 'CREDIT_HOLD_NOT_FOUND', status: 404, message: 'Unknown hold' });
      const ctx = this.resolveTenantContext(actorUserId, row.spaceId, expectedTenantId);
      if (row.tenantId !== ctx.tenantId) {
        throw new AppError({ code: 'RBAC_SPACE_ACCESS_DENIED', status: 403, message: 'Hold belongs to another tenant' });
      }
      const updated = this.expireHoldInTx(tx, row, this.now());
      return this.toHoldView(updated ? tx.select().from(creditHolds).where(eq(creditHolds.id, holdId)).get()! : row);
    }, { behavior: 'immediate' });
  }

  /**
   * Orphan hold expiry sweeper: atomically transitions expired HELD holds -> EXPIRED
   * and restores 100% of their funds back to original buckets (or expired_forfeit if cycle expired).
   */
  sweepExpiredHolds(nowMs: number = this.now()): { expiredCount: number; expiredHoldIds: string[] } {
    const candidates = this.db
      .select()
      .from(creditHolds)
      .where(and(eq(creditHolds.status, 'HELD'), lte(creditHolds.expiresAtMs, nowMs)))
      .all();

    const expiredHoldIds: string[] = [];
    for (const candidate of candidates) {
      const swept = this.db.transaction(
        (tx) => {
          const row = tx
            .select()
            .from(creditHolds)
            .where(eq(creditHolds.id, candidate.id))
            .get();
          return !!row && this.expireHoldInTx(tx, row, nowMs);
        },
        { behavior: 'immediate' },
      );
      if (swept) {
        expiredHoldIds.push(candidate.id);
      }
    }

    return { expiredCount: expiredHoldIds.length, expiredHoldIds };
  }

  /**
   * Diagnostic & audit helper: verifies SUM(amount_signed) === 0 across EVERY journal entry
   * and verifies all spendable tenant accounts are >= 0.
   */
  verifyLedgerInvariants(): {
    ok: boolean;
    journalCount: number;
    unbalancedEntries: Array<{ journalEntryId: string; sum: number }>;
    negativeSpendableAccounts: Array<{ accountId: string; balanceMilliCredits: number }>;
  } {
    const entrySums = this.db
      .select({
        journalEntryId: creditPostings.journalEntryId,
        total: sql<number>`SUM(${creditPostings.amountSigned})`,
      })
      .from(creditPostings)
      .groupBy(creditPostings.journalEntryId)
      .all();

    const unbalancedEntries = entrySums
      .filter((r) => r.total !== 0)
      .map((r) => ({ journalEntryId: r.journalEntryId, sum: r.total }));

    const negAccounts = this.db
      .select({
        accountId: creditAccounts.id,
        balanceMilliCredits: creditAccounts.balanceMilliCredits,
      })
      .from(creditAccounts)
      .where(
        and(
          or(
            eq(creditAccounts.accountKind, 'cycle_grant'),
            eq(creditAccounts.accountKind, 'prepaid_wallet'),
            eq(creditAccounts.accountKind, 'escrow_hold'),
          ),
          sql`${creditAccounts.balanceMilliCredits} < 0`,
        ),
      )
      .all();

    return {
      ok: unbalancedEntries.length === 0 && negAccounts.length === 0,
      journalCount: entrySums.length,
      unbalancedEntries,
      negativeSpendableAccounts: negAccounts,
    };
  }
}
