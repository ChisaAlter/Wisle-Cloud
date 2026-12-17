import { and, desc, eq, sql, type SQL } from 'drizzle-orm';
import type { WisleCloudConfig } from '../../config.js';
import type { SqliteDb } from '../../db/index.js';
import { billingAccounts, billingLedger, spaces, usageRecords } from '../../db/schema.js';
import { AppError } from '../../shared/errors.js';
import type { AdminAuditTx } from '../admin/audit.js';
import type { AdminActor } from '../admin/types.js';
import { IdentityService, newId } from '../identity/service.js';
import {
  computeOverageDeltaCents,
  normalizeMachineSize,
  SANDBOX_MACHINE_SPECS,
} from './plans.js';
import type { SubscriptionService, SubscriptionSummaryView } from './subscription-service.js';

export type BillingAccountStatus = 'active' | 'suspended' | 'exhausted';
export type BillingLedgerKind = 'topup' | 'usage' | 'adjustment' | 'refund';
export type UsageRecordKind = 'llm_tokens' | 'sandbox_time' | 'mixed' | 'custom';
export type BillingActorType = 'user' | 'admin_token' | 'admin_user' | 'system';

function resolveBillingAdminActorMeta(actor?: AdminActor): {
  actorType: 'admin_token' | 'admin_user';
  metadata: Record<string, unknown>;
} {
  if (actor?.kind === 'admin_user') {
    return {
      actorType: 'admin_user',
      metadata: {
        actorType: 'admin_user',
        adminUserId: actor.userId,
        adminEmail: actor.email,
        adminUsername: actor.username,
        adminLabel: actor.label,
      },
    };
  }
  return {
    actorType: 'admin_token',
    metadata: {
      actorType: 'admin_token',
    },
  };
}

export interface BillingAccountView {
  accountId: string;
  ownerUserId: string;
  balanceCents: number;
  currency: string;
  quotaLimitCents: number | null;
  usedThisPeriodCents: number;
  status: BillingAccountStatus;
  periodStartMs: number;
  createdAtMs: number;
  updatedAtMs: number;
  subscription?: SubscriptionSummaryView;
}

export interface BillingLedgerEntryView {
  id: string;
  accountId: string;
  ownerUserId: string;
  actorUserId: string;
  actorType: BillingActorType;
  spaceId: string | null;
  kind: BillingLedgerKind;
  amountCents: number;
  balanceAfterCents: number;
  currency: string;
  idempotencyKey: string | null;
  description: string;
  metadata: Record<string, unknown>;
  createdAtMs: number;
}

export interface UsageRecordView {
  id: string;
  accountId: string;
  ownerUserId: string;
  actorUserId: string;
  actorType: BillingActorType;
  spaceId: string | null;
  sessionId: string | null;
  ledgerId: string | null;
  kind: UsageRecordKind;
  provider: string | null;
  model: string | null;
  inputTokens: number;
  outputTokens: number;
  sandboxSeconds: number;
  costCents: number;
  sliceEndedAtMs: number | null;
  idempotencyKey: string | null;
  createdAtMs: number;
}

function toAccountView(row: typeof billingAccounts.$inferSelect): BillingAccountView {
  return {
    accountId: row.id,
    ownerUserId: row.ownerUserId,
    balanceCents: row.balanceCents,
    currency: row.currency,
    quotaLimitCents: row.quotaLimitCents,
    usedThisPeriodCents: row.usedThisPeriodCents,
    status: row.status as BillingAccountStatus,
    periodStartMs: row.periodStartMs,
    createdAtMs: row.createdAtMs,
    updatedAtMs: row.updatedAtMs,
  };
}

function toLedgerView(row: typeof billingLedger.$inferSelect): BillingLedgerEntryView {
  let metadata: Record<string, unknown> = {};
  try {
    const parsed = JSON.parse(row.metadataJson) as unknown;
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
      metadata = parsed as Record<string, unknown>;
    }
  } catch {
    metadata = {};
  }
  return {
    id: row.id,
    accountId: row.accountId,
    ownerUserId: row.ownerUserId,
    actorUserId: row.actorUserId,
    actorType: (row.actorType as BillingActorType | undefined) ?? 'user',
    spaceId: row.spaceId,
    kind: row.kind as BillingLedgerKind,
    amountCents: row.amountCents,
    balanceAfterCents: row.balanceAfterCents,
    currency: row.currency,
    idempotencyKey: row.idempotencyKey,
    description: row.description,
    metadata,
    createdAtMs: row.createdAtMs,
  };
}

function toUsageView(row: typeof usageRecords.$inferSelect): UsageRecordView {
  return {
    id: row.id,
    accountId: row.accountId,
    ownerUserId: row.ownerUserId,
    actorUserId: row.actorUserId,
    actorType: (row.actorType as BillingActorType | undefined) ?? 'user',
    spaceId: row.spaceId,
    sessionId: row.sessionId,
    ledgerId: row.ledgerId,
    kind: row.kind as UsageRecordKind,
    provider: row.provider,
    model: row.model,
    inputTokens: row.inputTokens,
    outputTokens: row.outputTokens,
    sandboxSeconds: row.sandboxSeconds,
    costCents: row.costCents,
    sliceEndedAtMs: row.sliceEndedAtMs ?? null,
    idempotencyKey: row.idempotencyKey,
    createdAtMs: row.createdAtMs,
  };
}

function computeUsageCostCents(input: {
  costCents?: number;
  inputTokens?: number;
  outputTokens?: number;
  sandboxSeconds?: number;
}): number {
  if (input.costCents !== undefined) {
    return input.costCents;
  }
  const inputTokens = input.inputTokens ?? 0;
  const outputTokens = input.outputTokens ?? 0;
  const sandboxSeconds = input.sandboxSeconds ?? 0;
  if (inputTokens === 0 && outputTokens === 0 && sandboxSeconds === 0) {
    throw new AppError({
      code: 'VALIDATION_ERROR',
      status: 400,
      message: 'Either costCents or non-zero usage metrics (tokens/sandboxSeconds) is required',
    });
  }
  const tokenCost = Math.ceil((inputTokens + outputTokens * 3) / 1000);
  const sandboxCost = sandboxSeconds > 0 ? Math.ceil(sandboxSeconds / 60) : 0;
  return Math.max(1, tokenCost + sandboxCost);
}

function inferUsageKind(input: {
  kind?: UsageRecordKind;
  inputTokens: number;
  outputTokens: number;
  sandboxSeconds: number;
}): UsageRecordKind {
  if (input.kind) return input.kind;
  const hasTokens = input.inputTokens > 0 || input.outputTokens > 0;
  const hasSandbox = input.sandboxSeconds > 0;
  if (hasTokens && hasSandbox) return 'mixed';
  if (hasSandbox) return 'sandbox_time';
  if (hasTokens) return 'llm_tokens';
  return 'custom';
}

export class BillingService {
  private subscriptionService?: SubscriptionService;

  constructor(
    private readonly config: WisleCloudConfig,
    private readonly db: SqliteDb,
    private readonly identity: IdentityService,
  ) {}

  setSubscriptionService(service: SubscriptionService): void {
    this.subscriptionService = service;
  }

  ensureAccountRowInTx(
    dbOrTx: Pick<SqliteDb, 'select' | 'insert'>,
    ownerUserId: string,
  ): typeof billingAccounts.$inferSelect {
    return this.ensureAccountRow(dbOrTx, ownerUserId);
  }

  private ensureAccountRow(
    dbOrTx: Pick<SqliteDb, 'select' | 'insert'>,
    ownerUserId: string,
  ): typeof billingAccounts.$inferSelect {
    const existing = dbOrTx
      .select()
      .from(billingAccounts)
      .where(eq(billingAccounts.ownerUserId, ownerUserId))
      .get();
    if (existing) {
      return existing;
    }

    const user = this.identity.getUserById(ownerUserId);
    if (!user) {
      throw new AppError({
        code: 'AUTH_INVALID_CREDENTIALS',
        status: 401,
        message: 'Billing owner account does not exist',
      });
    }

    const now = Date.now();
    dbOrTx
      .insert(billingAccounts)
      .values({
        id: newId('ba'),
        ownerUserId,
        currency: this.config.billingDefaultCurrency,
        balanceCents: 0,
        quotaLimitCents: this.config.billingDefaultQuotaLimitCents,
        usedThisPeriodCents: 0,
        status: 'active',
        periodStartMs: now,
        createdAtMs: now,
        updatedAtMs: now,
      })
      .onConflictDoNothing()
      .run();

    return dbOrTx
      .select()
      .from(billingAccounts)
      .where(eq(billingAccounts.ownerUserId, ownerUserId))
      .get()!;
  }

  private resolveSubject(
    actorUserId: string,
    spaceId?: string,
    opts: { requireWrite?: boolean; requireOwner?: boolean; requireOwnerOrAdmin?: boolean } = {},
  ): { ownerUserId: string; actorUserId: string; spaceId: string | null } {
    if (!spaceId) {
      return { ownerUserId: actorUserId, actorUserId, spaceId: null };
    }
    const execCtx = this.identity.resolveExecutionContext(actorUserId, spaceId, {
      requireWrite: opts.requireWrite,
    });
    if (opts.requireOwner && execCtx.actorUserId !== execCtx.executionOwnerId) {
      throw new AppError({
        code: 'RBAC_SPACE_ACCESS_DENIED',
        status: 403,
        message: 'Only the billing owner can perform this account mutation',
      });
    }
    if (
      opts.requireOwnerOrAdmin &&
      execCtx.actorUserId !== execCtx.executionOwnerId &&
      execCtx.role !== 'owner' &&
      execCtx.role !== 'admin'
    ) {
      throw new AppError({
        code: 'RBAC_SPACE_ACCESS_DENIED',
        status: 403,
        message: 'Only the space owner or admin can access team space billing information',
      });
    }
    return { ownerUserId: execCtx.executionOwnerId, actorUserId, spaceId: execCtx.spaceId };
  }

  private resolveAdminSubject(input: {
    ownerUserId?: string;
    spaceId?: string;
  }): { ownerUserId: string; actorUserId: string; spaceId: string | null } {
    const requestedOwner = input.ownerUserId?.trim() || undefined;
    const requestedSpaceId = input.spaceId?.trim() || undefined;

    if (requestedSpaceId) {
      const space = this.db.select().from(spaces).where(eq(spaces.id, requestedSpaceId)).get();
      if (!space) {
        throw new AppError({
          code: 'VALIDATION_ERROR',
          status: 404,
          message: `Space ${requestedSpaceId} not found`,
        });
      }
      if (requestedOwner && requestedOwner !== space.ownerUserId) {
        throw new AppError({
          code: 'VALIDATION_ERROR',
          status: 400,
          message: 'ownerUserId does not match the owner of the specified spaceId',
        });
      }
      return {
        ownerUserId: space.ownerUserId,
        actorUserId: space.ownerUserId,
        spaceId: space.id,
      };
    }

    if (!requestedOwner) {
      throw new AppError({
        code: 'VALIDATION_ERROR',
        status: 400,
        message: 'Either ownerUserId or spaceId is required when admin billing enforcement is active',
      });
    }
    const user = this.identity.getUserById(requestedOwner);
    if (!user) {
      throw new AppError({
        code: 'VALIDATION_ERROR',
        status: 404,
        message: `Target user ${requestedOwner} not found`,
      });
    }
    return { ownerUserId: user.id, actorUserId: user.id, spaceId: null };
  }

  private assertAccountWithinQuota(
    account: typeof billingAccounts.$inferSelect,
    requiredCents: number,
    options: {
      allowZeroBalanceForIncludedPlan?: boolean;
      allowExhaustedWalletForActiveIncludedMinutes?: boolean;
    } = {},
  ): void {
    if (
      account.status !== 'active' &&
      !(
        account.status === 'exhausted' &&
        options.allowExhaustedWalletForActiveIncludedMinutes &&
        account.balanceCents >= 0
      )
    ) {
      throw new AppError({
        code: 'QUOTA_EXCEEDED',
        status: 402,
        message: `Billing account is ${account.status}`,
        details: {
          status: account.status,
          balanceCents: account.balanceCents,
          quotaLimitCents: account.quotaLimitCents,
          usedThisPeriodCents: account.usedThisPeriodCents,
        },
      });
    }

    if (account.quotaLimitCents !== null) {
      const zeroRequiredAllowedAtCap =
        options.allowZeroBalanceForIncludedPlan === true && requiredCents === 0;
      const quotaExceeded = zeroRequiredAllowedAtCap
        ? account.usedThisPeriodCents > account.quotaLimitCents
        : account.usedThisPeriodCents >= account.quotaLimitCents ||
          (requiredCents > 0 && account.usedThisPeriodCents + requiredCents > account.quotaLimitCents);
      if (quotaExceeded) {
        throw new AppError({
          code: 'QUOTA_EXCEEDED',
          status: 402,
          message: `Period quota limit (${account.quotaLimitCents} cents) exceeded`,
          details: {
            balanceCents: account.balanceCents,
            quotaLimitCents: account.quotaLimitCents,
            usedThisPeriodCents: account.usedThisPeriodCents,
            requiredCents,
          },
        });
      }
    }

    if (requiredCents > 0 && account.balanceCents < requiredCents) {
      throw new AppError({
        code: 'QUOTA_EXCEEDED',
        status: 402,
        message: `Insufficient billing balance (${account.balanceCents} cents available, ${requiredCents} cents required)`,
        details: {
          balanceCents: account.balanceCents,
          requiredCents,
        },
      });
    }

    if (
      account.balanceCents < 0 ||
      (!options.allowZeroBalanceForIncludedPlan &&
        ((account.usedThisPeriodCents > 0 && account.balanceCents <= 0) ||
          (this.config.billingRequirePositiveBalance && account.balanceCents <= 0)))
    ) {
      throw new AppError({
        code: 'QUOTA_EXCEEDED',
        status: 402,
        message: 'Billing balance exhausted; please top up to continue',
        details: {
          balanceCents: account.balanceCents,
          usedThisPeriodCents: account.usedThisPeriodCents,
        },
      });
    }
  }

  /**
   * Fail-closed quota & balance check for runtime/session operations.
   */
  assertQuotaAvailable(
    ownerUserId: string,
    requiredCents = 0,
    options: {
      allowZeroBalanceForIncludedPlan?: boolean;
      allowExhaustedWalletForActiveIncludedMinutes?: boolean;
    } = {},
  ): BillingAccountView {
    const account = this.ensureAccountRow(this.db, ownerUserId);
    this.assertAccountWithinQuota(account, requiredCents, options);
    return toAccountView(account);
  }

  /**
   * Fail-closed quota check bound to a Space's execution owner (no RBAC check; for internal services).
   */
  assertSpaceQuotaAvailable(spaceId: string, requiredCents = 0): BillingAccountView {
    const space = this.db.select().from(spaces).where(eq(spaces.id, spaceId)).get();
    if (!space) {
      throw new AppError({
        code: 'RBAC_SPACE_ACCESS_DENIED',
        status: 403,
        message: `Space ${spaceId} not found`,
      });
    }
    return this.assertQuotaAvailable(space.ownerUserId, requiredCents);
  }

  /**
   * Check Space write RBAC first, then Fail-Closed billing quota for the Space's execution owner.
   */
  assertSpaceQuotaForActor(
    actorUserId: string,
    spaceId: string,
    requiredCents = 0,
  ): BillingAccountView {
    const execCtx = this.identity.resolveExecutionContext(actorUserId, spaceId, {
      requireWrite: true,
    });
    return this.assertQuotaAvailable(execCtx.executionOwnerId, requiredCents);
  }

  getAccount(actorUserId: string, spaceId?: string): BillingAccountView {
    const { ownerUserId } = this.resolveSubject(actorUserId, spaceId, {
      requireOwnerOrAdmin: true,
    });
    const accountView = toAccountView(this.ensureAccountRow(this.db, ownerUserId));
    if (this.subscriptionService) {
      accountView.subscription = this.subscriptionService.getSubscriptionForOwner(ownerUserId);
    }
    return accountView;
  }

  /**
   * Read-only billing account snapshot that never creates rows on GET.
   */
  getAccountSnapshot(ownerUserId: string): BillingAccountView {
    const row = this.db
      .select()
      .from(billingAccounts)
      .where(eq(billingAccounts.ownerUserId, ownerUserId))
      .get();
    if (!row) {
      return {
        accountId: '',
        ownerUserId,
        balanceCents: 0,
        currency: this.config.billingDefaultCurrency,
        quotaLimitCents: this.config.billingDefaultQuotaLimitCents,
        usedThisPeriodCents: 0,
        status: 'active',
        periodStartMs: 0,
        createdAtMs: 0,
        updatedAtMs: 0,
      };
    }
    return toAccountView(row);
  }

  adminListLedger(
    opts: {
      ownerUserId?: string;
      spaceId?: string;
      kind?: BillingLedgerKind;
      actorType?: BillingActorType;
      q?: string;
      limit?: number;
      offset?: number;
    } = {},
  ): {
    items: BillingLedgerEntryView[];
    total: number;
    limit: number;
    offset: number;
  } {
    const limit = Math.min(200, Math.max(1, opts.limit ?? 50));
    const offset = Math.max(0, opts.offset ?? 0);
    const conditions: SQL[] = [];
    if (opts.ownerUserId?.trim()) {
      conditions.push(eq(billingLedger.ownerUserId, opts.ownerUserId.trim()));
    }
    if (opts.spaceId?.trim()) {
      conditions.push(eq(billingLedger.spaceId, opts.spaceId.trim()));
    }
    if (opts.kind) {
      conditions.push(eq(billingLedger.kind, opts.kind));
    }
    if (opts.actorType) {
      conditions.push(eq(billingLedger.actorType, opts.actorType));
    }
    const query = this.db
      .select()
      .from(billingLedger)
      .where(conditions.length > 0 ? and(...conditions) : undefined)
      .orderBy(desc(billingLedger.createdAtMs), desc(sql`rowid`))
      .all();

    const search = opts.q?.trim().toLowerCase() ?? '';
    const filtered = search
      ? query.filter(
          (row) =>
            row.id.toLowerCase().includes(search) ||
            row.ownerUserId.toLowerCase().includes(search) ||
            (row.spaceId?.toLowerCase().includes(search) ?? false) ||
            row.description.toLowerCase().includes(search) ||
            (row.idempotencyKey?.toLowerCase().includes(search) ?? false) ||
            row.metadataJson.toLowerCase().includes(search),
        )
      : query;

    return {
      items: filtered.slice(offset, offset + limit).map(toLedgerView),
      total: filtered.length,
      limit,
      offset,
    };
  }

  adminListUsageRecords(
    opts: {
      ownerUserId?: string;
      spaceId?: string;
      kind?: UsageRecordKind;
      actorType?: BillingActorType;
      q?: string;
      limit?: number;
      offset?: number;
    } = {},
  ): {
    items: UsageRecordView[];
    total: number;
    limit: number;
    offset: number;
  } {
    const limit = Math.min(200, Math.max(1, opts.limit ?? 50));
    const offset = Math.max(0, opts.offset ?? 0);
    const conditions: SQL[] = [];
    if (opts.ownerUserId?.trim()) {
      conditions.push(eq(usageRecords.ownerUserId, opts.ownerUserId.trim()));
    }
    if (opts.spaceId?.trim()) {
      conditions.push(eq(usageRecords.spaceId, opts.spaceId.trim()));
    }
    if (opts.kind) {
      conditions.push(eq(usageRecords.kind, opts.kind));
    }
    if (opts.actorType) {
      conditions.push(eq(usageRecords.actorType, opts.actorType));
    }
    const query = this.db
      .select()
      .from(usageRecords)
      .where(conditions.length > 0 ? and(...conditions) : undefined)
      .orderBy(desc(usageRecords.createdAtMs), desc(sql`rowid`))
      .all();

    const search = opts.q?.trim().toLowerCase() ?? '';
    const filtered = search
      ? query.filter(
          (row) =>
            row.id.toLowerCase().includes(search) ||
            row.ownerUserId.toLowerCase().includes(search) ||
            (row.spaceId?.toLowerCase().includes(search) ?? false) ||
            (row.provider?.toLowerCase().includes(search) ?? false) ||
            (row.model?.toLowerCase().includes(search) ?? false) ||
            (row.idempotencyKey?.toLowerCase().includes(search) ?? false),
        )
      : query;

    return {
      items: filtered.slice(offset, offset + limit).map(toUsageView),
      total: filtered.length,
      limit,
      offset,
    };
  }

  listLedger(
    actorUserId: string,
    opts: {
      spaceId?: string;
      kind?: BillingLedgerKind;
      limit?: number;
      offset?: number;
    } = {},
  ): {
    items: BillingLedgerEntryView[];
    total: number;
    limit: number;
    offset: number;
  } {
    const subject = this.resolveSubject(actorUserId, opts.spaceId, {
      requireOwnerOrAdmin: true,
    });
    const account = this.ensureAccountRow(this.db, subject.ownerUserId);
    const limit = Math.min(100, Math.max(1, opts.limit ?? 20));
    const offset = Math.max(0, opts.offset ?? 0);

    const conditions: SQL[] = [eq(billingLedger.accountId, account.id)];
    if (opts.kind) {
      conditions.push(eq(billingLedger.kind, opts.kind));
    }
    // Non-owner querying a team space may only see ledger entries explicitly scoped to that space.
    if (subject.spaceId && subject.actorUserId !== subject.ownerUserId) {
      conditions.push(eq(billingLedger.spaceId, subject.spaceId));
    }

    const whereClause = conditions.length === 1 ? conditions[0]! : and(...conditions);
    const countRow = this.db
      .select({ count: sql<number>`count(*)` })
      .from(billingLedger)
      .where(whereClause)
      .get();
    const total = Number(countRow?.count ?? 0);

    const pageRows = this.db
      .select()
      .from(billingLedger)
      .where(whereClause)
      .orderBy(desc(billingLedger.createdAtMs), desc(billingLedger.id))
      .limit(limit)
      .offset(offset)
      .all();

    return {
      items: pageRows.map(toLedgerView),
      total,
      limit,
      offset,
    };
  }

  topup(
    actorUserId: string,
    input: {
      amountCents: number;
      idempotencyKey: string;
      currency?: string;
      description?: string;
      spaceId?: string;
      metadata?: Record<string, unknown>;
    },
  ): BillingAccountView & {
    account: BillingAccountView;
    ledgerEntry: BillingLedgerEntryView;
    replayed: boolean;
  } {
    const subject = this.resolveSubject(actorUserId, input.spaceId, {
      requireWrite: true,
      requireOwner: true,
    });
    return this.topupResolved(subject, input, 'user');
  }

  adminTopup(
    input: {
      ownerUserId?: string;
      spaceId?: string;
      amountCents: number;
      idempotencyKey: string;
      currency?: string;
      description?: string;
      metadata?: Record<string, unknown>;
    },
    actor?: AdminActor,
    onCommitInTx?: (
      tx: AdminAuditTx,
      result: BillingAccountView & {
        account: BillingAccountView;
        ledgerEntry: BillingLedgerEntryView;
        replayed: boolean;
      },
    ) => void,
  ): BillingAccountView & {
    account: BillingAccountView;
    ledgerEntry: BillingLedgerEntryView;
    replayed: boolean;
  } {
    const subject = this.resolveAdminSubject({
      ownerUserId: input.ownerUserId,
      spaceId: input.spaceId,
    });
    const actorMeta = resolveBillingAdminActorMeta(actor);
    return this.topupResolved(
      subject,
      {
        ...input,
        metadata: {
          ...(input.metadata ?? {}),
          ...actorMeta.metadata,
        },
      },
      actorMeta.actorType,
      onCommitInTx,
    );
  }

  private topupResolved(
    subject: { ownerUserId: string; actorUserId: string; spaceId: string | null },
    input: {
      amountCents: number;
      idempotencyKey: string;
      currency?: string;
      description?: string;
      metadata?: Record<string, unknown>;
    },
    actorType: BillingActorType,
    onCommitInTx?: (
      tx: AdminAuditTx,
      result: BillingAccountView & {
        account: BillingAccountView;
        ledgerEntry: BillingLedgerEntryView;
        replayed: boolean;
      },
    ) => void,
  ): BillingAccountView & {
    account: BillingAccountView;
    ledgerEntry: BillingLedgerEntryView;
    replayed: boolean;
  } {
    if (!Number.isInteger(input.amountCents) || input.amountCents <= 0) {
      throw new AppError({
        code: 'VALIDATION_ERROR',
        status: 400,
        message: 'amountCents must be a positive integer',
      });
    }
    const idempotencyKey = input.idempotencyKey.trim();
    if (!idempotencyKey) {
      throw new AppError({
        code: 'VALIDATION_ERROR',
        status: 400,
        message: 'idempotencyKey is required',
      });
    }

    const { ownerUserId, actorUserId, spaceId } = subject;

    return this.db.transaction(
      (tx) => {
        const account = this.ensureAccountRow(tx, ownerUserId);
        const currency = (input.currency ?? account.currency).trim().toUpperCase();
        if (currency !== account.currency) {
          throw new AppError({
            code: 'VALIDATION_ERROR',
            status: 400,
            message: `Currency mismatch: account uses ${account.currency}, got ${currency}`,
          });
        }

        const existingLedger = tx
          .select()
          .from(billingLedger)
          .where(
            and(
              eq(billingLedger.accountId, account.id),
              eq(billingLedger.idempotencyKey, idempotencyKey),
            ),
          )
          .get();

      if (existingLedger) {
        if (
          existingLedger.kind !== 'topup' ||
          existingLedger.amountCents !== input.amountCents ||
          existingLedger.currency !== currency
        ) {
          throw new AppError({
            code: 'VALIDATION_ERROR',
            status: 409,
            message: 'idempotencyKey already used with different topup parameters',
          });
        }
        const accountView = toAccountView(account);
        return {
          ...accountView,
          account: accountView,
          ledgerEntry: toLedgerView(existingLedger),
          replayed: true,
        };
      }

      const now = Math.max(Date.now(), account.updatedAtMs + 1);
      const newBalance = account.balanceCents + input.amountCents;
      const nextStatus: BillingAccountStatus =
        account.status === 'exhausted' &&
        (account.quotaLimitCents === null || account.usedThisPeriodCents < account.quotaLimitCents)
          ? 'active'
          : (account.status as BillingAccountStatus);

      tx.update(billingAccounts)
        .set({
          balanceCents: newBalance,
          status: nextStatus,
          updatedAtMs: now,
        })
        .where(eq(billingAccounts.id, account.id))
        .run();

      const ledgerId = newId('led');
      tx.insert(billingLedger)
        .values({
          id: ledgerId,
          accountId: account.id,
          ownerUserId,
          actorUserId,
          actorType,
          spaceId,
          kind: 'topup',
          amountCents: input.amountCents,
          balanceAfterCents: newBalance,
          currency,
          idempotencyKey,
          description: input.description?.trim() || 'Account balance top-up',
          metadataJson: JSON.stringify({
            ...(input.metadata ?? {}),
            actorType,
          }),
          createdAtMs: now,
        })
        .run();

      const updatedAccount = tx
        .select()
        .from(billingAccounts)
        .where(eq(billingAccounts.id, account.id))
        .get()!;
      const insertedLedger = tx
        .select()
        .from(billingLedger)
        .where(eq(billingLedger.id, ledgerId))
        .get()!;

      const accountView = toAccountView(updatedAccount);
      const result = {
        ...accountView,
        account: accountView,
        ledgerEntry: toLedgerView(insertedLedger),
        replayed: false,
      };
      onCommitInTx?.(tx, result);
      return result;
    },
    { behavior: 'immediate' },
    );
  }

  recordUsage(
    actorUserId: string,
    input: {
      spaceId?: string;
      sessionId?: string;
      kind?: UsageRecordKind;
      provider?: string;
      model?: string;
      inputTokens?: number;
      outputTokens?: number;
      sandboxSeconds?: number;
      costCents?: number;
      idempotencyKey?: string;
      description?: string;
    },
  ): BillingAccountView & {
    account: BillingAccountView;
    ledgerEntry: BillingLedgerEntryView;
    usageRecord: UsageRecordView;
    replayed: boolean;
  } {
    const subject = this.resolveSubject(actorUserId, input.spaceId, {
      requireWrite: true,
    });
    return this.recordUsageResolved(subject, input, 'user');
  }

  adminRecordUsage(
    input: {
      ownerUserId?: string;
      spaceId?: string;
      sessionId?: string;
      kind?: UsageRecordKind;
      provider?: string;
      model?: string;
      inputTokens?: number;
      outputTokens?: number;
      sandboxSeconds?: number;
      costCents?: number;
      idempotencyKey?: string;
      description?: string;
    },
    actor?: AdminActor,
    onCommitInTx?: (
      tx: AdminAuditTx,
      result: BillingAccountView & {
        account: BillingAccountView;
        ledgerEntry: BillingLedgerEntryView;
        usageRecord: UsageRecordView;
        replayed: boolean;
      },
    ) => void,
  ): BillingAccountView & {
    account: BillingAccountView;
    ledgerEntry: BillingLedgerEntryView;
    usageRecord: UsageRecordView;
    replayed: boolean;
  } {
    const subject = this.resolveAdminSubject({
      ownerUserId: input.ownerUserId,
      spaceId: input.spaceId,
    });
    const actorMeta = resolveBillingAdminActorMeta(actor);
    return this.recordUsageResolved(subject, input, actorMeta.actorType, actorMeta.metadata, onCommitInTx);
  }

  private recordUsageResolved(
    subject: { ownerUserId: string; actorUserId: string; spaceId: string | null },
    input: {
      sessionId?: string;
      kind?: UsageRecordKind;
      provider?: string;
      model?: string;
      inputTokens?: number;
      outputTokens?: number;
      sandboxSeconds?: number;
      costCents?: number;
      idempotencyKey?: string;
      description?: string;
    },
    actorType: BillingActorType,
    extraMetadata: Record<string, unknown> = {},
    onCommitInTx?: (
      tx: AdminAuditTx,
      result: BillingAccountView & {
        account: BillingAccountView;
        ledgerEntry: BillingLedgerEntryView;
        usageRecord: UsageRecordView;
        replayed: boolean;
      },
    ) => void,
  ): BillingAccountView & {
    account: BillingAccountView;
    ledgerEntry: BillingLedgerEntryView;
    usageRecord: UsageRecordView;
    replayed: boolean;
  } {
    const inputTokens = input.inputTokens ?? 0;
    const outputTokens = input.outputTokens ?? 0;
    const sandboxSeconds = input.sandboxSeconds ?? 0;
    if (
      !Number.isInteger(inputTokens) ||
      inputTokens < 0 ||
      !Number.isInteger(outputTokens) ||
      outputTokens < 0 ||
      !Number.isInteger(sandboxSeconds) ||
      sandboxSeconds < 0
    ) {
      throw new AppError({
        code: 'VALIDATION_ERROR',
        status: 400,
        message: 'Usage metrics must be non-negative integers',
      });
    }

    const costCents = computeUsageCostCents({
      costCents: input.costCents,
      inputTokens,
      outputTokens,
      sandboxSeconds,
    });
    if (!Number.isInteger(costCents) || costCents < 0) {
      throw new AppError({
        code: 'VALIDATION_ERROR',
        status: 400,
        message: 'costCents must be a non-negative integer',
      });
    }

    const kind = inferUsageKind({
      kind: input.kind,
      inputTokens,
      outputTokens,
      sandboxSeconds,
    });
    const idempotencyKey = input.idempotencyKey?.trim() || null;

    const { ownerUserId, actorUserId, spaceId } = subject;

    return this.db.transaction(
      (tx) => {
        const account = this.ensureAccountRow(tx, ownerUserId);

      if (idempotencyKey) {
        const existingUsage = tx
          .select()
          .from(usageRecords)
          .where(
            and(
              eq(usageRecords.accountId, account.id),
              eq(usageRecords.idempotencyKey, idempotencyKey),
            ),
          )
          .get();

        if (existingUsage) {
          if (existingUsage.costCents !== costCents) {
            throw new AppError({
              code: 'VALIDATION_ERROR',
              status: 409,
              message: 'idempotencyKey already used with different usage cost',
            });
          }
          const existingLedger = existingUsage.ledgerId
            ? tx
                .select()
                .from(billingLedger)
                .where(eq(billingLedger.id, existingUsage.ledgerId))
                .get()!
            : tx
                .select()
                .from(billingLedger)
                .where(
                  and(
                    eq(billingLedger.accountId, account.id),
                    eq(billingLedger.idempotencyKey, idempotencyKey),
                  ),
                )
                .get()!;
          const accountView = toAccountView(account);
          return {
            ...accountView,
            account: accountView,
            ledgerEntry: toLedgerView(existingLedger),
            usageRecord: toUsageView(existingUsage),
            replayed: true,
          };
        }
      }

      // Fail-closed: check account status, balance, and period quota before deducting.
      if (account.status !== 'active') {
        throw new AppError({
          code: 'QUOTA_EXCEEDED',
          status: 402,
          message: `Billing account is ${account.status}`,
        });
      }
      if (account.balanceCents < costCents) {
        throw new AppError({
          code: 'QUOTA_EXCEEDED',
          status: 402,
          message: `Insufficient billing balance (${account.balanceCents} cents available, ${costCents} cents required)`,
          details: {
            balanceCents: account.balanceCents,
            requiredCents: costCents,
          },
        });
      }
      if (
        account.quotaLimitCents !== null &&
        account.usedThisPeriodCents + costCents > account.quotaLimitCents
      ) {
        throw new AppError({
          code: 'QUOTA_EXCEEDED',
          status: 402,
          message: `Period quota limit (${account.quotaLimitCents} cents) exceeded`,
          details: {
            quotaLimitCents: account.quotaLimitCents,
            usedThisPeriodCents: account.usedThisPeriodCents,
            requiredCents: costCents,
          },
        });
      }

      const now = Math.max(Date.now(), account.updatedAtMs + 1);
      const newBalance = account.balanceCents - costCents;
      const newUsed = account.usedThisPeriodCents + costCents;

      tx.update(billingAccounts)
        .set({
          balanceCents: newBalance,
          usedThisPeriodCents: newUsed,
          updatedAtMs: now,
        })
        .where(eq(billingAccounts.id, account.id))
        .run();

      const ledgerId = newId('led');
      const usageId = newId('usg');
      tx.insert(billingLedger)
        .values({
          id: ledgerId,
          accountId: account.id,
          ownerUserId,
          actorUserId,
          actorType,
          spaceId,
          kind: 'usage',
          amountCents: -costCents,
          balanceAfterCents: newBalance,
          currency: account.currency,
          idempotencyKey,
          description:
            input.description?.trim() ||
            `Usage charge (${kind}${input.model ? `:${input.model}` : ''})`,
          metadataJson: JSON.stringify({
            ...extraMetadata,
            usageId,
            actorType,
            kind,
            provider: input.provider ?? null,
            model: input.model ?? null,
            inputTokens,
            outputTokens,
            sandboxSeconds,
            sessionId: input.sessionId ?? null,
          }),
          createdAtMs: now,
        })
        .run();

      tx.insert(usageRecords)
        .values({
          id: usageId,
          accountId: account.id,
          ownerUserId,
          actorUserId,
          actorType,
          spaceId,
          sessionId: input.sessionId ?? null,
          ledgerId,
          kind,
          provider: input.provider ?? null,
          model: input.model ?? null,
          inputTokens,
          outputTokens,
          sandboxSeconds,
          costCents,
          idempotencyKey,
          createdAtMs: now,
        })
        .run();

      const updatedAccount = tx
        .select()
        .from(billingAccounts)
        .where(eq(billingAccounts.id, account.id))
        .get()!;
      const insertedLedger = tx
        .select()
        .from(billingLedger)
        .where(eq(billingLedger.id, ledgerId))
        .get()!;
      const insertedUsage = tx
        .select()
        .from(usageRecords)
        .where(eq(usageRecords.id, usageId))
        .get()!;

      const accountView = toAccountView(updatedAccount);
      const result = {
        ...accountView,
        account: accountView,
        ledgerEntry: toLedgerView(insertedLedger),
        usageRecord: toUsageView(insertedUsage),
        replayed: false,
      };
      onCommitInTx?.(tx, result);
      return result;
    },
    { behavior: 'immediate' },
    );
  }

  updateQuota(
    actorUserId: string,
    input: {
      spaceId?: string;
      quotaLimitCents?: number | null;
      status?: BillingAccountStatus;
      resetPeriodUsage?: boolean;
    },
  ): BillingAccountView {
    const { ownerUserId } = this.resolveSubject(actorUserId, input.spaceId, {
      requireWrite: true,
      requireOwner: true,
    });
    return this.updateQuotaResolved(ownerUserId, input);
  }

  adminUpdateQuota(
    input: {
      ownerUserId?: string;
      spaceId?: string;
      quotaLimitCents?: number | null;
      status?: BillingAccountStatus;
      resetPeriodUsage?: boolean;
      reason?: string;
    },
    actor?: AdminActor,
    onCommitInTx?: (tx: AdminAuditTx, account: BillingAccountView) => void,
  ): BillingAccountView {
    const subject = this.resolveAdminSubject({
      ownerUserId: input.ownerUserId,
      spaceId: input.spaceId,
    });
    const actorMeta = resolveBillingAdminActorMeta(actor);
    return this.updateQuotaResolved(
      subject.ownerUserId,
      input,
      {
        spaceId: subject.spaceId,
        auditActorType: actorMeta.actorType,
        auditMetadata: actorMeta.metadata,
        description: input.reason?.trim() || 'Admin quota/status update',
      },
      onCommitInTx,
    );
  }

  private updateQuotaResolved(
    ownerUserId: string,
    input: {
      quotaLimitCents?: number | null;
      status?: BillingAccountStatus;
      resetPeriodUsage?: boolean;
    },
    auditOptions?: {
      spaceId: string | null;
      auditActorType: 'admin_token' | 'admin_user';
      auditMetadata: Record<string, unknown>;
      description: string;
    },
    onCommitInTx?: (tx: AdminAuditTx, account: BillingAccountView) => void,
  ): BillingAccountView {
    if (
      input.quotaLimitCents !== undefined &&
      input.quotaLimitCents !== null &&
      (!Number.isInteger(input.quotaLimitCents) || input.quotaLimitCents < 0)
    ) {
      throw new AppError({
        code: 'VALIDATION_ERROR',
        status: 400,
        message: 'quotaLimitCents must be null or a non-negative integer',
      });
    }

    return this.db.transaction(
      (tx) => {
        const account = this.ensureAccountRow(tx, ownerUserId);
      const now = Date.now();
      const nextQuota =
        input.quotaLimitCents !== undefined ? input.quotaLimitCents : account.quotaLimitCents;
      const nextStatus = input.status ?? (account.status as BillingAccountStatus);
      const nextUsed = input.resetPeriodUsage ? 0 : account.usedThisPeriodCents;
      const nextPeriodStart = input.resetPeriodUsage ? now : account.periodStartMs;

      tx.update(billingAccounts)
        .set({
          quotaLimitCents: nextQuota,
          status: nextStatus,
          usedThisPeriodCents: nextUsed,
          periodStartMs: nextPeriodStart,
          updatedAtMs: now,
        })
        .where(eq(billingAccounts.id, account.id))
        .run();

      const updated = tx
        .select()
        .from(billingAccounts)
        .where(eq(billingAccounts.id, account.id))
        .get()!;

      if (auditOptions) {
        tx.insert(billingLedger)
          .values({
            id: newId('led'),
            accountId: updated.id,
            ownerUserId,
            actorUserId: ownerUserId,
            actorType: auditOptions.auditActorType,
            spaceId: auditOptions.spaceId,
            kind: 'adjustment',
            amountCents: 0,
            balanceAfterCents: updated.balanceCents,
            currency: updated.currency,
            idempotencyKey: `quota:${newId('qta')}`,
            description: auditOptions.description,
            metadataJson: JSON.stringify({
              ...auditOptions.auditMetadata,
              previousQuotaLimitCents: account.quotaLimitCents,
              nextQuotaLimitCents: nextQuota,
              previousStatus: account.status,
              nextStatus,
              resetPeriodUsage: Boolean(input.resetPeriodUsage),
              previousUsedThisPeriodCents: account.usedThisPeriodCents,
              nextUsedThisPeriodCents: nextUsed,
            }),
            createdAtMs: now,
          })
          .run();
      }

      const view = toAccountView(updated);
      onCommitInTx?.(tx, view);
      return view;
    },
    { behavior: 'immediate' },
    );
  }

  findSandboxUsageByIdempotencyKeyInTx(
    tx: Pick<SqliteDb, 'select' | 'insert'>,
    ownerUserId: string,
    idempotencyKey: string,
  ): { account: typeof billingAccounts.$inferSelect; existingUsage: typeof usageRecords.$inferSelect | null } {
    const account = this.ensureAccountRow(tx, ownerUserId);
    const existingUsage =
      tx
        .select()
        .from(usageRecords)
        .where(
          and(
            eq(usageRecords.accountId, account.id),
            eq(usageRecords.idempotencyKey, idempotencyKey),
          ),
        )
        .get() ?? null;
    return { account, existingUsage };
  }

  /**
   * Settle cloud sandbox compute usage (included or overage) directly inside an existing transaction.
   * Idempotent by (accountId, idempotencyKey). Uses cumulative overage delta billing and respects
   * balance >= 0 and quotaLimitCents; marks exhausted when cap/balance cannot cover the next 1x minute.
   */
  chargeSandboxOverageInTx(
    tx: Pick<SqliteDb, 'select' | 'insert' | 'update'>,
    input: {
      ownerUserId: string;
      actorUserId: string;
      spaceId: string;
      runnerId: string;
      machineSize: string;
      durationSeconds: number;
      normalizedMinutes: number;
      overageMinutes: number;
      prevOverageMinutes?: number;
      prevOverageBilledCents?: number;
      overrideRawDeltaCents?: number;
      overrideNext1MinDeltaCents?: number;
      sliceEndedAtMs?: number;
      idempotencyKey: string;
      nowMs?: number;
    },
  ): {
    costCents: number;
    rawDeltaCents: number;
    nextOverageMinutes: number;
    nextOverageBilledCents: number;
    currency: string;
    exhausted: boolean;
    replayed: boolean;
  } {
    const { account, existingUsage } = this.findSandboxUsageByIdempotencyKeyInTx(
      tx,
      input.ownerUserId,
      input.idempotencyKey,
    );
    const prevOverageMinutes = Math.max(0, Math.trunc(input.prevOverageMinutes ?? 0));
    const prevOverageBilledCents = Math.max(0, Math.trunc(input.prevOverageBilledCents ?? 0));
    if (existingUsage) {
      return {
        costCents: existingUsage.costCents,
        rawDeltaCents: existingUsage.costCents,
        nextOverageMinutes: prevOverageMinutes,
        nextOverageBilledCents: prevOverageBilledCents,
        currency: account.currency,
        exhausted: account.status !== 'active',
        replayed: true,
      };
    }

    const now = input.nowMs ?? Date.now();
    const deltaInfo =
      input.overageMinutes > 0
        ? computeOverageDeltaCents(
            prevOverageMinutes,
            input.overageMinutes,
            prevOverageBilledCents,
            account.currency,
          )
        : {
            nextOverageMinutes: prevOverageMinutes,
            targetCumulativeCents: prevOverageBilledCents,
            deltaCents: 0,
          };
    const rawDeltaCents =
      input.overrideRawDeltaCents !== undefined
        ? Math.max(0, Math.trunc(input.overrideRawDeltaCents))
        : deltaInfo.deltaCents;
    const nextOverageMinutes = deltaInfo.nextOverageMinutes;
    const nextOverageBilledCents = prevOverageBilledCents + deltaInfo.deltaCents;

    const balanceHeadroom = Math.max(0, account.balanceCents);
    const quotaHeadroom =
      account.quotaLimitCents !== null
        ? Math.max(0, account.quotaLimitCents - account.usedThisPeriodCents)
        : Number.POSITIVE_INFINITY;
    const costCents = Math.min(rawDeltaCents, balanceHeadroom, quotaHeadroom);
    const newBalance = account.balanceCents - costCents;
    const newUsed = account.usedThisPeriodCents + costCents;
    const nextQuotaHeadroom =
      account.quotaLimitCents !== null
        ? Math.max(0, account.quotaLimitCents - newUsed)
        : Number.POSITIVE_INFINITY;
    const machineMultiplier =
      SANDBOX_MACHINE_SPECS[normalizeMachineSize(input.machineSize)].minuteMultiplier;
    const next1MinDelta =
      input.overrideNext1MinDeltaCents !== undefined
        ? Math.max(0, Math.trunc(input.overrideNext1MinDeltaCents))
        : input.overageMinutes > 0
          ? computeOverageDeltaCents(
              nextOverageMinutes,
              machineMultiplier,
              nextOverageBilledCents,
              account.currency,
            ).deltaCents
          : 0;
    const hitExhaustion =
      (input.overageMinutes > 0 || rawDeltaCents > 0) &&
      (costCents < rawDeltaCents ||
        next1MinDelta > Math.min(Math.max(0, newBalance), nextQuotaHeadroom));
    const nextStatus: BillingAccountStatus =
      hitExhaustion && account.status === 'active'
        ? 'exhausted'
        : (account.status as BillingAccountStatus);

    if (costCents > 0 || nextStatus !== account.status) {
      tx.update(billingAccounts)
        .set({
          balanceCents: newBalance,
          usedThisPeriodCents: newUsed,
          status: nextStatus,
          updatedAtMs: now,
        })
        .where(eq(billingAccounts.id, account.id))
        .run();
    }

    const usageId = newId('usg');
    let ledgerId: string | null = null;
    if (costCents > 0) {
      ledgerId = newId('led');
      tx.insert(billingLedger)
        .values({
          id: ledgerId,
          accountId: account.id,
          ownerUserId: input.ownerUserId,
          actorUserId: input.actorUserId,
          actorType: 'system',
          spaceId: input.spaceId,
          kind: 'usage',
          amountCents: -costCents,
          balanceAfterCents: newBalance,
          currency: account.currency,
          idempotencyKey: input.idempotencyKey,
          description: `Cloud sandbox overage (${input.machineSize}, ${input.overageMinutes} min)`,
          metadataJson: JSON.stringify({
            usageId,
            actorType: 'system',
            kind: 'sandbox_time',
            runnerId: input.runnerId,
            machineSize: input.machineSize,
            durationSeconds: input.durationSeconds,
            normalizedMinutes: input.normalizedMinutes,
            overageMinutes: input.overageMinutes,
            prevOverageMinutes,
            nextOverageMinutes,
            rawDeltaCents,
            chargedCostCents: costCents,
          }),
          createdAtMs: now,
        })
        .run();
    }

    tx.insert(usageRecords)
      .values({
        id: usageId,
        accountId: account.id,
        ownerUserId: input.ownerUserId,
        actorUserId: input.actorUserId,
        actorType: 'system',
        spaceId: input.spaceId,
        sessionId: null,
        ledgerId,
        kind: 'sandbox_time',
        provider: null,
        model: null,
        inputTokens: 0,
        outputTokens: 0,
        sandboxSeconds: input.durationSeconds,
        costCents,
        sliceEndedAtMs: input.sliceEndedAtMs ?? null,
        idempotencyKey: input.idempotencyKey,
        createdAtMs: now,
      })
      .run();

    return {
      costCents,
      rawDeltaCents,
      nextOverageMinutes,
      nextOverageBilledCents,
      currency: account.currency,
      exhausted: nextStatus !== 'active',
      replayed: false,
    };
  }
}
