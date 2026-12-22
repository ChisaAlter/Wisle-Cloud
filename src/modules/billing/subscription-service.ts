import { createHash, randomBytes } from 'node:crypto';
import { and, asc, desc, eq, inArray, or } from 'drizzle-orm';
import type { WisleCloudConfig } from '../../config.js';
import type { SqliteDb } from '../../db/index.js';
import {
  billingLedger,
  credentials,
  pendingSandboxSettlements,
  redemptionCodes,
  sessionBundles,
  spaceAttachmentBlobs,
  spaceRuntimes,
  spaces,
  subscriptionPeriods,
  subscriptionRedemptions,
  subscriptions,
  users,
} from '../../db/schema.js';
import { AppError } from '../../shared/errors.js';
import type { AdminAuditTx } from '../admin/audit.js';
import type { AdminActor } from '../admin/types.js';
import { IdentityService, newId } from '../identity/service.js';
import {
  computeOverageDeltaCents,
  computeSandboxNormalizedMinutes,
  getMachineSpec,
  listMachineSpecs,
  listPublicPlans,
  normalizeMachineSize,
  normalizePlanId,
  PLAN_TIER_RANK,
  resolveSubscriptionPlan,
  SANDBOX_MACHINE_SPECS,
  type FreeBetaPlanOverride,
  type SandboxMachineSize,
  type SandboxMachineSpec,
  type SubscriptionPlanId,
  type SubscriptionPlanSpec,
} from './plans.js';
import type { BillingService } from './service.js';

const MS_PER_DAY = 86_400_000;
const CODE_ALPHABET = '23456789ABCDEFGHJKLMNPQRSTUVWXYZ';

export interface SubscriptionSummaryView {
  subscriptionId: string;
  ownerUserId: string;
  planId: SubscriptionPlanId;
  planName: string;
  status: string;
  billingCycle: string;
  source: string;
  includedComputeMinutes: number;
  usedComputeMinutes: number;
  remainingComputeMinutes: number;
  currentPeriodStartMs: number;
  currentPeriodEndMs: number | null;
  activeSandboxes: number;
  maxConcurrentSandboxes: number;
  allowedMachineSizes: SandboxMachineSize[];
  defaultMachineSize: SandboxMachineSize | null;
  sandboxDiskGb: number;
  bundleStorageGb: number;
  allowCloudSandbox: boolean;
  allowHandoff: boolean;
  allowBundleSync: boolean;
  maxSyncedCredentials: number;
  enforcementEnabled: boolean;
  paidBillingEnabled: boolean;
}

export interface RedemptionCodeMetaView {
  id: string;
  codeHash: string;
  codeHint: string;
  planId: 'pro' | 'max';
  durationDays: number;
  maxRedemptions: number;
  redeemedCount: number;
  disabled: boolean;
  expiresAtMs: number | null;
  note: string | null;
  createdAtMs: number;
  updatedAtMs: number;
}

export interface GeneratedRedemptionCodeView extends RedemptionCodeMetaView {
  code: string;
}

export interface RedemptionRecordView {
  id: string;
  codeHash: string;
  planId: 'pro' | 'max';
  durationDays: number;
  grantedMinutes: number;
  action: 'activate' | 'extend' | 'upgrade';
  createdAtMs: number;
}

export interface SandboxUsageSettlementResult {
  normalizedMinutes: number;
  deductedIncludedMinutes: number;
  overageMinutes: number;
  overageCostCents: number;
  currency: string;
  committedEndedAtMs: number;
  exhausted?: boolean;
  replayed?: boolean;
}

export interface PendingSandboxSettlementRecord {
  idempotencyKey: string;
  spaceId: string;
  runnerId: string;
  executionOwnerId: string;
  actorUserId: string;
  machineSize: SandboxMachineSize;
  startedAtMs: number;
  endedAtMs: number;
  durationSeconds: number;
  reason: string;
  billingRunId: string;
  sliceSeq: number;
  entitlementPeriodStartMs: number | null;
  attempts: number;
  lastError: string | null;
  createdAtMs: number;
  updatedAtMs: number;
}

export interface EntitlementChangeHooks {
  onBeforeChange?: (ownerUserId: string, effectiveAtMs: number) => void | Promise<void>;
  onAfterChange?: (ownerUserId: string, newPeriodStartMs: number) => void | Promise<void>;
}

export function comparePendingSettlementOrder(
  a: {
    executionOwnerId: string;
    startedAtMs: number;
    endedAtMs: number;
    billingRunId?: string | null;
    sliceSeq?: number | null;
    idempotencyKey: string;
  },
  b: {
    executionOwnerId: string;
    startedAtMs: number;
    endedAtMs: number;
    billingRunId?: string | null;
    sliceSeq?: number | null;
    idempotencyKey: string;
  },
): number {
  if (a.executionOwnerId !== b.executionOwnerId) {
    return a.executionOwnerId < b.executionOwnerId ? -1 : 1;
  }
  const startDiff = a.startedAtMs - b.startedAtMs;
  if (startDiff !== 0) return startDiff;
  const endDiff = a.endedAtMs - b.endedAtMs;
  if (endDiff !== 0) return endDiff;
  const aRun = a.billingRunId ?? '';
  const bRun = b.billingRunId ?? '';
  if (aRun !== bRun) {
    return aRun < bRun ? -1 : 1;
  }
  const seqDiff = (a.sliceSeq ?? 0) - (b.sliceSeq ?? 0);
  if (seqDiff !== 0) return seqDiff;
  if (a.idempotencyKey !== b.idempotencyKey) {
    return a.idempotencyKey < b.idempotencyKey ? -1 : 1;
  }
  return 0;
}

export function hashRedemptionCode(rawCode: string): string {
  const normalized = rawCode.trim().toUpperCase();
  return createHash('sha256').update(normalized, 'utf8').digest('hex');
}

function generatePlaintextRedemptionCode(planId: 'pro' | 'max'): string {
  const bytes = randomBytes(16);
  const chars: string[] = [];
  for (let i = 0; i < 16; i += 1) {
    chars.push(CODE_ALPHABET[bytes[i]! % CODE_ALPHABET.length]!);
  }
  const tag = planId.toUpperCase();
  return `WSL-${tag}-${chars.slice(0, 4).join('')}-${chars.slice(4, 8).join('')}-${chars.slice(8, 12).join('')}-${chars.slice(12, 16).join('')}`;
}

function toCodeMetaView(row: typeof redemptionCodes.$inferSelect): RedemptionCodeMetaView {
  return {
    id: row.id,
    codeHash: row.codeHash,
    codeHint: row.codeHint,
    planId: row.planId === 'max' ? 'max' : 'pro',
    durationDays: row.durationDays,
    maxRedemptions: row.maxRedemptions,
    redeemedCount: row.redeemedCount,
    disabled: Boolean(row.disabled),
    expiresAtMs: row.expiresAtMs ?? null,
    note: row.note ?? null,
    createdAtMs: row.createdAtMs,
    updatedAtMs: row.updatedAtMs,
  };
}

export class SubscriptionService {
  private readonly now: () => number;
  private getActiveSandboxesCount?: (ownerUserId: string) => number;
  private entitlementHooks?: EntitlementChangeHooks;
  private readonly ownerOpChains = new Map<string, Promise<void>>();

  constructor(
    private readonly config: WisleCloudConfig,
    private readonly db: SqliteDb,
    private readonly identity: IdentityService,
    private readonly billing: BillingService,
    options: {
      now?: () => number;
      getActiveSandboxesCount?: (ownerUserId: string) => number;
      entitlementHooks?: EntitlementChangeHooks;
    } = {},
  ) {
    this.now = options.now ?? Date.now;
    this.getActiveSandboxesCount = options.getActiveSandboxesCount;
    this.entitlementHooks = options.entitlementHooks;
  }

  /**
   * Serialize period-transition operations and slice settlements per subscription owner.
   * Global lock order: ownerLock(ownerUserId) -> spaceLock(spaceId).
   */
  async runWithOwnerLock<T>(ownerUserId: string, fn: () => Promise<T>): Promise<T> {
    const prev = this.ownerOpChains.get(ownerUserId) ?? Promise.resolve();
    let release!: () => void;
    const next = new Promise<void>((resolve) => {
      release = resolve;
    });
    const tail = prev.then(
      () => next,
      () => next,
    );
    this.ownerOpChains.set(ownerUserId, tail);
    await prev;
    try {
      return await fn();
    } finally {
      release();
      if (this.ownerOpChains.get(ownerUserId) === tail) {
        this.ownerOpChains.delete(ownerUserId);
      }
    }
  }

  setActiveSandboxesCounter(fn: (ownerUserId: string) => number): void {
    this.getActiveSandboxesCount = fn;
  }

  setEntitlementChangeHooks(hooks: EntitlementChangeHooks): void {
    this.entitlementHooks = hooks;
  }

  enqueuePendingSettlement(
    input: Omit<
      PendingSandboxSettlementRecord,
      'attempts' | 'lastError' | 'createdAtMs' | 'updatedAtMs'
    >,
  ): void {
    const spaceExists = this.db
      .select({ id: spaces.id })
      .from(spaces)
      .where(eq(spaces.id, input.spaceId))
      .get();
    const ownerExists = this.db
      .select({ id: users.id })
      .from(users)
      .where(eq(users.id, input.executionOwnerId))
      .get();
    if (!spaceExists || !ownerExists) {
      return;
    }
    const actorExists =
      input.actorUserId === input.executionOwnerId
        ? ownerExists
        : this.db
            .select({ id: users.id })
            .from(users)
            .where(eq(users.id, input.actorUserId))
            .get();
    const effectiveActorUserId = actorExists ? input.actorUserId : input.executionOwnerId;

    const now = this.now();
    this.db
      .insert(pendingSandboxSettlements)
      .values({
        idempotencyKey: input.idempotencyKey,
        spaceId: input.spaceId,
        runnerId: input.runnerId,
        executionOwnerId: input.executionOwnerId,
        actorUserId: effectiveActorUserId,
        machineSize: input.machineSize,
        startedAtMs: input.startedAtMs,
        endedAtMs: input.endedAtMs,
        durationSeconds: input.durationSeconds,
        reason: input.reason,
        billingRunId: input.billingRunId,
        sliceSeq: input.sliceSeq,
        entitlementPeriodStartMs: input.entitlementPeriodStartMs,
        attempts: 0,
        lastError: null,
        createdAtMs: now,
        updatedAtMs: now,
      })
      .onConflictDoNothing({
        target: pendingSandboxSettlements.idempotencyKey,
      })
      .run();
  }

  private toPendingSettlementRecord(
    row: typeof pendingSandboxSettlements.$inferSelect,
  ): PendingSandboxSettlementRecord {
    return {
      idempotencyKey: row.idempotencyKey,
      spaceId: row.spaceId,
      runnerId: row.runnerId,
      executionOwnerId: row.executionOwnerId,
      actorUserId: row.actorUserId,
      machineSize: normalizeMachineSize(row.machineSize),
      startedAtMs: row.startedAtMs,
      endedAtMs: row.endedAtMs,
      durationSeconds: row.durationSeconds,
      reason: row.reason,
      billingRunId: row.billingRunId,
      sliceSeq: row.sliceSeq,
      entitlementPeriodStartMs: row.entitlementPeriodStartMs ?? null,
      attempts: row.attempts,
      lastError: row.lastError ?? null,
      createdAtMs: row.createdAtMs,
      updatedAtMs: row.updatedAtMs,
    };
  }

  listPendingSettlements(): PendingSandboxSettlementRecord[] {
    const rows = this.db.select().from(pendingSandboxSettlements).all();
    rows.sort(comparePendingSettlementOrder);
    return rows.map((row) => this.toPendingSettlementRecord(row));
  }

  listPendingSettlementsForOwner(ownerUserId: string): PendingSandboxSettlementRecord[] {
    const rows = this.db
      .select()
      .from(pendingSandboxSettlements)
      .where(eq(pendingSandboxSettlements.executionOwnerId, ownerUserId))
      .all();
    rows.sort(comparePendingSettlementOrder);
    return rows.map((row) => this.toPendingSettlementRecord(row));
  }

  getPendingCoverageForRun(
    spaceId: string,
    billingRunId: string,
  ): { maxEndedAtMs: number | null; maxSliceSeq: number; hasPending: boolean } {
    if (!billingRunId) {
      return { maxEndedAtMs: null, maxSliceSeq: 0, hasPending: false };
    }
    const rows = this.db
      .select({
        endedAtMs: pendingSandboxSettlements.endedAtMs,
        sliceSeq: pendingSandboxSettlements.sliceSeq,
      })
      .from(pendingSandboxSettlements)
      .where(
        and(
          eq(pendingSandboxSettlements.spaceId, spaceId),
          eq(pendingSandboxSettlements.billingRunId, billingRunId),
        ),
      )
      .all();
    if (rows.length === 0) {
      return { maxEndedAtMs: null, maxSliceSeq: 0, hasPending: false };
    }
    let maxEndedAtMs = rows[0]!.endedAtMs;
    let maxSliceSeq = rows[0]!.sliceSeq ?? 0;
    for (const row of rows) {
      if (row.endedAtMs > maxEndedAtMs) maxEndedAtMs = row.endedAtMs;
      if ((row.sliceSeq ?? 0) > maxSliceSeq) maxSliceSeq = row.sliceSeq ?? 0;
    }
    return {
      maxEndedAtMs,
      maxSliceSeq,
      hasPending: true,
    };
  }

  recordPendingSettlementFailure(idempotencyKey: string, errorMessage: string): void {
    try {
      const existing = this.db
        .select()
        .from(pendingSandboxSettlements)
        .where(eq(pendingSandboxSettlements.idempotencyKey, idempotencyKey))
        .get();
      if (!existing) return;
      this.db
        .update(pendingSandboxSettlements)
        .set({
          attempts: existing.attempts + 1,
          lastError: errorMessage.slice(0, 500),
          updatedAtMs: this.now(),
        })
        .where(eq(pendingSandboxSettlements.idempotencyKey, idempotencyKey))
        .run();
    } catch {
      // Preserve existing failure context when DB itself is degraded
    }
  }

  private isFreeBetaActive(): boolean {
    return this.config.freeCloudSandboxMinutes > 0;
  }

  private getFreeBetaCycleMs(): number {
    return Math.max(1, this.config.freeCloudSandboxCycleDays) * MS_PER_DAY;
  }

  private resolveFreeBetaOverride(): FreeBetaPlanOverride | undefined {
    return this.isFreeBetaActive()
      ? {
          includedComputeMinutes: this.config.freeCloudSandboxMinutes,
          machineSize: this.config.freeCloudSandboxMachineSize,
        }
      : undefined;
  }

  private resolvePlanSpec(planId: SubscriptionPlanId): SubscriptionPlanSpec {
    return resolveSubscriptionPlan(planId, this.resolveFreeBetaOverride());
  }

  private resolveNextCycleWindow(boundaryEndMs: number, nowMs: number): {
    nextStart: number;
    nextEnd: number;
  } {
    const cycleMs = this.getFreeBetaCycleMs();
    const offsetCycles = nowMs > boundaryEndMs ? Math.floor((nowMs - boundaryEndMs) / cycleMs) : 0;
    const nextStart = boundaryEndMs + offsetCycles * cycleMs;
    return { nextStart, nextEnd: nextStart + cycleMs };
  }

  getPublicCatalog(): {
    plans: SubscriptionPlanSpec[];
    machineSizes: SandboxMachineSpec[];
    enforcementEnabled: boolean;
    paidBillingEnabled: boolean;
  } {
    if (!this.config.paidBillingEnabled && this.isFreeBetaActive()) {
      return {
        plans: [this.resolvePlanSpec('free')],
        machineSizes: [getMachineSpec(this.config.freeCloudSandboxMachineSize)],
        enforcementEnabled: this.config.subscriptionEnforce,
        paidBillingEnabled: false,
      };
    }
    return {
      plans: listPublicPlans().map((plan) =>
        plan.id === 'free' ? this.resolvePlanSpec('free') : plan,
      ),
      machineSizes: listMachineSpecs(),
      enforcementEnabled: this.config.subscriptionEnforce,
      paidBillingEnabled: this.config.paidBillingEnabled,
    };
  }

  private countActiveSandboxesFallback(ownerUserId: string): number {
    try {
      const rows = this.db
        .select({ spaceId: spaceRuntimes.spaceId, state: spaceRuntimes.state })
        .from(spaceRuntimes)
        .where(
          and(
            eq(spaceRuntimes.executionOwnerId, ownerUserId),
            eq(spaceRuntimes.executionMode, 'cloud_sandbox'),
          ),
        )
        .all();
      return rows.filter((r) => r.state === 'running' || r.state === 'starting').length;
    } catch {
      return 0;
    }
  }

  private getActiveSandboxCount(ownerUserId: string): number {
    if (this.getActiveSandboxesCount) {
      return this.getActiveSandboxesCount(ownerUserId);
    }
    return this.countActiveSandboxesFallback(ownerUserId);
  }

  private toSummaryView(row: typeof subscriptions.$inferSelect): SubscriptionSummaryView {
    const planId = normalizePlanId(row.planId);
    const plan = this.resolvePlanSpec(planId);
    const included = Math.max(0, row.includedComputeMinutes);
    const used = Math.max(0, row.usedComputeMinutes);
    return {
      subscriptionId: row.id,
      ownerUserId: row.ownerUserId,
      planId,
      planName: plan.name,
      status: row.status,
      billingCycle: row.billingCycle,
      source: row.source,
      includedComputeMinutes: included,
      usedComputeMinutes: used,
      remainingComputeMinutes: Math.max(0, included - used),
      currentPeriodStartMs: row.currentPeriodStartMs,
      currentPeriodEndMs: row.currentPeriodEndMs ?? null,
      activeSandboxes: this.getActiveSandboxCount(row.ownerUserId),
      maxConcurrentSandboxes: plan.maxConcurrentSandboxes,
      allowedMachineSizes: plan.allowedMachineSizes,
      defaultMachineSize: plan.defaultMachineSize,
      sandboxDiskGb: plan.sandboxDiskGb,
      bundleStorageGb: plan.bundleStorageGb,
      allowCloudSandbox: plan.allowCloudSandbox,
      allowHandoff: plan.allowHandoff,
      allowBundleSync: plan.allowBundleSync,
      maxSyncedCredentials: plan.maxSyncedCredentials,
      enforcementEnabled: this.config.subscriptionEnforce,
      paidBillingEnabled: this.config.paidBillingEnabled,
    };
  }

  private archivePeriodInTx(
    tx: Pick<SqliteDb, 'insert'>,
    existing: typeof subscriptions.$inferSelect,
    opts: {
      periodEndMs: number;
      usedComputeMinutes?: number;
      archivedAtMs: number;
    },
  ): void {
    const safeEndMs = Math.max(existing.currentPeriodStartMs, opts.periodEndMs);
    tx.insert(subscriptionPeriods)
      .values({
        id: newId('subp'),
        ownerUserId: existing.ownerUserId,
        subscriptionId: existing.id,
        planId: existing.planId,
        includedComputeMinutes: existing.includedComputeMinutes,
        usedComputeMinutes: opts.usedComputeMinutes ?? existing.usedComputeMinutes,
        overageMinutes: existing.overageMinutesInPeriod,
        overageBilledCents: existing.overageBilledCentsInPeriod,
        periodStartMs: existing.currentPeriodStartMs,
        periodEndMs: safeEndMs,
        archivedAtMs: opts.archivedAtMs,
      })
      .run();
  }

  private ensureAndNormalizeInTx(
    tx: Pick<SqliteDb, 'select' | 'insert' | 'update'>,
    ownerUserId: string,
    nowMs = this.now(),
  ): typeof subscriptions.$inferSelect {
    let existing = tx
      .select()
      .from(subscriptions)
      .where(eq(subscriptions.ownerUserId, ownerUserId))
      .get();

    if (!existing) {
      const user = this.identity.getUserById(ownerUserId);
      if (!user) {
        throw new AppError({
          code: 'AUTH_INVALID_CREDENTIALS',
          status: 401,
          message: 'Subscription owner account does not exist',
        });
      }
      const freeBeta = this.isFreeBetaActive();
      tx.insert(subscriptions)
        .values({
          id: newId('sub'),
          ownerUserId,
          planId: 'free',
          status: 'active',
          billingCycle: freeBeta ? 'monthly' : 'none',
          source: freeBeta ? 'free_beta_trial' : 'default',
          includedComputeMinutes: freeBeta ? this.config.freeCloudSandboxMinutes : 0,
          usedComputeMinutes: 0,
          overageMinutesInPeriod: 0,
          overageBilledCentsInPeriod: 0,
          currentPeriodStartMs: nowMs,
          currentPeriodEndMs: freeBeta ? nowMs + this.getFreeBetaCycleMs() : null,
          externalOrderId: null,
          note: null,
          createdAtMs: nowMs,
          updatedAtMs: nowMs,
        })
        .onConflictDoNothing()
        .run();

      existing = tx
        .select()
        .from(subscriptions)
        .where(eq(subscriptions.ownerUserId, ownerUserId))
        .get()!;
    }

    const isPaid = existing.planId !== 'free';
    const isExpired =
      existing.status === 'expired' ||
      (isPaid && existing.currentPeriodEndMs !== null && existing.currentPeriodEndMs <= nowMs);
    const freeBeta = this.isFreeBetaActive();

    if (isPaid && isExpired) {
      const boundaryEndMs =
        existing.currentPeriodEndMs !== null
          ? Math.max(existing.currentPeriodStartMs, existing.currentPeriodEndMs)
          : Math.max(existing.currentPeriodStartMs, nowMs);

      this.archivePeriodInTx(tx, existing, {
        periodEndMs: boundaryEndMs,
        usedComputeMinutes: existing.usedComputeMinutes,
        archivedAtMs: nowMs,
      });

      const cycle = freeBeta ? this.resolveNextCycleWindow(boundaryEndMs, nowMs) : null;
      tx.update(subscriptions)
        .set({
          planId: 'free',
          status: 'active',
          billingCycle: freeBeta ? 'monthly' : 'none',
          source: freeBeta ? 'free_beta_trial' : 'expired_downgrade',
          includedComputeMinutes: freeBeta ? this.config.freeCloudSandboxMinutes : 0,
          usedComputeMinutes: 0,
          overageMinutesInPeriod: 0,
          overageBilledCentsInPeriod: 0,
          currentPeriodStartMs: cycle ? cycle.nextStart : boundaryEndMs,
          currentPeriodEndMs: cycle ? cycle.nextEnd : null,
          updatedAtMs: nowMs,
        })
        .where(eq(subscriptions.id, existing.id))
        .run();

      existing = tx
        .select()
        .from(subscriptions)
        .where(eq(subscriptions.id, existing.id))
        .get()!;
    } else if (!isPaid) {
      if (freeBeta) {
        if (existing.includedComputeMinutes <= 0 || existing.currentPeriodEndMs === null) {
          tx.update(subscriptions)
            .set({
              status: 'active',
              billingCycle: 'monthly',
              source: 'free_beta_trial',
              includedComputeMinutes: this.config.freeCloudSandboxMinutes,
              usedComputeMinutes: 0,
              overageMinutesInPeriod: 0,
              overageBilledCentsInPeriod: 0,
              currentPeriodStartMs: nowMs,
              currentPeriodEndMs: nowMs + this.getFreeBetaCycleMs(),
              updatedAtMs: nowMs,
            })
            .where(eq(subscriptions.id, existing.id))
            .run();

          existing = tx
            .select()
            .from(subscriptions)
            .where(eq(subscriptions.id, existing.id))
            .get()!;
        } else if (existing.currentPeriodEndMs <= nowMs) {
          const boundaryEndMs = Math.max(existing.currentPeriodStartMs, existing.currentPeriodEndMs);
          this.archivePeriodInTx(tx, existing, {
            periodEndMs: boundaryEndMs,
            usedComputeMinutes: existing.usedComputeMinutes,
            archivedAtMs: nowMs,
          });
          const { nextStart, nextEnd } = this.resolveNextCycleWindow(boundaryEndMs, nowMs);
          tx.update(subscriptions)
            .set({
              status: 'active',
              billingCycle: 'monthly',
              source: 'free_beta_trial',
              includedComputeMinutes: this.config.freeCloudSandboxMinutes,
              usedComputeMinutes: 0,
              overageMinutesInPeriod: 0,
              overageBilledCentsInPeriod: 0,
              currentPeriodStartMs: nextStart,
              currentPeriodEndMs: nextEnd,
              updatedAtMs: nowMs,
            })
            .where(eq(subscriptions.id, existing.id))
            .run();

          existing = tx
            .select()
            .from(subscriptions)
            .where(eq(subscriptions.id, existing.id))
            .get()!;
        }
      } else if (
        existing.source === 'free_beta_trial' &&
        existing.currentPeriodEndMs !== null &&
        existing.currentPeriodEndMs <= nowMs
      ) {
        const boundaryEndMs = Math.max(existing.currentPeriodStartMs, existing.currentPeriodEndMs);
        this.archivePeriodInTx(tx, existing, {
          periodEndMs: boundaryEndMs,
          usedComputeMinutes: existing.usedComputeMinutes,
          archivedAtMs: nowMs,
        });
        tx.update(subscriptions)
          .set({
            status: 'active',
            billingCycle: 'none',
            source: 'default',
            includedComputeMinutes: 0,
            usedComputeMinutes: 0,
            overageMinutesInPeriod: 0,
            overageBilledCentsInPeriod: 0,
            currentPeriodStartMs: boundaryEndMs,
            currentPeriodEndMs: null,
            updatedAtMs: nowMs,
          })
          .where(eq(subscriptions.id, existing.id))
          .run();

        existing = tx
          .select()
          .from(subscriptions)
          .where(eq(subscriptions.id, existing.id))
          .get()!;
      }
    }

    return existing;
  }

  getSubscriptionForOwner(ownerUserId: string): SubscriptionSummaryView {
    const row = this.db.transaction((tx) => this.ensureAndNormalizeInTx(tx, ownerUserId));
    return this.toSummaryView(row);
  }

  /**
   * Pure read-only subscription projection for admin views (never creates or updates rows).
   */
  projectSubscriptionSnapshot(ownerUserId: string, nowMs = this.now()): SubscriptionSummaryView {
    const row = this.db
      .select()
      .from(subscriptions)
      .where(eq(subscriptions.ownerUserId, ownerUserId))
      .get();

    const isPaid = Boolean(row && row.planId !== 'free');
    const isExpired = Boolean(
      row &&
        (row.status === 'expired' ||
          (isPaid && row.currentPeriodEndMs !== null && row.currentPeriodEndMs <= nowMs)),
    );
    const freeBeta = this.isFreeBetaActive();

    if (!row || (isPaid && isExpired)) {
      const freePlan = this.resolvePlanSpec('free');
      const boundaryEndMs = row
        ? row.currentPeriodEndMs !== null
          ? Math.max(row.currentPeriodStartMs, row.currentPeriodEndMs)
          : Math.max(row.currentPeriodStartMs, nowMs)
        : nowMs;
      const cycle = freeBeta
        ? row
          ? this.resolveNextCycleWindow(boundaryEndMs, nowMs)
          : { nextStart: nowMs, nextEnd: nowMs + this.getFreeBetaCycleMs() }
        : null;
      return {
        subscriptionId: row?.id ?? '',
        ownerUserId,
        planId: 'free',
        planName: freePlan.name,
        status: 'active',
        billingCycle: freeBeta ? 'monthly' : 'none',
        source: freeBeta ? 'free_beta_trial' : (row ? 'expired_downgrade' : 'default'),
        includedComputeMinutes: freeBeta ? this.config.freeCloudSandboxMinutes : 0,
        usedComputeMinutes: 0,
        remainingComputeMinutes: freeBeta ? this.config.freeCloudSandboxMinutes : 0,
        currentPeriodStartMs: cycle ? cycle.nextStart : (row?.currentPeriodEndMs ?? row?.currentPeriodStartMs ?? 0),
        currentPeriodEndMs: cycle ? cycle.nextEnd : null,
        activeSandboxes: this.getActiveSandboxCount(ownerUserId),
        maxConcurrentSandboxes: freePlan.maxConcurrentSandboxes,
        allowedMachineSizes: freePlan.allowedMachineSizes,
        defaultMachineSize: freePlan.defaultMachineSize,
        sandboxDiskGb: freePlan.sandboxDiskGb,
        bundleStorageGb: freePlan.bundleStorageGb,
        allowCloudSandbox: freePlan.allowCloudSandbox,
        allowHandoff: freePlan.allowHandoff,
        allowBundleSync: freePlan.allowBundleSync,
        maxSyncedCredentials: freePlan.maxSyncedCredentials,
        enforcementEnabled: this.config.subscriptionEnforce,
        paidBillingEnabled: this.config.paidBillingEnabled,
      };
    }

    if (
      row.planId === 'free' &&
      freeBeta &&
      (row.includedComputeMinutes <= 0 || row.currentPeriodEndMs === null || row.currentPeriodEndMs <= nowMs)
    ) {
      const freePlan = this.resolvePlanSpec('free');
      const cycle =
        row.includedComputeMinutes <= 0 || row.currentPeriodEndMs === null
          ? { nextStart: nowMs, nextEnd: nowMs + this.getFreeBetaCycleMs() }
          : this.resolveNextCycleWindow(Math.max(row.currentPeriodStartMs, row.currentPeriodEndMs), nowMs);
      return {
        subscriptionId: row.id,
        ownerUserId,
        planId: 'free',
        planName: freePlan.name,
        status: 'active',
        billingCycle: 'monthly',
        source: 'free_beta_trial',
        includedComputeMinutes: this.config.freeCloudSandboxMinutes,
        usedComputeMinutes: 0,
        remainingComputeMinutes: this.config.freeCloudSandboxMinutes,
        currentPeriodStartMs: cycle.nextStart,
        currentPeriodEndMs: cycle.nextEnd,
        activeSandboxes: this.getActiveSandboxCount(ownerUserId),
        maxConcurrentSandboxes: freePlan.maxConcurrentSandboxes,
        allowedMachineSizes: freePlan.allowedMachineSizes,
        defaultMachineSize: freePlan.defaultMachineSize,
        sandboxDiskGb: freePlan.sandboxDiskGb,
        bundleStorageGb: freePlan.bundleStorageGb,
        allowCloudSandbox: freePlan.allowCloudSandbox,
        allowHandoff: freePlan.allowHandoff,
        allowBundleSync: freePlan.allowBundleSync,
        maxSyncedCredentials: freePlan.maxSyncedCredentials,
        enforcementEnabled: this.config.subscriptionEnforce,
        paidBillingEnabled: this.config.paidBillingEnabled,
      };
    }

    return this.toSummaryView(row);
  }

  listUserSubscriptionHistory(ownerUserId: string): {
    periods: Array<{
      id: string;
      planId: string;
      includedComputeMinutes: number;
      usedComputeMinutes: number;
      overageMinutes: number;
      overageBilledCents: number;
      periodStartMs: number;
      periodEndMs: number;
      archivedAtMs: number;
    }>;
    redemptions: RedemptionRecordView[];
  } {
    const periods = this.db
      .select()
      .from(subscriptionPeriods)
      .where(eq(subscriptionPeriods.ownerUserId, ownerUserId))
      .orderBy(desc(subscriptionPeriods.periodStartMs))
      .all()
      .map((row) => ({
        id: row.id,
        planId: row.planId,
        includedComputeMinutes: row.includedComputeMinutes,
        usedComputeMinutes: row.usedComputeMinutes,
        overageMinutes: row.overageMinutes,
        overageBilledCents: row.overageBilledCents,
        periodStartMs: row.periodStartMs,
        periodEndMs: row.periodEndMs,
        archivedAtMs: row.archivedAtMs,
      }));

    const redemptions = this.db
      .select()
      .from(subscriptionRedemptions)
      .where(eq(subscriptionRedemptions.userId, ownerUserId))
      .orderBy(desc(subscriptionRedemptions.createdAtMs))
      .all()
      .map((row) => ({
        id: row.id,
        codeHash: row.codeHash,
        planId: (row.planId === 'max' ? 'max' : 'pro') as 'pro' | 'max',
        durationDays: row.durationDays,
        grantedMinutes: row.grantedMinutes,
        action: row.action as 'activate' | 'extend' | 'upgrade',
        createdAtMs: row.createdAtMs,
      }));

    return { periods, redemptions };
  }

  getSubscriptionOverviewCounts(nowMs = this.now()): {
    free: number;
    pro: number;
    max: number;
    activePaid: number;
    expiredPaidRows: number;
  } {
    const totalUsers = this.db.select({ id: users.id }).from(users).all().length;
    const subRows = this.db.select().from(subscriptions).all();
    let pro = 0;
    let max = 0;
    let expiredPaidRows = 0;

    for (const row of subRows) {
      const planId = normalizePlanId(row.planId);
      if (planId === 'free') continue;
      const isExpired =
        row.status === 'expired' ||
        (row.currentPeriodEndMs !== null && row.currentPeriodEndMs <= nowMs);
      if (isExpired) {
        expiredPaidRows += 1;
        continue;
      }
      if (planId === 'max') max += 1;
      else if (planId === 'pro') pro += 1;
    }

    const activePaid = pro + max;
    return {
      free: Math.max(0, totalUsers - activePaid),
      pro,
      max,
      activePaid,
      expiredPaidRows,
    };
  }

  getSubscription(actorUserId: string, spaceId?: string): SubscriptionSummaryView {
    const ownerUserId = spaceId
      ? this.identity.resolveExecutionContext(actorUserId, spaceId).executionOwnerId
      : actorUserId;
    return this.getSubscriptionForOwner(ownerUserId);
  }

  hasActiveIncludedMinutes(ownerUserId: string): boolean {
    const sub = this.getSubscriptionForOwner(ownerUserId);
    return sub.allowCloudSandbox && sub.remainingComputeMinutes > 0;
  }

  assertMachineSizeAllowed(ownerUserId: string, machineSize: SandboxMachineSize): void {
    if (!this.config.subscriptionEnforce) {
      return;
    }
    const sub = this.getSubscriptionForOwner(ownerUserId);
    if (!sub.allowCloudSandbox) {
      throw new AppError({
        code: 'SUBSCRIPTION_REQUIRED',
        status: 402,
        message:
          'An active Pro or Max subscription is required to configure cloud sandbox machine specs',
        details: { planId: sub.planId, machineSize },
      });
    }
    if (!sub.allowedMachineSizes.includes(machineSize)) {
      throw new AppError({
        code: 'PLAN_LIMIT_EXCEEDED',
        status: 403,
        message: `Plan ${sub.planName} does not allow machine size ${machineSize}`,
        details: {
          planId: sub.planId,
          machineSize,
          allowedMachineSizes: sub.allowedMachineSizes,
        },
      });
    }
  }

  assertSandboxLaunchAllowed(input: {
    ownerUserId: string;
    spaceId: string;
    machineSize: SandboxMachineSize;
    activeSandboxesExcludingSpace: number;
  }): void {
    if (!this.config.subscriptionEnforce) {
      return;
    }
    const now = this.now();
    const { subRow, account } = this.db.transaction((tx) => ({
      subRow: this.ensureAndNormalizeInTx(tx, input.ownerUserId, now),
      account: this.billing.ensureAccountRowInTx(tx, input.ownerUserId),
    }));
    const sub = this.toSummaryView(subRow);
    if (!sub.allowCloudSandbox) {
      throw new AppError({
        code: 'SUBSCRIPTION_REQUIRED',
        status: 402,
        message:
          'Active Pro or Max subscription required to launch cloud sandboxes (Free plan includes 0 cloud compute minutes)',
        details: { planId: sub.planId, spaceId: input.spaceId },
      });
    }
    if (!sub.allowedMachineSizes.includes(input.machineSize)) {
      throw new AppError({
        code: 'PLAN_LIMIT_EXCEEDED',
        status: 403,
        message: `Plan ${sub.planName} does not support machine size ${input.machineSize}`,
        details: {
          planId: sub.planId,
          machineSize: input.machineSize,
          allowedMachineSizes: sub.allowedMachineSizes,
        },
      });
    }
    if (input.activeSandboxesExcludingSpace >= sub.maxConcurrentSandboxes) {
      throw new AppError({
        code: 'PLAN_LIMIT_EXCEEDED',
        status: 403,
        message: `Concurrent cloud sandbox limit (${sub.maxConcurrentSandboxes}) reached for plan ${sub.planName}`,
        details: {
          planId: sub.planId,
          activeSandboxes: input.activeSandboxesExcludingSpace,
          maxConcurrentSandboxes: sub.maxConcurrentSandboxes,
        },
      });
    }

    if (sub.remainingComputeMinutes > 0) {
      this.billing.assertQuotaAvailable(input.ownerUserId, 0, {
        allowZeroBalanceForIncludedPlan: true,
        allowExhaustedWalletForActiveIncludedMinutes: true,
      });
      return;
    }

    if (!this.config.paidBillingEnabled || sub.planId === 'free') {
      throw new AppError({
        code: 'QUOTA_EXCEEDED',
        status: 402,
        message:
          'Cloud sandbox compute quota exhausted for this 30-day cycle; paid overage is disabled during beta.',
        details: {
          planId: sub.planId,
          spaceId: input.spaceId,
          includedComputeMinutes: sub.includedComputeMinutes,
          usedComputeMinutes: sub.usedComputeMinutes,
          remainingComputeMinutes: sub.remainingComputeMinutes,
          currentPeriodEndMs: sub.currentPeriodEndMs,
        },
      });
    }

    const nextDelta = computeOverageDeltaCents(
      subRow.overageMinutesInPeriod,
      SANDBOX_MACHINE_SPECS[input.machineSize].minuteMultiplier,
      subRow.overageBilledCentsInPeriod,
      account.currency,
    ).deltaCents;
    if (nextDelta > 0) {
      this.billing.assertQuotaAvailable(input.ownerUserId, nextDelta);
    } else {
      this.billing.assertQuotaAvailable(input.ownerUserId, 0, {
        allowZeroBalanceForIncludedPlan: true,
      });
    }
  }

  assertHandoffAllowed(ownerUserId: string): void {
    if (!this.config.subscriptionEnforce) {
      return;
    }
    const sub = this.getSubscriptionForOwner(ownerUserId);
    if (!sub.allowHandoff) {
      throw new AppError({
        code: 'SUBSCRIPTION_REQUIRED',
        status: 402,
        message: 'Active Pro or Max subscription is required for cloud handoff sync',
        details: { planId: sub.planId },
      });
    }
  }

  assertBundleAllowedInTx(
    dbOrTx: Pick<SqliteDb, 'select' | 'insert' | 'update'>,
    ownerUserId: string,
    additionalBytes = 0,
  ): void {
    if (!this.config.subscriptionEnforce) {
      return;
    }
    const subRow = this.ensureAndNormalizeInTx(dbOrTx, ownerUserId, this.now());
    const sub = this.toSummaryView(subRow);
    if (!sub.allowBundleSync) {
      throw new AppError({
        code: 'SUBSCRIPTION_REQUIRED',
        status: 402,
        message: 'Active Pro or Max subscription is required for cloud bundle sync',
        details: { planId: sub.planId },
      });
    }
    const blobRows = dbOrTx
      .select({
        spaceId: spaceAttachmentBlobs.spaceId,
        sha256: spaceAttachmentBlobs.sha256,
        byteSize: spaceAttachmentBlobs.byteSize,
      })
      .from(spaceAttachmentBlobs)
      .where(eq(spaceAttachmentBlobs.executionOwnerId, ownerUserId))
      .all();
    const trackedBlobKeys = new Set(blobRows.map((b) => `${b.spaceId}:${b.sha256}`));
    const casBlobBytes = blobRows.reduce((sum, r) => sum + (r.byteSize ?? 0), 0);

    const bundleRows = dbOrTx
      .select({
        spaceId: sessionBundles.spaceId,
        byteSize: sessionBundles.byteSize,
        attachmentsJson: sessionBundles.attachmentsJson,
      })
      .from(sessionBundles)
      .where(eq(sessionBundles.executionOwnerId, ownerUserId))
      .all();

    let bundleNonTrackedBlobBytes = 0;
    for (const row of bundleRows) {
      let trackedReferencedBytes = 0;
      try {
        const atts = JSON.parse(row.attachmentsJson) as Array<{ sha256?: string; bytes?: number }>;
        const seenShas = new Set<string>();
        for (const att of atts) {
          if (
            typeof att.sha256 === 'string' &&
            !seenShas.has(att.sha256) &&
            typeof att.bytes === 'number' &&
            att.bytes > 0
          ) {
            seenShas.add(att.sha256);
            if (trackedBlobKeys.has(`${row.spaceId}:${att.sha256}`)) {
              trackedReferencedBytes += att.bytes;
            }
          }
        }
      } catch {
        // Ignore malformed legacy attachments metadata
      }
      bundleNonTrackedBlobBytes += Math.max(0, (row.byteSize ?? 0) - trackedReferencedBytes);
    }

    const usedBytes = bundleNonTrackedBlobBytes + casBlobBytes;
    const capBytes = sub.bundleStorageGb * 1024 * 1024 * 1024;
    if (usedBytes + additionalBytes > capBytes) {
      throw new AppError({
        code: 'PLAN_LIMIT_EXCEEDED',
        status: 403,
        message: `Bundle storage limit (${sub.bundleStorageGb} GB) exceeded for plan ${sub.planName}`,
        details: {
          planId: sub.planId,
          usedBytes,
          additionalBytes,
          capBytes,
          bundleStorageGb: sub.bundleStorageGb,
        },
      });
    }
  }

  assertBundleAllowed(ownerUserId: string, additionalBytes = 0): void {
    if (!this.config.subscriptionEnforce) {
      return;
    }
    this.db.transaction((tx) => this.assertBundleAllowedInTx(tx, ownerUserId, additionalBytes));
  }

  getCredentialCount(ownerUserId: string): number {
    const ownedSpaceIds = this.db
      .select({ id: spaces.id })
      .from(spaces)
      .where(eq(spaces.ownerUserId, ownerUserId))
      .all()
      .map((s) => s.id);

    const whereClause =
      ownedSpaceIds.length > 0
        ? or(
            and(eq(credentials.scope, 'personal'), eq(credentials.ownerUserId, ownerUserId)),
            and(eq(credentials.scope, 'space'), inArray(credentials.spaceId, ownedSpaceIds)),
          )
        : and(eq(credentials.scope, 'personal'), eq(credentials.ownerUserId, ownerUserId));

    return this.db
      .select({ id: credentials.id })
      .from(credentials)
      .where(whereClause)
      .all().length;
  }

  assertCredentialCreateAllowed(ownerUserId: string): void {
    if (!this.config.subscriptionEnforce) {
      return;
    }
    const sub = this.getSubscriptionForOwner(ownerUserId);
    const currentCount = this.getCredentialCount(ownerUserId);

    if (currentCount >= sub.maxSyncedCredentials) {
      throw new AppError({
        code: 'PLAN_LIMIT_EXCEEDED',
        status: 403,
        message: `Synced credential limit (${sub.maxSyncedCredentials}) reached for plan ${sub.planName}`,
        details: {
          planId: sub.planId,
          currentCount,
          maxSyncedCredentials: sub.maxSyncedCredentials,
        },
      });
    }
  }

  generateRedemptionCodes(
    input: {
      planId: 'pro' | 'max';
      durationDays?: number;
      count?: number;
      maxRedemptions?: number;
      expiresInDays?: number;
      note?: string;
    },
    onCommitInTx?: (tx: AdminAuditTx, items: GeneratedRedemptionCodeView[]) => void,
  ): { items: GeneratedRedemptionCodeView[] } {
    const durationDays = input.durationDays ?? 30;
    const count = input.count ?? 1;
    const maxRedemptions = input.maxRedemptions ?? 1;
    const now = this.now();
    const expiresAtMs =
      input.expiresInDays !== undefined ? now + input.expiresInDays * MS_PER_DAY : null;
    const note = input.note?.trim() || null;

    const generated: GeneratedRedemptionCodeView[] = [];
    this.db.transaction(
      (tx) => {
        for (let i = 0; i < count; i += 1) {
          const plaintext = generatePlaintextRedemptionCode(input.planId);
          const codeHash = hashRedemptionCode(plaintext);
          const id = newId('rcd');
          const codeHint = `WISLE-${input.planId.toUpperCase()}-${id.slice(-6).toUpperCase()}`;

          tx.insert(redemptionCodes)
            .values({
              id,
              codeHash,
              codeHint,
              planId: input.planId,
              durationDays,
              maxRedemptions,
              redeemedCount: 0,
              disabled: false,
              expiresAtMs,
              note,
              createdAtMs: now,
              updatedAtMs: now,
            })
            .run();

          const inserted = tx
            .select()
            .from(redemptionCodes)
            .where(eq(redemptionCodes.id, id))
            .get()!;
          generated.push({
            ...toCodeMetaView(inserted),
            code: plaintext,
          });
        }
        onCommitInTx?.(tx, generated);
      },
      { behavior: 'immediate' },
    );

    return { items: generated };
  }

  listRedemptionCodes(opts: {
    planId?: 'pro' | 'max';
    includeDisabled?: boolean;
    status?: 'active' | 'disabled' | 'expired' | 'exhausted';
    q?: string;
    limit?: number;
    offset?: number;
  } = {}): {
    items: RedemptionCodeMetaView[];
    total: number;
    limit: number;
    offset: number;
  } {
    const limit = Math.min(200, Math.max(1, opts.limit ?? 50));
    const offset = Math.max(0, opts.offset ?? 0);
    const includeDisabled = opts.includeDisabled ?? true;
    const now = this.now();
    const search = opts.q?.trim().toLowerCase() ?? '';

    const rows = this.db
      .select()
      .from(redemptionCodes)
      .orderBy(desc(redemptionCodes.createdAtMs))
      .all()
      .filter((r) => {
        if (opts.planId && r.planId !== opts.planId) return false;
        if (!includeDisabled && r.disabled) return false;
        const isDisabled = Boolean(r.disabled);
        const isExpired = !isDisabled && r.expiresAtMs !== null && r.expiresAtMs <= now;
        const isExhausted =
          !isDisabled && !isExpired && r.redeemedCount >= r.maxRedemptions;
        const computedStatus = isDisabled
          ? 'disabled'
          : isExpired
            ? 'expired'
            : isExhausted
              ? 'exhausted'
              : 'active';
        if (opts.status && computedStatus !== opts.status) return false;
        if (search) {
          const matched =
            r.id.toLowerCase().includes(search) ||
            r.codeHint.toLowerCase().includes(search) ||
            r.codeHash.toLowerCase().includes(search) ||
            (r.note?.toLowerCase().includes(search) ?? false);
          if (!matched) return false;
        }
        return true;
      });

    return {
      items: rows.slice(offset, offset + limit).map(toCodeMetaView),
      total: rows.length,
      limit,
      offset,
    };
  }

  disableRedemptionCode(
    codeHash: string,
    onCommitInTx?: (tx: AdminAuditTx, item: RedemptionCodeMetaView) => void,
  ): { item: RedemptionCodeMetaView } {
    const normalizedHash = codeHash.trim().toLowerCase();
    const item = this.db.transaction(
      (tx) => {
        const existing = tx
          .select()
          .from(redemptionCodes)
          .where(eq(redemptionCodes.codeHash, normalizedHash))
          .get();
        if (!existing) {
          throw new AppError({
            code: 'VALIDATION_ERROR',
            status: 404,
            message: `Redemption code ${normalizedHash} not found`,
          });
        }
        const now = this.now();
        tx.update(redemptionCodes)
          .set({ disabled: true, updatedAtMs: now })
          .where(eq(redemptionCodes.id, existing.id))
          .run();

        const updated = tx
          .select()
          .from(redemptionCodes)
          .where(eq(redemptionCodes.id, existing.id))
          .get()!;
        const view = toCodeMetaView(updated);
        onCommitInTx?.(tx, view);
        return view;
      },
      { behavior: 'immediate' },
    );

    return { item };
  }

  async redeemCode(
    actorUserId: string,
    input: { code: string; spaceId?: string },
  ): Promise<{ subscription: SubscriptionSummaryView; redemption: RedemptionRecordView }> {
    const normalizedCode = input.code.trim().toUpperCase();
    if (!normalizedCode) {
      throw new AppError({
        code: 'VALIDATION_ERROR',
        status: 400,
        message: 'Redemption code is required',
      });
    }

    let ownerUserId = actorUserId;
    let resolvedSpaceId: string | null = null;
    if (input.spaceId) {
      const execCtx = this.identity.resolveExecutionContext(actorUserId, input.spaceId, {
        requireWrite: true,
      });
      if (execCtx.actorUserId !== execCtx.executionOwnerId) {
        throw new AppError({
          code: 'RBAC_SPACE_ACCESS_DENIED',
          status: 403,
          message: 'Only the subscription owner can redeem codes for this Space',
        });
      }
      ownerUserId = execCtx.executionOwnerId;
      resolvedSpaceId = execCtx.spaceId;
    }

    const codeHash = hashRedemptionCode(normalizedCode);

    return this.runWithOwnerLock(ownerUserId, async () => {
      const now = this.now();

      const validateRedeemInTx = (tx: Pick<SqliteDb, 'select' | 'insert' | 'update'>) => {
      const codeRow = tx
        .select()
        .from(redemptionCodes)
        .where(eq(redemptionCodes.codeHash, codeHash))
        .get();

      if (!codeRow) {
        throw new AppError({
          code: 'VALIDATION_ERROR',
          status: 404,
          message: 'Invalid redemption code',
        });
      }
      if (codeRow.disabled) {
        throw new AppError({
          code: 'VALIDATION_ERROR',
          status: 400,
          message: 'Redemption code has been disabled',
        });
      }
      if (codeRow.expiresAtMs !== null && codeRow.expiresAtMs <= now) {
        throw new AppError({
          code: 'VALIDATION_ERROR',
          status: 400,
          message: 'Redemption code has expired',
        });
      }

      const priorByUser = tx
        .select()
        .from(subscriptionRedemptions)
        .where(
          and(
            eq(subscriptionRedemptions.codeId, codeRow.id),
            eq(subscriptionRedemptions.userId, ownerUserId),
          ),
        )
        .get();
      if (priorByUser) {
        throw new AppError({
          code: 'VALIDATION_ERROR',
          status: 409,
          message: 'You have already redeemed this code',
        });
      }

      if (codeRow.redeemedCount >= codeRow.maxRedemptions) {
        throw new AppError({
          code: 'VALIDATION_ERROR',
          status: 409,
          message: 'Redemption code has reached its maximum redemption limit',
        });
      }

      const subRow = this.ensureAndNormalizeInTx(tx, ownerUserId, now);
      const currentPlanId = normalizePlanId(subRow.planId);
      const targetPlanId: 'pro' | 'max' = codeRow.planId === 'max' ? 'max' : 'pro';
      const currentPlan = this.resolvePlanSpec(currentPlanId);
      const targetPlan = this.resolvePlanSpec(targetPlanId);

      const isActivePaid =
        currentPlanId !== 'free' &&
        (subRow.currentPeriodEndMs === null || subRow.currentPeriodEndMs > now);

      if (isActivePaid && PLAN_TIER_RANK[currentPlanId] > PLAN_TIER_RANK[targetPlanId]) {
        throw new AppError({
          code: 'VALIDATION_ERROR',
          status: 409,
          message: `Cannot redeem a ${targetPlan.name} code while an active ${currentPlan.name} subscription is in effect`,
          details: {
            currentPlanId,
            targetPlanId,
            currentPeriodEndMs: subRow.currentPeriodEndMs,
          },
        });
      }

      return { codeRow, subRow, currentPlanId, targetPlanId, targetPlan, isActivePaid };
    };

      // Pre-validate before flushing any active sandbox slices.
      this.db.transaction((tx) => {
        validateRedeemInTx(tx);
      });
      await this.entitlementHooks?.onBeforeChange?.(ownerUserId, now);

      const result = this.db.transaction(
        (tx) => {
          const { codeRow, subRow, currentPlanId, targetPlanId, targetPlan, isActivePaid } =
        validateRedeemInTx(tx);

      const durationDays = Math.max(1, codeRow.durationDays);
      const durationMs = durationDays * MS_PER_DAY;
      const monthsFactor = Math.max(1, Math.round(durationDays / 30));
      const grantedMinutes = monthsFactor * targetPlan.includedComputeMinutes;

      let action: 'activate' | 'extend' | 'upgrade';
      let nextIncluded: number;
      let nextUsed: number;
      let nextStart: number;
      let nextEnd: number;
      let nextOverageMinutes: number;
      let nextOverageBilledCents: number;

      if (!isActivePaid) {
        action = 'activate';
        if (
          subRow.currentPeriodStartMs < now &&
          (subRow.overageMinutesInPeriod > 0 || subRow.overageBilledCentsInPeriod > 0)
        ) {
          this.archivePeriodInTx(tx, subRow, {
            periodEndMs: now,
            archivedAtMs: now,
          });
        }
        nextIncluded = grantedMinutes;
        nextUsed = 0;
        nextStart = now;
        nextEnd = now + durationMs;
        nextOverageMinutes = 0;
        nextOverageBilledCents = 0;
      } else if (currentPlanId === targetPlanId) {
        action = 'extend';
        const baseEnd =
          subRow.currentPeriodEndMs && subRow.currentPeriodEndMs > now
            ? subRow.currentPeriodEndMs
            : now;
        nextStart = subRow.currentPeriodStartMs;
        nextEnd = baseEnd + durationMs;
        nextIncluded = subRow.includedComputeMinutes + grantedMinutes;
        nextUsed = subRow.usedComputeMinutes;
        nextOverageMinutes = subRow.overageMinutesInPeriod;
        nextOverageBilledCents = subRow.overageBilledCentsInPeriod;
      } else {
        // Upgrade (e.g., Pro -> Max): archive old paid period (prevent double consumption) and roll remaining into Max
        action = 'upgrade';
        this.archivePeriodInTx(tx, subRow, {
          periodEndMs: now,
          usedComputeMinutes: subRow.includedComputeMinutes,
          archivedAtMs: now,
        });
        const remainingOld = Math.max(0, subRow.includedComputeMinutes - subRow.usedComputeMinutes);
        nextIncluded = Math.max(remainingOld + grantedMinutes, grantedMinutes);
        nextUsed = 0;
        nextStart = now;
        nextEnd = Math.max(subRow.currentPeriodEndMs ?? 0, now + durationMs);
        nextOverageMinutes = 0;
        nextOverageBilledCents = 0;
      }

      // Atomic conditional claim on redemption code count
      const claimed = tx
        .update(redemptionCodes)
        .set({
          redeemedCount: codeRow.redeemedCount + 1,
          updatedAtMs: now,
        })
        .where(
          and(
            eq(redemptionCodes.id, codeRow.id),
            eq(redemptionCodes.disabled, false),
            eq(redemptionCodes.redeemedCount, codeRow.redeemedCount),
          ),
        )
        .run();
      if (claimed.changes !== 1) {
        throw new AppError({
          code: 'VALIDATION_ERROR',
          status: 409,
          message: 'Redemption code could not be claimed concurrently; please retry',
        });
      }

      const redemptionId = newId('red');
      tx.insert(subscriptionRedemptions)
        .values({
          id: redemptionId,
          codeId: codeRow.id,
          codeHash: codeRow.codeHash,
          userId: ownerUserId,
          subscriptionId: subRow.id,
          planId: targetPlanId,
          durationDays,
          grantedMinutes,
          action,
          createdAtMs: now,
        })
        .run();

      tx.update(subscriptions)
        .set({
          planId: targetPlanId,
          status: 'active',
          billingCycle: durationDays >= 360 ? 'annual' : 'monthly',
          source: 'redeem_code',
          includedComputeMinutes: nextIncluded,
          usedComputeMinutes: nextUsed,
          overageMinutesInPeriod: nextOverageMinutes,
          overageBilledCentsInPeriod: nextOverageBilledCents,
          currentPeriodStartMs: nextStart,
          currentPeriodEndMs: nextEnd,
          updatedAtMs: now,
        })
        .where(eq(subscriptions.id, subRow.id))
        .run();

      const account = this.billing.ensureAccountRowInTx(tx, ownerUserId);
          tx.insert(billingLedger)
            .values({
              id: newId('led'),
              accountId: account.id,
              ownerUserId,
              actorUserId: ownerUserId,
              actorType: 'user',
              spaceId: resolvedSpaceId,
              kind: 'adjustment',
              amountCents: 0,
              balanceAfterCents: account.balanceCents,
              currency: account.currency,
              idempotencyKey: `redeem:${redemptionId}`,
              description: `Subscription ${action}: ${targetPlan.name} (${durationDays}d)`,
              metadataJson: JSON.stringify({
                actorType: 'user',
                subscriptionId: subRow.id,
                redemptionId,
                codeHash: codeRow.codeHash,
                planId: targetPlanId,
                action,
                durationDays,
                grantedMinutes,
              }),
              createdAtMs: now,
            })
            .run();

          const updatedSub = tx
            .select()
            .from(subscriptions)
            .where(eq(subscriptions.id, subRow.id))
            .get()!;

          return {
            subRow: updatedSub,
            redemption: {
              id: redemptionId,
              codeHash: codeRow.codeHash,
              planId: targetPlanId,
              durationDays,
              grantedMinutes,
              action,
              createdAtMs: now,
            } satisfies RedemptionRecordView,
          };
        },
        { behavior: 'immediate' },
      );

      await this.entitlementHooks?.onAfterChange?.(ownerUserId, result.subRow.currentPeriodStartMs);

      return {
        subscription: this.toSummaryView(result.subRow),
        redemption: result.redemption,
      };
    });
  }

  async adminGrantSubscription(
    input: {
      userId?: string;
      usernameOrEmail?: string;
      planId: SubscriptionPlanId;
      durationDays?: number;
      resetUsage?: boolean;
      note?: string;
    },
    actor?: AdminActor,
    onCommitInTx?: (tx: AdminAuditTx, subscription: SubscriptionSummaryView) => void,
  ): Promise<{ subscription: SubscriptionSummaryView }> {
    if (!input.userId && !input.usernameOrEmail) {
      throw new AppError({
        code: 'VALIDATION_ERROR',
        status: 400,
        message: 'Either userId or usernameOrEmail is required',
      });
    }

    const user = input.userId
      ? this.identity.getUserById(input.userId.trim())
      : this.identity.getUserByLogin(input.usernameOrEmail!.trim());

    if (!user) {
      throw new AppError({
        code: 'VALIDATION_ERROR',
        status: 404,
        message: 'Target user not found',
      });
    }

    const targetPlan = this.resolvePlanSpec(input.planId);
    const note = input.note?.trim() || null;
    const ledgerActorType = actor?.kind === 'admin_user' ? 'admin_user' : 'admin_token';
    const actorMeta =
      actor?.kind === 'admin_user'
        ? {
            actorType: 'admin_user',
            adminUserId: actor.userId,
            adminEmail: actor.email,
            adminUsername: actor.username,
            adminLabel: actor.label,
          }
        : { actorType: 'admin_token' };

    return this.runWithOwnerLock(user.id, async () => {
      const now = this.now();
      await this.entitlementHooks?.onBeforeChange?.(user.id, now);

      const updatedSub = this.db.transaction(
        (tx) => {
          const subRow = this.ensureAndNormalizeInTx(tx, user.id, now);
          if (
            subRow.planId !== 'free' ||
            (subRow.currentPeriodStartMs < now &&
              (subRow.overageMinutesInPeriod > 0 || subRow.overageBilledCentsInPeriod > 0))
          ) {
            this.archivePeriodInTx(tx, subRow, {
              periodEndMs: now,
              archivedAtMs: now,
            });
          }
          let nextIncluded = 0;
          let nextUsed = 0;
          let nextEnd: number | null = null;
          let nextCycle = 'none';
          let nextSource = 'admin_grant';

          if (input.planId !== 'free') {
            const durationDays = Math.max(1, input.durationDays ?? 30);
            const monthsFactor = Math.max(1, Math.round(durationDays / 30));
            nextIncluded = monthsFactor * targetPlan.includedComputeMinutes;
            nextUsed = input.resetUsage === false ? subRow.usedComputeMinutes : 0;
            nextEnd = now + durationDays * MS_PER_DAY;
            nextCycle = durationDays >= 360 ? 'annual' : 'monthly';
          } else if (this.isFreeBetaActive()) {
            nextIncluded = this.config.freeCloudSandboxMinutes;
            nextUsed = input.resetUsage === false ? subRow.usedComputeMinutes : 0;
            nextEnd = now + this.getFreeBetaCycleMs();
            nextCycle = 'monthly';
            nextSource = 'free_beta_trial';
          }

          tx.update(subscriptions)
            .set({
              planId: input.planId,
              status: 'active',
              billingCycle: nextCycle,
              source: nextSource,
              includedComputeMinutes: nextIncluded,
              usedComputeMinutes: nextUsed,
              overageMinutesInPeriod: 0,
              overageBilledCentsInPeriod: 0,
              currentPeriodStartMs: now,
              currentPeriodEndMs: nextEnd,
              note,
              updatedAtMs: now,
            })
            .where(eq(subscriptions.id, subRow.id))
            .run();

          const account = this.billing.ensureAccountRowInTx(tx, user.id);
          tx.insert(billingLedger)
            .values({
              id: newId('led'),
              accountId: account.id,
              ownerUserId: user.id,
              actorUserId: user.id,
              actorType: ledgerActorType,
              spaceId: null,
              kind: 'adjustment',
              amountCents: 0,
              balanceAfterCents: account.balanceCents,
              currency: account.currency,
              idempotencyKey: `grant:${newId('grt')}`,
              description: `Admin grant: ${targetPlan.name}${input.durationDays ? ` (${input.durationDays}d)` : ''}`,
              metadataJson: JSON.stringify({
                ...actorMeta,
                subscriptionId: subRow.id,
                planId: input.planId,
                durationDays: input.durationDays ?? null,
                resetUsage: input.resetUsage ?? true,
                note,
              }),
              createdAtMs: now,
            })
            .run();

          const row = tx
            .select()
            .from(subscriptions)
            .where(eq(subscriptions.id, subRow.id))
            .get()!;
          onCommitInTx?.(tx, this.toSummaryView(row));
          return row;
        },
        { behavior: 'immediate' },
      );

      await this.entitlementHooks?.onAfterChange?.(user.id, updatedSub.currentPeriodStartMs);

      return { subscription: this.toSummaryView(updatedSub) };
    });
  }

  private advanceRuntimeCursorInTx(
    tx: Pick<SqliteDb, 'select' | 'update'>,
    input: {
      spaceId: string;
      billingRunId?: string;
      sliceSeq?: number;
      committedEndedAtMs: number;
      nowMs: number;
    },
  ): void {
    const billingRunId = input.billingRunId?.trim();
    if (!billingRunId) return;
    const runtimeRow = tx
      .select({
        spaceId: spaceRuntimes.spaceId,
        configJson: spaceRuntimes.configJson,
      })
      .from(spaceRuntimes)
      .where(eq(spaceRuntimes.spaceId, input.spaceId))
      .get();
    if (!runtimeRow) return;

    let parsed: Record<string, unknown>;
    try {
      const raw = JSON.parse(runtimeRow.configJson) as unknown;
      if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return;
      parsed = raw as Record<string, unknown>;
    } catch {
      return;
    }

    if (parsed.billingRunId !== billingRunId) {
      return;
    }

    const prevLastBilled =
      typeof parsed.lastBilledAtMs === 'number' && Number.isFinite(parsed.lastBilledAtMs)
        ? parsed.lastBilledAtMs
        : null;
    const prevSliceSeq =
      typeof parsed.sliceSeq === 'number' && Number.isFinite(parsed.sliceSeq) ? parsed.sliceSeq : 0;
    const hasNextSeq = typeof input.sliceSeq === 'number' && Number.isFinite(input.sliceSeq);
    const nextLastBilled =
      prevLastBilled === null
        ? input.committedEndedAtMs
        : Math.max(prevLastBilled, input.committedEndedAtMs);
    const nextSliceSeq = hasNextSeq ? Math.max(prevSliceSeq, input.sliceSeq!) : prevSliceSeq;

    if (prevLastBilled === nextLastBilled && (!hasNextSeq || prevSliceSeq === nextSliceSeq)) {
      return;
    }

    parsed.lastBilledAtMs = nextLastBilled;
    if (hasNextSeq) {
      parsed.sliceSeq = nextSliceSeq;
    }

    tx.update(spaceRuntimes)
      .set({
        configJson: JSON.stringify(parsed),
        updatedAtMs: input.nowMs,
      })
      .where(eq(spaceRuntimes.spaceId, input.spaceId))
      .run();
  }

  settleSandboxUsage(input: {
    ownerUserId: string;
    actorUserId: string;
    spaceId: string;
    runnerId: string;
    machineSize: SandboxMachineSize;
    durationSeconds: number;
    startedAtMs: number;
    endedAtMs: number;
    reason: string;
    idempotencyKey?: string;
    entitlementPeriodStartMs?: number | null;
    billingRunId?: string;
    sliceSeq?: number;
  }): SandboxUsageSettlementResult {
    const effectiveIdempotencyKey =
      input.idempotencyKey?.trim() ||
      `sbx:${input.spaceId}:${input.runnerId}:${input.startedAtMs}`;
    const now = this.now();

    return this.db.transaction(
      (tx) => {
        // 1. Persisted pending_sandbox_settlements row is the single source of truth if present.
        const persistedRow = tx
          .select()
          .from(pendingSandboxSettlements)
          .where(eq(pendingSandboxSettlements.idempotencyKey, effectiveIdempotencyKey))
          .get();

        const canonical = persistedRow
          ? {
              ownerUserId: persistedRow.executionOwnerId,
              actorUserId: persistedRow.actorUserId,
              spaceId: persistedRow.spaceId,
              runnerId: persistedRow.runnerId,
              machineSize: normalizeMachineSize(persistedRow.machineSize),
              durationSeconds: persistedRow.durationSeconds,
              startedAtMs: persistedRow.startedAtMs,
              endedAtMs: persistedRow.endedAtMs,
              reason: persistedRow.reason,
              entitlementPeriodStartMs: persistedRow.entitlementPeriodStartMs ?? null,
              billingRunId: persistedRow.billingRunId,
              sliceSeq: persistedRow.sliceSeq,
            }
          : {
              ownerUserId: input.ownerUserId,
              actorUserId: input.actorUserId,
              spaceId: input.spaceId,
              runnerId: input.runnerId,
              machineSize: normalizeMachineSize(input.machineSize),
              durationSeconds: input.durationSeconds,
              startedAtMs: input.startedAtMs,
              endedAtMs: input.endedAtMs,
              reason: input.reason,
              entitlementPeriodStartMs: input.entitlementPeriodStartMs ?? null,
              billingRunId: input.billingRunId,
              sliceSeq: input.sliceSeq,
            };

        // 2. Strict per-owner FIFO gate: never skip ahead of an earlier pending settlement.
        const ownerPendingRows = tx
          .select()
          .from(pendingSandboxSettlements)
          .where(eq(pendingSandboxSettlements.executionOwnerId, canonical.ownerUserId))
          .all()
          .sort(comparePendingSettlementOrder);
        const headRow = ownerPendingRows[0];
        if (headRow && headRow.idempotencyKey !== effectiveIdempotencyKey) {
          throw new AppError({
            code: 'RUNTIME_UNAVAILABLE',
            status: 503,
            retryable: true,
            message: 'Earlier pending sandbox settlement must settle first',
            details: {
              ownerUserId: canonical.ownerUserId,
              headIdempotencyKey: headRow.idempotencyKey,
              requestedIdempotencyKey: effectiveIdempotencyKey,
            },
          });
        }

        const ownerExists = tx
          .select({ id: users.id })
          .from(users)
          .where(eq(users.id, canonical.ownerUserId))
          .get();
        const spaceExists = tx
          .select({ id: spaces.id })
          .from(spaces)
          .where(eq(spaces.id, canonical.spaceId))
          .get();
        if (!ownerExists || (!persistedRow && !spaceExists)) {
          if (persistedRow || input.idempotencyKey?.trim()) {
            tx.delete(pendingSandboxSettlements)
              .where(eq(pendingSandboxSettlements.idempotencyKey, effectiveIdempotencyKey))
              .run();
          }
          return {
            normalizedMinutes: 0,
            deductedIncludedMinutes: 0,
            overageMinutes: 0,
            overageCostCents: 0,
            currency: this.config.billingDefaultCurrency,
            committedEndedAtMs: canonical.endedAtMs,
            exhausted: false,
            replayed: false,
          };
        }
        if (canonical.actorUserId !== canonical.ownerUserId) {
          const actorExists = tx
            .select({ id: users.id })
            .from(users)
            .where(eq(users.id, canonical.actorUserId))
            .get();
          if (!actorExists) {
            canonical.actorUserId = canonical.ownerUserId;
          }
        }

        const normalizedMinutes =
          this.config.subscriptionEnforce && canonical.durationSeconds > 0
            ? computeSandboxNormalizedMinutes(canonical.durationSeconds, canonical.machineSize)
            : 0;

        if (!this.config.subscriptionEnforce || canonical.durationSeconds <= 0 || normalizedMinutes <= 0) {
          if (persistedRow || input.idempotencyKey?.trim()) {
            tx.delete(pendingSandboxSettlements)
              .where(eq(pendingSandboxSettlements.idempotencyKey, effectiveIdempotencyKey))
              .run();
          }
          this.advanceRuntimeCursorInTx(tx, {
            spaceId: canonical.spaceId,
            billingRunId: canonical.billingRunId,
            sliceSeq: canonical.sliceSeq,
            committedEndedAtMs: canonical.endedAtMs,
            nowMs: now,
          });
          return {
            normalizedMinutes: 0,
            deductedIncludedMinutes: 0,
            overageMinutes: 0,
            overageCostCents: 0,
            currency: this.config.billingDefaultCurrency,
            committedEndedAtMs: canonical.endedAtMs,
            exhausted: false,
            replayed: false,
          };
        }

        // 3. Remove persistent pending row inside the exact same transaction as settlement/idempotency replay.
        tx.delete(pendingSandboxSettlements)
          .where(eq(pendingSandboxSettlements.idempotencyKey, effectiveIdempotencyKey))
          .run();

        // Idempotency check BEFORE mutating included minutes or wallet balance.
        const { account, existingUsage } = this.billing.findSandboxUsageByIdempotencyKeyInTx(
          tx,
          canonical.ownerUserId,
          effectiveIdempotencyKey,
        );
        if (existingUsage) {
          const committedEndedAtMs =
            typeof existingUsage.sliceEndedAtMs === 'number' &&
            Number.isFinite(existingUsage.sliceEndedAtMs)
              ? existingUsage.sliceEndedAtMs
              : canonical.endedAtMs;
          this.advanceRuntimeCursorInTx(tx, {
            spaceId: canonical.spaceId,
            billingRunId: canonical.billingRunId,
            sliceSeq: canonical.sliceSeq,
            committedEndedAtMs,
            nowMs: now,
          });
          let exhausted = account.status !== 'active';
          if (!this.config.paidBillingEnabled) {
            const subNow = this.ensureAndNormalizeInTx(tx, canonical.ownerUserId, now);
            exhausted = Math.max(0, subNow.includedComputeMinutes - subNow.usedComputeMinutes) <= 0;
          }
          return {
            normalizedMinutes,
            deductedIncludedMinutes: 0,
            overageMinutes: 0,
            overageCostCents: existingUsage.costCents,
            currency: account.currency,
            committedEndedAtMs,
            exhausted,
            replayed: true,
          };
        }

        // Normalize against max(now, endedAtMs) so archived & current periods form a canonical timeline
        const currentSub = this.ensureAndNormalizeInTx(
          tx,
          canonical.ownerUserId,
          Math.max(now, canonical.endedAtMs),
        );
        const { account: ensuredAccount } = this.billing.findSandboxUsageByIdempotencyKeyInTx(
          tx,
          canonical.ownerUserId,
          effectiveIdempotencyKey,
        );
        const currency = ensuredAccount.currency;

        interface PeriodWindowState {
          kind: 'archived' | 'current';
          id: string;
          planId: string;
          includedComputeMinutes: number;
          usedComputeMinutes: number;
          overageMinutes: number;
          overageBilledCents: number;
          periodStartMs: number;
          periodEndMs: number | null;
          dirtyIncluded: boolean;
          dirtyOverage: boolean;
        }

        const archivedRows = tx
          .select()
          .from(subscriptionPeriods)
          .where(eq(subscriptionPeriods.ownerUserId, canonical.ownerUserId))
          .orderBy(asc(subscriptionPeriods.periodStartMs), asc(subscriptionPeriods.archivedAtMs))
          .all();

        const windows: PeriodWindowState[] = [];
        for (const row of archivedRows) {
          if (row.periodEndMs <= row.periodStartMs) continue;
          windows.push({
            kind: 'archived',
            id: row.id,
            planId: row.planId,
            includedComputeMinutes: row.includedComputeMinutes,
            usedComputeMinutes: row.usedComputeMinutes,
            overageMinutes: row.overageMinutes,
            overageBilledCents: row.overageBilledCents,
            periodStartMs: row.periodStartMs,
            periodEndMs: row.periodEndMs,
            dirtyIncluded: false,
            dirtyOverage: false,
          });
        }
        windows.push({
          kind: 'current',
          id: currentSub.id,
          planId: currentSub.planId,
          includedComputeMinutes: currentSub.includedComputeMinutes,
          usedComputeMinutes: currentSub.usedComputeMinutes,
          overageMinutes: currentSub.overageMinutesInPeriod,
          overageBilledCents: currentSub.overageBilledCentsInPeriod,
          periodStartMs: currentSub.currentPeriodStartMs,
          periodEndMs: currentSub.currentPeriodEndMs ?? null,
          dirtyIncluded: false,
          dirtyOverage: false,
        });

        const sliceStart = canonical.startedAtMs;
        const sliceEnd =
          canonical.endedAtMs > sliceStart
            ? canonical.endedAtMs
            : sliceStart + canonical.durationSeconds * 1000;
        const machineMultiplier =
          SANDBOX_MACHINE_SPECS[canonical.machineSize].minuteMultiplier;

        type SplitPiece =
          | { kind: 'standalone'; startMs: number; endMs: number }
          | { kind: 'window'; window: PeriodWindowState; startMs: number; endMs: number };

        const pieces: SplitPiece[] = [];
        let cursorMs = sliceStart;
        for (const win of windows) {
          const winEnd = win.periodEndMs ?? Number.POSITIVE_INFINITY;
          if (winEnd <= sliceStart) continue;
          if (win.periodStartMs >= sliceEnd) break;
          if (win.periodStartMs > cursorMs) {
            pieces.push({ kind: 'standalone', startMs: cursorMs, endMs: win.periodStartMs });
            cursorMs = win.periodStartMs;
          }
          const segStart = Math.max(cursorMs, win.periodStartMs);
          const segEnd = Math.min(sliceEnd, winEnd);
          if (segStart < segEnd) {
            pieces.push({ kind: 'window', window: win, startMs: segStart, endMs: segEnd });
            cursorMs = segEnd;
          }
        }
        if (cursorMs < sliceEnd) {
          pieces.push({ kind: 'standalone', startMs: cursorMs, endMs: sliceEnd });
        }
        if (pieces.length === 0) {
          pieces.push({ kind: 'standalone', startMs: sliceStart, endMs: sliceEnd });
        }

        let cumAllocatedNorm = 0;
        let totalDeductedIncluded = 0;
        let totalOverageMinutes = 0;
        let rawDeltaSum = 0;
        let lastWindowState: PeriodWindowState | null = null;
        let lastStandaloneOverage = 0;
        let lastStandaloneBilled = 0;
        let endedInStandalone = false;

        for (let i = 0; i < pieces.length; i += 1) {
          const piece = pieces[i]!;
          const isLast = i === pieces.length - 1;
          let segNormMin: number;
          if (isLast) {
            segNormMin = Math.max(0, normalizedMinutes - cumAllocatedNorm);
          } else {
            const boundarySec = Math.max(
              0,
              Math.min(canonical.durationSeconds, Math.ceil((piece.endMs - sliceStart) / 1000)),
            );
            const targetCumNorm = Math.min(
              normalizedMinutes,
              computeSandboxNormalizedMinutes(boundarySec, canonical.machineSize),
            );
            segNormMin = Math.max(0, targetCumNorm - cumAllocatedNorm);
            cumAllocatedNorm += segNormMin;
          }
          if (segNormMin <= 0) continue;

          if (piece.kind === 'standalone') {
            if (this.config.paidBillingEnabled) {
              totalOverageMinutes += segNormMin;
              const d = computeOverageDeltaCents(
                lastStandaloneOverage,
                segNormMin,
                lastStandaloneBilled,
                currency,
              );
              rawDeltaSum += d.deltaCents;
              lastStandaloneOverage = d.nextOverageMinutes;
              lastStandaloneBilled += d.deltaCents;
            }
            endedInStandalone = true;
            continue;
          }

          const win = piece.window;
          const isNewerIsolatedPaidPeriod =
            win.planId !== 'free' &&
            canonical.entitlementPeriodStartMs != null &&
            win.periodStartMs > canonical.entitlementPeriodStartMs;
          if (isNewerIsolatedPaidPeriod) {
            if (this.config.paidBillingEnabled) {
              totalOverageMinutes += segNormMin;
              const d = computeOverageDeltaCents(
                lastStandaloneOverage,
                segNormMin,
                lastStandaloneBilled,
                currency,
              );
              rawDeltaSum += d.deltaCents;
              lastStandaloneOverage = d.nextOverageMinutes;
              lastStandaloneBilled += d.deltaCents;
            }
            endedInStandalone = true;
            continue;
          }

          endedInStandalone = false;
          lastWindowState = win;
          const remainingIncluded =
            win.includedComputeMinutes > 0
              ? Math.max(0, win.includedComputeMinutes - win.usedComputeMinutes)
              : 0;
          const deducted = Math.min(remainingIncluded, segNormMin);
          const overage = Math.max(0, segNormMin - deducted);
          if (deducted > 0) {
            win.usedComputeMinutes += deducted;
            win.dirtyIncluded = true;
            totalDeductedIncluded += deducted;
          }
          if (overage > 0 && this.config.paidBillingEnabled) {
            const d = computeOverageDeltaCents(
              win.overageMinutes,
              overage,
              win.overageBilledCents,
              currency,
            );
            rawDeltaSum += d.deltaCents;
            win.overageMinutes = d.nextOverageMinutes;
            win.overageBilledCents += d.deltaCents;
            win.dirtyOverage = true;
            totalOverageMinutes += overage;
          }
        }

        const next1MinDeltaOverride =
          this.config.paidBillingEnabled && (totalOverageMinutes > 0 || rawDeltaSum > 0)
            ? endedInStandalone || !lastWindowState
              ? computeOverageDeltaCents(
                  lastStandaloneOverage,
                  machineMultiplier,
                  lastStandaloneBilled,
                  currency,
                ).deltaCents
              : computeOverageDeltaCents(
                  lastWindowState.overageMinutes,
                  machineMultiplier,
                  lastWindowState.overageBilledCents,
                  currency,
                ).deltaCents
            : 0;

        for (const win of windows) {
          if (!win.dirtyIncluded && !win.dirtyOverage) continue;
          if (win.kind === 'archived') {
            tx.update(subscriptionPeriods)
              .set({
                usedComputeMinutes: win.usedComputeMinutes,
                overageMinutes: win.overageMinutes,
                overageBilledCents: win.overageBilledCents,
              })
              .where(eq(subscriptionPeriods.id, win.id))
              .run();
          } else {
            tx.update(subscriptions)
              .set({
                usedComputeMinutes: win.usedComputeMinutes,
                overageMinutesInPeriod: win.overageMinutes,
                overageBilledCentsInPeriod: win.overageBilledCents,
                updatedAtMs: now,
              })
              .where(eq(subscriptions.id, win.id))
              .run();
          }
        }

        const settled = this.billing.chargeSandboxOverageInTx(tx, {
          ownerUserId: canonical.ownerUserId,
          actorUserId: canonical.actorUserId,
          spaceId: canonical.spaceId,
          runnerId: canonical.runnerId,
          machineSize: canonical.machineSize,
          durationSeconds: canonical.durationSeconds,
          normalizedMinutes,
          overageMinutes: this.config.paidBillingEnabled ? totalOverageMinutes : 0,
          overrideRawDeltaCents: this.config.paidBillingEnabled ? rawDeltaSum : 0,
          overrideNext1MinDeltaCents: this.config.paidBillingEnabled ? next1MinDeltaOverride : 0,
          idempotencyKey: effectiveIdempotencyKey,
          sliceEndedAtMs: canonical.endedAtMs,
          nowMs: now,
        });

        this.advanceRuntimeCursorInTx(tx, {
          spaceId: canonical.spaceId,
          billingRunId: canonical.billingRunId,
          sliceSeq: canonical.sliceSeq,
          committedEndedAtMs: canonical.endedAtMs,
          nowMs: now,
        });

        const currentWindow = windows.find((w) => w.kind === 'current');
        const currentRemaining = currentWindow
          ? Math.max(0, currentWindow.includedComputeMinutes - currentWindow.usedComputeMinutes)
          : 0;
        const exhausted = this.config.paidBillingEnabled
          ? settled.exhausted
          : currentRemaining <= 0;

        return {
          normalizedMinutes,
          deductedIncludedMinutes: totalDeductedIncluded,
          overageMinutes: this.config.paidBillingEnabled ? totalOverageMinutes : 0,
          overageCostCents: settled.costCents,
          currency: settled.currency,
          committedEndedAtMs: canonical.endedAtMs,
          exhausted,
          replayed: false,
        };
      },
      { behavior: 'immediate' },
    );
  }
}
