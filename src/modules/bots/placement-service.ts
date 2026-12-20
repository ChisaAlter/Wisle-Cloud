import { and, asc, desc, eq, gt } from 'drizzle-orm';
import type { SqliteDb } from '../../db/index.js';
import {
  botCronSlotClaims,
  botGroupDeliveries,
  botPlacements,
  botWorkerReceipts,
} from '../../db/schema.js';
import { AppError } from '../../shared/errors.js';
import type { IdentityService } from '../identity/service.js';
import {
  assertValidBotFolder,
  type SwitchHostDescriptor,
  type SwitchHostKind,
} from '../switches/contract.js';

const SAFE_ID_RE = /^[A-Za-z0-9._-]{1,128}$/;
const DEFAULT_LEASE_TTL_MS = 90_000;
const MIN_LEASE_TTL_MS = 10_000;
const MAX_LEASE_TTL_MS = 600_000;

function assertSafeId(value: string, label: string): string {
  const trimmed = value.trim();
  if (!SAFE_ID_RE.test(trimmed) || trimmed === '.' || trimmed === '..' || trimmed.includes('..')) {
    throw new AppError({
      code: 'VALIDATION_ERROR',
      status: 400,
      message: `Invalid ${label}`,
    });
  }
  return trimmed;
}

export interface BotPlacementView {
  spaceId: string;
  botId: string;
  folder: string;
  name: string;
  activeHostKind: SwitchHostKind;
  activeHostId: string | null;
  targetInstanceId: string | null;
  leaseEpoch: number;
  leaseExpiresAtMs: number | null;
  currentRootDigest: string | null;
  homeLogicalChatId: string | null;
  activeRawSessionId: string | null;
  hostState: string;
  autoFailoverEnabled: boolean;
  snapshotRevision: number;
  createdAtMs: number;
  updatedAtMs: number;
}

export interface UpsertBotPlacementInput {
  folder: string;
  name?: string;
  activeHostKind?: SwitchHostKind;
  activeHostId?: string | null;
  targetInstanceId?: string | null;
  leaseEpoch?: number;
  leaseTtlMs?: number;
  currentRootDigest?: string | null;
  homeLogicalChatId?: string | null;
  activeRawSessionId?: string | null;
  hostState?: 'active' | 'switching' | 'offline' | 'retired' | 'taken_over';
  autoFailoverEnabled?: boolean;
}

export interface RenewBotLeaseInput {
  leaseEpoch: number;
  hostId?: string;
  targetInstanceId?: string;
  ttlMs?: number;
}

export interface FencingCheckInput {
  leaseEpoch: number;
  actionKind: string;
  hostId?: string;
  targetInstanceId?: string;
  slotKey?: string;
  automationId?: string;
  slotAt?: string | number;
}

export interface FencingCheckResult {
  allowed: boolean;
  duplicate: boolean;
  leaseEpoch: number;
  snapshotRevision: number;
  activeHostKind: SwitchHostKind;
  activeHostId: string | null;
  claimedByEpoch?: number;
  serverNowMs: number;
}

export interface BotWorkerReceiptView {
  spaceId: string;
  dispatchId: string;
  botId: string;
  leaseEpoch: number;
  outcome: string;
  result: Record<string, unknown>;
  createdAtMs: number;
}

export interface SubmitWorkerReceiptInput {
  dispatchId: string;
  leaseEpoch: number;
  outcome: string;
  result?: Record<string, unknown>;
}

export interface BotGroupDeliveryView {
  spaceId: string;
  groupId: string;
  deliveryId: string;
  seq: number;
  senderBotId: string;
  targetBotId: string;
  targetEpoch: number;
  payloadDigest: string;
  payload: unknown;
  status: string;
  createdAtMs: number;
}

export interface SubmitGroupDeliveryInput {
  deliveryId: string;
  senderBotId: string;
  targetBotId: string;
  targetEpoch: number;
  payloadDigest: string;
  payload?: unknown;
}

type SqliteTx = Parameters<Parameters<SqliteDb['transaction']>[0]>[0];

export class BotPlacementService {
  private readonly now: () => number;
  private readonly cloudSandboxEnabled: boolean;

  constructor(
    private readonly db: SqliteDb,
    private readonly identity: IdentityService,
    options: { now?: () => number; cloudSandboxEnabled?: boolean } = {},
  ) {
    this.now = options.now ?? Date.now;
    this.cloudSandboxEnabled = options.cloudSandboxEnabled ?? true;
  }

  private toView(row: typeof botPlacements.$inferSelect): BotPlacementView {
    return {
      spaceId: row.spaceId,
      botId: row.botId,
      folder: row.folder,
      name: row.name,
      activeHostKind: row.activeHostKind as SwitchHostKind,
      activeHostId: row.activeHostId ?? null,
      targetInstanceId: row.targetInstanceId ?? null,
      leaseEpoch: row.leaseEpoch,
      leaseExpiresAtMs: row.leaseExpiresAtMs ?? null,
      currentRootDigest: row.currentRootDigest ?? null,
      homeLogicalChatId: row.homeLogicalChatId ?? null,
      activeRawSessionId: row.activeRawSessionId ?? null,
      hostState: row.hostState,
      autoFailoverEnabled: Boolean(row.autoFailoverEnabled),
      snapshotRevision: row.snapshotRevision ?? 1,
      createdAtMs: row.createdAtMs,
      updatedAtMs: row.updatedAtMs,
    };
  }

  listPlacements(actorUserId: string, spaceId: string): BotPlacementView[] {
    assertSafeId(spaceId, 'spaceId');
    this.identity.resolveExecutionContext(actorUserId, spaceId);
    const rows = this.db
      .select()
      .from(botPlacements)
      .where(eq(botPlacements.spaceId, spaceId))
      .all();
    return rows.map((r) => this.toView(r));
  }

  getPlacement(actorUserId: string, spaceId: string, botId: string): BotPlacementView | null {
    assertSafeId(spaceId, 'spaceId');
    assertSafeId(botId, 'botId');
    this.identity.resolveExecutionContext(actorUserId, spaceId);
    const row = this.db
      .select()
      .from(botPlacements)
      .where(and(eq(botPlacements.spaceId, spaceId), eq(botPlacements.botId, botId)))
      .get();
    return row ? this.toView(row) : null;
  }

  getPlacementOrThrow(actorUserId: string, spaceId: string, botId: string): BotPlacementView {
    const found = this.getPlacement(actorUserId, spaceId, botId);
    if (!found) {
      throw new AppError({
        code: 'VALIDATION_ERROR',
        status: 404,
        message: `Bot placement ${botId} not found in space ${spaceId}`,
      });
    }
    return found;
  }

  getAuthoritativePlacementInternal(spaceId: string, botId: string): BotPlacementView | null {
    if (!spaceId || !botId) return null;
    const row = this.db
      .select()
      .from(botPlacements)
      .where(and(eq(botPlacements.spaceId, spaceId), eq(botPlacements.botId, botId)))
      .get();
    return row ? this.toView(row) : null;
  }

  /**
   * Compute authoritative placement headers for `/spaces/:spaceId/dsh-bots/*` proxy forwarding.
   */
  getSpaceProxyPlacementMeta(
    spaceId: string,
    botId?: string | null,
  ): { leaseEpoch: number; snapshotRevision: number } {
    if (botId) {
      const specific = this.getAuthoritativePlacementInternal(spaceId, botId);
      if (specific) {
        return {
          leaseEpoch: specific.leaseEpoch,
          snapshotRevision: specific.snapshotRevision,
        };
      }
    }
    const rows = this.db
      .select({
        leaseEpoch: botPlacements.leaseEpoch,
        snapshotRevision: botPlacements.snapshotRevision,
      })
      .from(botPlacements)
      .where(eq(botPlacements.spaceId, spaceId))
      .all();
    if (rows.length === 0) {
      return { leaseEpoch: 1, snapshotRevision: 1 };
    }
    let maxEpoch = 1;
    let maxRev = 1;
    for (const r of rows) {
      if (r.leaseEpoch > maxEpoch) maxEpoch = r.leaseEpoch;
      if ((r.snapshotRevision ?? 1) > maxRev) maxRev = r.snapshotRevision ?? 1;
    }
    return { leaseEpoch: maxEpoch, snapshotRevision: maxRev };
  }

  /**
   * Register or sync an initial/authoritative Bot placement in a single transaction.
   * Rejects epoch rollback (`409 STALE_LEASE_EPOCH`) and monotonically increments `snapshotRevision`.
   */
  upsertPlacement(
    actorUserId: string,
    spaceId: string,
    botId: string,
    input: UpsertBotPlacementInput,
  ): { placement: BotPlacementView; created: boolean } {
    assertSafeId(spaceId, 'spaceId');
    assertSafeId(botId, 'botId');
    this.identity.resolveExecutionContext(actorUserId, spaceId, { requireWrite: true });
    if (input.activeHostKind === 'cloud-sandbox' && !this.cloudSandboxEnabled) {
      throw new AppError({
        code: 'CLOUD_SANDBOX_DISABLED',
        status: 503,
        message:
          'Hosted cloud sandboxes are currently paused on this server. Self-host Wisle-Cloud to run cloud sandboxes.',
      });
    }
    const safeFolder = assertValidBotFolder(input.folder);

    return this.db.transaction(
      (tx) => {
        const now = this.now();
        const existing = tx
          .select()
          .from(botPlacements)
          .where(and(eq(botPlacements.spaceId, spaceId), eq(botPlacements.botId, botId)))
          .get();

        const requestedEpoch = input.leaseEpoch;
        if (existing) {
          if (requestedEpoch !== undefined && requestedEpoch < existing.leaseEpoch) {
            throw new AppError({
              code: 'STALE_LEASE_EPOCH',
              status: 409,
              message: `Cannot roll back bot ${botId} leaseEpoch from ${existing.leaseEpoch} to ${requestedEpoch}`,
              details: {
                currentLeaseEpoch: existing.leaseEpoch,
                providedLeaseEpoch: requestedEpoch,
              },
            });
          }
          const nextEpoch = requestedEpoch ?? existing.leaseEpoch;
          const nextRevision = (existing.snapshotRevision ?? 1) + 1;
          const leaseExpiresAtMs =
            input.leaseTtlMs !== undefined
              ? now + Math.max(MIN_LEASE_TTL_MS, Math.min(MAX_LEASE_TTL_MS, input.leaseTtlMs))
              : existing.leaseExpiresAtMs;

          tx.update(botPlacements)
            .set({
              folder: safeFolder,
              name: input.name?.trim() || existing.name,
              activeHostKind: input.activeHostKind ?? existing.activeHostKind,
              activeHostId:
                input.activeHostId !== undefined ? input.activeHostId : existing.activeHostId,
              targetInstanceId:
                input.targetInstanceId !== undefined
                  ? input.targetInstanceId
                  : existing.targetInstanceId,
              leaseEpoch: nextEpoch,
              leaseExpiresAtMs,
              currentRootDigest:
                input.currentRootDigest !== undefined
                  ? input.currentRootDigest
                  : existing.currentRootDigest,
              homeLogicalChatId:
                input.homeLogicalChatId !== undefined
                  ? input.homeLogicalChatId
                  : existing.homeLogicalChatId,
              activeRawSessionId:
                input.activeRawSessionId !== undefined
                  ? input.activeRawSessionId
                  : existing.activeRawSessionId,
              hostState: input.hostState ?? existing.hostState,
              autoFailoverEnabled:
                input.autoFailoverEnabled !== undefined
                  ? input.autoFailoverEnabled
                  : existing.autoFailoverEnabled,
              snapshotRevision: nextRevision,
              updatedAtMs: now,
            })
            .where(and(eq(botPlacements.spaceId, spaceId), eq(botPlacements.botId, botId)))
            .run();

          const updated = tx
            .select()
            .from(botPlacements)
            .where(and(eq(botPlacements.spaceId, spaceId), eq(botPlacements.botId, botId)))
            .get()!;
          return { placement: this.toView(updated), created: false };
        }

        const initialEpoch = requestedEpoch ?? 1;
        const leaseExpiresAtMs =
          input.leaseTtlMs !== undefined
            ? now + Math.max(MIN_LEASE_TTL_MS, Math.min(MAX_LEASE_TTL_MS, input.leaseTtlMs))
            : now + DEFAULT_LEASE_TTL_MS;

        tx.insert(botPlacements)
          .values({
            spaceId,
            botId,
            folder: safeFolder,
            name: input.name?.trim() || safeFolder,
            activeHostKind: input.activeHostKind ?? 'local',
            activeHostId: input.activeHostId ?? 'local',
            targetInstanceId: input.targetInstanceId ?? null,
            leaseEpoch: initialEpoch,
            leaseExpiresAtMs,
            currentRootDigest: input.currentRootDigest ?? null,
            homeLogicalChatId: input.homeLogicalChatId ?? null,
            activeRawSessionId: input.activeRawSessionId ?? null,
            hostState: input.hostState ?? 'active',
            autoFailoverEnabled: input.autoFailoverEnabled ?? false,
            snapshotRevision: 1,
            createdAtMs: now,
            updatedAtMs: now,
          })
          .run();

        const createdRow = tx
          .select()
          .from(botPlacements)
          .where(and(eq(botPlacements.spaceId, spaceId), eq(botPlacements.botId, botId)))
          .get()!;
        return { placement: this.toView(createdRow), created: true };
      },
      { behavior: 'immediate' },
    );
  }

  /**
   * Renew a bot's active host lease using authoritative server clock.
   * Rejects stale epoch or host mismatch with `409 STALE_LEASE_EPOCH`.
   */
  renewLease(
    actorUserId: string,
    spaceId: string,
    botId: string,
    input: RenewBotLeaseInput,
  ): { placement: BotPlacementView; serverNowMs: number; leaseExpiresAtMs: number } {
    assertSafeId(spaceId, 'spaceId');
    assertSafeId(botId, 'botId');
    this.identity.resolveExecutionContext(actorUserId, spaceId, { requireWrite: true });

    return this.db.transaction(
      (tx) => {
        const existing = tx
          .select()
          .from(botPlacements)
          .where(and(eq(botPlacements.spaceId, spaceId), eq(botPlacements.botId, botId)))
          .get();
        if (!existing) {
          throw new AppError({
            code: 'VALIDATION_ERROR',
            status: 404,
            message: `Bot placement ${botId} not found in space ${spaceId}`,
          });
        }
        if (input.leaseEpoch !== existing.leaseEpoch) {
          throw new AppError({
            code: 'STALE_LEASE_EPOCH',
            status: 409,
            message: `Stale lease epoch on renew for bot ${botId}: authoritative=${existing.leaseEpoch}, provided=${input.leaseEpoch}`,
            details: {
              currentLeaseEpoch: existing.leaseEpoch,
              providedLeaseEpoch: input.leaseEpoch,
              activeHostKind: existing.activeHostKind,
              activeHostId: existing.activeHostId,
            },
          });
        }
        if (
          input.hostId?.trim() &&
          existing.activeHostId &&
          input.hostId.trim() !== existing.activeHostId
        ) {
          throw new AppError({
            code: 'STALE_LEASE_EPOCH',
            status: 409,
            message: `Lease host mismatch for bot ${botId}: authoritative=${existing.activeHostId}, provided=${input.hostId}`,
          });
        }
        if (
          input.targetInstanceId?.trim() &&
          existing.targetInstanceId &&
          input.targetInstanceId.trim() !== existing.targetInstanceId
        ) {
          throw new AppError({
            code: 'STALE_LEASE_EPOCH',
            status: 409,
            message: `Lease targetInstanceId mismatch for bot ${botId}: authoritative=${existing.targetInstanceId}, provided=${input.targetInstanceId}`,
          });
        }

        const serverNowMs = this.now();
        const ttlMs = Math.max(
          MIN_LEASE_TTL_MS,
          Math.min(MAX_LEASE_TTL_MS, input.ttlMs ?? DEFAULT_LEASE_TTL_MS),
        );
        const leaseExpiresAtMs = serverNowMs + ttlMs;

        const res = tx
          .update(botPlacements)
          .set({
            leaseExpiresAtMs,
            updatedAtMs: serverNowMs,
          })
          .where(
            and(
              eq(botPlacements.spaceId, spaceId),
              eq(botPlacements.botId, botId),
              eq(botPlacements.leaseEpoch, input.leaseEpoch),
            ),
          )
          .run();
        if (res.changes !== 1) {
          throw new AppError({
            code: 'STALE_LEASE_EPOCH',
            status: 409,
            message: `Concurrent epoch update detected while renewing lease for bot ${botId}`,
          });
        }

        const updated = tx
          .select()
          .from(botPlacements)
          .where(and(eq(botPlacements.spaceId, spaceId), eq(botPlacements.botId, botId)))
          .get()!;
        return {
          placement: this.toView(updated),
          serverNowMs,
          leaseExpiresAtMs,
        };
      },
      { behavior: 'immediate' },
    );
  }

  /**
   * Authoritative boundary fencing check & cross-epoch Cron slot deduplication.
   * Rejects stale `leaseEpoch` or host mismatch with `409 STALE_LEASE_EPOCH`.
   * For cron/slot claims, atomically records `(space_id, bot_id, automation_id, slot_at)`
   * in `bot_cron_slot_claims` so a slot fires at most once across all epochs.
   */
  checkFencing(
    actorUserId: string,
    spaceId: string,
    botId: string,
    input: FencingCheckInput,
  ): FencingCheckResult {
    assertSafeId(spaceId, 'spaceId');
    assertSafeId(botId, 'botId');
    this.identity.resolveExecutionContext(actorUserId, spaceId, { requireWrite: true });

    return this.db.transaction(
      (tx) => {
        const serverNowMs = this.now();
        const existing = tx
          .select()
          .from(botPlacements)
          .where(and(eq(botPlacements.spaceId, spaceId), eq(botPlacements.botId, botId)))
          .get();
        if (!existing) {
          throw new AppError({
            code: 'VALIDATION_ERROR',
            status: 404,
            message: `Bot placement ${botId} not found in space ${spaceId}`,
          });
        }
        if (input.leaseEpoch < existing.leaseEpoch) {
          throw new AppError({
            code: 'STALE_LEASE_EPOCH',
            status: 409,
            message: `Fencing rejected stale leaseEpoch for bot ${botId}: authoritative=${existing.leaseEpoch}, provided=${input.leaseEpoch}`,
            details: {
              currentLeaseEpoch: existing.leaseEpoch,
              providedLeaseEpoch: input.leaseEpoch,
              activeHostKind: existing.activeHostKind,
              activeHostId: existing.activeHostId,
            },
          });
        }
        if (
          input.hostId?.trim() &&
          existing.activeHostId &&
          input.hostId.trim() !== existing.activeHostId
        ) {
          throw new AppError({
            code: 'STALE_LEASE_EPOCH',
            status: 409,
            message: `Fencing rejected host mismatch for bot ${botId}: authoritative=${existing.activeHostId}, provided=${input.hostId}`,
          });
        }
        if (
          input.targetInstanceId?.trim() &&
          existing.targetInstanceId &&
          input.targetInstanceId.trim() !== existing.targetInstanceId
        ) {
          throw new AppError({
            code: 'STALE_LEASE_EPOCH',
            status: 409,
            message: `Fencing rejected targetInstanceId mismatch for bot ${botId}`,
          });
        }

        const hasCronSlot =
          Boolean(input.automationId?.trim() && input.slotAt !== undefined && String(input.slotAt).trim()) ||
          Boolean(input.slotKey?.trim());

        if (hasCronSlot) {
          const automationId = input.automationId?.trim() || 'slot';
          const slotAt =
            input.slotAt !== undefined && String(input.slotAt).trim()
              ? String(input.slotAt).trim()
              : input.slotKey!.trim();

          const inserted = tx
            .insert(botCronSlotClaims)
            .values({
              spaceId,
              botId,
              automationId,
              slotAt,
              leaseEpoch: input.leaseEpoch,
              hostId: input.hostId?.trim() || existing.activeHostId || null,
              claimedAtMs: serverNowMs,
            })
            .onConflictDoNothing()
            .run();

          if (inserted.changes === 0) {
            const prior = tx
              .select({ leaseEpoch: botCronSlotClaims.leaseEpoch })
              .from(botCronSlotClaims)
              .where(
                and(
                  eq(botCronSlotClaims.spaceId, spaceId),
                  eq(botCronSlotClaims.botId, botId),
                  eq(botCronSlotClaims.automationId, automationId),
                  eq(botCronSlotClaims.slotAt, slotAt),
                ),
              )
              .get();
            return {
              allowed: false,
              duplicate: true,
              leaseEpoch: existing.leaseEpoch,
              snapshotRevision: existing.snapshotRevision ?? 1,
              activeHostKind: existing.activeHostKind as SwitchHostKind,
              activeHostId: existing.activeHostId ?? null,
              claimedByEpoch: prior?.leaseEpoch,
              serverNowMs,
            };
          }
        }

        return {
          allowed: true,
          duplicate: false,
          leaseEpoch: existing.leaseEpoch,
          snapshotRevision: existing.snapshotRevision ?? 1,
          activeHostKind: existing.activeHostKind as SwitchHostKind,
          activeHostId: existing.activeHostId ?? null,
          serverNowMs,
        };
      },
      { behavior: 'immediate' },
    );
  }

  getCurrentEpochInTx(tx: SqliteTx, spaceId: string, botId: string): number {
    const row = tx
      .select({ leaseEpoch: botPlacements.leaseEpoch })
      .from(botPlacements)
      .where(and(eq(botPlacements.spaceId, spaceId), eq(botPlacements.botId, botId)))
      .get();
    return row?.leaseEpoch ?? 1;
  }

  /**
   * Authoritative single-transaction CAS update for a Bot placement during switch commit.
   */
  commitPlacementInTx(
    tx: SqliteTx,
    input: {
      spaceId: string;
      botId: string;
      sourceEpoch: number;
      nextEpoch: number;
      targetHost: SwitchHostDescriptor;
      targetInstanceId: string;
      rootDigest: string;
      activeRawSessionId: string;
      folder?: string;
      name?: string;
      homeLogicalChatId?: string;
      now: number;
    },
  ): BotPlacementView {
    const existing = tx
      .select()
      .from(botPlacements)
      .where(and(eq(botPlacements.spaceId, input.spaceId), eq(botPlacements.botId, input.botId)))
      .get();

    const activeHostId =
      input.targetHost.hostId ?? input.targetHost.deviceId ?? input.targetHost.spaceId ?? input.spaceId;

    if (!existing) {
      if (input.sourceEpoch !== 1) {
        throw new AppError({
          code: 'STALE_LEASE_EPOCH',
          status: 409,
          message: `Bot ${input.botId} has no existing placement (expected sourceEpoch=1, got ${input.sourceEpoch})`,
        });
      }
      const safeFolder = assertValidBotFolder(input.folder?.trim() || input.botId);
      tx.insert(botPlacements)
        .values({
          spaceId: input.spaceId,
          botId: input.botId,
          folder: safeFolder,
          name: input.name?.trim() || safeFolder,
          activeHostKind: input.targetHost.kind,
          activeHostId,
          targetInstanceId: input.targetInstanceId,
          leaseEpoch: input.nextEpoch,
          leaseExpiresAtMs: input.now + DEFAULT_LEASE_TTL_MS,
          currentRootDigest: input.rootDigest,
          homeLogicalChatId: input.homeLogicalChatId ?? null,
          activeRawSessionId: input.activeRawSessionId,
          hostState: 'active',
          autoFailoverEnabled: false,
          snapshotRevision: 1,
          createdAtMs: input.now,
          updatedAtMs: input.now,
        })
        .run();
    } else {
      if (existing.leaseEpoch !== input.sourceEpoch) {
        throw new AppError({
          code: 'STALE_LEASE_EPOCH',
          status: 409,
          message: `Stale lease epoch for bot ${input.botId}: expected ${existing.leaseEpoch}, got ${input.sourceEpoch}`,
          details: {
            currentLeaseEpoch: existing.leaseEpoch,
            providedSourceEpoch: input.sourceEpoch,
          },
        });
      }
      const res = tx
        .update(botPlacements)
        .set({
          activeHostKind: input.targetHost.kind,
          activeHostId,
          targetInstanceId: input.targetInstanceId,
          leaseEpoch: input.nextEpoch,
          leaseExpiresAtMs: input.now + DEFAULT_LEASE_TTL_MS,
          currentRootDigest: input.rootDigest,
          activeRawSessionId: input.activeRawSessionId,
          ...(input.homeLogicalChatId ? { homeLogicalChatId: input.homeLogicalChatId } : {}),
          hostState: 'active',
          snapshotRevision: (existing.snapshotRevision ?? 1) + 1,
          updatedAtMs: input.now,
        })
        .where(
          and(
            eq(botPlacements.spaceId, input.spaceId),
            eq(botPlacements.botId, input.botId),
            eq(botPlacements.leaseEpoch, input.sourceEpoch),
          ),
        )
        .run();
      if (res.changes !== 1) {
        throw new AppError({
          code: 'STALE_LEASE_EPOCH',
          status: 409,
          message: `Concurrent placement modification detected for bot ${input.botId}`,
        });
      }
    }

    const updated = tx
      .select()
      .from(botPlacements)
      .where(and(eq(botPlacements.spaceId, input.spaceId), eq(botPlacements.botId, input.botId)))
      .get()!;
    return this.toView(updated);
  }

  /**
   * Idempotently accept a Worker execution receipt only if its `leaseEpoch` matches the
   * Bot's current authoritative `lease_epoch` (`409 STALE_LEASE_EPOCH` for stale workers).
   */
  submitWorkerReceipt(
    actorUserId: string,
    spaceId: string,
    botId: string,
    input: SubmitWorkerReceiptInput,
  ): { receipt: BotWorkerReceiptView; replayed: boolean } {
    assertSafeId(spaceId, 'spaceId');
    assertSafeId(botId, 'botId');
    const dispatchId = assertSafeId(input.dispatchId, 'dispatchId');
    this.identity.resolveExecutionContext(actorUserId, spaceId, { requireWrite: true });

    const toReceiptView = (
      row: typeof botWorkerReceipts.$inferSelect,
    ): BotWorkerReceiptView => ({
      spaceId: row.spaceId,
      dispatchId: row.dispatchId,
      botId: row.botId,
      leaseEpoch: row.leaseEpoch,
      outcome: row.outcome,
      result: JSON.parse(row.resultJson) as Record<string, unknown>,
      createdAtMs: row.createdAtMs,
    });

    return this.db.transaction(
      (tx) => {
        const placement = tx
          .select()
          .from(botPlacements)
          .where(and(eq(botPlacements.spaceId, spaceId), eq(botPlacements.botId, botId)))
          .get();
        if (!placement) {
          throw new AppError({
            code: 'VALIDATION_ERROR',
            status: 404,
            message: `Bot placement ${botId} not found in space ${spaceId}`,
          });
        }

        const existing = tx
          .select()
          .from(botWorkerReceipts)
          .where(
            and(
              eq(botWorkerReceipts.spaceId, spaceId),
              eq(botWorkerReceipts.dispatchId, dispatchId),
            ),
          )
          .get();

        if (existing) {
          if (
            existing.botId !== botId ||
            existing.leaseEpoch !== input.leaseEpoch ||
            existing.outcome !== input.outcome
          ) {
            throw new AppError({
              code:
                input.leaseEpoch < placement.leaseEpoch
                  ? 'STALE_LEASE_EPOCH'
                  : 'IDEMPOTENCY_DIGEST_MISMATCH',
              status: 409,
              message: `Worker receipt ${dispatchId} already recorded with different metadata or epoch`,
            });
          }
          return { receipt: toReceiptView(existing), replayed: true };
        }

        if (input.leaseEpoch !== placement.leaseEpoch) {
          throw new AppError({
            code: 'STALE_LEASE_EPOCH',
            status: 409,
            message: `Worker receipt ${dispatchId} rejected: authoritative leaseEpoch=${placement.leaseEpoch}, provided=${input.leaseEpoch}`,
            details: {
              currentLeaseEpoch: placement.leaseEpoch,
              providedLeaseEpoch: input.leaseEpoch,
            },
          });
        }

        const now = this.now();
        tx.insert(botWorkerReceipts)
          .values({
            spaceId,
            dispatchId,
            botId,
            leaseEpoch: input.leaseEpoch,
            outcome: input.outcome,
            resultJson: JSON.stringify(input.result ?? {}),
            createdAtMs: now,
          })
          .run();

        const created = tx
          .select()
          .from(botWorkerReceipts)
          .where(
            and(
              eq(botWorkerReceipts.spaceId, spaceId),
              eq(botWorkerReceipts.dispatchId, dispatchId),
            ),
          )
          .get()!;
        return { receipt: toReceiptView(created), replayed: false };
      },
      { behavior: 'immediate' },
    );
  }

  /**
   * Single-writer cross-host group delivery:
   * - Deduplicates strictly by `(space_id, group_id, delivery_id)`
   * - Enforces `targetEpoch === targetBot.leaseEpoch` (`409 STALE_LEASE_EPOCH`)
   * - Allocates strictly monotonic `seq` within the group inside an IMMEDIATE transaction
   */
  submitGroupDelivery(
    actorUserId: string,
    spaceId: string,
    groupId: string,
    input: SubmitGroupDeliveryInput,
  ): { delivery: BotGroupDeliveryView; duplicate: boolean } {
    assertSafeId(spaceId, 'spaceId');
    assertSafeId(groupId, 'groupId');
    const deliveryId = assertSafeId(input.deliveryId, 'deliveryId');
    const senderBotId = assertSafeId(input.senderBotId, 'senderBotId');
    const targetBotId = assertSafeId(input.targetBotId, 'targetBotId');
    const normDigest = input.payloadDigest.trim().toLowerCase();
    this.identity.resolveExecutionContext(actorUserId, spaceId, { requireWrite: true });

    const toDeliveryView = (
      row: typeof botGroupDeliveries.$inferSelect,
    ): BotGroupDeliveryView => ({
      spaceId: row.spaceId,
      groupId: row.groupId,
      deliveryId: row.deliveryId,
      seq: row.seq,
      senderBotId: row.senderBotId,
      targetBotId: row.targetBotId,
      targetEpoch: row.targetEpoch,
      payloadDigest: row.payloadDigest,
      payload: JSON.parse(row.payloadJson) as unknown,
      status: row.status,
      createdAtMs: row.createdAtMs,
    });

    return this.db.transaction(
      (tx) => {
        const existing = tx
          .select()
          .from(botGroupDeliveries)
          .where(
            and(
              eq(botGroupDeliveries.spaceId, spaceId),
              eq(botGroupDeliveries.groupId, groupId),
              eq(botGroupDeliveries.deliveryId, deliveryId),
            ),
          )
          .get();

        if (existing) {
          if (
            existing.payloadDigest.toLowerCase() !== normDigest ||
            existing.senderBotId !== senderBotId ||
            existing.targetBotId !== targetBotId
          ) {
            throw new AppError({
              code: 'IDEMPOTENCY_DIGEST_MISMATCH',
              status: 409,
              message: `Group delivery ${deliveryId} already exists with different payload or routing`,
            });
          }
          return { delivery: toDeliveryView(existing), duplicate: true };
        }

        const targetPlacement = tx
          .select()
          .from(botPlacements)
          .where(and(eq(botPlacements.spaceId, spaceId), eq(botPlacements.botId, targetBotId)))
          .get();

        if (targetPlacement && targetPlacement.leaseEpoch !== input.targetEpoch) {
          throw new AppError({
            code: 'STALE_LEASE_EPOCH',
            status: 409,
            message: `Cross-host group delivery rejected for target bot ${targetBotId}: authoritative epoch=${targetPlacement.leaseEpoch}, provided=${input.targetEpoch}`,
            details: {
              currentLeaseEpoch: targetPlacement.leaseEpoch,
              providedTargetEpoch: input.targetEpoch,
            },
          });
        }

        const latest = tx
          .select({ seq: botGroupDeliveries.seq })
          .from(botGroupDeliveries)
          .where(
            and(eq(botGroupDeliveries.spaceId, spaceId), eq(botGroupDeliveries.groupId, groupId)),
          )
          .orderBy(desc(botGroupDeliveries.seq))
          .limit(1)
          .get();
        const nextSeq = (latest?.seq ?? 0) + 1;
        const now = this.now();

        tx.insert(botGroupDeliveries)
          .values({
            spaceId,
            groupId,
            deliveryId,
            seq: nextSeq,
            senderBotId,
            targetBotId,
            targetEpoch: input.targetEpoch,
            payloadDigest: normDigest,
            payloadJson: JSON.stringify(input.payload ?? {}),
            status: 'delivered',
            createdAtMs: now,
          })
          .run();

        const created = tx
          .select()
          .from(botGroupDeliveries)
          .where(
            and(
              eq(botGroupDeliveries.spaceId, spaceId),
              eq(botGroupDeliveries.groupId, groupId),
              eq(botGroupDeliveries.deliveryId, deliveryId),
            ),
          )
          .get()!;
        return { delivery: toDeliveryView(created), duplicate: false };
      },
      { behavior: 'immediate' },
    );
  }

  listGroupDeliveries(
    actorUserId: string,
    spaceId: string,
    groupId: string,
    afterSeq?: number,
  ): BotGroupDeliveryView[] {
    assertSafeId(spaceId, 'spaceId');
    assertSafeId(groupId, 'groupId');
    this.identity.resolveExecutionContext(actorUserId, spaceId);

    const conditions = [
      eq(botGroupDeliveries.spaceId, spaceId),
      eq(botGroupDeliveries.groupId, groupId),
    ];
    if (afterSeq !== undefined && Number.isFinite(afterSeq)) {
      conditions.push(gt(botGroupDeliveries.seq, Math.trunc(afterSeq)));
    }
    const rows = this.db
      .select()
      .from(botGroupDeliveries)
      .where(and(...conditions))
      .orderBy(asc(botGroupDeliveries.seq))
      .all();
    return rows.map((row) => ({
      spaceId: row.spaceId,
      groupId: row.groupId,
      deliveryId: row.deliveryId,
      seq: row.seq,
      senderBotId: row.senderBotId,
      targetBotId: row.targetBotId,
      targetEpoch: row.targetEpoch,
      payloadDigest: row.payloadDigest,
      payload: JSON.parse(row.payloadJson) as unknown,
      status: row.status,
      createdAtMs: row.createdAtMs,
    }));
  }
}
