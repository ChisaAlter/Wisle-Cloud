import { createHash, randomUUID } from 'node:crypto';
import { and, desc, eq, sql } from 'drizzle-orm';
import type { SqliteDb } from '../../db/index.js';
import {
  botCheckpoints,
  botPlacements,
  botReconcileConflicts,
  executionSwitches,
  imInboxEvents,
  imOutboundReceipts,
} from '../../db/schema.js';
import { AppError } from '../../shared/errors.js';
import type { IdentityService } from '../identity/service.js';
import type { SpaceRuntimeService } from '../runtime/sandbox-driver.js';
import {
  G3_FAILOVER_CONTRACT,
  type SwitchHostKind,
} from '../switches/contract.js';
import type { BotPlacementService, BotPlacementView } from './placement-service.js';

const SAFE_ID_RE = /^[A-Za-z0-9._-]{1,128}$/;
const DEFAULT_TAKEOVER_LEASE_TTL_MS = 90_000;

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

function sha256Hex(value: unknown): string {
  return createHash('sha256').update(JSON.stringify(value)).digest('hex');
}

function safeParseJson<T>(raw: string | null | undefined, fallback: T): T {
  if (!raw) return fallback;
  try {
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}

export type ReconcileDataType =
  | 'messages_draft'
  | 'soul_notes_three_way'
  | 'journal_tsv_work_items'
  | 'im_inbox_outbox';

export interface BotCheckpointView {
  id: string;
  spaceId: string;
  botId: string;
  leaseEpoch: number;
  rootDigest: string;
  watermarks: Record<string, unknown>;
  replicatedToCloud: boolean;
  createdAtMs: number;
}

export interface RecordCheckpointInput {
  leaseEpoch: number;
  rootDigest: string;
  watermarks?: Record<string, unknown>;
  replicatedToCloud?: boolean;
}

export interface FailoverChannelDescriptor {
  channel: string;
  transport?: 'webhook' | 'polling' | 'long_connection' | 'managed_gateway';
  longConnection?: boolean;
  managedByControlPlane?: boolean;
  exclusiveConsumerSupported?: boolean;
}

export interface FailoverTakeoverInput {
  operationId?: string;
  targetInstanceId?: string;
  gracePeriodMs?: number;
  allowOfflineAuthoritativeExecution?: boolean;
  channels?: FailoverChannelDescriptor[];
  reason?: string;
}

export interface FailoverTakeoverResult {
  operationId: string;
  replayed: boolean;
  previousEpoch: number;
  leaseEpoch: number;
  confirmedCheckpoint: BotCheckpointView | null;
  confirmedRootDigest: string;
  placement: BotPlacementView;
  wokeSandbox: boolean;
  runtimeState: string | null;
  wakeError: string | null;
  serverNowMs: number;
}

export interface ImInboxEventView {
  id: string;
  spaceId: string;
  botId: string;
  channel: string;
  accountId: string;
  conversationId: string;
  eventId: string;
  payload: unknown;
  deliveredEpoch: number;
  status: string;
  createdAtMs: number;
}

export interface IngestImInboundInput {
  botId: string;
  channel: string;
  accountId: string;
  conversationId: string;
  eventId: string;
  payload?: unknown;
}

export interface IngestImInboundResult {
  event: ImInboxEventView;
  duplicate: boolean;
  deliveredEpoch: number;
  authoritativeEpoch: number;
  activeHostKind: SwitchHostKind;
}

export interface ImOutboundReceiptView {
  id: string;
  spaceId: string;
  botId: string;
  leaseEpoch: number;
  channel: string;
  businessKey: string;
  payloadDigest: string;
  status: 'sent' | 'pending_reconcile' | 'failed' | 'reconciled';
  providerReceiptId: string | null;
  errorMessage: string | null;
  createdAtMs: number;
  updatedAtMs: number;
}

export interface DispatchImOutboundInput {
  botId: string;
  leaseEpoch: number;
  channel: string;
  businessKey: string;
  payloadDigest: string;
  providerOutcome?: 'sent' | 'unknown' | 'failed';
  providerReceiptId?: string | null;
  errorMessage?: string | null;
}

export interface DispatchImOutboundResult {
  receipt: ImOutboundReceiptView;
  replayed: boolean;
  pausedAutoRetry: boolean;
  authoritativeEpoch: number;
}

export interface ResolvePendingOutboundInput {
  resolution: 'reconciled' | 'failed';
  providerReceiptId?: string | null;
  errorMessage?: string | null;
}

export interface BotReconcileConflictView {
  id: string;
  spaceId: string;
  botId: string;
  baseRootDigest: string | null;
  dataType: ReconcileDataType;
  status: 'open' | 'resolved';
  payload: unknown;
  resolution: unknown;
  createdAtMs: number;
  updatedAtMs: number;
}

export interface SubmitReconcileItemInput {
  dataType: ReconcileDataType;
  payload: unknown;
  status?: 'open' | 'resolved';
  resolution?: unknown;
}

export interface SubmitReconcileInput {
  clientLeaseEpoch?: number;
  baseRootDigest?: string | null;
  items?: SubmitReconcileItemInput[];
}

export interface SubmitReconcileResult {
  stale: boolean;
  authoritativeEpoch: number;
  activeHostKind: SwitchHostKind;
  activeHostId: string | null;
  hostState: string;
  currentRootDigest: string | null;
  createdConflicts: BotReconcileConflictView[];
  openConflictCount: number;
  pendingOutboundCount: number;
  serverNowMs: number;
}

export interface ListReconcileConflictsResult {
  stale: boolean;
  authoritativeEpoch: number;
  activeHostKind: SwitchHostKind;
  activeHostId: string | null;
  hostState: string;
  currentRootDigest: string | null;
  items: BotReconcileConflictView[];
  pendingOutboundCount: number;
  serverNowMs: number;
}

export class FailoverAndImGatewayService {
  private readonly now: () => number;

  constructor(
    private readonly db: SqliteDb,
    private readonly identity: IdentityService,
    private readonly runtimeService: SpaceRuntimeService,
    private readonly botPlacements: BotPlacementService,
    options: { now?: () => number } = {},
  ) {
    this.now = options.now ?? Date.now;
  }

  private toCheckpointView(row: typeof botCheckpoints.$inferSelect): BotCheckpointView {
    return {
      id: row.id,
      spaceId: row.spaceId,
      botId: row.botId,
      leaseEpoch: row.leaseEpoch,
      rootDigest: row.rootDigest,
      watermarks: safeParseJson<Record<string, unknown>>(row.watermarksJson, {}),
      replicatedToCloud: Boolean(row.replicatedToCloud),
      createdAtMs: row.createdAtMs,
    };
  }

  private toInboxEventView(row: typeof imInboxEvents.$inferSelect): ImInboxEventView {
    return {
      id: row.id,
      spaceId: row.spaceId,
      botId: row.botId,
      channel: row.channel,
      accountId: row.accountId,
      conversationId: row.conversationId,
      eventId: row.eventId,
      payload: safeParseJson<unknown>(row.payloadJson, {}),
      deliveredEpoch: row.deliveredEpoch,
      status: row.status,
      createdAtMs: row.createdAtMs,
    };
  }

  private toOutboundReceiptView(row: typeof imOutboundReceipts.$inferSelect): ImOutboundReceiptView {
    return {
      id: row.id,
      spaceId: row.spaceId,
      botId: row.botId,
      leaseEpoch: row.leaseEpoch,
      channel: row.channel,
      businessKey: row.businessKey,
      payloadDigest: row.payloadDigest,
      status: row.status as ImOutboundReceiptView['status'],
      providerReceiptId: row.providerReceiptId ?? null,
      errorMessage: row.errorMessage ?? null,
      createdAtMs: row.createdAtMs,
      updatedAtMs: row.updatedAtMs,
    };
  }

  private toReconcileConflictView(
    row: typeof botReconcileConflicts.$inferSelect,
  ): BotReconcileConflictView {
    return {
      id: row.id,
      spaceId: row.spaceId,
      botId: row.botId,
      baseRootDigest: row.baseRootDigest ?? null,
      dataType: row.dataType as ReconcileDataType,
      status: row.status as BotReconcileConflictView['status'],
      payload: safeParseJson<unknown>(row.payloadJson, {}),
      resolution: row.resolutionJson ? safeParseJson<unknown>(row.resolutionJson, null) : null,
      createdAtMs: row.createdAtMs,
      updatedAtMs: row.updatedAtMs,
    };
  }

  private toPlacementView(row: typeof botPlacements.$inferSelect): BotPlacementView {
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

  /**
   * Persist a Bot checkpoint watermark. Only checkpoints with `replicatedToCloud: true`
   * advance the cloud-confirmed recovery watermark used by failover takeover.
   */
  recordCheckpoint(
    actorUserId: string,
    spaceId: string,
    botId: string,
    input: RecordCheckpointInput,
  ): BotCheckpointView {
    assertSafeId(spaceId, 'spaceId');
    assertSafeId(botId, 'botId');
    this.identity.resolveExecutionContext(actorUserId, spaceId, { requireWrite: true });

    const rootDigest = input.rootDigest.trim();
    if (!rootDigest) {
      throw new AppError({
        code: 'VALIDATION_ERROR',
        status: 400,
        message: 'rootDigest is required',
      });
    }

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
        if (input.leaseEpoch !== placement.leaseEpoch) {
          throw new AppError({
            code: 'STALE_LEASE_EPOCH',
            status: 409,
            message: `Stale lease epoch ${input.leaseEpoch}; authoritative epoch is ${placement.leaseEpoch}`,
            details: {
              expectedEpoch: placement.leaseEpoch,
              providedEpoch: input.leaseEpoch,
              activeHostKind: placement.activeHostKind,
            },
          });
        }

        const now = this.now();
        const id = `chk_${randomUUID()}`;
        const replicatedToCloud = Boolean(input.replicatedToCloud);

        tx.insert(botCheckpoints)
          .values({
            id,
            spaceId,
            botId,
            leaseEpoch: input.leaseEpoch,
            rootDigest,
            watermarksJson: JSON.stringify(input.watermarks ?? {}),
            replicatedToCloud,
            createdAtMs: now,
          })
          .run();

        const inserted = tx
          .select()
          .from(botCheckpoints)
          .where(eq(botCheckpoints.id, id))
          .get();
        return this.toCheckpointView(inserted!);
      },
      { behavior: 'immediate' },
    );
  }

  /**
   * Retrieve the latest confirmed (cloud-replicated) checkpoint watermark for a Bot.
   */
  getLatestCheckpoint(
    actorUserId: string,
    spaceId: string,
    botId: string,
    options: { includeUnconfirmed?: boolean } = {},
  ): BotCheckpointView | null {
    assertSafeId(spaceId, 'spaceId');
    assertSafeId(botId, 'botId');
    this.identity.resolveExecutionContext(actorUserId, spaceId);

    const conditions = [eq(botCheckpoints.spaceId, spaceId), eq(botCheckpoints.botId, botId)];
    if (!options.includeUnconfirmed) {
      conditions.push(eq(botCheckpoints.replicatedToCloud, true));
    }

    const row = this.db
      .select()
      .from(botCheckpoints)
      .where(and(...conditions))
      .orderBy(desc(botCheckpoints.createdAtMs), desc(sql`rowid`))
      .limit(1)
      .get();
    return row ? this.toCheckpointView(row) : null;
  }

  /**
   * Execute single-transaction CAS failover takeover to cloud-sandbox once the server-clock
   * lease expiry + grace period has elapsed, using only the latest cloud-confirmed checkpoint.
   */
  async executeFailoverTakeover(
    actorUserId: string,
    spaceId: string,
    botId: string,
    input: FailoverTakeoverInput = {},
  ): Promise<FailoverTakeoverResult> {
    assertSafeId(spaceId, 'spaceId');
    assertSafeId(botId, 'botId');
    this.identity.resolveExecutionContext(actorUserId, spaceId, { requireWrite: true });
    this.runtimeService.assertExecutionModeAllowed('cloud_sandbox');

    if (input.allowOfflineAuthoritativeExecution === true) {
      throw new AppError({
        code: 'FAILOVER_POLICY_CONFLICT',
        status: 409,
        message:
          'Offline authoritative execution conflicts with single-authoritative-history failover policy',
        details: {
          invariant: G3_FAILOVER_CONTRACT.offlineModeInvariant,
        },
      });
    }

    if (input.channels && input.channels.length > 0) {
      for (const ch of input.channels) {
        const isLongConnection =
          ch.transport === 'long_connection' || ch.longConnection === true;
        if (
          isLongConnection &&
          ch.managedByControlPlane !== true &&
          ch.exclusiveConsumerSupported !== true
        ) {
          throw new AppError({
            code: 'CHANNEL_NOT_TAKEOVER_ELIGIBLE',
            status: 409,
            message: `Long-connection channel "${ch.channel}" is neither managed by control plane nor supports exclusive consumer takeover`,
            details: {
              channel: ch.channel,
              transport: ch.transport ?? 'long_connection',
            },
          });
        }
      }
    }

    const gracePeriodMs =
      input.gracePeriodMs !== undefined
        ? Math.max(0, Math.trunc(input.gracePeriodMs))
        : G3_FAILOVER_CONTRACT.defaultGracePeriodMs;

    const operationId = input.operationId
      ? assertSafeId(input.operationId, 'operationId')
      : `sw_failover_${randomUUID()}`;

    const requestDigest = sha256Hex({
      kind: 'failover_takeover',
      spaceId,
      botId,
      targetInstanceId: input.targetInstanceId ?? null,
      gracePeriodMs,
    });

    const txOutcome = this.db.transaction(
      (tx) => {
        const now = this.now();

        const existingOp = tx
          .select()
          .from(executionSwitches)
          .where(eq(executionSwitches.operationId, operationId))
          .get();
        if (existingOp) {
          if (
            existingOp.spaceId !== spaceId ||
            existingOp.resourceKind !== 'bot' ||
            existingOp.resourceId !== botId ||
            existingOp.requestDigest !== requestDigest
          ) {
            throw new AppError({
              code: 'IDEMPOTENCY_DIGEST_MISMATCH',
              status: 409,
              message: `Operation ${operationId} already exists with a different failover request digest`,
            });
          }
          const currentPlacementRow = tx
            .select()
            .from(botPlacements)
            .where(and(eq(botPlacements.spaceId, spaceId), eq(botPlacements.botId, botId)))
            .get();
          if (!currentPlacementRow) {
            throw new AppError({
              code: 'VALIDATION_ERROR',
              status: 404,
              message: `Bot placement ${botId} not found in space ${spaceId}`,
            });
          }
          const latestConfirmed = tx
            .select()
            .from(botCheckpoints)
            .where(
              and(
                eq(botCheckpoints.spaceId, spaceId),
                eq(botCheckpoints.botId, botId),
                eq(botCheckpoints.replicatedToCloud, true),
              ),
            )
            .orderBy(desc(botCheckpoints.createdAtMs), desc(sql`rowid`))
            .limit(1)
            .get();

          return {
            operationId,
            replayed: true,
            previousEpoch: existingOp.sourceEpoch,
            leaseEpoch: currentPlacementRow.leaseEpoch,
            confirmedCheckpoint: latestConfirmed ? this.toCheckpointView(latestConfirmed) : null,
            confirmedRootDigest:
              existingOp.rootDigest ?? currentPlacementRow.currentRootDigest ?? '',
            placement: this.toPlacementView(currentPlacementRow),
            serverNowMs: now,
          };
        }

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

        if (!placement.autoFailoverEnabled) {
          throw new AppError({
            code: 'FAILOVER_DISABLED',
            status: 409,
            message: `Auto-failover is disabled for bot ${botId}`,
            details: {
              botId,
              autoFailoverEnabled: false,
            },
          });
        }

        const leaseExpiresAtMs = placement.leaseExpiresAtMs;
        if (leaseExpiresAtMs === null || leaseExpiresAtMs === undefined) {
          throw new AppError({
            code: 'FAILOVER_GRACE_NOT_ELAPSED',
            status: 409,
            message: `Bot ${botId} has no recorded lease expiry; cannot evaluate server-clock grace period`,
            details: {
              serverNowMs: now,
              leaseExpiresAtMs: null,
              gracePeriodMs,
            },
          });
        }

        const eligibleAtMs = leaseExpiresAtMs + gracePeriodMs;
        if (now < eligibleAtMs) {
          throw new AppError({
            code: 'FAILOVER_GRACE_NOT_ELAPSED',
            status: 409,
            message: `Failover grace period has not elapsed (${eligibleAtMs - now}ms remaining)`,
            details: {
              serverNowMs: now,
              leaseExpiresAtMs,
              gracePeriodMs,
              eligibleAtMs,
              remainingMs: eligibleAtMs - now,
            },
          });
        }

        const confirmedRow = tx
          .select()
          .from(botCheckpoints)
          .where(
            and(
              eq(botCheckpoints.spaceId, spaceId),
              eq(botCheckpoints.botId, botId),
              eq(botCheckpoints.replicatedToCloud, true),
            ),
          )
          .orderBy(desc(botCheckpoints.createdAtMs), desc(sql`rowid`))
          .limit(1)
          .get();

        const confirmedRootDigest =
          confirmedRow?.rootDigest ?? placement.currentRootDigest ?? null;
        if (!confirmedRootDigest) {
          throw new AppError({
            code: 'VERIFICATION_FAILED',
            status: 409,
            message: `Bot ${botId} has no cloud-confirmed checkpoint or rootDigest for safe takeover`,
          });
        }

        const previousEpoch = placement.leaseEpoch;
        const nextEpoch = previousEpoch + 1;
        const nextRevision = (placement.snapshotRevision ?? 1) + 1;
        const targetInstanceId =
          input.targetInstanceId?.trim() || placement.targetInstanceId || spaceId;

        const updateRes = tx
          .update(botPlacements)
          .set({
            activeHostKind: 'cloud-sandbox',
            activeHostId: spaceId,
            targetInstanceId,
            leaseEpoch: nextEpoch,
            leaseExpiresAtMs: now + DEFAULT_TAKEOVER_LEASE_TTL_MS,
            currentRootDigest: confirmedRootDigest,
            hostState: 'taken_over',
            snapshotRevision: nextRevision,
            updatedAtMs: now,
          })
          .where(
            and(
              eq(botPlacements.spaceId, spaceId),
              eq(botPlacements.botId, botId),
              eq(botPlacements.leaseEpoch, previousEpoch),
            ),
          )
          .run();

        if (updateRes.changes === 0) {
          throw new AppError({
            code: 'STALE_LEASE_EPOCH',
            status: 409,
            message: `Concurrent placement mutation detected for bot ${botId}`,
          });
        }

        tx.insert(executionSwitches)
          .values({
            operationId,
            spaceId,
            actorUserId,
            resourceKind: 'bot',
            resourceId: botId,
            requestDigest,
            sourceHostJson: JSON.stringify({
              kind: placement.activeHostKind,
              hostId: placement.activeHostId,
              instanceId: placement.targetInstanceId,
            }),
            sourceEpoch: previousEpoch,
            targetHostJson: JSON.stringify({
              kind: 'cloud-sandbox',
              spaceId,
              instanceId: targetInstanceId,
            }),
            targetInstanceId,
            preallocatedTargetIdsJson: JSON.stringify({
              botId,
              rawSessionId: placement.activeRawSessionId ?? undefined,
            }),
            rootDigest: confirmedRootDigest,
            watermarksJson: confirmedRow?.watermarksJson ?? '{}',
            state: 'COMMITTED',
            verifiedReceiptJson: JSON.stringify({
              ok: true,
              verified: true,
              mode: 'failover_takeover',
              checkpointId: confirmedRow?.id ?? null,
              confirmedRootDigest,
              gracePeriodMs,
              leaseExpiresAtMs,
              reason: input.reason ?? 'lease_grace_elapsed',
            }),
            errorCode: null,
            errorMessage: null,
            createdAtMs: now,
            updatedAtMs: now,
          })
          .run();

        const updatedPlacement = tx
          .select()
          .from(botPlacements)
          .where(and(eq(botPlacements.spaceId, spaceId), eq(botPlacements.botId, botId)))
          .get();

        return {
          operationId,
          replayed: false,
          previousEpoch,
          leaseEpoch: nextEpoch,
          confirmedCheckpoint: confirmedRow ? this.toCheckpointView(confirmedRow) : null,
          confirmedRootDigest,
          placement: this.toPlacementView(updatedPlacement!),
          serverNowMs: now,
        };
      },
      { behavior: 'immediate' },
    );

    // Best-effort cloud sandbox wake after the CAS takeover transaction has committed.
    let wokeSandbox = false;
    let runtimeState: string | null = null;
    let wakeError: string | null = null;
    try {
      const currentStatus = this.runtimeService.getRuntimeStatus(actorUserId, spaceId);
      runtimeState = currentStatus.state;
      if (currentStatus.state === 'running' && currentStatus.upstreamBaseUrl) {
        wokeSandbox = false;
      } else if (currentStatus.state === 'sleeping') {
        const woken = await this.runtimeService.wakeRuntime(actorUserId, spaceId);
        runtimeState = woken.state;
        wokeSandbox = woken.state === 'running' && Boolean(woken.upstreamBaseUrl);
      } else {
        const ensured = await this.runtimeService.ensureUpstreamForSpace(actorUserId, spaceId);
        runtimeState = ensured.state;
        wokeSandbox = ensured.state === 'running' && Boolean(ensured.upstreamBaseUrl);
      }
    } catch (err) {
      wakeError = err instanceof Error ? err.message : String(err);
    }

    return {
      ...txOutcome,
      wokeSandbox,
      runtimeState,
      wakeError,
    };
  }

  /**
   * Controlled IM inbound gateway: persists events into `im_inbox_events` with strict
   * `(spaceId, channel, accountId, conversationId, eventId)` deduplication and delivers
   * against the authoritative `lease_epoch`.
   */
  ingestInboundEvent(
    actorUserId: string,
    spaceId: string,
    input: IngestImInboundInput,
  ): IngestImInboundResult {
    assertSafeId(spaceId, 'spaceId');
    assertSafeId(input.botId, 'botId');
    this.identity.resolveExecutionContext(actorUserId, spaceId, { requireWrite: true });

    const channel = input.channel.trim();
    const accountId = input.accountId.trim();
    const conversationId = input.conversationId.trim();
    const eventId = input.eventId.trim();
    if (!channel || !accountId || !conversationId || !eventId) {
      throw new AppError({
        code: 'VALIDATION_ERROR',
        status: 400,
        message: 'channel, accountId, conversationId, and eventId are required',
      });
    }

    return this.db.transaction(
      (tx) => {
        const placement = tx
          .select()
          .from(botPlacements)
          .where(and(eq(botPlacements.spaceId, spaceId), eq(botPlacements.botId, input.botId)))
          .get();
        if (!placement) {
          throw new AppError({
            code: 'VALIDATION_ERROR',
            status: 404,
            message: `Bot placement ${input.botId} not found in space ${spaceId}`,
          });
        }

        const now = this.now();
        const id = `imin_${randomUUID()}`;
        const insertRes = tx
          .insert(imInboxEvents)
          .values({
            id,
            spaceId,
            botId: input.botId,
            channel,
            accountId,
            conversationId,
            eventId,
            payloadJson: JSON.stringify(input.payload ?? {}),
            deliveredEpoch: placement.leaseEpoch,
            status: 'delivered',
            createdAtMs: now,
          })
          .onConflictDoNothing()
          .run();

        const row = tx
          .select()
          .from(imInboxEvents)
          .where(
            and(
              eq(imInboxEvents.spaceId, spaceId),
              eq(imInboxEvents.channel, channel),
              eq(imInboxEvents.accountId, accountId),
              eq(imInboxEvents.conversationId, conversationId),
              eq(imInboxEvents.eventId, eventId),
            ),
          )
          .get();

        const view = this.toInboxEventView(row!);
        return {
          event: view,
          duplicate: insertRes.changes === 0,
          deliveredEpoch: view.deliveredEpoch,
          authoritativeEpoch: placement.leaseEpoch,
          activeHostKind: placement.activeHostKind as SwitchHostKind,
        };
      },
      { behavior: 'immediate' },
    );
  }

  /**
   * Controlled IM outbound gateway: atomically enforces `leaseEpoch === current.leaseEpoch`,
   * deduplicates by `businessKey`, and persists ambiguous (`unknown`) provider outcomes as
   * `pending_reconcile` while pausing automatic retries until resolved.
   */
  dispatchOutboundMessage(
    actorUserId: string,
    spaceId: string,
    input: DispatchImOutboundInput,
  ): DispatchImOutboundResult {
    assertSafeId(spaceId, 'spaceId');
    assertSafeId(input.botId, 'botId');
    this.identity.resolveExecutionContext(actorUserId, spaceId, { requireWrite: true });

    const channel = input.channel.trim();
    const businessKey = input.businessKey.trim();
    const payloadDigest = input.payloadDigest.trim();
    if (!channel || !businessKey || !payloadDigest) {
      throw new AppError({
        code: 'VALIDATION_ERROR',
        status: 400,
        message: 'channel, businessKey, and payloadDigest are required',
      });
    }

    const providerOutcome = input.providerOutcome ?? 'sent';
    const nextStatus: ImOutboundReceiptView['status'] =
      providerOutcome === 'unknown'
        ? 'pending_reconcile'
        : providerOutcome === 'failed'
          ? 'failed'
          : 'sent';

    return this.db.transaction(
      (tx) => {
        const placement = tx
          .select()
          .from(botPlacements)
          .where(and(eq(botPlacements.spaceId, spaceId), eq(botPlacements.botId, input.botId)))
          .get();
        if (!placement) {
          throw new AppError({
            code: 'VALIDATION_ERROR',
            status: 404,
            message: `Bot placement ${input.botId} not found in space ${spaceId}`,
          });
        }

        if (input.leaseEpoch !== placement.leaseEpoch) {
          throw new AppError({
            code: 'STALE_LEASE_EPOCH',
            status: 409,
            message: `Outbound rejected: stale lease epoch ${input.leaseEpoch}, authoritative epoch is ${placement.leaseEpoch}`,
            details: {
              expectedEpoch: placement.leaseEpoch,
              providedEpoch: input.leaseEpoch,
              activeHostKind: placement.activeHostKind,
            },
          });
        }

        const existing = tx
          .select()
          .from(imOutboundReceipts)
          .where(
            and(
              eq(imOutboundReceipts.spaceId, spaceId),
              eq(imOutboundReceipts.botId, input.botId),
              eq(imOutboundReceipts.channel, channel),
              eq(imOutboundReceipts.businessKey, businessKey),
            ),
          )
          .get();

        const now = this.now();

        if (existing) {
          if (existing.status === 'pending_reconcile') {
            throw new AppError({
              code: 'OUTBOUND_PENDING_RECONCILE',
              status: 409,
              message: `Outbound businessKey "${businessKey}" is pending_reconcile; automatic resend is paused until provider state is reconciled`,
              details: {
                receiptId: existing.id,
                businessKey,
                channel,
                status: existing.status,
                pausedAutoRetry: true,
              },
            });
          }

          if (existing.payloadDigest !== payloadDigest) {
            throw new AppError({
              code: 'IDEMPOTENCY_DIGEST_MISMATCH',
              status: 409,
              message: `Outbound businessKey "${businessKey}" already exists with a different payloadDigest`,
              details: {
                receiptId: existing.id,
                businessKey,
              },
            });
          }

          if (existing.status === 'sent' || existing.status === 'reconciled') {
            return {
              receipt: this.toOutboundReceiptView(existing),
              replayed: true,
              pausedAutoRetry: false,
              authoritativeEpoch: placement.leaseEpoch,
            };
          }

          // Previous status was 'failed': allow retry with matching payloadDigest.
          tx.update(imOutboundReceipts)
            .set({
              leaseEpoch: placement.leaseEpoch,
              status: nextStatus,
              providerReceiptId: input.providerReceiptId ?? existing.providerReceiptId,
              errorMessage: input.errorMessage ?? null,
              updatedAtMs: now,
            })
            .where(eq(imOutboundReceipts.id, existing.id))
            .run();

          const updated = tx
            .select()
            .from(imOutboundReceipts)
            .where(eq(imOutboundReceipts.id, existing.id))
            .get();

          return {
            receipt: this.toOutboundReceiptView(updated!),
            replayed: false,
            pausedAutoRetry: nextStatus === 'pending_reconcile',
            authoritativeEpoch: placement.leaseEpoch,
          };
        }

        const id = `imout_${randomUUID()}`;
        tx.insert(imOutboundReceipts)
          .values({
            id,
            spaceId,
            botId: input.botId,
            leaseEpoch: placement.leaseEpoch,
            channel,
            businessKey,
            payloadDigest,
            status: nextStatus,
            providerReceiptId: input.providerReceiptId ?? null,
            errorMessage: input.errorMessage ?? null,
            createdAtMs: now,
            updatedAtMs: now,
          })
          .run();

        const inserted = tx
          .select()
          .from(imOutboundReceipts)
          .where(eq(imOutboundReceipts.id, id))
          .get();

        return {
          receipt: this.toOutboundReceiptView(inserted!),
          replayed: false,
          pausedAutoRetry: nextStatus === 'pending_reconcile',
          authoritativeEpoch: placement.leaseEpoch,
        };
      },
      { behavior: 'immediate' },
    );
  }

  listPendingReconcileOutbound(
    actorUserId: string,
    spaceId: string,
    botId?: string,
  ): ImOutboundReceiptView[] {
    assertSafeId(spaceId, 'spaceId');
    if (botId) assertSafeId(botId, 'botId');
    this.identity.resolveExecutionContext(actorUserId, spaceId);

    const conditions = [
      eq(imOutboundReceipts.spaceId, spaceId),
      eq(imOutboundReceipts.status, 'pending_reconcile'),
    ];
    if (botId) {
      conditions.push(eq(imOutboundReceipts.botId, botId));
    }

    const rows = this.db
      .select()
      .from(imOutboundReceipts)
      .where(and(...conditions))
      .orderBy(desc(imOutboundReceipts.updatedAtMs))
      .all();
    return rows.map((r) => this.toOutboundReceiptView(r));
  }

  resolvePendingOutbound(
    actorUserId: string,
    spaceId: string,
    receiptId: string,
    input: ResolvePendingOutboundInput,
  ): ImOutboundReceiptView {
    assertSafeId(spaceId, 'spaceId');
    assertSafeId(receiptId, 'receiptId');
    this.identity.resolveExecutionContext(actorUserId, spaceId, { requireWrite: true });

    return this.db.transaction(
      (tx) => {
        const existing = tx
          .select()
          .from(imOutboundReceipts)
          .where(
            and(eq(imOutboundReceipts.spaceId, spaceId), eq(imOutboundReceipts.id, receiptId)),
          )
          .get();
        if (!existing) {
          throw new AppError({
            code: 'VALIDATION_ERROR',
            status: 404,
            message: `Outbound receipt ${receiptId} not found in space ${spaceId}`,
          });
        }

        if (existing.status === input.resolution) {
          return this.toOutboundReceiptView(existing);
        }

        const now = this.now();
        tx.update(imOutboundReceipts)
          .set({
            status: input.resolution,
            providerReceiptId: input.providerReceiptId ?? existing.providerReceiptId,
            errorMessage:
              input.errorMessage !== undefined ? input.errorMessage : existing.errorMessage,
            updatedAtMs: now,
          })
          .where(eq(imOutboundReceipts.id, existing.id))
          .run();

        const updated = tx
          .select()
          .from(imOutboundReceipts)
          .where(eq(imOutboundReceipts.id, existing.id))
          .get();
        return this.toOutboundReceiptView(updated!);
      },
      { behavior: 'immediate' },
    );
  }

  /**
   * Reconcile endpoint for a returning offline host: evaluates authoritative `stale` status
   * and persists offline drafts, three-way file conflict materials, or outbound audit notes.
   */
  submitReconcile(
    actorUserId: string,
    spaceId: string,
    botId: string,
    input: SubmitReconcileInput = {},
  ): SubmitReconcileResult {
    assertSafeId(spaceId, 'spaceId');
    assertSafeId(botId, 'botId');
    this.identity.resolveExecutionContext(actorUserId, spaceId, { requireWrite: true });

    const allowedTypes = new Set<string>(G3_FAILOVER_CONTRACT.reconcileDataTypes);
    const items = input.items ?? [];
    for (const item of items) {
      if (!allowedTypes.has(item.dataType)) {
        throw new AppError({
          code: 'VALIDATION_ERROR',
          status: 400,
          message: `Unsupported reconcile dataType "${item.dataType}"`,
        });
      }
    }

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

        const now = this.now();
        const createdConflicts: BotReconcileConflictView[] = [];

        for (const item of items) {
          const id = `rconf_${randomUUID()}`;
          const status = item.status ?? 'open';
          tx.insert(botReconcileConflicts)
            .values({
              id,
              spaceId,
              botId,
              baseRootDigest: input.baseRootDigest ?? null,
              dataType: item.dataType,
              status,
              payloadJson: JSON.stringify(item.payload ?? {}),
              resolutionJson:
                item.resolution !== undefined ? JSON.stringify(item.resolution) : null,
              createdAtMs: now,
              updatedAtMs: now,
            })
            .run();

          const inserted = tx
            .select()
            .from(botReconcileConflicts)
            .where(eq(botReconcileConflicts.id, id))
            .get();
          createdConflicts.push(this.toReconcileConflictView(inserted!));
        }

        const openConflictRows = tx
          .select({ id: botReconcileConflicts.id })
          .from(botReconcileConflicts)
          .where(
            and(
              eq(botReconcileConflicts.spaceId, spaceId),
              eq(botReconcileConflicts.botId, botId),
              eq(botReconcileConflicts.status, 'open'),
            ),
          )
          .all();

        const pendingOutboundRows = tx
          .select({ id: imOutboundReceipts.id })
          .from(imOutboundReceipts)
          .where(
            and(
              eq(imOutboundReceipts.spaceId, spaceId),
              eq(imOutboundReceipts.botId, botId),
              eq(imOutboundReceipts.status, 'pending_reconcile'),
            ),
          )
          .all();

        const stale =
          input.clientLeaseEpoch !== undefined &&
          input.clientLeaseEpoch !== placement.leaseEpoch;

        return {
          stale,
          authoritativeEpoch: placement.leaseEpoch,
          activeHostKind: placement.activeHostKind as SwitchHostKind,
          activeHostId: placement.activeHostId ?? null,
          hostState: placement.hostState,
          currentRootDigest: placement.currentRootDigest ?? null,
          createdConflicts,
          openConflictCount: openConflictRows.length,
          pendingOutboundCount: pendingOutboundRows.length,
          serverNowMs: now,
        };
      },
      { behavior: 'immediate' },
    );
  }

  listReconcileConflicts(
    actorUserId: string,
    spaceId: string,
    botId: string,
    options: { status?: 'open' | 'resolved'; clientLeaseEpoch?: number } = {},
  ): ListReconcileConflictsResult {
    assertSafeId(spaceId, 'spaceId');
    assertSafeId(botId, 'botId');
    this.identity.resolveExecutionContext(actorUserId, spaceId);

    const placement = this.botPlacements.getPlacementOrThrow(actorUserId, spaceId, botId);

    const conditions = [
      eq(botReconcileConflicts.spaceId, spaceId),
      eq(botReconcileConflicts.botId, botId),
    ];
    if (options.status) {
      conditions.push(eq(botReconcileConflicts.status, options.status));
    }

    const rows = this.db
      .select()
      .from(botReconcileConflicts)
      .where(and(...conditions))
      .orderBy(desc(botReconcileConflicts.createdAtMs))
      .all();

    const pendingOutboundRows = this.db
      .select({ id: imOutboundReceipts.id })
      .from(imOutboundReceipts)
      .where(
        and(
          eq(imOutboundReceipts.spaceId, spaceId),
          eq(imOutboundReceipts.botId, botId),
          eq(imOutboundReceipts.status, 'pending_reconcile'),
        ),
      )
      .all();

    const stale =
      options.clientLeaseEpoch !== undefined &&
      options.clientLeaseEpoch !== placement.leaseEpoch;

    return {
      stale,
      authoritativeEpoch: placement.leaseEpoch,
      activeHostKind: placement.activeHostKind,
      activeHostId: placement.activeHostId,
      hostState: placement.hostState,
      currentRootDigest: placement.currentRootDigest,
      items: rows.map((r) => this.toReconcileConflictView(r)),
      pendingOutboundCount: pendingOutboundRows.length,
      serverNowMs: this.now(),
    };
  }
}
