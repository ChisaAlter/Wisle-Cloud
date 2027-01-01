import { eventLinks, validateReplacements } from '../runtime/event-links.js';
import { createHash } from 'node:crypto';
import { readFrozenSource, stoppedProcess } from './source-reader.js';
import { and, desc, eq, notInArray, sql } from 'drizzle-orm';
import type { WisleCloudConfig } from '../../config.js';
import type { SqliteDb } from '../../db/index.js';
import {
  executionSwitches,
  sessionTransferFences,
  spaceSessionEvents,
  spaceSessions,
} from '../../db/schema.js';
import { AppError } from '../../shared/errors.js';
import type { BotPlacementService, BotPlacementView } from '../bots/placement-service.js';
import { IdentityService, newId } from '../identity/service.js';
import type { BundleService, ImportBundleInput } from '../runtime/bundle-service.js';
import type { SpaceRuntimeService } from '../runtime/sandbox-driver.js';
import {
  activateBotStateInSandbox,
  activateStagedSessionInSandbox,
  deriveSandboxInternalToken,
  discardStagedSessionInSandbox,
  exportActiveSessionFromSandbox,
  materializeSessionIntoUpstream,
  resolveCloudExecutionTarget,
  stageBotStateInSandbox,
  validateVerifiedReceipt,
  type BotStateFileEntry,
  type SessionMaterializeAttachment,
  type SessionMaterializeEvent,
} from '../runtime/session-materializer.js';
import type { SpaceSessionService } from '../runtime/session-service.js';
import { markSessionMaterializedOnUpstream } from '../runtime/space-proxy.js';
import {
  assertAuthoritativeBotCwd,
  assertValidBotFolder,
  deriveAuthoritativeCloudBotHome,
  G1_WHALE_CONTRACT,
  isManagedBotOwnerTag,
  SWITCH_TERMINAL_STATES,
  type ExecutionSwitchState,
  type SwitchHostDescriptor,
  type SwitchPreallocatedTargetIds,
  type SwitchResourceKind,
  type VerifiedMaterializationReceipt,
  type WorkspaceSnapshotV1,
} from './contract.js';

import {
  canonicalJsonStringify, sha256Hex, portable, freezeEvidence, assertTransfer,
  sealedWatermarks, verifyPreparation, verifyReceipt, type FrozenExport,
} from './portable.js';

const SAFE_ID_RE = /^[A-Za-z0-9_-]{1,128}$/;

function assertSafeId(value: string, label: string): string {
  const trimmed = value.trim();
  if (!SAFE_ID_RE.test(trimmed)) {
    throw new AppError({
      code: 'VALIDATION_ERROR',
      status: 400,
      message: `Invalid ${label}`,
    });
  }
  return trimmed;
}

function extractWhaleDomainFiles(
  rootManifest?: unknown,
  fallbackWatermarks?: Record<string, unknown> | null,
): BotStateFileEntry[] | null {
  const tryRead = (manifest: unknown): BotStateFileEntry[] | null => {
    if (!manifest || typeof manifest !== 'object' || Array.isArray(manifest)) return null;
    const rec = manifest as Record<string, unknown>;
    const wd = rec.whaleDomain;
    if (!wd || typeof wd !== 'object' || Array.isArray(wd)) return null;
    const wdRec = wd as Record<string, unknown>;
    if (!Array.isArray(wdRec.files)) return null;
    return wdRec.files.map((item, idx) => {
      if (!item || typeof item !== 'object' || Array.isArray(item)) {
        throw new AppError({
          code: 'VALIDATION_ERROR',
          status: 400,
          message: `whaleDomain.files[${idx}] must be an object`,
        });
      }
      const f = item as Record<string, unknown>;
      const relPath = typeof f.relPath === 'string' ? f.relPath.trim() : '';
      if (!relPath) {
        throw new AppError({
          code: 'VALIDATION_ERROR',
          status: 400,
          message: `whaleDomain.files[${idx}].relPath is required`,
        });
      }
      let contentBase64 = typeof f.contentBase64 === 'string' ? f.contentBase64 : '';
      if (!contentBase64 && typeof f.content === 'string') {
        contentBase64 = Buffer.from(f.content, 'utf8').toString('base64');
      }
      const rawBytes = Buffer.from(contentBase64, 'base64');
      const sha256 =
        typeof f.sha256 === 'string' && f.sha256.trim()
          ? f.sha256.trim().toLowerCase()
          : createHash('sha256').update(rawBytes).digest('hex');
      return {
        relPath,
        sha256,
        bytes: rawBytes.byteLength,
        contentBase64,
      };
    });
  };
  return tryRead(rootManifest) ?? tryRead(fallbackWatermarks?.rootManifest);
}

function normalizeHost(host: SwitchHostDescriptor): SwitchHostDescriptor {
  return {
    kind: host.kind,
    ...(host.hostId ? { hostId: host.hostId.trim() } : {}),
    ...(host.spaceId ? { spaceId: host.spaceId.trim() } : {}),
    ...(host.instanceId ? { instanceId: host.instanceId.trim() } : {}),
    ...(host.deviceId ? { deviceId: host.deviceId.trim() } : {}),
  };
}

export interface ExecutionSwitchView {
  operationId: string;
  spaceId: string;
  actorUserId: string;
  resourceKind: SwitchResourceKind;
  resourceId: string;
  requestDigest: string;
  sourceHost: SwitchHostDescriptor;
  sourceEpoch: number;
  targetHost: SwitchHostDescriptor;
  targetInstanceId: string | null;
  preallocatedTargetIds: SwitchPreallocatedTargetIds;
  rootDigest: string | null;
  watermarks: Record<string, unknown> | null;
  state: ExecutionSwitchState;
  verifiedReceipt: VerifiedMaterializationReceipt | null;
  activationStatus: 'not-required' | 'activated' | 'pending' | null;
  botStateStatus: 'not-required' | 'activated' | 'pending' | null;
  activatedAtMs: number | null;
  serverEpoch: number | null;
  errorCode: string | null;
  errorMessage: string | null;
  createdAtMs: number;
  updatedAtMs: number;
}

export interface CreateSwitchInput {
  transferProtocol?: 'wisle-portable/1';
  operationId: string;
  resourceKind: SwitchResourceKind;
  resourceId: string;
  requestDigest?: string;
  sourceHost: SwitchHostDescriptor;
  sourceEpoch?: number;
  targetHost: SwitchHostDescriptor;
  targetInstanceId?: string | null;
  preallocatedTargetIds?: SwitchPreallocatedTargetIds;
}

export interface SealSwitchInput {
  rootDigest?: string;
  tailSeq?: number | null;
  rootManifest?: unknown;
  watermarks?: Record<string, unknown>;
  freezeFromActiveUpstream?: boolean;
  sourceSessionId?: string;
  upToSeq?: number;
}

export interface PrepareSwitchInput {
  verifiedReceipt?: unknown;
  materializeOnSandbox?: boolean;
  staging?: boolean;
  rootDigest?: string;
  rootManifest?: unknown;
  preallocatedTargetIds?: Record<string, string>;
  targetMode?: string;
  targetInstanceId?: string | null;
  bundle?: ImportBundleInput;
  materializePayload?: {
    title: string;
    cwd?: string | null;
    createdAtMs?: number;
    updatedAtMs?: number;
    lineage?: {
      origin?: string;
      parentSessionId?: string | null;
      isSeeded?: boolean;
      inheritedEventCount?: number;
      delegationDepth?: number;
      agentPreset?: string | null;
    };
    events: SessionMaterializeEvent[];
    attachments?: SessionMaterializeAttachment[];
    blobs?: Record<string, string>;
    expectedOwnerTag?: string;
    botHomeRel?: string;
    workspaceSnapshot?: WorkspaceSnapshotV1;
  };
  workspaceSnapshot?: WorkspaceSnapshotV1;
  sessionMetadata?: {
    title?: string;
    logicalRepoKey?: string | null;
    branch?: string | null;
    ownerTag?: string | null;
    botId?: string | null;
    logicalChatId?: string | null;
    botFolder?: string | null;
    botName?: string | null;
  };
  cwd?: string | null;
}

export interface CommitSwitchResult {
  switch: ExecutionSwitchView;
  replayed: boolean;
  leaseEpoch: number;
  serverEpoch: number;
  placement?: BotPlacementView;
  activation: {
    required: boolean;
    status: 'not-required' | 'activated' | 'pending';
    error?: string;
    botStateStatus?: 'not-required' | 'activated' | 'pending';
    botStateError?: string;
  };
}

export interface AbortSwitchInput {
  reason?: string;
  errorCode?: string;
  errorMessage?: string;
  unfreezeSessionId?: string;
}

export class ExecutionSwitchService {
  private readonly now: () => number;
  private readonly fetchImpl?: typeof fetch;

  constructor(
    private readonly config: Pick<WisleCloudConfig, 'jwtSecret' | 'cloudSandboxEnabled' | 'runnerWorkspaceRoot'>,
    private readonly db: SqliteDb,
    private readonly identity: IdentityService,
    private readonly runtimeService: SpaceRuntimeService,
    private readonly sessionService: SpaceSessionService,
    private readonly bundleService: BundleService,
    private readonly botPlacements: BotPlacementService,
    options: { now?: () => number; fetchImpl?: typeof fetch } = {},
  ) {
    this.now = options.now ?? Date.now;
    this.fetchImpl = options.fetchImpl;
  }

  // Serialize attempts within this process. A waiting commit retries only the
  // components the preceding attempt could not activate. SQLite arbitrates across processes.
  private readonly operations = new Map<string, Promise<void>>();

  private async inOrder<T>(id: string, work: () => Promise<T>): Promise<T> {
    const previous = this.operations.get(id);
    let release!: () => void;
    const next = new Promise<void>((resolve) => { release = resolve; });
    this.operations.set(id, next);
    try {
      await previous;
      return await work();
    } finally {
      release();
      if (this.operations.get(id) === next) this.operations.delete(id);
    }
  }

  private toView(row: typeof executionSwitches.$inferSelect): ExecutionSwitchView {
    return {
      operationId: row.operationId,
      spaceId: row.spaceId,
      actorUserId: row.actorUserId,
      resourceKind: row.resourceKind as SwitchResourceKind,
      resourceId: row.resourceId,
      requestDigest: row.requestDigest,
      sourceHost: JSON.parse(row.sourceHostJson) as SwitchHostDescriptor,
      sourceEpoch: row.sourceEpoch,
      targetHost: JSON.parse(row.targetHostJson) as SwitchHostDescriptor,
      targetInstanceId: row.targetInstanceId ?? null,
      preallocatedTargetIds: JSON.parse(
        row.preallocatedTargetIdsJson,
      ) as SwitchPreallocatedTargetIds,
      rootDigest: row.rootDigest ?? null,
      watermarks: row.watermarksJson
        ? (JSON.parse(row.watermarksJson) as Record<string, unknown>)
        : null,
      state: row.state as ExecutionSwitchState,
      verifiedReceipt: row.verifiedReceiptJson
        ? (JSON.parse(row.verifiedReceiptJson) as VerifiedMaterializationReceipt)
        : null,
      activationStatus:
        (row.activationStatus as 'not-required' | 'activated' | 'pending' | null) ?? null,
      botStateStatus:
        (row.botStateStatus as 'not-required' | 'activated' | 'pending' | null) ?? null,
      activatedAtMs: row.activatedAtMs ?? null,
      serverEpoch: row.serverEpoch ?? null,
      errorCode: row.errorCode ?? null,
      errorMessage: row.errorMessage ?? null,
      createdAtMs: row.createdAtMs,
      updatedAtMs: row.updatedAtMs,
    };
  }

  private computeCanonicalRequestDigest(params: {
    spaceId: string;
    resourceKind: SwitchResourceKind;
    resourceId: string;
    sourceHost: SwitchHostDescriptor;
    sourceEpoch: number;
    targetHost: SwitchHostDescriptor;
  }): string {
    return sha256Hex(canonicalJsonStringify(params));
  }

  private resolveCurrentResourceEpoch(
    spaceId: string,
    resourceKind: SwitchResourceKind,
    resourceId: string,
  ): number {
    if (resourceKind === 'bot') {
      const row = this.db
        .transaction((tx) => this.botPlacements.getCurrentEpochInTx(tx, spaceId, resourceId));
      return row;
    }
    const direct = this.db
      .select({ leaseEpoch: spaceSessions.leaseEpoch })
      .from(spaceSessions)
      .where(and(eq(spaceSessions.id, resourceId), eq(spaceSessions.spaceId, spaceId)))
      .get();
    if (direct) return direct.leaseEpoch;
    const byLogical = this.db
      .select({ leaseEpoch: spaceSessions.leaseEpoch })
      .from(spaceSessions)
      .where(
        and(
          eq(spaceSessions.spaceId, spaceId),
          eq(spaceSessions.logicalChatId, resourceId),
          eq(spaceSessions.visibilityState, 'active'),
        ),
      )
      .get();
    return byLogical?.leaseEpoch ?? 1;
  }

  createOrReplaySwitch(
    actorUserId: string,
    spaceId: string,
    input: CreateSwitchInput,
    opts?: { expectedTenantId?: string },
  ): { switch: ExecutionSwitchView; replayed: boolean } {
    assertSafeId(spaceId, 'spaceId');
    const operationId = assertSafeId(input.operationId, 'operationId');
    const resourceId = assertSafeId(input.resourceId, 'resourceId');
    const execCtx = this.identity.resolveExecutionContext(actorUserId, spaceId, {
      requireWrite: true,
      expectedTenantId: opts?.expectedTenantId,
    });

    const sourceHost = normalizeHost(input.sourceHost);
    const targetHost = normalizeHost(input.targetHost);
    if (targetHost.kind === 'cloud-sandbox' && !this.config.cloudSandboxEnabled) {
      throw new AppError({
        code: 'CLOUD_SANDBOX_DISABLED',
        status: 503,
        message:
          'Hosted cloud sandboxes are currently paused on this server. Self-host Wisle-Cloud to run cloud sandboxes.',
      });
    }
    const resolvedSourceEpoch =
      typeof input.sourceEpoch === 'number' && Number.isInteger(input.sourceEpoch) && input.sourceEpoch >= 1
        ? input.sourceEpoch
        : this.resolveCurrentResourceEpoch(spaceId, input.resourceKind, resourceId);

    if (input.transferProtocol) {
      const cloud = sourceHost.kind === 'local' ? targetHost : sourceHost;
      const local = sourceHost.kind === 'local' ? sourceHost : targetHost;
      assertTransfer(local.kind === 'local' && local.hostId && local.instanceId &&
        cloud.kind === 'cloud-sandbox' && cloud.spaceId === spaceId, 'Wrong transfer hosts');
      assertTransfer(!input.preallocatedTargetIds?.rawSessionId, 'The server must allocate the destination');
    }
    const canonicalDigest = this.computeCanonicalRequestDigest({
      spaceId,
      resourceKind: input.resourceKind,
      resourceId,
      sourceHost,
      sourceEpoch: resolvedSourceEpoch,
      targetHost,
    });
    const effectiveRequestDigest = input.transferProtocol
      ? sha256Hex(canonicalJsonStringify({ canonicalDigest, protocol: input.transferProtocol, ids: input.preallocatedTargetIds }))
      : input.requestDigest?.trim()
      ? input.requestDigest.trim().toLowerCase()
      : canonicalDigest;

    const sourceHostJson = canonicalJsonStringify(sourceHost);
    const targetHostJson = canonicalJsonStringify(targetHost);
    const targetInstanceId =
      input.targetInstanceId?.trim() || targetHost.instanceId?.trim() || null;

    return this.db.transaction(
      (tx) => {
        const existing = tx
          .select()
          .from(executionSwitches)
          .where(eq(executionSwitches.operationId, operationId))
          .get();

        if (existing) {
          const sameRequest =
            existing.spaceId === spaceId &&
            existing.actorUserId === actorUserId &&
            existing.requestDigest === effectiveRequestDigest &&
            existing.resourceKind === input.resourceKind &&
            existing.resourceId === resourceId &&
            existing.sourceEpoch === resolvedSourceEpoch &&
            existing.sourceHostJson === sourceHostJson &&
            existing.targetHostJson === targetHostJson;
          if (!sameRequest) {
            throw new AppError({
              code: 'IDEMPOTENCY_DIGEST_MISMATCH',
              status: 409,
              message: `Switch operation ${operationId} already exists with a different request digest or payload`,
              details: {
                operationId,
                existingRequestDigest: existing.requestDigest,
                providedRequestDigest: effectiveRequestDigest,
              },
            });
          }
          return { switch: this.toView(existing), replayed: true };
        }

        if (input.transferProtocol) {
          const locked = tx.select({ id: executionSwitches.operationId }).from(executionSwitches)
            .where(and(eq(executionSwitches.spaceId, spaceId), eq(executionSwitches.resourceKind, input.resourceKind),
              eq(executionSwitches.resourceId, resourceId), notInArray(executionSwitches.state, ['ABORTED', 'COMMITTED'])))
            .get();
          if (locked) throw new AppError({
            code: 'SWITCH_INVALID_STATE', status: 409, message: 'An earlier transfer is still in progress',
          });
        }

        const preallocated: SwitchPreallocatedTargetIds = {
          ...(input.preallocatedTargetIds ?? {}),
        };
        if (!preallocated.rawSessionId) {
          preallocated.rawSessionId = newId('ses');
        } else {
          preallocated.rawSessionId = assertSafeId(
            preallocated.rawSessionId,
            'preallocatedTargetIds.rawSessionId',
          );
        }

        const now = this.now();
        tx.insert(executionSwitches)
          .values({
            operationId,
            spaceId,
            actorUserId: execCtx.actorUserId,
            resourceKind: input.resourceKind,
            resourceId,
            requestDigest: effectiveRequestDigest,
            sourceHostJson,
            sourceEpoch: resolvedSourceEpoch,
            targetHostJson,
            targetInstanceId,
            preallocatedTargetIdsJson: JSON.stringify(preallocated),
            rootDigest: null,
            watermarksJson: input.transferProtocol ? JSON.stringify({ transferProtocol: input.transferProtocol }) : null,
            state: 'REQUESTED',
            verifiedReceiptJson: null,
            errorCode: null,
            errorMessage: null,
            createdAtMs: now,
            updatedAtMs: now,
          })
          .run();

        const created = tx
          .select()
          .from(executionSwitches)
          .where(eq(executionSwitches.operationId, operationId))
          .get()!;
        return { switch: this.toView(created), replayed: false };
      },
      { behavior: 'immediate' },
    );
  }

  getSwitch(
    actorUserId: string,
    spaceId: string,
    operationId: string,
    opts?: { expectedTenantId?: string },
  ): ExecutionSwitchView {
    assertSafeId(spaceId, 'spaceId');
    assertSafeId(operationId, 'operationId');
    this.identity.resolveExecutionContext(actorUserId, spaceId, {
      expectedTenantId: opts?.expectedTenantId,
    });

    const row = this.db
      .select()
      .from(executionSwitches)
      .where(
        and(
          eq(executionSwitches.operationId, operationId),
          eq(executionSwitches.spaceId, spaceId),
        ),
      )
      .get();
    if (!row) {
      throw new AppError({
        code: 'SWITCH_NOT_FOUND',
        status: 404,
        message: `Execution switch ${operationId} not found in space ${spaceId}`,
      });
    }
    return this.toView(row);
  }

  listSwitches(
    actorUserId: string,
    spaceId: string,
    filters: {
      state?: ExecutionSwitchState;
      resourceKind?: SwitchResourceKind;
      resourceId?: string;
      pendingOnly?: boolean;
      expectedTenantId?: string;
    } = {},
  ): ExecutionSwitchView[] {
    assertSafeId(spaceId, 'spaceId');
    this.identity.resolveExecutionContext(actorUserId, spaceId, {
      expectedTenantId: filters.expectedTenantId,
    });

    const conditions = [eq(executionSwitches.spaceId, spaceId)];
    if (filters.state) {
      conditions.push(eq(executionSwitches.state, filters.state));
    }
    if (filters.resourceKind) {
      conditions.push(eq(executionSwitches.resourceKind, filters.resourceKind));
    }
    if (filters.resourceId) {
      conditions.push(eq(executionSwitches.resourceId, filters.resourceId));
    }
    if (filters.pendingOnly) {
      conditions.push(
        notInArray(executionSwitches.state, Array.from(SWITCH_TERMINAL_STATES)),
      );
    }

    const rows = this.db
      .select()
      .from(executionSwitches)
      .where(and(...conditions))
      .orderBy(desc(executionSwitches.updatedAtMs))
      .all();
    return rows.map((r) => this.toView(r));
  }

  /** Persist ownership before contacting the runtime. A lost reply can then
   * only be undone by aborting this exact operation. */
  async exportSource(
    actorUserId: string, spaceId: string, operationId: string, sessionId: string,
    options: { expectedTenantId?: string; cold: boolean },
  ): Promise<FrozenExport> {
    assertSafeId(sessionId, 'sessionId');
    return this.inOrder(operationId, async () => {
      const ctx = this.identity.resolveExecutionContext(actorUserId, spaceId, {
        requireWrite: true, expectedTenantId: options.expectedTenantId,
      });
      const descriptor = this.runtimeService.getRuntimeStatus(actorUserId, spaceId);
      const { current, controlPlaneOnly, watermarks } = this.db.transaction((tx) => {
        const current = this.getSwitch(actorUserId, spaceId, operationId, options);
        assertTransfer(portable(current) && current.state === 'REQUESTED' && current.actorUserId === actorUserId &&
          current.targetHost.kind === 'local', 'Switch cannot freeze this source');
        const source = tx.select().from(spaceSessions)
          .where(and(eq(spaceSessions.spaceId, spaceId), eq(spaceSessions.id, sessionId))).get();
        if (current.resourceKind === 'bot') {
          const bot = this.botPlacements.getAuthoritativePlacementInternal(spaceId, current.resourceId);
          assertTransfer(bot?.activeRawSessionId === sessionId && bot.activeHostKind === 'cloud-sandbox' &&
            bot.leaseEpoch === current.sourceEpoch && source?.botId === current.resourceId, 'Stale bot placement');
        } else {
          assertTransfer(current.resourceId === sessionId && !source?.botId && !isManagedBotOwnerTag(source?.ownerTag),
            'Wrong source session');
        }
        assertTransfer(!source || (source.visibilityState === 'active' && !source.running &&
          source.leaseEpoch === current.sourceEpoch && source.activeHostKind !== 'local'), 'Source is busy or retired');
        const controlPlaneOnly = !!source && !source.activeHostKind && !source.targetInstanceId;
        const watermarks = {
          ...current.watermarks, sourceSessionId: sessionId, coldExport: options.cold,
          sandboxFreezeRequested: !controlPlaneOnly && (descriptor.state === 'running' ||
            (descriptor.executionMode === 'self_hosted_process' && descriptor.state === 'stopped') ||
            (descriptor.executionMode === 'cloud_sandbox' && !!descriptor.volumeId &&
              ['sleeping', 'stopped'].includes(descriptor.state))),
        };
        const claim = tx.insert(sessionTransferFences).values({ spaceId, sessionId, operationId })
          .onConflictDoNothing().run();
        assertTransfer(claim.changes === 1, 'Source is already frozen');
        tx.update(executionSwitches).set({ state: 'FREEZING', watermarksJson: JSON.stringify(watermarks),
          updatedAtMs: this.now() }).where(eq(executionSwitches.operationId, operationId)).run();
        return { current, watermarks, controlPlaneOnly };
      }, { behavior: 'immediate' });

      const item: FrozenExport = controlPlaneOnly
        ? {
            ...this.bundleService.exportColdSessionSnapshot(actorUserId, spaceId, sessionId, options).bundle,
            frozen: true, freezeOperationId: operationId,
          }
        : await readFrozenSource({
            actorUserId, executionOwnerId: ctx.executionOwnerId, sessionId, operationId, descriptor,
            config: this.config, runtime: this.runtimeService, bundles: this.bundleService, fetchImpl: this.fetchImpl,
            bot: current.resourceKind === 'bot'
              ? this.botPlacements.getAuthoritativePlacementInternal(spaceId, current.resourceId) : null,
          });
      assertTransfer(item.sessionId === sessionId, 'Wrong native session');
      const evidence = freezeEvidence(current, item);
      this.db.transaction((tx) => {
        const now = this.now();
        const changed = tx.update(executionSwitches).set({
          rootDigest: evidence.rootDigest, watermarksJson: JSON.stringify({ ...watermarks, ...evidence }),
          updatedAtMs: now,
        }).where(and(eq(executionSwitches.operationId, operationId), eq(executionSwitches.state, 'FREEZING'))).run();
        assertTransfer(changed.changes === 1, 'Switch changed while exporting');
        // A native Harness session can exist without any previous control-plane import.
        tx.insert(spaceSessions).values({
          id: sessionId, spaceId, actorUserId, executionOwnerId: ctx.executionOwnerId,
          title: item.manifest.title, createdAtMs: item.manifest.createdAtMs, updatedAtMs: now,
          activeHostKind: 'cloud-sandbox', leaseEpoch: current.sourceEpoch, targetCwd: item.cwd,
          isScratch: current.resourceKind === 'session' && !item.workspaceSnapshot && item.manifest.workspaceRef.mode === 'no-directory',
        }).onConflictDoNothing().run();
        const source = tx.select().from(spaceSessions)
          .where(and(eq(spaceSessions.id, sessionId), eq(spaceSessions.spaceId, spaceId))).get();
        assertTransfer(source?.visibilityState === 'active' && source.leaseEpoch === current.sourceEpoch,
          'Source ownership changed while exporting');
      }, { behavior: 'immediate' });
      return { ...item, rootDigest: evidence.rootDigest };
    });
  }

  async sealSwitch(
    actorUserId: string,
    spaceId: string,
    operationId: string,
    input: SealSwitchInput,
    opts?: { expectedTenantId?: string },
  ): Promise<ExecutionSwitchView> {
    assertSafeId(spaceId, 'spaceId');
    assertSafeId(operationId, 'operationId');
    const execCtx = this.identity.resolveExecutionContext(actorUserId, spaceId, {
      requireWrite: true,
      expectedTenantId: opts?.expectedTenantId,
    });

    const current = this.getSwitch(actorUserId, spaceId, operationId, opts);
    if (current.state === 'COMMITTED') {
      throw new AppError({
        code: 'SWITCH_ALREADY_COMMITTED',
        status: 409,
        message: `Execution switch ${operationId} is already COMMITTED`,
      });
    }
    if (current.state === 'ABORTED') {
      throw new AppError({
        code: 'SWITCH_INVALID_STATE',
        status: 409,
        message: `Execution switch ${operationId} is ABORTED and cannot be sealed`,
      });
    }

    let resolvedRootDigest = input.rootDigest?.trim().toLowerCase() || '';
    let resolvedWatermarks: Record<string, unknown> = {
      ...(input.watermarks ?? {}),
      ...(input.tailSeq !== undefined ? { tailSeq: input.tailSeq } : {}),
      ...(input.rootManifest !== undefined ? { rootManifest: input.rootManifest } : {}),
    };

    if (portable(current)) {
      assertTransfer(current.actorUserId === actorUserId, 'Wrong switch actor');
      resolvedWatermarks = sealedWatermarks(current, input);
    }
    if (input.freezeFromActiveUpstream) {
      const runtimeStatus = this.runtimeService.getRuntimeStatus(actorUserId, spaceId);
      if (runtimeStatus.state !== 'running' || !runtimeStatus.upstreamBaseUrl) {
        throw new AppError({
          code: 'RUNTIME_UNAVAILABLE',
          status: 503,
          retryable: true,
          message: `Space ${spaceId} upstream runtime is not running to freeze and seal active source`,
        });
      }
      const sourceSessionId = assertSafeId(
        input.sourceSessionId?.trim() || current.resourceId,
        'sourceSessionId',
      );
      const internalToken = deriveSandboxInternalToken(this.config, spaceId);
      const exported = await exportActiveSessionFromSandbox({
        upstreamBaseUrl: runtimeStatus.upstreamBaseUrl,
        spaceId,
        sessionId: sourceSessionId,
        actorUserId: execCtx.actorUserId,
        executionOwnerId: execCtx.executionOwnerId,
        internalToken,
        upToSeq: input.upToSeq,
        freezeOperationId: operationId,
        fetchImpl: this.fetchImpl,
      });
      if (exported.outcome !== 'exported') {
        throw new AppError({
          code: 'RUNTIME_UNAVAILABLE',
          status: 502,
          message: `Unable to freeze & export active session ${sourceSessionId} from upstream (${exported.outcome})`,
        });
      }
      const upstreamDigest = exported.data.rootDigest.trim().toLowerCase();
      if (resolvedRootDigest && resolvedRootDigest !== upstreamDigest) {
        throw new AppError({
          code: 'IDEMPOTENCY_DIGEST_MISMATCH',
          status: 409,
          message: `Source digest drift detected during seal: provided ${resolvedRootDigest}, active source produced ${upstreamDigest}`,
        });
      }
      resolvedRootDigest = upstreamDigest;
      resolvedWatermarks = {
        ...resolvedWatermarks,
        sourceSessionId,
        tailSeq: exported.data.tailSeq,
        eventCount: exported.data.eventCount,
        attachmentCount: exported.data.attachmentCount,
        frozen: exported.data.frozen,
      };
    }

    if (!resolvedRootDigest) {
      throw new AppError({
        code: 'VALIDATION_ERROR',
        status: 400,
        message: 'rootDigest is required to seal an execution switch',
      });
    }

    return this.db.transaction(
      (tx) => {
        const row = tx
          .select()
          .from(executionSwitches)
          .where(
            and(
              eq(executionSwitches.operationId, operationId),
              eq(executionSwitches.spaceId, spaceId),
            ),
          )
          .get();
        if (!row) {
          throw new AppError({
            code: 'SWITCH_NOT_FOUND',
            status: 404,
            message: `Execution switch ${operationId} not found`,
          });
        }
        if (row.state === 'COMMITTED') {
          throw new AppError({
            code: 'SWITCH_ALREADY_COMMITTED',
            status: 409,
            message: `Execution switch ${operationId} is already COMMITTED`,
          });
        }
        if (row.state === 'ABORTED') {
          throw new AppError({
            code: 'SWITCH_INVALID_STATE',
            status: 409,
            message: `Execution switch ${operationId} is ABORTED`,
          });
        }
        if (row.state === 'SEALED' || row.state === 'PREPARED') {
          if (row.rootDigest?.toLowerCase() !== resolvedRootDigest) {
            throw new AppError({
              code: 'IDEMPOTENCY_DIGEST_MISMATCH',
              status: 409,
              message: `Switch ${operationId} already sealed with different rootDigest (drift rejected)`,
              details: {
                sealedRootDigest: row.rootDigest,
                providedRootDigest: resolvedRootDigest,
              },
            });
          }
          return this.toView(row);
        }

        const now = this.now();
        tx.update(executionSwitches)
          .set({
            state: 'SEALED',
            rootDigest: resolvedRootDigest,
            watermarksJson: JSON.stringify(resolvedWatermarks),
            updatedAtMs: now,
          })
          .where(eq(executionSwitches.operationId, operationId))
          .run();

        const updated = tx
          .select()
          .from(executionSwitches)
          .where(eq(executionSwitches.operationId, operationId))
          .get()!;
        return this.toView(updated);
      },
      { behavior: 'immediate' },
    );
  }

  async prepareSwitch(
    actorUserId: string,
    spaceId: string,
    operationId: string,
    input: PrepareSwitchInput,
    opts?: { expectedTenantId?: string },
  ): Promise<ExecutionSwitchView> {
    return this.inOrder(operationId, () => this.prepare(actorUserId, spaceId, operationId, input, opts));
  }

  private async prepare(
    actorUserId: string,
    spaceId: string,
    operationId: string,
    input: PrepareSwitchInput,
    opts?: { expectedTenantId?: string },
  ): Promise<ExecutionSwitchView> {
    assertSafeId(spaceId, 'spaceId');
    assertSafeId(operationId, 'operationId');
    const execCtx = this.identity.resolveExecutionContext(actorUserId, spaceId, {
      requireWrite: true,
      expectedTenantId: opts?.expectedTenantId,
    });

    const current = this.getSwitch(actorUserId, spaceId, operationId, opts);
    if (current.state === 'COMMITTED') {
      throw new AppError({
        code: 'SWITCH_ALREADY_COMMITTED',
        status: 409,
        message: `Execution switch ${operationId} is already COMMITTED`,
      });
    }
    if (current.state === 'ABORTED') {
      throw new AppError({
        code: 'SWITCH_INVALID_STATE',
        status: 409,
        message: `Execution switch ${operationId} is ABORTED`,
      });
    }
    if (current.state !== 'SEALED' && current.state !== 'PREPARED') {
      throw new AppError({
        code: 'SWITCH_INVALID_STATE',
        status: 409,
        message: `Execution switch ${operationId} must be SEALED before prepare (current state: ${current.state})`,
      });
    }
    if (!current.rootDigest) {
      throw new AppError({
        code: 'SWITCH_INVALID_STATE',
        status: 409,
        message: `Execution switch ${operationId} has no sealed rootDigest`,
      });
    }

    if (
      input.rootDigest &&
      input.rootDigest.trim().toLowerCase() !== current.rootDigest.toLowerCase()
    ) {
      throw new AppError({
        code: 'IDEMPOTENCY_DIGEST_MISMATCH',
        status: 409,
        message: `Prepare rootDigest mismatch: expected ${current.rootDigest}, got ${input.rootDigest}`,
      });
    }

    if (portable(current)) {
      assertTransfer(current.actorUserId === actorUserId, 'Wrong switch actor');
      verifyPreparation(current, input);
      if (current.state === 'PREPARED') return current;
    }
    const expectedRawSessionId =
      current.preallocatedTargetIds.rawSessionId ??
      input.preallocatedTargetIds?.rawSessionId;
    if (
      input.preallocatedTargetIds?.rawSessionId &&
      current.preallocatedTargetIds.rawSessionId &&
      input.preallocatedTargetIds.rawSessionId !== current.preallocatedTargetIds.rawSessionId
    ) {
      throw new AppError({
        code: 'IDEMPOTENCY_DIGEST_MISMATCH',
        status: 409,
        message: `Prepare preallocatedTargetIds.rawSessionId mismatch: expected ${current.preallocatedTargetIds.rawSessionId}, got ${input.preallocatedTargetIds.rawSessionId}`,
      });
    }
    const expectedTargetInstanceId =
      current.targetInstanceId ??
      current.targetHost.instanceId ??
      input.targetInstanceId?.trim() ??
      undefined;
    if (
      input.targetInstanceId?.trim() &&
      expectedTargetInstanceId &&
      input.targetInstanceId.trim() !== expectedTargetInstanceId
    ) {
      throw new AppError({
        code: 'VERIFICATION_FAILED',
        status: 422,
        message: `Prepare targetInstanceId mismatch: expected ${expectedTargetInstanceId}, got ${input.targetInstanceId}`,
      });
    }
    const expectedTargetMode =
      current.targetHost.kind === 'cloud-sandbox' || current.targetHost.kind === 'cloud-local-target'
        ? current.targetHost.kind
        : undefined;
    if (
      input.targetMode?.trim() &&
      expectedTargetMode &&
      input.targetMode.trim() !== expectedTargetMode
    ) {
      throw new AppError({
        code: 'VERIFICATION_FAILED',
        status: 422,
        message: `Prepare targetMode mismatch: expected ${expectedTargetMode}, got ${input.targetMode}`,
      });
    }

    let verifiedReceipt: VerifiedMaterializationReceipt;
    let stagingTitle = input.sessionMetadata?.title?.trim() || 'Migrated Session';
    let stagingLogicalRepoKey = input.sessionMetadata?.logicalRepoKey ?? null;
    let stagingBranch = input.sessionMetadata?.branch ?? null;
    let importedBundleAlreadyPersisted = false;
    let importedBundleIdForRollback: string | null = null;
    let resolvedRuntimeUpstreamUrl: string | null = null;
    let stagedBotStateMeta: {
      botStateStaged: true;
      botHomeRel: string;
      botStateDigest: string;
      botStateFileCount: number;
    } | null = null;

    const isBotResource =
      current.resourceKind === 'bot' || Boolean(input.sessionMetadata?.botId?.trim());
    const authoritativeBotId =
      current.resourceKind === 'bot'
        ? current.resourceId
        : input.sessionMetadata?.botId?.trim() || null;
    let authoritativeOwnerTag: string | null = input.sessionMetadata?.ownerTag ?? null;
    let authoritativeBotFolder: string | null = null;
    let authoritativeCloudDshHome: string | null = null;
    let authoritativeCloudBotCwd: string | undefined;

    if (isBotResource && authoritativeBotId) {
      const existingPlacement = this.botPlacements.getAuthoritativePlacementInternal(
        spaceId,
        authoritativeBotId,
      );
      authoritativeBotFolder = assertValidBotFolder(
        existingPlacement?.folder ??
          current.preallocatedTargetIds.botFolder ??
          input.sessionMetadata?.botFolder ??
          authoritativeBotId,
      );
      // Never trust client to strip or spoof managed bot ownership tag.
      authoritativeOwnerTag = isManagedBotOwnerTag(input.sessionMetadata?.ownerTag)
        ? input.sessionMetadata!.ownerTag!.trim()
        : G1_WHALE_CONTRACT.homeOwnerTag;

      if (
        current.targetHost.kind === 'cloud-sandbox' ||
        current.targetHost.kind === 'cloud-local-target'
      ) {
        const currentRt = this.runtimeService.getRuntimeStatus(actorUserId, spaceId);
        authoritativeCloudDshHome = currentRt.dshHomeDir ?? null;
        authoritativeCloudBotCwd = deriveAuthoritativeCloudBotHome(
          authoritativeBotFolder,
          authoritativeCloudDshHome,
        );
      }

      const candidateCwd = input.cwd ?? input.materializePayload?.cwd ?? undefined;
      if (typeof candidateCwd === 'string' && candidateCwd.trim()) {
        assertAuthoritativeBotCwd(
          candidateCwd,
          authoritativeBotFolder,
          current.targetHost.kind,
          authoritativeCloudDshHome,
        );
      }
      if (
        input.materializePayload?.botHomeRel &&
        input.materializePayload.botHomeRel.replace(/\\/g, '/').replace(/^\/+|\/+$/g, '') !==
          `data/bots/${authoritativeBotFolder}`
      ) {
        throw new AppError({
          code: 'AUTH_FORBIDDEN',
          status: 403,
          message: `Bot home relative path '${input.materializePayload.botHomeRel}' does not match authoritative 'data/bots/${authoritativeBotFolder}'`,
        });
      }
    }

    if (input.verifiedReceipt !== undefined) {
      verifiedReceipt = validateVerifiedReceipt(input.verifiedReceipt, {
        operationId,
        rawSessionId: expectedRawSessionId,
        rootDigest: current.rootDigest,
        targetMode: expectedTargetMode,
        targetInstanceId: expectedTargetInstanceId,
        status: 422,
      });
      if (isBotResource && authoritativeBotFolder) {
        assertAuthoritativeBotCwd(
          verifiedReceipt.cwd,
          authoritativeBotFolder,
          current.targetHost.kind,
          authoritativeCloudDshHome,
        );
      }
    } else if (
      input.materializeOnSandbox ||
      input.bundle !== undefined ||
      input.materializePayload !== undefined
    ) {
      if (current.targetHost.kind !== 'cloud-sandbox' && current.targetHost.kind !== 'cloud-local-target') {
        throw new AppError({
          code: 'VALIDATION_ERROR',
          status: 400,
          message: 'Direct sandbox materialization is only supported when targetHost is a cloud host',
        });
      }
      if (!expectedRawSessionId) {
        throw new AppError({
          code: 'SWITCH_INVALID_STATE',
          status: 409,
          message: `Execution switch ${operationId} is missing preallocatedTargetIds.rawSessionId`,
        });
      }

      const runtimeDescriptor = await this.runtimeService.ensureUpstreamForSpace(
        actorUserId,
        spaceId,
        { requireWrite: true },
      );
      if (runtimeDescriptor.state !== 'running' || !runtimeDescriptor.upstreamBaseUrl) {
        throw new AppError({
          code: 'RUNTIME_UNAVAILABLE',
          status: 503,
          retryable: true,
          message: `Space ${spaceId} runtime is not ready for staging materialization`,
        });
      }
      const targetMeta = resolveCloudExecutionTarget(runtimeDescriptor);
      resolvedRuntimeUpstreamUrl = runtimeDescriptor.upstreamBaseUrl;
      if (runtimeDescriptor.dshHomeDir) {
        authoritativeCloudDshHome = runtimeDescriptor.dshHomeDir;
        if (isBotResource && authoritativeBotFolder) {
          authoritativeCloudBotCwd = deriveAuthoritativeCloudBotHome(
            authoritativeBotFolder,
            authoritativeCloudDshHome,
          );
        }
      }
      const effectiveTargetInstanceId =
        expectedTargetInstanceId || runtimeDescriptor.runnerId || `sbx_${spaceId}`;
      const internalToken = deriveSandboxInternalToken(this.config, spaceId);
      const effectiveCwd = authoritativeCloudBotCwd ?? input.cwd ?? undefined;

      if (input.bundle) {
        const imported = this.bundleService.importSession(actorUserId, spaceId, input.bundle, {
          suppressMuxEmit: true,
          targetMeta,
          sessionIdOverride: expectedRawSessionId,
          visibilityState: 'staging',
          ownerTag: authoritativeOwnerTag,
          botId: authoritativeBotId,
          logicalChatId: input.sessionMetadata?.logicalChatId ?? current.resourceId,
          activeHostKind: current.targetHost.kind,
          activeHostId: current.targetHost.hostId ?? spaceId,
          targetInstanceId: effectiveTargetInstanceId,
          leaseEpoch: current.sourceEpoch,
          currentRootDigest: current.rootDigest,
          targetCwd: effectiveCwd ?? null,
        });
        stagingTitle = imported.session.title;
        stagingLogicalRepoKey = imported.session.logicalRepoKey;
        stagingBranch = imported.session.branch;
        importedBundleAlreadyPersisted = true;
        importedBundleIdForRollback = imported.bundleId;

        try {
          const matPayload = this.bundleService.loadSessionMaterializationPayload(
            actorUserId,
            spaceId,
            expectedRawSessionId,
            effectiveCwd,
          );
          if (!matPayload) {
            throw new AppError({
              code: 'SESSION_MATERIALIZE_FAILED',
              status: 502,
              message: `Failed to load staged session ${expectedRawSessionId} payload`,
            });
          }
          matPayload.staging = true;
          if (portable(current)) matPayload.sealedEventCount = Number(current.watermarks!.tailSeq) + 1;
          matPayload.operationId = operationId;
          matPayload.rootDigest = current.rootDigest;
          matPayload.targetInstanceId = effectiveTargetInstanceId;
          matPayload.targetMode = targetMeta.targetMode;
          matPayload.leaseEpoch = current.sourceEpoch + 1;
          if (authoritativeOwnerTag) {
            matPayload.expectedOwnerTag = authoritativeOwnerTag;
          }
          if (isBotResource && authoritativeBotFolder) {
            matPayload.botHomeRel = `data/bots/${authoritativeBotFolder}`;
            matPayload.cwd = authoritativeCloudBotCwd;
            matPayload.lineage = {
              ...(matPayload.lineage ?? {}),
              agentPreset: G1_WHALE_CONTRACT.agentPreset,
            };
          } else if (input.workspaceSnapshot) {
            matPayload.workspaceSnapshot = input.workspaceSnapshot;
          }

          const matResult = await materializeSessionIntoUpstream({
            upstreamBaseUrl: runtimeDescriptor.upstreamBaseUrl,
            spaceId,
            actorUserId: execCtx.actorUserId,
            executionOwnerId: execCtx.executionOwnerId,
            dshHomeDir: runtimeDescriptor.dshHomeDir,
            internalToken,
            payload: matPayload,
            fetchImpl: this.fetchImpl,
          });
          verifiedReceipt = validateVerifiedReceipt(
            {
              ok: matResult.ok,
              verified: matResult.verified,
              operationId: matResult.operationId,
              rawSessionId: matResult.rawSessionId,
              sessionId: matResult.sessionId,
              rootDigest: matResult.rootDigest,
              targetMode: matResult.targetMode,
              targetInstanceId: matResult.targetInstanceId,
              cwd: matResult.cwd,
              eventCount: matResult.eventCount,
              attachmentCount: matResult.attachmentCount,
              staged: matResult.staged,
              ...(matResult.workspaceSynced !== undefined
                ? { workspaceSynced: matResult.workspaceSynced }
                : {}),
              ...(matResult.workspaceDigest
                ? { workspaceDigest: matResult.workspaceDigest }
                : {}),
              ...(matResult.workspaceFileCount !== undefined
                ? { workspaceFileCount: matResult.workspaceFileCount }
                : {}),
            },
            {
              operationId,
              rawSessionId: expectedRawSessionId,
              rootDigest: current.rootDigest,
              targetMode: targetMeta.targetMode,
              targetInstanceId: effectiveTargetInstanceId,
              status: 502,
            },
          );
          if (isBotResource && authoritativeBotFolder) {
            assertAuthoritativeBotCwd(
              verifiedReceipt.cwd,
              authoritativeBotFolder,
              current.targetHost.kind,
              authoritativeCloudDshHome,
            );
          }
        } catch (err) {
          this.bundleService.rollbackImportedSession(spaceId, expectedRawSessionId, imported.bundleId);
          throw err;
        }
      } else if (input.materializePayload) {
        const now = this.now();
        stagingTitle = input.materializePayload.title?.trim() || stagingTitle;
        const events = input.materializePayload.events.map((row, index) => {
          assertTransfer(row.seq === index, 'Non-contiguous materialization log');
          return { ...row, ...eventLinks(row) };
        });
        validateReplacements(events);
        const matResult = await materializeSessionIntoUpstream({
          upstreamBaseUrl: runtimeDescriptor.upstreamBaseUrl,
          spaceId,
          actorUserId: execCtx.actorUserId,
          executionOwnerId: execCtx.executionOwnerId,
          dshHomeDir: runtimeDescriptor.dshHomeDir,
          internalToken,
          payload: {
            sessionId: expectedRawSessionId,
            spaceId,
            title: stagingTitle,
            createdAtMs: input.materializePayload.createdAtMs ?? now,
            updatedAtMs: input.materializePayload.updatedAtMs ?? now,
            cwd: authoritativeCloudBotCwd ?? input.materializePayload.cwd ?? input.cwd ?? undefined,
            lineage: isBotResource
              ? {
                  ...(input.materializePayload.lineage ?? {}),
                  agentPreset: G1_WHALE_CONTRACT.agentPreset,
                }
              : input.materializePayload.lineage,
            events,
            attachments: input.materializePayload.attachments ?? [],
            blobs: input.materializePayload.blobs ?? {},
            staging: true,
            operationId,
            rootDigest: current.rootDigest,
            targetInstanceId: effectiveTargetInstanceId,
            targetMode: targetMeta.targetMode,
            leaseEpoch: current.sourceEpoch + 1,
            expectedOwnerTag:
              authoritativeOwnerTag ?? input.materializePayload.expectedOwnerTag ?? undefined,
            botHomeRel:
              isBotResource && authoritativeBotFolder
                ? `data/bots/${authoritativeBotFolder}`
                : input.materializePayload.botHomeRel,
            ...(!isBotResource && (input.workspaceSnapshot ?? input.materializePayload.workspaceSnapshot)
              ? {
                  workspaceSnapshot:
                    input.workspaceSnapshot ?? input.materializePayload.workspaceSnapshot,
                }
              : {}),
          },
          fetchImpl: this.fetchImpl,
        });
        verifiedReceipt = validateVerifiedReceipt(
          {
            ok: matResult.ok,
            verified: matResult.verified,
            operationId: matResult.operationId,
            rawSessionId: matResult.rawSessionId,
            sessionId: matResult.sessionId,
            rootDigest: matResult.rootDigest,
            targetMode: matResult.targetMode,
            targetInstanceId: matResult.targetInstanceId,
            cwd: matResult.cwd,
            eventCount: matResult.eventCount,
            attachmentCount: matResult.attachmentCount,
            staged: matResult.staged,
            ...(matResult.workspaceSynced !== undefined
              ? { workspaceSynced: matResult.workspaceSynced }
              : {}),
            ...(matResult.workspaceDigest
              ? { workspaceDigest: matResult.workspaceDigest }
              : {}),
            ...(matResult.workspaceFileCount !== undefined
              ? { workspaceFileCount: matResult.workspaceFileCount }
              : {}),
          },
          {
            operationId,
            rawSessionId: expectedRawSessionId,
            rootDigest: current.rootDigest,
            targetMode: targetMeta.targetMode,
            targetInstanceId: effectiveTargetInstanceId,
            status: 502,
          },
        );
        if (isBotResource && authoritativeBotFolder) {
          assertAuthoritativeBotCwd(
            verifiedReceipt.cwd,
            authoritativeBotFolder,
            current.targetHost.kind,
            authoritativeCloudDshHome,
          );
        }
      } else {
        throw new AppError({
          code: 'VALIDATION_ERROR',
          status: 400,
          message: 'prepare requires verifiedReceipt, bundle, or materializePayload',
        });
      }
    } else {
      throw new AppError({
        code: 'VERIFICATION_FAILED',
        status: 422,
        message: 'prepare requires a verifiedReceipt or sandbox staging payload',
      });
    }

    // Stage Bot whitelist home files into target cloud sandbox when whaleDomain is provided.
    verifyReceipt(current, input, verifiedReceipt);
    const isCloudTargetHost =
      current.targetHost.kind === 'cloud-sandbox' ||
      current.targetHost.kind === 'cloud-local-target';
    const whaleDomainFiles =
      current.resourceKind === 'bot' && isCloudTargetHost
        ? extractWhaleDomainFiles(input.rootManifest, current.watermarks)
        : null;
    if (
      current.resourceKind === 'bot' &&
      isCloudTargetHost &&
      authoritativeBotFolder &&
      whaleDomainFiles !== null
    ) {
      try {
        let upstreamBaseUrl = resolvedRuntimeUpstreamUrl;
        if (!upstreamBaseUrl) {
          const runtimeDescriptor = await this.runtimeService.ensureUpstreamForSpace(
            actorUserId,
            spaceId,
            { requireWrite: true },
          );
          if (runtimeDescriptor.state !== 'running' || !runtimeDescriptor.upstreamBaseUrl) {
            throw new AppError({
              code: 'RUNTIME_UNAVAILABLE',
              status: 503,
              retryable: true,
              message: `Space ${spaceId} runtime is not ready for bot state staging`,
            });
          }
          upstreamBaseUrl = runtimeDescriptor.upstreamBaseUrl;
        }
        const internalToken = deriveSandboxInternalToken(this.config, spaceId);
        const domain = portable(current)
          ? (input.rootManifest as { whaleDomain: Record<string, unknown> }).whaleDomain : undefined;
        const stageRes = await stageBotStateInSandbox({
          upstreamBaseUrl,
          spaceId,
          actorUserId: execCtx.actorUserId,
          executionOwnerId: execCtx.executionOwnerId,
          internalToken,
          operationId,
          botId: current.resourceId,
          botHomeRel: `data/bots/${authoritativeBotFolder}`,
          rootDigest: current.rootDigest,
          leaseEpoch: current.sourceEpoch + 1,
          files: whaleDomainFiles,
          whaleDomain: domain, targetSessionId: verifiedReceipt.rawSessionId,
          fetchImpl: this.fetchImpl,
        });
        if (domain) assertTransfer(stageRes.domainDigest === domain.botStateDigest &&
          stageRes.fileCount === whaleDomainFiles.length, 'Bot state verification failed');
        stagedBotStateMeta = {
          botStateStaged: true,
          botHomeRel: stageRes.botHomeRel,
          botStateDigest: stageRes.contentDigest,
          botStateFileCount: stageRes.fileCount,
        };
      } catch (err) {
        if (importedBundleAlreadyPersisted && expectedRawSessionId && importedBundleIdForRollback) {
          this.bundleService.rollbackImportedSession(
            spaceId,
            expectedRawSessionId,
            importedBundleIdForRollback,
          );
        }
        throw err;
      }
    }

    return this.db.transaction(
      (tx) => {
        const row = tx
          .select()
          .from(executionSwitches)
          .where(
            and(
              eq(executionSwitches.operationId, operationId),
              eq(executionSwitches.spaceId, spaceId),
            ),
          )
          .get();
        if (!row) {
          throw new AppError({
            code: 'SWITCH_NOT_FOUND',
            status: 404,
            message: `Execution switch ${operationId} not found`,
          });
        }
        if (row.state === 'COMMITTED') {
          throw new AppError({
            code: 'SWITCH_ALREADY_COMMITTED',
            status: 409,
            message: `Execution switch ${operationId} is already COMMITTED`,
          });
        }
        if (row.state === 'ABORTED') {
          throw new AppError({
            code: 'SWITCH_INVALID_STATE',
            status: 409,
            message: `Execution switch ${operationId} is ABORTED`,
          });
        }
        if (row.state === 'PREPARED' && row.verifiedReceiptJson) {
          const prev = JSON.parse(row.verifiedReceiptJson) as VerifiedMaterializationReceipt;
          if (
            prev.rootDigest.toLowerCase() !== verifiedReceipt.rootDigest.toLowerCase() ||
            prev.rawSessionId !== verifiedReceipt.rawSessionId
          ) {
            throw new AppError({
              code: 'IDEMPOTENCY_DIGEST_MISMATCH',
              status: 409,
              message: `Switch ${operationId} already prepared with a different receipt`,
            });
          }
          return this.toView(row);
        }
        if (row.state !== 'SEALED') {
          throw new AppError({
            code: 'SWITCH_INVALID_STATE',
            status: 409,
            message: `Execution switch ${operationId} cannot transition from ${row.state} to PREPARED`,
          });
        }

        const now = this.now();
        const isCloudTarget =
          current.targetHost.kind === 'cloud-sandbox' ||
          current.targetHost.kind === 'cloud-local-target';

        if (isCloudTarget) {
          const existingSession = tx
            .select()
            .from(spaceSessions)
            .where(
              and(
                eq(spaceSessions.id, verifiedReceipt.rawSessionId),
                eq(spaceSessions.spaceId, spaceId),
              ),
            )
            .get();
          if (existingSession) {
            assertTransfer(existingSession.visibilityState === 'staging' &&
              existingSession.currentRootDigest === verifiedReceipt.rootDigest, 'Staged session identity conflict');
            tx.update(spaceSessions)
              .set({
                visibilityState: 'staging',
                targetInstanceId: verifiedReceipt.targetInstanceId,
                currentRootDigest: verifiedReceipt.rootDigest,
                targetCwd: verifiedReceipt.cwd,
                activeHostKind: current.targetHost.kind,
                activeHostId: current.targetHost.hostId ?? spaceId,
                ...(authoritativeOwnerTag !== null
                  ? { ownerTag: authoritativeOwnerTag }
                  : {}),
                ...(authoritativeBotId !== null
                  ? { botId: authoritativeBotId }
                  : {}),
                ...(input.sessionMetadata?.logicalChatId !== undefined
                  ? { logicalChatId: input.sessionMetadata.logicalChatId }
                  : {}),
                updatedAtMs: now,
              })
              .where(eq(spaceSessions.id, verifiedReceipt.rawSessionId))
              .run();
          } else {
            tx.insert(spaceSessions)
              .values({
                id: verifiedReceipt.rawSessionId,
                spaceId,
                actorUserId: execCtx.actorUserId,
                executionOwnerId: execCtx.executionOwnerId,
                title: stagingTitle,
                workspaceId: null,
                logicalRepoKey: stagingLogicalRepoKey,
                branch: stagingBranch,
                archived: false,
                running: false,
                ownerTag: authoritativeOwnerTag,
                botId: authoritativeBotId,
                logicalChatId: input.sessionMetadata?.logicalChatId ?? current.resourceId,
                generation: 1,
                visibilityState: 'staging',
                activeHostKind: current.targetHost.kind,
                activeHostId: current.targetHost.hostId ?? spaceId,
                targetInstanceId: verifiedReceipt.targetInstanceId,
                leaseEpoch: current.sourceEpoch,
                currentRootDigest: verifiedReceipt.rootDigest,
                targetCwd: verifiedReceipt.cwd,
                createdAtMs: now,
                updatedAtMs: now,
              })
              .run();
          }
          // The direct payload path has no bundle import to populate the
          // read model. Persist the staged projection in this same transaction.
          if (input.materializePayload && !importedBundleAlreadyPersisted && !existingSession) {
            for (const event of input.materializePayload.events) {
              const links = eventLinks(event);
              tx.insert(spaceSessionEvents).values({
                id: newId('evt'), sessionId: verifiedReceipt.rawSessionId, seq: event.seq, type: event.type,
                dataJson: JSON.stringify(event.data ?? {}),
                surfaceOpJson: links.surfaceOp ? JSON.stringify(links.surfaceOp) : null,
                sourceEventSeqsJson: links.sourceEventSeqs ? JSON.stringify(links.sourceEventSeqs) : null,
                ignorable: event.ignorable ?? false, createdAtMs: event.time,
              }).run();
            }
          }
        }

        let updatedWatermarksJson = row.watermarksJson;
        if (stagedBotStateMeta || authoritativeCloudDshHome) {
          let existingWm: Record<string, unknown> = {};
          if (row.watermarksJson) {
            try {
              const parsed = JSON.parse(row.watermarksJson) as unknown;
              if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
                existingWm = parsed as Record<string, unknown>;
              }
            } catch {
              existingWm = {};
            }
          }
          updatedWatermarksJson = JSON.stringify({
            ...existingWm,
            ...(stagedBotStateMeta ?? {}),
            ...(authoritativeCloudDshHome ? { authoritativeCloudDshHome } : {}),
          });
        }

        tx.update(executionSwitches)
          .set({
            state: 'PREPARED',
            targetInstanceId: verifiedReceipt.targetInstanceId,
            verifiedReceiptJson: JSON.stringify(verifiedReceipt),
            ...(updatedWatermarksJson !== row.watermarksJson
              ? { watermarksJson: updatedWatermarksJson }
              : {}),
            updatedAtMs: now,
          })
          .where(eq(executionSwitches.operationId, operationId))
          .run();

        const updated = tx
          .select()
          .from(executionSwitches)
          .where(eq(executionSwitches.operationId, operationId))
          .get()!;
        return this.toView(updated);
      },
      { behavior: 'immediate' },
    );
  }

  /**
   * Authoritative single-transaction SQLite CAS commit.
   * After transaction commit succeeds, notifies sandbox `/_wisle/sessions/activate` if target is cloud-sandbox
   * without ever rolling back the committed control-plane state.
   */
  async commitSwitch(
    actorUserId: string,
    spaceId: string,
    operationId: string,
    opts?: { expectedTenantId?: string },
  ): Promise<CommitSwitchResult> {
    assertSafeId(spaceId, 'spaceId');
    assertSafeId(operationId, 'operationId');

    const txOutcome = this.db.transaction(
      (tx) => {
        // Re-verify caller's Space write authorization inside the authoritative commit transaction.
        const execCtx = this.identity.resolveExecutionContext(actorUserId, spaceId, {
          requireWrite: true,
          expectedTenantId: opts?.expectedTenantId,
        });

        const row = tx
          .select()
          .from(executionSwitches)
          .where(
            and(
              eq(executionSwitches.operationId, operationId),
              eq(executionSwitches.spaceId, spaceId),
            ),
          )
          .get();
        if (!row) {
          throw new AppError({
            code: 'SWITCH_NOT_FOUND',
            status: 404,
            message: `Execution switch ${operationId} not found in space ${spaceId}`,
          });
        }

        const requested = this.toView(row);
        if (portable(requested)) {
          assertTransfer(row.actorUserId === actorUserId, 'Wrong switch actor');
          if (requested.targetHost.kind === 'local' && row.state === 'PREPARED') {
            const fence = tx.select().from(sessionTransferFences)
              .where(eq(sessionTransferFences.operationId, operationId)).get();
            assertTransfer(fence && fence.sessionId === requested.watermarks?.sourceSessionId,
              'The transfer no longer owns the source');
          }
        }
        const targetHost = JSON.parse(row.targetHostJson) as SwitchHostDescriptor;
        const nextEpoch = row.sourceEpoch + 1;
        let botStateStaged = false;
        let preparedCloudDshHome: string | null = null;
        if (row.watermarksJson) {
          try {
            const wm = JSON.parse(row.watermarksJson) as Record<string, unknown>;
            botStateStaged = wm?.botStateStaged === true;
            if (typeof wm?.authoritativeCloudDshHome === 'string' && wm.authoritativeCloudDshHome.trim()) {
              preparedCloudDshHome = wm.authoritativeCloudDshHome.trim();
            }
          } catch {
            botStateStaged = false;
            preparedCloudDshHome = null;
          }
        }

        if (row.state === 'COMMITTED') {
          const existingReceipt = row.verifiedReceiptJson
            ? (JSON.parse(row.verifiedReceiptJson) as VerifiedMaterializationReceipt)
            : null;
          return {
            view: this.toView(row),
            replayed: true,
            nextEpoch,
            serverEpoch: row.serverEpoch ?? nextEpoch,
            targetHost,
            receipt: existingReceipt,
            placement: undefined as BotPlacementView | undefined,
            activatedSessionId: existingReceipt?.rawSessionId ?? null,
            botStateStaged,
          };
        }

        if (row.state !== 'PREPARED') {
          throw new AppError({
            code: 'SWITCH_INVALID_STATE',
            status: 409,
            message: `Execution switch ${operationId} must be PREPARED before commit (current state: ${row.state})`,
          });
        }
        if (!row.rootDigest || !row.verifiedReceiptJson) {
          throw new AppError({
            code: 'VERIFICATION_FAILED',
            status: 422,
            message: `Execution switch ${operationId} is missing sealed rootDigest or verifiedReceipt`,
          });
        }

        const preallocated = JSON.parse(
          row.preallocatedTargetIdsJson,
        ) as SwitchPreallocatedTargetIds;
        const receipt = validateVerifiedReceipt(JSON.parse(row.verifiedReceiptJson), {
          operationId,
          rawSessionId: preallocated.rawSessionId,
          rootDigest: row.rootDigest,
          targetInstanceId: row.targetInstanceId ?? undefined,
          status: 422,
        });

        const now = this.now();
        const isCloudTarget =
          targetHost.kind === 'cloud-sandbox' || targetHost.kind === 'cloud-local-target';
        const activeHostId =
          targetHost.hostId ?? targetHost.deviceId ?? targetHost.spaceId ?? spaceId;

        let committedPlacement: BotPlacementView | undefined;

        if (row.resourceKind === 'bot') {
          const existingBotPlacement = this.botPlacements.getAuthoritativePlacementInternal(
            spaceId,
            row.resourceId,
          );
          const botFolder = assertValidBotFolder(
            existingBotPlacement?.folder ?? preallocated.botFolder ?? row.resourceId,
          );
          const commitRuntimeDshHome =
            targetHost.kind === 'cloud-sandbox' || targetHost.kind === 'cloud-local-target'
              ? preparedCloudDshHome
              : null;
          assertAuthoritativeBotCwd(
            receipt.cwd,
            botFolder,
            targetHost.kind,
            commitRuntimeDshHome,
          );

          committedPlacement = this.botPlacements.commitPlacementInTx(tx, {
            spaceId,
            botId: row.resourceId,
            sourceEpoch: row.sourceEpoch,
            nextEpoch,
            targetHost,
            targetInstanceId: receipt.targetInstanceId,
            rootDigest: row.rootDigest,
            activeRawSessionId: receipt.rawSessionId,
            folder: botFolder,
            homeLogicalChatId: preallocated.logicalChatId,
            now,
          });

          // Retire any older active cloud sessions belonging to this bot and activate the target session.
          const oldBotSessions = tx
            .select()
            .from(spaceSessions)
            .where(
              and(
                eq(spaceSessions.spaceId, spaceId),
                eq(spaceSessions.botId, row.resourceId),
                eq(spaceSessions.visibilityState, 'active'),
              ),
            )
            .all();
          for (const oldRow of oldBotSessions) {
            if (oldRow.id !== receipt.rawSessionId) {
              tx.update(spaceSessions)
                .set({
                  visibilityState: 'retired',
                  leaseEpoch: nextEpoch,
                  updatedAtMs: now,
                })
                .where(eq(spaceSessions.id, oldRow.id))
                .run();
            }
          }

          if (isCloudTarget) {
            const targetSession = tx
              .select()
              .from(spaceSessions)
              .where(and(eq(spaceSessions.id, receipt.rawSessionId), eq(spaceSessions.spaceId, spaceId)))
              .get();
            if (targetSession) {
              tx.update(spaceSessions)
                .set({
                  visibilityState: 'active',
                  leaseEpoch: nextEpoch,
                  activeHostKind: targetHost.kind,
                  activeHostId,
                  targetInstanceId: receipt.targetInstanceId,
                  currentRootDigest: row.rootDigest,
                  targetCwd: receipt.cwd,
                  generation: (targetSession.generation ?? 0) + 1,
                  updatedAtMs: now,
                })
                .where(eq(spaceSessions.id, receipt.rawSessionId))
                .run();
            }
          }
        } else {
          // resourceKind === 'session'
          const sourceRow =
            tx
              .select()
              .from(spaceSessions)
              .where(and(eq(spaceSessions.id, row.resourceId), eq(spaceSessions.spaceId, spaceId)))
              .get() ??
            tx
              .select()
              .from(spaceSessions)
              .where(
                and(
                  eq(spaceSessions.spaceId, spaceId),
                  eq(spaceSessions.logicalChatId, row.resourceId),
                  eq(spaceSessions.visibilityState, 'active'),
                ),
              )
              .get();

          if (sourceRow && sourceRow.leaseEpoch !== row.sourceEpoch) {
            throw new AppError({
              code: 'STALE_LEASE_EPOCH',
              status: 409,
              message: `Stale lease epoch for session ${row.resourceId}: expected ${sourceRow.leaseEpoch}, got ${row.sourceEpoch}`,
              details: {
                currentLeaseEpoch: sourceRow.leaseEpoch,
                providedSourceEpoch: row.sourceEpoch,
              },
            });
          }

          const targetRow = tx
            .select()
            .from(spaceSessions)
            .where(and(eq(spaceSessions.id, receipt.rawSessionId), eq(spaceSessions.spaceId, spaceId)))
            .get();

          if (
            targetRow &&
            targetRow.visibilityState === 'active' &&
            targetRow.id !== sourceRow?.id &&
            targetRow.leaseEpoch !== row.sourceEpoch
          ) {
            throw new AppError({
              code: 'STALE_LEASE_EPOCH',
              status: 409,
              message: `Target session ${receipt.rawSessionId} has moved to epoch ${targetRow.leaseEpoch}`,
            });
          }

          if (sourceRow && sourceRow.id !== receipt.rawSessionId) {
            tx.update(spaceSessions)
              .set({
                visibilityState: 'retired',
                leaseEpoch: nextEpoch,
                ...(isCloudTarget
                  ? {}
                  : {
                      activeHostKind: targetHost.kind,
                      activeHostId,
                      targetInstanceId: receipt.targetInstanceId,
                      currentRootDigest: row.rootDigest,
                      targetCwd: receipt.cwd,
                    }),
                updatedAtMs: now,
              })
              .where(eq(spaceSessions.id, sourceRow.id))
              .run();
          }

          if (isCloudTarget) {
            const nextGeneration = (sourceRow?.generation ?? targetRow?.generation ?? 0) + 1;
            if (targetRow) {
              tx.update(spaceSessions)
                .set({
                  visibilityState: 'active',
                  leaseEpoch: nextEpoch,
                  activeHostKind: targetHost.kind,
                  activeHostId,
                  targetInstanceId: receipt.targetInstanceId,
                  currentRootDigest: row.rootDigest,
                  targetCwd: receipt.cwd,
                  logicalChatId: targetRow.logicalChatId ?? sourceRow?.logicalChatId ?? row.resourceId,
                  generation: nextGeneration,
                  updatedAtMs: now,
                })
                .where(eq(spaceSessions.id, receipt.rawSessionId))
                .run();
            } else {
              tx.insert(spaceSessions)
                .values({
                  id: receipt.rawSessionId,
                  spaceId,
                  actorUserId: execCtx.actorUserId,
                  executionOwnerId: execCtx.executionOwnerId,
                  title: sourceRow?.title || 'Cloud Session',
                  workspaceId: sourceRow?.workspaceId ?? null,
                  logicalRepoKey: sourceRow?.logicalRepoKey ?? null,
                  branch: sourceRow?.branch ?? null,
                  archived: false,
                  running: false,
                  ownerTag: sourceRow?.ownerTag ?? null,
                  botId: sourceRow?.botId ?? null,
                  logicalChatId: sourceRow?.logicalChatId ?? row.resourceId,
                  generation: nextGeneration,
                  visibilityState: 'active',
                  activeHostKind: targetHost.kind,
                  activeHostId,
                  targetInstanceId: receipt.targetInstanceId,
                  leaseEpoch: nextEpoch,
                  currentRootDigest: row.rootDigest,
                  targetCwd: receipt.cwd,
                  createdAtMs: sourceRow?.createdAtMs ?? now,
                  updatedAtMs: now,
                })
                .run();
            }
          } else if (sourceRow && sourceRow.id === receipt.rawSessionId) {
            tx.update(spaceSessions)
              .set({
                visibilityState: 'retired',
                leaseEpoch: nextEpoch,
                activeHostKind: targetHost.kind,
                activeHostId,
                targetInstanceId: receipt.targetInstanceId,
                currentRootDigest: row.rootDigest,
                targetCwd: receipt.cwd,
                updatedAtMs: now,
              })
              .where(eq(spaceSessions.id, sourceRow.id))
              .run();
          }
        }

        // Compute strictly monotonic serverEpoch per (spaceId, resourceKind, resourceId)
        const maxEpochRow = tx
          .select({
            maxEpoch: sql<number>`COALESCE(MAX(${executionSwitches.serverEpoch}), 0)`,
          })
          .from(executionSwitches)
          .where(
            and(
              eq(executionSwitches.spaceId, spaceId),
              eq(executionSwitches.resourceKind, row.resourceKind),
              eq(executionSwitches.resourceId, row.resourceId),
              eq(executionSwitches.state, 'COMMITTED'),
            ),
          )
          .get();
        const serverEpoch = Math.max((maxEpochRow?.maxEpoch ?? 0) + 1, nextEpoch);
        const initialActivationStatus: 'not-required' | 'pending' =
          targetHost.kind === 'cloud-sandbox' ? 'pending' : 'not-required';
        const initialBotStateStatus: 'not-required' | 'pending' =
          targetHost.kind === 'cloud-sandbox' && row.resourceKind === 'bot' && botStateStaged
            ? 'pending'
            : 'not-required';

        const swRes = tx
          .update(executionSwitches)
          .set({
            state: 'COMMITTED',
            serverEpoch,
            activationStatus: initialActivationStatus,
            botStateStatus: initialBotStateStatus,
            activatedAtMs: initialActivationStatus === 'not-required' ? now : null,
            updatedAtMs: now,
          })
          .where(
            and(
              eq(executionSwitches.operationId, operationId),
              eq(executionSwitches.state, 'PREPARED'),
            ),
          )
          .run();
        if (swRes.changes !== 1) {
          throw new AppError({
            code: 'SWITCH_INVALID_STATE',
            status: 409,
            message: `Concurrent state change prevented committing switch ${operationId}`,
          });
        }

        tx.delete(sessionTransferFences).where(eq(sessionTransferFences.operationId, operationId)).run();
        const committed = tx
          .select()
          .from(executionSwitches)
          .where(eq(executionSwitches.operationId, operationId))
          .get()!;
        return {
          view: this.toView(committed),
          replayed: false,
          nextEpoch,
          serverEpoch,
          targetHost,
          receipt,
          placement: committedPlacement,
          activatedSessionId: isCloudTarget ? receipt.rawSessionId : null,
          botStateStaged,
        };
      },
      { behavior: 'immediate' },
    );

    return this.inOrder(operationId, async () => {
      const view = this.getSwitch(actorUserId, spaceId, operationId, opts);
      const needsBotStateActivation =
        view.resourceKind === 'bot' && txOutcome.botStateStaged;
      const prevSessionActivated =
        view.activationStatus === 'activated';
      const prevBotActivated =
        view.botStateStatus === 'activated';

      let publishedWorkspaceId: string | undefined;
      let activation: CommitSwitchResult['activation'] = {
        required: false,
        status: 'not-required',
      };

      if (
        txOutcome.targetHost.kind === 'cloud-sandbox' &&
        txOutcome.receipt &&
        view.rootDigest
      ) {
        activation = {
          required: true,
          status: prevSessionActivated ? 'activated' : 'pending',
          ...(needsBotStateActivation
            ? { botStateStatus: (prevBotActivated ? 'activated' : 'pending') as 'activated' | 'pending' }
            : {}),
        };

        const needsSessionRetry = !prevSessionActivated;
        const needsBotRetry = needsBotStateActivation && !prevBotActivated;

        if (needsSessionRetry || needsBotRetry) {
          const runtimeStatus = this.runtimeService.getRuntimeStatus(actorUserId, spaceId);
          if (runtimeStatus.state === 'running' && runtimeStatus.upstreamBaseUrl) {
            const internalToken = deriveSandboxInternalToken(this.config, spaceId);
            if (needsSessionRetry) {
              try {
                const activated = await activateStagedSessionInSandbox({
                  upstreamBaseUrl: runtimeStatus.upstreamBaseUrl,
                  spaceId,
                  internalToken,
                  receipt: txOutcome.receipt,
                  leaseEpoch: txOutcome.nextEpoch,
                  fetchImpl: this.fetchImpl,
                });
                publishedWorkspaceId = activated.workspaceId;
                markSessionMaterializedOnUpstream(
                  spaceId,
                  runtimeStatus.upstreamBaseUrl,
                  txOutcome.receipt.rawSessionId,
                );
                this.runtimeService.touchRuntime(spaceId);
                activation = { ...activation, required: true, status: 'activated' };
              } catch (err) {
                activation = {
                  ...activation,
                  required: true,
                  status: 'pending',
                  error: err instanceof Error ? err.message : String(err),
                };
              }
            }

            if (needsBotRetry && activation.status === 'activated') {
              try {
                await activateBotStateInSandbox({
                  upstreamBaseUrl: runtimeStatus.upstreamBaseUrl,
                  spaceId,
                  internalToken,
                  operationId,
                  botId: view.resourceId,
                  rootDigest: view.rootDigest,
                  leaseEpoch: txOutcome.nextEpoch,
                  fetchImpl: this.fetchImpl,
                });
                activation = {
                  ...activation,
                  botStateStatus: 'activated',
                };
              } catch (err) {
                activation = {
                  ...activation,
                  botStateStatus: 'pending',
                  botStateError: err instanceof Error ? err.message : String(err),
                };
              }
            }
          }
        }
      }

      // Another process can activate the same operation while this one awaits the sandbox.
      // A failed attempt can report a pending component only if it is still pending on disk.
      const finalView = this.db.transaction((tx) => {
        const key = and(
          eq(executionSwitches.spaceId, spaceId),
          eq(executionSwitches.operationId, operationId),
          eq(executionSwitches.state, 'COMMITTED'),
          eq(executionSwitches.serverEpoch, txOutcome.serverEpoch),
        );
        const current = tx.select().from(executionSwitches).where(key).get();
        if (!current) {
          throw new AppError({ code: 'STALE_LEASE_EPOCH', status: 409, message: 'Switch epoch changed during activation' });
        }
        // Record native membership with the activation, even when a lost
        // response made the publisher replay. Never update a newer lease.
        if (publishedWorkspaceId && txOutcome.receipt && current.activationStatus !== 'activated') {
          const membership = tx.update(spaceSessions).set({ workspaceId: publishedWorkspaceId, isScratch: false }).where(and(
            eq(spaceSessions.spaceId, spaceId),
            eq(spaceSessions.id, txOutcome.receipt.rawSessionId),
            eq(spaceSessions.visibilityState, 'active'),
            eq(spaceSessions.leaseEpoch, txOutcome.nextEpoch),
            eq(spaceSessions.currentRootDigest, txOutcome.receipt.rootDigest),
          )).run();
          if (membership.changes !== 1) {
            throw new AppError({ code: 'STALE_LEASE_EPOCH', status: 409, message: 'Session changed during publication' });
          }
        }
        const session = current.activationStatus === 'activated' ? 'activated' : activation.status;
        const bot = current.botStateStatus === 'activated'
          ? 'activated' : (activation.botStateStatus ?? 'not-required');
        const done = session !== 'pending' && bot !== 'pending';
        if (current.activationStatus === session && current.botStateStatus === bot &&
            (!done || current.activatedAtMs != null)) return this.toView(current);

        const now = this.now();
        const row = tx.update(executionSwitches).set({
          activationStatus: session,
          botStateStatus: bot,
          activatedAtMs: current.activatedAtMs ?? (done ? now : null),
          updatedAtMs: Math.max(current.updatedAtMs, now),
        }).where(key).returning().get();
        return this.toView(row);
      }, { behavior: 'immediate' });
      activation.status = finalView.activationStatus!;
      if (activation.status !== 'pending') delete activation.error;
      if (needsBotStateActivation) activation.botStateStatus = finalView.botStateStatus!;
      if (activation.botStateStatus !== 'pending') delete activation.botStateError;

      if (!txOutcome.replayed && txOutcome.activatedSessionId) {
        const view = this.sessionService.getActiveSessionView(
          actorUserId,
          spaceId,
          txOutcome.activatedSessionId,
        );
        if (view) {
          this.bundleService.emitImportedSessionAdded(spaceId, view);
        }
      }

      return {
        switch: finalView,
        replayed: txOutcome.replayed,
        leaseEpoch: txOutcome.nextEpoch,
        serverEpoch: txOutcome.serverEpoch,
        ...(txOutcome.placement ? { placement: txOutcome.placement } : {}),
        activation,
      };
    });
  }

  /**
   * Single-transaction abort guard:
   * - If already COMMITTED, ALWAYS returns 409 SWITCH_ALREADY_COMMITTED and NEVER rolls back.
   * - Otherwise atomically marks ABORTED, cleans up staging DB rows, and best-effort notifies sandbox discard.
   */
  async abortSwitch(
    actorUserId: string,
    spaceId: string,
    operationId: string,
    input: AbortSwitchInput = {},
    opts?: { expectedTenantId?: string },
  ) {
    return this.inOrder(operationId, () => this.abort(actorUserId, spaceId, operationId, input, opts));
  }

  private async abort(
    actorUserId: string,
    spaceId: string,
    operationId: string,
    input: AbortSwitchInput = {},
    opts?: { expectedTenantId?: string },
  ) {
    assertSafeId(spaceId, 'spaceId');
    assertSafeId(operationId, 'operationId');

    const txOutcome = this.db.transaction(
      (tx) => {
        this.identity.resolveExecutionContext(actorUserId, spaceId, {
          requireWrite: true,
          expectedTenantId: opts?.expectedTenantId,
        });

        const row = tx
          .select()
          .from(executionSwitches)
          .where(
            and(
              eq(executionSwitches.operationId, operationId),
              eq(executionSwitches.spaceId, spaceId),
            ),
          )
          .get();
        if (!row) {
          throw new AppError({
            code: 'SWITCH_NOT_FOUND',
            status: 404,
            message: `Execution switch ${operationId} not found in space ${spaceId}`,
          });
        }
        if (row.state === 'COMMITTED') {
          throw new AppError({
            code: 'SWITCH_ALREADY_COMMITTED',
            status: 409,
            message: `Execution switch ${operationId} is already COMMITTED and cannot be aborted or rolled back`,
          });
        }
        if (portable(this.toView(row))) {
          assertTransfer(row.actorUserId === actorUserId, 'Wrong switch actor');
        }
        const resolveActiveSourceSessionId = (): string | undefined => {
          if (row.watermarksJson) {
            try {
              const wm = JSON.parse(row.watermarksJson) as Record<string, unknown>;
              if (typeof wm?.sourceSessionId === 'string' && wm.sourceSessionId.trim()) {
                return wm.sourceSessionId.trim();
              }
              const rm = wm?.rootManifest as { sessions?: Array<{ rawSessionId?: unknown }> } | undefined;
              const rawFromManifest = rm?.sessions?.[0]?.rawSessionId;
              if (typeof rawFromManifest === 'string' && rawFromManifest.trim()) {
                return rawFromManifest.trim();
              }
            } catch {
              // Ignore malformed watermarksJson
            }
          }
          if (row.resourceKind === 'session') {
            const directRow = tx
              .select({ id: spaceSessions.id })
              .from(spaceSessions)
              .where(and(eq(spaceSessions.id, row.resourceId), eq(spaceSessions.spaceId, spaceId)))
              .get();
            if (directRow) return directRow.id;
            const logicalRow = tx
              .select({ id: spaceSessions.id })
              .from(spaceSessions)
              .where(
                and(
                  eq(spaceSessions.spaceId, spaceId),
                  eq(spaceSessions.logicalChatId, row.resourceId),
                  eq(spaceSessions.visibilityState, 'active'),
                ),
              )
              .get();
            return logicalRow?.id ?? row.resourceId;
          }
          const botPlacement = this.botPlacements.getAuthoritativePlacementInternal(spaceId, row.resourceId);
          return botPlacement?.activeRawSessionId ?? undefined;
        };

        if (row.state === 'ABORTED') {
          return {
            view: this.toView(row),
            cleanedStaging: false,
            sourceSessionId: resolveActiveSourceSessionId(),
          };
        }

        const preallocated = JSON.parse(
          row.preallocatedTargetIdsJson,
        ) as SwitchPreallocatedTargetIds;
        let cleanedStaging = false;
        if (preallocated.rawSessionId) {
          const stagingRow = tx
            .select({
              id: spaceSessions.id,
              visibilityState: spaceSessions.visibilityState,
            })
            .from(spaceSessions)
            .where(
              and(
                eq(spaceSessions.id, preallocated.rawSessionId),
                eq(spaceSessions.spaceId, spaceId),
                eq(spaceSessions.visibilityState, 'staging'),
              ),
            )
            .get();
          if (stagingRow) {
            tx.delete(spaceSessionEvents)
              .where(eq(spaceSessionEvents.sessionId, stagingRow.id))
              .run();
            tx.delete(spaceSessions)
              .where(
                and(
                  eq(spaceSessions.id, stagingRow.id),
                  eq(spaceSessions.visibilityState, 'staging'),
                ),
              )
              .run();
            cleanedStaging = true;
          }
        }

        const now = this.now();
        tx.update(executionSwitches)
          .set({
            state: 'ABORTED',
            errorCode: input.errorCode?.trim() || 'SWITCH_ABORTED',
            errorMessage: input.errorMessage?.trim() || input.reason?.trim() || 'Switch aborted',
            updatedAtMs: now,
          })
          .where(eq(executionSwitches.operationId, operationId))
          .run();

        const updated = tx
          .select()
          .from(executionSwitches)
          .where(eq(executionSwitches.operationId, operationId))
          .get()!;
        return {
          view: this.toView(updated),
          cleanedStaging,
          sourceSessionId: resolveActiveSourceSessionId(),
        };
      },
      { behavior: 'immediate' },
    );

    const cleanupRequired = txOutcome.view.watermarks?.sandboxFreezeRequested === true ||
      txOutcome.view.verifiedReceipt?.staged === true;
    const cleanup = {
      operationId, expectedFreezeOperationId: operationId,
      unfreezeSessionId: portable(txOutcome.view)
        ? txOutcome.sourceSessionId : input.unfreezeSessionId ?? txOutcome.sourceSessionId,
    };
    const discard = async (endpoint: { upstreamBaseUrl: string; internalToken: string }) => {
      const res = await discardStagedSessionInSandbox({ ...endpoint, ...cleanup, spaceId, fetchImpl: this.fetchImpl });
      return Boolean(res?.discarded);
    };
    let sandboxDiscarded = false;
    const runtimeStatus = this.runtimeService.getRuntimeStatus(actorUserId, spaceId);
    try {
      if (runtimeStatus.state === 'running' && runtimeStatus.upstreamBaseUrl) {
        sandboxDiscarded = await discard({
          upstreamBaseUrl: runtimeStatus.upstreamBaseUrl, internalToken: deriveSandboxInternalToken(this.config, spaceId),
        });
      } else if (cleanupRequired && runtimeStatus.executionMode === 'cloud_sandbox') {
        sandboxDiscarded = await this.runtimeService.withStoppedVolume(
          actorUserId, { spaceId, operationId, sessionId: cleanup.unfreezeSessionId, action: 'discard' }, discard,
        );
      } else if (cleanupRequired && runtimeStatus.state === 'stopped') {
        const { reader, dshHome } = await stoppedProcess(this.config, spaceId);
        sandboxDiscarded = (await reader.discardTransfer({ dshHome, body: cleanup })).ok;
      }
    } catch {
      // Keep the source locked across retries until its runtime acknowledges cleanup.
    }
    const cleanupPending = cleanupRequired && !sandboxDiscarded;
    if (!cleanupPending) {
      this.db.delete(sessionTransferFences).where(eq(sessionTransferFences.operationId, operationId)).run();
    }
    return {
      switch: txOutcome.view, cleanupPending,
      discardedStaging: txOutcome.cleanedStaging || sandboxDiscarded,
    };
  }
}
