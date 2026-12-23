import { EventEmitter } from 'node:events';
import { and, asc, desc, eq, gt, ne } from 'drizzle-orm';
import type { WisleCloudConfig } from '../../config.js';
import type { SqliteDb } from '../../db/index.js';
import { spaceSessionEvents, spaceSessions, spaceWorkspaces } from '../../db/schema.js';
import { AppError } from '../../shared/errors.js';
import type { BillingService } from '../billing/service.js';
import type { SubscriptionService } from '../billing/subscription-service.js';
import { IdentityService, newId } from '../identity/service.js';
import { isManagedBotOwnerTag, type SessionVisibilityState } from '../switches/contract.js';
import type { CloudExecutionTarget, CloudTargetMode } from './session-materializer.js';

export interface SpaceSessionView {
  sessionId: string;
  spaceId: string;
  actorUserId: string;
  executionOwnerId: string;
  title: string;
  workspaceId: string | null;
  logicalRepoKey: string | null;
  branch: string | null;
  archived: boolean;
  running: boolean;
  ownerTag?: string | null;
  botId?: string | null;
  logicalChatId?: string | null;
  generation?: number;
  visibilityState?: SessionVisibilityState;
  activeHostKind?: string | null;
  activeHostId?: string | null;
  targetInstanceId?: string | null;
  leaseEpoch?: number;
  placementEpoch?: number;
  currentRootDigest?: string | null;
  rootDigest?: string | null;
  targetCwd?: string | null;
  targetMode?: CloudTargetMode;
  executionTarget?: CloudExecutionTarget;
  targetDeviceId?: string;
  presentation?: {
    owner?: string;
    title: string;
  };
  projections: {
    values: {
      title: string;
      sessionListMetadata: { blank: boolean };
      presentation?: {
        owner?: string;
        title: string;
      };
    };
  };
  createdAtMs: number;
  updatedAtMs: number;
}

export interface SpaceSessionEventView {
  id: string;
  sessionId: string;
  seq: number;
  type: string;
  data: unknown;
  surfaceOp?: unknown;
  ignorable: boolean;
  createdAtMs: number;
}

export interface SpaceWorkspaceCacheView {
  workspaceId: string;
  spaceId: string;
  title: string;
  path: string;
  gitRemoteKey: string | null;
  createdAtMs: number;
  updatedAtMs: number;
}

export interface MuxPushEnvelope {
  rpcId: string;
  envelope: {
    type: 'server-request';
    rpcId: string;
    payload: Record<string, unknown>;
  };
}

export class SpaceSessionService {
  private readonly muxEmitter = new EventEmitter();
  private muxSeq = 0;

  private readonly config?: WisleCloudConfig;
  private readonly subscriptionService?: SubscriptionService;

  constructor(
    private readonly db: SqliteDb,
    private readonly identity: IdentityService,
    private readonly billing?: BillingService,
    options: { config?: WisleCloudConfig; subscriptionService?: SubscriptionService } = {},
  ) {
    this.muxEmitter.setMaxListeners(100);
    this.config = options.config;
    this.subscriptionService = options.subscriptionService;
  }

  private assertSessionBillingQuota(ownerUserId: string): void {
    if (!this.config?.billingEnabled) return;
    const allowZeroBalanceForIncludedPlan = Boolean(
      !this.config.paidBillingEnabled ||
        (this.config.subscriptionEnforce &&
          this.subscriptionService?.hasActiveIncludedMinutes(ownerUserId)),
    );
    this.billing?.assertQuotaAvailable(ownerUserId, 0, {
      allowZeroBalanceForIncludedPlan,
    });
  }

  private isManagedBotRow(row: Pick<typeof spaceSessions.$inferSelect, 'botId' | 'ownerTag'>): boolean {
    return Boolean(row.botId) || isManagedBotOwnerTag(row.ownerTag);
  }

  private toSessionView(row: typeof spaceSessions.$inferSelect): SpaceSessionView {
    const ownerTag = row.ownerTag ?? null;
    const presentation = ownerTag
      ? {
          owner: ownerTag,
          title: row.title,
        }
      : undefined;
    const leaseEpoch = row.leaseEpoch ?? 1;
    const currentRootDigest = row.currentRootDigest ?? null;
    return {
      sessionId: row.id,
      spaceId: row.spaceId,
      actorUserId: row.actorUserId,
      executionOwnerId: row.executionOwnerId,
      title: row.title,
      workspaceId: row.workspaceId,
      logicalRepoKey: row.logicalRepoKey,
      branch: row.branch,
      archived: row.archived,
      running: row.running,
      ownerTag,
      botId: row.botId ?? null,
      logicalChatId: row.logicalChatId ?? null,
      generation: row.generation ?? 1,
      visibilityState: (row.visibilityState as SessionVisibilityState) ?? 'active',
      activeHostKind: row.activeHostKind ?? null,
      activeHostId: row.activeHostId ?? null,
      targetInstanceId: row.targetInstanceId ?? null,
      leaseEpoch,
      placementEpoch: leaseEpoch,
      currentRootDigest,
      rootDigest: currentRootDigest,
      targetCwd: row.targetCwd ?? null,
      ...(presentation ? { presentation } : {}),
      projections: {
        values: {
          title: row.title,
          sessionListMetadata: { blank: false },
          ...(presentation ? { presentation } : {}),
        },
      },
      createdAtMs: row.createdAtMs,
      updatedAtMs: row.updatedAtMs,
    };
  }

  upsertSpaceWorkspaces(spaceId: string, rawItems: ReadonlyArray<Record<string, unknown>>): void {
    if (!spaceId || rawItems.length === 0) return;
    const now = Date.now();
    for (const item of rawItems) {
      const workspaceId = typeof item.workspaceId === 'string' ? item.workspaceId.trim() : '';
      if (!workspaceId) continue;
      // Never cache synthetic space-named ghost workspaces or ephemeral live-peer workspaces
      if (workspaceId.startsWith('ws_space_') || workspaceId.startsWith('peer~')) continue;
      if (item.shareSource === 'live-peer') continue;
      const rawPath = typeof item.path === 'string' ? item.path.trim() : '';
      if (!rawPath || rawPath === `/wisle/spaces/${spaceId}`) continue;
      const fallbackTitle = rawPath.split(/[\\/]/).filter(Boolean).pop() || 'workspace';
      const title =
        typeof item.title === 'string' && item.title.trim() ? item.title.trim() : fallbackTitle;
      const gitRemoteKey =
        typeof item.gitRemoteKey === 'string' && item.gitRemoteKey.trim()
          ? item.gitRemoteKey.trim()
          : null;
      const parseTs = (msVal: unknown, isoVal: unknown, fallback: number): number => {
        if (typeof msVal === 'number' && Number.isFinite(msVal) && msVal > 0) return msVal;
        if (typeof isoVal === 'string' && isoVal.trim()) {
          const parsed = Date.parse(isoVal);
          if (Number.isFinite(parsed) && parsed > 0) return parsed;
        }
        return fallback;
      };
      const createdAtMs = parseTs(item.createdAtMs, item.createdAt, now);
      const updatedAtMs = parseTs(item.updatedAtMs, item.updatedAt, createdAtMs);
      this.db
        .insert(spaceWorkspaces)
        .values({
          spaceId,
          workspaceId,
          title,
          path: rawPath,
          gitRemoteKey,
          createdAtMs,
          updatedAtMs,
        })
        .onConflictDoUpdate({
          target: [spaceWorkspaces.spaceId, spaceWorkspaces.workspaceId],
          set: {
            title,
            path: rawPath,
            ...(gitRemoteKey !== null ? { gitRemoteKey } : {}),
            updatedAtMs,
          },
        })
        .run();
    }
  }

  listSpaceWorkspaces(spaceId: string): SpaceWorkspaceCacheView[] {
    if (!spaceId) return [];
    const rows = this.db
      .select()
      .from(spaceWorkspaces)
      .where(eq(spaceWorkspaces.spaceId, spaceId))
      .orderBy(desc(spaceWorkspaces.updatedAtMs), asc(spaceWorkspaces.workspaceId))
      .all();
    return rows
      .filter((r) => !r.workspaceId.startsWith('ws_space_') && !r.workspaceId.startsWith('peer~'))
      .map((r) => ({
        workspaceId: r.workspaceId,
        spaceId: r.spaceId,
        title: r.title,
        path: r.path,
        gitRemoteKey: r.gitRemoteKey ?? null,
        createdAtMs: r.createdAtMs,
        updatedAtMs: r.updatedAtMs,
      }));
  }

  deleteSpaceWorkspace(spaceId: string, workspaceId: string): void {
    if (!spaceId || !workspaceId) return;
    this.db
      .delete(spaceWorkspaces)
      .where(and(eq(spaceWorkspaces.spaceId, spaceId), eq(spaceWorkspaces.workspaceId, workspaceId)))
      .run();
  }

  getHiddenSessionIds(spaceId: string): Set<string> {
    const rows = this.db
      .select({ id: spaceSessions.id })
      .from(spaceSessions)
      .where(and(eq(spaceSessions.spaceId, spaceId), ne(spaceSessions.visibilityState, 'active')))
      .all();
    return new Set(rows.map((r) => r.id));
  }

  getManagedBotSessionIds(spaceId: string): Set<string> {
    const rows = this.db
      .select({
        id: spaceSessions.id,
        botId: spaceSessions.botId,
        ownerTag: spaceSessions.ownerTag,
      })
      .from(spaceSessions)
      .where(eq(spaceSessions.spaceId, spaceId))
      .all();
    const out = new Set<string>();
    for (const r of rows) {
      if (this.isManagedBotRow(r)) {
        out.add(r.id);
      }
    }
    return out;
  }

  isManagedBotSession(spaceId: string, sessionId: string): boolean {
    if (!spaceId || !sessionId) return false;
    const row = this.db
      .select({
        botId: spaceSessions.botId,
        ownerTag: spaceSessions.ownerTag,
      })
      .from(spaceSessions)
      .where(and(eq(spaceSessions.id, sessionId), eq(spaceSessions.spaceId, spaceId)))
      .get();
    return Boolean(row && this.isManagedBotRow(row));
  }

  getSessionAclState(
    spaceId: string,
    sessionId: string,
  ): {
    exists: boolean;
    visibilityState: SessionVisibilityState | null;
    isManagedBot: boolean;
    botId: string | null;
    ownerTag: string | null;
  } {
    if (!spaceId || !sessionId) {
      return {
        exists: false,
        visibilityState: null,
        isManagedBot: false,
        botId: null,
        ownerTag: null,
      };
    }
    const row = this.db
      .select({
        visibilityState: spaceSessions.visibilityState,
        botId: spaceSessions.botId,
        ownerTag: spaceSessions.ownerTag,
      })
      .from(spaceSessions)
      .where(and(eq(spaceSessions.id, sessionId), eq(spaceSessions.spaceId, spaceId)))
      .get();
    if (!row) {
      return {
        exists: false,
        visibilityState: null,
        isManagedBot: false,
        botId: null,
        ownerTag: null,
      };
    }
    return {
      exists: true,
      visibilityState: (row.visibilityState as SessionVisibilityState) ?? 'active',
      isManagedBot: this.isManagedBotRow(row),
      botId: row.botId ?? null,
      ownerTag: row.ownerTag ?? null,
    };
  }

  isSessionStaging(spaceId: string, sessionId: string): boolean {
    if (!spaceId || !sessionId) return false;
    const row = this.db
      .select({ visibilityState: spaceSessions.visibilityState })
      .from(spaceSessions)
      .where(and(eq(spaceSessions.id, sessionId), eq(spaceSessions.spaceId, spaceId)))
      .get();
    return row?.visibilityState === 'staging';
  }

  isSessionHidden(spaceId: string, sessionId: string): boolean {
    if (!spaceId || !sessionId) return false;
    const row = this.db
      .select({ visibilityState: spaceSessions.visibilityState })
      .from(spaceSessions)
      .where(and(eq(spaceSessions.id, sessionId), eq(spaceSessions.spaceId, spaceId)))
      .get();
    return Boolean(row && row.visibilityState !== 'active');
  }

  getActiveSessionView(
    actorUserId: string,
    spaceId: string,
    sessionId: string,
  ): SpaceSessionView | null {
    this.identity.resolveExecutionContext(actorUserId, spaceId);
    const row = this.db
      .select()
      .from(spaceSessions)
      .where(
        and(
          eq(spaceSessions.id, sessionId),
          eq(spaceSessions.spaceId, spaceId),
          eq(spaceSessions.visibilityState, 'active'),
        ),
      )
      .get();
    return row ? this.toSessionView(row) : null;
  }

  createSession(
    actorUserId: string,
    spaceId: string,
    input: {
      title?: string;
      workspaceId?: string | null;
      logicalRepoKey?: string | null;
      branch?: string | null;
    } = {},
  ): SpaceSessionView {
    const execCtx = this.identity.resolveExecutionContext(actorUserId, spaceId, {
      requireWrite: true,
    });
    this.assertSessionBillingQuota(execCtx.executionOwnerId);
    const now = Date.now();
    const id = newId('ses');
    const title = input.title?.trim() || 'New Cloud Session';

    this.db
      .insert(spaceSessions)
      .values({
        id,
        spaceId,
        actorUserId: execCtx.actorUserId,
        executionOwnerId: execCtx.executionOwnerId,
        title,
        workspaceId: input.workspaceId ?? null,
        logicalRepoKey: input.logicalRepoKey ?? null,
        branch: input.branch ?? null,
        archived: false,
        running: false,
        createdAtMs: now,
        updatedAtMs: now,
      })
      .run();

    const created = this.toSessionView(
      this.db.select().from(spaceSessions).where(eq(spaceSessions.id, id)).get()!,
    );
    this.emitMuxPayload(spaceId, {
      type: 'host/session-added',
      ...created,
    });
    return created;
  }

  listSessions(
    actorUserId: string,
    spaceId: string,
    options: { includeManagedBots?: boolean } = {},
  ): SpaceSessionView[] {
    this.identity.resolveExecutionContext(actorUserId, spaceId);
    const rows = this.db
      .select()
      .from(spaceSessions)
      .where(and(eq(spaceSessions.spaceId, spaceId), eq(spaceSessions.visibilityState, 'active')))
      .all();
    const filtered = options.includeManagedBots
      ? rows
      : rows.filter((r) => !this.isManagedBotRow(r));
    return filtered.map((r) => this.toSessionView(r));
  }

  appendEvent(
    actorUserId: string,
    spaceId: string,
    sessionId: string,
    input: {
      type: string;
      data: unknown;
      surfaceOp?: unknown;
      ignorable?: boolean;
    },
    options: { includeManagedBots?: boolean } = {},
  ): SpaceSessionEventView {
    const execCtx = this.identity.resolveExecutionContext(actorUserId, spaceId, {
      requireWrite: true,
    });
    this.assertSessionBillingQuota(execCtx.executionOwnerId);
    const sessionRow = this.db
      .select()
      .from(spaceSessions)
      .where(and(eq(spaceSessions.id, sessionId), eq(spaceSessions.spaceId, spaceId)))
      .get();

    if (
      !sessionRow ||
      sessionRow.visibilityState === 'staging' ||
      (!options.includeManagedBots && this.isManagedBotRow(sessionRow))
    ) {
      throw new AppError({
        code: 'VALIDATION_ERROR',
        status: 404,
        message: `Session ${sessionId} not found in space ${spaceId}`,
      });
    }

    const existingEvents = this.db
      .select({ seq: spaceSessionEvents.seq })
      .from(spaceSessionEvents)
      .where(eq(spaceSessionEvents.sessionId, sessionId))
      .orderBy(asc(spaceSessionEvents.seq))
      .all();
    const nextSeq = existingEvents.length === 0 ? 0 : existingEvents[existingEvents.length - 1]!.seq + 1;

    const now = Date.now();
    const id = newId('evt');
    this.db
      .insert(spaceSessionEvents)
      .values({
        id,
        sessionId,
        seq: nextSeq,
        type: input.type,
        dataJson: JSON.stringify(input.data ?? {}),
        surfaceOpJson: input.surfaceOp !== undefined ? JSON.stringify(input.surfaceOp) : null,
        ignorable: input.ignorable ?? false,
        createdAtMs: now,
      })
      .run();

    const evt: SpaceSessionEventView = {
      id,
      sessionId,
      seq: nextSeq,
      type: input.type,
      data: input.data ?? {},
      ...(input.surfaceOp !== undefined ? { surfaceOp: input.surfaceOp } : {}),
      ignorable: input.ignorable ?? false,
      createdAtMs: now,
    };

    // Never forward redundant assistant/chunk frames over Mux.
    if (input.type !== 'assistant/chunk') {
      this.emitMuxPayload(spaceId, {
        type: 'session/event',
        sessionId,
        event: evt,
      });
    }

    return evt;
  }

  getHistory(
    actorUserId: string,
    spaceId: string,
    sessionId: string,
    afterSeq?: number,
    options: { includeManagedBots?: boolean } = {},
  ): SpaceSessionEventView[] {
    this.identity.resolveExecutionContext(actorUserId, spaceId);
    const sessionRow = this.db
      .select()
      .from(spaceSessions)
      .where(and(eq(spaceSessions.id, sessionId), eq(spaceSessions.spaceId, spaceId)))
      .get();

    if (
      !sessionRow ||
      sessionRow.visibilityState === 'staging' ||
      (!options.includeManagedBots && this.isManagedBotRow(sessionRow))
    ) {
      throw new AppError({
        code: 'VALIDATION_ERROR',
        status: 404,
        message: `Session ${sessionId} not found in space ${spaceId}`,
      });
    }

    const rows =
      afterSeq !== undefined
        ? this.db
            .select()
            .from(spaceSessionEvents)
            .where(
              and(
                eq(spaceSessionEvents.sessionId, sessionId),
                gt(spaceSessionEvents.seq, afterSeq),
              ),
            )
            .orderBy(asc(spaceSessionEvents.seq))
            .all()
        : this.db
            .select()
            .from(spaceSessionEvents)
            .where(eq(spaceSessionEvents.sessionId, sessionId))
            .orderBy(asc(spaceSessionEvents.seq))
            .all();

    return rows
      .filter((r) => r.type !== 'assistant/chunk')
      .map((r) => ({
        id: r.id,
        sessionId: r.sessionId,
        seq: r.seq,
        type: r.type,
        data: JSON.parse(r.dataJson) as unknown,
        ...(r.surfaceOpJson ? { surfaceOp: JSON.parse(r.surfaceOpJson) as unknown } : {}),
        ignorable: r.ignorable,
        createdAtMs: r.createdAtMs,
      }));
  }

  emitMuxPayload(spaceId: string, payload: Record<string, unknown>): void {
    this.muxSeq += 1;
    const rpcId = `cloud::${spaceId}::${this.muxSeq}`;
    const frame: MuxPushEnvelope = {
      rpcId,
      envelope: {
        type: 'server-request',
        rpcId,
        payload,
      },
    };
    this.muxEmitter.emit(`mux:${spaceId}`, frame);
  }

  subscribeMux(spaceId: string, listener: (frame: MuxPushEnvelope) => void): () => void {
    const channel = `mux:${spaceId}`;
    this.muxEmitter.on(channel, listener);
    return () => {
      this.muxEmitter.off(channel, listener);
    };
  }
}
