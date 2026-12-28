import { SessionCatalog } from './session-catalog.js';
import { eventLinks } from './event-links.js';
import { EventEmitter } from 'node:events';
import { and, asc, desc, eq } from 'drizzle-orm';
import { readSessionHistory, type HistoryPage, type HistoryWindow } from './session-history.js';
import type { WisleCloudConfig } from '../../config.js';
import type { SqliteDb } from '../../db/index.js';
import { spaceSessionEvents, spaceSessions, spaceWorkspaces, spaceSidebarState, sessionTransferFences } from '../../db/schema.js';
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
  isScratch?: boolean;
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
  sourceEventSeqs?: number[];
  ignorable: boolean;
  createdAtMs: number;
}

function uniqueSessionIds(raw: unknown): string[] {
  if (!Array.isArray(raw)) return [];
  return [...new Set(raw.filter((id): id is string => typeof id === 'string' && id.length > 0))];
}

function readMembership(encoded: string): string[] {
  try { return uniqueSessionIds(JSON.parse(encoded)); }
  catch { return []; } // A corrupt cache must never prevent cloud startup.
}

export interface SpaceWorkspaceCacheView {
  workspaceId: string;
  sessionIds: string[];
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

function visibleInCloud(row: Pick<typeof spaceSessions.$inferSelect, 'visibilityState' | 'activeHostKind'>) {
  return row.visibilityState === 'active' && row.activeHostKind !== 'local';
}

export class SpaceSessionService {
  readonly catalog: SessionCatalog;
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
    this.catalog = new SessionCatalog(db);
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
      ...(row.isScratch && !row.workspaceId ? { isScratch: true } : {}),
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

  // Store only the registry's native order. Filter it against the current
  // session directory on every read, including after a placement change.
  rememberSidebar(spaceId: string, frame: Record<string, unknown>) {
    const values: Partial<typeof spaceSidebarState.$inferInsert> = {};
    const encode = (list: unknown) => JSON.stringify(uniqueSessionIds(list).filter(id => !id.startsWith('peer~')));
    if (Array.isArray(frame.pinnedSessionIds)) values.pinnedIdsJson = encode(frame.pinnedSessionIds);
    if (Array.isArray(frame.archivedSessionIds)) values.archivedIdsJson = encode(frame.archivedSessionIds);
    if (typeof frame.scratchCwd === 'string' && frame.scratchCwd) values.scratchCwd = frame.scratchCwd;
    if (!Object.keys(values).length) return;
    this.db.insert(spaceSidebarState).values({ spaceId, ...values })
      .onConflictDoUpdate({ target: spaceSidebarState.spaceId, set: values }).run();
  }

  sidebarState(spaceId: string) {
    const row = this.db.select().from(spaceSidebarState).where(eq(spaceSidebarState.spaceId, spaceId)).get();
    return {
      archivedSessionIds: row ? readMembership(row.archivedIdsJson) : [],
      pinnedSessionIds: row ? readMembership(row.pinnedIdsJson) : [],
      scratchCwd: row?.scratchCwd ?? null,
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
      // Cache the full owner membership. Access and retirement filters apply
      // on every read, including while the runtime is asleep.
      const membership = Array.isArray(item.sessionIds)
        ? { sessionIdsJson: JSON.stringify(uniqueSessionIds(item.sessionIds)) } : {};
      const createdAtMs = parseTs(item.createdAtMs, item.createdAt, now);
      const updatedAtMs = parseTs(item.updatedAtMs, item.updatedAt, createdAtMs);
      this.db
        .insert(spaceWorkspaces)
        .values({
          spaceId,
          workspaceId,
          ...membership,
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
            ...membership,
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
        sessionIds: readMembership(r.sessionIdsJson),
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
      .select({ id: spaceSessions.id, visibilityState: spaceSessions.visibilityState, activeHostKind: spaceSessions.activeHostKind })
      .from(spaceSessions)
      .where(eq(spaceSessions.spaceId, spaceId))
      .all();
    return new Set(rows.filter(row => !visibleInCloud(row)).map(row => row.id));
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

  isTransferFenced(spaceId: string, sessionId: string): boolean {
    return Boolean(this.db.select({ id: sessionTransferFences.operationId })
      .from(sessionTransferFences)
      .where(and(eq(sessionTransferFences.spaceId, spaceId), eq(sessionTransferFences.sessionId, sessionId)))
      .get());
  }

  getSessionAclState(
    spaceId: string,
    sessionId: string,
  ): {
    exists: boolean;
    hidden: boolean;
    visibilityState: SessionVisibilityState | null;
    isManagedBot: boolean;
    botId: string | null;
    ownerTag: string | null;
  } {
    if (!spaceId || !sessionId) {
      return {
        exists: false,
        hidden: false,
        visibilityState: null,
        isManagedBot: false,
        botId: null,
        ownerTag: null,
      };
    }
    const row = this.db
      .select({
        visibilityState: spaceSessions.visibilityState,
        activeHostKind: spaceSessions.activeHostKind,
        botId: spaceSessions.botId,
        ownerTag: spaceSessions.ownerTag,
      })
      .from(spaceSessions)
      .where(and(eq(spaceSessions.id, sessionId), eq(spaceSessions.spaceId, spaceId)))
      .get();
    if (!row) {
      return {
        exists: false,
        hidden: false,
        visibilityState: null,
        isManagedBot: false,
        botId: null,
        ownerTag: null,
      };
    }
    return {
      exists: true,
      hidden: !visibleInCloud(row),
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
    return this.getSessionAclState(spaceId, sessionId).hidden;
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
    return row && visibleInCloud(row) ? this.toSessionView(row) : null;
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
    const filtered = rows.filter(row => visibleInCloud(row) && (options.includeManagedBots || !this.isManagedBotRow(row)));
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
      sourceEventSeqs?: number[];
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
      !visibleInCloud(sessionRow) ||
      (!options.includeManagedBots && this.isManagedBotRow(sessionRow))
    ) {
      throw new AppError({
        code: 'VALIDATION_ERROR',
        status: 404,
        message: `Session ${sessionId} not found in space ${spaceId}`,
      });
    }

    if (sessionRow.activeHostKind || sessionRow.targetInstanceId) {
      throw new AppError({
        code: 'SWITCH_INVALID_STATE', status: 409, message: 'Append through the session owner runtime',
      });
    }
    if (this.isTransferFenced(spaceId, sessionId)) {
      throw new AppError({ code: 'SWITCH_INVALID_STATE', status: 409, message: 'Session is being transferred' });
    }
    const latest = this.db
      .select({ seq: spaceSessionEvents.seq })
      .from(spaceSessionEvents)
      .where(eq(spaceSessionEvents.sessionId, sessionId))
      .orderBy(desc(spaceSessionEvents.seq))
      .limit(1)
      .get();
    const nextSeq = (latest?.seq ?? -1) + 1;

    const now = Date.now();
    const links = eventLinks({ ...input, seq: nextSeq });
    const id = newId('evt');
    this.db
      .insert(spaceSessionEvents)
      .values({
        id,
        sessionId,
        seq: nextSeq,
        type: input.type,
        dataJson: JSON.stringify(input.data ?? {}),
        surfaceOpJson: links.surfaceOp !== undefined ? JSON.stringify(links.surfaceOp) : null,
        sourceEventSeqsJson: links.sourceEventSeqs ? JSON.stringify(links.sourceEventSeqs) : null,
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
      ...links,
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
    return this.getHistoryPage(actorUserId, spaceId, sessionId, { afterSeq }, options).events;
  }

  getHistoryPage(
    actorUserId: string,
    spaceId: string,
    sessionId: string,
    request: HistoryWindow,
    options: { includeManagedBots?: boolean } = {},
  ): HistoryPage {
    this.identity.resolveExecutionContext(actorUserId, spaceId);
    const sessionRow = this.db
      .select()
      .from(spaceSessions)
      .where(and(eq(spaceSessions.id, sessionId), eq(spaceSessions.spaceId, spaceId)))
      .get();

    if (
      !sessionRow ||
      !visibleInCloud(sessionRow) ||
      (!options.includeManagedBots && this.isManagedBotRow(sessionRow))
    ) {
      throw new AppError({
        code: 'VALIDATION_ERROR',
        status: 404,
        message: `Session ${sessionId} not found in space ${spaceId}`,
      });
    }

    return readSessionHistory(this.db, sessionId, request);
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
