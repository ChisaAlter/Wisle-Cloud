import { EventEmitter } from 'node:events';
import { and, asc, eq, gt } from 'drizzle-orm';
import type { WisleCloudConfig } from '../../config.js';
import type { SqliteDb } from '../../db/index.js';
import { spaceSessionEvents, spaceSessions } from '../../db/schema.js';
import { AppError } from '../../shared/errors.js';
import type { BillingService } from '../billing/service.js';
import type { SubscriptionService } from '../billing/subscription-service.js';
import { IdentityService, newId } from '../identity/service.js';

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
  projections: {
    values: {
      title: string;
      sessionListMetadata: { blank: boolean };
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
    const allowZeroBalanceForIncludedPlan = Boolean(
      this.config?.subscriptionEnforce &&
        this.subscriptionService?.hasActiveIncludedMinutes(ownerUserId),
    );
    this.billing?.assertQuotaAvailable(ownerUserId, 0, {
      allowZeroBalanceForIncludedPlan,
    });
  }

  private toSessionView(row: typeof spaceSessions.$inferSelect): SpaceSessionView {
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
      projections: {
        values: {
          title: row.title,
          sessionListMetadata: { blank: false },
        },
      },
      createdAtMs: row.createdAtMs,
      updatedAtMs: row.updatedAtMs,
    };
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

  listSessions(actorUserId: string, spaceId: string): SpaceSessionView[] {
    this.identity.resolveExecutionContext(actorUserId, spaceId);
    const rows = this.db
      .select()
      .from(spaceSessions)
      .where(eq(spaceSessions.spaceId, spaceId))
      .all();
    return rows.map((r) => this.toSessionView(r));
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

    if (!sessionRow) {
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
  ): SpaceSessionEventView[] {
    this.identity.resolveExecutionContext(actorUserId, spaceId);
    const sessionRow = this.db
      .select()
      .from(spaceSessions)
      .where(and(eq(spaceSessions.id, sessionId), eq(spaceSessions.spaceId, spaceId)))
      .get();

    if (!sessionRow) {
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
