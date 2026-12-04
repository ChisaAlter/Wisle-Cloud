import { and, eq, isNull } from 'drizzle-orm';
import type { SqliteDb } from '../../db/index.js';
import { confirmationRequests, standingGrants } from '../../db/schema.js';
import { AppError } from '../../shared/errors.js';
import { IdentityService, newId } from '../identity/service.js';

export const MAX_STANDING_GRANT_MS = 30 * 24 * 60 * 60 * 1000;

export type ConfirmationStatus =
  | 'pending'
  | 'allowed-once'
  | 'rejected'
  | 'cancelled'
  | 'unavailable'
  | 'snoozed';

export interface CloudConfirmationView {
  approvalId: string;
  spaceId: string;
  sessionId: string;
  botId: string | null;
  kind: 'tool_approval' | 'needs_you_ask' | 'plan_approval';
  permissionTier: 'read-only' | 'run' | 'computer-use';
  toolName: string;
  callId: string | null;
  targetDeviceId: string | null;
  actorUserId: string;
  executionOwnerId: string;
  title: string;
  reason: string;
  targetSummary: Record<string, unknown>;
  status: ConfirmationStatus;
  decidedByUserId: string | null;
  decidedVia: string | null;
  decidedAtMs: number | null;
  createdAtMs: number;
  expiresAtMs: number;
}

export class ConfirmationService {
  private onResolvedHook?: (item: CloudConfirmationView) => void;
  private onAskedHook?: (item: CloudConfirmationView) => void;

  constructor(
    private readonly db: SqliteDb,
    private readonly identity: IdentityService,
  ) {}

  setHooks(hooks: {
    onAsked?: (item: CloudConfirmationView) => void;
    onResolved?: (item: CloudConfirmationView) => void;
  }): void {
    this.onAskedHook = hooks.onAsked;
    this.onResolvedHook = hooks.onResolved;
  }

  private toView(row: typeof confirmationRequests.$inferSelect): CloudConfirmationView {
    return {
      approvalId: row.id,
      spaceId: row.spaceId,
      sessionId: row.sessionId,
      botId: row.botId,
      kind: row.kind as CloudConfirmationView['kind'],
      permissionTier: row.permissionTier as CloudConfirmationView['permissionTier'],
      toolName: row.toolName,
      callId: row.callId,
      targetDeviceId: row.targetDeviceId,
      actorUserId: row.actorUserId,
      executionOwnerId: row.executionOwnerId,
      title: row.title,
      reason: row.reason,
      targetSummary: JSON.parse(row.targetSummaryJson) as Record<string, unknown>,
      status: row.status as ConfirmationStatus,
      decidedByUserId: row.decidedByUserId,
      decidedVia: row.decidedVia,
      decidedAtMs: row.decidedAtMs,
      createdAtMs: row.createdAtMs,
      expiresAtMs: row.expiresAtMs,
    };
  }

  createConfirmationRequest(
    actorUserId: string,
    spaceId: string,
    input: {
      sessionId: string;
      botId?: string | null;
      kind: 'tool_approval' | 'needs_you_ask' | 'plan_approval';
      permissionTier: 'read-only' | 'run' | 'computer-use';
      toolName: string;
      callId?: string | null;
      targetDeviceId?: string | null;
      title: string;
      reason: string;
      targetSummary?: Record<string, unknown>;
      ttlSec?: number;
    },
  ): CloudConfirmationView {
    const execCtx = this.identity.resolveExecutionContext(actorUserId, spaceId, {
      requireWrite: true,
    });
    const now = Date.now();
    const id = newId('apr');
    const row: typeof confirmationRequests.$inferInsert = {
      id,
      spaceId,
      sessionId: input.sessionId,
      botId: input.botId ?? null,
      kind: input.kind,
      permissionTier: input.permissionTier,
      toolName: input.toolName,
      callId: input.callId ?? null,
      targetDeviceId: input.targetDeviceId ?? null,
      actorUserId: execCtx.actorUserId,
      executionOwnerId: execCtx.executionOwnerId,
      title: input.title,
      reason: input.reason,
      targetSummaryJson: JSON.stringify(input.targetSummary ?? {}),
      status: 'pending',
      decidedByUserId: null,
      decidedVia: null,
      decidedAtMs: null,
      createdAtMs: now,
      expiresAtMs: now + (input.ttlSec ?? 900) * 1000,
    };
    this.db.insert(confirmationRequests).values(row).run();
    const view = this.toView(
      this.db.select().from(confirmationRequests).where(eq(confirmationRequests.id, id)).get()!,
    );
    this.onAskedHook?.(view);
    return view;
  }

  listPending(actorUserId: string, spaceId: string): CloudConfirmationView[] {
    this.identity.resolveExecutionContext(actorUserId, spaceId);
    const rows = this.db
      .select()
      .from(confirmationRequests)
      .where(
        and(
          eq(confirmationRequests.spaceId, spaceId),
          eq(confirmationRequests.status, 'pending'),
        ),
      )
      .all();
    return rows.map((r) => this.toView(r));
  }

  /**
   * Idempotent atomic claim matching ApprovalClaimResult semantics.
   */
  respond(
    actorUserId: string,
    spaceId: string,
    approvalId: string,
    input: {
      decision: 'allowed-once' | 'rejected' | 'snooze';
      via?: string;
    },
  ):
    | { status: 'accepted'; outcome: ConfirmationStatus; item: CloudConfirmationView }
    | { status: 'already-resolved'; outcome: ConfirmationStatus; item: CloudConfirmationView }
    | { status: 'not-pending' } {
    this.identity.resolveExecutionContext(actorUserId, spaceId, { requireWrite: true });

    const existing = this.db
      .select()
      .from(confirmationRequests)
      .where(
        and(eq(confirmationRequests.id, approvalId), eq(confirmationRequests.spaceId, spaceId)),
      )
      .get();

    if (!existing) {
      return { status: 'not-pending' };
    }
    if (existing.status !== 'pending') {
      return {
        status: 'already-resolved',
        outcome: existing.status as ConfirmationStatus,
        item: this.toView(existing),
      };
    }

    const nextStatus: ConfirmationStatus = input.decision === 'snooze' ? 'snoozed' : input.decision;
    const now = Date.now();
    const updated = this.db
      .update(confirmationRequests)
      .set({
        status: nextStatus,
        decidedByUserId: actorUserId,
        decidedVia: input.via ?? 'rest',
        decidedAtMs: now,
      })
      .where(and(eq(confirmationRequests.id, approvalId), eq(confirmationRequests.status, 'pending')))
      .run();

    const current = this.db
      .select()
      .from(confirmationRequests)
      .where(eq(confirmationRequests.id, approvalId))
      .get()!;
    const view = this.toView(current);

    if (updated.changes !== 1) {
      return { status: 'already-resolved', outcome: view.status, item: view };
    }

    this.onResolvedHook?.(view);
    return { status: 'accepted', outcome: nextStatus, item: view };
  }

  createStandingGrant(
    actorUserId: string,
    spaceId: string,
    input: {
      botId: string;
      deviceId?: string | null;
      logicalRepoKey?: string | null;
      allowedTier: 'read-only' | 'run' | 'computer-use';
      toolAllowlist: string[];
      pathPrefixes?: string[];
      commandPrefixes?: string[];
      ttlDays: number;
      localAttestation?: string | null;
    },
  ) {
    this.identity.resolveExecutionContext(actorUserId, spaceId, { requireAdmin: true });

    if (input.allowedTier === 'computer-use') {
      throw new AppError({
        code: 'DEVICE_TRUST_DENIED',
        status: 403,
        message: 'Standing grants cannot permit computer-use tier operations',
      });
    }
    if (input.ttlDays <= 0 || input.ttlDays > 30) {
      throw new AppError({
        code: 'VALIDATION_ERROR',
        status: 400,
        message: 'Standing grant ttlDays must be between 1 and 30 days',
      });
    }
    if (input.deviceId && input.allowedTier === 'run' && !input.localAttestation) {
      throw new AppError({
        code: 'DEVICE_TRUST_DENIED',
        status: 403,
        message: 'Device-scoped run standing grants require native dialog localAttestation',
      });
    }
    if (input.toolAllowlist.length === 0 || input.toolAllowlist.includes('*')) {
      throw new AppError({
        code: 'VALIDATION_ERROR',
        status: 400,
        message: 'Standing grant toolAllowlist must be explicit and non-wildcard',
      });
    }

    const now = Date.now();
    const expiresAtMs = now + Math.min(MAX_STANDING_GRANT_MS, input.ttlDays * 86_400_000);
    const grantId = newId('sg');

    this.db
      .insert(standingGrants)
      .values({
        id: grantId,
        spaceId,
        issuedByUserId: actorUserId,
        botId: input.botId,
        deviceId: input.deviceId ?? null,
        logicalRepoKey: input.logicalRepoKey ?? null,
        allowedTier: input.allowedTier,
        toolAllowlistJson: JSON.stringify(input.toolAllowlist),
        pathPrefixesJson: JSON.stringify(input.pathPrefixes ?? []),
        commandPrefixesJson: JSON.stringify(input.commandPrefixes ?? []),
        localAttestation: input.localAttestation ?? null,
        createdAtMs: now,
        expiresAtMs,
        revokedAtMs: null,
      })
      .run();

    return this.listStandingGrants(actorUserId, spaceId).find((g) => g.grantId === grantId)!;
  }

  listStandingGrants(actorUserId: string, spaceId: string) {
    this.identity.resolveExecutionContext(actorUserId, spaceId);
    const rows = this.db
      .select()
      .from(standingGrants)
      .where(and(eq(standingGrants.spaceId, spaceId), isNull(standingGrants.revokedAtMs)))
      .all();

    return rows.map((r) => ({
      grantId: r.id,
      spaceId: r.spaceId,
      issuedByUserId: r.issuedByUserId,
      botId: r.botId,
      deviceId: r.deviceId,
      logicalRepoKey: r.logicalRepoKey,
      allowedTier: r.allowedTier as 'read-only' | 'run',
      toolAllowlist: JSON.parse(r.toolAllowlistJson) as string[],
      pathPrefixes: JSON.parse(r.pathPrefixesJson) as string[],
      commandPrefixes: JSON.parse(r.commandPrefixesJson) as string[],
      createdAtMs: r.createdAtMs,
      expiresAtMs: r.expiresAtMs,
      revokedAtMs: r.revokedAtMs,
    }));
  }

  revokeStandingGrant(actorUserId: string, spaceId: string, grantId: string): { revoked: true } {
    this.identity.resolveExecutionContext(actorUserId, spaceId, { requireAdmin: true });
    this.db
      .update(standingGrants)
      .set({ revokedAtMs: Date.now() })
      .where(and(eq(standingGrants.id, grantId), eq(standingGrants.spaceId, spaceId)))
      .run();
    return { revoked: true };
  }
}
