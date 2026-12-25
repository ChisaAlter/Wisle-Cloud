import { and, eq, gt, isNull, lte } from 'drizzle-orm';
import type { SqliteDb } from '../../db/index.js';
import { confirmationRequests, devices, standingGrants } from '../../db/schema.js';
import { AppError } from '../../shared/errors.js';
import type { BotPlacementService } from '../bots/placement-service.js';
import { IdentityService, newId } from '../identity/service.js';
import {
  matchesStandingGrantCommandPrefixes,
  matchesStandingGrantPathPrefixes,
  validateLocalAttestation,
  validateStandingGrantPolicy,
} from './standing-grant-policy.js';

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
  actionDigest: string | null;
  leaseEpoch: number | null;
  consumedAtMs: number | null;
  consumedByHost: string | null;
  createdAtMs: number;
  expiresAtMs: number;
}

export interface ConsumeConfirmationInput {
  actionDigest: string;
  leaseEpoch: number;
  hostId?: string;
}

export interface VerifyStandingGrantInput {
  botId?: string;
  deviceId?: string | null;
  logicalRepoKey?: string | null;
  toolName: string;
  requiredTier?: 'read-only' | 'run' | 'computer-use';
  path?: string;
  command?: string;
  requireDeviceBinding?: boolean;
}

export interface StandingGrantRevokedEvent {
  spaceId: string;
  grantId: string;
  deviceId: string | null;
  revokedAtMs: number;
}

export class ConfirmationService {
  private onResolvedHook?: (item: CloudConfirmationView) => void;
  private onAskedHook?: (item: CloudConfirmationView) => void;
  private onStandingGrantRevokedHook?: (event: StandingGrantRevokedEvent) => void;
  private readonly now: () => number;
  private botPlacements?: BotPlacementService;

  constructor(
    private readonly db: SqliteDb,
    private readonly identity: IdentityService,
    options: { now?: () => number; botPlacements?: BotPlacementService } = {},
  ) {
    this.now = options.now ?? Date.now;
    this.botPlacements = options.botPlacements;
  }

  setBotPlacements(botPlacements: BotPlacementService): void {
    this.botPlacements = botPlacements;
  }

  setHooks(hooks: {
    onAsked?: (item: CloudConfirmationView) => void;
    onResolved?: (item: CloudConfirmationView) => void;
    onStandingGrantRevoked?: (event: StandingGrantRevokedEvent) => void;
  }): void {
    this.onAskedHook = hooks.onAsked;
    this.onResolvedHook = hooks.onResolved;
    this.onStandingGrantRevokedHook = hooks.onStandingGrantRevoked;
  }

  private expirePendingRequests(
    spaceId: string,
    opts: { approvalId?: string; now?: number } = {},
  ): number {
    const now = opts.now ?? this.now();
    const conditions = [
      eq(confirmationRequests.spaceId, spaceId),
      eq(confirmationRequests.status, 'pending'),
      lte(confirmationRequests.expiresAtMs, now),
    ];
    if (opts.approvalId) {
      conditions.push(eq(confirmationRequests.id, opts.approvalId));
    }

    const expiredRows = this.db
      .update(confirmationRequests)
      .set({
        status: 'unavailable',
        decidedAtMs: now,
        decidedVia: 'expired',
      })
      .where(and(...conditions))
      .returning()
      .all();

    for (const row of expiredRows) {
      this.onResolvedHook?.(this.toView(row));
    }
    return expiredRows.length;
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
      actionDigest: row.actionDigest ?? null,
      leaseEpoch: row.leaseEpoch ?? null,
      consumedAtMs: row.consumedAtMs ?? null,
      consumedByHost: row.consumedByHost ?? null,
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
      actionDigest?: string | null;
      leaseEpoch?: number | null;
      ttlSec?: number;
    },
  ): CloudConfirmationView {
    const execCtx = this.identity.resolveExecutionContext(actorUserId, spaceId, {
      requireWrite: true,
    });
    const now = this.now();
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
      actionDigest: input.actionDigest ? input.actionDigest.trim().toLowerCase() : null,
      leaseEpoch: input.leaseEpoch ?? null,
      consumedAtMs: null,
      consumedByHost: null,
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
    const now = this.now();
    this.expirePendingRequests(spaceId, { now });
    const rows = this.db
      .select()
      .from(confirmationRequests)
      .where(
        and(
          eq(confirmationRequests.spaceId, spaceId),
          eq(confirmationRequests.status, 'pending'),
          gt(confirmationRequests.expiresAtMs, now),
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
    const execCtx = this.identity.resolveExecutionContext(actorUserId, spaceId, {
      requireWrite: true,
    });

    const now = this.now();
    this.expirePendingRequests(spaceId, { approvalId, now });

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

    const canRespond =
      actorUserId === existing.actorUserId ||
      execCtx.role === 'owner' ||
      execCtx.role === 'admin';
    if (!canRespond) {
      throw new AppError({
        code: 'RBAC_SPACE_ACCESS_DENIED',
        status: 403,
        message: 'Only the request initiator, space admin, or space owner can respond to this confirmation',
      });
    }

    if (existing.kind === 'tool_approval' && input.decision === 'snooze') {
      throw new AppError({
        code: 'VALIDATION_ERROR',
        status: 400,
        message: 'Tool approval requests cannot be snoozed',
      });
    }

    if (existing.status === 'unavailable' || existing.status === 'cancelled') {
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
    const updated = this.db
      .update(confirmationRequests)
      .set({
        status: nextStatus,
        decidedByUserId: actorUserId,
        decidedVia: input.via ?? 'rest',
        decidedAtMs: now,
      })
      .where(
        and(
          eq(confirmationRequests.id, approvalId),
          eq(confirmationRequests.status, 'pending'),
          gt(confirmationRequests.expiresAtMs, now),
        ),
      )
      .run();

    const current = this.db
      .select()
      .from(confirmationRequests)
      .where(eq(confirmationRequests.id, approvalId))
      .get()!;
    const view = this.toView(current);

    if (updated.changes !== 1) {
      if (view.status === 'unavailable' || view.status === 'cancelled') {
        return { status: 'not-pending' };
      }
      return { status: 'already-resolved', outcome: view.status, item: view };
    }

    this.onResolvedHook?.(view);
    return { status: 'accepted', outcome: nextStatus, item: view };
  }

  /**
   * Atomically consume a previously approved (`allowed-once`) confirmation at the actual
   * tool execution boundary. Rejects already-consumed, expired, mismatched actionDigest,
   * or stale leaseEpoch requests inside an IMMEDIATE transaction.
   */
  consumeConfirmation(
    actorUserId: string,
    spaceId: string,
    requestId: string,
    input: ConsumeConfirmationInput,
  ): { consumed: true; item: CloudConfirmationView } {
    this.identity.resolveExecutionContext(actorUserId, spaceId, { requireWrite: true });
    const providedDigest = input.actionDigest.trim().toLowerCase();

    return this.db.transaction(
      (tx) => {
        const now = this.now();
        const existing = tx
          .select()
          .from(confirmationRequests)
          .where(
            and(
              eq(confirmationRequests.id, requestId),
              eq(confirmationRequests.spaceId, spaceId),
            ),
          )
          .get();
        if (!existing) {
          throw new AppError({
            code: 'VALIDATION_ERROR',
            status: 404,
            message: `Confirmation request ${requestId} not found in space ${spaceId}`,
          });
        }
        if (existing.consumedAtMs !== null) {
          throw new AppError({
            code: 'APPROVAL_ALREADY_CONSUMED',
            status: 409,
            message: `Confirmation request ${requestId} has already been consumed`,
          });
        }
        if (existing.expiresAtMs <= now) {
          throw new AppError({
            code: 'APPROVAL_EXPIRED',
            status: 409,
            message: `Confirmation request ${requestId} has expired`,
          });
        }
        if (existing.status !== 'allowed-once') {
          throw new AppError({
            code: 'CONFLICT',
            status: 409,
            message: `Confirmation request ${requestId} is in state '${existing.status}', expected 'allowed-once'`,
          });
        }
        if (
          !existing.actionDigest ||
          existing.actionDigest.trim().toLowerCase() !== providedDigest
        ) {
          throw new AppError({
            code: 'APPROVAL_ACTION_DIGEST_MISMATCH',
            status: 409,
            message: `Confirmation request ${requestId} actionDigest mismatch`,
          });
        }
        if (existing.leaseEpoch !== null && existing.leaseEpoch !== input.leaseEpoch) {
          throw new AppError({
            code: 'STALE_LEASE_EPOCH',
            status: 409,
            message: `Confirmation request ${requestId} was issued for leaseEpoch=${existing.leaseEpoch}, got ${input.leaseEpoch}`,
          });
        }
        if (existing.botId && this.botPlacements) {
          const placement = this.botPlacements.getAuthoritativePlacementInternal(
            spaceId,
            existing.botId,
          );
          if (placement && placement.leaseEpoch !== input.leaseEpoch) {
            throw new AppError({
              code: 'STALE_LEASE_EPOCH',
              status: 409,
              message: `Confirmation request ${requestId} rejected: bot ${existing.botId} is now at leaseEpoch=${placement.leaseEpoch}, got ${input.leaseEpoch}`,
            });
          }
        }

        const updated = tx
          .update(confirmationRequests)
          .set({
            consumedAtMs: now,
            consumedByHost: input.hostId?.trim() || 'cloud',
          })
          .where(
            and(
              eq(confirmationRequests.id, requestId),
              eq(confirmationRequests.spaceId, spaceId),
              eq(confirmationRequests.status, 'allowed-once'),
              isNull(confirmationRequests.consumedAtMs),
            ),
          )
          .run();

        if (updated.changes !== 1) {
          throw new AppError({
            code: 'APPROVAL_ALREADY_CONSUMED',
            status: 409,
            message: `Confirmation request ${requestId} was concurrently consumed`,
          });
        }

        const current = tx
          .select()
          .from(confirmationRequests)
          .where(eq(confirmationRequests.id, requestId))
          .get()!;
        return { consumed: true as const, item: this.toView(current) };
      },
      { behavior: 'immediate' },
    );
  }

  /**
   * Real-time pre-execution verification of a standing grant:
   * enforces non-revocation (`403 STANDING_GRANT_REVOKED`), non-expiration (`409 APPROVAL_EXPIRED`),
   * and target/tier/tool/path/command allowlist matching.
   */
  verifyStandingGrant(
    actorUserId: string,
    spaceId: string,
    grantId: string,
    input: VerifyStandingGrantInput,
  ): {
    allowed: true;
    grantId: string;
    botId: string;
    allowedTier: 'read-only' | 'run';
    expiresAtMs: number;
  } {
    this.identity.resolveExecutionContext(actorUserId, spaceId);
    const now = this.now();
    const row = this.db
      .select()
      .from(standingGrants)
      .where(and(eq(standingGrants.id, grantId), eq(standingGrants.spaceId, spaceId)))
      .get();

    if (!row) {
      throw new AppError({
        code: 'VALIDATION_ERROR',
        status: 404,
        message: `Standing grant ${grantId} not found in space ${spaceId}`,
      });
    }
    if (row.revokedAtMs !== null) {
      throw new AppError({
        code: 'STANDING_GRANT_REVOKED',
        status: 403,
        message: `Standing grant ${grantId} has been revoked`,
      });
    }
    if (row.expiresAtMs <= now) {
      throw new AppError({
        code: 'APPROVAL_EXPIRED',
        status: 409,
        message: `Standing grant ${grantId} has expired`,
      });
    }

    if (input.botId && row.botId !== input.botId) {
      throw new AppError({
        code: 'AUTH_FORBIDDEN',
        status: 403,
        message: `Standing grant ${grantId} is scoped to bot ${row.botId}, not ${input.botId}`,
      });
    }
    if (input.requireDeviceBinding && !row.deviceId) {
      throw new AppError({
        code: 'AUTH_FORBIDDEN',
        status: 403,
        message: `Standing grant ${grantId} is not bound to a device`,
      });
    }
    if (row.deviceId && input.deviceId !== row.deviceId) {
      throw new AppError({
        code: 'AUTH_FORBIDDEN',
        status: 403,
        message: `Standing grant ${grantId} is scoped to device ${row.deviceId}`,
      });
    }
    if (row.logicalRepoKey && input.logicalRepoKey !== row.logicalRepoKey) {
      throw new AppError({
        code: 'AUTH_FORBIDDEN',
        status: 403,
        message: `Standing grant ${grantId} is scoped to repo ${row.logicalRepoKey}`,
      });
    }
    if (input.requiredTier === 'computer-use') {
      throw new AppError({
        code: 'DEVICE_TRUST_DENIED',
        status: 403,
        message: 'Standing grants never permit computer-use tier',
      });
    }
    if (input.requiredTier === 'run' && row.allowedTier !== 'run') {
      throw new AppError({
        code: 'AUTH_FORBIDDEN',
        status: 403,
        message: `Standing grant ${grantId} only permits '${row.allowedTier}', not 'run'`,
      });
    }

    const toolAllowlist = JSON.parse(row.toolAllowlistJson) as string[];
    if (!toolAllowlist.includes(input.toolName)) {
      throw new AppError({
        code: 'AUTH_FORBIDDEN',
        status: 403,
        message: `Tool '${input.toolName}' is not in standing grant ${grantId} allowlist`,
      });
    }

    const pathPrefixes = JSON.parse(row.pathPrefixesJson) as string[];
    if (pathPrefixes.length > 0 && !matchesStandingGrantPathPrefixes(pathPrefixes, input.path)) {
      throw new AppError({
        code: 'AUTH_FORBIDDEN',
        status: 403,
        message: `Path '${input.path ?? ''}' is outside standing grant ${grantId} pathPrefixes`,
      });
    }

    const commandPrefixes = JSON.parse(row.commandPrefixesJson) as string[];
    if (
      commandPrefixes.length > 0 &&
      !matchesStandingGrantCommandPrefixes(commandPrefixes, input.command)
    ) {
      throw new AppError({
        code: 'AUTH_FORBIDDEN',
        status: 403,
        message: `Command is outside standing grant ${grantId} commandPrefixes`,
      });
    }

    return {
      allowed: true,
      grantId: row.id,
      botId: row.botId,
      allowedTier: row.allowedTier as 'read-only' | 'run',
      expiresAtMs: row.expiresAtMs,
    };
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

    validateStandingGrantPolicy({
      deviceId: input.deviceId,
      logicalRepoKey: input.logicalRepoKey,
      allowedTier: input.allowedTier,
      toolAllowlist: input.toolAllowlist,
      pathPrefixes: input.pathPrefixes,
      commandPrefixes: input.commandPrefixes,
    });

    const now = this.now();

    if (input.deviceId) {
      const device = this.db
        .select()
        .from(devices)
        .where(and(eq(devices.id, input.deviceId), eq(devices.spaceId, spaceId)))
        .get();
      if (!device) {
        throw new AppError({
          code: 'DEVICE_NOT_FOUND',
          status: 404,
          message: `Device ${input.deviceId} not found in space ${spaceId}`,
        });
      }
      if (device.revokedAtMs !== null || !device.sealIntact || device.ownerUserId !== actorUserId) {
        throw new AppError({
          code: 'DEVICE_TRUST_DENIED',
          status: 403,
          message: 'Standing grant cannot be issued for this device',
        });
      }
      if (input.allowedTier === 'run') {
        validateLocalAttestation(input.localAttestation, now);
      }
    }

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

  revokeStandingGrant(
    actorUserId: string,
    spaceId: string,
    grantId: string,
  ): { revoked: true } | { revoked: false; alreadyRevoked: true } {
    this.identity.resolveExecutionContext(actorUserId, spaceId, { requireAdmin: true });
    const now = this.now();
    const updated = this.db
      .update(standingGrants)
      .set({ revokedAtMs: now })
      .where(
        and(
          eq(standingGrants.id, grantId),
          eq(standingGrants.spaceId, spaceId),
          isNull(standingGrants.revokedAtMs),
        ),
      )
      .returning()
      .all();

    if (updated.length === 1) {
      const revokedRow = updated[0]!;
      try {
        this.onStandingGrantRevokedHook?.({
          spaceId,
          grantId,
          deviceId: revokedRow.deviceId ?? null,
          revokedAtMs: now,
        });
      } catch {
        // Notification failure does not affect revocation result
      }
      return { revoked: true };
    }

    const existing = this.db
      .select({ id: standingGrants.id })
      .from(standingGrants)
      .where(and(eq(standingGrants.id, grantId), eq(standingGrants.spaceId, spaceId)))
      .get();
    if (!existing) {
      throw new AppError({
        code: 'VALIDATION_ERROR',
        status: 404,
        message: `Standing grant ${grantId} not found in space ${spaceId}`,
      });
    }
    return { revoked: false, alreadyRevoked: true };
  }
}
