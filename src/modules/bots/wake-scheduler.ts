import { and, asc, eq, lte } from 'drizzle-orm';
import type { WisleCloudConfig } from '../../config.js';
import type { SqliteDb } from '../../db/index.js';
import {
  botCronSlotClaims,
  botPlacements,
  botWakeSchedules,
  spaces,
} from '../../db/schema.js';
import { AppError } from '../../shared/errors.js';
import type { IdentityService } from '../identity/service.js';
import type { SpaceRuntimeService } from '../runtime/sandbox-driver.js';
import {
  deriveSandboxInternalToken,
  SANDBOX_INTERNAL_TOKEN_HEADER,
  SANDBOX_SPACE_ID_HEADER,
} from '../runtime/session-materializer.js';
import type { BotPlacementService } from './placement-service.js';

const SAFE_ID_RE = /^[A-Za-z0-9._-]{1,128}$/;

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

export interface BotWakeScheduleItem {
  spaceId: string;
  botId: string;
  automationId: string;
  nextRunAtMs: number;
  enabled: boolean;
  definitionVersion: number;
  updatedAtMs: number;
}

export interface SyncWakeScheduleEntry {
  automationId: string;
  nextRunAtMs: number;
  enabled?: boolean;
  definitionVersion?: number;
}

export interface WakeTickEntryResult {
  botId: string;
  automationId: string;
  slotAt: string;
  leaseEpoch: number;
  outcome: 'executed' | 'duplicate_slot' | 'skipped_not_cloud' | 'wake_failed';
  wokeSandbox?: boolean;
  upstreamStatus?: number;
  upstreamResponse?: unknown;
  error?: string;
}

export interface WakeSchedulerTickResult {
  spaceId: string;
  nowMs: number;
  scanned: number;
  executed: number;
  duplicates: number;
  skipped: number;
  failed: number;
  results: WakeTickEntryResult[];
}

export interface WakeSchedulerAllSpacesTickResult {
  nowMs: number;
  spacesScanned: number;
  executed: number;
  duplicates: number;
  skipped: number;
  failed: number;
  results: WakeSchedulerTickResult[];
  errors: Array<{ spaceId: string; error: string }>;
}

export class BotWakeScheduler {
  private readonly now: () => number;
  private readonly fetchImpl: typeof fetch;
  private activeLoopStop: (() => void) | null = null;

  constructor(
    private readonly config: Pick<WisleCloudConfig, 'jwtSecret' | 'cloudSandboxEnabled'>,
    private readonly db: SqliteDb,
    private readonly identity: IdentityService,
    private readonly runtimeService: SpaceRuntimeService,
    private readonly botPlacements: BotPlacementService,
    options: { now?: () => number; fetchImpl?: typeof fetch } = {},
  ) {
    this.now = options.now ?? Date.now;
    this.fetchImpl = options.fetchImpl ?? fetch;
  }

  private toView(row: typeof botWakeSchedules.$inferSelect): BotWakeScheduleItem {
    return {
      spaceId: row.spaceId,
      botId: row.botId,
      automationId: row.automationId,
      nextRunAtMs: row.nextRunAtMs,
      enabled: Boolean(row.enabled),
      definitionVersion: row.definitionVersion,
      updatedAtMs: row.updatedAtMs,
    };
  }

  /**
   * Rebuild the disposable due-time wake index for a Bot from Whale's authoritative definitions.
   */
  syncSchedules(
    actorUserId: string,
    spaceId: string,
    botId: string,
    entries: SyncWakeScheduleEntry[],
  ): BotWakeScheduleItem[] {
    assertSafeId(spaceId, 'spaceId');
    assertSafeId(botId, 'botId');
    this.identity.resolveExecutionContext(actorUserId, spaceId, { requireWrite: true });

    const normalized = entries.map((entry) => ({
      automationId: assertSafeId(entry.automationId, 'automationId'),
      nextRunAtMs: Math.trunc(entry.nextRunAtMs),
      enabled: entry.enabled ?? true,
      definitionVersion: Math.max(1, Math.trunc(entry.definitionVersion ?? 1)),
    }));

    return this.db.transaction(
      (tx) => {
        const now = this.now();
        tx.delete(botWakeSchedules)
          .where(and(eq(botWakeSchedules.spaceId, spaceId), eq(botWakeSchedules.botId, botId)))
          .run();

        for (const item of normalized) {
          tx.insert(botWakeSchedules)
            .values({
              spaceId,
              botId,
              automationId: item.automationId,
              nextRunAtMs: item.nextRunAtMs,
              enabled: item.enabled,
              definitionVersion: item.definitionVersion,
              updatedAtMs: now,
            })
            .onConflictDoUpdate({
              target: [
                botWakeSchedules.spaceId,
                botWakeSchedules.botId,
                botWakeSchedules.automationId,
              ],
              set: {
                nextRunAtMs: item.nextRunAtMs,
                enabled: item.enabled,
                definitionVersion: item.definitionVersion,
                updatedAtMs: now,
              },
            })
            .run();
        }

        const rows = tx
          .select()
          .from(botWakeSchedules)
          .where(and(eq(botWakeSchedules.spaceId, spaceId), eq(botWakeSchedules.botId, botId)))
          .orderBy(asc(botWakeSchedules.nextRunAtMs))
          .all();
        return rows.map((r) => this.toView(r));
      },
      { behavior: 'immediate' },
    );
  }

  listSchedules(actorUserId: string, spaceId: string, botId: string): BotWakeScheduleItem[] {
    assertSafeId(spaceId, 'spaceId');
    assertSafeId(botId, 'botId');
    this.identity.resolveExecutionContext(actorUserId, spaceId);
    const rows = this.db
      .select()
      .from(botWakeSchedules)
      .where(and(eq(botWakeSchedules.spaceId, spaceId), eq(botWakeSchedules.botId, botId)))
      .orderBy(asc(botWakeSchedules.nextRunAtMs))
      .all();
    return rows.map((r) => this.toView(r));
  }

  /**
   * Scan due wake schedules for a Space, atomically claim `(space_id, bot_id, automation_id, slot_at)`
   * so concurrent scheduler instances fire each slot at most once, wake sleeping sandboxes on demand,
   * and dispatch `POST /_wisle/bots/wake-run` with trusted internal auth.
   */
  async tickDueSchedules(input: {
    actorUserId: string;
    spaceId: string;
    nowMs?: number;
  }): Promise<WakeSchedulerTickResult> {
    const spaceId = assertSafeId(input.spaceId, 'spaceId');
    this.identity.resolveExecutionContext(input.actorUserId, spaceId, { requireWrite: true });
    const nowMs = input.nowMs ?? this.now();
    if (!this.config.cloudSandboxEnabled) {
      return {
        spaceId,
        nowMs,
        scanned: 0,
        executed: 0,
        duplicates: 0,
        skipped: 0,
        failed: 0,
        results: [],
      };
    }

    interface ClaimedDueTask {
      botId: string;
      automationId: string;
      slotAt: string;
      leaseEpoch: number;
    }

    const immediateResults: WakeTickEntryResult[] = [];
    const claimedTasks: ClaimedDueTask[] = [];
    let scanned = 0;

    // Single IMMEDIATE transaction claims due slots atomically so concurrent schedulers never double-fire.
    this.db.transaction(
      (tx) => {
        const dueRows = tx
          .select()
          .from(botWakeSchedules)
          .where(
            and(
              eq(botWakeSchedules.spaceId, spaceId),
              eq(botWakeSchedules.enabled, true),
              lte(botWakeSchedules.nextRunAtMs, nowMs),
            ),
          )
          .orderBy(asc(botWakeSchedules.nextRunAtMs))
          .all();

        scanned = dueRows.length;

        for (const row of dueRows) {
          const placement = tx
            .select()
            .from(botPlacements)
            .where(and(eq(botPlacements.spaceId, spaceId), eq(botPlacements.botId, row.botId)))
            .get();

          const slotAt = String(row.nextRunAtMs);
          if (
            !placement ||
            placement.activeHostKind !== 'cloud-sandbox' ||
            (placement.hostState !== 'active' && placement.hostState !== 'taken_over')
          ) {
            immediateResults.push({
              botId: row.botId,
              automationId: row.automationId,
              slotAt,
              leaseEpoch: placement?.leaseEpoch ?? 1,
              outcome: 'skipped_not_cloud',
            });
            continue;
          }

          const claimRes = tx
            .insert(botCronSlotClaims)
            .values({
              spaceId,
              botId: row.botId,
              automationId: row.automationId,
              slotAt,
              leaseEpoch: placement.leaseEpoch,
              hostId: placement.activeHostId ?? spaceId,
              claimedAtMs: nowMs,
            })
            .onConflictDoNothing()
            .run();

          // Disable this due slot row so it is not re-scanned until Whale pushes the next scheduled slot.
          tx.update(botWakeSchedules)
            .set({ enabled: false, updatedAtMs: nowMs })
            .where(
              and(
                eq(botWakeSchedules.spaceId, spaceId),
                eq(botWakeSchedules.botId, row.botId),
                eq(botWakeSchedules.automationId, row.automationId),
                eq(botWakeSchedules.nextRunAtMs, row.nextRunAtMs),
              ),
            )
            .run();

          if (claimRes.changes === 0) {
            immediateResults.push({
              botId: row.botId,
              automationId: row.automationId,
              slotAt,
              leaseEpoch: placement.leaseEpoch,
              outcome: 'duplicate_slot',
            });
            continue;
          }

          claimedTasks.push({
            botId: row.botId,
            automationId: row.automationId,
            slotAt,
            leaseEpoch: placement.leaseEpoch,
          });
        }
      },
      { behavior: 'immediate' },
    );

    if (claimedTasks.length > 0) {
      let upstreamBaseUrl: string | undefined;
      let wokeSandbox = false;
      let wakeError: string | undefined;

      try {
        const currentStatus = this.runtimeService.getRuntimeStatus(input.actorUserId, spaceId);
        if (currentStatus.state === 'running' && currentStatus.upstreamBaseUrl) {
          upstreamBaseUrl = currentStatus.upstreamBaseUrl;
        } else if (currentStatus.state === 'sleeping') {
          const woken = await this.runtimeService.wakeRuntime(input.actorUserId, spaceId);
          upstreamBaseUrl = woken.upstreamBaseUrl;
          wokeSandbox = woken.state === 'running' && Boolean(upstreamBaseUrl);
        } else {
          const ensured = await this.runtimeService.ensureUpstreamForSpace(
            input.actorUserId,
            spaceId,
            { requireWrite: true },
          );
          upstreamBaseUrl = ensured.upstreamBaseUrl;
          wokeSandbox = ensured.state === 'running' && Boolean(upstreamBaseUrl);
        }
      } catch (err) {
        wakeError = err instanceof Error ? err.message : String(err);
      }

      const internalToken = deriveSandboxInternalToken(this.config, spaceId);

      for (const task of claimedTasks) {
        // Double-check placement did not move off cloud during wake.
        const latestPlacement = this.botPlacements.getAuthoritativePlacementInternal(
          spaceId,
          task.botId,
        );
        if (
          !latestPlacement ||
          latestPlacement.activeHostKind !== 'cloud-sandbox' ||
          latestPlacement.leaseEpoch !== task.leaseEpoch
        ) {
          immediateResults.push({
            ...task,
            outcome: 'skipped_not_cloud',
            wokeSandbox,
          });
          continue;
        }

        if (!upstreamBaseUrl) {
          immediateResults.push({
            ...task,
            outcome: 'wake_failed',
            wokeSandbox,
            error: wakeError ?? `Space ${spaceId} sandbox unavailable after wake attempt`,
          });
          continue;
        }

        try {
          const endpoint = `${upstreamBaseUrl.replace(/\/+$/, '')}/_wisle/bots/wake-run`;
          const res = await this.fetchImpl(endpoint, {
            method: 'POST',
            headers: {
              'content-type': 'application/json; charset=utf-8',
              [SANDBOX_INTERNAL_TOKEN_HEADER]: internalToken,
              [SANDBOX_SPACE_ID_HEADER]: spaceId,
            },
            body: JSON.stringify({
              botId: task.botId,
              automationId: task.automationId,
              slotAt: task.slotAt,
              leaseEpoch: task.leaseEpoch,
              triggerKind: 'cron',
            }),
          });
          let parsedBody: unknown = null;
          try {
            const text = await res.text();
            parsedBody = text ? JSON.parse(text) : null;
          } catch {
            parsedBody = null;
          }
          if (!res.ok) {
            immediateResults.push({
              ...task,
              outcome: 'wake_failed',
              wokeSandbox,
              upstreamStatus: res.status,
              upstreamResponse: parsedBody,
              error: `Upstream /_wisle/bots/wake-run returned HTTP ${res.status}`,
            });
          } else {
            this.runtimeService.touchRuntime(spaceId);
            const duplicateFromSandbox = Boolean(
              parsedBody &&
                typeof parsedBody === 'object' &&
                (parsedBody as Record<string, unknown>).duplicate === true,
            );
            immediateResults.push({
              ...task,
              outcome: duplicateFromSandbox ? 'duplicate_slot' : 'executed',
              wokeSandbox,
              upstreamStatus: res.status,
              upstreamResponse: parsedBody,
            });
          }
        } catch (err) {
          immediateResults.push({
            ...task,
            outcome: 'wake_failed',
            wokeSandbox,
            error: err instanceof Error ? err.message : String(err),
          });
        }
      }
    }

    let executed = 0;
    let duplicates = 0;
    let skipped = 0;
    let failed = 0;
    for (const r of immediateResults) {
      if (r.outcome === 'executed') executed += 1;
      else if (r.outcome === 'duplicate_slot') duplicates += 1;
      else if (r.outcome === 'skipped_not_cloud') skipped += 1;
      else failed += 1;
    }

    return {
      spaceId,
      nowMs,
      scanned,
      executed,
      duplicates,
      skipped,
      failed,
      results: immediateResults,
    };
  }

  /**
   * Tick due schedules for a single Space using the Space owner as the control-plane actor.
   */
  async tick(spaceId: string, nowMs?: number): Promise<WakeSchedulerTickResult> {
    const cleanSpaceId = assertSafeId(spaceId, 'spaceId');
    const spaceRow = this.db
      .select({ ownerUserId: spaces.ownerUserId })
      .from(spaces)
      .where(eq(spaces.id, cleanSpaceId))
      .get();
    if (!spaceRow) {
      throw new AppError({
        code: 'SPACE_NOT_FOUND',
        status: 404,
        message: `Space ${cleanSpaceId} not found`,
      });
    }
    return this.tickDueSchedules({
      actorUserId: spaceRow.ownerUserId,
      spaceId: cleanSpaceId,
      nowMs,
    });
  }

  /**
   * Scan all distinct Spaces that currently have enabled due wake schedules and tick each safely.
   * Per-space failures are isolated so one failing Space never blocks others.
   */
  async tickAllDueSpaces(nowMs?: number): Promise<WakeSchedulerAllSpacesTickResult> {
    const effectiveNowMs = nowMs ?? this.now();
    if (!this.config.cloudSandboxEnabled) {
      return {
        nowMs: effectiveNowMs,
        spacesScanned: 0,
        executed: 0,
        duplicates: 0,
        skipped: 0,
        failed: 0,
        results: [],
        errors: [],
      };
    }

    const dueSpaces = this.db
      .selectDistinct({
        spaceId: botWakeSchedules.spaceId,
      })
      .from(botWakeSchedules)
      .where(
        and(
          eq(botWakeSchedules.enabled, true),
          lte(botWakeSchedules.nextRunAtMs, effectiveNowMs),
        ),
      )
      .all();

    const results: WakeSchedulerTickResult[] = [];
    const errors: Array<{ spaceId: string; error: string }> = [];
    let executed = 0;
    let duplicates = 0;
    let skipped = 0;
    let failed = 0;

    for (const { spaceId } of dueSpaces) {
      try {
        const res = await this.tick(spaceId, effectiveNowMs);
        results.push(res);
        executed += res.executed;
        duplicates += res.duplicates;
        skipped += res.skipped;
        failed += res.failed;
      } catch (err) {
        failed += 1;
        errors.push({
          spaceId,
          error: err instanceof Error ? err.message : String(err),
        });
      }
    }

    return {
      nowMs: effectiveNowMs,
      spacesScanned: dueSpaces.length,
      executed,
      duplicates,
      skipped,
      failed,
      results,
      errors,
    };
  }

  /**
   * Start a background interval loop that periodically calls `tickAllDueSpaces()`.
   * Returns a no-op stop function if `intervalMs <= 0`, uses `.unref()`, and guards against overlapping ticks.
   */
  startBackgroundLoop(intervalMs: number): () => void {
    if (!Number.isFinite(intervalMs) || intervalMs <= 0) {
      return () => {};
    }

    this.activeLoopStop?.();

    const safeIntervalMs = Math.max(10, Math.trunc(intervalMs));
    let inFlight = false;
    let stopped = false;

    const timer = setInterval(() => {
      if (stopped || inFlight) return;
      inFlight = true;
      void this.tickAllDueSpaces()
        .catch(() => {
          // Per-space failures are isolated inside tickAllDueSpaces; guard against shutdown/DB errors.
        })
        .finally(() => {
          inFlight = false;
        });
    }, safeIntervalMs);
    timer.unref();

    const stop = () => {
      if (stopped) return;
      stopped = true;
      clearInterval(timer);
      if (this.activeLoopStop === stop) {
        this.activeLoopStop = null;
      }
    };

    this.activeLoopStop = stop;
    return stop;
  }

  stopBackgroundLoop(): void {
    this.activeLoopStop?.();
  }
}
