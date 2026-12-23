import { createHash } from 'node:crypto';
import { and, eq } from 'drizzle-orm';
import type { SqliteDb } from '../../db/index.js';
import { workspaceLocationCasOps, workspaceLocations } from '../../db/schema.js';
import { AppError } from '../../shared/errors.js';
import type { IdentityService } from '../identity/service.js';

const MAX_WORKSPACE_KEY_LENGTH = 512;
const MAX_HOST_ID_LENGTH = 160;
const MAX_IDEMPOTENCY_KEY_LENGTH = 256;

export interface WorkspaceLocationView {
  spaceId: string;
  workspaceKey: string;
  hostId: string;
  generation: number;
  authEpoch: number;
  updatedAtMs: number;
  metadata?: Record<string, unknown>;
}

export interface WorkspaceLocationCasInput {
  actorUserId: string;
  spaceId: string;
  workspaceRef?: unknown;
  workspaceKey?: string;
  targetWorkspaceRef?: unknown;
  moveId?: string;
  requestId?: string;
  sourceMachineRef?: string;
  targetMachineRef?: string;
  expectedHostId?: string | null;
  targetHostId: string;
  expectedGeneration?: number;
  nextGeneration?: number;
  authEpoch?: number;
  tokenAuthEpoch?: number;
  manifestSha256?: string;
  idempotencyKey?: string;
}

export interface WorkspaceLocationCasCommittedData {
  committed: true;
  spaceId: string;
  workspaceKey: string;
  hostId: string;
  previousHostId: string | null;
  generation: number;
  previousGeneration: number;
  authEpoch: number;
  updatedAtMs: number;
  idempotentReplay: boolean;
}

export type WorkspaceLocationCasOutcome =
  | {
      ok: true;
      statusCode: 200;
      idempotentReplay: boolean;
      data: WorkspaceLocationCasCommittedData;
    }
  | {
      ok: false;
      statusCode: 409;
      idempotentReplay: boolean;
      code: 'LOCATION_CAS_CONFLICT';
      message: string;
      currentLocation: WorkspaceLocationView | null;
    };

function canonicalizeValue(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map((item) => canonicalizeValue(item));
  }
  if (value && typeof value === 'object') {
    const entries = Object.entries(value as Record<string, unknown>)
      .filter(([, v]) => v !== undefined)
      .sort(([a], [b]) => a.localeCompare(b));
    const out: Record<string, unknown> = {};
    for (const [k, v] of entries) {
      out[k] = canonicalizeValue(v);
    }
    return out;
  }
  return value;
}

function canonicalJson(value: unknown): string {
  return JSON.stringify(canonicalizeValue(value));
}

function sha256Hex(raw: string): string {
  return createHash('sha256').update(raw, 'utf8').digest('hex');
}

export function normalizeWorkspaceLocationKey(workspaceRef?: unknown, workspaceKey?: string): string {
  if (typeof workspaceKey === 'string' && workspaceKey.trim()) {
    const trimmed = workspaceKey.trim();
    if (trimmed.length > MAX_WORKSPACE_KEY_LENGTH) {
      throw new AppError({
        code: 'VALIDATION_ERROR',
        status: 400,
        message: `workspaceKey exceeds max length ${MAX_WORKSPACE_KEY_LENGTH}`,
      });
    }
    return trimmed;
  }

  if (typeof workspaceRef === 'string') {
    const trimmed = workspaceRef.trim();
    if (!trimmed) {
      throw new AppError({
        code: 'VALIDATION_ERROR',
        status: 400,
        message: 'workspaceRef is required',
      });
    }
    return trimmed.length <= MAX_WORKSPACE_KEY_LENGTH
      ? trimmed
      : `wsref_sha256_${sha256Hex(trimmed)}`;
  }

  if (workspaceRef && typeof workspaceRef === 'object' && !Array.isArray(workspaceRef)) {
    const serialized = canonicalJson(workspaceRef);
    if (!serialized || serialized === '{}') {
      throw new AppError({
        code: 'VALIDATION_ERROR',
        status: 400,
        message: 'workspaceRef must be a non-empty string or object',
      });
    }
    return serialized.length <= MAX_WORKSPACE_KEY_LENGTH
      ? serialized
      : `wsref_sha256_${sha256Hex(serialized)}`;
  }

  throw new AppError({
    code: 'VALIDATION_ERROR',
    status: 400,
    message: 'workspaceRef or workspaceKey is required',
  });
}

function normalizeHostId(raw: string | null | undefined, label: string, required: boolean): string | null {
  if (raw === undefined || raw === null) {
    if (required) {
      throw new AppError({
        code: 'VALIDATION_ERROR',
        status: 400,
        message: `${label} is required`,
      });
    }
    return null;
  }
  const trimmed = raw.trim();
  if (!trimmed) {
    if (required) {
      throw new AppError({
        code: 'VALIDATION_ERROR',
        status: 400,
        message: `${label} must be a non-empty string`,
      });
    }
    return null;
  }
  if (trimmed.length > MAX_HOST_ID_LENGTH) {
    throw new AppError({
      code: 'VALIDATION_ERROR',
      status: 400,
      message: `${label} exceeds max length ${MAX_HOST_ID_LENGTH}`,
    });
  }
  return trimmed;
}

export class WorkspaceLocationService {
  private readonly now: () => number;

  constructor(
    private readonly db: SqliteDb,
    private readonly identity: IdentityService,
    options: { now?: () => number } = {},
  ) {
    this.now = options.now ?? Date.now;
  }

  private toLocationView(row: typeof workspaceLocations.$inferSelect): WorkspaceLocationView {
    let metadata: Record<string, unknown> | undefined;
    try {
      const parsed = JSON.parse(row.metadataJson) as unknown;
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        metadata = parsed as Record<string, unknown>;
      }
    } catch {
      metadata = undefined;
    }
    return {
      spaceId: row.spaceId,
      workspaceKey: row.workspaceKey,
      hostId: row.hostId,
      generation: row.generation,
      authEpoch: row.authEpoch,
      updatedAtMs: row.updatedAtMs,
      ...(metadata && Object.keys(metadata).length > 0 ? { metadata } : {}),
    };
  }

  getLocation(
    actorUserId: string,
    spaceId: string,
    workspaceRef: unknown,
    workspaceKey?: string,
  ): WorkspaceLocationView | null {
    this.identity.resolveExecutionContext(actorUserId, spaceId);
    const key = normalizeWorkspaceLocationKey(workspaceRef, workspaceKey);
    const row = this.db
      .select()
      .from(workspaceLocations)
      .where(
        and(
          eq(workspaceLocations.spaceId, spaceId),
          eq(workspaceLocations.workspaceKey, key),
        ),
      )
      .get();
    return row ? this.toLocationView(row) : null;
  }

  /**
   * Atomically execute a multi-host workspace location CAS transition backed by
   * `workspace_locations` and `workspace_location_cas_ops`.
   */
  commitLocationCas(input: WorkspaceLocationCasInput): WorkspaceLocationCasOutcome {
    const spaceId = input.spaceId.trim();
    if (!spaceId) {
      throw new AppError({
        code: 'VALIDATION_ERROR',
        status: 400,
        message: 'spaceId is required',
      });
    }

    const execCtx = this.identity.resolveExecutionContext(input.actorUserId, spaceId, {
      requireWrite: true,
    });

    const userRow = this.identity.getUserById(input.actorUserId);
    if (!userRow) {
      throw new AppError({
        code: 'UNAUTHORIZED',
        status: 401,
        message: 'Authenticated user not found',
      });
    }

    const currentUserAuthEpoch = userRow.authEpoch ?? 1;
    if (input.tokenAuthEpoch === undefined) {
      if (currentUserAuthEpoch > 1) {
        throw new AppError({
          code: 'AUTH_EPOCH_STALE',
          status: 401,
          message: `Access token authEpoch is missing; current authEpoch is ${currentUserAuthEpoch}`,
          details: {
            currentAuthEpoch: currentUserAuthEpoch,
            providedAuthEpoch: null,
          },
        });
      }
    } else if (
      typeof input.tokenAuthEpoch !== 'number' ||
      !Number.isInteger(input.tokenAuthEpoch) ||
      input.tokenAuthEpoch !== currentUserAuthEpoch
    ) {
      throw new AppError({
        code: 'AUTH_EPOCH_STALE',
        status: 401,
        message: `Access token authEpoch (${input.tokenAuthEpoch}) is stale; current authEpoch is ${currentUserAuthEpoch}`,
        details: {
          currentAuthEpoch: currentUserAuthEpoch,
          providedAuthEpoch: input.tokenAuthEpoch,
        },
      });
    }
    if (
      input.authEpoch !== undefined &&
      input.authEpoch > 0 &&
      input.authEpoch !== currentUserAuthEpoch
    ) {
      throw new AppError({
        code: 'AUTH_EPOCH_STALE',
        status: 401,
        message: `Requested authEpoch (${input.authEpoch}) is stale; current authEpoch is ${currentUserAuthEpoch}`,
        details: {
          currentAuthEpoch: currentUserAuthEpoch,
          providedAuthEpoch: input.authEpoch,
        },
      });
    }

    const workspaceKey = normalizeWorkspaceLocationKey(input.workspaceRef, input.workspaceKey);
    const targetHostId = normalizeHostId(input.targetHostId, 'targetHostId', true)!;
    const expectedHostId = normalizeHostId(input.expectedHostId, 'expectedHostId', false);

    if (
      input.expectedGeneration !== undefined &&
      (!Number.isInteger(input.expectedGeneration) || input.expectedGeneration < 0)
    ) {
      throw new AppError({
        code: 'VALIDATION_ERROR',
        status: 400,
        message: 'expectedGeneration must be a non-negative integer',
      });
    }
    if (
      input.nextGeneration !== undefined &&
      (!Number.isInteger(input.nextGeneration) || input.nextGeneration < 1)
    ) {
      throw new AppError({
        code: 'VALIDATION_ERROR',
        status: 400,
        message: 'nextGeneration must be a positive integer',
      });
    }

    const rawIdempotencyKey = input.idempotencyKey?.trim() || undefined;
    if (rawIdempotencyKey && rawIdempotencyKey.length > MAX_IDEMPOTENCY_KEY_LENGTH) {
      throw new AppError({
        code: 'VALIDATION_ERROR',
        status: 400,
        message: `Idempotency-Key exceeds max length ${MAX_IDEMPOTENCY_KEY_LENGTH}`,
      });
    }
    const scopedIdempotencyKey = rawIdempotencyKey
      ? `${spaceId}:${input.actorUserId}:${rawIdempotencyKey}`
      : undefined;

    const requestHash = sha256Hex(
      canonicalJson({
        spaceId,
        workspaceKey,
        expectedHostId,
        targetHostId,
        expectedGeneration: input.expectedGeneration ?? null,
        nextGeneration: input.nextGeneration ?? null,
        authEpoch: input.authEpoch ?? null,
        targetWorkspaceRef: input.targetWorkspaceRef ?? null,
        sourceMachineRef: input.sourceMachineRef ?? null,
        targetMachineRef: input.targetMachineRef ?? null,
        manifestSha256: input.manifestSha256 ?? null,
      }),
    );

    return this.db.transaction(
      (tx): WorkspaceLocationCasOutcome => {
        if (scopedIdempotencyKey) {
          const existingOp = tx
            .select()
            .from(workspaceLocationCasOps)
            .where(eq(workspaceLocationCasOps.idempotencyKey, scopedIdempotencyKey))
            .get();

          if (existingOp) {
            if (existingOp.requestHash !== requestHash) {
              throw new AppError({
                code: 'IDEMPOTENCY_DIGEST_MISMATCH',
                status: 409,
                message:
                  'Idempotency-Key was already used with a different workspace location CAS payload',
              });
            }
            const saved = JSON.parse(existingOp.responseJson) as Record<string, unknown>;
            if (existingOp.statusCode === 200) {
              const savedData = saved as unknown as WorkspaceLocationCasCommittedData;
              return {
                ok: true,
                statusCode: 200,
                idempotentReplay: true,
                data: {
                  ...savedData,
                  idempotentReplay: true,
                },
              };
            }
            return {
              ok: false,
              statusCode: 409,
              idempotentReplay: true,
              code: 'LOCATION_CAS_CONFLICT',
              message:
                typeof saved.message === 'string'
                  ? saved.message
                  : 'Workspace location CAS conflict',
              currentLocation:
                (saved.currentLocation as WorkspaceLocationView | null | undefined) ?? null,
            };
          }
        }

        const now = this.now();
        const existing = tx
          .select()
          .from(workspaceLocations)
          .where(
            and(
              eq(workspaceLocations.spaceId, spaceId),
              eq(workspaceLocations.workspaceKey, workspaceKey),
            ),
          )
          .get();

        const recordIdempotentOp = (statusCode: number, payload: unknown) => {
          if (!scopedIdempotencyKey) return;
          tx.insert(workspaceLocationCasOps)
            .values({
              idempotencyKey: scopedIdempotencyKey,
              spaceId,
              workspaceKey,
              ownerUserId: execCtx.executionOwnerId,
              requestHash,
              statusCode,
              responseJson: JSON.stringify(payload),
              createdAtMs: now,
            })
            .run();
        };

        if (!existing) {
          const isInitialCreate =
            input.expectedGeneration === undefined || input.expectedGeneration === 0;
          const isInitialMove = input.expectedGeneration === 1 && expectedHostId !== null;

          if (!isInitialCreate && !isInitialMove) {
            const conflictPayload = {
              message: `Workspace ${workspaceKey} has no existing location record; expectedGeneration=${input.expectedGeneration} conflicts with initial state`,
              currentLocation: null,
            };
            recordIdempotentOp(409, conflictPayload);
            return {
              ok: false,
              statusCode: 409,
              idempotentReplay: false,
              code: 'LOCATION_CAS_CONFLICT',
              message: conflictPayload.message,
              currentLocation: null,
            };
          }

          const baseGen = input.expectedGeneration ?? 0;
          const nextGeneration = input.nextGeneration ?? baseGen + 1;
          if (nextGeneration <= baseGen) {
            throw new AppError({
              code: 'VALIDATION_ERROR',
              status: 400,
              message: `nextGeneration (${nextGeneration}) must be greater than expectedGeneration (${baseGen})`,
            });
          }

          const metadata: Record<string, unknown> = {
            ...(input.moveId ? { moveId: input.moveId } : {}),
            ...(input.requestId ? { requestId: input.requestId } : {}),
            ...(input.workspaceRef !== undefined ? { workspaceRef: input.workspaceRef } : {}),
            ...(input.targetWorkspaceRef !== undefined
              ? { targetWorkspaceRef: input.targetWorkspaceRef }
              : {}),
            ...(input.sourceMachineRef ? { sourceMachineRef: input.sourceMachineRef } : {}),
            ...(input.targetMachineRef ? { targetMachineRef: input.targetMachineRef } : {}),
            ...(input.manifestSha256 ? { manifestSha256: input.manifestSha256 } : {}),
            updatedByUserId: input.actorUserId,
          };

          tx.insert(workspaceLocations)
            .values({
              spaceId,
              workspaceKey,
              ownerUserId: execCtx.executionOwnerId,
              hostId: targetHostId,
              generation: nextGeneration,
              authEpoch: currentUserAuthEpoch,
              metadataJson: JSON.stringify(metadata),
              updatedAtMs: now,
            })
            .run();

          const data: WorkspaceLocationCasCommittedData = {
            committed: true,
            spaceId,
            workspaceKey,
            hostId: targetHostId,
            previousHostId: null,
            generation: nextGeneration,
            previousGeneration: baseGen,
            authEpoch: currentUserAuthEpoch,
            updatedAtMs: now,
            idempotentReplay: false,
          };
          recordIdempotentOp(200, data);
          return {
            ok: true,
            statusCode: 200,
            idempotentReplay: false,
            data,
          };
        }

        // Row exists: strictly verify expectedHostId, expectedGeneration, and authEpoch monotonicity.
        const currentLocation = this.toLocationView(existing);
        const hostMismatch = expectedHostId === null || expectedHostId !== existing.hostId;
        const generationMismatch =
          input.expectedGeneration === undefined || input.expectedGeneration !== existing.generation;
        const epochConflict = existing.authEpoch > currentUserAuthEpoch;

        if (hostMismatch || generationMismatch || epochConflict) {
          const reasons: string[] = [];
          if (hostMismatch) {
            reasons.push(
              `expectedHostId=${expectedHostId ?? 'null'} != current hostId=${existing.hostId}`,
            );
          }
          if (generationMismatch) {
            reasons.push(
              `expectedGeneration=${input.expectedGeneration ?? 'undefined'} != current generation=${existing.generation}`,
            );
          }
          if (epochConflict) {
            reasons.push(
              `current row authEpoch=${existing.authEpoch} exceeds actor authEpoch=${currentUserAuthEpoch}`,
            );
          }
          const conflictPayload = {
            message: `Workspace location CAS conflict (${reasons.join('; ')})`,
            currentLocation,
          };
          recordIdempotentOp(409, conflictPayload);
          return {
            ok: false,
            statusCode: 409,
            idempotentReplay: false,
            code: 'LOCATION_CAS_CONFLICT',
            message: conflictPayload.message,
            currentLocation,
          };
        }

        const nextGeneration = input.nextGeneration ?? existing.generation + 1;
        if (nextGeneration <= existing.generation) {
          throw new AppError({
            code: 'VALIDATION_ERROR',
            status: 400,
            message: `nextGeneration (${nextGeneration}) must be greater than current generation (${existing.generation})`,
          });
        }

        const metadata: Record<string, unknown> = {
          ...(input.moveId ? { moveId: input.moveId } : {}),
          ...(input.requestId ? { requestId: input.requestId } : {}),
          ...(input.workspaceRef !== undefined ? { workspaceRef: input.workspaceRef } : {}),
          ...(input.targetWorkspaceRef !== undefined
            ? { targetWorkspaceRef: input.targetWorkspaceRef }
            : {}),
          ...(input.sourceMachineRef ? { sourceMachineRef: input.sourceMachineRef } : {}),
          ...(input.targetMachineRef ? { targetMachineRef: input.targetMachineRef } : {}),
          ...(input.manifestSha256 ? { manifestSha256: input.manifestSha256 } : {}),
          updatedByUserId: input.actorUserId,
        };

        tx.update(workspaceLocations)
          .set({
            hostId: targetHostId,
            generation: nextGeneration,
            authEpoch: currentUserAuthEpoch,
            metadataJson: JSON.stringify(metadata),
            updatedAtMs: now,
          })
          .where(
            and(
              eq(workspaceLocations.spaceId, spaceId),
              eq(workspaceLocations.workspaceKey, workspaceKey),
            ),
          )
          .run();

        const data: WorkspaceLocationCasCommittedData = {
          committed: true,
          spaceId,
          workspaceKey,
          hostId: targetHostId,
          previousHostId: existing.hostId,
          generation: nextGeneration,
          previousGeneration: existing.generation,
          authEpoch: currentUserAuthEpoch,
          updatedAtMs: now,
          idempotentReplay: false,
        };
        recordIdempotentOp(200, data);
        return {
          ok: true,
          statusCode: 200,
          idempotentReplay: false,
          data,
        };
      },
      { behavior: 'immediate' },
    );
  }
}
