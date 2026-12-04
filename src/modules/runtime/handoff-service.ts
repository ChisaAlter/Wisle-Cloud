import { createHash, randomUUID, timingSafeEqual } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { join, resolve, sep } from 'node:path';
import { and, eq, lte } from 'drizzle-orm';
import type { WisleCloudConfig } from '../../config.js';
import type { SqliteDb } from '../../db/index.js';
import { handoffPacks, handoffSnapshots } from '../../db/schema.js';
import { AppError } from '../../shared/errors.js';
import type { SubscriptionService } from '../billing/subscription-service.js';
import { IdentityService, newId } from '../identity/service.js';

const SAFE_ID_RE = /^[A-Za-z0-9_-]{1,128}$/;
const SHA256_HEX_RE = /^[0-9a-f]{64}$/;

export interface StagedHandoffView {
  handoffId: string;
  spaceId: string;
  createdByUserId: string;
  executionOwnerId: string;
  logicalRepoKey: string;
  branch: string;
  baseCommitSha: string;
  bundleSha256: string;
  patchPayload: string;
  untrackedFiles: Array<{ path: string; contentBase64: string }>;
  byteSize: number;
  status: 'staged' | 'restored' | 'released';
  createdAtMs: number;
  expiresAtMs: number;
}

export interface HandoffPackMeta {
  handoffId: string;
  spaceId: string;
  createdByUserId: string;
  executionOwnerId: string;
  sha256: string;
  byteSize: number;
  createdAtMs: number;
  expiresAtMs: number;
}

export interface DownloadedHandoffPack extends HandoffPackMeta {
  bytes: Buffer;
}

function assertSafeId(value: string, label: string): void {
  if (!SAFE_ID_RE.test(value)) {
    throw new AppError({
      code: 'VALIDATION_ERROR',
      status: 400,
      message: `Invalid ${label}`,
    });
  }
}

function sha256EqualHex(a: string, b: string): boolean {
  const normA = a.trim().toLowerCase();
  const normB = b.trim().toLowerCase();
  if (!SHA256_HEX_RE.test(normA) || !SHA256_HEX_RE.test(normB)) {
    return false;
  }
  return timingSafeEqual(Buffer.from(normA, 'utf8'), Buffer.from(normB, 'utf8'));
}

export class HandoffService {
  private sweepTimer: ReturnType<typeof setInterval> | null = null;
  private readonly subscriptionService?: SubscriptionService;

  constructor(
    private readonly config: WisleCloudConfig,
    private readonly db: SqliteDb,
    private readonly identity: IdentityService,
    options: { subscriptionService?: SubscriptionService } = {},
  ) {
    this.subscriptionService = options.subscriptionService;
  }

  startSweepTimer(intervalMs = 60_000): void {
    if (this.sweepTimer) return;
    this.sweepTimer = setInterval(() => {
      try {
        this.sweepExpiredPacks();
      } catch {
        // Best-effort background cleanup
      }
    }, intervalMs);
    this.sweepTimer.unref();
  }

  close(): void {
    if (this.sweepTimer) {
      clearInterval(this.sweepTimer);
      this.sweepTimer = null;
    }
  }

  private resolvePackPath(spaceId: string, handoffId: string): { spaceDir: string; filePath: string } {
    assertSafeId(spaceId, 'spaceId');
    assertSafeId(handoffId, 'handoffId');
    const root = resolve(this.config.handoffStorageRoot);
    const spaceDir = resolve(root, spaceId);
    if (!spaceDir.startsWith(root + sep)) {
      throw new AppError({
        code: 'VALIDATION_ERROR',
        status: 400,
        message: 'Invalid handoff space storage path',
      });
    }
    const filePath = resolve(spaceDir, `${handoffId}.pack`);
    if (!filePath.startsWith(spaceDir + sep)) {
      throw new AppError({
        code: 'VALIDATION_ERROR',
        status: 400,
        message: 'Invalid handoff pack storage path',
      });
    }
    return { spaceDir, filePath };
  }

  sweepExpiredPacks(now = Date.now()): number {
    const expiredPacks = this.db
      .select()
      .from(handoffPacks)
      .where(lte(handoffPacks.expiresAtMs, now))
      .all();

    for (const row of expiredPacks) {
      try {
        rmSync(row.storagePath, { force: true });
      } catch {
        // Ignore already-removed file
      }
      this.db.delete(handoffPacks).where(eq(handoffPacks.id, row.id)).run();
    }

    const expiredSnaps = this.db
      .select()
      .from(handoffSnapshots)
      .where(lte(handoffSnapshots.expiresAtMs, now))
      .all();

    for (const snap of expiredSnaps) {
      if (snap.status !== 'released' || snap.byteSize > 0 || snap.patchPayload.length > 0) {
        this.db
          .update(handoffSnapshots)
          .set({
            status: 'released',
            patchPayload: '',
            untrackedFilesJson: '[]',
            byteSize: 0,
          })
          .where(eq(handoffSnapshots.id, snap.id))
          .run();
      }
    }

    return expiredPacks.length;
  }

  stageHandoff(
    actorUserId: string,
    spaceId: string,
    input: {
      logicalRepoKey: string;
      branch: string;
      baseCommitSha: string;
      patchPayload: string;
      untrackedFiles?: Array<{ path: string; contentBase64: string }>;
      bundleSha256?: string;
      ttlSec?: number;
    },
  ): StagedHandoffView {
    this.sweepExpiredPacks();
    const execCtx = this.identity.resolveExecutionContext(actorUserId, spaceId, {
      requireWrite: true,
    });
    this.subscriptionService?.assertHandoffAllowed(execCtx.executionOwnerId);
    const untrackedFiles = input.untrackedFiles ?? [];
    const canonicalContent = JSON.stringify({
      baseCommitSha: input.baseCommitSha,
      patchPayload: input.patchPayload,
      untrackedFiles,
    });
    const computedSha = createHash('sha256').update(canonicalContent, 'utf8').digest('hex');

    if (input.bundleSha256 && !sha256EqualHex(input.bundleSha256, computedSha)) {
      throw new AppError({
        code: 'VALIDATION_ERROR',
        status: 400,
        message: 'Handoff bundleSha256 mismatch',
      });
    }

    const now = Date.now();
    const id = newId('hnd');
    const ttlMs = (input.ttlSec ?? this.config.defaultHandoffTtlSec) * 1000;
    const byteSize = Buffer.byteLength(canonicalContent, 'utf8');

    this.db
      .insert(handoffSnapshots)
      .values({
        id,
        spaceId,
        createdByUserId: execCtx.actorUserId,
        executionOwnerId: execCtx.executionOwnerId,
        logicalRepoKey: input.logicalRepoKey,
        branch: input.branch,
        baseCommitSha: input.baseCommitSha,
        bundleSha256: computedSha,
        patchPayload: input.patchPayload,
        untrackedFilesJson: JSON.stringify(untrackedFiles),
        byteSize,
        status: 'staged',
        createdAtMs: now,
        expiresAtMs: now + ttlMs,
      })
      .run();

    return this.getHandoff(actorUserId, spaceId, id);
  }

  getHandoff(actorUserId: string, spaceId: string, handoffId: string): StagedHandoffView {
    this.identity.resolveExecutionContext(actorUserId, spaceId);
    const row = this.db
      .select()
      .from(handoffSnapshots)
      .where(and(eq(handoffSnapshots.id, handoffId), eq(handoffSnapshots.spaceId, spaceId)))
      .get();

    if (!row || row.status === 'released' || row.expiresAtMs <= Date.now()) {
      if (row && row.expiresAtMs <= Date.now() && (row.status !== 'released' || row.byteSize > 0)) {
        this.db
          .update(handoffSnapshots)
          .set({
            status: 'released',
            patchPayload: '',
            untrackedFilesJson: '[]',
            byteSize: 0,
          })
          .where(eq(handoffSnapshots.id, row.id))
          .run();
      }
      throw new AppError({
        code: 'HANDOFF_NOT_FOUND',
        status: 404,
        message: `Handoff ${handoffId} not found or already released`,
      });
    }

    return {
      handoffId: row.id,
      spaceId: row.spaceId,
      createdByUserId: row.createdByUserId,
      executionOwnerId: row.executionOwnerId,
      logicalRepoKey: row.logicalRepoKey,
      branch: row.branch,
      baseCommitSha: row.baseCommitSha,
      bundleSha256: row.bundleSha256,
      patchPayload: row.patchPayload,
      untrackedFiles: JSON.parse(row.untrackedFilesJson) as Array<{
        path: string;
        contentBase64: string;
      }>,
      byteSize: row.byteSize,
      status: row.status as 'staged' | 'restored' | 'released',
      createdAtMs: row.createdAtMs,
      expiresAtMs: row.expiresAtMs,
    };
  }

  releaseHandoff(actorUserId: string, spaceId: string, handoffId: string): { released: true } {
    this.identity.resolveExecutionContext(actorUserId, spaceId, { requireWrite: true });
    const row = this.db
      .select()
      .from(handoffSnapshots)
      .where(and(eq(handoffSnapshots.id, handoffId), eq(handoffSnapshots.spaceId, spaceId)))
      .get();
    if (!row) {
      throw new AppError({
        code: 'HANDOFF_NOT_FOUND',
        status: 404,
        message: `Handoff ${handoffId} not found`,
      });
    }
    this.db
      .update(handoffSnapshots)
      .set({
        status: 'released',
        patchPayload: '',
        untrackedFilesJson: '[]',
        byteSize: 0,
      })
      .where(eq(handoffSnapshots.id, handoffId))
      .run();
    return { released: true };
  }

  uploadPack(
    actorUserId: string,
    spaceId: string,
    handoffId: string,
    bytes: Buffer,
    options: { expectedSha256?: string; ttlSec?: number } = {},
  ): HandoffPackMeta {
    assertSafeId(spaceId, 'spaceId');
    assertSafeId(handoffId, 'handoffId');
    this.sweepExpiredPacks();

    const execCtx = this.identity.resolveExecutionContext(actorUserId, spaceId, {
      requireWrite: true,
    });
    this.subscriptionService?.assertHandoffAllowed(execCtx.executionOwnerId);

    const existingSnap = this.db
      .select()
      .from(handoffSnapshots)
      .where(eq(handoffSnapshots.id, handoffId))
      .get();
    if (existingSnap && existingSnap.spaceId !== spaceId) {
      throw new AppError({
        code: 'RBAC_SPACE_ACCESS_DENIED',
        status: 403,
        message: 'Handoff ID belongs to another Space',
      });
    }

    const existingPack = this.db
      .select()
      .from(handoffPacks)
      .where(eq(handoffPacks.id, handoffId))
      .get();
    if (existingPack && existingPack.spaceId !== spaceId) {
      throw new AppError({
        code: 'RBAC_SPACE_ACCESS_DENIED',
        status: 403,
        message: 'Handoff packfile belongs to another Space',
      });
    }

    if (bytes.byteLength === 0) {
      throw new AppError({
        code: 'VALIDATION_ERROR',
        status: 400,
        message: 'Handoff packfile cannot be empty',
      });
    }
    if (bytes.byteLength > this.config.maxHandoffPackBytes) {
      throw new AppError({
        code: 'VALIDATION_ERROR',
        status: 413,
        message: `Handoff packfile exceeds limit of ${this.config.maxHandoffPackBytes} bytes`,
      });
    }

    const computedSha = createHash('sha256').update(bytes).digest('hex');
    if (options.expectedSha256 && !sha256EqualHex(options.expectedSha256, computedSha)) {
      throw new AppError({
        code: 'VALIDATION_ERROR',
        status: 400,
        message: 'Handoff packfile SHA-256 verification failed',
      });
    }

    const { spaceDir, filePath } = this.resolvePackPath(spaceId, handoffId);
    mkdirSync(spaceDir, { recursive: true });
    const tmpPath = join(spaceDir, `${handoffId}.tmp-${randomUUID()}`);
    try {
      writeFileSync(tmpPath, bytes);
      renameSync(tmpPath, filePath);
    } catch (err) {
      rmSync(tmpPath, { force: true });
      throw err;
    }

    const now = Date.now();
    const ttlSec = Math.min(86400, Math.max(1, options.ttlSec ?? this.config.defaultHandoffTtlSec));
    const expiresAtMs = now + ttlSec * 1000;

    if (existingPack) {
      this.db
        .update(handoffPacks)
        .set({
          createdByUserId: execCtx.actorUserId,
          executionOwnerId: execCtx.executionOwnerId,
          sha256: computedSha,
          byteSize: bytes.byteLength,
          storagePath: filePath,
          createdAtMs: now,
          expiresAtMs,
        })
        .where(eq(handoffPacks.id, handoffId))
        .run();
    } else {
      this.db
        .insert(handoffPacks)
        .values({
          id: handoffId,
          spaceId,
          createdByUserId: execCtx.actorUserId,
          executionOwnerId: execCtx.executionOwnerId,
          sha256: computedSha,
          byteSize: bytes.byteLength,
          storagePath: filePath,
          createdAtMs: now,
          expiresAtMs,
        })
        .run();
    }

    return {
      handoffId,
      spaceId,
      createdByUserId: execCtx.actorUserId,
      executionOwnerId: execCtx.executionOwnerId,
      sha256: computedSha,
      byteSize: bytes.byteLength,
      createdAtMs: now,
      expiresAtMs,
    };
  }

  downloadPack(
    actorUserId: string,
    handoffId: string,
    requestedSpaceId?: string,
  ): DownloadedHandoffPack {
    assertSafeId(handoffId, 'handoffId');
    this.sweepExpiredPacks();

    const row = this.db.select().from(handoffPacks).where(eq(handoffPacks.id, handoffId)).get();
    if (!row) {
      if (requestedSpaceId) {
        assertSafeId(requestedSpaceId, 'spaceId');
        this.identity.resolveExecutionContext(actorUserId, requestedSpaceId);
      }
      throw new AppError({
        code: 'HANDOFF_NOT_FOUND',
        status: 404,
        message: `Handoff packfile ${handoffId} not found or expired`,
      });
    }

    this.identity.resolveExecutionContext(actorUserId, row.spaceId);
    if (requestedSpaceId && requestedSpaceId !== row.spaceId) {
      throw new AppError({
        code: 'RBAC_SPACE_ACCESS_DENIED',
        status: 403,
        message: 'Handoff packfile does not belong to requested Space',
      });
    }

    if (row.expiresAtMs <= Date.now() || !existsSync(row.storagePath)) {
      rmSync(row.storagePath, { force: true });
      this.db.delete(handoffPacks).where(eq(handoffPacks.id, handoffId)).run();
      throw new AppError({
        code: 'HANDOFF_NOT_FOUND',
        status: 404,
        message: `Handoff packfile ${handoffId} expired or missing`,
      });
    }

    const bytes = readFileSync(row.storagePath);
    const actualSha = createHash('sha256').update(bytes).digest('hex');
    if (!sha256EqualHex(actualSha, row.sha256)) {
      throw new AppError({
        code: 'INTERNAL_ERROR',
        status: 500,
        message: 'Stored handoff packfile integrity check failed',
      });
    }

    return {
      handoffId: row.id,
      spaceId: row.spaceId,
      createdByUserId: row.createdByUserId,
      executionOwnerId: row.executionOwnerId,
      sha256: row.sha256,
      byteSize: row.byteSize,
      createdAtMs: row.createdAtMs,
      expiresAtMs: row.expiresAtMs,
      bytes,
    };
  }

  deletePack(
    actorUserId: string,
    handoffId: string,
    requestedSpaceId?: string,
  ): { deleted: true; handoffId: string } {
    assertSafeId(handoffId, 'handoffId');
    this.sweepExpiredPacks();

    const row = this.db.select().from(handoffPacks).where(eq(handoffPacks.id, handoffId)).get();
    if (!row) {
      if (requestedSpaceId) {
        assertSafeId(requestedSpaceId, 'spaceId');
        this.identity.resolveExecutionContext(actorUserId, requestedSpaceId, { requireWrite: true });
      }
      throw new AppError({
        code: 'HANDOFF_NOT_FOUND',
        status: 404,
        message: `Handoff packfile ${handoffId} not found`,
      });
    }

    this.identity.resolveExecutionContext(actorUserId, row.spaceId, { requireWrite: true });
    if (requestedSpaceId && requestedSpaceId !== row.spaceId) {
      throw new AppError({
        code: 'RBAC_SPACE_ACCESS_DENIED',
        status: 403,
        message: 'Handoff packfile does not belong to requested Space',
      });
    }

    rmSync(row.storagePath, { force: true });
    this.db.delete(handoffPacks).where(eq(handoffPacks.id, handoffId)).run();
    return { deleted: true, handoffId };
  }
}
