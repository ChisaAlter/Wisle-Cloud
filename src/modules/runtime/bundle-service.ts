import { eventLinks, surfaceEventTypes as SURFACE_EVENT_TYPES, validateReplacements } from './event-links.js';
import { createHash, randomUUID, timingSafeEqual } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { basename, dirname, join, resolve, sep } from 'node:path';
import { gunzipSync, gzipSync, zstdDecompressSync } from 'node:zlib';
import { and, asc, desc, eq, inArray } from 'drizzle-orm';
import { z } from 'zod';
import type { WisleCloudConfig } from '../../config.js';
import type { SqliteDb } from '../../db/index.js';
import {
  sessionBundles,
  spaceAttachmentBlobs,
  spaceSessionEvents,
  spaceSessions,
} from '../../db/schema.js';
import { AppError } from '../../shared/errors.js';
import type { BillingService } from '../billing/service.js';
import type { SubscriptionService } from '../billing/subscription-service.js';
import { IdentityService, newId } from '../identity/service.js';
import {
  exportActiveSessionFromSandbox,
  type ActiveUpstreamExportResult,
  type CloudTargetMetadata,
  type SessionMaterializeAttachment,
  type SessionMaterializeEvent,
  type SessionMaterializePayload,
} from './session-materializer.js';
import type { SessionVisibilityState, WorkspaceSnapshotV1 } from '../switches/contract.js';
import type { SpaceSessionService, SpaceSessionView } from './session-service.js';

const SAFE_ID_RE = /^[A-Za-z0-9_-]{1,128}$/;
const HARNESS_SHA256_ATTACHMENT_ID_RE = /^sha256:([0-9a-fA-F]{64})$/i;
const SAFE_ATTACHMENT_ID_RE = /^(?:sha256:[0-9a-fA-F]{64}|[A-Za-z0-9_-]{1,128})$/;
const SHA256_HEX_RE = /^[0-9a-f]{64}$/;
import { isStrictBase64 } from '../../shared/base64.js';

const ALLOWED_IMAGE_MEDIA_TYPES = new Set([
  'image/png',
  'image/jpeg',
  'image/webp',
  'image/gif',
]);

const KNOWN_SESSION_EVENT_TYPES = new Set([
  'action-cards/decision',
  'agent-preset/selected',
  'agent/inbox/spliced',
  'approval/asked',
  'approval/decided',
  'approval/policy',
  'assistant/attempt',
  'assistant/message',
  'command/done',
  'command/run',
  'compaction/end',
  'compaction/prune',
  'compaction/start',
  'compaction/summary',
  'conversation/next-prompt-request',
  'deliverables/presented',
  'developer/message',
  'feedback/message-delete',
  'feedback/message-put',
  'feedback/record',
  'goal/change',
  'hook/invoked',
  'hook/result',
  'image/offload',
  'job/registered',
  'job/settled',
  'llm/retry',
  'llm/retry-started',
  'model/selection',
  'permission/preset',
  'plan/mode',
  'request/context',
  'request/header',
  'sandbox/mode',
  'schedule/change',
  'session-log-deepseek/delivery-accepted',
  'session/end-seed',
  'session/presentation',
  'session/title',
  'session/title-llm-request',
  'step/end',
  'step/start',
  'subagent/catalog',
  'subagent/descriptor',
  'subagent/model-selection-policy',
  'system/message',
  'team/control',
  'team/member',
  'team/message/delivered',
  'team/message/queued',
  'team/mode',
  'team/task',
  'todo/write',
  'tool-workflow/agent-end',
  'tool-workflow/agent-start',
  'tool-workflow/run-end',
  'tool-workflow/run-start',
  'tool/call',
  'tool/ptc-dispatch',
  'tool/ptc-dispatch-start',
  'tool/result',
  'turn/end',
  'turn/start',
  'user-questions/answered',
  'user-questions/asked',
  'user/message',
  'vision/describe',
  'web/deepseek-search-llm-request',
  'working-directory/change',
  'workspace-root/change',
  'workspace/changes',
]);

const SENSITIVE_KEY_RE =
  /^(api[_-]?key|access[_-]?token|refresh[_-]?token|client[_-]?secret|password|secret|authorization|private[_-]?key)$/i;

export interface BundleAttachmentManifestEntry {
  attachmentId: string;
  sha256: string;
  kind: 'image' | 'file';
  mediaType: string;
  bytes: number;
  width?: number;
  height?: number;
  originalName?: string;
  storageMode: 'bundled' | 'cas';
}

export interface BundleManifestV1 {
  bundleVersion: '1.0';
  sessionId: string;
  spaceId: string;
  title: string;
  createdAtMs: number;
  exportedAtMs: number;
  sourceRuntime: {
    kind: 'cloud' | 'desktop' | 'mobile';
    os: string;
    arch: string;
    harnessFormatVersion: 4;
    clientVersion: string;
  };
  workspaceRef: {
    mode: 'git-repo' | 'logical-folder' | 'no-directory';
    logicalRepoKey?: string;
    gitRemoteUrl?: string;
    branch?: string;
    baseCommitSha?: string;
    relativeSubdir?: string;
    legacyCwdHint?: string;
  };
  lineage: {
    origin: string;
    parentSessionId: string | null;
    isSeeded: boolean;
    inheritedEventCount: number;
    delegationDepth: number;
    agentPreset: string | null;
  };
  modelContext?: {
    provider?: string;
    model?: string;
    reasoningEffort?: string;
  };
  eventsDigest: {
    codec: 'gzip' | 'zstd';
    sha256Uncompressed: string;
    sha256Compressed: string;
    uncompressedBytes: number;
    compressedBytes: number;
    eventCount: number;
    firstSeq: number | null;
    lastSeq: number | null;
  };
  attachments: BundleAttachmentManifestEntry[];
}

export interface ExportedBundleV1 {
  bundleId: string;
  bundleVersion: '1.0';
  spaceId: string;
  sessionId: string;
  bundleSha256: string;
  manifest: BundleManifestV1;
  eventsCodec: 'gzip' | 'zstd';
  eventsGzipBase64: string;
  blobs: Record<string, string>;
  byteSize: number;
  createdAtMs: number;
  source?: 'active-upstream' | 'control-plane-db';
  tailSeq?: number | null;
  rootDigest?: string;
  cwd?: string;
  frozen?: boolean;
  freezeOperationId?: string | null;
  workspaceSnapshot?: WorkspaceSnapshotV1;
}

export interface ExportActiveSessionOptions extends ExportSessionOptions {
  upToSeq?: number;
  freezeOperationId?: string;
  includeWorkspace?: boolean;
}

export interface ExportSessionOptions {
  workspaceRef?: Partial<BundleManifestV1['workspaceRef']>;
  modelContext?: BundleManifestV1['modelContext'];
  attachments?: Array<{
    attachmentId?: string;
    sha256?: string;
    kind: 'image' | 'file';
    mediaType: string;
    width?: number;
    height?: number;
    originalName?: string;
    contentBase64?: string;
  }>;
}

export interface ImportBundleInput {
  bundleSha256: string;
  manifest: unknown;
  eventsGzipBase64?: string;
  eventsBase64?: string;
  blobs?: Record<string, string>;
  attachments?: Array<{ sha256: string; contentBase64: string }>;
}

const AttachmentManifestSchema = z.object({
  attachmentId: z.string().regex(SAFE_ATTACHMENT_ID_RE),
  sha256: z.string().regex(SHA256_HEX_RE),
  kind: z.enum(['image', 'file']),
  mediaType: z.string().min(1).max(120),
  bytes: z.number().int().min(0),
  width: z.number().int().positive().optional(),
  height: z.number().int().positive().optional(),
  originalName: z.string().min(1).max(255).optional(),
  storageMode: z.enum(['bundled', 'cas']).default('bundled'),
});

const ManifestSchema = z.object({
  bundleVersion: z.literal('1.0'),
  sessionId: z.string().regex(SAFE_ID_RE),
  spaceId: z.string().min(1).max(128),
  title: z.string().min(1).max(200),
  createdAtMs: z.number().int().min(0),
  exportedAtMs: z.number().int().min(0),
  sourceRuntime: z.object({
    kind: z.enum(['cloud', 'desktop', 'mobile']),
    os: z.string().min(1).max(64),
    arch: z.string().min(1).max(64),
    harnessFormatVersion: z.literal(4),
    clientVersion: z.string().min(1).max(64),
  }),
  workspaceRef: z.object({
    mode: z.enum(['git-repo', 'logical-folder', 'no-directory']),
    logicalRepoKey: z.string().min(1).max(500).optional(),
    gitRemoteUrl: z.string().min(1).max(500).optional(),
    branch: z.string().min(1).max(255).optional(),
    baseCommitSha: z.string().min(1).max(128).optional(),
    relativeSubdir: z.string().min(1).max(500).optional(),
    legacyCwdHint: z.string().max(500).optional(),
  }),
  lineage: z.object({
    origin: z.string().min(1).max(120),
    parentSessionId: z.string().nullable(),
    isSeeded: z.boolean(),
    inheritedEventCount: z.number().int().min(0),
    delegationDepth: z.number().int().min(0),
    agentPreset: z.string().nullable(),
  }),
  modelContext: z
    .object({
      provider: z.string().min(1).max(120).optional(),
      model: z.string().min(1).max(160).optional(),
      reasoningEffort: z.string().min(1).max(64).optional(),
    })
    .optional(),
  eventsDigest: z.object({
    codec: z.enum(['gzip', 'zstd']),
    sha256Uncompressed: z.string().regex(SHA256_HEX_RE),
    sha256Compressed: z.string().regex(SHA256_HEX_RE),
    uncompressedBytes: z.number().int().min(0),
    compressedBytes: z.number().int().min(0),
    eventCount: z.number().int().min(0),
    firstSeq: z.number().int().min(0).nullable(),
    lastSeq: z.number().int().min(0).nullable(),
  }),
  attachments: z.array(AttachmentManifestSchema),
});

function sha256Hex(buf: Buffer | string): string {
  return createHash('sha256').update(buf).digest('hex');
}

function sha256EqualHex(a: string, b: string): boolean {
  const normA = a.trim().toLowerCase();
  const normB = b.trim().toLowerCase();
  if (!SHA256_HEX_RE.test(normA) || !SHA256_HEX_RE.test(normB)) {
    return false;
  }
  return timingSafeEqual(Buffer.from(normA, 'utf8'), Buffer.from(normB, 'utf8'));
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

export function assertSafeSha256(value: string, label = 'sha256'): string {
  const norm = value.trim().toLowerCase();
  if (!SHA256_HEX_RE.test(norm)) {
    throw new AppError({
      code: 'VALIDATION_ERROR',
      status: 400,
      message: `Invalid ${label}: expected 64 lowercase hex characters`,
    });
  }
  return norm;
}

function decodeStrictBase64(raw: string, label: string): Buffer {
  const cleaned = raw.replace(/\s+/g, '');
  if (!cleaned && raw.length === 0) {
    return Buffer.alloc(0);
  }
  if (cleaned.length % 4 !== 0 || !isStrictBase64(cleaned)) {
    throw new AppError({
      code: 'VALIDATION_ERROR',
      status: 400,
      message: `${label} must be valid Base64`,
    });
  }
  return Buffer.from(cleaned, 'base64');
}

function decodeSafeChecks(raw: string, label: string): string {
  if (raw.includes('\0')) {
    throw new AppError({
      code: 'VALIDATION_ERROR',
      status: 400,
      message: `Null byte forbidden in ${label}`,
    });
  }
  let current = raw;
  for (let pass = 0; pass < 2; pass += 1) {
    if (current.includes('..') || current.includes('\\')) {
      throw new AppError({
        code: 'VALIDATION_ERROR',
        status: 400,
        message: `Path traversal forbidden in ${label}`,
      });
    }
    if (!current.includes('%')) break;
    try {
      const next = decodeURIComponent(current);
      if (next === current) break;
      current = next;
    } catch {
      throw new AppError({
        code: 'VALIDATION_ERROR',
        status: 400,
        message: `Malformed percent encoding in ${label}`,
      });
    }
  }
  if (current.includes('..') || current.includes('\\') || current.includes('\0')) {
    throw new AppError({
      code: 'VALIDATION_ERROR',
      status: 400,
      message: `Path traversal forbidden in ${label}`,
    });
  }
  return current;
}

function assertSafeRelativeSubdir(raw: string): void {
  const decoded = decodeSafeChecks(raw, 'workspaceRef.relativeSubdir');
  if (decoded === '.') return;
  if (decoded.startsWith('/') || /^[A-Za-z]:/.test(decoded)) {
    throw new AppError({
      code: 'VALIDATION_ERROR',
      status: 400,
      message: 'workspaceRef.relativeSubdir must be relative (no absolute paths or drive letters)',
    });
  }
  for (const seg of decoded.split('/')) {
    if (seg === '..') {
      throw new AppError({
        code: 'VALIDATION_ERROR',
        status: 400,
        message: 'Path traversal forbidden in workspaceRef.relativeSubdir',
      });
    }
  }
}

function assertSafeFilename(raw: string, label: string): void {
  const decoded = decodeSafeChecks(raw, label);
  if (
    raw.includes('/') ||
    decoded.includes('/') ||
    decoded.includes('\\') ||
    decoded === '.' ||
    decoded === '..'
  ) {
    throw new AppError({
      code: 'VALIDATION_ERROR',
      status: 400,
      message: `Invalid filename in ${label}: path separators are forbidden`,
    });
  }
}

function sanitizeHostPathString(raw: string): string {
  const winHomeMatch = /^[A-Za-z]:\\Users\\[^\\]+(?:\\(.*))?$/i.exec(raw);
  if (winHomeMatch) {
    return winHomeMatch[1] ? `~/${winHomeMatch[1].replace(/\\/g, '/')}` : '~';
  }
  const unixHomeMatch = /^\/(?:Users|home)\/[^/]+(?:\/(.*))?$/.exec(raw);
  if (unixHomeMatch) {
    return unixHomeMatch[1] ? `~/${unixHomeMatch[1]}` : '~';
  }
  if (/^[A-Za-z]:[\\/]/.test(raw) || raw.startsWith('\\\\')) {
    return basename(raw.replace(/\\/g, '/')) || '.';
  }
  if (raw.startsWith('/')) {
    return basename(raw) || '.';
  }
  return raw.replace(/\\/g, '/');
}

function sanitizeEventDataForExport(value: unknown, eventType: string): unknown {
  if (value === null || value === undefined) return value;
  if (typeof value === 'string') {
    if (
      /^[A-Za-z]:\\Users\\[^\\]+/i.test(value) ||
      /^\/(?:Users|home)\/[^/]+/.test(value) ||
      ((eventType === 'working-directory/change' || eventType === 'workspace-root/change') &&
        (/^[A-Za-z]:[\\/]/.test(value) || value.startsWith('/') || value.startsWith('\\\\')))
    ) {
      return sanitizeHostPathString(value);
    }
    return value;
  }
  if (Array.isArray(value)) {
    return value.map((item) => sanitizeEventDataForExport(item, eventType));
  }
  if (typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      if (SENSITIVE_KEY_RE.test(k)) {
        out[k] = '[REDACTED]';
      } else if (k === 'originalName' && typeof v === 'string') {
        out[k] = basename(v.replace(/\\/g, '/')).replace(/\0/g, '') || 'file';
      } else if (
        (eventType === 'working-directory/change' || eventType === 'workspace-root/change') &&
        (k === 'path' || k === 'cwd' || k === 'root' || k === 'directory') &&
        typeof v === 'string'
      ) {
        out[k] = sanitizeHostPathString(v);
      } else if (k === 'contentBase64') {
        // Keep attachment blobs out of duplicated event payloads; stored deduplicated in blobs map.
        continue;
      } else {
        out[k] = sanitizeEventDataForExport(v, eventType);
      }
    }
    return out;
  }
  return value;
}

function canonicalJsonStringify(value: unknown): string {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalJsonStringify(item)).join(',')}]`;
  }
  const entries = Object.entries(value as Record<string, unknown>)
    .filter(([, v]) => v !== undefined)
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
  return `{${entries
    .map(([k, v]) => `${JSON.stringify(k)}:${canonicalJsonStringify(v)}`)
    .join(',')}}`;
}

export function computeBundleSha256(manifest: BundleManifestV1): string {
  return sha256Hex(canonicalJsonStringify(manifest));
}

export class BundleService {
  private readonly subscriptionService?: SubscriptionService;

  constructor(
    private readonly config: WisleCloudConfig,
    private readonly db: SqliteDb,
    private readonly identity: IdentityService,
    private readonly sessionService?: SpaceSessionService,
    private readonly billingService?: BillingService,
    options: { subscriptionService?: SubscriptionService } = {},
  ) {
    this.subscriptionService = options.subscriptionService;
  }

  private resolveSpaceBlobPath(spaceId: string, sha256: string): string {
    assertSafeId(spaceId, 'spaceId');
    const normSha = assertSafeSha256(sha256, 'sha256');
    const root = resolve(this.config.bundleStorageRoot);
    const spaceRoot = resolve(root, 'spaces', spaceId, 'attachments', 'blobs');
    const prefixDir = resolve(spaceRoot, normSha.slice(0, 2));
    const blobPath = resolve(prefixDir, normSha);
    if (!blobPath.startsWith(spaceRoot + sep)) {
      throw new AppError({
        code: 'VALIDATION_ERROR',
        status: 400,
        message: 'Invalid attachment blob storage path',
      });
    }
    return blobPath;
  }

  private writeSpaceBlobAtomic(spaceId: string, sha256: string, bytes: Buffer): void {
    const blobPath = this.resolveSpaceBlobPath(spaceId, sha256);
    if (existsSync(blobPath)) {
      const existing = readFileSync(blobPath);
      if (sha256EqualHex(sha256Hex(existing), sha256)) {
        return;
      }
    }
    const parent = dirname(blobPath);
    mkdirSync(parent, { recursive: true });
    const tmpPath = join(parent, `${sha256}.tmp-${randomUUID()}`);
    try {
      writeFileSync(tmpPath, bytes);
      renameSync(tmpPath, blobPath);
    } catch (err) {
      rmSync(tmpPath, { force: true });
      throw err;
    }
  }

  private readSpaceBlobVerified(spaceId: string, sha256: string): Buffer | null {
    const blobPath = this.resolveSpaceBlobPath(spaceId, sha256);
    if (!existsSync(blobPath)) {
      return null;
    }
    const bytes = readFileSync(blobPath);
    if (!sha256EqualHex(sha256Hex(bytes), sha256)) {
      throw new AppError({
        code: 'INTERNAL_ERROR',
        status: 500,
        message: `Stored attachment blob ${sha256} failed SHA-256 integrity verification`,
      });
    }
    return bytes;
  }

  private findTrackedBlobShas(
    spaceId: string,
    shas: string[],
    dbOrTx: Pick<SqliteDb, 'select'> = this.db,
  ): Set<string> {
    if (shas.length === 0) {
      return new Set<string>();
    }
    const rows = dbOrTx
      .select({ sha256: spaceAttachmentBlobs.sha256 })
      .from(spaceAttachmentBlobs)
      .where(
        and(
          eq(spaceAttachmentBlobs.spaceId, spaceId),
          inArray(spaceAttachmentBlobs.sha256, shas),
        ),
      )
      .all();
    return new Set(rows.map((r) => r.sha256));
  }

  private cleanupUnreferencedBlobs(spaceId: string, candidateShas: string[]): void {
    const uniqueShas = Array.from(new Set(candidateShas));
    if (uniqueShas.length === 0) {
      return;
    }
    this.db.transaction(
      (tx) => {
        const remainingTracked = this.findTrackedBlobShas(spaceId, uniqueShas, tx);
        for (const sha of uniqueShas) {
          if (remainingTracked.has(sha)) {
            continue;
          }
          rmSync(this.resolveSpaceBlobPath(spaceId, sha), { force: true });
        }
      },
      { behavior: 'immediate' },
    );
  }

  private upsertSpaceBlobRecords(
    dbOrTx: Pick<SqliteDb, 'insert'>,
    spaceId: string,
    executionOwnerId: string,
    blobs: Map<string, Buffer>,
    now = Date.now(),
  ): void {
    for (const [sha256, bytes] of blobs.entries()) {
      dbOrTx
        .insert(spaceAttachmentBlobs)
        .values({
          spaceId,
          sha256,
          executionOwnerId,
          byteSize: bytes.byteLength,
          createdAtMs: now,
        })
        .onConflictDoNothing()
        .run();
    }
  }

  probeAttachments(
    actorUserId: string,
    spaceId: string,
    items: Array<{ sha256: string; bytes: number }>,
  ): { missing: string[]; existing: string[] } {
    assertSafeId(spaceId, 'spaceId');
    this.identity.resolveExecutionContext(actorUserId, spaceId);

    const missing: string[] = [];
    const existing: string[] = [];
    const seen = new Set<string>();

    for (const item of items) {
      const sha = assertSafeSha256(item.sha256);
      if (seen.has(sha)) continue;
      seen.add(sha);
      const bytes = this.readSpaceBlobVerified(spaceId, sha);
      if (bytes && bytes.byteLength === item.bytes) {
        existing.push(sha);
      } else {
        missing.push(sha);
      }
    }

    return { missing, existing };
  }

  putAttachmentBlob(
    actorUserId: string,
    spaceId: string,
    sha256: string,
    bytes: Buffer,
  ): { sha256: string; bytes: number; stored: true } {
    assertSafeId(spaceId, 'spaceId');
    const normSha = assertSafeSha256(sha256);
    const execCtx = this.identity.resolveExecutionContext(actorUserId, spaceId, {
      requireWrite: true,
    });

    if (bytes.byteLength > this.config.maxBundleBytes) {
      throw new AppError({
        code: 'VALIDATION_ERROR',
        status: 413,
        message: `Attachment blob exceeds limit of ${this.config.maxBundleBytes} bytes`,
      });
    }

    const actualSha = sha256Hex(bytes);
    if (!sha256EqualHex(actualSha, normSha)) {
      throw new AppError({
        code: 'VALIDATION_ERROR',
        status: 400,
        message: 'Attachment blob SHA-256 mismatch',
      });
    }

    const newlyWrittenShas: string[] = [];
    try {
      this.db.transaction(
        (tx) => {
          const trackedInTx = this.findTrackedBlobShas(spaceId, [normSha], tx).has(normSha);
          this.subscriptionService?.assertBundleAllowedInTx(
            tx,
            execCtx.executionOwnerId,
            trackedInTx ? 0 : bytes.byteLength,
          );
          this.upsertSpaceBlobRecords(
            tx,
            spaceId,
            execCtx.executionOwnerId,
            new Map([[normSha, bytes]]),
          );

          const blobPath = this.resolveSpaceBlobPath(spaceId, normSha);
          const alreadyVerifiedOnDisk =
            this.readSpaceBlobVerified(spaceId, normSha)?.equals(bytes) === true;
          if (!alreadyVerifiedOnDisk) {
            const existedBeforeWrite = existsSync(blobPath);
            try {
              this.writeSpaceBlobAtomic(spaceId, normSha, bytes);
            } finally {
              if (!trackedInTx && !existedBeforeWrite && existsSync(blobPath)) {
                newlyWrittenShas.push(normSha);
              }
            }
          }
        },
        { behavior: 'immediate' },
      );
    } catch (err) {
      try {
        this.cleanupUnreferencedBlobs(spaceId, newlyWrittenShas);
      } catch {
        // Ignore orphan cleanup failure so original DB/IO error propagates
      }
      throw err;
    }
    return { sha256: normSha, bytes: bytes.byteLength, stored: true };
  }

  getAttachmentBlob(actorUserId: string, spaceId: string, sha256: string): Buffer {
    assertSafeId(spaceId, 'spaceId');
    const normSha = assertSafeSha256(sha256);
    this.identity.resolveExecutionContext(actorUserId, spaceId);
    const bytes = this.readSpaceBlobVerified(spaceId, normSha);
    if (!bytes) {
      throw new AppError({
        code: 'BUNDLE_NOT_FOUND',
        status: 404,
        message: `Attachment blob ${normSha} not found`,
      });
    }
    return bytes;
  }

  private collectSessionEventsAndAttachments(
    spaceId: string,
    rawEvents: Array<typeof spaceSessionEvents.$inferSelect>,
    extraAttachments?: ExportSessionOptions['attachments'],
  ) {
    const blobsMap = new Map<string, Buffer>();
    const manifestAttachments: BundleAttachmentManifestEntry[] = [];
    const manifestAttachmentKeys = new Set<string>();

    type AttachmentCandidate = {
      attachmentId?: string;
      sha256?: string;
      kind?: 'image' | 'file';
      type?: string;
      mediaType?: string;
      mimeType?: string;
      width?: number;
      height?: number;
      originalName?: string;
      fileName?: string;
      name?: string;
      contentBase64?: string;
    };

    const extractAttachmentSha256 = (att: AttachmentCandidate): string => {
      if (typeof att.sha256 === 'string' && att.sha256.length > 0) {
        return assertSafeSha256(att.sha256);
      }
      if (typeof att.attachmentId === 'string') {
        const match = HARNESS_SHA256_ATTACHMENT_ID_RE.exec(att.attachmentId);
        if (match?.[1]) {
          return assertSafeSha256(match[1].toLowerCase());
        }
      }
      return '';
    };

    const registerAttachment = (att: AttachmentCandidate) => {
      let resolvedSha = extractAttachmentSha256(att);
      const hasInlineBytes = typeof att.contentBase64 === 'string' && att.contentBase64.length > 0;
      if (!hasInlineBytes && !resolvedSha) {
        return;
      }

      const rawMediaType = att.mediaType ?? att.mimeType;
      const isImage =
        att.kind === 'image' ||
        (att.kind !== 'file' &&
          (att.type === 'image' ||
            att.type === 'image/offload' ||
            (typeof rawMediaType === 'string' && rawMediaType.startsWith('image/'))));
      const kind: 'image' | 'file' = isImage ? 'image' : 'file';
      const mediaType =
        rawMediaType || (kind === 'image' ? 'image/png' : 'application/octet-stream');
      if (kind === 'image' && !ALLOWED_IMAGE_MEDIA_TYPES.has(mediaType)) {
        throw new AppError({
          code: 'VALIDATION_ERROR',
          status: 400,
          message: `Unsupported image mediaType: ${mediaType}`,
        });
      }

      let bytes: Buffer | null = null;
      if (hasInlineBytes && att.contentBase64) {
        bytes = decodeStrictBase64(att.contentBase64, 'attachment.contentBase64');
        const actualSha = sha256Hex(bytes);
        if (resolvedSha && !sha256EqualHex(actualSha, resolvedSha)) {
          throw new AppError({
            code: 'VALIDATION_ERROR',
            status: 400,
            message: 'Attachment SHA-256 mismatch during export',
          });
        }
        resolvedSha = actualSha;
      } else if (resolvedSha) {
        bytes = blobsMap.get(resolvedSha) ?? this.readSpaceBlobVerified(spaceId, resolvedSha);
      }

      if (!bytes || !resolvedSha) {
        return;
      }

      if (!blobsMap.has(resolvedSha)) {
        blobsMap.set(resolvedSha, bytes);
      }

      const rawName = att.originalName ?? att.fileName ?? att.name;
      const safeName = rawName
        ? basename(rawName.replace(/\\/g, '/')).replace(/\0/g, '') || undefined
        : undefined;
      const finalAttachmentId =
        att.attachmentId && SAFE_ATTACHMENT_ID_RE.test(att.attachmentId)
          ? att.attachmentId
          : newId('att');
      const dedupeKey = `${finalAttachmentId}::${resolvedSha}`;
      if (manifestAttachmentKeys.has(dedupeKey)) {
        return;
      }
      manifestAttachmentKeys.add(dedupeKey);

      manifestAttachments.push({
        attachmentId: finalAttachmentId,
        sha256: resolvedSha,
        kind,
        mediaType,
        bytes: bytes.byteLength,
        ...(att.width ? { width: att.width } : {}),
        ...(att.height ? { height: att.height } : {}),
        ...(safeName ? { originalName: safeName } : {}),
        storageMode: 'bundled',
      });
    };

    const scanRecordForAttachments = (rec: Record<string, unknown>, eventType: string) => {
      if (Array.isArray(rec.attachments)) {
        for (const item of rec.attachments) {
          if (item && typeof item === 'object' && !Array.isArray(item)) {
            registerAttachment(item as AttachmentCandidate);
          }
        }
      }
      if (rec.attachment && typeof rec.attachment === 'object' && !Array.isArray(rec.attachment)) {
        registerAttachment(rec.attachment as AttachmentCandidate);
      }
      for (const arrayField of ['parts', 'content'] as const) {
        const items = rec[arrayField];
        if (!Array.isArray(items)) continue;
        for (const item of items) {
          if (!item || typeof item !== 'object' || Array.isArray(item)) continue;
          const partRec = item as Record<string, unknown>;
          registerAttachment(partRec as AttachmentCandidate);
          if (partRec.attachment && typeof partRec.attachment === 'object' && !Array.isArray(partRec.attachment)) {
            registerAttachment({ ...(partRec.attachment as AttachmentCandidate),
              kind: partRec.type === 'file' ? 'file' : partRec.type === 'image' ? 'image' : undefined });
          }
          if (partRec.source && typeof partRec.source === 'object' && !Array.isArray(partRec.source)) {
            registerAttachment({
              ...(partRec as AttachmentCandidate),
              ...(partRec.source as AttachmentCandidate),
            });
          }
        }
      }
      if (
        eventType === 'image/offload' ||
        typeof rec.attachmentId === 'string' ||
        typeof rec.sha256 === 'string'
      ) {
        registerAttachment({
          ...(rec as AttachmentCandidate),
          kind: eventType === 'image/offload' ? 'image' : (rec.kind as 'image' | 'file' | undefined),
        });
      }
    };

    if (extraAttachments) {
      for (const att of extraAttachments) {
        registerAttachment(att);
      }
    }

    const positions = new Map(rawEvents.map((row, index) => [row.seq, index]));
    const normalizedEvents = rawEvents.map((row, index) => {
      const parsedData = JSON.parse(row.dataJson) as unknown;
      if (parsedData && typeof parsedData === 'object' && !Array.isArray(parsedData)) {
        scanRecordForAttachments(parsedData as Record<string, unknown>, row.type);
      }

      const isSurface = SURFACE_EVENT_TYPES.has(row.type);
      let surfaceOp = row.surfaceOpJson ? (JSON.parse(row.surfaceOpJson) as unknown) : undefined;
      if (isSurface && surfaceOp === undefined) {
        surfaceOp = 'append';
      }
      if (!isSurface) {
        surfaceOp = undefined;
      }

      return {
        type: row.type,
        seq: index,
        time: row.createdAtMs,
        ...eventLinks({ type: row.type, seq: row.seq, surfaceOp,
          sourceEventSeqs: row.sourceEventSeqsJson ? JSON.parse(row.sourceEventSeqsJson) : undefined }, positions),
        ...(row.ignorable ? { ignorable: true } : {}),
        data: sanitizeEventDataForExport(parsedData, row.type),
      };
    });

    return { normalizedEvents, manifestAttachments, blobsMap };
  }

  exportSession(
    actorUserId: string,
    spaceId: string,
    sessionId: string,
    options: ExportSessionOptions = {},
  ): ExportedBundleV1 {
    assertSafeId(spaceId, 'spaceId');
    assertSafeId(sessionId, 'sessionId');
    const execCtx = this.identity.resolveExecutionContext(actorUserId, spaceId);
    this.subscriptionService?.assertBundleAllowed(execCtx.executionOwnerId, 0);

    const sessionRow = this.db
      .select()
      .from(spaceSessions)
      .where(and(eq(spaceSessions.id, sessionId), eq(spaceSessions.spaceId, spaceId)))
      .get();
    if (!sessionRow || sessionRow.visibilityState === 'staging') {
      throw new AppError({
        code: 'BUNDLE_NOT_FOUND',
        status: 404,
        message: `Session ${sessionId} not found in space ${spaceId}`,
      });
    }

    const rawEvents = this.db
      .select()
      .from(spaceSessionEvents)
      .where(eq(spaceSessionEvents.sessionId, sessionId))
      .orderBy(asc(spaceSessionEvents.seq))
      .all()
      .filter((r) => r.type !== 'assistant/chunk');

    const { normalizedEvents, manifestAttachments, blobsMap } =
      this.collectSessionEventsAndAttachments(spaceId, rawEvents, options.attachments);

    const ndjsonText =
      normalizedEvents.length === 0
        ? ''
        : `${normalizedEvents.map((evt) => JSON.stringify(evt)).join('\n')}\n`;
    const uncompressedBuf = Buffer.from(ndjsonText, 'utf8');
    const compressedBuf = gzipSync(uncompressedBuf);
    const sha256Uncompressed = sha256Hex(uncompressedBuf);
    const sha256Compressed = sha256Hex(compressedBuf);

    const logicalRepoKey =
      options.workspaceRef?.logicalRepoKey ?? sessionRow.logicalRepoKey ?? undefined;
    const branch = options.workspaceRef?.branch ?? sessionRow.branch ?? undefined;
    const inferredMode: BundleManifestV1['workspaceRef']['mode'] =
      options.workspaceRef?.mode ??
      (logicalRepoKey && branch
        ? 'git-repo'
        : logicalRepoKey || sessionRow.workspaceId
          ? 'logical-folder'
          : 'no-directory');

    const relativeSubdir = options.workspaceRef?.relativeSubdir ?? '.';
    assertSafeRelativeSubdir(relativeSubdir);

    const legacyCwdHint = options.workspaceRef?.legacyCwdHint
      ? sanitizeHostPathString(options.workspaceRef.legacyCwdHint)
      : undefined;

    const now = Date.now();
    const manifest: BundleManifestV1 = {
      bundleVersion: '1.0',
      sessionId: sessionRow.id,
      spaceId,
      title: sessionRow.title,
      createdAtMs: sessionRow.createdAtMs,
      exportedAtMs: now,
      sourceRuntime: {
        kind: 'cloud',
        os: process.platform,
        arch: process.arch,
        harnessFormatVersion: 4,
        clientVersion: this.config.minClientVersion,
      },
      workspaceRef: {
        mode: inferredMode,
        ...(logicalRepoKey ? { logicalRepoKey } : {}),
        ...(options.workspaceRef?.gitRemoteUrl
          ? { gitRemoteUrl: options.workspaceRef.gitRemoteUrl }
          : {}),
        ...(branch ? { branch } : {}),
        ...(options.workspaceRef?.baseCommitSha
          ? { baseCommitSha: options.workspaceRef.baseCommitSha }
          : {}),
        ...(inferredMode !== 'no-directory' ? { relativeSubdir } : {}),
        ...(legacyCwdHint ? { legacyCwdHint } : {}),
      },
      lineage: {
        origin: 'primary',
        parentSessionId: null,
        isSeeded: false,
        inheritedEventCount: 0,
        delegationDepth: 0,
        agentPreset: null,
      },
      ...(options.modelContext ? { modelContext: options.modelContext } : {}),
      eventsDigest: {
        codec: 'gzip',
        sha256Uncompressed,
        sha256Compressed,
        uncompressedBytes: uncompressedBuf.byteLength,
        compressedBytes: compressedBuf.byteLength,
        eventCount: normalizedEvents.length,
        firstSeq: normalizedEvents.length > 0 ? 0 : null,
        lastSeq: normalizedEvents.length > 0 ? normalizedEvents.length - 1 : null,
      },
      attachments: manifestAttachments,
    };

    const bundleSha256 = computeBundleSha256(manifest);
    const eventsGzipBase64 = compressedBuf.toString('base64');
    const blobs: Record<string, string> = {};
    const manifestJson = JSON.stringify(manifest);
    const nonBlobBytes = compressedBuf.byteLength + Buffer.byteLength(manifestJson, 'utf8');
    let totalBytes = nonBlobBytes;
    for (const [sha, buf] of blobsMap.entries()) {
      blobs[sha] = buf.toString('base64');
      totalBytes += buf.byteLength;
    }

    const bundleId = newId('bnd');
    const newlyWrittenShas: string[] = [];
    try {
      this.db.transaction(
        (tx) => {
          const trackedInTx = this.findTrackedBlobShas(spaceId, Array.from(blobsMap.keys()), tx);
          let newBlobBytesInTx = 0;
          for (const [sha, buf] of blobsMap.entries()) {
            if (!trackedInTx.has(sha)) {
              newBlobBytesInTx += buf.byteLength;
            }
          }
          this.subscriptionService?.assertBundleAllowedInTx(
            tx,
            execCtx.executionOwnerId,
            nonBlobBytes + newBlobBytesInTx,
          );
          this.upsertSpaceBlobRecords(tx, spaceId, execCtx.executionOwnerId, blobsMap, now);
          tx.insert(sessionBundles)
            .values({
              id: bundleId,
              spaceId,
              sessionId: sessionRow.id,
              actorUserId: execCtx.actorUserId,
              executionOwnerId: execCtx.executionOwnerId,
              bundleVersion: '1.0',
              bundleSha256,
              manifestJson,
              eventsGzipBase64,
              attachmentsJson: JSON.stringify(manifestAttachments),
              byteSize: totalBytes,
              createdAtMs: now,
            })
            .run();

          for (const [sha, buf] of blobsMap.entries()) {
            const alreadyVerifiedOnDisk =
              this.readSpaceBlobVerified(spaceId, sha)?.equals(buf) === true;
            if (alreadyVerifiedOnDisk) continue;
            const blobPath = this.resolveSpaceBlobPath(spaceId, sha);
            const existedBeforeWrite = existsSync(blobPath);
            try {
              this.writeSpaceBlobAtomic(spaceId, sha, buf);
            } finally {
              if (!trackedInTx.has(sha) && !existedBeforeWrite && existsSync(blobPath)) {
                newlyWrittenShas.push(sha);
              }
            }
          }
        },
        { behavior: 'immediate' },
      );
    } catch (err) {
      try {
        this.cleanupUnreferencedBlobs(spaceId, newlyWrittenShas);
      } catch {
        // Ignore orphan cleanup failure so original DB/IO error propagates
      }
      throw err;
    }

    return {
      bundleId,
      bundleVersion: '1.0',
      spaceId,
      sessionId: sessionRow.id,
      bundleSha256,
      manifest,
      eventsCodec: 'gzip',
      eventsGzipBase64,
      blobs,
      byteSize: totalBytes,
      createdAtMs: now,
      source: 'control-plane-db',
      tailSeq: manifest.eventsDigest.lastSeq,
      rootDigest: bundleSha256,
    };
  }

  /**
   * Export live session history and attachment blobs directly from an active upstream sandbox
   * (resolves P0-1 where reading stale `space_session_events` loses newly appended cloud turns).
   * Returns `null` only when the upstream runtime does not support `/_wisle/sessions/export-active`
   * (HTTP 404 without SESSION_NOT_FOUND), allowing callers to decide whether DB fallback is permitted.
   */
  async exportActiveSessionFromUpstream(params: {
    actorUserId: string;
    spaceId: string;
    sessionId: string;
    upstreamBaseUrl: string;
    internalToken?: string;
    options?: ExportActiveSessionOptions;
    fetchImpl?: typeof fetch;
    requireUpstreamSupport?: boolean;
  }): Promise<ExportedBundleV1 | null> {
    const {
      actorUserId,
      spaceId,
      sessionId,
      upstreamBaseUrl,
      internalToken,
      options = {},
      fetchImpl,
      requireUpstreamSupport = true,
    } = params;
    assertSafeId(spaceId, 'spaceId');
    assertSafeId(sessionId, 'sessionId');
    const execCtx = this.identity.resolveExecutionContext(actorUserId, spaceId);
    this.subscriptionService?.assertBundleAllowed(execCtx.executionOwnerId, 0);

    const existingRow = this.db
      .select()
      .from(spaceSessions)
      .where(and(eq(spaceSessions.id, sessionId), eq(spaceSessions.spaceId, spaceId)))
      .get();
    if (existingRow?.visibilityState === 'staging') {
      throw new AppError({
        code: 'BUNDLE_NOT_FOUND',
        status: 404,
        message: `Session ${sessionId} not found in space ${spaceId}`,
      });
    }

    const upstreamRes = await exportActiveSessionFromSandbox({
      upstreamBaseUrl,
      spaceId,
      sessionId,
      actorUserId: execCtx.actorUserId,
      executionOwnerId: execCtx.executionOwnerId,
      internalToken,
      upToSeq: options.upToSeq,
      freezeOperationId: options.freezeOperationId,
      includeWorkspace: options.includeWorkspace,
      fetchImpl,
    });

    if (upstreamRes.outcome === 'unsupported') {
      if (requireUpstreamSupport) {
        throw new AppError({
          code: 'RUNTIME_UNAVAILABLE',
          status: 502,
          message: `Space ${spaceId} upstream does not support active session export`,
        });
      }
      return null;
    }

    if (upstreamRes.outcome === 'not_found') {
      throw new AppError({
        code: 'BUNDLE_NOT_FOUND',
        status: 404,
        message: `Active session ${sessionId} not found in upstream runtime for space ${spaceId}`,
      });
    }

    return this.buildActiveExport({
      execCtx,
      spaceId,
      sessionId,
      existingRow,
      exported: upstreamRes.data,
      options,
    });
  }

  /** Switch downloads already have a durable source. Build the same verified
   * wire payload without charging quota for an extra copy in bundle storage. */
  exportFrozenSource(
    actorUserId: string, spaceId: string, sessionId: string, exported: ActiveUpstreamExportResult,
  ): ExportedBundleV1 {
    const execCtx = this.identity.resolveExecutionContext(actorUserId, spaceId, { requireWrite: true });
    const existingRow = this.db.select().from(spaceSessions)
      .where(and(eq(spaceSessions.id, sessionId), eq(spaceSessions.spaceId, spaceId))).get();
    if (exported.sessionId !== sessionId || exported.rawSessionId !== sessionId ||
        exported.eventCount !== exported.events.length || exported.attachmentCount !== exported.attachments.length ||
        exported.tailSeq !== exported.events.length - 1 || exported.events.some((e, i) => e.seq !== i)) {
      throw new AppError({ code: 'VERIFICATION_FAILED', status: 422, message: 'Incomplete upstream snapshot' });
    }
    return this.buildActiveExport({ execCtx, spaceId, sessionId, exported, existingRow,
      options: { includeWorkspace: true }, transient: true });
  }

  private buildActiveExport(params: {
    transient?: boolean;
    execCtx: { actorUserId: string; executionOwnerId: string };
    spaceId: string;
    sessionId: string;
    existingRow: typeof spaceSessions.$inferSelect | undefined;
    exported: ActiveUpstreamExportResult;
    options: ExportActiveSessionOptions;
  }): ExportedBundleV1 {
    const { execCtx, spaceId, sessionId, existingRow, exported, options } = params;
    const now = Date.now();
    const blobsMap = new Map<string, Buffer>();
    const manifestAttachments: BundleAttachmentManifestEntry[] = [];
    const manifestAttachmentKeys = new Set<string>();

    for (const [rawSha, b64] of Object.entries(exported.blobs)) {
      const normSha = assertSafeSha256(rawSha, 'upstream.blobs key');
      const bytes = decodeStrictBase64(b64, `upstream.blobs[${normSha}]`);
      if (!sha256EqualHex(sha256Hex(bytes), normSha)) {
        throw new AppError({
          code: 'VERIFICATION_FAILED',
          status: 502,
          message: `Upstream active export attachment blob ${normSha} failed SHA-256 verification`,
        });
      }
      blobsMap.set(normSha, bytes);
    }

    const addAttachment = (att: {
      attachmentId?: string;
      sha256?: string;
      kind: 'image' | 'file';
      mediaType: string;
      bytes?: number;
      width?: number;
      height?: number;
      originalName?: string;
      contentBase64?: string;
    }) => {
      let resolvedSha = att.sha256 ? assertSafeSha256(att.sha256) : '';
      let bytes: Buffer | null = null;
      if (typeof att.contentBase64 === 'string' && att.contentBase64.length > 0) {
        bytes = decodeStrictBase64(att.contentBase64, 'attachment.contentBase64');
        const actualSha = sha256Hex(bytes);
        if (resolvedSha && !sha256EqualHex(actualSha, resolvedSha)) {
          throw new AppError({
            code: 'VERIFICATION_FAILED',
            status: 502,
            message: `Attachment ${resolvedSha} SHA-256 mismatch during active export`,
          });
        }
        resolvedSha = actualSha;
        blobsMap.set(resolvedSha, bytes);
      } else if (resolvedSha) {
        bytes = blobsMap.get(resolvedSha) ?? this.readSpaceBlobVerified(spaceId, resolvedSha);
        if (bytes && !blobsMap.has(resolvedSha)) {
          blobsMap.set(resolvedSha, bytes);
        }
      }
      if (!resolvedSha || !bytes) {
        throw new AppError({
          code: 'VERIFICATION_FAILED',
          status: 502,
          message: `Upstream active export missing attachment blob ${resolvedSha || '<unknown>'}`,
        });
      }
      if (att.kind === 'image' && !ALLOWED_IMAGE_MEDIA_TYPES.has(att.mediaType)) {
        throw new AppError({
          code: 'VALIDATION_ERROR',
          status: 400,
          message: `Unsupported image mediaType: ${att.mediaType}`,
        });
      }
      const safeName = att.originalName
        ? basename(att.originalName.replace(/\\/g, '/')).replace(/\0/g, '') || undefined
        : undefined;
      const finalAttachmentId =
        att.attachmentId && SAFE_ATTACHMENT_ID_RE.test(att.attachmentId)
          ? att.attachmentId
          : `sha256:${resolvedSha}`;
      const dedupeKey = `${finalAttachmentId}::${resolvedSha}`;
      if (manifestAttachmentKeys.has(dedupeKey)) return;
      manifestAttachmentKeys.add(dedupeKey);
      manifestAttachments.push({
        attachmentId: finalAttachmentId,
        sha256: resolvedSha,
        kind: att.kind,
        mediaType: att.mediaType,
        bytes: bytes.byteLength,
        ...(att.width ? { width: att.width } : {}),
        ...(att.height ? { height: att.height } : {}),
        ...(safeName ? { originalName: safeName } : {}),
        storageMode: 'bundled',
      });
    };

    for (const att of exported.attachments) {
      addAttachment(att);
    }
    if (options.attachments) {
      for (const att of options.attachments) {
        addAttachment(att);
      }
    }

    const filteredEvents = exported.events
      .filter((evt) => params.transient || evt.type !== 'assistant/chunk')
      .sort((a, b) => a.seq - b.seq);
    const positions = new Map(filteredEvents.map((evt, index) => [evt.seq, index]));
    const normalizedEvents = filteredEvents.map((evt, index) => {
      const isSurface = SURFACE_EVENT_TYPES.has(evt.type);
      let surfaceOp = evt.surfaceOp;
      if (isSurface && surfaceOp === undefined) {
        surfaceOp = 'append';
      }
      if (!isSurface) {
        surfaceOp = undefined;
      }
      return {
        type: evt.type,
        seq: index,
        time: evt.time,
        ...eventLinks({ ...evt, surfaceOp }, positions),
        ...(evt.ignorable ? { ignorable: true } : {}),
        data: sanitizeEventDataForExport(evt.data, evt.type),
      };
    });

    const ndjsonText =
      normalizedEvents.length === 0
        ? ''
        : `${normalizedEvents.map((evt) => JSON.stringify(evt)).join('\n')}\n`;
    const uncompressedBuf = Buffer.from(ndjsonText, 'utf8');
    const compressedBuf = gzipSync(uncompressedBuf);
    const sha256Uncompressed = sha256Hex(uncompressedBuf);
    const sha256Compressed = sha256Hex(compressedBuf);

    const logicalRepoKey =
      options.workspaceRef?.logicalRepoKey ?? existingRow?.logicalRepoKey ?? undefined;
    const branch = options.workspaceRef?.branch ?? existingRow?.branch ?? undefined;
    const inferredMode: BundleManifestV1['workspaceRef']['mode'] =
      options.workspaceRef?.mode ??
      (logicalRepoKey && branch
        ? 'git-repo'
        : logicalRepoKey || exported.workspaceSnapshot || existingRow?.workspaceId
          ? 'logical-folder'
          : 'no-directory');
    const relativeSubdir = options.workspaceRef?.relativeSubdir ?? '.';
    assertSafeRelativeSubdir(relativeSubdir);
    const legacyCwdHint = options.workspaceRef?.legacyCwdHint
      ? sanitizeHostPathString(options.workspaceRef.legacyCwdHint)
      : exported.cwd
        ? sanitizeHostPathString(exported.cwd)
        : undefined;

    const lineage = exported.lineage ?? {};
    const manifest: BundleManifestV1 = {
      bundleVersion: '1.0',
      sessionId,
      spaceId,
      title: exported.title || existingRow?.title || 'Cloud Session',
      createdAtMs: exported.createdAtMs || existingRow?.createdAtMs || now,
      exportedAtMs: now,
      sourceRuntime: {
        kind: 'cloud',
        os: process.platform,
        arch: process.arch,
        harnessFormatVersion: 4,
        clientVersion: this.config.minClientVersion,
      },
      workspaceRef: {
        mode: inferredMode,
        ...(logicalRepoKey ? { logicalRepoKey } : {}),
        ...(options.workspaceRef?.gitRemoteUrl
          ? { gitRemoteUrl: options.workspaceRef.gitRemoteUrl }
          : {}),
        ...(branch ? { branch } : {}),
        ...(options.workspaceRef?.baseCommitSha
          ? { baseCommitSha: options.workspaceRef.baseCommitSha }
          : {}),
        ...(inferredMode !== 'no-directory' ? { relativeSubdir } : {}),
        ...(legacyCwdHint ? { legacyCwdHint } : {}),
      },
      lineage: {
        origin: typeof lineage.origin === 'string' && lineage.origin ? lineage.origin : 'primary',
        parentSessionId:
          typeof lineage.parentSessionId === 'string' ? lineage.parentSessionId : null,
        isSeeded: Boolean(lineage.isSeeded),
        inheritedEventCount:
          typeof lineage.inheritedEventCount === 'number' ? lineage.inheritedEventCount : 0,
        delegationDepth:
          typeof lineage.delegationDepth === 'number' ? lineage.delegationDepth : 0,
        agentPreset: typeof lineage.agentPreset === 'string' ? lineage.agentPreset : null,
      },
      ...(options.modelContext ? { modelContext: options.modelContext } : {}),
      eventsDigest: {
        codec: 'gzip',
        sha256Uncompressed,
        sha256Compressed,
        uncompressedBytes: uncompressedBuf.byteLength,
        compressedBytes: compressedBuf.byteLength,
        eventCount: normalizedEvents.length,
        firstSeq: normalizedEvents.length > 0 ? 0 : null,
        lastSeq: normalizedEvents.length > 0 ? normalizedEvents.length - 1 : null,
      },
      attachments: manifestAttachments,
    };

    const bundleSha256 = computeBundleSha256(manifest);
    const eventsGzipBase64 = compressedBuf.toString('base64');
    const blobs: Record<string, string> = {};
    const manifestJson = JSON.stringify(manifest);
    const nonBlobBytes = compressedBuf.byteLength + Buffer.byteLength(manifestJson, 'utf8');
    let totalBytes = nonBlobBytes;
    for (const [sha, buf] of blobsMap.entries()) {
      blobs[sha] = buf.toString('base64');
      totalBytes += buf.byteLength;
    }

    const bundleId = newId(params.transient ? 'cold' : 'bnd');
    const newlyWrittenShas: string[] = [];
    try {
      if (!params.transient) this.db.transaction(
        (tx) => {
          const trackedInTx = this.findTrackedBlobShas(spaceId, Array.from(blobsMap.keys()), tx);
          let newBlobBytesInTx = 0;
          for (const [sha, buf] of blobsMap.entries()) {
            if (!trackedInTx.has(sha)) {
              newBlobBytesInTx += buf.byteLength;
            }
          }
          this.subscriptionService?.assertBundleAllowedInTx(
            tx,
            execCtx.executionOwnerId,
            nonBlobBytes + newBlobBytesInTx,
          );
          this.upsertSpaceBlobRecords(tx, spaceId, execCtx.executionOwnerId, blobsMap, now);
          tx.insert(sessionBundles)
            .values({
              id: bundleId,
              spaceId,
              sessionId,
              actorUserId: execCtx.actorUserId,
              executionOwnerId: execCtx.executionOwnerId,
              bundleVersion: '1.0',
              bundleSha256,
              manifestJson,
              eventsGzipBase64,
              attachmentsJson: JSON.stringify(manifestAttachments),
              byteSize: totalBytes,
              createdAtMs: now,
            })
            .run();

          for (const [sha, buf] of blobsMap.entries()) {
            const alreadyVerifiedOnDisk =
              this.readSpaceBlobVerified(spaceId, sha)?.equals(buf) === true;
            if (alreadyVerifiedOnDisk) continue;
            const blobPath = this.resolveSpaceBlobPath(spaceId, sha);
            const existedBeforeWrite = existsSync(blobPath);
            try {
              this.writeSpaceBlobAtomic(spaceId, sha, buf);
            } finally {
              if (!trackedInTx.has(sha) && !existedBeforeWrite && existsSync(blobPath)) {
                newlyWrittenShas.push(sha);
              }
            }
          }
        },
        { behavior: 'immediate' },
      );
    } catch (err) {
      try {
        this.cleanupUnreferencedBlobs(spaceId, newlyWrittenShas);
      } catch {
        // Ignore orphan cleanup failure
      }
      throw err;
    }

    return {
      bundleId,
      bundleVersion: '1.0',
      spaceId,
      sessionId,
      bundleSha256,
      manifest,
      eventsCodec: 'gzip',
      eventsGzipBase64,
      blobs,
      byteSize: totalBytes,
      createdAtMs: now,
      source: 'active-upstream',
      tailSeq: exported.tailSeq,
      rootDigest: exported.rootDigest || bundleSha256,
      cwd: exported.cwd,
      frozen: exported.frozen,
      ...(exported.freezeOperationId !== undefined
        ? { freezeOperationId: exported.freezeOperationId }
        : {}),
      ...(exported.workspaceSnapshot
        ? { workspaceSnapshot: exported.workspaceSnapshot }
        : {}),
    };
  }

  importSession(
    actorUserId: string,
    spaceId: string,
    input: ImportBundleInput,
    options?: {
      suppressMuxEmit?: boolean;
      targetMeta?: CloudTargetMetadata;
      sessionIdOverride?: string;
      visibilityState?: SessionVisibilityState;
      ownerTag?: string | null;
      botId?: string | null;
      logicalChatId?: string | null;
      generation?: number;
      activeHostKind?: string | null;
      activeHostId?: string | null;
      targetInstanceId?: string | null;
      leaseEpoch?: number;
      currentRootDigest?: string | null;
      targetCwd?: string | null;
    },
  ): {
    session: SpaceSessionView;
    sessionId: string;
    bundleId: string;
    bundleSha256: string;
    importedEventCount: number;
    importedAttachmentCount: number;
    manifest: BundleManifestV1;
  } {
    assertSafeId(spaceId, 'spaceId');
    const execCtx = this.identity.resolveExecutionContext(actorUserId, spaceId, {
      requireWrite: true,
    });
    if (this.config.billingEnabled) {
      this.subscriptionService?.assertBundleAllowed(execCtx.executionOwnerId, 0);
      const allowIncludedZeroBalance = Boolean(
        !this.config.paidBillingEnabled ||
          (this.config.subscriptionEnforce &&
            this.subscriptionService?.hasActiveIncludedMinutes(execCtx.executionOwnerId)),
      );
      this.billingService?.assertQuotaAvailable(execCtx.executionOwnerId, 0, {
        allowZeroBalanceForIncludedPlan: allowIncludedZeroBalance,
      });
    }

    const expectedBundleSha = assertSafeSha256(input.bundleSha256, 'bundleSha256');
    const manifest = ManifestSchema.parse(input.manifest) as BundleManifestV1;

    if (manifest.workspaceRef.relativeSubdir !== undefined) {
      assertSafeRelativeSubdir(manifest.workspaceRef.relativeSubdir);
    }
    if (manifest.workspaceRef.legacyCwdHint?.includes('\0')) {
      throw new AppError({
        code: 'VALIDATION_ERROR',
        status: 400,
        message: 'Invalid null byte in workspaceRef.legacyCwdHint',
      });
    }

    const computedOuterSha = computeBundleSha256(manifest);
    if (!sha256EqualHex(computedOuterSha, expectedBundleSha)) {
      throw new AppError({
        code: 'VALIDATION_ERROR',
        status: 400,
        message: 'Bundle overall SHA-256 verification failed',
      });
    }

    const rawEventsBase64 = input.eventsGzipBase64 ?? input.eventsBase64;
    if (typeof rawEventsBase64 !== 'string') {
      throw new AppError({
        code: 'VALIDATION_ERROR',
        status: 400,
        message: 'eventsGzipBase64 (or eventsBase64) is required',
      });
    }
    const compressedBuf = decodeStrictBase64(rawEventsBase64, 'eventsGzipBase64');
    if (compressedBuf.byteLength > this.config.maxBundleBytes) {
      throw new AppError({
        code: 'VALIDATION_ERROR',
        status: 413,
        message: `Compressed bundle events exceed limit of ${this.config.maxBundleBytes} bytes`,
      });
    }
    if (
      compressedBuf.byteLength !== manifest.eventsDigest.compressedBytes ||
      !sha256EqualHex(sha256Hex(compressedBuf), manifest.eventsDigest.sha256Compressed)
    ) {
      throw new AppError({
        code: 'VALIDATION_ERROR',
        status: 400,
        message: 'Bundle events compressed SHA-256 or size mismatch',
      });
    }

    let uncompressedBuf: Buffer;
    try {
      uncompressedBuf =
        manifest.eventsDigest.codec === 'zstd'
          ? zstdDecompressSync(compressedBuf, {
              maxOutputLength: this.config.maxBundleUncompressedBytes,
            })
          : gunzipSync(compressedBuf, {
              maxOutputLength: this.config.maxBundleUncompressedBytes,
            });
    } catch {
      throw new AppError({
        code: 'VALIDATION_ERROR',
        status: 400,
        message: `Failed to decompress ${manifest.eventsDigest.codec} session event stream`,
      });
    }

    if (
      uncompressedBuf.byteLength !== manifest.eventsDigest.uncompressedBytes ||
      !sha256EqualHex(sha256Hex(uncompressedBuf), manifest.eventsDigest.sha256Uncompressed)
    ) {
      throw new AppError({
        code: 'VALIDATION_ERROR',
        status: 400,
        message: 'Bundle events uncompressed SHA-256 or size mismatch',
      });
    }

    const ndjsonText = uncompressedBuf.toString('utf8');
    const rawLines = ndjsonText
      .split('\n')
      .map((l) => l.trim())
      .filter((l) => l.length > 0);

    if (rawLines.length !== manifest.eventsDigest.eventCount) {
      throw new AppError({
        code: 'VALIDATION_ERROR',
        status: 400,
        message: `Event count mismatch: manifest specifies ${manifest.eventsDigest.eventCount}, got ${rawLines.length}`,
      });
    }
    if (rawLines.length === 0) {
      if (manifest.eventsDigest.firstSeq !== null || manifest.eventsDigest.lastSeq !== null) {
        throw new AppError({
          code: 'VALIDATION_ERROR',
          status: 400,
          message: 'Empty event log must have null firstSeq and lastSeq',
        });
      }
    } else if (
      manifest.eventsDigest.firstSeq !== 0 ||
      manifest.eventsDigest.lastSeq !== rawLines.length - 1
    ) {
      throw new AppError({
        code: 'VALIDATION_ERROR',
        status: 400,
        message: 'eventsDigest firstSeq/lastSeq mismatch',
      });
    }

    const parsedEvents: Array<{
      type: string;
      seq: number;
      time: number;
      data: unknown;
      surfaceOp?: unknown;
      sourceEventSeqs?: number[];
      ignorable: boolean;
    }> = [];

    for (let i = 0; i < rawLines.length; i += 1) {
      let evt: unknown;
      try {
        evt = JSON.parse(rawLines[i]!);
      } catch {
        throw new AppError({
          code: 'VALIDATION_ERROR',
          status: 400,
          message: `Malformed JSON event at line ${i}`,
        });
      }
      if (!evt || typeof evt !== 'object' || Array.isArray(evt)) {
        throw new AppError({
          code: 'VALIDATION_ERROR',
          status: 400,
          message: `Session event at line ${i} must be an object`,
        });
      }
      const rec = evt as Record<string, unknown>;
      if (typeof rec.type !== 'string' || rec.type.length === 0) {
        throw new AppError({
          code: 'VALIDATION_ERROR',
          status: 400,
          message: `Session event at line ${i} missing type`,
        });
      }
      if (rec.seq !== i) {
        throw new AppError({
          code: 'VALIDATION_ERROR',
          status: 400,
          message: `Non-contiguous session event seq at line ${i}: expected ${i}, got ${String(rec.seq)}`,
        });
      }
      if (typeof rec.time !== 'number' || !Number.isFinite(rec.time)) {
        throw new AppError({
          code: 'VALIDATION_ERROR',
          status: 400,
          message: `Session event at line ${i} missing valid time`,
        });
      }
      if (!('data' in rec) || rec.data === undefined) {
        throw new AppError({
          code: 'VALIDATION_ERROR',
          status: 400,
          message: `Session event at line ${i} missing data`,
        });
      }

      const isSurface = SURFACE_EVENT_TYPES.has(rec.type);
      const hasSurfaceOp = 'surfaceOp' in rec && rec.surfaceOp !== undefined && rec.surfaceOp !== null;
      if (isSurface && !hasSurfaceOp) {
        throw new AppError({
          code: 'VALIDATION_ERROR',
          status: 400,
          message: `Surface event '${rec.type}' at seq ${i} must carry surfaceOp`,
        });
      }
      if (!isSurface && hasSurfaceOp) {
        throw new AppError({
          code: 'VALIDATION_ERROR',
          status: 400,
          message: `Non-surface event '${rec.type}' at seq ${i} must not carry surfaceOp`,
        });
      }

      const ignorable = rec.ignorable === true;
      if (!KNOWN_SESSION_EVENT_TYPES.has(rec.type) && !ignorable) {
        throw new AppError({
          code: 'VALIDATION_ERROR',
          status: 400,
          message: `Unknown non-ignorable session event type: ${rec.type}`,
        });
      }

      parsedEvents.push({
        type: rec.type,
        seq: i,
        time: Math.trunc(rec.time),
        data: rec.data,
        ...eventLinks({ type: rec.type, seq: i, surfaceOp: hasSurfaceOp ? rec.surfaceOp : undefined,
          sourceEventSeqs: rec.sourceEventSeqs }),
        ignorable,
      });
    }

    validateReplacements(parsedEvents);

    // Decode & verify all inline attachment blobs first (and support pre-uploaded Space CAS blobs).
    const providedBlobs = new Map<string, Buffer>();
    if (input.blobs) {
      for (const [rawKey, b64] of Object.entries(input.blobs)) {
        const keySha = assertSafeSha256(rawKey, 'blobs key');
        const bytes = decodeStrictBase64(b64, `blobs[${keySha}]`);
        if (!sha256EqualHex(sha256Hex(bytes), keySha)) {
          throw new AppError({
            code: 'VALIDATION_ERROR',
            status: 400,
            message: `Inline attachment blob ${keySha} failed SHA-256 verification`,
          });
        }
        providedBlobs.set(keySha, bytes);
      }
    }
    if (input.attachments) {
      for (const item of input.attachments) {
        const keySha = assertSafeSha256(item.sha256, 'attachments[].sha256');
        const bytes = decodeStrictBase64(item.contentBase64, `attachments[${keySha}]`);
        if (!sha256EqualHex(sha256Hex(bytes), keySha)) {
          throw new AppError({
            code: 'VALIDATION_ERROR',
            status: 400,
            message: `Attachment ${keySha} failed SHA-256 verification`,
          });
        }
        providedBlobs.set(keySha, bytes);
      }
    }

    const verifiedBlobsToPersist = new Map<string, Buffer>();
    for (const att of manifest.attachments) {
      const sha = assertSafeSha256(att.sha256, 'manifest.attachments[].sha256');
      if (att.originalName !== undefined) {
        assertSafeFilename(att.originalName, 'manifest.attachments[].originalName');
      }
      if (att.kind === 'image' && !ALLOWED_IMAGE_MEDIA_TYPES.has(att.mediaType)) {
        throw new AppError({
          code: 'VALIDATION_ERROR',
          status: 400,
          message: `Unsupported image mediaType in manifest: ${att.mediaType}`,
        });
      }

      const bytes = providedBlobs.get(sha) ?? this.readSpaceBlobVerified(spaceId, sha);
      if (!bytes) {
        throw new AppError({
          code: 'VALIDATION_ERROR',
          status: 400,
          message: `Missing attachment blob ${sha}`,
        });
      }
      if (bytes.byteLength !== att.bytes) {
        throw new AppError({
          code: 'VALIDATION_ERROR',
          status: 400,
          message: `Attachment blob ${sha} size mismatch: expected ${att.bytes}, got ${bytes.byteLength}`,
        });
      }
      verifiedBlobsToPersist.set(sha, bytes);
    }

    // Normalize Zstd payloads into a self-consistent gzip manifest & byteSize before transactional persistence.
    const storedGzipBuf =
      manifest.eventsDigest.codec === 'gzip' ? compressedBuf : gzipSync(uncompressedBuf);
    const storedManifest: BundleManifestV1 =
      manifest.eventsDigest.codec === 'gzip'
        ? manifest
        : {
            ...manifest,
            eventsDigest: {
              ...manifest.eventsDigest,
              codec: 'gzip',
              compressedBytes: storedGzipBuf.byteLength,
              sha256Compressed: sha256Hex(storedGzipBuf),
            },
          };
    const storedBundleSha256 =
      manifest.eventsDigest.codec === 'gzip'
        ? computedOuterSha
        : computeBundleSha256(storedManifest);
    const storedManifestJson = JSON.stringify(storedManifest);
    const storedManifestJsonBytes = Buffer.byteLength(storedManifestJson, 'utf8');
    const nonBlobBytes = storedGzipBuf.byteLength + storedManifestJsonBytes;
    let totalBlobBytes = 0;
    for (const bytes of verifiedBlobsToPersist.values()) {
      totalBlobBytes += bytes.byteLength;
    }

    const now = Date.now();
    const newSessionId = options?.sessionIdOverride
      ? (() => {
          assertSafeId(options.sessionIdOverride, 'sessionIdOverride');
          return options.sessionIdOverride;
        })()
      : newId('ses');
    const newBundleId = newId('bnd');
    const storedGzipBase64 = storedGzipBuf.toString('base64');
    const visibilityState: SessionVisibilityState = options?.visibilityState ?? 'active';
    const isScratch = storedManifest.workspaceRef.mode === 'no-directory' && !options?.botId && !options?.ownerTag;

    const newlyWrittenShas: string[] = [];
    try {
      this.db.transaction(
        (tx) => {
          const trackedInTx = this.findTrackedBlobShas(
            spaceId,
            Array.from(verifiedBlobsToPersist.keys()),
            tx,
          );
          let newBlobBytesInTx = 0;
          for (const [sha, bytes] of verifiedBlobsToPersist.entries()) {
            if (!trackedInTx.has(sha)) {
              newBlobBytesInTx += bytes.byteLength;
            }
          }
          this.subscriptionService?.assertBundleAllowedInTx(
            tx,
            execCtx.executionOwnerId,
            nonBlobBytes + newBlobBytesInTx,
          );

          tx.insert(spaceSessions)
            .values({
              id: newSessionId,
              spaceId,
              actorUserId: execCtx.actorUserId,
              executionOwnerId: execCtx.executionOwnerId,
              title: storedManifest.title,
              workspaceId: null,
              isScratch,
              logicalRepoKey: storedManifest.workspaceRef.logicalRepoKey ?? null,
              branch: storedManifest.workspaceRef.branch ?? null,
              archived: false,
              running: false,
              ownerTag: options?.ownerTag ?? null,
              botId: options?.botId ?? null,
              logicalChatId: options?.logicalChatId ?? null,
              generation: options?.generation ?? 1,
              visibilityState,
              activeHostKind: options?.activeHostKind ?? options?.targetMeta?.targetMode ?? null,
              activeHostId: options?.activeHostId ?? spaceId,
              targetInstanceId: options?.targetInstanceId ?? null,
              leaseEpoch: options?.leaseEpoch ?? 1,
              currentRootDigest: options?.currentRootDigest ?? null,
              targetCwd: options?.targetCwd ?? null,
              createdAtMs: storedManifest.createdAtMs || now,
              updatedAtMs: now,
            })
            .onConflictDoUpdate({
              target: spaceSessions.id,
              set: {
                title: storedManifest.title,
                isScratch,
                logicalRepoKey: storedManifest.workspaceRef.logicalRepoKey ?? null,
                branch: storedManifest.workspaceRef.branch ?? null,
                visibilityState,
                ownerTag: options?.ownerTag ?? null,
                botId: options?.botId ?? null,
                logicalChatId: options?.logicalChatId ?? null,
                targetInstanceId: options?.targetInstanceId ?? null,
                currentRootDigest: options?.currentRootDigest ?? null,
                targetCwd: options?.targetCwd ?? null,
                updatedAtMs: now,
              },
            })
            .run();

          tx.delete(spaceSessionEvents).where(eq(spaceSessionEvents.sessionId, newSessionId)).run();
          for (const evt of parsedEvents) {
            tx.insert(spaceSessionEvents)
              .values({
                id: newId('evt'),
                sessionId: newSessionId,
                seq: evt.seq,
                type: evt.type,
                dataJson: JSON.stringify(evt.data ?? {}),
                surfaceOpJson: evt.surfaceOp !== undefined ? JSON.stringify(evt.surfaceOp) : null,
                sourceEventSeqsJson: evt.sourceEventSeqs ? JSON.stringify(evt.sourceEventSeqs) : null,
                ignorable: evt.ignorable,
                createdAtMs: evt.time,
              })
              .run();
          }

          this.upsertSpaceBlobRecords(
            tx,
            spaceId,
            execCtx.executionOwnerId,
            verifiedBlobsToPersist,
            now,
          );

          tx.insert(sessionBundles)
            .values({
              id: newBundleId,
              spaceId,
              sessionId: newSessionId,
              actorUserId: execCtx.actorUserId,
              executionOwnerId: execCtx.executionOwnerId,
              bundleVersion: '1.0',
              bundleSha256: storedBundleSha256,
              manifestJson: storedManifestJson,
              eventsGzipBase64: storedGzipBase64,
              attachmentsJson: JSON.stringify(storedManifest.attachments),
              byteSize: nonBlobBytes + totalBlobBytes,
              createdAtMs: now,
            })
            .run();

          // Persist missing/unverified CAS blobs inside the exclusive DB transaction lock; outer catch cleans up unreferenced files if write OR COMMIT fails.
          for (const [sha, bytes] of verifiedBlobsToPersist.entries()) {
            const alreadyVerifiedOnDisk =
              this.readSpaceBlobVerified(spaceId, sha)?.equals(bytes) === true;
            if (alreadyVerifiedOnDisk) continue;
            const blobPath = this.resolveSpaceBlobPath(spaceId, sha);
            const existedBeforeWrite = existsSync(blobPath);
            try {
              this.writeSpaceBlobAtomic(spaceId, sha, bytes);
            } finally {
              if (!trackedInTx.has(sha) && !existedBeforeWrite && existsSync(blobPath)) {
                newlyWrittenShas.push(sha);
              }
            }
          }
        },
        { behavior: 'immediate' },
      );
    } catch (err) {
      try {
        this.cleanupUnreferencedBlobs(spaceId, newlyWrittenShas);
      } catch {
        // Ignore orphan cleanup failure so original DB/IO error propagates
      }
      throw err;
    }

    const createdRow = this.db
      .select()
      .from(spaceSessions)
      .where(eq(spaceSessions.id, newSessionId))
      .get()!;

    const sessionView: SpaceSessionView = {
      sessionId: createdRow.id,
      spaceId: createdRow.spaceId,
      actorUserId: createdRow.actorUserId,
      executionOwnerId: createdRow.executionOwnerId,
      title: createdRow.title,
      workspaceId: createdRow.workspaceId,
      ...(createdRow.isScratch && !createdRow.workspaceId ? { isScratch: true } : {}),
      logicalRepoKey: createdRow.logicalRepoKey,
      branch: createdRow.branch,
      archived: createdRow.archived,
      running: createdRow.running,
      ...(options?.targetMeta
        ? {
            targetMode: options.targetMeta.targetMode,
            executionTarget: options.targetMeta.executionTarget,
            ...(options.targetMeta.targetDeviceId
              ? { targetDeviceId: options.targetMeta.targetDeviceId }
              : {}),
          }
        : {}),
      projections: {
        values: {
          title: createdRow.title,
          sessionListMetadata: { blank: false },
        },
      },
      createdAtMs: createdRow.createdAtMs,
      updatedAtMs: createdRow.updatedAtMs,
    };

    if (!options?.suppressMuxEmit && visibilityState === 'active') {
      this.emitImportedSessionAdded(spaceId, sessionView);
    }

    return {
      session: sessionView,
      sessionId: newSessionId,
      bundleId: newBundleId,
      bundleSha256: storedBundleSha256,
      importedEventCount: parsedEvents.length,
      importedAttachmentCount: storedManifest.attachments.length,
      manifest: storedManifest,
    };
  }

  emitImportedSessionAdded(spaceId: string, sessionView: SpaceSessionView): void {
    this.sessionService?.emitMuxPayload(spaceId, {
      type: 'host/session-added',
      ...sessionView,
    });
  }

  hasDbSession(spaceId: string, sessionId: string): boolean {
    if (!SAFE_ID_RE.test(spaceId) || !SAFE_ID_RE.test(sessionId)) {
      return false;
    }
    const row = this.db
      .select({ id: spaceSessions.id, visibilityState: spaceSessions.visibilityState })
      .from(spaceSessions)
      .where(and(eq(spaceSessions.id, sessionId), eq(spaceSessions.spaceId, spaceId)))
      .get();
    return Boolean(row && row.visibilityState === 'active');
  }

  getConfirmedSessionSelfHealMeta(
    spaceId: string,
    sessionId: string,
  ): {
    allowed: boolean;
    visibilityState: SessionVisibilityState | null;
    currentRootDigest: string | null;
    targetCwd: string | null;
    leaseEpoch: number;
    targetInstanceId: string | null;
  } {
    if (!SAFE_ID_RE.test(spaceId) || !SAFE_ID_RE.test(sessionId)) {
      return {
        allowed: false,
        visibilityState: null,
        currentRootDigest: null,
        targetCwd: null,
        leaseEpoch: 1,
        targetInstanceId: null,
      };
    }
    const row = this.db
      .select()
      .from(spaceSessions)
      .where(and(eq(spaceSessions.id, sessionId), eq(spaceSessions.spaceId, spaceId)))
      .get();
    if (!row || row.visibilityState !== 'active') {
      return {
        allowed: false,
        visibilityState: (row?.visibilityState as SessionVisibilityState) ?? null,
        currentRootDigest: null,
        targetCwd: null,
        leaseEpoch: row?.leaseEpoch ?? 1,
        targetInstanceId: null,
      };
    }
    return {
      allowed: true,
      visibilityState: 'active',
      currentRootDigest: row.currentRootDigest ?? null,
      targetCwd: row.targetCwd ?? null,
      leaseEpoch: row.leaseEpoch ?? 1,
      targetInstanceId: row.targetInstanceId ?? null,
    };
  }

  loadSessionMaterializationPayload(
    actorUserId: string,
    spaceId: string,
    sessionId: string,
    cwdOverride?: string | null,
  ): SessionMaterializePayload | null {
    assertSafeId(spaceId, 'spaceId');
    assertSafeId(sessionId, 'sessionId');
    this.identity.resolveExecutionContext(actorUserId, spaceId);

    const sessionRow = this.db
      .select()
      .from(spaceSessions)
      .where(and(eq(spaceSessions.id, sessionId), eq(spaceSessions.spaceId, spaceId)))
      .get();
    if (!sessionRow) {
      return null;
    }

    const effectiveCwd =
      typeof cwdOverride === 'string' && cwdOverride.trim()
        ? cwdOverride.trim()
        : sessionRow.targetCwd?.trim() || undefined;

    const eventRows = this.db
      .select()
      .from(spaceSessionEvents)
      .where(eq(spaceSessionEvents.sessionId, sessionId))
      .orderBy(asc(spaceSessionEvents.seq))
      .all();

    const events: SessionMaterializeEvent[] = eventRows.map((evt) => {
      return {
        seq: evt.seq,
        type: evt.type,
        time: evt.createdAtMs,
        data: JSON.parse(evt.dataJson),
        ...eventLinks({ type: evt.type, seq: evt.seq,
          surfaceOp: evt.surfaceOpJson ? JSON.parse(evt.surfaceOpJson) : undefined,
          sourceEventSeqs: evt.sourceEventSeqsJson ? JSON.parse(evt.sourceEventSeqsJson) : undefined }),
        ...(evt.ignorable ? { ignorable: true } : {}),
      };
    });

    const bundleRows = this.db
      .select()
      .from(sessionBundles)
      .where(and(eq(sessionBundles.sessionId, sessionId), eq(sessionBundles.spaceId, spaceId)))
      .all();
    const latestBundle =
      bundleRows.length > 0
        ? bundleRows.reduce((latest, cur) =>
            cur.createdAtMs >= latest.createdAtMs ? cur : latest,
          )
        : null;

    let lineage: SessionMaterializePayload['lineage'] = undefined;
    const attachments: SessionMaterializeAttachment[] = [];
    const blobs: Record<string, string> = {};

    if (latestBundle) {
      try {
        const manifest = JSON.parse(latestBundle.manifestJson) as BundleManifestV1;
        lineage = manifest.lineage;
        for (const att of manifest.attachments ?? []) {
          const sha = att.sha256.trim().toLowerCase();
          attachments.push({
            attachmentId: att.attachmentId,
            sha256: sha,
            kind: att.kind,
            mediaType: att.mediaType,
            bytes: att.bytes,
            ...(att.originalName ? { originalName: att.originalName } : {}),
          });
          if (!blobs[sha]) {
            const bytes = this.readSpaceBlobVerified(spaceId, sha);
            if (bytes) {
              blobs[sha] = bytes.toString('base64');
            }
          }
        }
      } catch {
        // Ignore malformed legacy bundle manifest and materialize events only
      }
    }

    return {
      sessionId: sessionRow.id,
      spaceId: sessionRow.spaceId,
      title: sessionRow.title,
      createdAtMs: sessionRow.createdAtMs,
      updatedAtMs: sessionRow.updatedAtMs,
      ...(effectiveCwd ? { cwd: effectiveCwd } : {}),
      ...(lineage ? { lineage } : {}),
      events,
      attachments,
      blobs,
    };
  }

  rollbackImportedSession(spaceId: string, sessionId: string, bundleId: string): void {
    assertSafeId(spaceId, 'spaceId');
    assertSafeId(sessionId, 'sessionId');
    assertSafeId(bundleId, 'bundleId');

    const orphanShas = this.db.transaction(
      (tx) => {
        const bundleRow = tx
          .select()
          .from(sessionBundles)
          .where(and(eq(sessionBundles.id, bundleId), eq(sessionBundles.spaceId, spaceId)))
          .get();

        let deletedAttShas: string[] = [];
        if (bundleRow) {
          try {
            const parsedManifest = JSON.parse(bundleRow.manifestJson) as BundleManifestV1;
            deletedAttShas = (parsedManifest.attachments ?? []).map((a) => a.sha256);
          } catch {
            deletedAttShas = [];
          }
          tx.delete(sessionBundles).where(eq(sessionBundles.id, bundleId)).run();
        }

        tx.delete(spaceSessionEvents).where(eq(spaceSessionEvents.sessionId, sessionId)).run();
        tx.delete(spaceSessions)
          .where(and(eq(spaceSessions.id, sessionId), eq(spaceSessions.spaceId, spaceId)))
          .run();

        if (deletedAttShas.length === 0) return [] as string[];

        const remaining = tx
          .select({ attachmentsJson: sessionBundles.attachmentsJson })
          .from(sessionBundles)
          .where(eq(sessionBundles.spaceId, spaceId))
          .all();
        const referencedShas = new Set<string>();
        for (const rem of remaining) {
          try {
            const list = JSON.parse(rem.attachmentsJson) as Array<{ sha256?: string }>;
            for (const item of list) {
              if (typeof item.sha256 === 'string') {
                referencedShas.add(item.sha256);
              }
            }
          } catch {
            // Ignore malformed entry
          }
        }

        const orphans: string[] = [];
        const seen = new Set<string>();
        for (const sha of deletedAttShas) {
          if (!referencedShas.has(sha) && !seen.has(sha)) {
            seen.add(sha);
            orphans.push(sha);
            tx.delete(spaceAttachmentBlobs)
              .where(
                and(
                  eq(spaceAttachmentBlobs.spaceId, spaceId),
                  eq(spaceAttachmentBlobs.sha256, sha),
                ),
              )
              .run();
          }
        }
        return orphans;
      },
      { behavior: 'immediate' },
    );

    if (orphanShas.length > 0) {
      try {
        this.cleanupUnreferencedBlobs(spaceId, orphanShas);
      } catch {
        // Best-effort blob reclamation
      }
    }
  }

  getBundle(actorUserId: string, spaceId: string, bundleId: string): ExportedBundleV1 {
    assertSafeId(spaceId, 'spaceId');
    assertSafeId(bundleId, 'bundleId');
    this.identity.resolveExecutionContext(actorUserId, spaceId);

    const row = this.db
      .select()
      .from(sessionBundles)
      .where(and(eq(sessionBundles.id, bundleId), eq(sessionBundles.spaceId, spaceId)))
      .get();

    if (!row) {
      throw new AppError({
        code: 'BUNDLE_NOT_FOUND',
        status: 404,
        message: `Bundle ${bundleId} not found in space ${spaceId}`,
      });
    }

    const manifest = JSON.parse(row.manifestJson) as BundleManifestV1;
    if (!sha256EqualHex(computeBundleSha256(manifest), row.bundleSha256)) {
      throw new AppError({
        code: 'INTERNAL_ERROR',
        status: 500,
        message: 'Stored session bundle manifest failed integrity check',
      });
    }

    const blobs: Record<string, string> = {};
    for (const att of manifest.attachments) {
      if (blobs[att.sha256]) continue;
      const bytes = this.readSpaceBlobVerified(spaceId, att.sha256);
      if (bytes) {
        blobs[att.sha256] = bytes.toString('base64');
      }
    }

    return {
      bundleId: row.id,
      bundleVersion: '1.0',
      spaceId: row.spaceId,
      sessionId: row.sessionId,
      bundleSha256: row.bundleSha256,
      manifest,
      eventsCodec: manifest.eventsDigest.codec,
      eventsGzipBase64: row.eventsGzipBase64,
      blobs,
      byteSize: row.byteSize,
      createdAtMs: row.createdAtMs,
    };
  }

  deleteBundle(
    actorUserId: string,
    spaceId: string,
    bundleId: string,
  ): { deleted: true; bundleId: string } {
    assertSafeId(spaceId, 'spaceId');
    assertSafeId(bundleId, 'bundleId');
    this.identity.resolveExecutionContext(actorUserId, spaceId, { requireWrite: true });

    const txResult = this.db.transaction(
      (tx) => {
        const row = tx
          .select()
          .from(sessionBundles)
          .where(and(eq(sessionBundles.id, bundleId), eq(sessionBundles.spaceId, spaceId)))
          .get();

        if (!row) {
          throw new AppError({
            code: 'BUNDLE_NOT_FOUND',
            status: 404,
            message: `Bundle ${bundleId} not found in space ${spaceId}`,
          });
        }

        const deletedManifest = JSON.parse(row.manifestJson) as BundleManifestV1;
        tx.delete(sessionBundles).where(eq(sessionBundles.id, bundleId)).run();

        // Compute orphan blobs and delete metadata rows inside the immediate transaction;
        // unlink physical CAS files only after COMMIT succeeds.
        const remaining = tx
          .select({ attachmentsJson: sessionBundles.attachmentsJson })
          .from(sessionBundles)
          .where(eq(sessionBundles.spaceId, spaceId))
          .all();
        const referencedShas = new Set<string>();
        for (const rem of remaining) {
          try {
            const list = JSON.parse(rem.attachmentsJson) as Array<{ sha256?: string }>;
            for (const item of list) {
              if (typeof item.sha256 === 'string') {
                referencedShas.add(item.sha256);
              }
            }
          } catch {
            // Ignore malformed legacy entry
          }
        }
        const orphanShas: string[] = [];
        const seenOrphan = new Set<string>();
        for (const att of deletedManifest.attachments) {
          if (!referencedShas.has(att.sha256) && !seenOrphan.has(att.sha256)) {
            seenOrphan.add(att.sha256);
            orphanShas.push(att.sha256);
            tx.delete(spaceAttachmentBlobs)
              .where(
                and(
                  eq(spaceAttachmentBlobs.spaceId, spaceId),
                  eq(spaceAttachmentBlobs.sha256, att.sha256),
                ),
              )
              .run();
          }
        }

        return { deleted: true as const, bundleId, orphanShas };
      },
      { behavior: 'immediate' },
    );

    if (txResult.orphanShas.length > 0) {
      try {
        this.cleanupUnreferencedBlobs(spaceId, txResult.orphanShas);
      } catch {
        // Best-effort blob reclamation; DB metadata is already consistent.
      }
    }

    return { deleted: true as const, bundleId: txResult.bundleId };
  }

  /**
   * 0-Credit Cold-Snapshot Escape Hatch (Master Plan §2.5 #3):
   * Explicitly exempted from 402 INSUFFICIENT_CREDITS, QUOTA_EXCEEDED, and SUBSCRIPTION_REQUIRED.
   * Never wakes a stopped/sleeping sandbox; reads strictly from control-plane cold storage.
   */
  exportColdSessionSnapshot(
    actorUserId: string,
    spaceId: string,
    sessionId: string,
    options: ExportSessionOptions & { expectedTenantId?: string } = {},
  ): {
    coldSnapshot: true;
    wakeAvoided: true;
    billedMilliCredits: 0;
    tenantId: string;
    bundle: ExportedBundleV1;
  } {
    assertSafeId(spaceId, 'spaceId');
    assertSafeId(sessionId, 'sessionId');
    const execCtx = this.identity.resolveExecutionContext(actorUserId, spaceId, {
      expectedTenantId: options.expectedTenantId,
    });

    const sessionRow = this.db
      .select()
      .from(spaceSessions)
      .where(and(eq(spaceSessions.id, sessionId), eq(spaceSessions.spaceId, spaceId)))
      .get();

    if (!sessionRow) {
      // Fallback to any cached cold session_bundles snapshot in storage
      const cached = this.db
        .select()
        .from(sessionBundles)
        .where(and(eq(sessionBundles.spaceId, spaceId), eq(sessionBundles.sessionId, sessionId)))
        .orderBy(desc(sessionBundles.createdAtMs))
        .get();
      if (!cached) {
        throw new AppError({
          code: 'BUNDLE_NOT_FOUND',
          status: 404,
          message: `Cold snapshot for session ${sessionId} not found in space ${spaceId}`,
        });
      }
      const manifest = JSON.parse(cached.manifestJson) as BundleManifestV1;
      const blobs: Record<string, string> = {};
      for (const att of manifest.attachments ?? []) {
        const bytes = this.readSpaceBlobVerified(spaceId, att.sha256);
        if (bytes) {
          blobs[att.sha256] = bytes.toString('base64');
        }
      }
      return {
        coldSnapshot: true,
        wakeAvoided: true,
        billedMilliCredits: 0,
        tenantId: execCtx.tenantId,
        bundle: {
          bundleId: cached.id,
          bundleVersion: '1.0',
          spaceId,
          sessionId,
          bundleSha256: cached.bundleSha256,
          manifest,
          eventsCodec: manifest.eventsDigest.codec,
          eventsGzipBase64: cached.eventsGzipBase64,
          blobs,
          byteSize: cached.byteSize,
          createdAtMs: cached.createdAtMs,
          source: 'control-plane-db',
          tailSeq: manifest.eventsDigest.lastSeq,
          rootDigest: cached.bundleSha256,
        },
      };
    }

    const rawEvents = this.db
      .select()
      .from(spaceSessionEvents)
      .where(eq(spaceSessionEvents.sessionId, sessionId))
      .orderBy(asc(spaceSessionEvents.seq))
      .all()
      .filter((r) => r.type !== 'assistant/chunk');

    const { normalizedEvents, manifestAttachments, blobsMap } =
      this.collectSessionEventsAndAttachments(spaceId, rawEvents, options.attachments);

    const ndjsonText =
      normalizedEvents.length === 0
        ? ''
        : `${normalizedEvents.map((evt) => JSON.stringify(evt)).join('\n')}\n`;
    const uncompressedBuf = Buffer.from(ndjsonText, 'utf8');
    const compressedBuf = gzipSync(uncompressedBuf);
    const sha256Uncompressed = sha256Hex(uncompressedBuf);
    const sha256Compressed = sha256Hex(compressedBuf);

    const logicalRepoKey =
      options.workspaceRef?.logicalRepoKey ?? sessionRow.logicalRepoKey ?? undefined;
    const branch = options.workspaceRef?.branch ?? sessionRow.branch ?? undefined;
    const inferredMode: BundleManifestV1['workspaceRef']['mode'] =
      options.workspaceRef?.mode ??
      (logicalRepoKey && branch
        ? 'git-repo'
        : logicalRepoKey
          ? 'logical-folder'
          : 'no-directory');

    const now = Date.now();
    const manifest: BundleManifestV1 = {
      bundleVersion: '1.0',
      sessionId: sessionRow.id,
      spaceId,
      title: sessionRow.title,
      createdAtMs: sessionRow.createdAtMs,
      exportedAtMs: now,
      sourceRuntime: {
        kind: 'cloud',
        os: process.platform,
        arch: process.arch,
        harnessFormatVersion: 4,
        clientVersion: this.config.minClientVersion,
      },
      workspaceRef: {
        mode: inferredMode,
        ...(logicalRepoKey ? { logicalRepoKey } : {}),
        ...(branch ? { branch } : {}),
        ...(inferredMode !== 'no-directory' ? { relativeSubdir: '.' } : {}),
      },
      lineage: {
        origin: 'primary',
        parentSessionId: null,
        isSeeded: false,
        inheritedEventCount: 0,
        delegationDepth: 0,
        agentPreset: null,
      },
      ...(options.modelContext ? { modelContext: options.modelContext } : {}),
      eventsDigest: {
        codec: 'gzip',
        sha256Uncompressed,
        sha256Compressed,
        uncompressedBytes: uncompressedBuf.byteLength,
        compressedBytes: compressedBuf.byteLength,
        eventCount: normalizedEvents.length,
        firstSeq: normalizedEvents.length > 0 ? 0 : null,
        lastSeq: normalizedEvents.length > 0 ? normalizedEvents.length - 1 : null,
      },
      attachments: manifestAttachments,
    };

    const bundleSha256 = computeBundleSha256(manifest);
    const eventsGzipBase64 = compressedBuf.toString('base64');
    const manifestJson = JSON.stringify(manifest);
    const blobs: Record<string, string> = {};
    let totalBytes = compressedBuf.byteLength + Buffer.byteLength(manifestJson, 'utf8');
    for (const [sha, buf] of blobsMap.entries()) {
      blobs[sha] = buf.toString('base64');
      totalBytes += buf.byteLength;
    }

    return {
      coldSnapshot: true,
      wakeAvoided: true,
      billedMilliCredits: 0,
      tenantId: execCtx.tenantId,
      bundle: {
        bundleId: newId('cold'),
        bundleVersion: '1.0',
        spaceId,
        sessionId: sessionRow.id,
        bundleSha256,
        manifest,
        eventsCodec: 'gzip',
        eventsGzipBase64,
        blobs,
        byteSize: totalBytes,
        createdAtMs: now,
        source: 'control-plane-db',
        tailSeq: manifest.eventsDigest.lastSeq,
        rootDigest: sessionRow.currentRootDigest ?? bundleSha256,
      },
    };
  }
}
