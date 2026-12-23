import { createHash, randomUUID } from 'node:crypto';
import {
  closeSync,
  existsSync,
  mkdirSync,
  openSync,
  readFileSync,
  readSync,
  renameSync,
  rmSync,
  statSync,
  writeSync,
} from 'node:fs';
import { resolve, sep } from 'node:path';
import { and, asc, eq } from 'drizzle-orm';
import type { WisleCloudConfig } from '../../config.js';
import type { SqliteDb } from '../../db/index.js';
import { spaceDriveArtifacts } from '../../db/schema.js';
import { AppError } from '../../shared/errors.js';
import {
  assertVerifiedAccountHubSpaceId,
  matchesIfMatchHeader,
  sha256Hex,
  timingSafeEqualHex,
  type AccountHubSpaceResolver,
} from './profile-service.js';

const MAX_ARTIFACT_PATH_LEN = 512;
const SAFE_SPACE_ID_RE = /^[A-Za-z0-9_-]{1,128}$/;
const SHA256_HEX_RE = /^[0-9a-f]{64}$/i;
const CONTENT_RANGE_RE = /^bytes\s+(\d+)-(\d+)\/(\d+)$/i;
const RANGE_HEADER_RE = /^bytes=(\d*)-(\d*)$/i;

export interface SpaceDriveServiceOptions {
  resolveVerifiedAccountHubSpaceId?: AccountHubSpaceResolver;
  now?: () => number;
}

export interface SpaceDriveManifestEntry {
  path: string;
  sha256: string;
  size: number;
  byteSize: number;
  version: number;
  etag: string;
  contentType: string;
  updatedAtMs: number;
}

export interface SpaceDriveManifest {
  spaceId: string;
  prefix?: string;
  etag: string;
  entries: SpaceDriveManifestEntry[];
  manifestSha256: string;
}

export interface SpaceDriveUploadInput {
  body: Buffer;
  contentType?: string | null;
  contentSha256?: string | null;
  chunkSha256?: string | null;
  contentRange?: string | null;
  ifMatch?: string | null;
}

export interface SpaceDriveUploadPartialResult {
  completed: false;
  spaceId: string;
  path: string;
  receivedBytes: number;
  totalBytes: number;
}

export interface SpaceDriveUploadCompletedResult {
  completed: true;
  created: boolean;
  spaceId: string;
  path: string;
  artifactPath: string;
  sha256: string;
  size: number;
  byteSize: number;
  version: number;
  etag: string;
  contentType: string;
  updatedAtMs: number;
}

export type SpaceDriveUploadResult =
  | SpaceDriveUploadPartialResult
  | SpaceDriveUploadCompletedResult;

export interface SpaceDriveDownloadResult {
  spaceId: string;
  path: string;
  sha256: string;
  etag: string;
  contentType: string;
  totalBytes: number;
  status: 200 | 206;
  contentRange?: string;
  body: Buffer;
}

interface ParsedContentRange {
  start: number;
  end: number;
  total: number;
}

/**
 * Strictly normalize and validate a Space Drive artifact path (or manifest prefix).
 * Rejects traversal (`..`, `.`), NUL/control chars, leading `/`, Windows drive letters,
 * backslashes, empty segments, and paths > 512 chars.
 */
export function normalizeDriveArtifactPath(
  rawPath: string,
  options: { allowTrailingSlash?: boolean } = {},
): string {
  if (typeof rawPath !== 'string') {
    throw new AppError({
      code: 'VALIDATION_ERROR',
      status: 400,
      message: 'Space Drive artifact path must be a string',
    });
  }
  const input = options.allowTrailingSlash ? rawPath.replace(/\/+$/, '') : rawPath;
  if (!input || input.length > MAX_ARTIFACT_PATH_LEN) {
    throw new AppError({
      code: 'VALIDATION_ERROR',
      status: 400,
      message: `Space Drive artifact path must be between 1 and ${MAX_ARTIFACT_PATH_LEN} characters`,
    });
  }
  if (
    input.startsWith('/') ||
    input.endsWith('/') ||
    input.includes('\\') ||
    /[\0\r\n]/.test(input) ||
    /^[a-zA-Z]:/.test(input)
  ) {
    throw new AppError({
      code: 'VALIDATION_ERROR',
      status: 400,
      message: 'Unsafe Space Drive artifact path',
    });
  }

  const rawSegments = input.split('/');
  const decodedSegments: string[] = [];
  for (const rawSeg of rawSegments) {
    if (!rawSeg) {
      throw new AppError({
        code: 'VALIDATION_ERROR',
        status: 400,
        message: 'Space Drive artifact path must not contain empty segments',
      });
    }
    let decoded: string;
    try {
      decoded = decodeURIComponent(rawSeg);
    } catch {
      throw new AppError({
        code: 'VALIDATION_ERROR',
        status: 400,
        message: 'Malformed percent-encoding in Space Drive artifact path',
      });
    }
    if (
      !decoded ||
      decoded === '.' ||
      decoded === '..' ||
      decoded.includes('/') ||
      decoded.includes('\\') ||
      decoded.includes(':') ||
      /[\0\r\n]/.test(decoded)
    ) {
      throw new AppError({
        code: 'VALIDATION_ERROR',
        status: 400,
        message: 'Unsafe segment in Space Drive artifact path',
      });
    }
    decodedSegments.push(decoded);
  }

  const normalized = decodedSegments.join('/');
  if (normalized.length === 0 || normalized.length > MAX_ARTIFACT_PATH_LEN) {
    throw new AppError({
      code: 'VALIDATION_ERROR',
      status: 400,
      message: `Space Drive artifact path must be between 1 and ${MAX_ARTIFACT_PATH_LEN} characters`,
    });
  }
  return normalized;
}

function normalizeOptionalSha256Header(raw: string | null | undefined, label: string): string | null {
  if (raw === undefined || raw === null) return null;
  const trimmed = raw.trim().toLowerCase();
  if (!trimmed) return null;
  if (!SHA256_HEX_RE.test(trimmed)) {
    throw new AppError({
      code: 'VALIDATION_ERROR',
      status: 400,
      message: `${label} must be a 64-character hex SHA-256 digest`,
    });
  }
  return trimmed;
}

function normalizeContentType(raw: string | null | undefined): string {
  const cleaned = typeof raw === 'string' ? raw.trim().replace(/[\0\r\n]/g, '') : '';
  if (!cleaned) return 'application/octet-stream';
  return cleaned.slice(0, 256);
}

function parseContentRangeHeader(
  raw: string,
  chunkLength: number,
  maxArtifactBytes: number,
): ParsedContentRange {
  const match = CONTENT_RANGE_RE.exec(raw.trim());
  if (!match) {
    throw new AppError({
      code: 'VALIDATION_ERROR',
      status: 400,
      message: `Invalid Content-Range header: ${raw}`,
    });
  }
  const start = Number(match[1]);
  const end = Number(match[2]);
  const total = Number(match[3]);
  if (
    !Number.isSafeInteger(start) ||
    !Number.isSafeInteger(end) ||
    !Number.isSafeInteger(total) ||
    total <= 0 ||
    start < 0 ||
    end < start ||
    end >= total
  ) {
    throw new AppError({
      code: 'DRIVE_RANGE_NOT_SATISFIABLE',
      status: 416,
      message: `Invalid byte range in Content-Range: ${raw}`,
      details: { totalBytes: Number.isSafeInteger(total) && total >= 0 ? total : 0 },
    });
  }
  if (total > maxArtifactBytes) {
    throw new AppError({
      code: 'FILE_TOO_LARGE',
      status: 413,
      message: `Space Drive artifact exceeds limit of ${maxArtifactBytes} bytes`,
    });
  }
  const expectedChunkLen = end - start + 1;
  if (chunkLength !== expectedChunkLen) {
    throw new AppError({
      code: 'VALIDATION_ERROR',
      status: 400,
      message: `Content-Range byte count (${expectedChunkLen}) does not match body length (${chunkLength})`,
    });
  }
  return { start, end, total };
}

function parseDownloadRangeHeader(
  rawRange: string,
  totalBytes: number,
): { start: number; end: number } {
  const trimmed = rawRange.trim();
  const match = RANGE_HEADER_RE.exec(trimmed);
  if (!match || totalBytes <= 0) {
    throw new AppError({
      code: 'DRIVE_RANGE_NOT_SATISFIABLE',
      status: 416,
      message: `Unsatisfiable Range header: ${rawRange}`,
      details: { totalBytes },
    });
  }
  const rawStart = match[1] ?? '';
  const rawEnd = match[2] ?? '';

  if (rawStart === '' && rawEnd === '') {
    throw new AppError({
      code: 'DRIVE_RANGE_NOT_SATISFIABLE',
      status: 416,
      message: `Malformed Range header: ${rawRange}`,
      details: { totalBytes },
    });
  }

  // Suffix range: bytes=-<length>
  if (rawStart === '') {
    const suffixLen = Number(rawEnd);
    if (!Number.isSafeInteger(suffixLen) || suffixLen <= 0) {
      throw new AppError({
        code: 'DRIVE_RANGE_NOT_SATISFIABLE',
        status: 416,
        message: `Unsatisfiable suffix Range header: ${rawRange}`,
        details: { totalBytes },
      });
    }
    const start = Math.max(0, totalBytes - suffixLen);
    return { start, end: totalBytes - 1 };
  }

  const start = Number(rawStart);
  if (!Number.isSafeInteger(start) || start < 0 || start >= totalBytes) {
    throw new AppError({
      code: 'DRIVE_RANGE_NOT_SATISFIABLE',
      status: 416,
      message: `Range start ${rawStart} exceeds artifact size ${totalBytes}`,
      details: { totalBytes },
    });
  }

  if (rawEnd === '') {
    return { start, end: totalBytes - 1 };
  }

  const requestedEnd = Number(rawEnd);
  if (!Number.isSafeInteger(requestedEnd) || requestedEnd < start) {
    throw new AppError({
      code: 'DRIVE_RANGE_NOT_SATISFIABLE',
      status: 416,
      message: `Invalid Range end ${rawEnd} for start ${start}`,
      details: { totalBytes },
    });
  }

  // Per RFC 7233 §2.1, clamp end to last byte when start < totalBytes
  return { start, end: Math.min(requestedEnd, totalBytes - 1) };
}

function hashFileSync(filePath: string): { sha256: string; bytes: number } {
  const hash = createHash('sha256');
  const fd = openSync(filePath, 'r');
  let bytes = 0;
  const buf = Buffer.allocUnsafe(64 * 1024);
  try {
    while (true) {
      const n = readSync(fd, buf, 0, buf.length, null);
      if (n <= 0) break;
      bytes += n;
      hash.update(buf.subarray(0, n));
    }
  } finally {
    closeSync(fd);
  }
  return { sha256: hash.digest('hex'), bytes };
}

function readFileRangeSync(filePath: string, start: number, end: number): Buffer {
  const length = end - start + 1;
  const out = Buffer.allocUnsafe(length);
  const fd = openSync(filePath, 'r');
  try {
    let offset = 0;
    while (offset < length) {
      const n = readSync(fd, out, offset, length - offset, start + offset);
      if (n <= 0) {
        return out.subarray(0, offset);
      }
      offset += n;
    }
  } finally {
    closeSync(fd);
  }
  return out;
}

function writeBufferAtOffsetSync(filePath: string, data: Buffer, offset: number, createNew: boolean): void {
  const fd = openSync(filePath, createNew ? 'w' : 'r+');
  try {
    let written = 0;
    while (written < data.byteLength) {
      const n = writeSync(fd, data, written, data.byteLength - written, offset + written);
      if (n <= 0) {
        throw new Error('Short write to Space Drive staging file');
      }
      written += n;
    }
  } finally {
    closeSync(fd);
  }
}

function atomicRenameSync(srcPath: string, destPath: string): void {
  try {
    renameSync(srcPath, destPath);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException | undefined)?.code;
    if (code === 'EEXIST' || code === 'EPERM') {
      rmSync(destPath, { force: true });
      renameSync(srcPath, destPath);
      return;
    }
    throw err;
  }
}

function computeArtifactEtag(version: number, sha256: string): string {
  return `"drv-v${version}-${sha256.slice(0, 32)}"`;
}

/**
 * Plane B Space Drive service (`space_drive_artifacts` + `<driveStorageRoot>`).
 *
 * - Strictly pinned to the caller's verified personal `accountHubSpaceId`.
 * - Supports SHA-256 verified manifests (`?prefix=...`), single-shot and `Content-Range`
 *   chunked resumable uploads with `If-Match` 412 CAS, and `Range` 206 resumable downloads.
 */
export class SpaceDriveService {
  readonly maxArtifactBytes: number;
  private readonly storageRoot: string;
  private readonly resolveHubSpaceId?: AccountHubSpaceResolver;
  private readonly now: () => number;

  constructor(
    private readonly config: WisleCloudConfig,
    private readonly db: SqliteDb,
    options: SpaceDriveServiceOptions = {},
  ) {
    this.storageRoot = resolve(config.driveStorageRoot);
    this.maxArtifactBytes = config.maxDriveArtifactBytes;
    this.resolveHubSpaceId = options.resolveVerifiedAccountHubSpaceId;
    this.now = options.now ?? (() => Date.now());
  }

  private resolvePaths(
    spaceId: string,
    artifactPath: string,
    stagingDiscriminator?: string,
  ): { spaceDir: string; finalPath: string; stagingDir: string; stagingPath: string } {
    if (!SAFE_SPACE_ID_RE.test(spaceId)) {
      throw new AppError({
        code: 'VALIDATION_ERROR',
        status: 400,
        message: 'Invalid Space Drive spaceId',
      });
    }
    const spaceDir = resolve(this.storageRoot, spaceId);
    if (!spaceDir.startsWith(this.storageRoot + sep)) {
      throw new AppError({
        code: 'VALIDATION_ERROR',
        status: 400,
        message: 'Invalid Space Drive space storage path',
      });
    }
    const pathHash = sha256Hex(artifactPath);
    const finalPath = resolve(spaceDir, `${pathHash}.blob`);
    if (!finalPath.startsWith(spaceDir + sep)) {
      throw new AppError({
        code: 'VALIDATION_ERROR',
        status: 400,
        message: 'Invalid Space Drive artifact storage path',
      });
    }
    const stagingRoot = resolve(this.storageRoot, '.staging');
    const stagingDir = resolve(stagingRoot, spaceId);
    if (!stagingDir.startsWith(stagingRoot + sep)) {
      throw new AppError({
        code: 'VALIDATION_ERROR',
        status: 400,
        message: 'Invalid Space Drive staging directory',
      });
    }
    const stagingKey = stagingDiscriminator
      ? sha256Hex(`${artifactPath}\0${stagingDiscriminator}`).slice(0, 48)
      : `tmp-${randomUUID().replace(/-/g, '')}`;
    const stagingPath = resolve(stagingDir, `${stagingKey}.part`);
    if (!stagingPath.startsWith(stagingDir + sep)) {
      throw new AppError({
        code: 'VALIDATION_ERROR',
        status: 400,
        message: 'Invalid Space Drive staging file path',
      });
    }
    return { spaceDir, finalPath, stagingDir, stagingPath };
  }

  getManifest(
    actorUserId: string,
    spaceId: string,
    rawPrefix?: string | null,
  ): SpaceDriveManifest {
    const verifiedSpaceId = assertVerifiedAccountHubSpaceId(
      this.db,
      actorUserId,
      spaceId,
      this.resolveHubSpaceId,
    );

    const cleanPrefix =
      typeof rawPrefix === 'string' && rawPrefix.trim().length > 0
        ? normalizeDriveArtifactPath(rawPrefix.trim(), { allowTrailingSlash: true })
        : undefined;

    const allRows = this.db
      .select()
      .from(spaceDriveArtifacts)
      .where(eq(spaceDriveArtifacts.spaceId, verifiedSpaceId))
      .orderBy(asc(spaceDriveArtifacts.artifactPath))
      .all();

    const filteredRows = cleanPrefix
      ? allRows.filter(
          (row) =>
            row.artifactPath === cleanPrefix || row.artifactPath.startsWith(`${cleanPrefix}/`),
        )
      : allRows;

    const entries: SpaceDriveManifestEntry[] = filteredRows.map((row) => ({
      path: row.artifactPath,
      sha256: row.sha256,
      size: row.byteSize,
      byteSize: row.byteSize,
      version: row.version,
      etag: row.etag,
      contentType: row.contentType,
      updatedAtMs: row.updatedAtMs,
    }));

    const etagDigest = sha256Hex(
      JSON.stringify({ spaceId: verifiedSpaceId, prefix: cleanPrefix ?? null, entries }),
    ).slice(0, 32);
    const etag = `"drv-manifest-${etagDigest}"`;

    // Matches Desktop `space-drive-sync.js:computeDriveManifestSha256` (hashes JSON of manifest minus `manifestSha256`)
    const canonicalManifest: Omit<SpaceDriveManifest, 'manifestSha256'> = {
      spaceId: verifiedSpaceId,
      ...(cleanPrefix ? { prefix: cleanPrefix } : {}),
      etag,
      entries,
    };
    const manifestSha256 = sha256Hex(Buffer.from(JSON.stringify(canonicalManifest), 'utf8'));

    return {
      ...canonicalManifest,
      manifestSha256,
    };
  }

  putArtifact(
    actorUserId: string,
    spaceId: string,
    rawArtifactPath: string,
    input: SpaceDriveUploadInput,
  ): SpaceDriveUploadResult {
    const verifiedSpaceId = assertVerifiedAccountHubSpaceId(
      this.db,
      actorUserId,
      spaceId,
      this.resolveHubSpaceId,
    );
    const artifactPath = normalizeDriveArtifactPath(rawArtifactPath);

    if (input.body.byteLength > this.maxArtifactBytes) {
      throw new AppError({
        code: 'FILE_TOO_LARGE',
        status: 413,
        message: `Space Drive upload exceeds limit of ${this.maxArtifactBytes} bytes`,
      });
    }

    const expectedContentSha256 = normalizeOptionalSha256Header(
      input.contentSha256,
      'X-Content-SHA256',
    );
    const expectedChunkSha256 = normalizeOptionalSha256Header(input.chunkSha256, 'X-Chunk-SHA256');
    const contentType = normalizeContentType(input.contentType);

    if (expectedChunkSha256) {
      const actualChunkSha256 = sha256Hex(input.body);
      if (!timingSafeEqualHex(actualChunkSha256, expectedChunkSha256)) {
        throw new AppError({
          code: 'DRIVE_CHECKSUM_MISMATCH',
          status: 400,
          message: `Chunk SHA-256 mismatch for ${artifactPath}`,
        });
      }
    }

    const existingBefore = this.db
      .select()
      .from(spaceDriveArtifacts)
      .where(
        and(
          eq(spaceDriveArtifacts.spaceId, verifiedSpaceId),
          eq(spaceDriveArtifacts.artifactPath, artifactPath),
        ),
      )
      .get();

    if (!matchesIfMatchHeader(input.ifMatch, existingBefore?.etag ?? null)) {
      throw new AppError({
        code: 'DRIVE_ETAG_CONFLICT',
        status: 412,
        message: 'Space Drive ETag precondition failed',
        details: { currentEtag: existingBefore?.etag ?? null },
      });
    }

    const rawContentRange =
      typeof input.contentRange === 'string' && input.contentRange.trim()
        ? input.contentRange.trim()
        : null;

    if (rawContentRange) {
      return this.handleChunkedUpload({
        actorUserId,
        spaceId: verifiedSpaceId,
        artifactPath,
        body: input.body,
        contentRange: rawContentRange,
        expectedContentSha256,
        contentType,
        ifMatch: input.ifMatch,
      });
    }

    return this.handleSingleShotUpload({
      actorUserId,
      spaceId: verifiedSpaceId,
      artifactPath,
      body: input.body,
      expectedContentSha256,
      contentType,
      ifMatch: input.ifMatch,
    });
  }

  private handleSingleShotUpload(params: {
    actorUserId: string;
    spaceId: string;
    artifactPath: string;
    body: Buffer;
    expectedContentSha256: string | null;
    contentType: string;
    ifMatch?: string | null;
  }): SpaceDriveUploadCompletedResult {
    const actualSha256 = sha256Hex(params.body);
    if (
      params.expectedContentSha256 &&
      !timingSafeEqualHex(actualSha256, params.expectedContentSha256)
    ) {
      throw new AppError({
        code: 'DRIVE_CHECKSUM_MISMATCH',
        status: 400,
        message: `Content SHA-256 mismatch for ${params.artifactPath}`,
      });
    }

    const { spaceDir, finalPath, stagingDir, stagingPath } = this.resolvePaths(
      params.spaceId,
      params.artifactPath,
    );
    mkdirSync(stagingDir, { recursive: true });
    mkdirSync(spaceDir, { recursive: true });

    try {
      writeBufferAtOffsetSync(stagingPath, params.body, 0, true);
      return this.commitStagedArtifact({
        actorUserId: params.actorUserId,
        spaceId: params.spaceId,
        artifactPath: params.artifactPath,
        stagingPath,
        finalPath,
        sha256: actualSha256,
        byteSize: params.body.byteLength,
        contentType: params.contentType,
        ifMatch: params.ifMatch,
      });
    } catch (err) {
      rmSync(stagingPath, { force: true });
      throw err;
    }
  }

  private handleChunkedUpload(params: {
    actorUserId: string;
    spaceId: string;
    artifactPath: string;
    body: Buffer;
    contentRange: string;
    expectedContentSha256: string | null;
    contentType: string;
    ifMatch?: string | null;
  }): SpaceDriveUploadResult {
    const range = parseContentRangeHeader(
      params.contentRange,
      params.body.byteLength,
      this.maxArtifactBytes,
    );

    const stagingDiscriminator = `${params.expectedContentSha256 ?? 'open'}:${range.total}`;
    const { spaceDir, finalPath, stagingDir, stagingPath } = this.resolvePaths(
      params.spaceId,
      params.artifactPath,
      stagingDiscriminator,
    );
    mkdirSync(stagingDir, { recursive: true });

    if (range.start === 0) {
      writeBufferAtOffsetSync(stagingPath, params.body, 0, true);
    } else {
      if (!existsSync(stagingPath)) {
        throw new AppError({
          code: 'DRIVE_RANGE_NOT_SATISFIABLE',
          status: 416,
          message: `Cannot resume chunk at offset ${range.start}: no staged upload found`,
          details: { totalBytes: 0 },
        });
      }
      const st = statSync(stagingPath);
      if (range.start > st.size) {
        throw new AppError({
          code: 'DRIVE_RANGE_NOT_SATISFIABLE',
          status: 416,
          message: `Chunk offset ${range.start} exceeds staged bytes ${st.size}`,
          details: { totalBytes: st.size },
        });
      }
      writeBufferAtOffsetSync(stagingPath, params.body, range.start, false);
    }

    const receivedBytes = range.end + 1;
    if (receivedBytes < range.total) {
      return {
        completed: false,
        spaceId: params.spaceId,
        path: params.artifactPath,
        receivedBytes,
        totalBytes: range.total,
      };
    }

    // Final byte received: verify full staged file size & SHA-256, then atomically promote.
    try {
      const verified = hashFileSync(stagingPath);
      if (verified.bytes !== range.total) {
        throw new AppError({
          code: 'DRIVE_CHECKSUM_MISMATCH',
          status: 400,
          message: `Staged artifact size (${verified.bytes}) does not match Content-Range total (${range.total})`,
        });
      }
      if (
        params.expectedContentSha256 &&
        !timingSafeEqualHex(verified.sha256, params.expectedContentSha256)
      ) {
        throw new AppError({
          code: 'DRIVE_CHECKSUM_MISMATCH',
          status: 400,
          message: `Full artifact SHA-256 mismatch after chunked upload for ${params.artifactPath}`,
        });
      }
      mkdirSync(spaceDir, { recursive: true });
      return this.commitStagedArtifact({
        actorUserId: params.actorUserId,
        spaceId: params.spaceId,
        artifactPath: params.artifactPath,
        stagingPath,
        finalPath,
        sha256: verified.sha256,
        byteSize: verified.bytes,
        contentType: params.contentType,
        ifMatch: params.ifMatch,
      });
    } catch (err) {
      rmSync(stagingPath, { force: true });
      throw err;
    }
  }

  private commitStagedArtifact(params: {
    actorUserId: string;
    spaceId: string;
    artifactPath: string;
    stagingPath: string;
    finalPath: string;
    sha256: string;
    byteSize: number;
    contentType: string;
    ifMatch?: string | null;
  }): SpaceDriveUploadCompletedResult {
    return this.db.transaction((tx) => {
      const existing = tx
        .select()
        .from(spaceDriveArtifacts)
        .where(
          and(
            eq(spaceDriveArtifacts.spaceId, params.spaceId),
            eq(spaceDriveArtifacts.artifactPath, params.artifactPath),
          ),
        )
        .get();

      const currentEtag = existing?.etag ?? null;
      if (!matchesIfMatchHeader(params.ifMatch, currentEtag)) {
        throw new AppError({
          code: 'DRIVE_ETAG_CONFLICT',
          status: 412,
          message: 'Space Drive ETag precondition failed',
          details: { currentEtag },
        });
      }

      const nowMs = this.now();
      const nextVersion = existing ? existing.version + 1 : 1;
      const nextEtag = computeArtifactEtag(nextVersion, params.sha256);

      atomicRenameSync(params.stagingPath, params.finalPath);

      if (existing) {
        tx.update(spaceDriveArtifacts)
          .set({
            ownerUserId: params.actorUserId,
            sha256: params.sha256,
            byteSize: params.byteSize,
            version: nextVersion,
            etag: nextEtag,
            contentType: params.contentType,
            storagePath: params.finalPath,
            updatedAtMs: nowMs,
          })
          .where(
            and(
              eq(spaceDriveArtifacts.spaceId, params.spaceId),
              eq(spaceDriveArtifacts.artifactPath, params.artifactPath),
            ),
          )
          .run();
      } else {
        tx.insert(spaceDriveArtifacts)
          .values({
            spaceId: params.spaceId,
            artifactPath: params.artifactPath,
            ownerUserId: params.actorUserId,
            sha256: params.sha256,
            byteSize: params.byteSize,
            version: nextVersion,
            etag: nextEtag,
            contentType: params.contentType,
            storagePath: params.finalPath,
            createdAtMs: nowMs,
            updatedAtMs: nowMs,
          })
          .run();
      }

      return {
        completed: true,
        created: !existing,
        spaceId: params.spaceId,
        path: params.artifactPath,
        artifactPath: params.artifactPath,
        sha256: params.sha256,
        size: params.byteSize,
        byteSize: params.byteSize,
        version: nextVersion,
        etag: nextEtag,
        contentType: params.contentType,
        updatedAtMs: nowMs,
      };
    });
  }

  getArtifact(
    actorUserId: string,
    spaceId: string,
    rawArtifactPath: string,
    options: { ifMatch?: string | null; range?: string | null } = {},
  ): SpaceDriveDownloadResult {
    const verifiedSpaceId = assertVerifiedAccountHubSpaceId(
      this.db,
      actorUserId,
      spaceId,
      this.resolveHubSpaceId,
    );
    const artifactPath = normalizeDriveArtifactPath(rawArtifactPath);

    const row = this.db
      .select()
      .from(spaceDriveArtifacts)
      .where(
        and(
          eq(spaceDriveArtifacts.spaceId, verifiedSpaceId),
          eq(spaceDriveArtifacts.artifactPath, artifactPath),
        ),
      )
      .get();

    if (!row || !existsSync(row.storagePath)) {
      throw new AppError({
        code: 'DRIVE_ARTIFACT_NOT_FOUND',
        status: 404,
        message: `Space Drive artifact '${artifactPath}' not found`,
      });
    }

    if (!matchesIfMatchHeader(options.ifMatch, row.etag)) {
      throw new AppError({
        code: 'DRIVE_ETAG_CONFLICT',
        status: 412,
        message: 'Space Drive ETag precondition failed',
        details: { currentEtag: row.etag },
      });
    }

    const rawRange =
      typeof options.range === 'string' && options.range.trim() ? options.range.trim() : null;

    if (rawRange) {
      const { start, end } = parseDownloadRangeHeader(rawRange, row.byteSize);
      const body = readFileRangeSync(row.storagePath, start, end);
      return {
        spaceId: verifiedSpaceId,
        path: row.artifactPath,
        sha256: row.sha256,
        etag: row.etag,
        contentType: row.contentType,
        totalBytes: row.byteSize,
        status: 206,
        contentRange: `bytes ${start}-${end}/${row.byteSize}`,
        body,
      };
    }

    const body = readFileSync(row.storagePath);
    return {
      spaceId: verifiedSpaceId,
      path: row.artifactPath,
      sha256: row.sha256,
      etag: row.etag,
      contentType: row.contentType,
      totalBytes: row.byteSize,
      status: 200,
      body,
    };
  }
}
