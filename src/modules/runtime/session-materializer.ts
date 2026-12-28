import { eventLinks, validateReplacements } from './event-links.js';
import { createHash, randomUUID, timingSafeEqual } from 'node:crypto';
import {
  existsSync,
  lstatSync,
  mkdirSync,
  realpathSync,
  renameSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { dirname, isAbsolute, join, relative, resolve, sep } from 'node:path';
import { AppError } from '../../shared/errors.js';
import {
  VERIFIED_RECEIPT_REQUIRED_FIELDS,
  type VerifiedMaterializationReceipt,
  type WorkspaceSnapshotV1,
} from '../switches/contract.js';
import {
  deriveSandboxInternalToken,
  SANDBOX_INTERNAL_TOKEN_HEADER,
  SANDBOX_SPACE_ID_HEADER,
} from './docker-sandbox-driver.js';

export {
  deriveSandboxInternalToken,
  SANDBOX_INTERNAL_TOKEN_HEADER,
  SANDBOX_SPACE_ID_HEADER,
};

export type CloudTargetMode = 'cloud-sandbox' | 'cloud-local-target';

export type CloudExecutionTarget =
  | { kind: 'sandbox' }
  | { kind: 'local-daemon'; deviceId: string };

export interface CloudTargetMetadata {
  targetMode: CloudTargetMode;
  executionTarget: CloudExecutionTarget;
  targetDeviceId?: string;
}

export interface SessionMaterializeEvent {
  seq: number;
  type: string;
  time: number;
  data: unknown;
  surfaceOp?: unknown;
  sourceEventSeqs?: number[];
  ignorable?: boolean;
}

export interface SessionMaterializeAttachment {
  attachmentId: string;
  sha256: string;
  kind: 'image' | 'file';
  mediaType: string;
  bytes: number;
  originalName?: string;
}

export interface SessionMaterializePayload {
  sessionId: string;
  spaceId: string;
  title: string;
  createdAtMs: number;
  updatedAtMs: number;
  cwd?: string | null;
  lineage?: {
    origin?: string;
    parentSessionId?: string | null;
    isSeeded?: boolean;
    inheritedEventCount?: number;
    delegationDepth?: number;
    agentPreset?: string | null;
  };
  events: SessionMaterializeEvent[];
  attachments: SessionMaterializeAttachment[];
  blobs: Record<string, string>;
  staging?: boolean;
  sealedEventCount?: number;
  operationId?: string;
  rootDigest?: string;
  targetInstanceId?: string;
  targetMode?: CloudTargetMode;
  leaseEpoch?: number;
  expectedOwnerTag?: string;
  botHomeRel?: string;
  workspaceSnapshot?: WorkspaceSnapshotV1;
}

export interface SessionMaterializeResult {
  ok: true;
  via: 'http' | 'local-fs';
  sessionId: string;
  rawSessionId: string;
  cwd: string;
  eventCount: number;
  attachmentCount: number;
  verified: true;
  staged?: boolean;
  operationId?: string;
  rootDigest?: string;
  targetInstanceId?: string;
  targetMode?: string;
  workspaceSynced?: boolean;
  workspaceDigest?: string;
  workspaceFileCount?: number;
}

export interface ActiveUpstreamExportResult {
  ok: true;
  sessionId: string;
  rawSessionId: string;
  cwd: string;
  title: string;
  createdAtMs: number;
  updatedAtMs: number;
  lineage?: SessionMaterializePayload['lineage'];
  tailSeq: number | null;
  eventCount: number;
  attachmentCount: number;
  rootDigest: string;
  frozen: boolean;
  freezeOperationId?: string | null;
  events: SessionMaterializeEvent[];
  attachments: SessionMaterializeAttachment[];
  blobs: Record<string, string>;
  workspaceSnapshot?: WorkspaceSnapshotV1;
}

export interface ActivateStagedSessionResult {
  ok: true;
  verified: true;
  activated: true;
  workspaceId?: string;
  operationId: string;
  rawSessionId: string;
  sessionId: string;
  cwd: string;
  leaseEpoch: number;
  rootDigest: string;
}

export interface DiscardStagedSessionResult {
  ok: true;
  discarded: true;
  operationId: string;
  unfrozen: boolean;
}

export interface BotStateFileEntry {
  relPath: string;
  sha256: string;
  bytes?: number;
  contentBase64: string;
}

export interface StageBotStateResult {
  domainDigest?: string;
  ok: true;
  verified: true;
  staged: true;
  operationId: string;
  botId: string;
  botHomeRel: string;
  botHomeDir: string;
  rootDigest: string;
  contentDigest: string;
  fileCount: number;
}

export interface ActivateBotStateResult {
  ok: true;
  verified: true;
  activated: true;
  operationId: string;
  botId: string;
  botHomeRel: string;
  botHomeDir: string;
  leaseEpoch: number;
  rootDigest: string;
  fileCount: number;
}

export interface ExportedBotStateResult {
  operationId?: string;
  leaseEpoch?: number;
  whaleDomain?: Record<string, unknown>;
  fileCount: number;
  ok: true;
  botId: string;
  botHomeRel: string;
  botStateDigest: string;
  files: Array<{
    relPath: string;
    sha256: string;
    bytes: number;
    contentBase64: string;
  }>;
}

const SAFE_ID_RE = /^[A-Za-z0-9_-]{1,128}$/;
const SHA256_HEX_RE = /^[0-9a-f]{64}$/;

export function resolveCloudExecutionTarget(
  descriptor?: { targetDeviceId?: string | null } | null,
): CloudTargetMetadata {
  const rawDeviceId =
    typeof descriptor?.targetDeviceId === 'string' ? descriptor.targetDeviceId.trim() : '';
  if (rawDeviceId) {
    return {
      targetMode: 'cloud-local-target',
      targetDeviceId: rawDeviceId,
      executionTarget: {
        kind: 'local-daemon',
        deviceId: rawDeviceId,
      },
    };
  }
  return {
    targetMode: 'cloud-sandbox',
    executionTarget: { kind: 'sandbox' },
  };
}

/**
 * Injective path-segment encoder matching `dsh-session-persistence-jsonl`.
 */
export function encodeSegment(raw: string): string {
  if (typeof raw !== 'string' || raw.length === 0) {
    throw new AppError({
      code: 'VALIDATION_ERROR',
      status: 400,
      message: 'Session path segment must be non-empty',
    });
  }
  if (raw === '.') return '~002E';
  if (raw === '..') return '~002E~002E';
  let out = '';
  for (let i = 0; i < raw.length; i += 1) {
    const code = raw.charCodeAt(i);
    const ch = String.fromCharCode(code);
    out +=
      ch !== '~' && /^[A-Za-z0-9._-]$/.test(ch)
        ? ch
        : `~${code.toString(16).toUpperCase().padStart(4, '0')}`;
  }
  return out;
}

/**
 * Readable project directory key matching `dsh-session-persistence-jsonl`.
 */
export function projectKey(cwd: string): string {
  if (typeof cwd !== 'string' || cwd.length === 0) {
    throw new AppError({
      code: 'VALIDATION_ERROR',
      status: 400,
      message: 'Project cwd must be non-empty',
    });
  }
  let readable = '';
  let sepRun = false;
  for (let i = 0; i < cwd.length; i += 1) {
    const code = cwd.charCodeAt(i);
    const ch = String.fromCharCode(code);
    if (ch === '/' || ch === '\\' || ch === ':') {
      if (!sepRun) readable += '-';
      sepRun = true;
    } else if (ch !== '~' && /^[A-Za-z0-9._-]$/.test(ch)) {
      readable += ch;
      sepRun = false;
    } else {
      readable += `~${code.toString(16).toUpperCase().padStart(4, '0')}`;
      sepRun = false;
    }
  }
  const slug = readable.replace(/^-+/, '') || 'root';
  return `--${slug.slice(0, 251)}--`;
}

function sha256Hex(buf: Buffer): string {
  return createHash('sha256').update(buf).digest('hex');
}

function sha256EqualHex(a: string, b: string): boolean {
  const normA = a.trim().toLowerCase();
  const normB = b.trim().toLowerCase();
  if (!SHA256_HEX_RE.test(normA) || !SHA256_HEX_RE.test(normB)) return false;
  return timingSafeEqual(Buffer.from(normA, 'utf8'), Buffer.from(normB, 'utf8'));
}

function isRelativeInside(rootDir: string, targetPath: string): boolean {
  const rel = relative(resolve(rootDir), resolve(targetPath));
  return rel === '' || (rel !== '..' && !rel.startsWith(`..${sep}`) && !isAbsolute(rel));
}

function lstatIfExists(targetPath: string) {
  try {
    return lstatSync(targetPath);
  } catch (err) {
    if (err && typeof err === 'object' && 'code' in err && (err as { code?: string }).code === 'ENOENT') {
      return null;
    }
    throw err;
  }
}

function assertNoSymlinkUnder(rootDir: string, targetPath: string): string {
  const absRoot = resolve(rootDir);
  const absTarget = resolve(targetPath);
  if (!isRelativeInside(absRoot, absTarget)) {
    throw new AppError({
      code: 'VALIDATION_ERROR',
      status: 400,
      message: `Materialization path escapes container root: ${targetPath}`,
    });
  }
  const rootStat = lstatIfExists(absRoot);
  if (rootStat?.isSymbolicLink()) {
    throw new AppError({
      code: 'VALIDATION_ERROR',
      status: 400,
      message: `Symlink forbidden at container root: ${absRoot}`,
    });
  }
  const rootReal = rootStat ? realpathSync(absRoot) : null;
  const segments = relative(absRoot, absTarget).split(sep).filter(Boolean);
  let cursor = absRoot;
  for (const segment of segments) {
    cursor = join(cursor, segment);
    const st = lstatIfExists(cursor);
    if (!st) break;
    if (st.isSymbolicLink()) {
      throw new AppError({
        code: 'VALIDATION_ERROR',
        status: 400,
        message: `Symlink forbidden at path segment: ${cursor}`,
      });
    }
    if (rootReal && !isRelativeInside(rootReal, realpathSync(cursor))) {
      throw new AppError({
        code: 'VALIDATION_ERROR',
        status: 400,
        message: `Realpath escapes container root: ${cursor}`,
      });
    }
  }
  return absTarget;
}

function atomicWriteFile(filePath: string, data: Buffer | string): void {
  mkdirSync(dirname(filePath), { recursive: true });
  const tmpPath = `${filePath}.tmp.${process.pid}.${randomUUID()}`;
  try {
    writeFileSync(tmpPath, data);
    renameSync(tmpPath, filePath);
  } catch (err) {
    try {
      rmSync(tmpPath, { force: true });
    } catch {
      // Ignore temp cleanup failure
    }
    throw err;
  }
}

function resolveContainedSessionCwd(dshHome: string, rawCwd?: string | null): string {
  const defaultWorkspace = join(dshHome, 'workspace');
  mkdirSync(defaultWorkspace, { recursive: true });
  if (typeof rawCwd === 'string' && rawCwd.trim()) {
    const trimmed = rawCwd.trim();
    const isForeignWindowsPathOnPosix =
      sep === '/' && (/^[A-Za-z]:[\\/]/.test(trimmed) || trimmed.includes('\\'));
    if (!trimmed.includes('\0') && !isForeignWindowsPathOnPosix) {
      const candidate = isAbsolute(trimmed) ? resolve(trimmed) : resolve(defaultWorkspace, trimmed);
      if (isRelativeInside(dshHome, candidate)) {
        const safe = assertNoSymlinkUnder(dshHome, candidate);
        mkdirSync(safe, { recursive: true });
        return safe;
      }
    }
  }
  return resolve(defaultWorkspace);
}

/**
 * Materialize a Portable Session Bundle payload into a Harness v4 `dshHome` directory:
 * - Writes SHA-256-verified attachments to `<dshHome>/attachments/v1/{objects|file-objects}/<sha2>/<sha>`
 * - Writes `<dshHome>/sessions/<projectKey(resolvedCwd)>/<encodeSegment(sessionId)>/session.v4.jsonl`
 *   with a guaranteed non-empty valid `header.cwd` (required by DSH v4 `validateObservationAddress`).
 */
export function materializeBundleToDshHome(input: {
  dshHome: string;
  payload: SessionMaterializePayload;
}): {
  sessionId: string;
  cwd: string;
  sessionPath: string;
  eventCount: number;
  attachmentCount: number;
  verified: boolean;
} {
  const { dshHome, payload } = input;
  if (!SAFE_ID_RE.test(payload.sessionId)) {
    throw new AppError({
      code: 'VALIDATION_ERROR',
      status: 400,
      message: `Invalid sessionId for materialization: ${payload.sessionId}`,
    });
  }

  mkdirSync(dshHome, { recursive: true });
  const resolvedCwd = resolveContainedSessionCwd(dshHome, payload.cwd);

  // 1. Write all attachments atomically with SHA-256 verification.
  const writtenAttachmentPaths: string[] = [];
  try {
    for (const att of payload.attachments) {
      const sha = att.sha256.trim().toLowerCase();
      if (!SHA256_HEX_RE.test(sha)) {
        throw new AppError({
          code: 'VALIDATION_ERROR',
          status: 400,
          message: `Invalid attachment sha256: ${att.sha256}`,
        });
      }
      const b64 = payload.blobs[sha] ?? payload.blobs[att.sha256];
      if (typeof b64 !== 'string') {
        throw new AppError({
          code: 'SESSION_MATERIALIZE_FAILED',
          status: 502,
          message: `Missing attachment blob ${sha} during materialization`,
        });
      }
      const bytes = Buffer.from(b64, 'base64');
      if (!sha256EqualHex(sha256Hex(bytes), sha)) {
        throw new AppError({
          code: 'SESSION_MATERIALIZE_FAILED',
          status: 502,
          message: `Attachment blob ${sha} failed SHA-256 verification during materialization`,
        });
      }
      const subdir = att.kind === 'file' ? 'file-objects' : 'objects';
      const targetPath = assertNoSymlinkUnder(
        dshHome,
        join(dshHome, 'attachments', 'v1', subdir, sha.slice(0, 2), sha),
      );
      if (!existsSync(targetPath)) {
        atomicWriteFile(targetPath, bytes);
        writtenAttachmentPaths.push(targetPath);
      }
    }

    // 2. Build Harness v4 JSONL with valid header.cwd and ordered events.
    const lineage = payload.lineage ?? {};
    const header: Record<string, unknown> = {
      type: 'session',
      version: 4,
      id: payload.sessionId,
      createdAt: Number.isFinite(payload.createdAtMs) && payload.createdAtMs > 0
        ? payload.createdAtMs
        : Date.now(),
      cwd: resolvedCwd,
      isSeeded: Boolean(lineage.isSeeded),
      delegationDepth:
        typeof lineage.delegationDepth === 'number' && Number.isFinite(lineage.delegationDepth)
          ? Math.max(0, Math.min(64, Math.floor(lineage.delegationDepth)))
          : 0,
    };
    if (typeof lineage.parentSessionId === 'string' && lineage.parentSessionId.trim()) {
      header.parentSession = lineage.parentSessionId.trim();
    }
    if (typeof lineage.agentPreset === 'string' && lineage.agentPreset.trim()) {
      header.agentPreset = lineage.agentPreset.trim();
    }

    const sortedEvents = [...payload.events].sort((a, b) => a.seq - b.seq);
    const hasTitleEvent = sortedEvents.some(
      (evt) =>
        evt.type === 'session/title' ||
        (evt.type === 'session/presentation' &&
          evt.data &&
          typeof evt.data === 'object' &&
          typeof (evt.data as Record<string, unknown>).title === 'string' &&
          String((evt.data as Record<string, unknown>).title).trim().length > 0),
    );
    const normalizedEvents: SessionMaterializeEvent[] = [...sortedEvents];
    if (payload.sealedEventCount === undefined && !hasTitleEvent && payload.title.trim()) {
      const nextSeq =
        normalizedEvents.length > 0 ? normalizedEvents[normalizedEvents.length - 1]!.seq + 1 : 0;
      normalizedEvents.push({
        seq: nextSeq,
        type: 'session/title',
        time: payload.updatedAtMs || payload.createdAtMs || Date.now(),
        data: { title: payload.title.trim() },
      });
    }

    const lines = [JSON.stringify(header)];
    for (const evt of normalizedEvents) {
      const rec: Record<string, unknown> = {
        type: evt.type,
        seq: evt.seq,
        time: evt.time,
        data: evt.data ?? {},
      };
      Object.assign(rec, eventLinks(evt));
      if (evt.ignorable !== undefined) rec.ignorable = Boolean(evt.ignorable);
      lines.push(JSON.stringify(rec));
    }

    const sessionDir = assertNoSymlinkUnder(
      dshHome,
      join(dshHome, 'sessions', projectKey(resolvedCwd), encodeSegment(payload.sessionId)),
    );
    const sessionPath = assertNoSymlinkUnder(dshHome, join(sessionDir, 'session.v4.jsonl'));
    atomicWriteFile(sessionPath, `${lines.join('\n')}\n`);

    return {
      sessionId: payload.sessionId,
      cwd: resolvedCwd,
      sessionPath,
      eventCount: normalizedEvents.length,
      attachmentCount: payload.attachments.length,
      verified: existsSync(sessionPath),
    };
  } catch (err) {
    for (const p of writtenAttachmentPaths) {
      try {
        rmSync(p, { force: true });
      } catch {
        // Best-effort cleanup
      }
    }
    throw err;
  }
}

/**
 * Strictly validate a target host materialization verification receipt against
 * `execution-switch-contract.json`'s `verifiedReceiptRequiredFields`.
 */
export function validateVerifiedReceipt(
  raw: unknown,
  expected: {
    operationId?: string;
    rawSessionId?: string;
    rootDigest?: string;
    targetMode?: string;
    targetInstanceId?: string;
    status?: number;
  } = {},
): VerifiedMaterializationReceipt {
  const errStatus = expected.status ?? 422;
  const fail = (message: string): never => {
    throw new AppError({
      code: 'VERIFICATION_FAILED',
      status: errStatus,
      message,
    });
  };

  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    fail('Verified receipt must be a non-null JSON object');
  }
  const rec = raw as Record<string, unknown>;

  for (const field of VERIFIED_RECEIPT_REQUIRED_FIELDS) {
    if (!(field in rec) || rec[field] === undefined || rec[field] === null) {
      fail(`Verified receipt is missing required field '${field}'`);
    }
  }

  if (rec.ok !== true) {
    fail('Verified receipt must explicitly carry ok: true');
  }
  if (rec.verified !== true) {
    fail('Verified receipt must explicitly carry verified: true');
  }

  const readNonEmptyString = (field: string): string => {
    const val = rec[field];
    if (typeof val !== 'string' || !val.trim()) {
      fail(`Verified receipt field '${field}' must be a non-empty string`);
    }
    return (val as string).trim();
  };

  const operationId = readNonEmptyString('operationId');
  const rawSessionId = readNonEmptyString('rawSessionId');
  const rootDigest = readNonEmptyString('rootDigest').toLowerCase();
  const targetMode = readNonEmptyString('targetMode');
  const targetInstanceId = readNonEmptyString('targetInstanceId');
  const cwd = readNonEmptyString('cwd');

  if (cwd.includes('\0') || /(?:^|[\\/])\.\.(?:[\\/]|$)/.test(cwd)) {
    fail(`Verified receipt cwd is unsafe: ${cwd}`);
  }
  if (expected.operationId && operationId !== expected.operationId) {
    fail(
      `Verified receipt operationId mismatch: expected ${expected.operationId}, got ${operationId}`,
    );
  }
  if (expected.rawSessionId && rawSessionId !== expected.rawSessionId) {
    fail(
      `Verified receipt rawSessionId mismatch: expected ${expected.rawSessionId}, got ${rawSessionId}`,
    );
  }
  if (expected.rootDigest && rootDigest !== expected.rootDigest.trim().toLowerCase()) {
    fail(
      `Verified receipt rootDigest mismatch: expected ${expected.rootDigest}, got ${rootDigest}`,
    );
  }
  if (expected.targetMode && targetMode !== expected.targetMode) {
    fail(
      `Verified receipt targetMode mismatch: expected ${expected.targetMode}, got ${targetMode}`,
    );
  }
  if (expected.targetInstanceId && targetInstanceId !== expected.targetInstanceId) {
    fail(
      `Verified receipt targetInstanceId mismatch: expected ${expected.targetInstanceId}, got ${targetInstanceId}`,
    );
  }

  return {
    ok: true,
    verified: true,
    operationId,
    rawSessionId,
    sessionId:
      typeof rec.sessionId === 'string' && rec.sessionId.trim()
        ? rec.sessionId.trim()
        : rawSessionId,
    rootDigest,
    targetMode,
    targetInstanceId,
    cwd,
    ...(typeof rec.eventCount === 'number' ? { eventCount: rec.eventCount } : {}),
    ...(typeof rec.attachmentCount === 'number' ? { attachmentCount: rec.attachmentCount } : {}),
    ...(typeof rec.staged === 'boolean' ? { staged: rec.staged } : {}),
    ...(typeof rec.workspaceSynced === 'boolean' ? { workspaceSynced: rec.workspaceSynced } : {}),
    ...(typeof rec.workspaceDigest === 'string' && rec.workspaceDigest.trim()
      ? { workspaceDigest: rec.workspaceDigest.trim().toLowerCase() }
      : {}),
    ...(typeof rec.workspaceFileCount === 'number'
      ? { workspaceFileCount: rec.workspaceFileCount }
      : {}),
  };
}

function buildInternalSandboxHeaders(input: {
  spaceId: string;
  actorUserId?: string;
  executionOwnerId?: string;
  internalToken?: string;
}): Record<string, string> {
  return {
    'content-type': 'application/json; charset=utf-8',
    [SANDBOX_SPACE_ID_HEADER]: input.spaceId,
    ...(input.actorUserId ? { 'x-wisle-actor-user-id': input.actorUserId } : {}),
    ...(input.executionOwnerId ? { 'x-wisle-execution-owner-id': input.executionOwnerId } : {}),
    ...(input.internalToken ? { [SANDBOX_INTERNAL_TOKEN_HEADER]: input.internalToken } : {}),
  };
}

async function parseStrictJsonResponseObject(
  res: Response,
  contextLabel: string,
): Promise<Record<string, unknown>> {
  let rawText: string;
  try {
    rawText = await res.text();
  } catch (err) {
    throw new AppError({
      code: 'VERIFICATION_FAILED',
      status: 502,
      retryable: true,
      message: `${contextLabel}: failed to read response body (${err instanceof Error ? err.message : String(err)})`,
    });
  }
  const trimmed = rawText.trim();
  if (!trimmed) {
    throw new AppError({
      code: 'VERIFICATION_FAILED',
      status: 502,
      retryable: true,
      message: `${contextLabel}: upstream returned empty 2xx body instead of verified JSON receipt`,
    });
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(trimmed);
  } catch {
    throw new AppError({
      code: 'VERIFICATION_FAILED',
      status: 502,
      retryable: true,
      message: `${contextLabel}: upstream returned non-JSON 2xx body instead of verified JSON receipt`,
    });
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new AppError({
      code: 'VERIFICATION_FAILED',
      status: 502,
      retryable: true,
      message: `${contextLabel}: upstream JSON response must be an object`,
    });
  }
  return parsed as Record<string, unknown>;
}

/**
 * Push a session bundle into an active Space upstream runtime:
 * 1. Primary path: POST `${upstreamBaseUrl}/_wisle/sessions/materialize` with strict JSON verification.
 * 2. Fallback path (HTTP 404 only, non-staging, when a local host `dshHomeDir` exists): write Harness v4 JSONL + attachments directly.
 */
export async function materializeSessionIntoUpstream(input: {
  upstreamBaseUrl: string;
  spaceId: string;
  actorUserId: string;
  executionOwnerId: string;
  dshHomeDir?: string;
  internalToken?: string;
  payload: SessionMaterializePayload;
  fetchImpl?: typeof fetch;
  timeoutMs?: number;
}): Promise<SessionMaterializeResult> {
  const fetchFn = input.fetchImpl ?? fetch;
  const endpoint = `${input.upstreamBaseUrl.replace(/\/+$/, '')}/_wisle/sessions/materialize`;
  const timeoutMs = input.timeoutMs ?? 20_000;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  timer.unref?.();

  let res: Response;
  try {
    res = await fetchFn(endpoint, {
      method: 'POST',
      headers: buildInternalSandboxHeaders({
        spaceId: input.spaceId,
        actorUserId: input.actorUserId,
        executionOwnerId: input.executionOwnerId,
        internalToken: input.internalToken,
      }),
      body: JSON.stringify(input.payload),
      signal: controller.signal,
    });
  } catch (err) {
    throw new AppError({
      code: 'SESSION_MATERIALIZE_FAILED',
      status: 502,
      retryable: true,
      message: `Failed to reach Space upstream for session materialization: ${err instanceof Error ? err.message : String(err)}`,
    });
  } finally {
    clearTimeout(timer);
  }

  if (res.ok) {
    const parsed = await parseStrictJsonResponseObject(res, 'Session materialization verification');
    if (parsed.ok !== true || parsed.verified !== true) {
      throw new AppError({
        code: 'VERIFICATION_FAILED',
        status: 502,
        retryable: true,
        message:
          typeof parsed.error === 'string' && parsed.error
            ? `Upstream session materialization verification failed: ${parsed.error}`
            : 'Upstream session materialization response must explicitly return ok: true and verified: true',
      });
    }

    const returnedRawSessionId =
      typeof parsed.rawSessionId === 'string' && parsed.rawSessionId.trim()
        ? parsed.rawSessionId.trim()
        : typeof parsed.sessionId === 'string' && parsed.sessionId.trim()
          ? parsed.sessionId.trim()
          : '';
    if (!returnedRawSessionId || returnedRawSessionId !== input.payload.sessionId) {
      throw new AppError({
        code: 'VERIFICATION_FAILED',
        status: 502,
        message: `Upstream sessionId mismatch during materialization: expected ${input.payload.sessionId}, got ${returnedRawSessionId || '<missing>'}`,
      });
    }

    const returnedCwd = typeof parsed.cwd === 'string' ? parsed.cwd.trim() : '';
    if (!returnedCwd || returnedCwd.includes('\0')) {
      throw new AppError({
        code: 'VERIFICATION_FAILED',
        status: 502,
        message: 'Upstream session materialization response missing valid non-empty cwd',
      });
    }

    const returnedOperationId =
      typeof parsed.operationId === 'string' && parsed.operationId.trim()
        ? parsed.operationId.trim()
        : undefined;
    if (input.payload.operationId && returnedOperationId !== input.payload.operationId) {
      throw new AppError({
        code: 'VERIFICATION_FAILED',
        status: 502,
        message: `Upstream operationId mismatch: expected ${input.payload.operationId}, got ${returnedOperationId ?? '<missing>'}`,
      });
    }

    const returnedRootDigest =
      typeof parsed.rootDigest === 'string' && parsed.rootDigest.trim()
        ? parsed.rootDigest.trim().toLowerCase()
        : undefined;
    if (
      input.payload.rootDigest &&
      returnedRootDigest !== input.payload.rootDigest.trim().toLowerCase()
    ) {
      throw new AppError({
        code: 'VERIFICATION_FAILED',
        status: 502,
        message: `Upstream rootDigest mismatch: expected ${input.payload.rootDigest}, got ${returnedRootDigest ?? '<missing>'}`,
      });
    }

    const returnedTargetInstanceId =
      typeof parsed.targetInstanceId === 'string' && parsed.targetInstanceId.trim()
        ? parsed.targetInstanceId.trim()
        : undefined;
    if (
      input.payload.targetInstanceId &&
      returnedTargetInstanceId !== input.payload.targetInstanceId
    ) {
      throw new AppError({
        code: 'VERIFICATION_FAILED',
        status: 502,
        message: `Upstream targetInstanceId mismatch: expected ${input.payload.targetInstanceId}, got ${returnedTargetInstanceId ?? '<missing>'}`,
      });
    }

    const returnedTargetMode =
      typeof parsed.targetMode === 'string' && parsed.targetMode.trim()
        ? parsed.targetMode.trim()
        : undefined;
    if (input.payload.targetMode && returnedTargetMode !== input.payload.targetMode) {
      throw new AppError({
        code: 'VERIFICATION_FAILED',
        status: 502,
        message: `Upstream targetMode mismatch: expected ${input.payload.targetMode}, got ${returnedTargetMode ?? '<missing>'}`,
      });
    }

    if (input.payload.staging === true && parsed.staged !== true) {
      throw new AppError({
        code: 'VERIFICATION_FAILED',
        status: 502,
        message: 'Staging materialization must return staged: true',
      });
    }

    if (input.payload.sealedEventCount !== undefined && (
      parsed.eventCount !== input.payload.sealedEventCount ||
      parsed.attachmentCount !== input.payload.attachments.length
    )) {
      throw new AppError({ code: 'VERIFICATION_FAILED', status: 502, message: 'Missing or incomplete staging counts' });
    }
    const returnedWorkspaceSynced =
      typeof parsed.workspaceSynced === 'boolean' ? parsed.workspaceSynced : undefined;
    const returnedWorkspaceDigest =
      typeof parsed.workspaceDigest === 'string' && parsed.workspaceDigest.trim()
        ? parsed.workspaceDigest.trim().toLowerCase()
        : undefined;
    const returnedWorkspaceFileCount =
      typeof parsed.workspaceFileCount === 'number' && Number.isInteger(parsed.workspaceFileCount)
        ? parsed.workspaceFileCount
        : undefined;
    if (input.payload.workspaceSnapshot) {
      if (returnedWorkspaceSynced !== true) {
        throw new AppError({
          code: 'VERIFICATION_FAILED',
          status: 502,
          message: 'Upstream sandbox did not confirm workspaceSynced: true for workspaceSnapshot',
        });
      }
      const expectedWsDigest = input.payload.workspaceSnapshot.workspaceDigest.trim().toLowerCase();
      if (!returnedWorkspaceDigest || !sha256EqualHex(returnedWorkspaceDigest, expectedWsDigest)) {
        throw new AppError({
          code: 'VERIFICATION_FAILED',
          status: 502,
          message: `Upstream workspaceDigest mismatch: expected ${expectedWsDigest}, got ${returnedWorkspaceDigest ?? '<missing>'}`,
        });
      }
    }

    return {
      ok: true,
      via: 'http',
      sessionId: returnedRawSessionId,
      rawSessionId: returnedRawSessionId,
      cwd: returnedCwd,
      eventCount:
        typeof parsed.eventCount === 'number' ? parsed.eventCount : input.payload.events.length,
      attachmentCount:
        typeof parsed.attachmentCount === 'number'
          ? parsed.attachmentCount
          : input.payload.attachments.length,
      verified: true,
      ...(typeof parsed.staged === 'boolean' ? { staged: parsed.staged } : {}),
      ...(returnedOperationId ? { operationId: returnedOperationId } : {}),
      ...(returnedRootDigest ? { rootDigest: returnedRootDigest } : {}),
      ...(returnedTargetInstanceId ? { targetInstanceId: returnedTargetInstanceId } : {}),
      ...(returnedTargetMode ? { targetMode: returnedTargetMode } : {}),
      ...(returnedWorkspaceSynced !== undefined ? { workspaceSynced: returnedWorkspaceSynced } : {}),
      ...(returnedWorkspaceDigest ? { workspaceDigest: returnedWorkspaceDigest } : {}),
      ...(returnedWorkspaceFileCount !== undefined
        ? { workspaceFileCount: returnedWorkspaceFileCount }
        : {}),
    };
  }

  if (
    res.status === 404 &&
    input.payload.staging !== true &&
    input.dshHomeDir &&
    existsSync(input.dshHomeDir)
  ) {
    const localResult = materializeBundleToDshHome({
      dshHome: input.dshHomeDir,
      payload: input.payload,
    });
    if (!localResult.verified) {
      throw new AppError({
        code: 'VERIFICATION_FAILED',
        status: 502,
        message: 'Local fallback materialization verification failed',
      });
    }
    return {
      ok: true,
      via: 'local-fs',
      sessionId: localResult.sessionId,
      rawSessionId: localResult.sessionId,
      cwd: localResult.cwd,
      eventCount: localResult.eventCount,
      attachmentCount: localResult.attachmentCount,
      verified: true,
    };
  }

  let detail = `HTTP ${res.status}`;
  let parsedErrBody: Record<string, unknown> | null = null;
  try {
    const text = (await res.text()).trim();
    if (text) {
      detail = `${detail}: ${text.slice(0, 300)}`;
      const maybeObj = JSON.parse(text) as unknown;
      if (maybeObj && typeof maybeObj === 'object' && !Array.isArray(maybeObj)) {
        parsedErrBody = maybeObj as Record<string, unknown>;
      }
    }
  } catch {
    // Ignore body read / parse error
  }

  if (res.status === 401 || parsedErrBody?.code === 'INTERNAL_AUTH_REQUIRED') {
    throw new AppError({
      code: 'INTERNAL_AUTH_REQUIRED',
      status: 502,
      message: `Upstream sandbox rejected internal auth (${detail})`,
    });
  }
  if (res.status === 409 && parsedErrBody?.code === 'IDEMPOTENCY_DIGEST_MISMATCH') {
    throw new AppError({
      code: 'IDEMPOTENCY_DIGEST_MISMATCH',
      status: 409,
      message:
        typeof parsedErrBody.error === 'string'
          ? parsedErrBody.error
          : 'Upstream staging idempotency digest mismatch',
    });
  }
  throw new AppError({
    code: 'SESSION_MATERIALIZE_FAILED',
    status: 502,
    retryable: true,
    message: `Upstream session materialization failed (${detail})`,
  });
}

/**
 * Export the live session directly from an active Space sandbox via
 * `POST /_wisle/sessions/export-active` (resolving P0-1 stale DB export).
 */
export async function exportActiveSessionFromSandbox(input: {
  upstreamBaseUrl: string;
  spaceId: string;
  sessionId: string;
  actorUserId?: string;
  executionOwnerId?: string;
  internalToken?: string;
  upToSeq?: number;
  freezeOperationId?: string;
  includeWorkspace?: boolean;
  fetchImpl?: typeof fetch;
  timeoutMs?: number;
}): Promise<
  | { outcome: 'exported'; data: ActiveUpstreamExportResult }
  | { outcome: 'unsupported' }
  | { outcome: 'not_found' }
> {
  const fetchFn = input.fetchImpl ?? fetch;
  const endpoint = `${input.upstreamBaseUrl.replace(/\/+$/, '')}/_wisle/sessions/export-active`;
  const timeoutMs = input.timeoutMs ?? 20_000;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  timer.unref?.();

  let res: Response;
  try {
    res = await fetchFn(endpoint, {
      method: 'POST',
      headers: buildInternalSandboxHeaders({
        spaceId: input.spaceId,
        actorUserId: input.actorUserId,
        executionOwnerId: input.executionOwnerId,
        internalToken: input.internalToken,
      }),
      body: JSON.stringify({
        sessionId: input.sessionId,
        ...(input.upToSeq !== undefined ? { upToSeq: input.upToSeq } : {}),
        ...(input.freezeOperationId ? { freezeOperationId: input.freezeOperationId } : {}),
        ...(input.includeWorkspace === true ? { includeWorkspace: true } : {}),
      }),
      signal: controller.signal,
    });
  } catch (err) {
    throw new AppError({
      code: 'RUNTIME_UNAVAILABLE',
      status: 503,
      retryable: true,
      message: `Failed to reach Space upstream for active session export: ${err instanceof Error ? err.message : String(err)}`,
    });
  } finally {
    clearTimeout(timer);
  }

  if (res.status === 404) {
    let text = '';
    try {
      text = await res.text();
    } catch {
      // Ignore
    }
    try {
      const errJson = JSON.parse(text) as Record<string, unknown>;
      if (errJson && typeof errJson === 'object' && errJson.code === 'SESSION_NOT_FOUND') {
        return { outcome: 'not_found' };
      }
      if (
        errJson &&
        typeof errJson === 'object' &&
        typeof errJson.error === 'string' &&
        /session.*not found/i.test(errJson.error)
      ) {
        return { outcome: 'not_found' };
      }
    } catch {
      // Non-JSON 404 indicates endpoint is not mounted on upstream (e.g. legacy subprocess runner)
    }
    return { outcome: 'unsupported' };
  }

  if (res.status === 401 || res.status === 403) {
    throw new AppError({
      code: 'INTERNAL_AUTH_REQUIRED',
      status: 502,
      message: `Upstream sandbox rejected internal auth on export-active (HTTP ${res.status})`,
    });
  }

  if (!res.ok) {
    const failure = await res.json().catch(() => null) as { code?: string } | null;
    if (res.status === 409 && failure?.code === 'SESSION_BUSY') {
      throw new AppError({
        code: 'SESSION_BUSY', status: 409, retryable: true,
        message: 'Wait for the current response to finish or stop generation before switching',
      });
    }
    throw new AppError({
      code: 'RUNTIME_UNAVAILABLE',
      status: 502,
      retryable: true,
      message: `Upstream active session export failed (HTTP ${res.status})`,
    });
  }

  const parsed = await parseStrictJsonResponseObject(res, 'Active session export');
  if (
    parsed.ok === true &&
    !Array.isArray(parsed.events) &&
    typeof parsed.path === 'string' &&
    parsed.path.startsWith('/_wisle/sessions/export-active')
  ) {
    // Built-in legacy self-hosted test subprocess runner echoes unknown routes as 200 JSON.
    return { outcome: 'unsupported' };
  }
  if (parsed.ok !== true) {
    throw new AppError({
      code: 'VERIFICATION_FAILED',
      status: 502,
      message:
        typeof parsed.error === 'string'
          ? `Upstream active export rejected: ${parsed.error}`
          : 'Upstream active export returned ok !== true',
    });
  }

  const rawSessionId =
    typeof parsed.rawSessionId === 'string' && parsed.rawSessionId.trim()
      ? parsed.rawSessionId.trim()
      : typeof parsed.sessionId === 'string' && parsed.sessionId.trim()
        ? parsed.sessionId.trim()
        : '';
  if (!rawSessionId || rawSessionId !== input.sessionId) {
    throw new AppError({
      code: 'VERIFICATION_FAILED',
      status: 502,
      message: `Active export sessionId mismatch: expected ${input.sessionId}, got ${rawSessionId || '<missing>'}`,
    });
  }
  if (!Array.isArray(parsed.events)) {
    throw new AppError({
      code: 'VERIFICATION_FAILED',
      status: 502,
      message: 'Active export payload missing events array',
    });
  }

  const events: SessionMaterializeEvent[] = parsed.events.map((rawEvt, idx) => {
    if (!rawEvt || typeof rawEvt !== 'object' || Array.isArray(rawEvt)) {
      throw new AppError({
        code: 'VERIFICATION_FAILED',
        status: 502,
        message: `Active export event at index ${idx} is not an object`,
      });
    }
    const rec = rawEvt as Record<string, unknown>;
    if (typeof rec.type !== 'string' || !rec.type) {
      throw new AppError({
        code: 'VERIFICATION_FAILED',
        status: 502,
        message: `Active export event at index ${idx} missing type`,
      });
    }
    return {
      seq: typeof rec.seq === 'number' && Number.isFinite(rec.seq) ? rec.seq : idx,
      type: rec.type,
      time:
        typeof rec.time === 'number' && Number.isFinite(rec.time)
          ? Math.trunc(rec.time)
          : Date.now(),
      data: rec.data ?? {},
      ...eventLinks({ type: rec.type, seq: idx, sourceEventSeqs: rec.sourceEventSeqs, surfaceOp: rec.surfaceOp }),
      ...(rec.ignorable !== undefined ? { ignorable: Boolean(rec.ignorable) } : {}),
    };
  });

  validateReplacements(events);
  const attachments: SessionMaterializeAttachment[] = Array.isArray(parsed.attachments)
    ? parsed.attachments
        .filter((a): a is Record<string, unknown> => Boolean(a && typeof a === 'object'))
        .map((a) => ({
          attachmentId:
            typeof a.attachmentId === 'string' && a.attachmentId.trim()
              ? a.attachmentId.trim()
              : `sha256:${String(a.sha256 || '').toLowerCase()}`,
          sha256: String(a.sha256 || '').trim().toLowerCase(),
          kind: a.kind === 'file' ? 'file' : 'image',
          mediaType:
            typeof a.mediaType === 'string' && a.mediaType.trim()
              ? a.mediaType.trim()
              : a.kind === 'file'
                ? 'application/octet-stream'
                : 'image/png',
          bytes: typeof a.bytes === 'number' && Number.isFinite(a.bytes) ? Math.trunc(a.bytes) : 0,
          ...(typeof a.originalName === 'string' && a.originalName.trim()
            ? { originalName: a.originalName.trim() }
            : {}),
        }))
    : [];

  const blobs: Record<string, string> = {};
  if (parsed.blobs && typeof parsed.blobs === 'object' && !Array.isArray(parsed.blobs)) {
    for (const [k, v] of Object.entries(parsed.blobs as Record<string, unknown>)) {
      if (typeof v === 'string') {
        blobs[k.trim().toLowerCase()] = v;
      }
    }
  }

  const now = Date.now();
  const createdAtMs =
    typeof parsed.createdAtMs === 'number' && Number.isFinite(parsed.createdAtMs)
      ? Math.trunc(parsed.createdAtMs)
      : now;
  const updatedAtMs =
    typeof parsed.updatedAtMs === 'number' && Number.isFinite(parsed.updatedAtMs)
      ? Math.trunc(parsed.updatedAtMs)
      : createdAtMs;
  const tailSeq =
    typeof parsed.tailSeq === 'number' && Number.isFinite(parsed.tailSeq)
      ? Math.trunc(parsed.tailSeq)
      : events.length > 0
        ? events[events.length - 1]!.seq
        : null;
  const rootDigest =
    typeof parsed.rootDigest === 'string' && parsed.rootDigest.trim()
      ? parsed.rootDigest.trim().toLowerCase()
      : sha256Hex(Buffer.from(JSON.stringify({ sessionId: rawSessionId, tailSeq, events }), 'utf8'));

  return {
    outcome: 'exported',
    data: {
      ok: true,
      sessionId: rawSessionId,
      rawSessionId,
      cwd: typeof parsed.cwd === 'string' ? parsed.cwd : '',
      title: typeof parsed.title === 'string' && parsed.title.trim() ? parsed.title.trim() : 'Cloud Session',
      createdAtMs,
      updatedAtMs,
      ...(parsed.lineage && typeof parsed.lineage === 'object' && !Array.isArray(parsed.lineage)
        ? { lineage: parsed.lineage as SessionMaterializePayload['lineage'] }
        : {}),
      tailSeq,
      eventCount: typeof parsed.eventCount === 'number' ? parsed.eventCount : events.length,
      attachmentCount:
        typeof parsed.attachmentCount === 'number' ? parsed.attachmentCount : attachments.length,
      rootDigest,
      frozen: parsed.frozen === true,
      ...(parsed.freezeOperationId !== undefined
        ? { freezeOperationId: parsed.freezeOperationId as string | null }
        : {}),
      events,
      attachments,
      blobs,
      ...(parsed.workspaceSnapshot &&
      typeof parsed.workspaceSnapshot === 'object' &&
      !Array.isArray(parsed.workspaceSnapshot)
        ? { workspaceSnapshot: parsed.workspaceSnapshot as WorkspaceSnapshotV1 }
        : {}),
    },
  };
}

/**
 * Activate a previously staged session on the target sandbox after authoritative commit.
 */
export async function activateStagedSessionInSandbox(input: {
  upstreamBaseUrl: string;
  spaceId: string;
  internalToken?: string;
  receipt: VerifiedMaterializationReceipt;
  leaseEpoch: number;
  fetchImpl?: typeof fetch;
  timeoutMs?: number;
}): Promise<ActivateStagedSessionResult> {
  const { receipt } = input;
  const fetchFn = input.fetchImpl ?? fetch;
  const endpoint = `${input.upstreamBaseUrl.replace(/\/+$/, '')}/_wisle/sessions/activate`;
  const timeoutMs = input.timeoutMs ?? 20_000;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  timer.unref?.();

  let res: Response;
  try {
    res = await fetchFn(endpoint, {
      method: 'POST',
      headers: buildInternalSandboxHeaders({
        spaceId: input.spaceId,
        internalToken: input.internalToken,
      }),
      body: JSON.stringify({
        operationId: receipt.operationId,
        rootDigest: receipt.rootDigest,
        leaseEpoch: input.leaseEpoch,
        targetInstanceId: receipt.targetInstanceId,
      }),
      signal: controller.signal,
    });
  } catch (err) {
    throw new AppError({
      code: 'RUNTIME_UNAVAILABLE',
      status: 502,
      retryable: true,
      message: `Failed to reach sandbox for staging activation: ${err instanceof Error ? err.message : String(err)}`,
    });
  } finally {
    clearTimeout(timer);
  }

  if (res.status === 401 || res.status === 403) {
    throw new AppError({
      code: 'INTERNAL_AUTH_REQUIRED',
      status: 502,
      message: `Sandbox rejected internal auth during activate (HTTP ${res.status})`,
    });
  }
  if (!res.ok) {
    let detail = `HTTP ${res.status}`;
    try {
      const text = (await res.text()).trim();
      if (text) detail = `${detail}: ${text.slice(0, 300)}`;
    } catch {
      // Ignore
    }
    throw new AppError({
      code: 'SESSION_MATERIALIZE_FAILED',
      status: 502,
      retryable: true,
      message: `Sandbox activate failed (${detail})`,
    });
  }

  const parsed = await parseStrictJsonResponseObject(res, 'Staging activation verification');
  if (parsed.ok !== true || parsed.verified !== true || parsed.activated !== true) {
    throw new AppError({
      code: 'VERIFICATION_FAILED',
      status: 502,
      message: 'Sandbox activate response must return ok: true, verified: true, activated: true',
    });
  }
  const rawSessionId =
    typeof parsed.rawSessionId === 'string' && parsed.rawSessionId.trim()
      ? parsed.rawSessionId.trim()
      : typeof parsed.sessionId === 'string' && parsed.sessionId.trim()
        ? parsed.sessionId.trim()
        : '';
  const cwd = typeof parsed.cwd === 'string' ? parsed.cwd.trim() : '';
  const rootDigest = typeof parsed.rootDigest === 'string' ? parsed.rootDigest.trim().toLowerCase() : '';
  const workspaceId = typeof parsed.workspaceId === 'string' ? parsed.workspaceId.trim() : '';
  if (
    rawSessionId !== receipt.rawSessionId ||
    (parsed.sessionId !== undefined && parsed.sessionId !== rawSessionId) ||
    cwd !== receipt.cwd ||
    rootDigest !== receipt.rootDigest.trim().toLowerCase() ||
    parsed.operationId !== receipt.operationId ||
    parsed.leaseEpoch !== input.leaseEpoch ||
    (parsed.targetInstanceId !== undefined && parsed.targetInstanceId !== receipt.targetInstanceId)
  ) {
    throw new AppError({
      code: 'VERIFICATION_FAILED',
      status: 502,
      message: 'Sandbox activation does not match the prepared session and lease',
    });
  }

  if (receipt.workspaceSynced && (
    parsed.workspaceSynced !== true || !receipt.workspaceDigest ||
    parsed.workspaceDigest !== receipt.workspaceDigest || !workspaceId ||
    workspaceId.startsWith('peer~') || workspaceId.startsWith('ws_space_')
  )) {
    throw new AppError({
      code: 'VERIFICATION_FAILED',
      status: 502,
      message: 'Sandbox did not confirm membership of the verified project',
    });
  }

  return {
    ok: true,
    verified: true,
    activated: true,
    ...(receipt.workspaceSynced ? { workspaceId } : {}),
    operationId: receipt.operationId,
    rawSessionId,
    sessionId: rawSessionId,
    cwd,
    leaseEpoch: input.leaseEpoch,
    rootDigest,
  };
}

/**
 * Discard an aborted staging directory (and optionally unfreeze source session) on the sandbox.
 */
export async function discardStagedSessionInSandbox(input: {
  upstreamBaseUrl: string;
  spaceId: string;
  internalToken?: string;
  operationId: string;
  unfreezeSessionId?: string;
  expectedFreezeOperationId?: string;
  fetchImpl?: typeof fetch;
  timeoutMs?: number;
}): Promise<DiscardStagedSessionResult | null> {
  const fetchFn = input.fetchImpl ?? fetch;
  const endpoint = `${input.upstreamBaseUrl.replace(/\/+$/, '')}/_wisle/sessions/discard`;
  const timeoutMs = input.timeoutMs ?? 10_000;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  timer.unref?.();

  try {
    const res = await fetchFn(endpoint, {
      method: 'POST',
      headers: buildInternalSandboxHeaders({
        spaceId: input.spaceId,
        internalToken: input.internalToken,
      }),
      body: JSON.stringify({
        operationId: input.operationId,
        ...(input.unfreezeSessionId ? { unfreezeSessionId: input.unfreezeSessionId } : {}),
        ...(input.expectedFreezeOperationId
          ? { expectedFreezeOperationId: input.expectedFreezeOperationId }
          : {}),
      }),
      signal: controller.signal,
    });
    if (!res.ok) return null;
    const parsed = await parseStrictJsonResponseObject(res, 'Staging discard');
    if (parsed.ok !== true || parsed.discarded !== true || parsed.operationId !== input.operationId ||
        parsed.alreadyActivated === true) return null;
    return {
      ok: true,
      discarded: true,
      operationId: input.operationId,
      unfrozen: parsed.unfrozen === true,
    };
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Probe whether a session already exists live in the upstream runtime so self-heal
 * never overwrites active sandbox logs with stale DB rows.
 */
export async function probeLiveSessionOnUpstream(input: {
  upstreamBaseUrl: string;
  spaceId: string;
  sessionId: string;
  actorUserId?: string;
  executionOwnerId?: string;
  internalToken?: string;
  fetchImpl?: typeof fetch;
  timeoutMs?: number;
}): Promise<'exists' | 'missing' | 'unknown'> {
  const fetchFn = input.fetchImpl ?? fetch;
  const baseUrl = input.upstreamBaseUrl.replace(/\/+$/, '');
  const timeoutMs = input.timeoutMs ?? 5_000;

  // 1. Prefer authoritative /_wisle/sessions/export-active probe when supported.
  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    timer.unref?.();
    try {
      const res = await fetchFn(`${baseUrl}/_wisle/sessions/export-active`, {
        method: 'POST',
        headers: buildInternalSandboxHeaders({
          spaceId: input.spaceId,
          actorUserId: input.actorUserId,
          executionOwnerId: input.executionOwnerId,
          internalToken: input.internalToken,
        }),
        body: JSON.stringify({ sessionId: input.sessionId, upToSeq: 0 }),
        signal: controller.signal,
      });
      if (res.ok) {
        const text = (await res.text()).trim();
        if (text) {
          const parsed = JSON.parse(text) as Record<string, unknown>;
          const matchedSessionId =
            parsed?.rawSessionId === input.sessionId || parsed?.sessionId === input.sessionId;
          if (parsed?.ok === true && matchedSessionId && Array.isArray(parsed.events)) {
            return 'exists';
          }
        }
      } else if (res.status === 404) {
        const text = (await res.text()).trim();
        try {
          const errJson = JSON.parse(text) as Record<string, unknown>;
          if (
            errJson?.code === 'SESSION_NOT_FOUND' ||
            (typeof errJson?.error === 'string' && /session.*not found/i.test(errJson.error))
          ) {
            return 'missing';
          }
        } catch {
          // Endpoint not mounted on this runner; fall through to Harness RPC probe
        }
      }
    } finally {
      clearTimeout(timer);
    }
  } catch {
    // Fall through to Harness RPC probe
  }

  // 2. Fallback: Harness RPC session/projections check (read-only, non-destructive).
  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    timer.unref?.();
    try {
      const res = await fetchFn(`${baseUrl}/api/session/projections`, {
        method: 'POST',
        headers: buildInternalSandboxHeaders({
          spaceId: input.spaceId,
          actorUserId: input.actorUserId,
          executionOwnerId: input.executionOwnerId,
          internalToken: input.internalToken,
        }),
        body: JSON.stringify({
          type: 'client-request',
          rpcId: `probe_${randomUUID().slice(0, 8)}`,
          method: 'session/projections',
          payload: { sessionId: input.sessionId },
        }),
        signal: controller.signal,
      });
      if (!res.ok) return 'unknown';
      const parsed = (await res.json()) as {
        type?: string;
        result?: { ok?: boolean; value?: unknown };
      };
      if (parsed?.type === 'server-response' && parsed.result?.ok === true) {
        return parsed.result.value !== null && parsed.result.value !== undefined
          ? 'exists'
          : 'missing';
      }
    } finally {
      clearTimeout(timer);
    }
  } catch {
    return 'unknown';
  }
  return 'unknown';
}

/**
 * Stage Bot whitelist home files into the target sandbox via `POST /_wisle/bots/state-stage`
 * with internal auth headers and strict JSON verification.
 */
export async function stageBotStateInSandbox(input: {
  upstreamBaseUrl: string;
  spaceId: string;
  actorUserId?: string;
  executionOwnerId?: string;
  internalToken?: string;
  operationId: string;
  botId: string;
  botHomeRel: string;
  rootDigest?: string;
  leaseEpoch?: number;
  files: BotStateFileEntry[];
  whaleDomain?: Record<string, unknown>;
  targetSessionId?: string;
  fetchImpl?: typeof fetch;
  timeoutMs?: number;
}): Promise<StageBotStateResult> {
  const fetchFn = input.fetchImpl ?? fetch;
  const endpoint = `${input.upstreamBaseUrl.replace(/\/+$/, '')}/_wisle/bots/state-stage`;
  const timeoutMs = input.timeoutMs ?? 20_000;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  timer.unref?.();

  let res: Response;
  try {
    res = await fetchFn(endpoint, {
      method: 'POST',
      headers: buildInternalSandboxHeaders({
        spaceId: input.spaceId,
        actorUserId: input.actorUserId,
        executionOwnerId: input.executionOwnerId,
        internalToken: input.internalToken,
      }),
      body: JSON.stringify({
        operationId: input.operationId,
        botId: input.botId,
        botHomeRel: input.botHomeRel,
        ...(input.rootDigest ? { rootDigest: input.rootDigest } : {}),
        ...(input.leaseEpoch !== undefined ? { leaseEpoch: input.leaseEpoch } : {}),
        ...(input.whaleDomain ? {
          whaleDomain: { ...input.whaleDomain, files: undefined }, targetSessionId: input.targetSessionId,
        } : {}),
        files: input.files.map((f) => ({
          relPath: f.relPath,
          sha256: f.sha256,
          contentBase64: f.contentBase64,
        })),
      }),
      signal: controller.signal,
    });
  } catch (err) {
    throw new AppError({
      code: 'SESSION_MATERIALIZE_FAILED',
      status: 502,
      retryable: true,
      message: `Failed to reach sandbox for bot state staging: ${err instanceof Error ? err.message : String(err)}`,
    });
  } finally {
    clearTimeout(timer);
  }

  if (res.status === 401 || res.status === 403) {
    throw new AppError({
      code: 'INTERNAL_AUTH_REQUIRED',
      status: 502,
      message: `Sandbox rejected internal auth during bot state-stage (HTTP ${res.status})`,
    });
  }
  if (!res.ok) {
    let detail = `HTTP ${res.status}`;
    let parsedErr: Record<string, unknown> | null = null;
    try {
      const text = (await res.text()).trim();
      if (text) {
        detail = `${detail}: ${text.slice(0, 300)}`;
        const obj = JSON.parse(text) as unknown;
        if (obj && typeof obj === 'object' && !Array.isArray(obj)) {
          parsedErr = obj as Record<string, unknown>;
        }
      }
    } catch {
      // Ignore parse error
    }
    if (res.status === 409 && parsedErr?.code === 'IDEMPOTENCY_DIGEST_MISMATCH') {
      throw new AppError({
        code: 'IDEMPOTENCY_DIGEST_MISMATCH',
        status: 409,
        message:
          typeof parsedErr.error === 'string'
            ? parsedErr.error
            : 'Sandbox bot state-stage idempotency digest mismatch',
      });
    }
    throw new AppError({
      code: 'VERIFICATION_FAILED',
      status: res.status === 422 || res.status === 400 ? 422 : 502,
      retryable: res.status >= 500,
      message: `Sandbox bot state-stage failed (${detail})`,
    });
  }

  const parsed = await parseStrictJsonResponseObject(res, 'Bot state staging verification');
  if (parsed.ok !== true || parsed.verified !== true || parsed.staged !== true) {
    throw new AppError({
      code: 'VERIFICATION_FAILED',
      status: 502,
      message: 'Sandbox bot state-stage must explicitly return ok: true, verified: true, staged: true',
    });
  }
  const returnedOpId = typeof parsed.operationId === 'string' ? parsed.operationId.trim() : '';
  const returnedBotId = typeof parsed.botId === 'string' ? parsed.botId.trim() : '';
  const returnedBotHomeRel = typeof parsed.botHomeRel === 'string' ? parsed.botHomeRel.trim() : '';
  const returnedBotHomeDir = typeof parsed.botHomeDir === 'string' ? parsed.botHomeDir.trim() : '';
  const returnedRootDigest =
    typeof parsed.rootDigest === 'string' ? parsed.rootDigest.trim().toLowerCase() : '';
  const returnedContentDigest =
    typeof parsed.contentDigest === 'string' ? parsed.contentDigest.trim().toLowerCase() : '';

  if (
    returnedOpId !== input.operationId ||
    returnedBotId !== input.botId ||
    !returnedBotHomeRel ||
    !returnedRootDigest ||
    !returnedContentDigest
  ) {
    throw new AppError({
      code: 'VERIFICATION_FAILED',
      status: 502,
      message: 'Sandbox bot state-stage receipt mismatched expected operationId/botId/botHomeRel/digest',
    });
  }

  return {
    ok: true,
    verified: true,
    staged: true,
    operationId: returnedOpId,
    botId: returnedBotId,
    botHomeRel: returnedBotHomeRel,
    botHomeDir: returnedBotHomeDir,
    rootDigest: returnedRootDigest,
    contentDigest: returnedContentDigest,
    ...(typeof parsed.domainDigest === 'string' ? { domainDigest: parsed.domainDigest } : {}),
    fileCount: typeof parsed.fileCount === 'number' ? parsed.fileCount : input.files.length,
  };
}

/**
 * Activate previously staged Bot state files into live `<dshHome>/<botHomeRel>`
 * via `POST /_wisle/bots/state-activate` after authoritative control-plane commit.
 */
export async function activateBotStateInSandbox(input: {
  upstreamBaseUrl: string;
  spaceId: string;
  internalToken?: string;
  operationId: string;
  botId: string;
  rootDigest: string;
  leaseEpoch: number;
  fetchImpl?: typeof fetch;
  timeoutMs?: number;
}): Promise<ActivateBotStateResult> {
  const fetchFn = input.fetchImpl ?? fetch;
  const endpoint = `${input.upstreamBaseUrl.replace(/\/+$/, '')}/_wisle/bots/state-activate`;
  const timeoutMs = input.timeoutMs ?? 20_000;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  timer.unref?.();

  let res: Response;
  try {
    res = await fetchFn(endpoint, {
      method: 'POST',
      headers: buildInternalSandboxHeaders({
        spaceId: input.spaceId,
        internalToken: input.internalToken,
      }),
      body: JSON.stringify({
        operationId: input.operationId,
        botId: input.botId,
        rootDigest: input.rootDigest,
        leaseEpoch: input.leaseEpoch,
      }),
      signal: controller.signal,
    });
  } catch (err) {
    throw new AppError({
      code: 'RUNTIME_UNAVAILABLE',
      status: 502,
      retryable: true,
      message: `Failed to reach sandbox for bot state activation: ${err instanceof Error ? err.message : String(err)}`,
    });
  } finally {
    clearTimeout(timer);
  }

  if (res.status === 401 || res.status === 403) {
    throw new AppError({
      code: 'INTERNAL_AUTH_REQUIRED',
      status: 502,
      message: `Sandbox rejected internal auth during bot state-activate (HTTP ${res.status})`,
    });
  }
  if (!res.ok) {
    let detail = `HTTP ${res.status}`;
    try {
      const text = (await res.text()).trim();
      if (text) detail = `${detail}: ${text.slice(0, 300)}`;
    } catch {
      // Ignore
    }
    throw new AppError({
      code: 'SESSION_MATERIALIZE_FAILED',
      status: 502,
      retryable: true,
      message: `Sandbox bot state-activate failed (${detail})`,
    });
  }

  const parsed = await parseStrictJsonResponseObject(res, 'Bot state activation verification');
  if (parsed.ok !== true || parsed.verified !== true || parsed.activated !== true) {
    throw new AppError({
      code: 'VERIFICATION_FAILED',
      status: 502,
      message: 'Sandbox bot state-activate must return ok: true, verified: true, activated: true',
    });
  }
  const returnedOpId = typeof parsed.operationId === 'string' ? parsed.operationId.trim() : '';
  const returnedBotId = typeof parsed.botId === 'string' ? parsed.botId.trim() : '';
  const returnedBotHomeRel = typeof parsed.botHomeRel === 'string' ? parsed.botHomeRel.trim() : '';
  const returnedBotHomeDir = typeof parsed.botHomeDir === 'string' ? parsed.botHomeDir.trim() : '';
  const returnedRootDigest =
    typeof parsed.rootDigest === 'string' ? parsed.rootDigest.trim().toLowerCase() : '';

  if (
    returnedOpId !== input.operationId ||
    returnedBotId !== input.botId ||
    !returnedBotHomeRel ||
    returnedRootDigest !== input.rootDigest.trim().toLowerCase()
  ) {
    throw new AppError({
      code: 'VERIFICATION_FAILED',
      status: 502,
      message: 'Sandbox bot state-activate receipt mismatched expected operationId/botId/rootDigest',
    });
  }

  return {
    ok: true,
    verified: true,
    activated: true,
    operationId: returnedOpId,
    botId: returnedBotId,
    botHomeRel: returnedBotHomeRel,
    botHomeDir: returnedBotHomeDir,
    leaseEpoch: typeof parsed.leaseEpoch === 'number' ? parsed.leaseEpoch : input.leaseEpoch,
    rootDigest: returnedRootDigest,
    fileCount: typeof parsed.fileCount === 'number' ? parsed.fileCount : 0,
  };
}

/**
 * Export live whitelisted Bot home files from the active sandbox via `POST /_wisle/bots/state-export`.
 */
export async function exportBotStateFromSandbox(input: {
  upstreamBaseUrl: string;
  spaceId: string;
  actorUserId?: string;
  executionOwnerId?: string;
  internalToken?: string;
  botId: string;
  botHomeRel: string;
  operationId?: string;
  expectedLeaseEpoch?: number;
  portable?: boolean;
  fetchImpl?: typeof fetch;
  timeoutMs?: number;
}): Promise<
  | { outcome: 'exported'; data: ExportedBotStateResult }
  | { outcome: 'unsupported' }
  | { outcome: 'not_found' }
> {
  const fetchFn = input.fetchImpl ?? fetch;
  const endpoint = `${input.upstreamBaseUrl.replace(/\/+$/, '')}/_wisle/bots/state-export`;
  const timeoutMs = input.timeoutMs ?? 20_000;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  timer.unref?.();

  let res: Response;
  try {
    res = await fetchFn(endpoint, {
      method: 'POST',
      headers: buildInternalSandboxHeaders({
        spaceId: input.spaceId,
        actorUserId: input.actorUserId,
        executionOwnerId: input.executionOwnerId,
        internalToken: input.internalToken,
      }),
      body: JSON.stringify({
        botId: input.botId,
        botHomeRel: input.botHomeRel,
        ...(input.operationId ? { operationId: input.operationId } : {}),
        ...(input.portable ? { portable: true } : {}),
        ...(input.expectedLeaseEpoch !== undefined
          ? { expectedLeaseEpoch: input.expectedLeaseEpoch }
          : {}),
      }),
      signal: controller.signal,
    });
  } catch (err) {
    throw new AppError({
      code: 'RUNTIME_UNAVAILABLE',
      status: 503,
      retryable: true,
      message: `Failed to reach sandbox for bot state export: ${err instanceof Error ? err.message : String(err)}`,
    });
  } finally {
    clearTimeout(timer);
  }

  if (res.status === 404) {
    let text = '';
    try {
      text = await res.text();
    } catch {
      // Ignore
    }
    try {
      const errJson = JSON.parse(text) as Record<string, unknown>;
      if (
        errJson &&
        typeof errJson === 'object' &&
        (errJson.code === 'BOT_NOT_FOUND' ||
          errJson.code === 'BOT_HOME_NOT_FOUND' ||
          (typeof errJson.error === 'string' && /bot.*not found/i.test(errJson.error)))
      ) {
        return { outcome: 'not_found' };
      }
    } catch {
      // Non-JSON 404 means legacy upstream does not mount /_wisle/bots/state-export
    }
    return { outcome: 'unsupported' };
  }

  if (res.status === 401 || res.status === 403) {
    throw new AppError({
      code: 'INTERNAL_AUTH_REQUIRED',
      status: 502,
      message: `Sandbox rejected internal auth on bot state-export (HTTP ${res.status})`,
    });
  }

  if (!res.ok) {
    let detail = `HTTP ${res.status}`;
    try {
      const text = (await res.text()).trim();
      if (text) detail = `${detail}: ${text.slice(0, 300)}`;
    } catch {
      // Ignore
    }
    throw new AppError({
      code: 'RUNTIME_UNAVAILABLE',
      status: 502,
      retryable: true,
      message: `Sandbox bot state-export failed (${detail})`,
    });
  }

  const parsed = await parseStrictJsonResponseObject(res, 'Bot state export');
  if (
    parsed.ok === true &&
    !Array.isArray(parsed.files) &&
    typeof parsed.path === 'string' &&
    parsed.path.startsWith('/_wisle/bots/state-export')
  ) {
    // Built-in legacy test subprocess runner echoes unknown paths as 200 JSON.
    return { outcome: 'unsupported' };
  }

  if (parsed.ok !== true || !Array.isArray(parsed.files)) {
    throw new AppError({
      code: 'VERIFICATION_FAILED',
      status: 502,
      message: 'Sandbox bot state-export must return ok: true and files array',
    });
  }

  const returnedBotId = typeof parsed.botId === 'string' ? parsed.botId.trim() : '';
  const returnedBotHomeRel = typeof parsed.botHomeRel === 'string' ? parsed.botHomeRel.trim() : '';
  const botStateDigest =
    typeof parsed.botStateDigest === 'string' ? parsed.botStateDigest.trim().toLowerCase() : '';
  if (returnedBotId !== input.botId || !returnedBotHomeRel || !botStateDigest) {
    throw new AppError({
      code: 'VERIFICATION_FAILED',
      status: 502,
      message: 'Sandbox bot state-export response missing matching botId/botHomeRel/botStateDigest',
    });
  }

  const files = parsed.files.map((rawFile, idx) => {
    if (!rawFile || typeof rawFile !== 'object' || Array.isArray(rawFile)) {
      throw new AppError({
        code: 'VERIFICATION_FAILED',
        status: 502,
        message: `Bot state-export file at index ${idx} is not an object`,
      });
    }
    const rec = rawFile as Record<string, unknown>;
    const relPath = typeof rec.relPath === 'string' ? rec.relPath.trim() : '';
    const sha256 = typeof rec.sha256 === 'string' ? rec.sha256.trim().toLowerCase() : '';
    const contentBase64 = typeof rec.contentBase64 === 'string' ? rec.contentBase64 : '';
    if (!relPath || !SHA256_HEX_RE.test(sha256)) {
      throw new AppError({
        code: 'VERIFICATION_FAILED',
        status: 502,
        message: `Bot state-export file at index ${idx} has invalid relPath or sha256`,
      });
    }
    const bytes = Buffer.from(contentBase64, 'base64');
    if (!sha256EqualHex(sha256Hex(bytes), sha256)) {
      throw new AppError({
        code: 'VERIFICATION_FAILED',
        status: 502,
        message: `Bot state-export file ${relPath} failed SHA-256 verification`,
      });
    }
    return {
      relPath,
      sha256,
      bytes: typeof rec.bytes === 'number' && Number.isFinite(rec.bytes) ? Math.trunc(rec.bytes) : bytes.byteLength,
      contentBase64,
    };
  });

  return {
    outcome: 'exported',
    data: {
      ok: true,
      botId: returnedBotId,
      botHomeRel: returnedBotHomeRel,
      botStateDigest,
      ...(typeof parsed.operationId === 'string' ? { operationId: parsed.operationId } : {}),
      ...(typeof parsed.leaseEpoch === 'number' && Number.isSafeInteger(parsed.leaseEpoch)
        ? { leaseEpoch: parsed.leaseEpoch } : {}),
      ...(parsed.whaleDomain && typeof parsed.whaleDomain === 'object'
        ? { whaleDomain: { ...parsed.whaleDomain, files } } : {}),
      fileCount: typeof parsed.fileCount === 'number' ? parsed.fileCount : files.length,
      files,
    },
  };
}
