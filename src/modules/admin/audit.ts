import {
  mkdirSync,
  readFileSync,
  renameSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs';
import { join, resolve, sep } from 'node:path';
import { and, asc, desc, eq, inArray, isNull, sql, type SQL } from 'drizzle-orm';
import type { SqliteDb } from '../../db/index.js';
import { adminAuditLogs, adminExternalOperations } from '../../db/schema.js';
import { newId } from '../identity/service.js';
import type {
  AdminActor,
  AdminAuditAction,
  AdminAuditLogView,
  AdminAuditTargetType,
} from './types.js';

const SENSITIVE_KEY_RE =
  /^(?:code|codes|plaintext|password|currentPassword|newPassword|secret|token|adminApiToken|apiKey|refreshToken|accessToken|ciphertext)$/i;

function sanitizeAuditValue(value: unknown, depth = 0): unknown {
  if (depth > 6 || value === null || value === undefined) {
    return value ?? null;
  }
  if (Array.isArray(value)) {
    return value.slice(0, 100).map((item) => sanitizeAuditValue(item, depth + 1));
  }
  if (typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      if (SENSITIVE_KEY_RE.test(k)) {
        out[k] = '[REDACTED]';
      } else {
        out[k] = sanitizeAuditValue(v, depth + 1);
      }
    }
    return out;
  }
  return value;
}

function toAuditLogView(row: typeof adminAuditLogs.$inferSelect): AdminAuditLogView {
  let payload: Record<string, unknown> = {};
  try {
    const parsed = JSON.parse(row.payloadJson) as unknown;
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
      payload = parsed as Record<string, unknown>;
    }
  } catch {
    payload = {};
  }
  return {
    id: row.id,
    actorType: row.actorType === 'admin_user' ? 'admin_user' : 'admin_token',
    actorUserId: row.actorUserId ?? null,
    actorLabel: row.actorLabel,
    action: row.action,
    targetType: row.targetType,
    targetId: row.targetId ?? null,
    summary: row.summary,
    payload,
    requestId: row.requestId ?? null,
    createdAtMs: row.createdAtMs,
  };
}

export interface AdminAuditRecordInput {
  actor: AdminActor;
  action: AdminAuditAction | string;
  targetType: AdminAuditTargetType | string;
  targetId?: string | null;
  summary?: string;
  payload?: Record<string, unknown>;
  requestId?: string | null;
}

export type AdminAuditTx = Pick<SqliteDb, 'insert' | 'select' | 'update'>;

export interface BeginExternalOperationInput {
  actor: AdminActor;
  operationType: 'sandbox.evict' | 'wal.replay' | string;
  targetType: AdminAuditTargetType | string;
  targetId: string;
  summary?: string;
  reason?: string;
  payload?: Record<string, unknown>;
  requestId?: string | null;
}

export interface CompleteExternalOperationInput {
  operationId: string;
  actor: AdminActor;
  operationType: string;
  targetType: AdminAuditTargetType | string;
  targetId: string;
  status: 'succeeded' | 'failed';
  summary: string;
  payload?: Record<string, unknown>;
  errorCode?: string | null;
  errorMessage?: string | null;
  requestId?: string | null;
}

export interface ExternalOperationView {
  id: string;
  operationType: string;
  targetType: string;
  targetId: string;
  actorType: 'admin_token' | 'admin_user';
  actorUserId: string | null;
  actorLabel: string;
  requestId: string | null;
  reason: string;
  status: 'requested' | 'succeeded' | 'failed' | 'indeterminate';
  result: Record<string, unknown> | null;
  errorCode: string | null;
  errorMessage: string | null;
  auditFinalizedAtMs: number | null;
  createdAtMs: number;
  updatedAtMs: number;
}

export interface AdminAuditServiceOptions {
  outcomeJournalDir?: string | null;
}

const SAFE_OPERATION_ID_RE = /^[A-Za-z0-9_-]{4,128}$/;

interface PendingInMemoryFinalization {
  operationId: string;
  status: 'succeeded' | 'failed';
  resultJson: string | null;
  errorCode: string | null;
  errorMessage: string | null;
  updatedAtMs: number;
}

function parseJsonObjectOrNull(raw: string | null | undefined): Record<string, unknown> | null {
  if (!raw) return null;
  try {
    const parsed = JSON.parse(raw) as unknown;
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed)
      ? (parsed as Record<string, unknown>)
      : null;
  } catch {
    return null;
  }
}

function toExternalOperationView(
  row: typeof adminExternalOperations.$inferSelect,
): ExternalOperationView {
  return {
    id: row.id,
    operationType: row.operationType,
    targetType: row.targetType,
    targetId: row.targetId,
    actorType: row.actorType === 'admin_user' ? 'admin_user' : 'admin_token',
    actorUserId: row.actorUserId ?? null,
    actorLabel: row.actorLabel,
    requestId: row.requestId ?? null,
    reason: row.reason,
    status:
      row.status === 'succeeded' ||
      row.status === 'failed' ||
      row.status === 'indeterminate'
        ? row.status
        : 'requested',
    result: parseJsonObjectOrNull(row.resultJson),
    errorCode: row.errorCode ?? null,
    errorMessage: row.errorMessage ?? null,
    auditFinalizedAtMs: row.auditFinalizedAtMs ?? null,
    createdAtMs: row.createdAtMs,
    updatedAtMs: row.updatedAtMs,
  };
}

function actorFromOperationRow(row: typeof adminExternalOperations.$inferSelect): AdminActor {
  if (row.actorType === 'admin_user') {
    return {
      kind: 'admin_user',
      userId: row.actorUserId ?? '',
      sessionId: 'reconciled',
      email: row.actorLabel,
      username: row.actorLabel,
      displayName: row.actorLabel,
      avatarUrl: null,
      label: row.actorLabel,
    };
  }
  return { kind: 'admin_token', label: 'admin_token' };
}

export class AdminAuditService {
  private readonly activeExternalOperationIds = new Set<string>();
  private readonly pendingInMemoryFinalizations = new Map<string, PendingInMemoryFinalization>();
  private readonly outcomeJournalDir: string | null;

  constructor(
    private readonly db: SqliteDb,
    private readonly now: () => number = Date.now,
    options: AdminAuditServiceOptions = {},
  ) {
    this.outcomeJournalDir = options.outcomeJournalDir?.trim()
      ? resolve(options.outcomeJournalDir.trim())
      : null;
  }

  private resolveJournalPath(operationId: string): string | null {
    if (!this.outcomeJournalDir || !SAFE_OPERATION_ID_RE.test(operationId)) {
      return null;
    }
    const rootPrefix = `${this.outcomeJournalDir}${sep}`;
    const target = resolve(this.outcomeJournalDir, `${operationId}.json`);
    if (!target.startsWith(rootPrefix)) {
      return null;
    }
    return target;
  }

  private writeOutcomeJournal(entry: PendingInMemoryFinalization): boolean {
    const target = this.resolveJournalPath(entry.operationId);
    if (!target || !this.outcomeJournalDir) {
      return false;
    }
    const tmpPath = `${target}.${process.pid}.${Date.now()}.tmp`;
    try {
      mkdirSync(this.outcomeJournalDir, { recursive: true });
      writeFileSync(tmpPath, JSON.stringify({ version: 1, ...entry }), 'utf8');
      renameSync(tmpPath, target);
      return true;
    } catch {
      try {
        unlinkSync(tmpPath);
      } catch {
        // ignore temp journal cleanup failure
      }
      return false;
    }
  }

  private readOutcomeJournal(
    operationId: string,
  ):
    | { kind: 'found'; entry: PendingInMemoryFinalization }
    | { kind: 'missing' }
    | { kind: 'corrupt'; error: string }
    | { kind: 'io_error'; error: string } {
    const target = this.resolveJournalPath(operationId);
    if (!target) {
      return { kind: 'missing' };
    }
    let raw: string;
    try {
      raw = readFileSync(target, 'utf8');
    } catch (err) {
      const code = (err as NodeJS.ErrnoException | null)?.code;
      if (code === 'ENOENT') {
        return { kind: 'missing' };
      }
      return {
        kind: 'io_error',
        error: err instanceof Error ? err.message : String(err),
      };
    }
    try {
      const parsed = JSON.parse(raw) as unknown;
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
        return { kind: 'corrupt', error: 'Outcome journal JSON must be an object' };
      }
      const obj = parsed as Record<string, unknown>;
      if (
        obj.operationId !== operationId ||
        (obj.status !== 'succeeded' && obj.status !== 'failed')
      ) {
        return { kind: 'corrupt', error: 'Outcome journal operationId or status invalid' };
      }
      return {
        kind: 'found',
        entry: {
          operationId,
          status: obj.status,
          resultJson: typeof obj.resultJson === 'string' ? obj.resultJson : null,
          errorCode: typeof obj.errorCode === 'string' ? obj.errorCode : null,
          errorMessage: typeof obj.errorMessage === 'string' ? obj.errorMessage : null,
          updatedAtMs:
            typeof obj.updatedAtMs === 'number' && Number.isFinite(obj.updatedAtMs)
              ? obj.updatedAtMs
              : this.now(),
        },
      };
    } catch (err) {
      return {
        kind: 'corrupt',
        error: err instanceof Error ? err.message : String(err),
      };
    }
  }

  private deleteOutcomeJournal(operationId: string): void {
    const target = this.resolveJournalPath(operationId);
    if (!target) return;
    try {
      unlinkSync(target);
    } catch {
      // ignore missing/locked journal file cleanup
    }
  }

  beginExternalOperation(input: BeginExternalOperationInput): string {
    const operationId = newId('admop');
    const createdAtMs = this.now();
    const actorType = input.actor.kind === 'admin_user' ? 'admin_user' : 'admin_token';
    const actorUserId =
      input.actor.kind === 'admin_user' && input.actor.userId.trim()
        ? input.actor.userId.trim()
        : null;
    const requestedAction = `${input.operationType}.requested`;

    this.db.transaction(
      (tx) => {
        tx.insert(adminExternalOperations)
          .values({
            id: operationId,
            operationType: input.operationType,
            targetType: input.targetType,
            targetId: input.targetId,
            actorType,
            actorUserId,
            actorLabel: input.actor.label,
            requestId: input.requestId ?? null,
            reason: input.reason ?? '',
            status: 'requested',
            resultJson: null,
            errorCode: null,
            errorMessage: null,
            auditFinalizedAtMs: null,
            createdAtMs,
            updatedAtMs: createdAtMs,
          })
          .run();

        this.recordInTx(tx, {
          actor: input.actor,
          action: requestedAction,
          targetType: input.targetType,
          targetId: input.targetId,
          summary: input.summary,
          payload: {
            ...(input.payload ?? {}),
            operationId,
            phase: 'requested',
          },
          requestId: input.requestId,
        });
      },
      { behavior: 'immediate' },
    );

    this.activeExternalOperationIds.add(operationId);
    return operationId;
  }

  completeExternalOperation(input: CompleteExternalOperationInput): {
    finalized: boolean;
    durablyRecorded: boolean;
  } {
    const now = this.now();
    const sanitized = (sanitizeAuditValue(input.payload ?? {}) as Record<string, unknown>) ?? {};
    const resultJson =
      Object.keys(sanitized).length > 0 ? JSON.stringify(sanitized) : null;
    const errorCode = input.errorCode ?? null;
    const errorMessage = input.errorMessage ?? null;
    const terminalAction =
      input.status === 'succeeded' ? input.operationType : `${input.operationType}.failed`;
    const auditPayload: Record<string, unknown> = {
      ...sanitized,
      operationId: input.operationId,
      phase: input.status,
      ...(errorCode ? { errorCode } : {}),
      ...(errorMessage ? { errorMessage } : {}),
    };

    try {
      this.db.transaction(
        (tx) => {
          tx.update(adminExternalOperations)
            .set({
              status: input.status,
              resultJson,
              errorCode,
              errorMessage,
              auditFinalizedAtMs: now,
              updatedAtMs: now,
            })
            .where(eq(adminExternalOperations.id, input.operationId))
            .run();

          this.recordInTx(tx, {
            actor: input.actor,
            action: terminalAction,
            targetType: input.targetType,
            targetId: input.targetId,
            summary: input.summary,
            payload: auditPayload,
            requestId: input.requestId,
          });
        },
        { behavior: 'immediate' },
      );
      this.pendingInMemoryFinalizations.delete(input.operationId);
      this.deleteOutcomeJournal(input.operationId);
      return { finalized: true, durablyRecorded: true };
    } catch {
      // Preserve true terminal operation outcome in admin_external_operations or crash-safe journal.
      try {
        this.db.transaction(
          (tx) => {
            tx.update(adminExternalOperations)
              .set({
                status: input.status,
                resultJson,
                errorCode,
                errorMessage,
                auditFinalizedAtMs: null,
                updatedAtMs: now,
              })
              .where(eq(adminExternalOperations.id, input.operationId))
              .run();
          },
          { behavior: 'immediate' },
        );
        this.pendingInMemoryFinalizations.delete(input.operationId);
        this.deleteOutcomeJournal(input.operationId);
        return { finalized: false, durablyRecorded: true };
      } catch {
        const memEntry: PendingInMemoryFinalization = {
          operationId: input.operationId,
          status: input.status,
          resultJson,
          errorCode,
          errorMessage,
          updatedAtMs: now,
        };
        this.pendingInMemoryFinalizations.set(input.operationId, memEntry);
        const journalWritten = this.writeOutcomeJournal(memEntry);
        return { finalized: false, durablyRecorded: journalWritten };
      }
    } finally {
      this.activeExternalOperationIds.delete(input.operationId);
    }
  }

  reconcilePendingOperations(): { reconciledCount: number; remainingCount: number } {
    const pendingRows = this.db
      .select({ id: adminExternalOperations.id })
      .from(adminExternalOperations)
      .where(isNull(adminExternalOperations.auditFinalizedAtMs))
      .orderBy(asc(adminExternalOperations.createdAtMs))
      .all();

    const candidateIds = new Set<string>(pendingRows.map((r) => r.id));
    for (const memId of this.pendingInMemoryFinalizations.keys()) {
      candidateIds.add(memId);
    }

    let reconciledCount = 0;
    for (const opId of candidateIds) {
      if (this.activeExternalOperationIds.has(opId)) continue;
      let txOutcome: { reconciled: boolean; cleanupJournal: boolean };
      try {
        txOutcome = this.db.transaction(
          (tx) => {
            const fresh = tx
              .select()
              .from(adminExternalOperations)
              .where(eq(adminExternalOperations.id, opId))
              .get();
            if (!fresh || fresh.auditFinalizedAtMs !== null) {
              return { reconciled: false, cleanupJournal: true };
            }

            const now = this.now();
            let resolvedStatus: 'succeeded' | 'failed' | 'indeterminate';
            let resolvedResultJson = fresh.resultJson;
            let resolvedErrorCode = fresh.errorCode ?? null;
            let resolvedErrorMessage = fresh.errorMessage ?? null;
            let cleanupJournal = true;

            // Strict evidence precedence: DB terminal outcome -> in-memory outcome -> disk journal
            if (fresh.status === 'succeeded' || fresh.status === 'failed') {
              resolvedStatus = fresh.status;
            } else {
              const memRecovered = this.pendingInMemoryFinalizations.get(fresh.id);
              if (memRecovered) {
                resolvedStatus = memRecovered.status;
                resolvedResultJson = memRecovered.resultJson;
                resolvedErrorCode = memRecovered.errorCode;
                resolvedErrorMessage = memRecovered.errorMessage;
              } else {
                const diskRes = this.readOutcomeJournal(fresh.id);
                if (diskRes.kind === 'io_error') {
                  // Isolate temporarily unreadable disk journal; preserve DB pending state & disk evidence for later retry.
                  return { reconciled: false, cleanupJournal: false };
                }
                if (diskRes.kind === 'found') {
                  resolvedStatus = diskRes.entry.status;
                  resolvedResultJson = diskRes.entry.resultJson;
                  resolvedErrorCode = diskRes.entry.errorCode;
                  resolvedErrorMessage = diskRes.entry.errorMessage;
                } else if (diskRes.kind === 'corrupt') {
                  resolvedStatus = 'indeterminate';
                  resolvedErrorCode = 'OUTCOME_UNVERIFIED';
                  resolvedErrorMessage =
                    'Process interrupted and disk outcome journal is unreadable or malformed; external outcome unverified';
                  cleanupJournal = false;
                } else {
                  // Never fabricate 'failed' without persistent evidence for this operationId.
                  resolvedStatus = 'indeterminate';
                  resolvedErrorCode = 'OUTCOME_UNVERIFIED';
                  resolvedErrorMessage =
                    'Process interrupted before durable outcome confirmation; external outcome unverified';
                }
              }
            }

            const failedAction = `${fresh.operationType}.failed`;
            const indeterminateAction = `${fresh.operationType}.indeterminate`;
            const terminalAction =
              resolvedStatus === 'succeeded'
                ? fresh.operationType
                : resolvedStatus === 'failed'
                  ? failedAction
                  : indeterminateAction;

            const existingAudits = tx
              .select({
                id: adminAuditLogs.id,
                action: adminAuditLogs.action,
                payloadJson: adminAuditLogs.payloadJson,
              })
              .from(adminAuditLogs)
              .where(
                and(
                  eq(adminAuditLogs.targetType, fresh.targetType),
                  eq(adminAuditLogs.targetId, fresh.targetId),
                  inArray(adminAuditLogs.action, [
                    fresh.operationType,
                    failedAction,
                    indeterminateAction,
                  ]),
                ),
              )
              .all();

            const hasTerminalAudit = existingAudits.some((a) => {
              const parsed = parseJsonObjectOrNull(a.payloadJson);
              return parsed?.operationId === fresh.id;
            });

            if (!hasTerminalAudit) {
              const savedPayload = parseJsonObjectOrNull(resolvedResultJson) ?? {};
              const summary =
                resolvedStatus === 'succeeded'
                  ? `Reconciled completed ${fresh.operationType} for ${fresh.targetId}`
                  : resolvedStatus === 'failed'
                    ? `${fresh.operationType} failed for ${fresh.targetId}`
                    : `Reconciled unverified ${fresh.operationType} for ${fresh.targetId} (interrupted before confirmation)`;
              this.recordInTx(tx, {
                actor: actorFromOperationRow(fresh),
                action: terminalAction,
                targetType: fresh.targetType,
                targetId: fresh.targetId,
                summary,
                payload: {
                  ...savedPayload,
                  ...(fresh.reason ? { reason: fresh.reason } : {}),
                  operationId: fresh.id,
                  phase: resolvedStatus,
                  reconciled: true,
                  ...(resolvedErrorCode ? { errorCode: resolvedErrorCode } : {}),
                  ...(resolvedErrorMessage ? { errorMessage: resolvedErrorMessage } : {}),
                },
                requestId: fresh.requestId,
              });
            }

            tx.update(adminExternalOperations)
              .set({
                status: resolvedStatus,
                resultJson: resolvedResultJson,
                errorCode: resolvedErrorCode,
                errorMessage: resolvedErrorMessage,
                auditFinalizedAtMs: now,
                updatedAtMs: now,
              })
              .where(eq(adminExternalOperations.id, fresh.id))
              .run();
            return { reconciled: true, cleanupJournal };
          },
          { behavior: 'immediate' },
        );
      } catch {
        continue;
      }

      if (txOutcome.cleanupJournal) {
        this.pendingInMemoryFinalizations.delete(opId);
        this.deleteOutcomeJournal(opId);
      }
      if (txOutcome.reconciled) {
        reconciledCount += 1;
      }
    }

    const remainingRows = this.db
      .select({ id: adminExternalOperations.id })
      .from(adminExternalOperations)
      .where(isNull(adminExternalOperations.auditFinalizedAtMs))
      .all();
    const remainingIds = new Set<string>(remainingRows.map((r) => r.id));
    for (const memId of this.pendingInMemoryFinalizations.keys()) {
      remainingIds.add(memId);
    }

    return {
      reconciledCount,
      remainingCount: remainingIds.size,
    };
  }

  getExternalOperation(operationId: string): ExternalOperationView | null {
    const row = this.db
      .select()
      .from(adminExternalOperations)
      .where(eq(adminExternalOperations.id, operationId))
      .get();
    return row ? toExternalOperationView(row) : null;
  }

  listExternalOperations(limit = 50): ExternalOperationView[] {
    const rows = this.db
      .select()
      .from(adminExternalOperations)
      .orderBy(desc(adminExternalOperations.createdAtMs), desc(sql`rowid`))
      .limit(Math.min(200, Math.max(1, limit)))
      .all();
    return rows.map(toExternalOperationView);
  }

  recordInTx(tx: AdminAuditTx, input: AdminAuditRecordInput): AdminAuditLogView {
    const createdAtMs = this.now();
    const id = newId('aud');
    const actorType = input.actor.kind === 'admin_user' ? 'admin_user' : 'admin_token';
    const actorUserId =
      input.actor.kind === 'admin_user' && input.actor.userId.trim()
        ? input.actor.userId.trim()
        : null;
    const sanitized = (sanitizeAuditValue(input.payload ?? {}) as Record<string, unknown>) ?? {};

    tx.insert(adminAuditLogs)
      .values({
        id,
        actorType,
        actorUserId,
        actorLabel: input.actor.label,
        action: input.action,
        targetType: input.targetType,
        targetId: input.targetId ?? null,
        summary: input.summary?.trim() || `${input.action}:${input.targetId ?? '-'}`,
        payloadJson: JSON.stringify(sanitized),
        requestId: input.requestId ?? null,
        createdAtMs,
      })
      .run();

    const row = tx
      .select()
      .from(adminAuditLogs)
      .where(eq(adminAuditLogs.id, id))
      .get()!;
    return toAuditLogView(row);
  }

  record(input: AdminAuditRecordInput): AdminAuditLogView {
    return this.recordInTx(this.db, input);
  }

  listLogs(
    opts: {
      action?: string;
      actorLabel?: string;
      targetType?: string;
      targetId?: string;
      limit?: number;
      offset?: number;
    } = {},
  ): {
    items: AdminAuditLogView[];
    total: number;
    limit: number;
    offset: number;
  } {
    try {
      this.reconcilePendingOperations();
    } catch {
      // Best-effort reconciliation before reading logs
    }
    const limit = Math.min(200, Math.max(1, opts.limit ?? 50));
    const offset = Math.max(0, opts.offset ?? 0);
    const conditions: SQL[] = [];
    if (opts.action?.trim()) {
      conditions.push(eq(adminAuditLogs.action, opts.action.trim()));
    }
    if (opts.actorLabel?.trim()) {
      conditions.push(eq(adminAuditLogs.actorLabel, opts.actorLabel.trim().toLowerCase()));
    }
    if (opts.targetType?.trim()) {
      conditions.push(eq(adminAuditLogs.targetType, opts.targetType.trim()));
    }
    if (opts.targetId?.trim()) {
      conditions.push(eq(adminAuditLogs.targetId, opts.targetId.trim()));
    }

    const rows = this.db
      .select()
      .from(adminAuditLogs)
      .where(conditions.length > 0 ? and(...conditions) : undefined)
      .orderBy(desc(adminAuditLogs.createdAtMs), desc(sql`rowid`))
      .all();

    return {
      items: rows.slice(offset, offset + limit).map(toAuditLogView),
      total: rows.length,
      limit,
      offset,
    };
  }
}
