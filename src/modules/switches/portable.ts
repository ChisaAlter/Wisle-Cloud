import { createHash } from 'node:crypto';
import { z } from 'zod';
import { AppError } from '../../shared/errors.js';
import type { ExportedBundleV1 } from '../runtime/bundle-service.js';
import type { ExecutionSwitchView, PrepareSwitchInput, SealSwitchInput } from './service.js';
import type { VerifiedMaterializationReceipt } from './contract.js';

const format = 'wisle-portable/1';
const hash = z.string().regex(/^[a-f0-9]{64}$/);
const Root = z.object({
  format: z.literal(format), bundleSha256: hash, workspaceDigest: hash.nullable(), botDigest: hash.nullable(),
}).strict();
const Summary = z.object({
  sessionId: z.string(), spaceId: z.string(),
  eventsDigest: z.object({ eventCount: z.number().int().positive(), lastSeq: z.number().int().nonnegative() }),
  attachments: z.array(z.unknown()),
});

export function canonicalJsonStringify(value: unknown): string {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return '[' + value.map(canonicalJsonStringify).join(',') + ']';
  const entries = Object.entries(value)
    .filter(([, v]) => v !== undefined)
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
  return '{' + entries.map(([k, v]) => JSON.stringify(k) + ':' + canonicalJsonStringify(v)).join(',') + '}';
}

export function sha256Hex(raw: string): string {
  return createHash('sha256').update(raw, 'utf8').digest('hex');
}

function digest(value: unknown) {
  return sha256Hex(canonicalJsonStringify(value));
}

export function assertTransfer(condition: unknown, message: string): asserts condition {
  if (!condition) throw new AppError({ code: 'VERIFICATION_FAILED', status: 409, message });
}

export function portable(s: ExecutionSwitchView) {
  return s.watermarks?.transferProtocol === format;
}

export type FrozenExport = ExportedBundleV1 & { whaleDomain?: Record<string, unknown> };

// The root binds all three projections. Do not trust a caller's "frozen" boolean,
// or a digest of just the log when there are files or bot state as well.
export function freezeEvidence(s: ExecutionSwitchView, item: FrozenExport) {
  const { eventsDigest: log, attachments } = Summary.parse(item.manifest);
  assertTransfer(item.frozen && item.freezeOperationId === s.operationId &&
    item.spaceId === s.spaceId && item.sessionId === item.manifest.sessionId &&
    item.tailSeq === log.lastSeq && log.eventCount === log.lastSeq + 1, 'Incomplete frozen source');
  assertTransfer(s.resourceKind === 'bot'
    ? item.whaleDomain?.botId === s.resourceId && Array.isArray(item.whaleDomain.files)
    : !item.whaleDomain, 'Wrong bot source');
  const rootManifest = Root.parse({
    format, bundleSha256: item.bundleSha256, workspaceDigest: item.workspaceSnapshot?.workspaceDigest ?? null,
    botDigest: item.whaleDomain ? digest(item.whaleDomain) : null,
  });
  return {
    rootManifest, rootDigest: digest(rootManifest), tailSeq: log.lastSeq, frozen: true,
    eventCount: log.eventCount, attachmentCount: attachments.length,
    workspaceFileCount: item.workspaceSnapshot?.fileCount,
  };
}

export function sealedWatermarks(s: ExecutionSwitchView, input: SealSwitchInput) {
  const wm = s.watermarks!;
  if (s.targetHost.kind === 'local') {
    assertTransfer(wm.frozen === true && wm.sourceSessionId === input.watermarks?.sourceSessionId &&
      s.rootDigest === input.rootDigest && input.tailSeq === wm.tailSeq &&
      !input.freezeFromActiveUpstream, 'Seal does not match the frozen cloud source');
    return wm;
  }
  const rootManifest = Root.parse(input.rootManifest);
  assertTransfer(input.rootDigest === digest(rootManifest) && input.tailSeq != null &&
    !input.freezeFromActiveUpstream, 'The root does not match the portable manifest');
  return { transferProtocol: format, rootManifest, tailSeq: input.tailSeq };
}

export function verifyPreparation(s: ExecutionSwitchView, input: PrepareSwitchInput) {
  const wm = s.watermarks!;
  const root = Root.parse(wm.rootManifest);
  assertTransfer(input.rootDigest === s.rootDigest && digest(root) === s.rootDigest, 'Wrong sealed root');
  if (s.targetHost.kind === 'local') {
    assertTransfer(wm.frozen === true && input.verifiedReceipt && !input.bundle && !input.materializePayload &&
      !input.materializeOnSandbox, 'A frozen source and local receipt are required');
    return;
  }
  const bot = (input.rootManifest as { whaleDomain?: Record<string, unknown> } | undefined)?.whaleDomain;
  assertTransfer(s.resourceKind === 'bot'
    ? bot?.botId === s.resourceId && bot.folder === s.preallocatedTargetIds.botFolder &&
      bot.schemaVersion === 1 && bot.sourceEpoch === s.sourceEpoch && Array.isArray(bot.files) &&
      typeof bot.botStateDigest === 'string' && !input.workspaceSnapshot &&
      (bot.botRecord as { chatSessionId?: unknown })?.chatSessionId ===
        (input.bundle?.manifest as { sessionId?: unknown })?.sessionId
    : !bot && !input.sessionMetadata?.botId, 'Bot source does not match the request');
  assertTransfer(input.bundle && input.materializeOnSandbox && input.staging &&
    !input.materializePayload && !input.verifiedReceipt && input.bundle.bundleSha256 === root.bundleSha256 &&
    (input.workspaceSnapshot?.workspaceDigest ?? null) === root.workspaceDigest &&
    (bot ? digest(bot) : null) === root.botDigest, 'Prepare content differs from the sealed source');
  const summary = Summary.parse(input.bundle.manifest);
  assertTransfer(summary.spaceId === s.spaceId && summary.eventsDigest.lastSeq === wm.tailSeq &&
    summary.eventsDigest.eventCount === summary.eventsDigest.lastSeq + 1 &&
    (bot || summary.sessionId === s.resourceId), 'Wrong staged session or event watermark');
}

export function verifyReceipt(s: ExecutionSwitchView, input: PrepareSwitchInput, receipt: VerifiedMaterializationReceipt) {
  if (!portable(s)) return;
  const wm = s.watermarks!;
  const root = Root.parse(wm.rootManifest);
  const cloud = s.targetHost.kind === 'cloud-sandbox';
  const attachments = cloud ? Summary.parse(input.bundle?.manifest).attachments.length : wm.attachmentCount;
  assertTransfer(receipt.targetMode === s.targetHost.kind &&
    (!cloud || receipt.staged) && receipt.eventCount === Number(wm.tailSeq) + 1 &&
    receipt.attachmentCount === attachments, 'The destination did not stage the complete log');
  if (root.workspaceDigest) {
    assertTransfer(receipt.workspaceSynced && receipt.workspaceDigest === root.workspaceDigest &&
      receipt.workspaceFileCount === (cloud ? input.workspaceSnapshot?.fileCount : wm.workspaceFileCount),
    'The destination did not stage the complete workspace');
  }
}
