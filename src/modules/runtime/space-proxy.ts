import type { IncomingMessage } from 'node:http';
import { Hono, type Context, type MiddlewareHandler } from 'hono';
import WebSocket from 'ws';
import type { WisleCloudConfig } from '../../config.js';
import { AppError } from '../../shared/errors.js';
import { readBodyWithLimit, type AppEnv } from '../../shared/http.js';
import { extractBearerToken } from '../auth/middleware.js';
import type { AuthService } from '../auth/service.js';
import type { BotPlacementService } from '../bots/placement-service.js';
import type { ExecutionContext, IdentityService } from '../identity/service.js';
import { G1_WHALE_CONTRACT, isManagedBotOwnerTag } from '../switches/contract.js';
import type { BundleService } from './bundle-service.js';
import type { SpaceRuntimeService } from './sandbox-driver.js';
import { assertSafeSpaceId } from './self-hosted-runner.js';
import {
  deriveSandboxInternalToken,
  materializeSessionIntoUpstream,
  probeLiveSessionOnUpstream,
  resolveCloudExecutionTarget,
  SANDBOX_INTERNAL_TOKEN_HEADER,
  SANDBOX_SPACE_ID_HEADER,
  type CloudTargetMetadata,
} from './session-materializer.js';
import type { SpaceSessionService, SpaceSessionView } from './session-service.js';

const STRIPPED_REQUEST_HEADERS = new Set([
  'authorization',
  'cookie',
  'host',
  'origin',
  'referer',
  'sec-fetch-site',
  'sec-fetch-mode',
  'sec-fetch-dest',
  'connection',
  'content-length',
  'transfer-encoding',
  'keep-alive',
  'proxy-authorization',
  'upgrade',
  'te',
  'trailer',
  'x-wisle-internal-token',
  'x-wisle-trusted-actor-id',
  'x-wisle-trusted-owner-id',
  'x-wisle-actor-user-id',
  'x-wisle-execution-owner-id',
  'x-wisle-role',
  'x-wisle-placement-epoch',
  'x-wisle-snapshot-revision',
  'x-wisle-admin-token',
]);

/**
 * Explicit allowlist of user-facing Whale (`dsh-bots`) RPC methods permitted across the Space proxy.
 * Any unlisted/internal/system method is denied fail-closed with 403 AUTH_FORBIDDEN.
 */
export const ALLOWED_BOT_RPC_METHODS = new Set<string>([
  'bots.list',
  'bots.create',
  'bots.update',
  'bots.delete',
  'bots.roster',
  'bots.agentChoices',
  'bots.workerAgents',
  'bots.avatar.upload',
  'bots.avatar.read',
  'bots.skillProjects.scan',
  'bots.createOffer',
  'bots.templates.suggest',
  'bots.settings.get',
  'bots.settings.set',
  'bots.soul.read',
  'bots.soul.write',
  'bots.files.list',
  'bots.files.read',
  'bots.files.write',
  'bots.chat.open',
  'bots.chat.reset',
  'bots.chat.delete',
  'bots.kickoff.retry',
  'bots.session.start',
  'bots.chats',
  'bots.chats.own',
  'bots.chats.search',
  'bots.chats.seen',
  'bots.chats.unseen',
  'bots.chats.sweepQuiet',
  'bots.activity',
  'bots.chatTree',
  'bots.takeOver',
  'bots.sendRunAgain',
  'bots.request.outcome',
  'bots.memory.read',
  'bots.memory.edit',
  'bots.memory.search',
  'bots.memory.team.read',
  'bots.memory.team.write',
  'bots.items.add',
  'bots.items.set',
  'bots.items.comment',
  'bots.items.done',
  'bots.items.cancel',
  'bots.items.link',
  'bots.items.reassign',
  'bots.items.list',
  'bots.items.show',
  'bots.items.owner.list',
  'bots.items.owner.show',
  'bots.items.owner.comment',
  'bots.items.owner.review',
  'bots.items.owner.status',
  'bots.items.owner.snooze',
  'bots.items.owner.opened',
  'bots.items.owner.reassign',
  'bots.groups.list',
  'bots.groups.create',
  'bots.groups.update',
  'bots.groups.delete',
  'bots.groups.rename',
  'bots.groups.reorder',
  'bots.groups.read',
  'bots.groups.send',
  'bots.groups.stop',
  'bots.groups.newThread',
  'bots.groups.items',
  'bots.groups.approvePlan',
  'bots.lookAround.lookNow',
  'bots.lookAround.set',
  'bots.suggest',
  'bots.suggestions.start',
  'bots.suggestions.dismiss',
  'bots.upNext.seen',
  'bots.upNext.unseen',
  'bots.tools.list',
  'bots.tools.add',
  'bots.tools.update',
  'bots.tools.remove',
  'bots.tools.details',
  'bots.tools.problems',
  'bots.work.list',
  'bots.work.forget',
  'bots.work.stop',
  'bots.work.diff',
  'bots.work.merge',
  'bots.work.discard',
  'bots.access.list',
  'bots.access.decide',
  'bots.access.redeem',
  'bots.connectors',
  'bots.connectors.setRoute',
  'bots.connectors.webhooks.list',
  'bots.connectors.webhooks.create',
  'bots.connectors.webhooks.delete',
  'bots.share.prepare',
  'bots.share.export',
  'bots.share.import',
  'bots.import.sources',
  'bots.prompt.inspect',
  'bots.prompt.diff',
  'bots.budget.get',
  'bots.budget.set',
  'bots.budget.usage',
  'bots.crew.adopt',
  'bots.crew.release',
  'bots.crew.list',
  'bots.crew.candidates',
  'bots.decisions.read',
  'bots.decisions.append',
  'bots.automations.list',
  'bots.automations.create',
  'bots.automations.update',
  'bots.automations.delete',
  'bots.automations.runNow',
  'bots.automations.claims',
  'bots.skill.recordDraft',
  'bots.skill.recordSave',
  'bots.voice.state',
  'bots.voice.toggle',
  'bots.permissions.resolved',
  'bots.projects.list',
  'bots.projects.history',
  'bots.projects.continue',
]);

const READONLY_BOT_RPC_METHODS = new Set<string>([
  'bots.list',
  'bots.roster',
  'bots.agentChoices',
  'bots.workerAgents',
  'bots.avatar.read',
  'bots.skillProjects.scan',
  'bots.createOffer',
  'bots.templates.suggest',
  'bots.settings.get',
  'bots.soul.read',
  'bots.files.list',
  'bots.files.read',
  'bots.chats',
  'bots.chats.search',
  'bots.activity',
  'bots.chatTree',
  'bots.memory.read',
  'bots.memory.search',
  'bots.memory.team.read',
  'bots.items.list',
  'bots.items.show',
  'bots.items.owner.list',
  'bots.items.owner.show',
  'bots.groups.list',
  'bots.groups.read',
  'bots.groups.items',
  'bots.tools.list',
  'bots.tools.details',
  'bots.tools.problems',
  'bots.work.list',
  'bots.work.diff',
  'bots.access.list',
  'bots.connectors',
  'bots.connectors.webhooks.list',
  'bots.import.sources',
  'bots.prompt.inspect',
  'bots.prompt.diff',
  'bots.budget.get',
  'bots.budget.usage',
  'bots.crew.list',
  'bots.crew.candidates',
  'bots.decisions.read',
  'bots.automations.list',
  'bots.automations.claims',
  'bots.voice.state',
  'bots.permissions.resolved',
  'bots.projects.list',
  'bots.projects.history',
]);

const STRIPPED_RESPONSE_HEADERS = new Set([
  'connection',
  'keep-alive',
  'transfer-encoding',
  'content-encoding',
  'content-length',
  'upgrade',
]);

function toWsBaseUrl(httpBaseUrl: string): string {
  const parsed = new URL(httpBaseUrl);
  parsed.protocol = parsed.protocol === 'https:' ? 'wss:' : 'ws:';
  return parsed.toString().replace(/\/+$/, '');
}

export function assertNoPathTraversal(rawPathWithQuery: string): void {
  const pathOnly = rawPathWithQuery.split('?')[0]?.split('#')[0] ?? '';
  if (pathOnly.includes('\\')) {
    throw new AppError({
      code: 'VALIDATION_ERROR',
      status: 400,
      message: 'Backslash is not allowed in Space proxy path',
    });
  }
  for (const segment of pathOnly.split('/')) {
    if (!segment) continue;
    let current = segment;
    // Decode up to 2 passes to catch both single (%2e%2e) and double (%252e%252e) encoding.
    for (let pass = 0; pass < 2; pass += 1) {
      if (
        current === '.' ||
        current === '..' ||
        current.includes('/') ||
        current.includes('\\') ||
        current.includes('\0')
      ) {
        throw new AppError({
          code: 'VALIDATION_ERROR',
          status: 400,
          message: 'Path traversal segment is forbidden in Space proxy URL',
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
          message: 'Malformed percent-encoding in Space proxy path',
        });
      }
    }
    if (
      current === '.' ||
      current === '..' ||
      current.includes('/') ||
      current.includes('\\') ||
      current.includes('\0')
    ) {
      throw new AppError({
        code: 'VALIDATION_ERROR',
        status: 400,
        message: 'Path traversal segment is forbidden in Space proxy URL',
      });
    }
  }
}

function buildUpstreamApiUrl(
  upstreamBaseUrl: string,
  reqUrl: string,
  rawIncomingUrl: string | undefined,
  spaceId: string,
): string {
  if (rawIncomingUrl) {
    assertNoPathTraversal(rawIncomingUrl);
  }
  const incoming = new URL(reqUrl);
  assertNoPathTraversal(incoming.pathname);

  const prefix = `/spaces/${encodeURIComponent(spaceId)}/api`;
  const rawPrefix = `/spaces/${spaceId}/api`;
  const v1Prefix = `/api/v1/spaces/${spaceId}/api`;

  let apiSubPath = incoming.pathname;
  if (apiSubPath.startsWith(v1Prefix)) {
    apiSubPath = `/api${apiSubPath.slice(v1Prefix.length)}`;
  } else if (apiSubPath.startsWith(rawPrefix)) {
    apiSubPath = `/api${apiSubPath.slice(rawPrefix.length)}`;
  } else if (apiSubPath.startsWith(prefix)) {
    apiSubPath = `/api${apiSubPath.slice(prefix.length)}`;
  }

  const upstreamOrigin = new URL(upstreamBaseUrl).origin;
  const resolved = new URL(`${apiSubPath}${incoming.search}`, upstreamOrigin);
  if (
    resolved.origin !== upstreamOrigin ||
    (resolved.pathname !== '/api' && !resolved.pathname.startsWith('/api/'))
  ) {
    throw new AppError({
      code: 'VALIDATION_ERROR',
      status: 400,
      message: 'Space proxy target escaped upstream /api prefix',
    });
  }
  return resolved.toString();
}

const DEFAULT_MAX_PROXY_BODY_BYTES = 10 * 1024 * 1024;
const DEFAULT_CLOUD_WORKSPACE_ID_PREFIX = 'ws_space_';
const DEFAULT_CLOUD_WORKSPACE_PATH_PREFIX = '/wisle/spaces/';
const SESSION_PROXY_MERGE_PATHS = new Set([
  '/api/session/list',
  '/api/session/create',
  '/api/session/projections',
  '/api/session/search',
  '/api/workspace/list',
]);
const SESSION_MATERIALIZE_PREFLIGHT_PATHS = new Set([
  '/api/session/events',
  '/api/session/page',
  '/api/session/prompt',
  '/api/session/state',
  '/api/session/projections',
  '/api/session/rename',
  '/api/session/fork',
  '/api/session/selectModel',
  '/api/session/attachment',
  '/api/session/presentation',
  '/api/session/cancel',
]);

const materializedOnUpstream = new Set<string>();
const inflightMaterializations = new Map<string, Promise<void>>();

function buildMaterializeCacheKey(spaceId: string, upstreamBaseUrl: string, sessionId: string): string {
  return `${spaceId}::${upstreamBaseUrl.replace(/\/+$/, '')}::${sessionId}`;
}

export function markSessionMaterializedOnUpstream(
  spaceId: string,
  upstreamBaseUrl: string,
  sessionId: string,
): void {
  if (materializedOnUpstream.size >= 4096) {
    materializedOnUpstream.clear();
  }
  materializedOnUpstream.add(buildMaterializeCacheKey(spaceId, upstreamBaseUrl, sessionId));
}

async function ensureDbSessionMaterializedOnUpstream(params: {
  bundleService?: BundleService;
  sessionService?: SpaceSessionService;
  config?: Pick<WisleCloudConfig, 'jwtSecret'>;
  actorUserId: string;
  executionOwnerId: string;
  spaceId: string;
  sessionId: string;
  upstreamBaseUrl: string;
  dshHomeDir?: string;
}): Promise<void> {
  const {
    bundleService,
    sessionService,
    config,
    actorUserId,
    executionOwnerId,
    spaceId,
    sessionId,
    upstreamBaseUrl,
    dshHomeDir,
  } = params;
  if (!bundleService || !sessionId || !upstreamBaseUrl) return;
  if (sessionService?.isSessionHidden(spaceId, sessionId)) return;
  const cacheKey = buildMaterializeCacheKey(spaceId, upstreamBaseUrl, sessionId);
  if (materializedOnUpstream.has(cacheKey)) return;

  const selfHealMeta = bundleService.getConfirmedSessionSelfHealMeta(spaceId, sessionId);
  if (!selfHealMeta.allowed) return;

  const existing = inflightMaterializations.get(cacheKey);
  if (existing) {
    await existing;
    return;
  }

  const run = (async () => {
    const internalToken = config ? deriveSandboxInternalToken(config, spaceId) : undefined;
    // P0-1 fix: NEVER overwrite a live session log already present in the active sandbox.
    const liveProbe = await probeLiveSessionOnUpstream({
      upstreamBaseUrl,
      spaceId,
      sessionId,
      actorUserId,
      executionOwnerId,
      internalToken,
    });
    if (liveProbe === 'exists') {
      markSessionMaterializedOnUpstream(spaceId, upstreamBaseUrl, sessionId);
      return;
    }
    if (liveProbe === 'unknown' && selfHealMeta.currentRootDigest) {
      // Fail closed for committed switch-managed sessions if we cannot confirm target is missing.
      return;
    }

    const safeTargetCwd =
      selfHealMeta.targetCwd &&
      !selfHealMeta.targetCwd.includes('\0') &&
      !/(?:^|[\\/])\.\.(?:[\\/]|$)/.test(selfHealMeta.targetCwd)
        ? selfHealMeta.targetCwd
        : undefined;
    const payload = bundleService.loadSessionMaterializationPayload(
      actorUserId,
      spaceId,
      sessionId,
      safeTargetCwd,
    );
    if (!payload) return;
    if (selfHealMeta.currentRootDigest) {
      payload.rootDigest = selfHealMeta.currentRootDigest;
      payload.leaseEpoch = selfHealMeta.leaseEpoch;
      if (selfHealMeta.targetInstanceId) {
        payload.targetInstanceId = selfHealMeta.targetInstanceId;
      }
    }
    await materializeSessionIntoUpstream({
      upstreamBaseUrl,
      spaceId,
      actorUserId,
      executionOwnerId,
      dshHomeDir,
      internalToken,
      payload,
    });
    markSessionMaterializedOnUpstream(spaceId, upstreamBaseUrl, sessionId);
  })();

  inflightMaterializations.set(cacheKey, run);
  try {
    await run;
  } finally {
    if (inflightMaterializations.get(cacheKey) === run) {
      inflightMaterializations.delete(cacheKey);
    }
  }
}

function attachTargetMeta<T extends Record<string, unknown>>(
  rec: T,
  targetMeta: CloudTargetMetadata,
): T {
  const out: Record<string, unknown> = { ...rec };
  if (typeof out.targetMode !== 'string' || !out.targetMode) {
    out.targetMode = targetMeta.targetMode;
  }
  if (!out.executionTarget || typeof out.executionTarget !== 'object') {
    out.executionTarget = targetMeta.executionTarget;
  }
  if (
    targetMeta.targetDeviceId &&
    (typeof out.targetDeviceId !== 'string' || !out.targetDeviceId)
  ) {
    out.targetDeviceId = targetMeta.targetDeviceId;
  }
  return out as T;
}

function extractHarnessRequestParams(
  reqJson: Record<string, unknown> | null,
): Record<string, unknown> | null {
  if (!reqJson || typeof reqJson !== 'object' || Array.isArray(reqJson)) {
    return null;
  }
  const payload =
    reqJson.payload && typeof reqJson.payload === 'object' && !Array.isArray(reqJson.payload)
      ? (reqJson.payload as Record<string, unknown>)
      : null;
  const args =
    payload?.args && typeof payload.args === 'object' && !Array.isArray(payload.args)
      ? (payload.args as Record<string, unknown>)
      : null;
  const nestedRequest =
    args?.request && typeof args.request === 'object' && !Array.isArray(args.request)
      ? (args.request as Record<string, unknown>)
      : null;
  return nestedRequest ?? args ?? payload ?? reqJson;
}

function extractSessionIdFromHarnessParams(params: Record<string, unknown> | null): string {
  if (!params || typeof params !== 'object') return '';
  if (typeof params.sessionId === 'string' && params.sessionId.trim()) {
    return params.sessionId.trim();
  }
  const address =
    params.address && typeof params.address === 'object' && !Array.isArray(params.address)
      ? (params.address as Record<string, unknown>)
      : null;
  if (typeof address?.sessionId === 'string' && address.sessionId.trim()) {
    return address.sessionId.trim();
  }
  return '';
}

interface CloudWorkspaceMeta {
  spaceId: string;
  title: string;
  createdAtMs: number;
  updatedAtMs?: number;
}

function buildCloudWorkspaceMeta(
  spaceId: string,
  execCtx: ExecutionContext,
  identityService?: IdentityService,
): CloudWorkspaceMeta {
  let title = execCtx.space?.name?.trim() || '';
  let createdAtMs = execCtx.space?.createdAtMs;
  const updatedAtMs = execCtx.space?.updatedAtMs;
  if ((!title || !createdAtMs) && identityService) {
    const match = identityService
      .listUserSpaces(execCtx.actorUserId)
      .find((space) => space.id === spaceId);
    if (match) {
      title ||= match.name?.trim() || '';
      createdAtMs ||= match.createdAtMs;
    }
  }
  return {
    spaceId,
    title: title || 'Wisle Cloud',
    createdAtMs: createdAtMs || Date.now(),
    updatedAtMs,
  };
}

function isManagedBotScopeRequested(input: {
  headers?: Headers;
  url?: string;
  params?: Record<string, unknown> | null;
}): boolean {
  const hdr = input.headers?.get('x-wisle-include-managed-owners')?.trim().toLowerCase();
  if (hdr === '1' || hdr === 'true') return true;
  if (input.url) {
    try {
      const parsed = new URL(input.url);
      const q = parsed.searchParams.get('includeManagedOwners') ?? parsed.searchParams.get('scope');
      if (q === 'true' || q === '1' || q === 'managed') return true;
    } catch {
      // Ignore malformed URL
    }
  }
  if (input.params) {
    if (input.params.includeManagedOwners === true || input.params.includeManagedBots === true) {
      return true;
    }
    if (input.params.scope === 'managed') return true;
  }
  return false;
}

function isUpstreamRecordManagedBot(
  rec: Record<string, unknown>,
  managedBotIds?: ReadonlySet<string>,
): boolean {
  const sid = typeof rec.sessionId === 'string' ? rec.sessionId : '';
  if (sid && managedBotIds?.has(sid)) return true;
  if (typeof rec.botId === 'string' && rec.botId.trim()) return true;
  if (typeof rec.ownerTag === 'string' && isManagedBotOwnerTag(rec.ownerTag)) return true;
  if (typeof rec.owner === 'string' && isManagedBotOwnerTag(rec.owner)) return true;
  const pres =
    rec.presentation && typeof rec.presentation === 'object' && !Array.isArray(rec.presentation)
      ? (rec.presentation as Record<string, unknown>)
      : null;
  if (typeof pres?.owner === 'string' && isManagedBotOwnerTag(pres.owner)) return true;
  const proj =
    rec.projections && typeof rec.projections === 'object' && !Array.isArray(rec.projections)
      ? (rec.projections as Record<string, unknown>)
      : null;
  const vals =
    proj?.values && typeof proj.values === 'object' && !Array.isArray(proj.values)
      ? (proj.values as Record<string, unknown>)
      : null;
  if (typeof vals?.owner === 'string' && isManagedBotOwnerTag(vals.owner)) return true;
  const valPres =
    vals?.presentation && typeof vals.presentation === 'object' && !Array.isArray(vals.presentation)
      ? (vals.presentation as Record<string, unknown>)
      : null;
  if (typeof valPres?.owner === 'string' && isManagedBotOwnerTag(valPres.owner)) return true;
  return false;
}

function toHarnessSessionSummary(view: SpaceSessionView, targetMeta: CloudTargetMetadata) {
  const blank = view.projections?.values?.sessionListMetadata?.blank ?? false;
  const title = view.projections?.values?.title ?? view.title;
  const presentation = view.presentation ?? {
    ...(view.ownerTag ? { owner: view.ownerTag } : {}),
    title,
  };
  const placementEpoch = view.placementEpoch ?? view.leaseEpoch ?? 1;
  const rootDigest = view.rootDigest ?? view.currentRootDigest ?? null;
  return {
    sessionId: view.sessionId,
    updatedAt: view.updatedAtMs,
    agentAvailable: true,
    formatStatus: 'current' as const,
    running: view.running,
    blank,
    targetMode: view.targetMode ?? targetMeta.targetMode,
    executionTarget: view.executionTarget ?? targetMeta.executionTarget,
    ...(view.targetDeviceId || targetMeta.targetDeviceId
      ? { targetDeviceId: view.targetDeviceId ?? targetMeta.targetDeviceId }
      : {}),
    ...(view.workspaceId ? { workspaceId: view.workspaceId } : {}),
    ...(view.ownerTag ? { ownerTag: view.ownerTag } : {}),
    ...(view.botId ? { botId: view.botId } : {}),
    placementEpoch,
    ...(rootDigest ? { rootDigest } : {}),
    presentation,
    projections: {
      kind: 'sequenced' as const,
      asOfSeq: 0,
      values: {
        title,
        sessionListMetadata: { blank },
        presentation,
      },
    },
  };
}

function toControlProjectionEntry(view: SpaceSessionView) {
  const blank = view.projections?.values?.sessionListMetadata?.blank ?? false;
  const title = view.projections?.values?.title ?? view.title;
  return {
    asOfSeq: 0,
    values: {
      title,
      sessionListMetadata: { blank },
      ...(view.ownerTag
        ? {
            presentation: {
              owner: view.ownerTag,
              title,
            },
          }
        : {}),
    },
  };
}

function toHarnessSummaryFromMuxPayload(
  payload: Record<string, unknown>,
  targetMeta: CloudTargetMetadata,
) {
  const sessionId = typeof payload.sessionId === 'string' ? payload.sessionId : '';
  const rawProj =
    payload.projections && typeof payload.projections === 'object' && !Array.isArray(payload.projections)
      ? (payload.projections as Record<string, unknown>)
      : null;
  const rawValues =
    rawProj?.values && typeof rawProj.values === 'object' && !Array.isArray(rawProj.values)
      ? (rawProj.values as Record<string, unknown>)
      : null;
  const rawMeta =
    rawValues?.sessionListMetadata &&
    typeof rawValues.sessionListMetadata === 'object' &&
    !Array.isArray(rawValues.sessionListMetadata)
      ? (rawValues.sessionListMetadata as Record<string, unknown>)
      : null;
  const blank = typeof rawMeta?.blank === 'boolean' ? rawMeta.blank : false;
  const title =
    (typeof rawValues?.title === 'string' && rawValues.title) ||
    (typeof payload.title === 'string' && payload.title) ||
    'New Cloud Session';
  const updatedAt =
    typeof payload.updatedAtMs === 'number'
      ? payload.updatedAtMs
      : typeof payload.updatedAt === 'number'
        ? payload.updatedAt
        : Date.now();
  const payloadTargetMode =
    typeof payload.targetMode === 'string' && payload.targetMode
      ? payload.targetMode
      : targetMeta.targetMode;
  const payloadExecutionTarget =
    payload.executionTarget && typeof payload.executionTarget === 'object' && !Array.isArray(payload.executionTarget)
      ? payload.executionTarget
      : targetMeta.executionTarget;
  const payloadTargetDeviceId =
    typeof payload.targetDeviceId === 'string' && payload.targetDeviceId
      ? payload.targetDeviceId
      : targetMeta.targetDeviceId;
  return {
    sessionId,
    updatedAt,
    agentAvailable: true,
    formatStatus: 'current' as const,
    running: Boolean(payload.running),
    blank,
    targetMode: payloadTargetMode,
    executionTarget: payloadExecutionTarget,
    ...(payloadTargetDeviceId ? { targetDeviceId: payloadTargetDeviceId } : {}),
    ...(typeof payload.workspaceId === 'string' && payload.workspaceId
      ? { workspaceId: payload.workspaceId }
      : {}),
    projections: {
      kind: 'sequenced' as const,
      asOfSeq: 0,
      values: {
        title,
        sessionListMetadata: { blank },
      },
    },
  };
}

function mergeCloudWorkspaceState(params: {
  meta: CloudWorkspaceMeta;
  rawItems: unknown[];
  rawArchivedIds?: unknown[];
  dbSessions: SpaceSessionView[];
  hiddenSessionIds?: ReadonlySet<string>;
}): {
  items: Record<string, unknown>[];
  archivedSessionIds: string[];
  defaultWorkspace: Record<string, unknown>;
} {
  const { meta, rawItems, rawArchivedIds = [], dbSessions, hiddenSessionIds } = params;
  const defaultWsId = `${DEFAULT_CLOUD_WORKSPACE_ID_PREFIX}${meta.spaceId}`;
  const defaultWsPath = `${DEFAULT_CLOUD_WORKSPACE_PATH_PREFIX}${meta.spaceId}`;

  let existingDefault: Record<string, unknown> | null = null;
  const otherWorkspaces: Record<string, unknown>[] = [];
  const otherById = new Map<string, Record<string, unknown>>();
  const claimedByOther = new Set<string>();

  for (const item of rawItems) {
    if (!item || typeof item !== 'object' || Array.isArray(item)) continue;
    const rec = { ...(item as Record<string, unknown>) };
    const wsId = typeof rec.workspaceId === 'string' ? rec.workspaceId : '';
    if (wsId === defaultWsId && !existingDefault) {
      existingDefault = rec;
      continue;
    }
    if (Array.isArray(rec.sessionIds)) {
      const cleanIds: string[] = [];
      const seenWsIds = new Set<string>();
      for (const sid of rec.sessionIds) {
        if (
          typeof sid === 'string' &&
          sid &&
          !hiddenSessionIds?.has(sid) &&
          !seenWsIds.has(sid)
        ) {
          seenWsIds.add(sid);
          cleanIds.push(sid);
          claimedByOther.add(sid);
        }
      }
      rec.sessionIds = cleanIds;
    } else {
      rec.sessionIds = [];
    }
    otherWorkspaces.push(rec);
    if (wsId) {
      otherById.set(wsId, rec);
    }
  }

  const sortedDb = [...dbSessions].sort((a, b) => b.updatedAtMs - a.updatedAtMs);
  for (const dbView of sortedDb) {
    if (hiddenSessionIds?.has(dbView.sessionId)) continue;
    if (!dbView.workspaceId || dbView.workspaceId === defaultWsId) continue;
    const targetOther = otherById.get(dbView.workspaceId);
    if (!targetOther) continue;
    const existingIds = targetOther.sessionIds as string[];
    if (!existingIds.includes(dbView.sessionId)) {
      existingIds.push(dbView.sessionId);
    }
    claimedByOther.add(dbView.sessionId);
  }

  const defaultSessionIds: string[] = [];
  const seenDefaultIds = new Set<string>();
  const dbTimeById = new Map<string, number>();
  for (const dbView of sortedDb) {
    dbTimeById.set(dbView.sessionId, dbView.updatedAtMs);
  }

  const rawDefaultIds = Array.isArray(existingDefault?.sessionIds)
    ? existingDefault.sessionIds
    : [];
  const candidateIds: string[] = [];
  for (const sid of rawDefaultIds) {
    if (
      typeof sid === 'string' &&
      sid &&
      !hiddenSessionIds?.has(sid) &&
      !claimedByOther.has(sid) &&
      !seenDefaultIds.has(sid)
    ) {
      seenDefaultIds.add(sid);
      candidateIds.push(sid);
    }
  }
  for (const dbView of sortedDb) {
    if (
      !hiddenSessionIds?.has(dbView.sessionId) &&
      !claimedByOther.has(dbView.sessionId) &&
      !seenDefaultIds.has(dbView.sessionId)
    ) {
      seenDefaultIds.add(dbView.sessionId);
      candidateIds.push(dbView.sessionId);
    }
  }
  candidateIds.sort((a, b) => (dbTimeById.get(b) ?? 0) - (dbTimeById.get(a) ?? 0));
  defaultSessionIds.push(...candidateIds);

  let maxUpdatedMs = Math.max(meta.updatedAtMs ?? 0, meta.createdAtMs);
  if (typeof existingDefault?.updatedAt === 'string') {
    const parsedMs = Date.parse(existingDefault.updatedAt);
    if (!Number.isNaN(parsedMs)) {
      maxUpdatedMs = Math.max(maxUpdatedMs, parsedMs);
    }
  }
  for (const dbView of sortedDb) {
    maxUpdatedMs = Math.max(maxUpdatedMs, dbView.updatedAtMs);
  }

  const defaultWorkspace: Record<string, unknown> = {
    ...(existingDefault ?? {}),
    workspaceId: defaultWsId,
    path: defaultWsPath,
    title: meta.title,
    sessionIds: defaultSessionIds,
    createdAt: new Date(meta.createdAtMs).toISOString(),
    updatedAt: new Date(maxUpdatedMs).toISOString(),
  };

  const archivedSessionIds: string[] = [];
  const seenArchived = new Set<string>();
  for (const sid of rawArchivedIds) {
    if (
      typeof sid === 'string' &&
      sid &&
      !hiddenSessionIds?.has(sid) &&
      !seenArchived.has(sid)
    ) {
      seenArchived.add(sid);
      archivedSessionIds.push(sid);
    }
  }
  for (const dbView of sortedDb) {
    if (dbView.archived && !hiddenSessionIds?.has(dbView.sessionId) && !seenArchived.has(dbView.sessionId)) {
      seenArchived.add(dbView.sessionId);
      archivedSessionIds.push(dbView.sessionId);
    }
  }

  return {
    items: [defaultWorkspace, ...otherWorkspaces],
    archivedSessionIds,
    defaultWorkspace,
  };
}

function mergeSessionSummaryLists(
  upstreamItems: unknown[],
  dbSessions: SpaceSessionView[],
  targetMeta: CloudTargetMetadata,
  hiddenSessionIds?: ReadonlySet<string>,
  options: { includeManagedBots?: boolean; managedBotIds?: ReadonlySet<string> } = {},
): unknown[] {
  const byId = new Map<string, Record<string, unknown>>();
  const extras: unknown[] = [];

  for (const item of upstreamItems) {
    if (item && typeof item === 'object' && !Array.isArray(item)) {
      const rec = attachTargetMeta(item as Record<string, unknown>, targetMeta);
      if (typeof rec.sessionId === 'string' && rec.sessionId.length > 0) {
        if (hiddenSessionIds?.has(rec.sessionId)) {
          continue;
        }
        if (
          !options.includeManagedBots &&
          isUpstreamRecordManagedBot(rec, options.managedBotIds)
        ) {
          continue;
        }
        byId.set(rec.sessionId, rec);
        continue;
      }
    }
    extras.push(item);
  }

  for (const dbView of dbSessions) {
    if (hiddenSessionIds?.has(dbView.sessionId)) continue;
    const summary = toHarnessSessionSummary(dbView, targetMeta);
    const existing = byId.get(dbView.sessionId);
    if (!existing) {
      byId.set(dbView.sessionId, summary);
    } else {
      // Enrich upstream item with authoritative control-plane ownership & placement metadata.
      if (dbView.ownerTag && !existing.ownerTag) existing.ownerTag = dbView.ownerTag;
      if (dbView.botId && !existing.botId) existing.botId = dbView.botId;
      if (dbView.placementEpoch && !existing.placementEpoch) {
        existing.placementEpoch = dbView.placementEpoch;
      }
      if (dbView.rootDigest && !existing.rootDigest) existing.rootDigest = dbView.rootDigest;
      if (dbView.presentation && !existing.presentation) {
        existing.presentation = dbView.presentation;
      }
    }
  }

  const merged = Array.from(byId.values()).sort(
    (a, b) => Number(b.updatedAt ?? 0) - Number(a.updatedAt ?? 0),
  );
  return extras.length > 0 ? [...merged, ...extras] : merged;
}

function parseJsonBytes(bytes: Uint8Array | undefined): Record<string, unknown> | null {
  if (!bytes || bytes.byteLength === 0) return null;
  try {
    const parsed = JSON.parse(Buffer.from(bytes).toString('utf8')) as unknown;
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed)
      ? (parsed as Record<string, unknown>)
      : null;
  } catch {
    return null;
  }
}

async function maybeMergeSessionProxyResponse(params: {
  sessionService: SpaceSessionService;
  identityService: IdentityService;
  execCtx: ExecutionContext;
  spaceId: string;
  targetUrl: string;
  requestBody: Uint8Array | undefined;
  includeManagedBots: boolean;
  upstreamRes: Response;
  resHeaders: Headers;
  targetMeta: CloudTargetMetadata;
}): Promise<Response> {
  const {
    sessionService,
    identityService,
    execCtx,
    spaceId,
    targetUrl,
    requestBody,
    includeManagedBots,
    upstreamRes,
    resHeaders,
    targetMeta,
  } = params;
  const actorUserId = execCtx.actorUserId;
  const rawText = await upstreamRes.text();
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawText);
  } catch {
    return new Response(rawText, {
      status: upstreamRes.status,
      headers: resHeaders,
    });
  }

  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    return new Response(rawText, {
      status: upstreamRes.status,
      headers: resHeaders,
    });
  }

  const targetPath = new URL(targetUrl).pathname;
  const dbSessions = sessionService.listSessions(actorUserId, spaceId, { includeManagedBots });
  const hiddenIds = sessionService.getHiddenSessionIds(spaceId);
  const managedBotIds = sessionService.getManagedBotSessionIds(spaceId);
  const blockedIds = includeManagedBots
    ? hiddenIds
    : new Set<string>([...hiddenIds, ...managedBotIds]);
  const root = parsed as Record<string, unknown>;
  const isRpcEnvelope =
    root.type === 'server-response' &&
    root.result &&
    typeof root.result === 'object' &&
    !Array.isArray(root.result);
  const rpcResult = isRpcEnvelope ? (root.result as Record<string, unknown>) : null;
  const targetObj =
    rpcResult && rpcResult.ok === true && rpcResult.value && typeof rpcResult.value === 'object'
      ? (rpcResult.value as Record<string, unknown>)
      : !isRpcEnvelope
        ? root
        : null;

  if (targetPath === '/api/session/list' && targetObj && Array.isArray(targetObj.items)) {
    targetObj.items = mergeSessionSummaryLists(targetObj.items, dbSessions, targetMeta, hiddenIds, {
      includeManagedBots,
      managedBotIds,
    });
  } else if (targetPath === '/api/session/create' && targetObj) {
    const enriched = attachTargetMeta(targetObj, targetMeta);
    Object.assign(targetObj, enriched);
    if (
      targetObj.summary &&
      typeof targetObj.summary === 'object' &&
      !Array.isArray(targetObj.summary)
    ) {
      targetObj.summary = attachTargetMeta(
        targetObj.summary as Record<string, unknown>,
        targetMeta,
      );
    }
  } else if (targetPath === '/api/session/projections' && rpcResult && rpcResult.ok === true) {
    const reqJson = parseJsonBytes(requestBody);
    const reqParams = extractHarnessRequestParams(reqJson);
    const requestedSessionId =
      typeof reqParams?.sessionId === 'string' ? reqParams.sessionId : '';
    const upstreamValObj =
      rpcResult.value && typeof rpcResult.value === 'object' && !Array.isArray(rpcResult.value)
        ? (rpcResult.value as Record<string, unknown>)
        : null;
    const upstreamLooksManaged =
      upstreamValObj &&
      isUpstreamRecordManagedBot(
        { sessionId: requestedSessionId, projections: upstreamValObj },
        managedBotIds,
      );
    if (
      (requestedSessionId && blockedIds.has(requestedSessionId)) ||
      (!includeManagedBots && upstreamLooksManaged)
    ) {
      rpcResult.value = null;
    } else if (rpcResult.value === null) {
      const dbMatch = dbSessions.find((s) => s.sessionId === requestedSessionId);
      if (dbMatch) {
        rpcResult.value = toHarnessSessionSummary(dbMatch, targetMeta).projections;
      }
    }
  } else if (targetPath === '/api/session/search' && targetObj && Array.isArray(targetObj.items)) {
    const reqJson = parseJsonBytes(requestBody);
    const reqParams = extractHarnessRequestParams(reqJson);
    const query =
      typeof reqParams?.query === 'string' ? reqParams.query.trim().toLowerCase() : '';
    const byId = new Map<string, Record<string, unknown>>();
    for (const item of targetObj.items) {
      if (item && typeof item === 'object' && !Array.isArray(item)) {
        const rec = item as Record<string, unknown>;
        if (
          typeof rec.sessionId === 'string' &&
          !blockedIds.has(rec.sessionId) &&
          (includeManagedBots || !isUpstreamRecordManagedBot(rec, managedBotIds))
        ) {
          byId.set(rec.sessionId, rec);
        }
      }
    }
    for (const dbView of dbSessions) {
      if (blockedIds.has(dbView.sessionId) || byId.has(dbView.sessionId)) continue;
      const title = dbView.projections?.values?.title ?? dbView.title;
      if (!query || title.toLowerCase().includes(query) || dbView.sessionId.toLowerCase().includes(query)) {
        byId.set(dbView.sessionId, {
          sessionId: dbView.sessionId,
          snippet: title,
        });
      }
    }
    const allMatched = Array.from(byId.values());
    targetObj.items = allMatched.slice(0, 20);
    targetObj.hasMore = allMatched.length > 20 || Boolean(targetObj.hasMore);
  } else if (targetPath === '/api/workspace/list' && targetObj && Array.isArray(targetObj.items)) {
    const workspaceMeta = buildCloudWorkspaceMeta(spaceId, execCtx, identityService);
    const merged = mergeCloudWorkspaceState({
      meta: workspaceMeta,
      rawItems: targetObj.items,
      dbSessions,
      hiddenSessionIds: blockedIds,
    });
    targetObj.items = merged.items;
  }

  resHeaders.set('content-type', 'application/json; charset=utf-8');
  return new Response(JSON.stringify(root), {
    status: upstreamRes.status,
    headers: resHeaders,
  });
}

export function createSpaceProxyRoutes(deps: {
  runtimeService: SpaceRuntimeService;
  identityService: IdentityService;
  sessionService?: SpaceSessionService;
  bundleService?: BundleService;
  botPlacements?: BotPlacementService;
  config?: Pick<WisleCloudConfig, 'jwtSecret'>;
  requireAuth: MiddlewareHandler<AppEnv>;
  maxProxyBodyBytes?: number;
}): Hono<AppEnv> {
  const router = new Hono<AppEnv>();
  router.use('*', deps.requireAuth);
  const maxBodyBytes = deps.maxProxyBodyBytes ?? DEFAULT_MAX_PROXY_BODY_BYTES;

  const proxyHandler = async (c: Context<AppEnv, '/:spaceId/api' | '/:spaceId/api/*'>) => {
    const auth = c.get('auth');
    const spaceId = c.req.param('spaceId');
    assertSafeSpaceId(spaceId);
    if (c.env?.incoming?.url) {
      assertNoPathTraversal(c.env.incoming.url);
    }
    assertNoPathTraversal(new URL(c.req.url).pathname);
    const method = c.req.method.toUpperCase();
    const isReadOnly = method === 'GET' || method === 'HEAD' || method === 'OPTIONS';

    const execCtx = deps.identityService.resolveExecutionContext(auth.actorUserId, spaceId, {
      requireWrite: !isReadOnly,
    });
    const upstream = await deps.runtimeService.ensureUpstreamForSpace(auth.actorUserId, spaceId, {
      requireWrite: !isReadOnly,
    });

    if (upstream.state === 'sleeping') {
      throw new AppError({
        code: 'RUNTIME_UNAVAILABLE',
        status: 503,
        message: 'Space runtime is sleeping',
        retryable: true,
      });
    }

    const upstreamBase = upstream.upstreamBaseUrl;
    if (!upstreamBase) {
      throw new AppError({
        code: 'RUNTIME_UNAVAILABLE',
        status: 503,
        message: `Space ${spaceId} has no active upstream endpoint`,
        retryable: true,
      });
    }

    const targetUrl = buildUpstreamApiUrl(
      upstreamBase,
      c.req.url,
      c.env?.incoming?.url,
      spaceId,
    );
    const outHeaders = new Headers();
    c.req.raw.headers.forEach((value, key) => {
      if (!STRIPPED_REQUEST_HEADERS.has(key.toLowerCase())) {
        outHeaders.set(key, value);
      }
    });
    outHeaders.set('x-wisle-space-id', spaceId);
    outHeaders.set('x-wisle-actor-user-id', execCtx.actorUserId);
    outHeaders.set('x-wisle-execution-owner-id', execCtx.executionOwnerId);
    outHeaders.set('x-wisle-role', execCtx.role);

    const body =
      method === 'GET' || method === 'HEAD' || method === 'OPTIONS'
        ? undefined
        : new Uint8Array(await readBodyWithLimit(c.req.raw, maxBodyBytes, 'Space proxy body'));

    const targetPath = new URL(targetUrl).pathname;
    const reqJson = method === 'POST' && body ? parseJsonBytes(body) : null;
    const reqParams = extractHarnessRequestParams(reqJson);
    const includeManagedBots = isManagedBotScopeRequested({
      headers: c.req.raw.headers,
      url: c.req.url,
      params: reqParams,
    });

    if (method === 'POST' && body && targetPath.startsWith('/api/session/')) {
      const requestedSessionId = extractSessionIdFromHarnessParams(reqParams);
      if (requestedSessionId && deps.sessionService) {
        const acl = deps.sessionService.getSessionAclState(spaceId, requestedSessionId);
        const blockedByVisibility = acl.visibilityState === 'staging';
        const blockedByManagedAcl = !includeManagedBots && acl.isManagedBot;
        if (blockedByVisibility || blockedByManagedAcl) {
          if (
            reqJson &&
            reqJson.type === 'client-request' &&
            typeof reqJson.rpcId === 'string'
          ) {
            return new Response(
              JSON.stringify({
                type: 'server-response',
                rpcId: reqJson.rpcId,
                result:
                  targetPath === '/api/session/projections'
                    ? { ok: true, value: null }
                    : {
                        ok: false,
                        error: {
                          code: 'session/not-found',
                          message: `session "${requestedSessionId}" not found`,
                          data: {},
                        },
                      },
              }),
              {
                status: 200,
                headers: { 'content-type': 'application/json; charset=utf-8' },
              },
            );
          }
          return new Response(
            JSON.stringify({
              ok: false,
              error: {
                code: 'session/not-found',
                message: `session "${requestedSessionId}" not found`,
              },
            }),
            {
              status: 404,
              headers: { 'content-type': 'application/json; charset=utf-8' },
            },
          );
        }
      }
      if (
        deps.bundleService &&
        requestedSessionId &&
        SESSION_MATERIALIZE_PREFLIGHT_PATHS.has(targetPath)
      ) {
        await ensureDbSessionMaterializedOnUpstream({
          bundleService: deps.bundleService,
          sessionService: deps.sessionService,
          config: deps.config,
          actorUserId: execCtx.actorUserId,
          executionOwnerId: execCtx.executionOwnerId,
          spaceId,
          sessionId: requestedSessionId,
          upstreamBaseUrl: upstreamBase,
          dshHomeDir: upstream.dshHomeDir,
        });
      }
    }

    let upstreamRes: Response;
    try {
      upstreamRes = await fetch(targetUrl, {
        method,
        headers: outHeaders,
        body,
        redirect: 'manual',
      });
    } catch {
      throw new AppError({
        code: 'RUNTIME_UNAVAILABLE',
        status: 503,
        message: `Failed to reach upstream runtime for space ${spaceId}`,
        retryable: true,
      });
    }

    deps.runtimeService.touchRuntime(spaceId);
    const resHeaders = new Headers();
    upstreamRes.headers.forEach((value, key) => {
      if (!STRIPPED_RESPONSE_HEADERS.has(key.toLowerCase())) {
        resHeaders.set(key, value);
      }
    });

    const contentType = (upstreamRes.headers.get('content-type') ?? '').toLowerCase();
    const targetMeta = resolveCloudExecutionTarget(upstream);
    if (
      deps.sessionService &&
      method === 'POST' &&
      upstreamRes.status === 200 &&
      contentType.includes('application/json') &&
      SESSION_PROXY_MERGE_PATHS.has(targetPath)
    ) {
      return maybeMergeSessionProxyResponse({
        sessionService: deps.sessionService,
        identityService: deps.identityService,
        execCtx,
        spaceId,
        targetUrl,
        requestBody: body,
        includeManagedBots,
        upstreamRes,
        resHeaders,
        targetMeta,
      });
    }

    return new Response(upstreamRes.body, {
      status: upstreamRes.status,
      headers: resHeaders,
    });
  };

  const buildTrustedBotUpstreamHeaders = (params: {
    spaceId: string;
    execCtx: ExecutionContext;
    botId?: string | null;
    accept?: string;
    contentType?: string;
  }): Headers => {
    const out = new Headers();
    if (params.contentType) {
      out.set('content-type', params.contentType);
    }
    if (params.accept) {
      out.set('accept', params.accept);
    }
    const placementMeta = deps.botPlacements
      ? deps.botPlacements.getSpaceProxyPlacementMeta(params.spaceId, params.botId)
      : { leaseEpoch: 1, snapshotRevision: 1 };
    const internalToken = deps.config
      ? deriveSandboxInternalToken(deps.config, params.spaceId)
      : undefined;
    if (internalToken) {
      out.set(SANDBOX_INTERNAL_TOKEN_HEADER, internalToken);
    }
    out.set(SANDBOX_SPACE_ID_HEADER, params.spaceId);
    out.set(G1_WHALE_CONTRACT.botProxyRoutes.trustedActorHeader, params.execCtx.actorUserId);
    out.set(G1_WHALE_CONTRACT.botProxyRoutes.trustedOwnerHeader, params.execCtx.executionOwnerId);
    out.set('x-wisle-role', params.execCtx.role);
    out.set(
      G1_WHALE_CONTRACT.botProxyRoutes.placementEpochHeader,
      String(placementMeta.leaseEpoch),
    );
    out.set(
      G1_WHALE_CONTRACT.botProxyRoutes.snapshotRevisionHeader,
      String(placementMeta.snapshotRevision),
    );
    return out;
  };

  router.post('/:spaceId/dsh-bots/rpc', async (c) => {
    const auth = c.get('auth');
    const spaceId = c.req.param('spaceId');
    assertSafeSpaceId(spaceId);
    if (c.env?.incoming?.url) {
      assertNoPathTraversal(c.env.incoming.url);
    }
    assertNoPathTraversal(new URL(c.req.url).pathname);

    const rawBody = new Uint8Array(
      await readBodyWithLimit(c.req.raw, maxBodyBytes, 'Bot RPC proxy body'),
    );
    const parsedBody = parseJsonBytes(rawBody);
    const rpcMethod = typeof parsedBody?.method === 'string' ? parsedBody.method.trim() : '';
    if (!rpcMethod || !ALLOWED_BOT_RPC_METHODS.has(rpcMethod)) {
      throw new AppError({
        code: 'AUTH_FORBIDDEN',
        status: 403,
        message: `Bot RPC method '${rpcMethod || '<empty>'}' is not permitted through Space proxy`,
      });
    }

    const isReadOnlyMethod = READONLY_BOT_RPC_METHODS.has(rpcMethod);
    const execCtx = deps.identityService.resolveExecutionContext(auth.actorUserId, spaceId, {
      requireWrite: !isReadOnlyMethod,
    });
    const upstream = await deps.runtimeService.ensureUpstreamForSpace(auth.actorUserId, spaceId, {
      requireWrite: !isReadOnlyMethod,
    });
    if (upstream.state === 'sleeping' || !upstream.upstreamBaseUrl) {
      throw new AppError({
        code: 'RUNTIME_UNAVAILABLE',
        status: 503,
        retryable: true,
        message: `Space ${spaceId} runtime is unavailable for Bot RPC`,
      });
    }

    const rpcParams =
      parsedBody?.params && typeof parsedBody.params === 'object' && !Array.isArray(parsedBody.params)
        ? (parsedBody.params as Record<string, unknown>)
        : null;
    const targetBotId =
      typeof rpcParams?.botId === 'string' && rpcParams.botId.trim()
        ? rpcParams.botId.trim()
        : typeof parsedBody?.botId === 'string' && parsedBody.botId.trim()
          ? parsedBody.botId.trim()
          : null;

    const upstreamUrl = `${upstream.upstreamBaseUrl.replace(/\/+$/, '')}/dsh-bots/rpc`;
    const outHeaders = buildTrustedBotUpstreamHeaders({
      spaceId,
      execCtx,
      botId: targetBotId,
      contentType: 'application/json; charset=utf-8',
      accept: 'application/json',
    });

    let upstreamRes: Response;
    try {
      upstreamRes = await fetch(upstreamUrl, {
        method: 'POST',
        headers: outHeaders,
        body: rawBody,
        redirect: 'manual',
        signal: c.req.raw.signal,
      });
    } catch {
      throw new AppError({
        code: 'RUNTIME_UNAVAILABLE',
        status: 503,
        retryable: true,
        message: `Failed to reach upstream Bot RPC for space ${spaceId}`,
      });
    }

    deps.runtimeService.touchRuntime(spaceId);
    const resHeaders = new Headers();
    upstreamRes.headers.forEach((value, key) => {
      if (!STRIPPED_RESPONSE_HEADERS.has(key.toLowerCase())) {
        resHeaders.set(key, value);
      }
    });
    resHeaders.set('cache-control', 'no-store');
    return new Response(upstreamRes.body, {
      status: upstreamRes.status,
      headers: resHeaders,
    });
  });

  router.get('/:spaceId/dsh-bots/events', async (c) => {
    const auth = c.get('auth');
    const spaceId = c.req.param('spaceId');
    assertSafeSpaceId(spaceId);
    if (c.env?.incoming?.url) {
      assertNoPathTraversal(c.env.incoming.url);
    }
    const incomingUrl = new URL(c.req.url);
    assertNoPathTraversal(incomingUrl.pathname);

    const execCtx = deps.identityService.resolveExecutionContext(auth.actorUserId, spaceId, {
      requireWrite: false,
    });
    const upstream = await deps.runtimeService.ensureUpstreamForSpace(auth.actorUserId, spaceId, {
      requireWrite: false,
    });
    if (upstream.state === 'sleeping' || !upstream.upstreamBaseUrl) {
      throw new AppError({
        code: 'RUNTIME_UNAVAILABLE',
        status: 503,
        retryable: true,
        message: `Space ${spaceId} runtime is unavailable for Bot events`,
      });
    }

    const botIdQuery = incomingUrl.searchParams.get('botId');
    const upstreamUrl = `${upstream.upstreamBaseUrl.replace(/\/+$/, '')}/dsh-bots/events${incomingUrl.search}`;
    const outHeaders = buildTrustedBotUpstreamHeaders({
      spaceId,
      execCtx,
      botId: botIdQuery,
      accept: 'text/event-stream',
    });

    let upstreamRes: Response;
    try {
      upstreamRes = await fetch(upstreamUrl, {
        method: 'GET',
        headers: outHeaders,
        redirect: 'manual',
        signal: c.req.raw.signal,
      });
    } catch {
      throw new AppError({
        code: 'RUNTIME_UNAVAILABLE',
        status: 503,
        retryable: true,
        message: `Failed to reach upstream Bot SSE for space ${spaceId}`,
      });
    }

    deps.runtimeService.touchRuntime(spaceId);
    const resHeaders = new Headers();
    upstreamRes.headers.forEach((value, key) => {
      if (!STRIPPED_RESPONSE_HEADERS.has(key.toLowerCase())) {
        resHeaders.set(key, value);
      }
    });
    if (!resHeaders.has('content-type')) {
      resHeaders.set('content-type', 'text/event-stream; charset=utf-8');
    }
    resHeaders.set('cache-control', 'no-store');
    resHeaders.set('x-accel-buffering', 'no');
    return new Response(upstreamRes.body, {
      status: upstreamRes.status,
      headers: resHeaders,
    });
  });

  router.all('/:spaceId/api', proxyHandler);
  router.all('/:spaceId/api/*', proxyHandler);

  return router;
}

function rawDataToUtf8(data: WebSocket.RawData): string {
  if (typeof data === 'string') return data;
  if (Buffer.isBuffer(data)) return data.toString('utf8');
  if (Array.isArray(data)) return Buffer.concat(data).toString('utf8');
  return Buffer.from(data).toString('utf8');
}

export class SpaceWsProxyService {
  private readonly activeProxies = new Set<{
    spaceId: string;
    close(code?: number, reason?: string): void;
  }>();
  private readonly socketsBySession = new Map<string, Set<WebSocket>>();
  private readonly unsubRevoke: () => void;
  private readonly unsubEviction: () => void;

  constructor(
    private readonly deps: {
      authService: AuthService;
      identityService: IdentityService;
      runtimeService: SpaceRuntimeService;
      sessionService?: SpaceSessionService;
      bundleService?: BundleService;
      config?: Pick<WisleCloudConfig, 'jwtSecret'>;
    },
  ) {
    this.unsubRevoke = deps.authService.onSessionRevoked((sessionId) => {
      const sockets = this.socketsBySession.get(sessionId);
      if (!sockets) return;
      for (const ws of sockets) {
        try {
          ws.close(4001, 'SESSION_REVOKED');
        } catch {
          // Ignore close errors
        }
      }
      this.socketsBySession.delete(sessionId);
    });
    this.unsubEviction = deps.runtimeService.onRuntimeEvicted((event) => {
      const closeCode =
        event.errorCode === 'PLAN_LIMIT_EXCEEDED' || event.errorCode === 'AUTH_FORBIDDEN'
          ? 4403
          : event.errorCode === 'SUBSCRIPTION_REQUIRED' || event.errorCode === 'QUOTA_EXCEEDED'
            ? 4402
            : 4503;
      const closeReason = event.errorCode || 'RUNTIME_EVICTED';
      for (const proxy of Array.from(this.activeProxies)) {
        if (proxy.spaceId === event.spaceId) {
          proxy.close(closeCode, closeReason);
        }
      }
    });
  }

  private extractJwt(req: IncomingMessage): { token: string | null; rejectedQuery: boolean } {
    const parsed = new URL(req.url || '/', 'http://localhost');
    if (parsed.searchParams.has('token') || parsed.searchParams.has('jwt')) {
      return { token: null, rejectedQuery: true };
    }
    const headerToken = extractBearerToken(
      typeof req.headers.authorization === 'string' ? req.headers.authorization : undefined,
    );
    if (headerToken) {
      return { token: headerToken, rejectedQuery: false };
    }
    const protoHeader = req.headers['sec-websocket-protocol'];
    if (typeof protoHeader === 'string') {
      for (const rawPart of protoHeader.split(',')) {
        const part = rawPart.trim();
        if (part.startsWith('bearer.') && part.length > 'bearer.'.length) {
          return { token: part.slice('bearer.'.length), rejectedQuery: false };
        }
      }
    }
    return { token: null, rejectedQuery: false };
  }

  async handleMuxConnection(clientWs: WebSocket, req: IncomingMessage, spaceId: string): Promise<void> {
    const earlyClientFrames: Array<{ data: WebSocket.RawData; isBinary: boolean }> = [];
    const onEarlyClientMessage = (data: WebSocket.RawData, isBinary: boolean) => {
      if (earlyClientFrames.length < 256) {
        earlyClientFrames.push({ data, isBinary });
      }
    };
    clientWs.on('message', onEarlyClientMessage);

    const extracted = this.extractJwt(req);
    if (extracted.rejectedQuery || !extracted.token) {
      clientWs.off('message', onEarlyClientMessage);
      clientWs.close(4001, extracted.rejectedQuery ? 'JWT_IN_QUERY_FORBIDDEN' : 'UNAUTHORIZED');
      return;
    }

    let verified: { actorUserId: string; sessionId: string; activeSpaceId: string };
    let execCtx: ReturnType<IdentityService['resolveExecutionContext']>;
    let upstreamDescriptor: Awaited<ReturnType<SpaceRuntimeService['ensureUpstreamForSpace']>>;
    let upstreamUrl: string;
    let releaseStream = () => {};

    try {
      assertSafeSpaceId(spaceId);
      if (req.url) {
        assertNoPathTraversal(req.url);
      }
      verified = await this.deps.authService.verifyBearerToken(extracted.token);
      execCtx = this.deps.identityService.resolveExecutionContext(verified.actorUserId, spaceId, {
        requireWrite: true,
      });
      upstreamDescriptor = await this.deps.runtimeService.ensureUpstreamForSpace(
        verified.actorUserId,
        spaceId,
        { requireWrite: true },
      );
      if (!upstreamDescriptor.upstreamBaseUrl) {
        throw new AppError({
          code: 'RUNTIME_UNAVAILABLE',
          status: 503,
          message: `Space ${spaceId} upstream endpoint unavailable`,
        });
      }
      upstreamUrl = `${toWsBaseUrl(upstreamDescriptor.upstreamBaseUrl)}/api/remote.mux`;
      releaseStream = this.deps.runtimeService.acquireUpstreamStream(spaceId);
    } catch (err) {
      const code =
        err instanceof AppError
          ? err.code === 'RBAC_SPACE_ACCESS_DENIED'
            ? 4003
            : err.code === 'PLAN_LIMIT_EXCEEDED' || err.code === 'AUTH_FORBIDDEN'
              ? 4403
              : err.code === 'SUBSCRIPTION_REQUIRED' || err.code === 'QUOTA_EXCEEDED'
                ? 4402
                : err.code === 'RUNTIME_UNAVAILABLE'
                  ? 4503
                  : 4001
          : 4001;
      const reason = err instanceof AppError ? err.code : 'UNAUTHORIZED';
      clientWs.off('message', onEarlyClientMessage);
      if (clientWs.readyState === WebSocket.OPEN || clientWs.readyState === WebSocket.CONNECTING) {
        clientWs.close(code, reason);
      }
      return;
    }

    if (clientWs.readyState !== WebSocket.OPEN) {
      clientWs.off('message', onEarlyClientMessage);
      releaseStream();
      return;
    }

    let sessionSet = this.socketsBySession.get(verified.sessionId);
    if (!sessionSet) {
      sessionSet = new Set();
      this.socketsBySession.set(verified.sessionId, sessionSet);
    }
    sessionSet.add(clientWs);

    const upstreamWs = new WebSocket(upstreamUrl, {
      headers: {
        'x-wisle-space-id': spaceId,
        'x-wisle-actor-user-id': execCtx.actorUserId,
        'x-wisle-execution-owner-id': execCtx.executionOwnerId,
        'x-wisle-role': execCtx.role,
      },
    });

    const pendingClientFrames: Array<{ data: WebSocket.RawData; isBinary: boolean }> = [];
    const openStreams = new Map<string, { endpoint: string; allowManaged: boolean }>();
    const workspaceMeta = buildCloudWorkspaceMeta(spaceId, execCtx, this.deps.identityService);
    const targetMeta = resolveCloudExecutionTarget(upstreamDescriptor);
    const defaultWsId = `${DEFAULT_CLOUD_WORKSPACE_ID_PREFIX}${spaceId}`;
    let lastUpstreamWorkspaces: Record<string, unknown>[] = [];
    let controlPushSeq = 1;
    let closed = false;

    const getOpenStreams = (endpoint: string): Array<{ streamId: string; allowManaged: boolean }> => {
      const result: Array<{ streamId: string; allowManaged: boolean }> = [];
      for (const [streamId, sub] of openStreams.entries()) {
        if (sub.endpoint === endpoint) {
          result.push({ streamId, allowManaged: sub.allowManaged });
        }
      }
      return result;
    };

    const sendClientJson = (payload: unknown) => {
      if (!closed && clientWs.readyState === WebSocket.OPEN) {
        clientWs.send(JSON.stringify(payload), { binary: false });
      }
    };

    const unsubMux = this.deps.sessionService
      ? this.deps.sessionService.subscribeMux(spaceId, (muxFrame) => {
          if (closed || clientWs.readyState !== WebSocket.OPEN || !this.deps.sessionService) return;
          const payload = muxFrame.envelope?.payload;
          if (!payload || payload.type !== 'host/session-added') return;

          const summary = toHarnessSummaryFromMuxPayload(payload, targetMeta);
          if (!summary.sessionId) return;
          if (this.deps.sessionService.isSessionHidden(spaceId, summary.sessionId)) return;
          const managedBotIds = this.deps.sessionService.getManagedBotSessionIds(spaceId);
          const isManagedAdded = isUpstreamRecordManagedBot(payload, managedBotIds);

          for (const { streamId, allowManaged } of getOpenStreams('$events')) {
            if (isManagedAdded && !allowManaged) continue;
            sendClientJson({
              type: 'item',
              streamId,
              value: {
                type: 'emit',
                event: 'api-session/added',
                args: [summary],
              },
            });
          }

          const wsStreams = getOpenStreams('workspace/follow');
          if (wsStreams.length > 0) {
            const hiddenIds = this.deps.sessionService.getHiddenSessionIds(spaceId);
            for (const { streamId, allowManaged } of wsStreams) {
              const dbSessions = this.deps.sessionService.listSessions(execCtx.actorUserId, spaceId, {
                includeManagedBots: allowManaged,
              });
              const blockedIds = allowManaged
                ? hiddenIds
                : new Set<string>([...hiddenIds, ...managedBotIds]);
              const merged = mergeCloudWorkspaceState({
                meta: workspaceMeta,
                rawItems: lastUpstreamWorkspaces,
                dbSessions,
                hiddenSessionIds: blockedIds,
              });
              if (!allowManaged) {
                lastUpstreamWorkspaces = merged.items;
              }
              sendClientJson({
                type: 'item',
                streamId,
                value: {
                  type: 'upsert',
                  workspace: merged.defaultWorkspace,
                },
              });
            }
          }

          const ctrlStreams = getOpenStreams('session/control');
          if (ctrlStreams.length > 0) {
            controlPushSeq += 1;
            for (const { streamId, allowManaged } of ctrlStreams) {
              if (isManagedAdded && !allowManaged) continue;
              sendClientJson({
                type: 'item',
                streamId,
                value: {
                  type: 'projection',
                  sessionId: summary.sessionId,
                  seq: controlPushSeq,
                  changes: [
                    { key: 'title', val: summary.projections.values.title },
                    { key: 'sessionListMetadata', val: summary.projections.values.sessionListMetadata },
                  ],
                },
              });
            }
          }
        })
      : () => {};

    const handleRecord = {
      spaceId,
      close(code = 1001, reason = 'SERVER_SHUTDOWN') {
        cleanup(code, reason);
      },
    };
    this.activeProxies.add(handleRecord);

    const cleanup = (closeCode?: number, closeReason?: string) => {
      if (closed) return;
      closed = true;
      unsubMux();
      openStreams.clear();
      this.activeProxies.delete(handleRecord);
      sessionSet?.delete(clientWs);
      if (sessionSet && sessionSet.size === 0) {
        this.socketsBySession.delete(verified.sessionId);
      }
      releaseStream();

      if (clientWs.readyState === WebSocket.OPEN || clientWs.readyState === WebSocket.CONNECTING) {
        try {
          clientWs.close(closeCode && closeCode >= 1000 ? closeCode : 1000, closeReason);
        } catch {
          // Ignore close error
        }
      }
      if (upstreamWs.readyState === WebSocket.OPEN || upstreamWs.readyState === WebSocket.CONNECTING) {
        try {
          upstreamWs.close(1000, 'PROXY_CLOSED');
        } catch {
          // Ignore close error
        }
      }
    };

    upstreamWs.on('open', () => {
      while (pendingClientFrames.length > 0 && upstreamWs.readyState === WebSocket.OPEN) {
        const next = pendingClientFrames.shift()!;
        upstreamWs.send(next.data, { binary: next.isBinary });
      }
    });

    upstreamWs.on('message', (data, isBinary) => {
      this.deps.runtimeService.touchRuntime(spaceId);
      if (clientWs.readyState !== WebSocket.OPEN) return;

      if (isBinary || !this.deps.sessionService) {
        clientWs.send(data, { binary: isBinary });
        return;
      }

      try {
        const parsed = JSON.parse(rawDataToUtf8(data)) as unknown;
        if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
          const root = parsed as Record<string, unknown>;
          if (
            root.type === 'item' &&
            typeof root.streamId === 'string' &&
            root.value &&
            typeof root.value === 'object' &&
            !Array.isArray(root.value)
          ) {
            const streamMeta = openStreams.get(root.streamId);
            const endpoint = streamMeta?.endpoint;
            const allowManaged = Boolean(streamMeta?.allowManaged);
            const val = root.value as Record<string, unknown>;
            const hiddenIds = this.deps.sessionService.getHiddenSessionIds(spaceId);
            const managedBotIds = this.deps.sessionService.getManagedBotSessionIds(spaceId);
            const blockedIds = allowManaged
              ? hiddenIds
              : new Set<string>([...hiddenIds, ...managedBotIds]);
            if (
              endpoint === '$events' &&
              val.type === 'emit' &&
              val.event === 'api-session/added' &&
              Array.isArray(val.args) &&
              val.args[0] &&
              typeof val.args[0] === 'object' &&
              !Array.isArray(val.args[0])
            ) {
              const firstArg = val.args[0] as Record<string, unknown>;
              if (
                (typeof firstArg.sessionId === 'string' && blockedIds.has(firstArg.sessionId)) ||
                (!allowManaged && isUpstreamRecordManagedBot(firstArg, managedBotIds))
              ) {
                return;
              }
              val.args[0] = attachTargetMeta(firstArg, targetMeta);
              sendClientJson(root);
              return;
            } else if (endpoint === 'workspace/follow') {
              const dbSessions = this.deps.sessionService.listSessions(execCtx.actorUserId, spaceId, {
                includeManagedBots: allowManaged,
              });
              if (
                (val.type === 'baseline' || val.type === 'replace') &&
                val.value &&
                typeof val.value === 'object' &&
                !Array.isArray(val.value)
              ) {
                const baselineVal = val.value as Record<string, unknown>;
                const merged = mergeCloudWorkspaceState({
                  meta: workspaceMeta,
                  rawItems: Array.isArray(baselineVal.items) ? baselineVal.items : [],
                  rawArchivedIds: Array.isArray(baselineVal.archivedSessionIds)
                    ? baselineVal.archivedSessionIds
                    : [],
                  dbSessions,
                  hiddenSessionIds: blockedIds,
                });
                lastUpstreamWorkspaces = merged.items;
                baselineVal.items = merged.items;
                baselineVal.archivedSessionIds = merged.archivedSessionIds;
                sendClientJson(root);
                return;
              }
              if (
                val.type === 'upsert' &&
                val.workspace &&
                typeof val.workspace === 'object' &&
                !Array.isArray(val.workspace)
              ) {
                const incomingWs = val.workspace as Record<string, unknown>;
                if (Array.isArray(incomingWs.sessionIds)) {
                  incomingWs.sessionIds = incomingWs.sessionIds.filter(
                    (sid) => typeof sid === 'string' && !blockedIds.has(sid),
                  );
                }
                const incomingId =
                  typeof incomingWs.workspaceId === 'string' ? incomingWs.workspaceId : '';
                if (incomingId) {
                  const nextList = lastUpstreamWorkspaces.filter(
                    (w) => w.workspaceId !== incomingId,
                  );
                  nextList.push(incomingWs);
                  lastUpstreamWorkspaces = nextList;
                }
                if (incomingId === defaultWsId) {
                  const merged = mergeCloudWorkspaceState({
                    meta: workspaceMeta,
                    rawItems: lastUpstreamWorkspaces,
                    dbSessions,
                    hiddenSessionIds: blockedIds,
                  });
                  lastUpstreamWorkspaces = merged.items;
                  val.workspace = merged.defaultWorkspace;
                }
                sendClientJson(root);
                return;
              }
            } else if (endpoint === 'session/control') {
              if (
                val.type === 'baseline' &&
                val.value &&
                typeof val.value === 'object' &&
                !Array.isArray(val.value)
              ) {
                const ctrlVal = val.value as Record<string, unknown>;
                const projections =
                  ctrlVal.projections &&
                  typeof ctrlVal.projections === 'object' &&
                  !Array.isArray(ctrlVal.projections)
                    ? (ctrlVal.projections as Record<string, unknown>)
                    : ((ctrlVal.projections = {}) as Record<string, unknown>);
                for (const [sid, entry] of Object.entries(projections)) {
                  const entryRec =
                    entry && typeof entry === 'object' && !Array.isArray(entry)
                      ? (entry as Record<string, unknown>)
                      : null;
                  if (
                    blockedIds.has(sid) ||
                    (!allowManaged &&
                      entryRec &&
                      isUpstreamRecordManagedBot(
                        { sessionId: sid, projections: entryRec },
                        managedBotIds,
                      ))
                  ) {
                    delete projections[sid];
                  }
                }
                const dbSessions = this.deps.sessionService.listSessions(execCtx.actorUserId, spaceId, {
                  includeManagedBots: allowManaged,
                });
                for (const dbView of dbSessions) {
                  if (
                    !blockedIds.has(dbView.sessionId) &&
                    !Object.prototype.hasOwnProperty.call(projections, dbView.sessionId)
                  ) {
                    projections[dbView.sessionId] = toControlProjectionEntry(dbView);
                  }
                }
                sendClientJson(root);
                return;
              }
              if (val.type === 'projection' && typeof val.sessionId === 'string') {
                const changesRec =
                  val.changes && typeof val.changes === 'object' && !Array.isArray(val.changes)
                    ? (val.changes as Record<string, unknown>)
                    : null;
                if (
                  blockedIds.has(val.sessionId) ||
                  (!allowManaged &&
                    isUpstreamRecordManagedBot(
                      {
                        sessionId: val.sessionId,
                        ...(changesRec
                          ? {
                              owner: changesRec.owner,
                              ownerTag: changesRec.ownerTag,
                              botId: changesRec.botId,
                              presentation: changesRec.presentation,
                              projections: changesRec,
                            }
                          : {}),
                      },
                      managedBotIds,
                    ))
                ) {
                  return;
                }
              }
            } else if (endpoint === 'sessionStatus/follow') {
              if (typeof val.sessionId === 'string' && blockedIds.has(val.sessionId)) {
                return;
              }
              if (
                val.value &&
                typeof val.value === 'object' &&
                !Array.isArray(val.value)
              ) {
                const statusVal = val.value as Record<string, unknown>;
                if (
                  statusVal.statuses &&
                  typeof statusVal.statuses === 'object' &&
                  !Array.isArray(statusVal.statuses)
                ) {
                  const statuses = statusVal.statuses as Record<string, unknown>;
                  for (const bid of blockedIds) {
                    delete statuses[bid];
                  }
                  sendClientJson(root);
                  return;
                }
              }
            }
          }
        }
      } catch {
        // Fall through to transparent forwarding on non-JSON or malformed payloads
      }

      clientWs.send(data, { binary: isBinary });
    });

    upstreamWs.on('close', (code, reason) => {
      const safeCode = code === 1005 || code === 1006 ? 1000 : code;
      cleanup(safeCode, reason.toString('utf8'));
    });

    upstreamWs.on('error', () => {
      cleanup(4503, 'UPSTREAM_ERROR');
    });

    const forwardToUpstream = (data: WebSocket.RawData, isBinary: boolean) => {
      if (closed) return;
      if (upstreamWs.readyState === WebSocket.OPEN) {
        upstreamWs.send(data, { binary: isBinary });
      } else if (upstreamWs.readyState === WebSocket.CONNECTING) {
        pendingClientFrames.push({ data, isBinary });
      }
    };

    const handleClientMessage = (data: WebSocket.RawData, isBinary: boolean) => {
      if (closed) return;
      if (!this.deps.authService.isSessionActive(verified.sessionId)) {
        cleanup(4001, 'SESSION_REVOKED');
        return;
      }
      let followSessionToMaterialize: { streamId: string; sessionId: string } | null = null;
      if (!isBinary) {
        try {
          const parsed = JSON.parse(rawDataToUtf8(data)) as unknown;
          if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
            const msg = parsed as Record<string, unknown>;
            if (typeof msg.streamId === 'string' && msg.streamId) {
              if (msg.type === 'open' && typeof msg.endpoint === 'string') {
                const payloadObj =
                  msg.payload && typeof msg.payload === 'object' && !Array.isArray(msg.payload)
                    ? (msg.payload as Record<string, unknown>)
                    : null;
                const allowManaged = isManagedBotScopeRequested({ params: payloadObj });
                const followSessionId = extractSessionIdFromHarnessParams(payloadObj);
                if (followSessionId && this.deps.sessionService) {
                  const acl = this.deps.sessionService.getSessionAclState(spaceId, followSessionId);
                  if (acl.visibilityState === 'staging' || (!allowManaged && acl.isManagedBot)) {
                    sendClientJson({
                      type: 'error',
                      streamId: msg.streamId,
                      error: {
                        code: 'session/not-found',
                        message: `session "${followSessionId}" not found`,
                        data: {},
                      },
                    });
                    return;
                  }
                }
                openStreams.set(msg.streamId, { endpoint: msg.endpoint, allowManaged });
                if (msg.endpoint === 'session/follow' && this.deps.bundleService) {
                  if (followSessionId && this.deps.bundleService.hasDbSession(spaceId, followSessionId)) {
                    followSessionToMaterialize = {
                      streamId: msg.streamId,
                      sessionId: followSessionId,
                    };
                  }
                }
              } else if (msg.type === 'cancel' || msg.type === 'end') {
                openStreams.delete(msg.streamId);
              }
            }
          }
        } catch {
          // Ignore non-JSON frames when tracking open streams
        }
      }
      this.deps.runtimeService.touchRuntime(spaceId);
      if (followSessionToMaterialize && upstreamDescriptor.upstreamBaseUrl) {
        const { streamId, sessionId } = followSessionToMaterialize;
        void ensureDbSessionMaterializedOnUpstream({
          bundleService: this.deps.bundleService,
          sessionService: this.deps.sessionService,
          config: this.deps.config,
          actorUserId: execCtx.actorUserId,
          executionOwnerId: execCtx.executionOwnerId,
          spaceId,
          sessionId,
          upstreamBaseUrl: upstreamDescriptor.upstreamBaseUrl,
          dshHomeDir: upstreamDescriptor.dshHomeDir,
        }).then(
          () => {
            if (!closed && openStreams.has(streamId)) {
              forwardToUpstream(data, isBinary);
            }
          },
          (err) => {
            if (closed || !openStreams.has(streamId)) return;
            openStreams.delete(streamId);
            sendClientJson({
              type: 'error',
              streamId,
              error: {
                code: 'session/materialize-failed',
                message:
                  err instanceof Error
                    ? err.message
                    : `Failed to materialize session "${sessionId}" in cloud runtime`,
                data: { sessionId },
              },
            });
          },
        );
        return;
      }
      forwardToUpstream(data, isBinary);
    };

    clientWs.off('message', onEarlyClientMessage);
    clientWs.on('message', handleClientMessage);
    for (const frame of earlyClientFrames) {
      handleClientMessage(frame.data, frame.isBinary);
    }
    earlyClientFrames.length = 0;

    clientWs.on('close', () => cleanup());
    clientWs.on('error', () => cleanup());
  }

  closeAll(): void {
    this.unsubRevoke();
    this.unsubEviction();
    for (const proxy of Array.from(this.activeProxies)) {
      proxy.close(1001, 'SERVER_SHUTDOWN');
    }
    this.activeProxies.clear();
    this.socketsBySession.clear();
  }
}
