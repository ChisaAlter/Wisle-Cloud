import type { IncomingMessage } from 'node:http';
import { Hono, type Context, type MiddlewareHandler } from 'hono';
import WebSocket from 'ws';
import type { WisleCloudConfig } from '../../config.js';
import { AppError } from '../../shared/errors.js';
import { readBodyWithLimit, type AppEnv } from '../../shared/http.js';
import {
  classifyPeerBotMethod,
  DSH_BOTS_MUTATE_METHODS,
  DSH_BOTS_READ_METHODS,
  findPeerIdInParams,
  LIVE_PEER_DELETE_SOURCE_ONLY_CODE,
  parsePeerId,
  type ParsedPeerId,
} from '../../shared/peer-id.js';
import {
  assertNoTokenInQuery,
  extractBearerToken,
  hasForbiddenTokenInQuery,
} from '../auth/middleware.js';
import {
  isDataPlaneJwt,
  type DataPlaneTokenService,
} from '../auth/data-plane-token.js';
import { PASSWORD_PROVENANCE, type AuthService } from '../auth/service.js';
import type { BotPlacementService } from '../bots/placement-service.js';
import type { ExecutionContext, IdentityService } from '../identity/service.js';
import {
  LIVE_SHARE_QUOTAS,
  type LiveShareGateway,
  type PeerBotSummary,
  type PeerSessionSummary,
  type PeerStreamHandle,
  type PeerWorkspaceSummary,
} from '../live-share/types.js';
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
import type {
  SpaceSessionService,
  SpaceSessionView,
  SpaceWorkspaceCacheView,
} from './session-service.js';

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
  'x-wisle-data-plane-token',
  'x-wisle-tenant-id',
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
  ...DSH_BOTS_READ_METHODS,
  ...DSH_BOTS_MUTATE_METHODS,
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
  ...DSH_BOTS_READ_METHODS,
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
const SYNTHETIC_CLOUD_WORKSPACE_ID_PREFIX = 'ws_space_';
const SESSION_PROXY_MERGE_PATHS = new Set([
  '/api/session/list',
  '/api/session/create',
  '/api/session/projections',
  '/api/session/search',
  '/api/workspace/list',
  '/api/workspace/create',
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
  const presentation =
    view.presentation && view.presentation.owner
      ? view.presentation
      : view.ownerTag
        ? { owner: view.ownerTag, title }
        : undefined;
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
    ...(view.workspaceId && !view.workspaceId.startsWith(SYNTHETIC_CLOUD_WORKSPACE_ID_PREFIX)
      ? { workspaceId: view.workspaceId }
      : {}),
    ...(view.ownerTag ? { ownerTag: view.ownerTag } : {}),
    ...(view.botId ? { botId: view.botId } : {}),
    placementEpoch,
    ...(rootDigest ? { rootDigest } : {}),
    ...(presentation ? { presentation } : {}),
    projections: {
      kind: 'sequenced' as const,
      asOfSeq: 0,
      values: {
        title,
        sessionListMetadata: { blank },
        ...(presentation ? { presentation } : {}),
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

function isSyntheticCloudWorkspace(rec: Record<string, unknown>, spaceId?: string): boolean {
  const wsId = typeof rec.workspaceId === 'string' ? rec.workspaceId.trim() : '';
  if (wsId.startsWith(SYNTHETIC_CLOUD_WORKSPACE_ID_PREFIX)) return true;
  if (spaceId && typeof rec.path === 'string' && rec.path.trim() === `/wisle/spaces/${spaceId}`) {
    return true;
  }
  return false;
}

function cachedWorkspaceToView(cw: SpaceWorkspaceCacheView): Record<string, unknown> {
  return {
    workspaceId: cw.workspaceId,
    title: cw.title,
    path: cw.path,
    ...(cw.gitRemoteKey ? { gitRemoteKey: cw.gitRemoteKey } : {}),
    shareSource: 'cloud-sandbox',
    sessionIds: [],
    createdAt: new Date(cw.createdAtMs).toISOString(),
    updatedAt: new Date(cw.updatedAtMs).toISOString(),
  };
}

function mergeCloudWorkspaceState(params: {
  meta: CloudWorkspaceMeta;
  rawItems: unknown[];
  cachedWorkspaces?: SpaceWorkspaceCacheView[];
  rawArchivedIds?: unknown[];
  dbSessions: SpaceSessionView[];
  hiddenSessionIds?: ReadonlySet<string>;
}): {
  items: Record<string, unknown>[];
  archivedSessionIds: string[];
} {
  const {
    meta,
    rawItems,
    cachedWorkspaces = [],
    rawArchivedIds = [],
    dbSessions,
    hiddenSessionIds,
  } = params;

  const realWorkspaces: Record<string, unknown>[] = [];
  const workspacesById = new Map<string, Record<string, unknown>>();

  for (const item of rawItems) {
    if (!item || typeof item !== 'object' || Array.isArray(item)) continue;
    const rec = { ...(item as Record<string, unknown>) };
    const wsId = typeof rec.workspaceId === 'string' ? rec.workspaceId.trim() : '';
    if (!wsId || isSyntheticCloudWorkspace(rec, meta.spaceId)) continue;
    if (workspacesById.has(wsId)) continue;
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
        }
      }
      rec.sessionIds = cleanIds;
    } else {
      rec.sessionIds = [];
    }
    if (typeof rec.shareSource !== 'string' || !rec.shareSource) {
      rec.shareSource = 'cloud-sandbox';
    }
    realWorkspaces.push(rec);
    workspacesById.set(wsId, rec);
  }

  for (const cw of cachedWorkspaces) {
    if (!cw.workspaceId || cw.workspaceId.startsWith(SYNTHETIC_CLOUD_WORKSPACE_ID_PREFIX)) continue;
    if (workspacesById.has(cw.workspaceId)) continue;
    const rec = cachedWorkspaceToView(cw);
    realWorkspaces.push(rec);
    workspacesById.set(cw.workspaceId, rec);
  }

  const sortedDb = [...dbSessions].sort((a, b) => b.updatedAtMs - a.updatedAtMs);
  for (const dbView of sortedDb) {
    if (hiddenSessionIds?.has(dbView.sessionId)) continue;
    if (!dbView.workspaceId || dbView.workspaceId.startsWith(SYNTHETIC_CLOUD_WORKSPACE_ID_PREFIX)) {
      continue;
    }
    const targetWs = workspacesById.get(dbView.workspaceId);
    if (!targetWs) continue;
    const existingIds = targetWs.sessionIds as string[];
    if (!existingIds.includes(dbView.sessionId)) {
      existingIds.push(dbView.sessionId);
    }
  }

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
    if (
      dbView.archived &&
      !hiddenSessionIds?.has(dbView.sessionId) &&
      !seenArchived.has(dbView.sessionId)
    ) {
      seenArchived.add(dbView.sessionId);
      archivedSessionIds.push(dbView.sessionId);
    }
  }

  return {
    items: realWorkspaces,
    archivedSessionIds,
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
      if (dbView.ownerTag && dbView.presentation?.owner && !existing.presentation) {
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
    sessionService.upsertSpaceWorkspaces(spaceId, merged.items);
    targetObj.items = merged.items;
  } else if (targetPath === '/api/workspace/create' && targetObj) {
    const createdWs =
      targetObj.workspace && typeof targetObj.workspace === 'object' && !Array.isArray(targetObj.workspace)
        ? (targetObj.workspace as Record<string, unknown>)
        : typeof targetObj.workspaceId === 'string'
          ? targetObj
          : null;
    if (createdWs && !isSyntheticCloudWorkspace(createdWs, spaceId)) {
      sessionService.upsertSpaceWorkspaces(spaceId, [createdWs]);
    }
  }

  resHeaders.set('content-type', 'application/json; charset=utf-8');
  return new Response(JSON.stringify(root), {
    status: upstreamRes.status,
    headers: resHeaders,
  });
}

function resolveAccountHubSpaceId(
  userId: string,
  overrideFn: ((userId: string) => string | null) | undefined,
  identityService: IdentityService,
): string | null {
  if (overrideFn) {
    return overrideFn(userId);
  }
  const maybeDirect = (
    identityService as IdentityService & {
      resolveVerifiedAccountHubSpaceId?: (uid: string) => string | null;
    }
  ).resolveVerifiedAccountHubSpaceId;
  if (typeof maybeDirect === 'function') {
    return maybeDirect.call(identityService, userId);
  }
  const spaces = identityService.listUserSpaces(userId);
  const personal = spaces.find(
    (s) => s.kind === 'personal' && s.ownerUserId === userId && s.role === 'owner',
  );
  return personal?.id ?? null;
}

function assertSpaceIdHeaderMatch(headers: Headers, spaceId: string): void {
  const raw = headers.get('x-wisle-space-id');
  if (typeof raw === 'string' && raw.trim().length > 0 && raw.trim() !== spaceId) {
    throw new AppError({
      code: 'SPACE_MISMATCH',
      status: 403,
      message: `X-Wisle-Space-Id header '${raw.trim()}' does not match route space '${spaceId}'`,
    });
  }
}

function hasActiveLivePeers(
  liveShare: LiveShareGateway | undefined,
  ownerUserId: string,
  spaceId: string,
): boolean {
  if (!liveShare) return false;
  if (liveShare.listAggregatedWorkspaces(ownerUserId, spaceId).length > 0) return true;
  if (liveShare.listAggregatedSessions(ownerUserId, spaceId).sessions.length > 0) return true;
  if (liveShare.listAggregatedBots(ownerUserId, spaceId).length > 0) return true;
  return false;
}

function stripClientActorIdentity(
  params: Record<string, unknown> | null,
): Record<string, unknown> {
  if (!params) return {};
  const copy: Record<string, unknown> = { ...params };
  delete copy.actorUserId;
  delete copy.executionOwnerId;
  return copy;
}

function findPeerTargetInHttpRequest(
  reqUrl: string,
  reqJson: Record<string, unknown> | null,
  reqParams: Record<string, unknown> | null,
): { key: string; entityId: string; parsed: ParsedPeerId } | null {
  const fromParams = findPeerIdInParams(reqParams, { mode: 'all' });
  if (fromParams) return fromParams;
  const fromJson = findPeerIdInParams(reqJson, { mode: 'all' });
  if (fromJson) return fromJson;

  try {
    const parsedUrl = new URL(reqUrl);
    for (const seg of parsedUrl.pathname.split('/')) {
      if (!seg) continue;
      let decoded = seg;
      try {
        decoded = decodeURIComponent(seg);
      } catch {
        // ignore malformed segment
      }
      const parsed = parsePeerId(decoded);
      if (parsed) {
        return { key: 'path', entityId: decoded, parsed };
      }
    }
    for (const [k, v] of parsedUrl.searchParams.entries()) {
      const parsed = parsePeerId(v);
      if (parsed) {
        return { key: `query.${k}`, entityId: v, parsed };
      }
    }
  } catch {
    // ignore malformed URL
  }

  return null;
}

function isDestructivePeerDeleteRequest(
  httpMethod: string,
  targetPath: string,
  reqJson: Record<string, unknown> | null,
): boolean {
  if (httpMethod === 'DELETE') return true;
  if (
    targetPath === '/api/session/delete' ||
    targetPath === '/api/workspace/delete' ||
    targetPath === '/api/session.delete' ||
    targetPath === '/api/workspace.delete'
  ) {
    return true;
  }
  const rpcMethod = typeof reqJson?.method === 'string' ? reqJson.method.trim() : '';
  return (
    rpcMethod === 'session/delete' ||
    rpcMethod === 'session.delete' ||
    rpcMethod === 'workspace/delete' ||
    rpcMethod === 'workspace.delete'
  );
}

function isSandboxPausedError(err: unknown): boolean {
  return err instanceof AppError && err.code === 'CLOUD_SANDBOX_DISABLED';
}

function isBotAggregationUpstreamFallbackError(err: unknown): boolean {
  return (
    isSandboxPausedError(err) ||
    (err instanceof AppError &&
      (err.status === 402 ||
        err.code === 'QUOTA_EXCEEDED' ||
        err.code === 'SUBSCRIPTION_REQUIRED'))
  );
}

function mapHarnessPathToPeerRpcMethod(
  targetPath: string,
  reqJson: Record<string, unknown> | null,
): string {
  const normalized = targetPath.startsWith('/api/') ? targetPath.slice('/api/'.length) : targetPath;
  switch (normalized) {
    case 'session/page':
    case 'session.page':
      return 'host.session.page';
    case 'session/projections':
    case 'session.projections':
      return 'host.session.projections';
    case 'session/modelCatalog':
    case 'session/catalog':
    case 'session.models':
      return 'host.session.catalog';
    case 'session/create':
    case 'session.create':
      return 'host.session.create';
    case 'session/ensureBlank':
    case 'session.ensureBlank':
      return 'host.session.ensureBlank';
    case 'session/rename':
    case 'session.rename':
      return 'host.session.rename';
    case 'session/selectModel':
    case 'session.selectModel':
      return 'host.session.selectModel';
    case 'session/prompt':
    case 'session.prompt':
      return 'host.session.prompt';
    case 'session/cancel':
    case 'session.cancel':
      return 'host.session.cancel';
    case 'workspace/pinSession':
    case 'workspace.pinSession':
      return 'host.workspace.pinSession';
    case 'workspace/unpinSession':
    case 'workspace.unpinSession':
      return 'host.workspace.unpinSession';
    case 'workspace/archiveSession':
    case 'workspace.archiveSession':
      return 'host.workspace.archiveSession';
    case 'workspace/unarchiveSession':
    case 'workspace.unarchiveSession':
      return 'host.workspace.unarchiveSession';
    case 'sessionStatus/mark':
    case 'sessionStatus.mark':
      return 'host.sessionStatus.mark';
    case 'workspaceFiles/list':
    case 'workspaceFiles.list':
      return 'host.workspaceFiles.list';
    case 'workspaceFiles/stat':
    case 'workspaceFiles.stat':
      return 'host.workspaceFiles.stat';
    case 'workspaceFiles/read':
    case 'workspaceFiles.read':
      return 'host.workspaceFiles.read';
    case 'workspaceFiles/readImage':
    case 'workspaceFiles.readImage':
      return 'host.workspaceFiles.readImage';
    case 'workspaceFiles/changes':
    case 'workspaceFiles.changes':
      return 'host.workspaceFiles.changes';
    case '$events/result':
      return 'host.events.result';
    default: {
      const rpcMethod = typeof reqJson?.method === 'string' ? reqJson.method.trim() : '';
      const base = normalized || rpcMethod;
      if (base.startsWith('host.')) return base;
      return `host.${base.replace(/\//g, '.')}`;
    }
  }
}

function peerRpcErrorHttpStatus(code: string): number {
  switch (code) {
    case 'peer/offline':
    case 'PEER_OFFLINE':
    case 'DEVICE_OFFLINE':
    case 'RUNTIME_UNAVAILABLE':
      return 503;
    case 'LIVE_PEER_DELETE_SOURCE_ONLY':
    case 'DSH_BOTS_METHOD_FORBIDDEN':
    case 'DEVICE_TRUST_DENIED':
    case 'CLOUD_SHARE_DISABLED':
    case 'CLOUD_SHARE_SPACE_MISMATCH':
    case 'CLOUD_SHARE_ACTOR_MISMATCH':
    case 'EXCLUDED_LOCAL_ONLY':
    case 'SENSITIVE_PATH_BLOCKED':
    case 'RBAC_SPACE_ACCESS_DENIED':
    case 'AUTH_FORBIDDEN':
    case 'FORBIDDEN':
      return 403;
    case 'VALIDATION_ERROR':
      return 400;
    case 'FILE_TOO_LARGE':
      return 413;
    case 'UNSUPPORTED_MEDIA_TYPE':
      return 415;
    case 'TUNNEL_BACKPRESSURE':
    case 'BACKPRESSURE_OVERFLOW':
    case 'STREAM_LIMIT_EXCEEDED':
    case 'RATE_LIMITED':
      return 429;
    default:
      return 502;
  }
}

function extractApiSubPath(reqUrl: string, spaceId: string): string {
  const incoming = new URL(reqUrl);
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
  return apiSubPath;
}

function mergePeerWorkspacesIntoCloud(
  cloudItems: Record<string, unknown>[],
  peerWorkspaces: PeerWorkspaceSummary[],
): Record<string, unknown>[] {
  if (peerWorkspaces.length === 0) return cloudItems;
  const seen = new Set<string>();
  for (const item of cloudItems) {
    if (typeof item.workspaceId === 'string' && item.workspaceId) {
      seen.add(item.workspaceId);
    }
  }
  const merged: Record<string, unknown>[] = [...cloudItems];
  for (const ws of peerWorkspaces) {
    if (!ws.workspaceId || seen.has(ws.workspaceId)) continue;
    seen.add(ws.workspaceId);
    merged.push({
      ...ws,
      shareSource: 'live-peer',
    });
  }
  return merged;
}

function normalizePeerSessionForHarness(peer: PeerSessionSummary): Record<string, unknown> {
  const updatedAt =
    typeof peer.updatedAtMs === 'number'
      ? peer.updatedAtMs
      : typeof (peer as Record<string, unknown>).updatedAt === 'number'
        ? ((peer as Record<string, unknown>).updatedAt as number)
        : Date.now();
  return {
    ...peer,
    sessionId: peer.sessionId,
    updatedAt,
    updatedAtMs: updatedAt,
    agentAvailable: true,
    formatStatus: 'current',
    shareSource: 'live-peer',
  };
}

function mergePeerSessionsIntoCloud(
  cloudItems: unknown[],
  peerSessions: PeerSessionSummary[],
): unknown[] {
  if (peerSessions.length === 0) return cloudItems;
  const seen = new Set<string>();
  for (const item of cloudItems) {
    if (item && typeof item === 'object' && !Array.isArray(item)) {
      const sid = (item as Record<string, unknown>).sessionId;
      if (typeof sid === 'string' && sid) seen.add(sid);
    }
  }
  const merged = [...cloudItems];
  for (const peer of peerSessions) {
    if (!peer.sessionId || seen.has(peer.sessionId)) continue;
    seen.add(peer.sessionId);
    merged.push(normalizePeerSessionForHarness(peer));
  }
  return merged.sort((a, b) => {
    const aRec = a && typeof a === 'object' ? (a as Record<string, unknown>) : null;
    const bRec = b && typeof b === 'object' ? (b as Record<string, unknown>) : null;
    const aTs = Number(aRec?.updatedAt ?? aRec?.updatedAtMs ?? 0);
    const bTs = Number(bRec?.updatedAt ?? bRec?.updatedAtMs ?? 0);
    return bTs - aTs;
  });
}

function toPeerControlProjectionEntry(peer: PeerSessionSummary): Record<string, unknown> {
  const rawProj =
    peer.projections && typeof peer.projections === 'object' && !Array.isArray(peer.projections)
      ? (peer.projections as Record<string, unknown>)
      : null;
  const rawValues =
    rawProj?.values && typeof rawProj.values === 'object' && !Array.isArray(rawProj.values)
      ? { ...(rawProj.values as Record<string, unknown>) }
      : {};
  if (typeof peer.title === 'string' && peer.title && typeof rawValues.title !== 'string') {
    rawValues.title = peer.title;
  }
  return {
    asOfSeq: typeof rawProj?.asOfSeq === 'number' ? rawProj.asOfSeq : 0,
    values: rawValues,
  };
}

function buildPeerSessionStatusItem(peer: PeerSessionSummary): Record<string, unknown> | null {
  if (!peer.sessionId) return null;
  const rawStatus =
    peer.sessionStatus &&
    typeof peer.sessionStatus === 'object' &&
    !Array.isArray(peer.sessionStatus)
      ? (peer.sessionStatus as Record<string, unknown>)
      : peer.status && typeof peer.status === 'object' && !Array.isArray(peer.status)
        ? (peer.status as Record<string, unknown>)
        : null;
  const hasExplicitFields =
    Boolean(rawStatus) ||
    typeof peer.unread === 'boolean' ||
    typeof peer.waitingForApproval === 'boolean' ||
    typeof peer.running === 'boolean' ||
    typeof peer.status === 'string';
  if (!hasExplicitFields) return null;
  return {
    ...(rawStatus ?? {}),
    sessionId: peer.sessionId,
    ...(typeof peer.unread === 'boolean' ? { unread: peer.unread } : {}),
    ...(typeof peer.waitingForApproval === 'boolean'
      ? { waitingForApproval: peer.waitingForApproval }
      : {}),
    ...(typeof peer.running === 'boolean' ? { running: peer.running } : {}),
    ...(typeof peer.status === 'string' ? { status: peer.status } : {}),
    shareSource: 'live-peer',
    ...(peer.originMachineId ? { originMachineId: peer.originMachineId } : {}),
  };
}

function collectPeerSessionStatusItems(
  liveShare: LiveShareGateway | undefined,
  actorUserId: string,
  spaceId: string,
): Record<string, unknown>[] {
  if (!liveShare) return [];
  const peerCatalog = liveShare.listAggregatedSessions(actorUserId, spaceId);
  const out: Record<string, unknown>[] = [];
  for (const ses of peerCatalog.sessions) {
    const item = buildPeerSessionStatusItem(ses);
    if (item) out.push(item);
  }
  return out;
}

function mergeSessionStatusItems(
  cloudItems: unknown[],
  peerItems: Record<string, unknown>[],
  blockedIds: ReadonlySet<string>,
): Record<string, unknown>[] {
  const out: Record<string, unknown>[] = [];
  const seen = new Set<string>();
  for (const raw of cloudItems) {
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) continue;
    const rec = raw as Record<string, unknown>;
    const sid = typeof rec.sessionId === 'string' ? rec.sessionId : '';
    if (!sid || blockedIds.has(sid) || seen.has(sid)) continue;
    seen.add(sid);
    out.push(rec);
  }
  for (const peer of peerItems) {
    const sid = typeof peer.sessionId === 'string' ? peer.sessionId : '';
    if (!sid || blockedIds.has(sid) || seen.has(sid)) continue;
    seen.add(sid);
    out.push(peer);
  }
  return out;
}

function mergePeerBotList(
  cloudBots: unknown[],
  peerBots: PeerBotSummary[],
): Record<string, unknown>[] {
  const out: Record<string, unknown>[] = [];
  const seen = new Set<string>();
  for (const item of cloudBots) {
    if (!item || typeof item !== 'object' || Array.isArray(item)) continue;
    const rec = item as Record<string, unknown>;
    const id =
      (typeof rec.id === 'string' && rec.id) ||
      (typeof rec.botId === 'string' && rec.botId) ||
      '';
    if (id) seen.add(id);
    out.push(rec);
  }
  for (const peer of peerBots) {
    const id = peer.id || peer.botId || '';
    if (!id || seen.has(id)) continue;
    seen.add(id);
    out.push({
      ...peer,
      id,
      botId: peer.botId ?? id,
      hostKind: peer.hostKind ?? 'device-shared',
      shareSource: 'live-peer',
    });
  }
  return out;
}

function mergePeerBotsIntoUpstreamResponse(
  upstreamJson: Record<string, unknown>,
  peerBots: PeerBotSummary[],
): Record<string, unknown> {
  if (peerBots.length === 0) return upstreamJson;
  const out: Record<string, unknown> = { ...upstreamJson };
  if (Array.isArray(out.result)) {
    out.result = mergePeerBotList(out.result, peerBots);
    return out;
  }
  if (out.result && typeof out.result === 'object' && !Array.isArray(out.result)) {
    const resObj = { ...(out.result as Record<string, unknown>) };
    if (Array.isArray(resObj.bots)) {
      resObj.bots = mergePeerBotList(resObj.bots, peerBots);
    } else if (Array.isArray(resObj.items)) {
      resObj.items = mergePeerBotList(resObj.items, peerBots);
    } else {
      resObj.bots = mergePeerBotList([], peerBots);
    }
    out.result = resObj;
    return out;
  }
  if (Array.isArray(out.bots)) {
    out.bots = mergePeerBotList(out.bots, peerBots);
    return out;
  }
  if (Array.isArray(out.items)) {
    out.items = mergePeerBotList(out.items, peerBots);
    return out;
  }
  out.result = { bots: mergePeerBotList([], peerBots) };
  return out;
}

export function createSpaceProxyRoutes(deps: {
  runtimeService: SpaceRuntimeService;
  identityService: IdentityService;
  sessionService?: SpaceSessionService;
  bundleService?: BundleService;
  botPlacements?: BotPlacementService;
  liveShare?: LiveShareGateway;
  resolveVerifiedAccountHubSpaceId?: (userId: string) => string | null;
  config?: Pick<WisleCloudConfig, 'jwtSecret'>;
  dataPlaneTokens?: DataPlaneTokenService;
  requireAuth: MiddlewareHandler<AppEnv>;
  maxProxyBodyBytes?: number;
}): Hono<AppEnv> {
  const router = new Hono<AppEnv>();
  router.use('*', async (c, next) => {
    assertNoTokenInQuery(c.req.url);
    const dpHeaderToken = c.req.header('x-wisle-data-plane-token')?.trim() || null;
    const bearerToken = extractBearerToken(c.req.header('authorization'));
    const candidateDpToken = dpHeaderToken || (bearerToken && isDataPlaneJwt(bearerToken) ? bearerToken : null);

    if (candidateDpToken) {
      if (!deps.dataPlaneTokens) {
        throw new AppError({
          code: 'DATA_PLANE_TOKEN_INVALID',
          status: 401,
          message: 'Scoped data-plane token validation is not enabled',
        });
      }
      const pathname = new URL(c.req.url).pathname;
      const match = /^\/spaces\/([^/]+)(\/api(?:\/.*)?)$/.exec(pathname);
      if (!match) {
        throw new AppError({
          code: 'DATA_PLANE_TOKEN_ENDPOINT_MISMATCH',
          status: 403,
          message: 'Scoped data-plane token can only access /spaces/:spaceId/api/*',
        });
      }
      let routeSpaceId: string;
      try {
        routeSpaceId = decodeURIComponent(match[1]!);
      } catch {
        throw new AppError({
          code: 'VALIDATION_ERROR',
          status: 400,
          message: 'Malformed spaceId in path',
        });
      }
      const apiSubPath = match[2] || '/api';
      const headerTenantId = c.req.header('x-wisle-tenant-id')?.trim();
      const verified = await deps.dataPlaneTokens.verifyToken(candidateDpToken, {
        spaceId: routeSpaceId,
        allowedAudiences: ['wisle-data-plane', 'space-proxy', 'staged-read'],
        endpoint: apiSubPath,
      });
      const reqMethod = c.req.method.toUpperCase();
      const isReadMethod =
        reqMethod === 'GET' || reqMethod === 'HEAD' || reqMethod === 'OPTIONS';
      if (verified.dataPlaneToken.audience === 'staged-read' && !isReadMethod) {
        throw new AppError({
          code: 'DATA_PLANE_TOKEN_AUDIENCE_MISMATCH',
          status: 403,
          message: 'staged-read capability tokens are strictly read-only and cannot perform mutating requests',
        });
      }
      if (headerTenantId && headerTenantId !== verified.tenantId) {
        throw new AppError({
          code: 'DATA_PLANE_TOKEN_TENANT_MISMATCH',
          status: 403,
          message: 'X-Wisle-Tenant-Id header does not match data-plane token tenant',
        });
      }
      c.set('auth', {
        actorUserId: verified.actorUserId,
        sessionId: verified.sessionId,
        activeSpaceId: verified.activeSpaceId,
        tenantId: verified.tenantId,
        sessionKind: 'user',
        authProvenance: PASSWORD_PROVENANCE,
        ...(verified.authEpoch !== undefined ? { authEpoch: verified.authEpoch } : {}),
        dataPlaneToken: verified.dataPlaneToken,
      });
      await next();
      return;
    }

    await deps.requireAuth(c, next);
  });
  const maxBodyBytes = deps.maxProxyBodyBytes ?? DEFAULT_MAX_PROXY_BODY_BYTES;
  let sseDownstreamSeq = 0;

  const isVerifiedAccountHub = (actorUserId: string, spaceId: string): boolean => {
    if (!deps.liveShare) return false;
    return (
      resolveAccountHubSpaceId(
        actorUserId,
        deps.resolveVerifiedAccountHubSpaceId,
        deps.identityService,
      ) === spaceId
    );
  };

  const proxyHandler = async (c: Context<AppEnv, '/:spaceId/api' | '/:spaceId/api/*'>) => {
    const auth = c.get('auth');
    const spaceId = c.req.param('spaceId');
    assertSafeSpaceId(spaceId);
    assertSpaceIdHeaderMatch(c.req.raw.headers, spaceId);
    if (c.env?.incoming?.url) {
      assertNoPathTraversal(c.env.incoming.url);
    }
    assertNoPathTraversal(new URL(c.req.url).pathname);
    const method = c.req.method.toUpperCase();
    const isReadOnly = method === 'GET' || method === 'HEAD' || method === 'OPTIONS';

    const headerTenantId = c.req.header('x-wisle-tenant-id')?.trim() || undefined;
    const expectedTenantId = auth.dataPlaneToken?.tenantId ?? headerTenantId;
    const execCtx = deps.identityService.resolveExecutionContext(auth.actorUserId, spaceId, {
      requireWrite: !isReadOnly,
      expectedTenantId,
    });

    const body =
      method === 'GET' || method === 'HEAD' || method === 'OPTIONS'
        ? undefined
        : new Uint8Array(await readBodyWithLimit(c.req.raw, maxBodyBytes, 'Space proxy body'));

    const apiSubPath = extractApiSubPath(c.req.url, spaceId);
    const reqJson = body ? parseJsonBytes(body) : null;
    const reqParams = extractHarnessRequestParams(reqJson);
    const isClientRequest =
      Boolean(reqJson && reqJson.type === 'client-request' && typeof reqJson.rpcId === 'string');
    const includeManagedBots = isManagedBotScopeRequested({
      headers: c.req.raw.headers,
      url: c.req.url,
      params: reqParams,
    });
    const accountHubActive = isVerifiedAccountHub(execCtx.actorUserId, spaceId);

    // 1. Direct `peer~<machineId>~` entity routing & source-only delete guard (Contract §5.2 & §7)
    const peerTarget = findPeerTargetInHttpRequest(c.req.url, reqJson, reqParams);
    if (peerTarget) {
      if (!deps.liveShare || !accountHubActive) {
        throw new AppError({
          code: 'RBAC_SPACE_ACCESS_DENIED',
          status: 403,
          message: 'Live shared peer entities can only be accessed via personal Account Hub space',
        });
      }
      if (isDestructivePeerDeleteRequest(method, apiSubPath, reqJson)) {
        const errPayload = {
          code: LIVE_PEER_DELETE_SOURCE_ONLY_CODE,
          message: 'Shared peer sessions and workspaces can only be deleted on their source device',
          details: {
            originMachineId: peerTarget.parsed.machineId,
            targetId: peerTarget.entityId,
            shareSource: 'live-peer',
          },
        };
        return new Response(
          JSON.stringify(
            isClientRequest && reqJson
              ? {
                  ok: false,
                  type: 'server-response',
                  rpcId: reqJson.rpcId,
                  error: errPayload,
                  result: { ok: false, error: errPayload },
                }
              : { ok: false, error: errPayload },
          ),
          {
            status: 403,
            headers: {
              'content-type': 'application/json; charset=utf-8',
              'x-wisle-origin-machine-id': peerTarget.parsed.machineId,
            },
          },
        );
      }

      const tunnelMethod = mapHarnessPathToPeerRpcMethod(apiSubPath, reqJson);
      const cleanParams = stripClientActorIdentity(reqParams ?? reqJson ?? {});
      const peerRes = await deps.liveShare.routePeerRpc({
        actorUserId: execCtx.actorUserId,
        spaceId,
        machineId: peerTarget.parsed.machineId,
        method: tunnelMethod,
        params: cleanParams,
      });

      const outResHeaders = new Headers({
        'content-type': 'application/json; charset=utf-8',
        'x-wisle-origin-machine-id': peerRes.machineId,
      });
      if (peerRes.deviceId) {
        outResHeaders.set('x-wisle-target-device-id', peerRes.deviceId);
      }

      if (peerRes.ok) {
        return new Response(
          JSON.stringify(
            isClientRequest && reqJson
              ? {
                  type: 'server-response',
                  rpcId: reqJson.rpcId,
                  result: { ok: true, value: peerRes.value },
                }
              : { ok: true, data: peerRes.value, value: peerRes.value },
          ),
          { status: 200, headers: outResHeaders },
        );
      }

      const status = isClientRequest ? 200 : peerRpcErrorHttpStatus(peerRes.error.code);
      return new Response(
        JSON.stringify(
          isClientRequest && reqJson
            ? {
                type: 'server-response',
                rpcId: reqJson.rpcId,
                result: { ok: false, error: peerRes.error },
              }
            : { ok: false, error: peerRes.error },
        ),
        { status, headers: outResHeaders },
      );
    }

    const isAccountHubAggregatedEndpoint =
      accountHubActive &&
      Boolean(deps.liveShare) &&
      (apiSubPath === '/api/workspace/list' ||
        apiSubPath === '/api/session/list' ||
        apiSubPath === '/api/session/search');

    let upstream: Awaited<ReturnType<SpaceRuntimeService['ensureUpstreamForSpace']>> | null = null;
    let sandboxPausedFallback = false;
    try {
      upstream = await deps.runtimeService.ensureUpstreamForSpace(auth.actorUserId, spaceId, {
        requireWrite: !isReadOnly,
      });
    } catch (err) {
      if (
        isAccountHubAggregatedEndpoint &&
        (hasActiveLivePeers(deps.liveShare, execCtx.actorUserId, spaceId) ||
          isSandboxPausedError(err))
      ) {
        upstream = null;
        sandboxPausedFallback = isSandboxPausedError(err);
      } else {
        throw err;
      }
    }

    if (
      !upstream ||
      upstream.state === 'sleeping' ||
      !upstream.upstreamBaseUrl
    ) {
      if (
        isAccountHubAggregatedEndpoint &&
        deps.liveShare &&
        (hasActiveLivePeers(deps.liveShare, execCtx.actorUserId, spaceId) || sandboxPausedFallback)
      ) {
        const fallbackTargetMeta: CloudTargetMetadata = upstream
          ? resolveCloudExecutionTarget(upstream)
          : {
              targetMode: 'cloud-sandbox',
              executionTarget: { kind: 'sandbox' },
            };
        const dbSessions = deps.sessionService
          ? deps.sessionService.listSessions(execCtx.actorUserId, spaceId, { includeManagedBots })
          : [];
        const cachedWorkspaces = deps.sessionService
          ? deps.sessionService.listSpaceWorkspaces(spaceId)
          : [];
        const hiddenIds = deps.sessionService
          ? deps.sessionService.getHiddenSessionIds(spaceId)
          : undefined;
        const managedBotIds = deps.sessionService
          ? deps.sessionService.getManagedBotSessionIds(spaceId)
          : undefined;
        const blockedIds =
          hiddenIds && managedBotIds
            ? includeManagedBots
              ? hiddenIds
              : new Set<string>([...hiddenIds, ...managedBotIds])
            : hiddenIds;

        let aggregatedValue: Record<string, unknown>;
        if (apiSubPath === '/api/workspace/list') {
          const workspaceMeta = buildCloudWorkspaceMeta(spaceId, execCtx, deps.identityService);
          const cloudMerged = mergeCloudWorkspaceState({
            meta: workspaceMeta,
            rawItems: [],
            cachedWorkspaces,
            dbSessions,
            hiddenSessionIds: blockedIds,
          });
          const peerWorkspaces = deps.liveShare.listAggregatedWorkspaces(
            execCtx.actorUserId,
            spaceId,
          );
          const peerCatalog = deps.liveShare.listAggregatedSessions(execCtx.actorUserId, spaceId);
          aggregatedValue = {
            items: mergePeerWorkspacesIntoCloud(cloudMerged.items, peerWorkspaces),
            archivedSessionIds: Array.from(
              new Set([...cloudMerged.archivedSessionIds, ...peerCatalog.archivedSessionIds]),
            ),
            pinnedSessionIds: Array.from(new Set(peerCatalog.pinnedSessionIds)),
            ...(peerCatalog.remoteScratchCwds.length > 0
              ? { remoteScratchCwds: peerCatalog.remoteScratchCwds }
              : {}),
          };
        } else if (apiSubPath === '/api/session/list') {
          const cloudSessions = mergeSessionSummaryLists(
            [],
            dbSessions,
            fallbackTargetMeta,
            hiddenIds,
            { includeManagedBots, managedBotIds },
          );
          const peerCatalog = deps.liveShare.listAggregatedSessions(execCtx.actorUserId, spaceId);
          aggregatedValue = {
            items: mergePeerSessionsIntoCloud(cloudSessions, peerCatalog.sessions),
            ...(peerCatalog.pinnedSessionIds.length > 0
              ? { pinnedSessionIds: peerCatalog.pinnedSessionIds }
              : {}),
            ...(peerCatalog.archivedSessionIds.length > 0
              ? { archivedSessionIds: peerCatalog.archivedSessionIds }
              : {}),
          };
        } else {
          const peerSearch = await deps.liveShare.fanOutSessionSearch({
            actorUserId: execCtx.actorUserId,
            spaceId,
            payload: stripClientActorIdentity(reqParams ?? {}),
            timeoutMs: LIVE_SHARE_QUOTAS.searchFanOutTimeoutMs,
          });
          aggregatedValue = {
            items: peerSearch.items,
            hasMore: false,
            partial: peerSearch.partial,
            timedOutDevices: peerSearch.timedOutDevices,
          };
        }

        return new Response(
          JSON.stringify(
            isClientRequest && reqJson
              ? {
                  type: 'server-response',
                  rpcId: reqJson.rpcId,
                  result: { ok: true, value: aggregatedValue },
                }
              : aggregatedValue,
          ),
          {
            status: 200,
            headers: { 'content-type': 'application/json; charset=utf-8' },
          },
        );
      }

      if (upstream && upstream.state === 'sleeping') {
        throw new AppError({
          code: 'RUNTIME_UNAVAILABLE',
          status: 503,
          message: 'Space runtime is sleeping',
          retryable: true,
        });
      }
      throw new AppError({
        code: 'RUNTIME_UNAVAILABLE',
        status: 503,
        message: `Space ${spaceId} has no active upstream endpoint`,
        retryable: true,
      });
    }

    const upstreamBase = upstream.upstreamBaseUrl;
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

    const targetPath = new URL(targetUrl).pathname;
    if (targetPath === '/api/wisle.worker' && deps.config) {
      outHeaders.set(SANDBOX_INTERNAL_TOKEN_HEADER, deriveSandboxInternalToken(deps.config, spaceId));
    }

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

    // Start live-peer search fan-out in parallel with upstream sandbox search when applicable.
    const peerSearchPromise =
      accountHubActive &&
      deps.liveShare &&
      targetPath === '/api/session/search' &&
      hasActiveLivePeers(deps.liveShare, execCtx.actorUserId, spaceId)
        ? deps.liveShare
            .fanOutSessionSearch({
              actorUserId: execCtx.actorUserId,
              spaceId,
              payload: stripClientActorIdentity(reqParams ?? {}),
              timeoutMs: LIVE_SHARE_QUOTAS.searchFanOutTimeoutMs,
            })
            .catch(() => ({ items: [], partial: true, timedOutDevices: [] }))
        : null;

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
    const shouldMergeResponse =
      (method === 'POST' || (accountHubActive && method === 'GET')) &&
      upstreamRes.status === 200 &&
      contentType.includes('application/json') &&
      SESSION_PROXY_MERGE_PATHS.has(targetPath) &&
      (Boolean(deps.sessionService) || isAccountHubAggregatedEndpoint);

    if (shouldMergeResponse) {
      let baseRes: Response;
      if (deps.sessionService && method === 'POST') {
        baseRes = await maybeMergeSessionProxyResponse({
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
      } else {
        baseRes = new Response(await upstreamRes.text(), {
          status: upstreamRes.status,
          headers: resHeaders,
        });
      }

      if (isAccountHubAggregatedEndpoint && deps.liveShare) {
        const baseText = await baseRes.text();
        try {
          const parsedRoot = JSON.parse(baseText) as unknown;
          if (parsedRoot && typeof parsedRoot === 'object' && !Array.isArray(parsedRoot)) {
            const root = parsedRoot as Record<string, unknown>;
            const isRpcEnv =
              root.type === 'server-response' &&
              root.result &&
              typeof root.result === 'object' &&
              !Array.isArray(root.result);
            const rpcResult = isRpcEnv ? (root.result as Record<string, unknown>) : null;
            const targetObj =
              rpcResult &&
              rpcResult.ok === true &&
              rpcResult.value &&
              typeof rpcResult.value === 'object' &&
              !Array.isArray(rpcResult.value)
                ? (rpcResult.value as Record<string, unknown>)
                : !isRpcEnv
                  ? root
                  : null;

            if (targetObj) {
              if (targetPath === '/api/workspace/list' && Array.isArray(targetObj.items)) {
                const peerWorkspaces = deps.liveShare.listAggregatedWorkspaces(
                  execCtx.actorUserId,
                  spaceId,
                );
                const peerCatalog = deps.liveShare.listAggregatedSessions(
                  execCtx.actorUserId,
                  spaceId,
                );
                targetObj.items = mergePeerWorkspacesIntoCloud(
                  targetObj.items as Record<string, unknown>[],
                  peerWorkspaces,
                );
                if (peerCatalog.pinnedSessionIds.length > 0 || Array.isArray(targetObj.pinnedSessionIds)) {
                  const basePinned = Array.isArray(targetObj.pinnedSessionIds)
                    ? targetObj.pinnedSessionIds.filter((s): s is string => typeof s === 'string')
                    : [];
                  targetObj.pinnedSessionIds = Array.from(
                    new Set([...basePinned, ...peerCatalog.pinnedSessionIds]),
                  );
                }
                if (peerCatalog.archivedSessionIds.length > 0 || Array.isArray(targetObj.archivedSessionIds)) {
                  const baseArchived = Array.isArray(targetObj.archivedSessionIds)
                    ? targetObj.archivedSessionIds.filter((s): s is string => typeof s === 'string')
                    : [];
                  targetObj.archivedSessionIds = Array.from(
                    new Set([...baseArchived, ...peerCatalog.archivedSessionIds]),
                  );
                }
                if (peerCatalog.remoteScratchCwds.length > 0) {
                  const baseRemoteScratch = Array.isArray(targetObj.remoteScratchCwds)
                    ? targetObj.remoteScratchCwds.filter(
                        (s): s is string => typeof s === 'string' && s.trim().length > 0,
                      )
                    : [];
                  targetObj.remoteScratchCwds = Array.from(
                    new Set([...baseRemoteScratch, ...peerCatalog.remoteScratchCwds]),
                  );
                }
              } else if (targetPath === '/api/session/list' && Array.isArray(targetObj.items)) {
                const peerCatalog = deps.liveShare.listAggregatedSessions(
                  execCtx.actorUserId,
                  spaceId,
                );
                targetObj.items = mergePeerSessionsIntoCloud(targetObj.items, peerCatalog.sessions);
              } else if (targetPath === '/api/session/search' && peerSearchPromise) {
                const peerSearch = await peerSearchPromise;
                const existingItems = Array.isArray(targetObj.items) ? targetObj.items : [];
                const seenIds = new Set<string>();
                for (const item of existingItems) {
                  if (item && typeof item === 'object' && !Array.isArray(item)) {
                    const sid = (item as Record<string, unknown>).sessionId;
                    if (typeof sid === 'string' && sid) seenIds.add(sid);
                  }
                }
                const combined = [...existingItems];
                for (const hit of peerSearch.items) {
                  if (hit && typeof hit === 'object' && !Array.isArray(hit)) {
                    const sid = (hit as Record<string, unknown>).sessionId;
                    if (typeof sid === 'string' && sid && seenIds.has(sid)) continue;
                    if (typeof sid === 'string' && sid) seenIds.add(sid);
                  }
                  combined.push(hit);
                }
                targetObj.items = combined;
                if (peerSearch.partial) {
                  targetObj.partial = true;
                  targetObj.timedOutDevices = peerSearch.timedOutDevices;
                }
              }
            }
            const mergedHeaders = new Headers(baseRes.headers);
            mergedHeaders.set('content-type', 'application/json; charset=utf-8');
            return new Response(JSON.stringify(root), {
              status: baseRes.status,
              headers: mergedHeaders,
            });
          }
        } catch {
          // Fall back to baseRes text
        }
        return new Response(baseText, { status: baseRes.status, headers: baseRes.headers });
      }

      return baseRes;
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
    assertSpaceIdHeaderMatch(c.req.raw.headers, spaceId);
    if (c.env?.incoming?.url) {
      assertNoPathTraversal(c.env.incoming.url);
    }
    assertNoPathTraversal(new URL(c.req.url).pathname);

    const rawBody = new Uint8Array(
      await readBodyWithLimit(c.req.raw, maxBodyBytes, 'Bot RPC proxy body'),
    );
    const parsedBody = parseJsonBytes(rawBody);
    const rpcMethod = typeof parsedBody?.method === 'string' ? parsedBody.method.trim() : '';
    const rpcParams =
      parsedBody?.params && typeof parsedBody.params === 'object' && !Array.isArray(parsedBody.params)
        ? (parsedBody.params as Record<string, unknown>)
        : null;

    const accountHubActive = isVerifiedAccountHub(auth.actorUserId, spaceId);
    const peerTarget =
      findPeerIdInParams(rpcParams, { mode: 'bot' }) ??
      findPeerIdInParams(parsedBody, { mode: 'bot' });

    if (peerTarget) {
      if (!deps.liveShare || !accountHubActive) {
        throw new AppError({
          code: 'CLOUD_SHARE_SPACE_MISMATCH',
          status: 403,
          message: 'Live shared peer Bot RPC is only permitted in personal Account Hub space',
        });
      }
      const peerClass = classifyPeerBotMethod(rpcMethod);
      if (peerClass === 'blocked' || peerClass === 'unknown') {
        const errCode =
          rpcMethod === 'bots.delete' ? 'DSH_BOTS_METHOD_FORBIDDEN' : 'DSH_BOTS_METHOD_FORBIDDEN';
        return new Response(
          JSON.stringify({
            ok: false,
            error: {
              code: errCode,
              message: `Bot RPC method '${rpcMethod || '<empty>'}' is forbidden on live peer targets`,
              details: { originMachineId: peerTarget.parsed.machineId },
            },
          }),
          {
            status: 403,
            headers: {
              'content-type': 'application/json; charset=utf-8',
              'cache-control': 'no-store',
              'x-wisle-origin-machine-id': peerTarget.parsed.machineId,
            },
          },
        );
      }

      const execCtx = deps.identityService.resolveExecutionContext(auth.actorUserId, spaceId, {
        requireWrite: peerClass === 'mutate',
      });
      const peerRes = await deps.liveShare.routePeerBotRpc({
        actorUserId: execCtx.actorUserId,
        spaceId,
        machineId: peerTarget.parsed.machineId,
        botMethod: rpcMethod,
        params: stripClientActorIdentity(rpcParams),
      });

      const outResHeaders = new Headers({
        'content-type': 'application/json; charset=utf-8',
        'cache-control': 'no-store',
        'x-wisle-origin-machine-id': peerRes.machineId,
      });
      if (peerRes.deviceId) {
        outResHeaders.set('x-wisle-target-device-id', peerRes.deviceId);
      }

      if (peerRes.ok) {
        return new Response(JSON.stringify({ ok: true, result: peerRes.value }), {
          status: 200,
          headers: outResHeaders,
        });
      }

      return new Response(JSON.stringify({ ok: false, error: peerRes.error }), {
        status: peerRpcErrorHttpStatus(peerRes.error.code),
        headers: outResHeaders,
      });
    }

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
    const isAggregatedBotList =
      accountHubActive &&
      Boolean(deps.liveShare) &&
      (rpcMethod === 'bots.list' || rpcMethod === 'bots.roster');

    let upstream: Awaited<ReturnType<SpaceRuntimeService['ensureUpstreamForSpace']>> | null = null;
    let botListSandboxFallback = false;
    try {
      upstream = await deps.runtimeService.ensureUpstreamForSpace(auth.actorUserId, spaceId, {
        requireWrite: !isReadOnlyMethod,
      });
    } catch (err) {
      if (
        isAggregatedBotList &&
        (hasActiveLivePeers(deps.liveShare, execCtx.actorUserId, spaceId) ||
          isBotAggregationUpstreamFallbackError(err))
      ) {
        upstream = null;
        botListSandboxFallback = isBotAggregationUpstreamFallbackError(err);
      } else {
        throw err;
      }
    }

    if (!upstream || upstream.state === 'sleeping' || !upstream.upstreamBaseUrl) {
      if (
        isAggregatedBotList &&
        deps.liveShare &&
        (hasActiveLivePeers(deps.liveShare, execCtx.actorUserId, spaceId) || botListSandboxFallback)
      ) {
        const peerBots = deps.liveShare.listAggregatedBots(execCtx.actorUserId, spaceId);
        return new Response(
          JSON.stringify({ ok: true, result: { bots: mergePeerBotList([], peerBots) } }),
          {
            status: 200,
            headers: {
              'content-type': 'application/json; charset=utf-8',
              'cache-control': 'no-store',
            },
          },
        );
      }
      throw new AppError({
        code: 'RUNTIME_UNAVAILABLE',
        status: 503,
        retryable: true,
        message: `Space ${spaceId} runtime is unavailable for Bot RPC`,
      });
    }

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
      if (
        isAggregatedBotList &&
        deps.liveShare &&
        hasActiveLivePeers(deps.liveShare, execCtx.actorUserId, spaceId)
      ) {
        const peerBots = deps.liveShare.listAggregatedBots(execCtx.actorUserId, spaceId);
        return new Response(
          JSON.stringify({ ok: true, result: { bots: mergePeerBotList([], peerBots) } }),
          {
            status: 200,
            headers: {
              'content-type': 'application/json; charset=utf-8',
              'cache-control': 'no-store',
            },
          },
        );
      }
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

    if (isAggregatedBotList && deps.liveShare && upstreamRes.status !== 200) {
      if (
        hasActiveLivePeers(deps.liveShare, execCtx.actorUserId, spaceId) ||
        upstreamRes.status === 404 ||
        upstreamRes.status === 405
      ) {
        void upstreamRes.body?.cancel().catch(() => {});
        const peerBots = deps.liveShare.listAggregatedBots(execCtx.actorUserId, spaceId);
        return new Response(
          JSON.stringify({ ok: true, result: { bots: mergePeerBotList([], peerBots) } }),
          {
            status: 200,
            headers: {
              'content-type': 'application/json; charset=utf-8',
              'cache-control': 'no-store',
            },
          },
        );
      }
    }

    if (isAggregatedBotList && deps.liveShare && upstreamRes.status === 200) {
      const peerBots = deps.liveShare.listAggregatedBots(execCtx.actorUserId, spaceId);
      if (peerBots.length > 0) {
        const rawText = await upstreamRes.text();
        try {
          const parsedUpstream = JSON.parse(rawText) as unknown;
          if (parsedUpstream && typeof parsedUpstream === 'object' && !Array.isArray(parsedUpstream)) {
            const merged = mergePeerBotsIntoUpstreamResponse(
              parsedUpstream as Record<string, unknown>,
              peerBots,
            );
            resHeaders.set('content-type', 'application/json; charset=utf-8');
            return new Response(JSON.stringify(merged), {
              status: upstreamRes.status,
              headers: resHeaders,
            });
          }
        } catch {
          // Fall through to raw upstream response
        }
        return new Response(rawText, { status: upstreamRes.status, headers: resHeaders });
      }
    }

    return new Response(upstreamRes.body, {
      status: upstreamRes.status,
      headers: resHeaders,
    });
  });

  router.get('/:spaceId/dsh-bots/events', async (c) => {
    const auth = c.get('auth');
    const spaceId = c.req.param('spaceId');
    assertSafeSpaceId(spaceId);
    assertSpaceIdHeaderMatch(c.req.raw.headers, spaceId);
    if (c.env?.incoming?.url) {
      assertNoPathTraversal(c.env.incoming.url);
    }
    const incomingUrl = new URL(c.req.url);
    assertNoPathTraversal(incomingUrl.pathname);

    const execCtx = deps.identityService.resolveExecutionContext(auth.actorUserId, spaceId, {
      requireWrite: false,
    });
    const accountHubActive = isVerifiedAccountHub(execCtx.actorUserId, spaceId);
    const livePeersActive =
      accountHubActive && hasActiveLivePeers(deps.liveShare, execCtx.actorUserId, spaceId);

    let upstream: Awaited<ReturnType<SpaceRuntimeService['ensureUpstreamForSpace']>> | null = null;
    let botSseSandboxFallback = false;
    try {
      upstream = await deps.runtimeService.ensureUpstreamForSpace(auth.actorUserId, spaceId, {
        requireWrite: false,
      });
    } catch (err) {
      if (
        accountHubActive &&
        deps.liveShare &&
        (livePeersActive || isBotAggregationUpstreamFallbackError(err))
      ) {
        upstream = null;
        botSseSandboxFallback = isBotAggregationUpstreamFallbackError(err);
      } else {
        throw err;
      }
    }

    const botIdQuery = incomingUrl.searchParams.get('botId');
    const hasUpstream = Boolean(upstream && upstream.state !== 'sleeping' && upstream.upstreamBaseUrl);

    if (!hasUpstream && !livePeersActive && !(accountHubActive && deps.liveShare && botSseSandboxFallback)) {
      throw new AppError({
        code: 'RUNTIME_UNAVAILABLE',
        status: 503,
        retryable: true,
        message: `Space ${spaceId} runtime is unavailable for Bot events`,
      });
    }

    let upstreamRes: Response | null = null;
    if (hasUpstream && upstream?.upstreamBaseUrl) {
      const upstreamUrl = `${upstream.upstreamBaseUrl.replace(/\/+$/, '')}/dsh-bots/events${incomingUrl.search}`;
      const outHeaders = buildTrustedBotUpstreamHeaders({
        spaceId,
        execCtx,
        botId: botIdQuery,
        accept: 'text/event-stream',
      });
      try {
        upstreamRes = await fetch(upstreamUrl, {
          method: 'GET',
          headers: outHeaders,
          redirect: 'manual',
          signal: c.req.raw.signal,
        });
      } catch {
        if (!livePeersActive) {
          throw new AppError({
            code: 'RUNTIME_UNAVAILABLE',
            status: 503,
            retryable: true,
            message: `Failed to reach upstream Bot SSE for space ${spaceId}`,
          });
        }
      }
    }

    if (upstreamRes) {
      deps.runtimeService.touchRuntime(spaceId);
      if (
        accountHubActive &&
        deps.liveShare &&
        upstreamRes.status !== 200 &&
        (livePeersActive || upstreamRes.status === 404 || upstreamRes.status === 405)
      ) {
        void upstreamRes.body?.cancel().catch(() => {});
        upstreamRes = null;
      }
    }

    // If not Account Hub or no liveShare configured, preserve exact transparent upstream SSE pass-through.
    if (!accountHubActive || !deps.liveShare) {
      if (!upstreamRes) {
        throw new AppError({
          code: 'RUNTIME_UNAVAILABLE',
          status: 503,
          retryable: true,
          message: `Space ${spaceId} runtime is unavailable for Bot events`,
        });
      }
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
    }

    const resHeaders = new Headers();
    if (upstreamRes) {
      upstreamRes.headers.forEach((value, key) => {
        if (!STRIPPED_RESPONSE_HEADERS.has(key.toLowerCase())) {
          resHeaders.set(key, value);
        }
      });
    }
    resHeaders.set('content-type', 'text/event-stream; charset=utf-8');
    resHeaders.set('cache-control', 'no-store');
    resHeaders.set('x-accel-buffering', 'no');

    const liveShare = deps.liveShare;
    const downstreamId = `sse_bots_${spaceId}_${++sseDownstreamSeq}`;
    const placementMeta = deps.botPlacements
      ? deps.botPlacements.getSpaceProxyPlacementMeta(spaceId, botIdQuery)
      : { leaseEpoch: 1, snapshotRevision: 1 };
    const encoder = new TextEncoder();
    const signal = c.req.raw.signal;
    const upstreamBody = upstreamRes?.body ?? null;

    let unsubBots: (() => void) | null = null;
    let upstreamReader: ReadableStreamDefaultReader<Uint8Array> | null = null;
    let streamClosed = false;

    const teardownSse = (reason: string) => {
      if (streamClosed) return;
      streamClosed = true;
      unsubBots?.();
      unsubBots = null;
      liveShare.unsubscribeBotEvents(downstreamId);
      liveShare.closeDownstreamSocket(downstreamId, reason);
      if (upstreamReader) {
        void upstreamReader.cancel().catch(() => {});
        upstreamReader = null;
      }
    };

    const stream = new ReadableStream<Uint8Array>({
      start(controller) {
        const enqueueText = (text: string) => {
          if (streamClosed) return;
          try {
            controller.enqueue(encoder.encode(text));
          } catch {
            teardownSse('sse-enqueue-failed');
          }
        };

        const closeStream = (reason: string) => {
          if (streamClosed) return;
          teardownSse(reason);
          try {
            controller.close();
          } catch {
            // Already closed
          }
        };

        const onAbort = () => closeStream('sse-aborted');
        if (signal.aborted) {
          closeStream('sse-already-aborted');
          return;
        }
        signal.addEventListener('abort', onAbort, { once: true });

        if (!upstreamBody) {
          enqueueText(
            `event: ready\ndata: ${JSON.stringify({
              spaceId,
              placementEpoch: placementMeta.leaseEpoch,
              snapshotRevision: placementMeta.snapshotRevision,
              ts: Date.now(),
            })}\n\n`,
          );
        }

        unsubBots = liveShare.subscribeBotEvents(
          execCtx.actorUserId,
          spaceId,
          downstreamId,
          (evt) => {
            if (botIdQuery && evt.botId && evt.botId !== botIdQuery) return;
            const eventName = typeof evt.type === 'string' && evt.type ? evt.type : 'bots:changed';
            enqueueText(`event: ${eventName}\ndata: ${JSON.stringify(evt)}\n\n`);
          },
        );

        if (upstreamBody) {
          upstreamReader = upstreamBody.getReader();
          void (async () => {
            try {
              while (!streamClosed && upstreamReader) {
                const { done, value } = await upstreamReader.read();
                if (done) break;
                if (value && value.byteLength > 0 && !streamClosed) {
                  controller.enqueue(value);
                }
              }
            } catch {
              // Upstream SSE disconnected
            } finally {
              // If no live peers are active, close stream when upstream SSE ends (preserves short-lived SSE tests).
              if (!hasActiveLivePeers(liveShare, execCtx.actorUserId, spaceId)) {
                signal.removeEventListener('abort', onAbort);
                closeStream('upstream-sse-ended');
              }
            }
          })();
        }
      },
      cancel() {
        teardownSse('sse-cancelled');
      },
    });

    return new Response(stream, {
      status: upstreamRes?.status ?? 200,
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
  private downstreamSeq = 0;

  constructor(
    private readonly deps: {
      authService: AuthService;
      identityService: IdentityService;
      runtimeService: SpaceRuntimeService;
      sessionService?: SpaceSessionService;
      bundleService?: BundleService;
      liveShare?: LiveShareGateway;
      resolveVerifiedAccountHubSpaceId?: (userId: string) => string | null;
      config?: Pick<WisleCloudConfig, 'jwtSecret'>;
      dataPlaneTokens?: DataPlaneTokenService;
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

  private extractJwt(req: IncomingMessage): {
    token: string | null;
    rejectedQuery: boolean;
    explicitDataPlane: boolean;
  } {
    if (hasForbiddenTokenInQuery(req.url || '/')) {
      return { token: null, rejectedQuery: true, explicitDataPlane: false };
    }
    const dpHeader =
      typeof req.headers['x-wisle-data-plane-token'] === 'string'
        ? req.headers['x-wisle-data-plane-token'].trim()
        : '';
    if (dpHeader) {
      return { token: dpHeader, rejectedQuery: false, explicitDataPlane: true };
    }
    const headerToken = extractBearerToken(
      typeof req.headers.authorization === 'string' ? req.headers.authorization : undefined,
    );
    if (headerToken) {
      return { token: headerToken, rejectedQuery: false, explicitDataPlane: false };
    }
    const protoHeader = req.headers['sec-websocket-protocol'];
    if (typeof protoHeader === 'string') {
      for (const rawPart of protoHeader.split(',')) {
        const part = rawPart.trim();
        if (part.startsWith('bearer.') && part.length > 'bearer.'.length) {
          return {
            token: part.slice('bearer.'.length),
            rejectedQuery: false,
            explicitDataPlane: false,
          };
        }
        if (part.startsWith('auth.') && part.length > 'auth.'.length) {
          return {
            token: part.slice('auth.'.length),
            rejectedQuery: false,
            explicitDataPlane: false,
          };
        }
      }
    }
    return { token: null, rejectedQuery: false, explicitDataPlane: false };
  }

  async handleMuxConnection(clientWs: WebSocket, req: IncomingMessage, spaceId: string): Promise<void> {
    const earlyClientFrames: Array<{ data: WebSocket.RawData; isBinary: boolean }> = [];
    const onEarlyClientMessage = (data: WebSocket.RawData, isBinary: boolean) => {
      if (earlyClientFrames.length < 256) {
        earlyClientFrames.push({ data, isBinary });
      }
    };
    let earlyClientErrored = false;
    let rawReleaseStream: (() => void) | null = null;
    let streamReleased = false;
    const releaseStreamOnce = () => {
      if (streamReleased || !rawReleaseStream) return;
      streamReleased = true;
      const fn = rawReleaseStream;
      rawReleaseStream = null;
      fn();
    };
    const onEarlyClientError = (err: Error) => {
      earlyClientErrored = true;
      console.warn(
        JSON.stringify({
          level: 'warn',
          event: 'space_mux_early_socket_error',
          spaceId,
          code: (err as NodeJS.ErrnoException)?.code,
          message: err instanceof Error ? err.message : String(err),
        }),
      );
      clientWs.off('message', onEarlyClientMessage);
      earlyClientFrames.length = 0;
      releaseStreamOnce();
      try {
        if (clientWs.readyState === WebSocket.OPEN || clientWs.readyState === WebSocket.CONNECTING) {
          clientWs.terminate();
        }
      } catch {
        // Ignore terminate error on broken socket
      }
    };
    clientWs.on('error', onEarlyClientError);
    clientWs.on('message', onEarlyClientMessage);

    const extracted = this.extractJwt(req);
    if (extracted.rejectedQuery || !extracted.token) {
      clientWs.off('message', onEarlyClientMessage);
      clientWs.close(4001, extracted.rejectedQuery ? 'JWT_IN_QUERY_FORBIDDEN' : 'UNAUTHORIZED');
      return;
    }

    let verified: { actorUserId: string; sessionId: string; activeSpaceId: string };
    let execCtx: ReturnType<IdentityService['resolveExecutionContext']>;
    let upstreamDescriptor: Awaited<ReturnType<SpaceRuntimeService['ensureUpstreamForSpace']>> | null = null;
    let upstreamUrl: string | null = null;
    let accountHubActive = false;

    try {
      assertSafeSpaceId(spaceId);
      if (req.url) {
        assertNoPathTraversal(req.url);
      }
      const spaceHeader =
        typeof req.headers['x-wisle-space-id'] === 'string'
          ? req.headers['x-wisle-space-id'].trim()
          : '';
      if (spaceHeader && spaceHeader !== spaceId) {
        throw new AppError({
          code: 'SPACE_MISMATCH',
          status: 403,
          message: `X-Wisle-Space-Id header '${spaceHeader}' does not match route space '${spaceId}'`,
        });
      }
      const headerTenantId =
        typeof req.headers['x-wisle-tenant-id'] === 'string'
          ? req.headers['x-wisle-tenant-id'].trim()
          : '';
      let expectedTenantId: string | undefined = headerTenantId || undefined;
      if (extracted.explicitDataPlane || isDataPlaneJwt(extracted.token)) {
        if (!this.deps.dataPlaneTokens) {
          throw new AppError({
            code: 'DATA_PLANE_TOKEN_INVALID',
            status: 401,
            message: 'Scoped data-plane token validation is not enabled',
          });
        }
        const dpVerified = await this.deps.dataPlaneTokens.verifyToken(extracted.token, {
          spaceId,
          allowedAudiences: ['wisle-data-plane', 'space-mux'],
          endpoint: '/api/remote.mux',
        });
        if (headerTenantId && headerTenantId !== dpVerified.tenantId) {
          throw new AppError({
            code: 'DATA_PLANE_TOKEN_TENANT_MISMATCH',
            status: 403,
            message: 'X-Wisle-Tenant-Id header does not match data-plane token tenant',
          });
        }
        verified = {
          actorUserId: dpVerified.actorUserId,
          sessionId: dpVerified.sessionId,
          activeSpaceId: dpVerified.activeSpaceId,
        };
        expectedTenantId = dpVerified.tenantId;
      } else {
        verified = await this.deps.authService.verifyBearerToken(extracted.token);
      }
      execCtx = this.deps.identityService.resolveExecutionContext(verified.actorUserId, spaceId, {
        requireWrite: true,
        expectedTenantId,
      });
      accountHubActive = Boolean(
        this.deps.liveShare &&
          resolveAccountHubSpaceId(
            verified.actorUserId,
            this.deps.resolveVerifiedAccountHubSpaceId,
            this.deps.identityService,
          ) === spaceId,
      );
      try {
        upstreamDescriptor = await this.deps.runtimeService.ensureUpstreamForSpace(
          verified.actorUserId,
          spaceId,
          { requireWrite: true },
        );
        if (upstreamDescriptor.upstreamBaseUrl) {
          upstreamUrl = `${toWsBaseUrl(upstreamDescriptor.upstreamBaseUrl)}/api/remote.mux`;
          if (!earlyClientErrored && clientWs.readyState === WebSocket.OPEN) {
            rawReleaseStream = this.deps.runtimeService.acquireUpstreamStream(spaceId);
          }
        } else if (
          !(accountHubActive && hasActiveLivePeers(this.deps.liveShare, verified.actorUserId, spaceId))
        ) {
          throw new AppError({
            code: 'RUNTIME_UNAVAILABLE',
            status: 503,
            message: `Space ${spaceId} upstream endpoint unavailable`,
          });
        }
      } catch (upstreamErr) {
        if (
          accountHubActive &&
          (hasActiveLivePeers(this.deps.liveShare, verified.actorUserId, spaceId) ||
            isSandboxPausedError(upstreamErr))
        ) {
          upstreamDescriptor = null;
          upstreamUrl = null;
        } else {
          throw upstreamErr;
        }
      }
    } catch (err) {
      const code =
        err instanceof AppError
          ? err.code === 'RBAC_SPACE_ACCESS_DENIED' ||
            err.code === 'SPACE_MISMATCH' ||
            err.code === 'DATA_PLANE_TOKEN_AUDIENCE_MISMATCH' ||
            err.code === 'DATA_PLANE_TOKEN_SPACE_MISMATCH' ||
            err.code === 'DATA_PLANE_TOKEN_TENANT_MISMATCH' ||
            err.code === 'DATA_PLANE_TOKEN_ENDPOINT_MISMATCH' ||
            err.code === 'DATA_PLANE_TOKEN_REPLAYED'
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

    if (earlyClientErrored || clientWs.readyState !== WebSocket.OPEN) {
      clientWs.off('message', onEarlyClientMessage);
      earlyClientFrames.length = 0;
      releaseStreamOnce();
      return;
    }

    let sessionSet = this.socketsBySession.get(verified.sessionId);
    if (!sessionSet) {
      sessionSet = new Set();
      this.socketsBySession.set(verified.sessionId, sessionSet);
    }
    sessionSet.add(clientWs);

    const downstreamId = `space_mux_${spaceId}_${++this.downstreamSeq}`;
    const liveShare = accountHubActive ? this.deps.liveShare : undefined;
    const upstreamWs = upstreamUrl
      ? new WebSocket(upstreamUrl, {
          headers: {
            'x-wisle-space-id': spaceId,
            'x-wisle-actor-user-id': execCtx.actorUserId,
            'x-wisle-execution-owner-id': execCtx.executionOwnerId,
            'x-wisle-role': execCtx.role,
          },
        })
      : null;

    const pendingClientFrames: Array<{ data: WebSocket.RawData; isBinary: boolean }> = [];
    const openStreams = new Map<string, { endpoint: string; allowManaged: boolean }>();
    const readyEventStreams = new Set<string>();
    const peerStreams = new Map<string, PeerStreamHandle>();
    const workspaceMeta = buildCloudWorkspaceMeta(spaceId, execCtx, this.deps.identityService);
    const targetMeta: CloudTargetMetadata = upstreamDescriptor
      ? resolveCloudExecutionTarget(upstreamDescriptor)
      : {
          targetMode: 'cloud-sandbox',
          executionTarget: { kind: 'sandbox' },
        };
    let lastUpstreamWorkspaces: Record<string, unknown>[] = [];
    let lastCloudPinnedSessionIds: string[] = [];
    let lastCloudArchivedSessionIds: string[] = [];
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

    const unsubCatalog = liveShare
      ? liveShare.subscribeCatalogChanges(
          execCtx.actorUserId,
          spaceId,
          downstreamId,
          (evt) => {
            if (closed || clientWs.readyState !== WebSocket.OPEN) return;

            const wsStreams = getOpenStreams('workspace/follow');
            if (wsStreams.length > 0) {
              const peerCatalog = liveShare.listAggregatedSessions(execCtx.actorUserId, spaceId);
              const mergedPinned = Array.from(
                new Set([...lastCloudPinnedSessionIds, ...peerCatalog.pinnedSessionIds]),
              );
              const mergedArchived = Array.from(
                new Set([...lastCloudArchivedSessionIds, ...peerCatalog.archivedSessionIds]),
              );
              const pushPinned =
                Boolean(evt.pinnedSessionIdsChanged) ||
                evt.kind === 'sync' ||
                evt.kind === 'offline';
              const pushArchived =
                Boolean(evt.archivedSessionIdsChanged) ||
                evt.kind === 'sync' ||
                evt.kind === 'offline';
              for (const { streamId } of wsStreams) {
                for (const ws of evt.workspacesUpsert ?? []) {
                  sendClientJson({
                    type: 'item',
                    streamId,
                    value: { type: 'upsert', workspace: { ...ws, shareSource: 'live-peer' } },
                  });
                }
                const removedWs = [
                  ...(evt.workspacesRemove ?? []),
                  ...(evt.evictedWorkspaceIds ?? []),
                ];
                for (const wsId of removedWs) {
                  sendClientJson({
                    type: 'item',
                    streamId,
                    value: { type: 'remove', workspaceId: wsId },
                  });
                }
                if (pushPinned) {
                  sendClientJson({
                    type: 'item',
                    streamId,
                    value: { type: 'pinned', pinnedSessionIds: mergedPinned },
                  });
                }
                if (pushArchived) {
                  sendClientJson({
                    type: 'item',
                    streamId,
                    value: { type: 'archived', archivedSessionIds: mergedArchived },
                  });
                }
              }
            }

            const eventStreams = getOpenStreams('$events');
            if (eventStreams.length > 0) {
              for (const { streamId } of eventStreams) {
                if (!readyEventStreams.has(streamId)) continue;
                for (const ses of evt.sessionsUpsert ?? []) {
                  sendClientJson({
                    type: 'item',
                    streamId,
                    value: {
                      type: 'emit',
                      event: 'api-session/added',
                      args: [normalizePeerSessionForHarness(ses)],
                    },
                  });
                  if (typeof ses.running === 'boolean') {
                    sendClientJson({
                      type: 'item',
                      streamId,
                      value: {
                        type: 'emit',
                        event: 'api-session/status',
                        args: [ses.sessionId, ses.running],
                      },
                    });
                  }
                  if (evt.kind === 'delta') {
                    sendClientJson({
                      type: 'item',
                      streamId,
                      value: {
                        type: 'emit',
                        event: 'api-session/activity',
                        args: [ses.sessionId],
                      },
                    });
                  }
                }
                const removedSessions = [
                  ...(evt.sessionsRemove ?? []),
                  ...(evt.evictedSessionIds ?? []),
                ];
                for (const sid of removedSessions) {
                  sendClientJson({
                    type: 'item',
                    streamId,
                    value: {
                      type: 'emit',
                      event: 'api-session/removed',
                      args: [sid],
                    },
                  });
                }
              }
            }

            const ctrlStreams = getOpenStreams('session/control');
            if (ctrlStreams.length > 0 && (evt.sessionsUpsert?.length ?? 0) > 0) {
              for (const ses of evt.sessionsUpsert ?? []) {
                const entry = toPeerControlProjectionEntry(ses);
                const vals = (entry.values ?? {}) as Record<string, unknown>;
                const changes = Object.entries(vals).map(([key, val]) => ({ key, val }));
                if (changes.length === 0) continue;
                controlPushSeq += 1;
                for (const { streamId } of ctrlStreams) {
                  sendClientJson({
                    type: 'item',
                    streamId,
                    value: {
                      type: 'projection',
                      sessionId: ses.sessionId,
                      seq: controlPushSeq,
                      changes,
                    },
                  });
                }
              }
            }

            const statusStreams = getOpenStreams('sessionStatus/follow');
            if (statusStreams.length > 0 && (evt.sessionsUpsert?.length ?? 0) > 0) {
              for (const ses of evt.sessionsUpsert ?? []) {
                const statusItem = buildPeerSessionStatusItem(ses);
                if (!statusItem) continue;
                for (const { streamId } of statusStreams) {
                  sendClientJson({
                    type: 'item',
                    streamId,
                    value: {
                      type: 'changed',
                      state: statusItem,
                    },
                  });
                }
              }
            }
          },
        )
      : () => {};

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
            if (!readyEventStreams.has(streamId)) continue;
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
          if (
            wsStreams.length > 0 &&
            summary.workspaceId &&
            !summary.workspaceId.startsWith(SYNTHETIC_CLOUD_WORKSPACE_ID_PREFIX)
          ) {
            const hiddenIds = this.deps.sessionService.getHiddenSessionIds(spaceId);
            const cachedWorkspaces = !upstreamWs
              ? this.deps.sessionService.listSpaceWorkspaces(spaceId)
              : [];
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
                cachedWorkspaces,
                dbSessions,
                hiddenSessionIds: blockedIds,
              });
              if (!allowManaged) {
                lastUpstreamWorkspaces = merged.items;
              }
              const targetWorkspace = merged.items.find(
                (w) => w.workspaceId === summary.workspaceId,
              );
              if (targetWorkspace) {
                sendClientJson({
                  type: 'item',
                  streamId,
                  value: {
                    type: 'upsert',
                    workspace: targetWorkspace,
                  },
                });
              }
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
      unsubCatalog();
      for (const handle of peerStreams.values()) {
        try {
          handle.cancel(closeReason || 'downstream-closed');
        } catch {
          // Ignore peer cancel error
        }
      }
      peerStreams.clear();
      liveShare?.closeDownstreamSocket(downstreamId, closeReason || 'downstream-closed');
      openStreams.clear();
      readyEventStreams.clear();
      this.activeProxies.delete(handleRecord);
      sessionSet?.delete(clientWs);
      if (sessionSet && sessionSet.size === 0) {
        this.socketsBySession.delete(verified.sessionId);
      }
      releaseStreamOnce();

      if (clientWs.readyState === WebSocket.OPEN || clientWs.readyState === WebSocket.CONNECTING) {
        try {
          clientWs.close(closeCode && closeCode >= 1000 ? closeCode : 1000, closeReason);
        } catch {
          // Ignore close error
        }
      }
      if (
        upstreamWs &&
        (upstreamWs.readyState === WebSocket.OPEN || upstreamWs.readyState === WebSocket.CONNECTING)
      ) {
        try {
          upstreamWs.close(1000, 'PROXY_CLOSED');
        } catch {
          // Ignore close error
        }
      }
    };

    if (upstreamWs) {
      upstreamWs.on('open', () => {
        while (pendingClientFrames.length > 0 && upstreamWs.readyState === WebSocket.OPEN) {
          const next = pendingClientFrames.shift()!;
          upstreamWs.send(next.data, { binary: next.isBinary });
        }
      });

      upstreamWs.on('message', (data, isBinary) => {
        this.deps.runtimeService.touchRuntime(spaceId);
        if (clientWs.readyState !== WebSocket.OPEN) return;

        if (isBinary || (!this.deps.sessionService && !liveShare)) {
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
              const hiddenIds = this.deps.sessionService
                ? this.deps.sessionService.getHiddenSessionIds(spaceId)
                : new Set<string>();
              const managedBotIds = this.deps.sessionService
                ? this.deps.sessionService.getManagedBotSessionIds(spaceId)
                : new Set<string>();
              const blockedIds = allowManaged
                ? hiddenIds
                : new Set<string>([...hiddenIds, ...managedBotIds]);
              if (endpoint === '$events' && val.type === 'ready') {
                readyEventStreams.add(root.streamId);
                sendClientJson(root);
                return;
              } else if (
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
                const dbSessions = this.deps.sessionService
                  ? this.deps.sessionService.listSessions(execCtx.actorUserId, spaceId, {
                      includeManagedBots: allowManaged,
                    })
                  : [];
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
                  this.deps.sessionService?.upsertSpaceWorkspaces(spaceId, merged.items);
                  lastUpstreamWorkspaces = merged.items;
                  const cloudPinned = Array.isArray(baselineVal.pinnedSessionIds)
                    ? baselineVal.pinnedSessionIds.filter(
                        (sid): sid is string => typeof sid === 'string' && !blockedIds.has(sid),
                      )
                    : [];
                  lastCloudPinnedSessionIds = cloudPinned;
                  lastCloudArchivedSessionIds = merged.archivedSessionIds;

                  const peerWorkspaces = liveShare
                    ? liveShare.listAggregatedWorkspaces(execCtx.actorUserId, spaceId)
                    : [];
                  const peerCatalog = liveShare
                    ? liveShare.listAggregatedSessions(execCtx.actorUserId, spaceId)
                    : null;
                  baselineVal.items = mergePeerWorkspacesIntoCloud(merged.items, peerWorkspaces);
                  baselineVal.archivedSessionIds = Array.from(
                    new Set([
                      ...merged.archivedSessionIds,
                      ...(peerCatalog?.archivedSessionIds ?? []),
                    ]),
                  );
                  baselineVal.pinnedSessionIds = Array.from(
                    new Set([...cloudPinned, ...(peerCatalog?.pinnedSessionIds ?? [])]),
                  );
                  const existingRemoteScratch = Array.isArray(baselineVal.remoteScratchCwds)
                    ? baselineVal.remoteScratchCwds.filter(
                        (p): p is string => typeof p === 'string' && p.trim().length > 0,
                      )
                    : [];
                  const mergedRemoteScratch = Array.from(
                    new Set([...existingRemoteScratch, ...(peerCatalog?.remoteScratchCwds ?? [])]),
                  );
                  if (mergedRemoteScratch.length > 0) {
                    baselineVal.remoteScratchCwds = mergedRemoteScratch;
                  }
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
                  if (isSyntheticCloudWorkspace(incomingWs, spaceId)) {
                    return;
                  }
                  if (Array.isArray(incomingWs.sessionIds)) {
                    incomingWs.sessionIds = incomingWs.sessionIds.filter(
                      (sid) => typeof sid === 'string' && !blockedIds.has(sid),
                    );
                  }
                  if (typeof incomingWs.shareSource !== 'string' || !incomingWs.shareSource) {
                    incomingWs.shareSource = 'cloud-sandbox';
                  }
                  const incomingId =
                    typeof incomingWs.workspaceId === 'string' ? incomingWs.workspaceId : '';
                  if (incomingId) {
                    const nextList = lastUpstreamWorkspaces.filter(
                      (w) => w.workspaceId !== incomingId,
                    );
                    nextList.push(incomingWs);
                    lastUpstreamWorkspaces = nextList;
                    this.deps.sessionService?.upsertSpaceWorkspaces(spaceId, [incomingWs]);
                  }
                  sendClientJson(root);
                  return;
                }
                if (val.type === 'remove' && typeof val.workspaceId === 'string') {
                  if (val.workspaceId.startsWith(SYNTHETIC_CLOUD_WORKSPACE_ID_PREFIX)) {
                    return;
                  }
                  lastUpstreamWorkspaces = lastUpstreamWorkspaces.filter(
                    (w) => w.workspaceId !== val.workspaceId,
                  );
                  this.deps.sessionService?.deleteSpaceWorkspace(spaceId, val.workspaceId);
                  sendClientJson(root);
                  return;
                }
                if (val.type === 'pinned' && Array.isArray(val.pinnedSessionIds)) {
                  const cloudPinned = val.pinnedSessionIds.filter(
                    (sid): sid is string => typeof sid === 'string' && !blockedIds.has(sid),
                  );
                  lastCloudPinnedSessionIds = cloudPinned;
                  const peerPinned = liveShare
                    ? liveShare.listAggregatedSessions(execCtx.actorUserId, spaceId)
                        .pinnedSessionIds
                    : [];
                  val.pinnedSessionIds = Array.from(new Set([...cloudPinned, ...peerPinned]));
                  sendClientJson(root);
                  return;
                }
                if (val.type === 'archived' && Array.isArray(val.archivedSessionIds)) {
                  const cloudArchived = val.archivedSessionIds.filter(
                    (sid): sid is string => typeof sid === 'string' && !blockedIds.has(sid),
                  );
                  lastCloudArchivedSessionIds = cloudArchived;
                  const peerArchived = liveShare
                    ? liveShare.listAggregatedSessions(execCtx.actorUserId, spaceId)
                        .archivedSessionIds
                    : [];
                  val.archivedSessionIds = Array.from(new Set([...cloudArchived, ...peerArchived]));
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
                  if (this.deps.sessionService) {
                    const dbSessions = this.deps.sessionService.listSessions(
                      execCtx.actorUserId,
                      spaceId,
                      { includeManagedBots: allowManaged },
                    );
                    for (const dbView of dbSessions) {
                      if (
                        !blockedIds.has(dbView.sessionId) &&
                        !Object.prototype.hasOwnProperty.call(projections, dbView.sessionId)
                      ) {
                        projections[dbView.sessionId] = toControlProjectionEntry(dbView);
                      }
                    }
                  }
                  if (liveShare) {
                    const peerCatalog = liveShare.listAggregatedSessions(
                      execCtx.actorUserId,
                      spaceId,
                    );
                    for (const peerSes of peerCatalog.sessions) {
                      if (
                        peerSes.sessionId &&
                        !Object.prototype.hasOwnProperty.call(projections, peerSes.sessionId)
                      ) {
                        projections[peerSes.sessionId] = toPeerControlProjectionEntry(peerSes);
                      }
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
                  val.type === 'changed' &&
                  val.state &&
                  typeof val.state === 'object' &&
                  !Array.isArray(val.state)
                ) {
                  const stateObj = val.state as Record<string, unknown>;
                  if (typeof stateObj.sessionId === 'string' && blockedIds.has(stateObj.sessionId)) {
                    return;
                  }
                  sendClientJson(root);
                  return;
                }
                if (val.type === 'baseline') {
                  const cloudItems: unknown[] = [];
                  if (Array.isArray(val.items)) {
                    cloudItems.push(...val.items);
                  }
                  const legacyStatusesObj =
                    val.value &&
                    typeof val.value === 'object' &&
                    !Array.isArray(val.value) &&
                    (val.value as Record<string, unknown>).statuses &&
                    typeof (val.value as Record<string, unknown>).statuses === 'object' &&
                    !Array.isArray((val.value as Record<string, unknown>).statuses)
                      ? ((val.value as Record<string, unknown>).statuses as Record<string, unknown>)
                      : val.statuses && typeof val.statuses === 'object' && !Array.isArray(val.statuses)
                        ? (val.statuses as Record<string, unknown>)
                        : null;
                  if (legacyStatusesObj) {
                    for (const bid of blockedIds) {
                      delete legacyStatusesObj[bid];
                    }
                    if (cloudItems.length === 0) {
                      for (const [sid, rawEntry] of Object.entries(legacyStatusesObj)) {
                        if (blockedIds.has(sid)) continue;
                        if (rawEntry && typeof rawEntry === 'object' && !Array.isArray(rawEntry)) {
                          cloudItems.push({ ...(rawEntry as Record<string, unknown>), sessionId: sid });
                        } else {
                          cloudItems.push({ sessionId: sid, status: rawEntry });
                        }
                      }
                    }
                  }
                  const peerItems = collectPeerSessionStatusItems(
                    liveShare,
                    execCtx.actorUserId,
                    spaceId,
                  );
                  const mergedItems = mergeSessionStatusItems(cloudItems, peerItems, blockedIds);
                  val.items = mergedItems;
                  if (val.value && typeof val.value === 'object' && !Array.isArray(val.value)) {
                    delete val.value;
                  }
                  sendClientJson(root);
                  return;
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
    }

    const forwardToUpstream = (data: WebSocket.RawData, isBinary: boolean) => {
      if (closed || !upstreamWs) return;
      if (upstreamWs.readyState === WebSocket.OPEN) {
        upstreamWs.send(data, { binary: isBinary });
      } else if (upstreamWs.readyState === WebSocket.CONNECTING) {
        pendingClientFrames.push({ data, isBinary });
      }
    };

    const emitPeerOnlyBaseline = (streamId: string, endpoint: string, allowManaged: boolean) => {
      if (!liveShare) return;
      const hiddenIds = this.deps.sessionService
        ? this.deps.sessionService.getHiddenSessionIds(spaceId)
        : new Set<string>();
      const managedBotIds = this.deps.sessionService
        ? this.deps.sessionService.getManagedBotSessionIds(spaceId)
        : new Set<string>();
      const blockedIds = allowManaged
        ? hiddenIds
        : new Set<string>([...hiddenIds, ...managedBotIds]);

      if (endpoint === '$events') {
        readyEventStreams.add(streamId);
        sendClientJson({
          type: 'item',
          streamId,
          value: {
            type: 'ready',
            clientId: `cloud_${spaceId}`,
            host: { home: `/wisle/spaces/${spaceId}` },
          },
        });
        const seenSessionIds = new Set<string>();
        if (this.deps.sessionService) {
          const dbSessions = this.deps.sessionService.listSessions(execCtx.actorUserId, spaceId, {
            includeManagedBots: allowManaged,
          });
          for (const dbView of dbSessions) {
            if (blockedIds.has(dbView.sessionId) || seenSessionIds.has(dbView.sessionId)) continue;
            seenSessionIds.add(dbView.sessionId);
            sendClientJson({
              type: 'item',
              streamId,
              value: {
                type: 'emit',
                event: 'api-session/added',
                args: [toHarnessSessionSummary(dbView, targetMeta)],
              },
            });
          }
        }
        const peerCatalog = liveShare.listAggregatedSessions(execCtx.actorUserId, spaceId);
        for (const peerSes of peerCatalog.sessions) {
          if (!peerSes.sessionId || seenSessionIds.has(peerSes.sessionId)) continue;
          seenSessionIds.add(peerSes.sessionId);
          sendClientJson({
            type: 'item',
            streamId,
            value: {
              type: 'emit',
              event: 'api-session/added',
              args: [normalizePeerSessionForHarness(peerSes)],
            },
          });
        }
      } else if (endpoint === 'workspace/follow') {
        const dbSessions = this.deps.sessionService
          ? this.deps.sessionService.listSessions(execCtx.actorUserId, spaceId, {
              includeManagedBots: allowManaged,
            })
          : [];
        const cachedWorkspaces = this.deps.sessionService
          ? this.deps.sessionService.listSpaceWorkspaces(spaceId)
          : [];
        const merged = mergeCloudWorkspaceState({
          meta: workspaceMeta,
          rawItems: [],
          cachedWorkspaces,
          dbSessions,
          hiddenSessionIds: blockedIds,
        });
        lastUpstreamWorkspaces = merged.items;
        lastCloudArchivedSessionIds = merged.archivedSessionIds;
        const peerWorkspaces = liveShare.listAggregatedWorkspaces(execCtx.actorUserId, spaceId);
        const peerCatalog = liveShare.listAggregatedSessions(execCtx.actorUserId, spaceId);
        sendClientJson({
          type: 'item',
          streamId,
          value: {
            type: 'baseline',
            value: {
              items: mergePeerWorkspacesIntoCloud(merged.items, peerWorkspaces),
              archivedSessionIds: Array.from(
                new Set([...merged.archivedSessionIds, ...peerCatalog.archivedSessionIds]),
              ),
              pinnedSessionIds: Array.from(new Set(peerCatalog.pinnedSessionIds)),
              ...(peerCatalog.remoteScratchCwds.length > 0
                ? { remoteScratchCwds: peerCatalog.remoteScratchCwds }
                : {}),
            },
          },
        });
      } else if (endpoint === 'session/control') {
        const projections: Record<string, unknown> = {};
        if (this.deps.sessionService) {
          const dbSessions = this.deps.sessionService.listSessions(execCtx.actorUserId, spaceId, {
            includeManagedBots: allowManaged,
          });
          for (const dbView of dbSessions) {
            if (!blockedIds.has(dbView.sessionId)) {
              projections[dbView.sessionId] = toControlProjectionEntry(dbView);
            }
          }
        }
        const peerCatalog = liveShare.listAggregatedSessions(execCtx.actorUserId, spaceId);
        for (const peerSes of peerCatalog.sessions) {
          if (peerSes.sessionId) {
            projections[peerSes.sessionId] = toPeerControlProjectionEntry(peerSes);
          }
        }
        sendClientJson({
          type: 'item',
          streamId,
          value: { type: 'baseline', value: { projections } },
        });
      } else if (endpoint === 'sessionStatus/follow') {
        const cloudItems: Record<string, unknown>[] = [];
        if (this.deps.sessionService) {
          const dbSessions = this.deps.sessionService.listSessions(execCtx.actorUserId, spaceId, {
            includeManagedBots: allowManaged,
          });
          for (const dbView of dbSessions) {
            if (blockedIds.has(dbView.sessionId)) continue;
            if (dbView.running) {
              cloudItems.push({
                sessionId: dbView.sessionId,
                running: true,
              });
            }
          }
        }
        const peerItems = collectPeerSessionStatusItems(liveShare, execCtx.actorUserId, spaceId);
        const items = mergeSessionStatusItems(cloudItems, peerItems, blockedIds);
        sendClientJson({
          type: 'item',
          streamId,
          value: { type: 'baseline', items },
        });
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
                const peerTarget = findPeerIdInParams(payloadObj, { mode: 'all' });
                if (peerTarget) {
                  if (!liveShare) {
                    sendClientJson({
                      type: 'error',
                      streamId: msg.streamId,
                      error: {
                        code: 'CLOUD_SHARE_SPACE_MISMATCH',
                        message: 'Live peer streams are only permitted in personal Account Hub space',
                      },
                    });
                    return;
                  }
                  const clientStreamId = msg.streamId;
                  try {
                    const handle = liveShare.openPeerStream(
                      {
                        actorUserId: execCtx.actorUserId,
                        spaceId,
                        machineId: peerTarget.parsed.machineId,
                        downstreamId,
                        endpoint: msg.endpoint,
                        payload: stripClientActorIdentity(payloadObj),
                        streamId: clientStreamId,
                      },
                      {
                        onItem: (frame) => {
                          sendClientJson({
                            type: 'item',
                            streamId: clientStreamId,
                            value: frame.value,
                          });
                        },
                        onEnd: (frame) => {
                          peerStreams.delete(clientStreamId);
                          openStreams.delete(clientStreamId);
                          sendClientJson({
                            type: 'end',
                            streamId: clientStreamId,
                            ...(frame.reason ? { reason: frame.reason } : {}),
                          });
                        },
                        onError: (frame) => {
                          peerStreams.delete(clientStreamId);
                          openStreams.delete(clientStreamId);
                          sendClientJson({
                            type: 'error',
                            streamId: clientStreamId,
                            error: frame.error,
                          });
                        },
                      },
                    );
                    peerStreams.set(clientStreamId, handle);
                    openStreams.set(clientStreamId, { endpoint: msg.endpoint, allowManaged: false });
                  } catch (err) {
                    sendClientJson({
                      type: 'error',
                      streamId: clientStreamId,
                      error: {
                        code: err instanceof AppError ? err.code : 'STREAM_OPEN_FAILED',
                        message: err instanceof Error ? err.message : 'Failed to open peer stream',
                        details: { originMachineId: peerTarget.parsed.machineId },
                      },
                    });
                  }
                  return;
                }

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
                if (!upstreamWs) {
                  emitPeerOnlyBaseline(msg.streamId, msg.endpoint, allowManaged);
                  return;
                }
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
                readyEventStreams.delete(msg.streamId);
                const existingPeer = peerStreams.get(msg.streamId);
                if (existingPeer) {
                  peerStreams.delete(msg.streamId);
                  try {
                    existingPeer.cancel('client-cancel');
                  } catch {
                    // ignore
                  }
                  liveShare?.cancelPeerStream(existingPeer.streamId, 'client-cancel');
                  return;
                }
                if (!upstreamWs) {
                  return;
                }
              }
            }
          }
        } catch {
          // Ignore non-JSON frames when tracking open streams
        }
      }
      if (upstreamWs) {
        this.deps.runtimeService.touchRuntime(spaceId);
      }
      if (followSessionToMaterialize && upstreamDescriptor?.upstreamBaseUrl) {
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

    clientWs.off('error', onEarlyClientError);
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
