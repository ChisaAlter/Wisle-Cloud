import type { IncomingMessage } from 'node:http';
import { Hono, type Context, type MiddlewareHandler } from 'hono';
import WebSocket from 'ws';
import { AppError } from '../../shared/errors.js';
import { readBodyWithLimit, type AppEnv } from '../../shared/http.js';
import { extractBearerToken } from '../auth/middleware.js';
import type { AuthService } from '../auth/service.js';
import type { ExecutionContext, IdentityService } from '../identity/service.js';
import type { SpaceRuntimeService } from './sandbox-driver.js';
import { assertSafeSpaceId } from './self-hosted-runner.js';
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
  '/api/session/projections',
  '/api/session/search',
  '/api/workspace/list',
]);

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

function toHarnessSessionSummary(view: SpaceSessionView) {
  const blank = view.projections?.values?.sessionListMetadata?.blank ?? false;
  return {
    sessionId: view.sessionId,
    updatedAt: view.updatedAtMs,
    agentAvailable: true,
    formatStatus: 'current' as const,
    running: view.running,
    blank,
    ...(view.workspaceId ? { workspaceId: view.workspaceId } : {}),
    projections: {
      kind: 'sequenced' as const,
      asOfSeq: 0,
      values: {
        title: view.projections?.values?.title ?? view.title,
        sessionListMetadata: { blank },
      },
    },
  };
}

function toControlProjectionEntry(view: SpaceSessionView) {
  const blank = view.projections?.values?.sessionListMetadata?.blank ?? false;
  return {
    asOfSeq: 0,
    values: {
      title: view.projections?.values?.title ?? view.title,
      sessionListMetadata: { blank },
    },
  };
}

function toHarnessSummaryFromMuxPayload(payload: Record<string, unknown>) {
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
  return {
    sessionId,
    updatedAt,
    agentAvailable: true,
    formatStatus: 'current' as const,
    running: Boolean(payload.running),
    blank,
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
}): {
  items: Record<string, unknown>[];
  archivedSessionIds: string[];
  defaultWorkspace: Record<string, unknown>;
} {
  const { meta, rawItems, rawArchivedIds = [], dbSessions } = params;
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
        if (typeof sid === 'string' && sid && !seenWsIds.has(sid)) {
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
    if (typeof sid === 'string' && sid && !claimedByOther.has(sid) && !seenDefaultIds.has(sid)) {
      seenDefaultIds.add(sid);
      candidateIds.push(sid);
    }
  }
  for (const dbView of sortedDb) {
    if (!claimedByOther.has(dbView.sessionId) && !seenDefaultIds.has(dbView.sessionId)) {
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
    if (typeof sid === 'string' && sid && !seenArchived.has(sid)) {
      seenArchived.add(sid);
      archivedSessionIds.push(sid);
    }
  }
  for (const dbView of sortedDb) {
    if (dbView.archived && !seenArchived.has(dbView.sessionId)) {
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
): unknown[] {
  const byId = new Map<string, Record<string, unknown>>();
  const extras: unknown[] = [];

  for (const item of upstreamItems) {
    if (item && typeof item === 'object' && !Array.isArray(item)) {
      const rec = item as Record<string, unknown>;
      if (typeof rec.sessionId === 'string' && rec.sessionId.length > 0) {
        byId.set(rec.sessionId, rec);
        continue;
      }
    }
    extras.push(item);
  }

  for (const dbView of dbSessions) {
    if (!byId.has(dbView.sessionId)) {
      byId.set(dbView.sessionId, toHarnessSessionSummary(dbView));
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
  upstreamRes: Response;
  resHeaders: Headers;
}): Promise<Response> {
  const {
    sessionService,
    identityService,
    execCtx,
    spaceId,
    targetUrl,
    requestBody,
    upstreamRes,
    resHeaders,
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
  const dbSessions = sessionService.listSessions(actorUserId, spaceId);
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

  if (targetPath === '/api/session/list' && targetObj && Array.isArray(targetObj.items)) {
    targetObj.items = mergeSessionSummaryLists(targetObj.items, dbSessions);
  } else if (
    targetPath === '/api/session/projections' &&
    rpcResult &&
    rpcResult.ok === true &&
    rpcResult.value === null
  ) {
    const reqJson = parseJsonBytes(requestBody);
    const params = extractHarnessRequestParams(reqJson);
    const requestedSessionId =
      typeof params?.sessionId === 'string' ? params.sessionId : '';
    const dbMatch = dbSessions.find((s) => s.sessionId === requestedSessionId);
    if (dbMatch) {
      rpcResult.value = toHarnessSessionSummary(dbMatch).projections;
    }
  } else if (targetPath === '/api/session/search' && targetObj && Array.isArray(targetObj.items)) {
    const reqJson = parseJsonBytes(requestBody);
    const params = extractHarnessRequestParams(reqJson);
    const query =
      typeof params?.query === 'string' ? params.query.trim().toLowerCase() : '';
    const byId = new Map<string, Record<string, unknown>>();
    for (const item of targetObj.items) {
      if (item && typeof item === 'object' && !Array.isArray(item)) {
        const rec = item as Record<string, unknown>;
        if (typeof rec.sessionId === 'string') {
          byId.set(rec.sessionId, rec);
        }
      }
    }
    for (const dbView of dbSessions) {
      if (byId.has(dbView.sessionId)) continue;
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

    const targetPath = new URL(targetUrl).pathname;
    const contentType = (upstreamRes.headers.get('content-type') ?? '').toLowerCase();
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
        upstreamRes,
        resHeaders,
      });
    }

    return new Response(upstreamRes.body, {
      status: upstreamRes.status,
      headers: resHeaders,
    });
  };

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
    const extracted = this.extractJwt(req);
    if (extracted.rejectedQuery || !extracted.token) {
      clientWs.close(4001, extracted.rejectedQuery ? 'JWT_IN_QUERY_FORBIDDEN' : 'UNAUTHORIZED');
      return;
    }

    let verified: { actorUserId: string; sessionId: string; activeSpaceId: string };
    let execCtx: ReturnType<IdentityService['resolveExecutionContext']>;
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
      const descriptor = await this.deps.runtimeService.ensureUpstreamForSpace(
        verified.actorUserId,
        spaceId,
        { requireWrite: true },
      );
      if (!descriptor.upstreamBaseUrl) {
        throw new AppError({
          code: 'RUNTIME_UNAVAILABLE',
          status: 503,
          message: `Space ${spaceId} upstream endpoint unavailable`,
        });
      }
      upstreamUrl = `${toWsBaseUrl(descriptor.upstreamBaseUrl)}/api/remote.mux`;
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
      if (clientWs.readyState === WebSocket.OPEN || clientWs.readyState === WebSocket.CONNECTING) {
        clientWs.close(code, reason);
      }
      return;
    }

    if (clientWs.readyState !== WebSocket.OPEN) {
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
    const openStreams = new Map<string, string>();
    const workspaceMeta = buildCloudWorkspaceMeta(spaceId, execCtx, this.deps.identityService);
    const defaultWsId = `${DEFAULT_CLOUD_WORKSPACE_ID_PREFIX}${spaceId}`;
    let lastUpstreamWorkspaces: Record<string, unknown>[] = [];
    let controlPushSeq = 1;
    let closed = false;

    const getOpenStreamIds = (endpoint: string): string[] => {
      const ids: string[] = [];
      for (const [streamId, subEndpoint] of openStreams.entries()) {
        if (subEndpoint === endpoint) ids.push(streamId);
      }
      return ids;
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

          const summary = toHarnessSummaryFromMuxPayload(payload);
          if (!summary.sessionId) return;

          for (const streamId of getOpenStreamIds('$events')) {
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

          const wsStreamIds = getOpenStreamIds('workspace/follow');
          if (wsStreamIds.length > 0) {
            const dbSessions = this.deps.sessionService.listSessions(execCtx.actorUserId, spaceId);
            const merged = mergeCloudWorkspaceState({
              meta: workspaceMeta,
              rawItems: lastUpstreamWorkspaces,
              dbSessions,
            });
            lastUpstreamWorkspaces = merged.items;
            for (const streamId of wsStreamIds) {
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

          const ctrlStreamIds = getOpenStreamIds('session/control');
          if (ctrlStreamIds.length > 0) {
            controlPushSeq += 1;
            for (const streamId of ctrlStreamIds) {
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
            const endpoint = openStreams.get(root.streamId);
            const val = root.value as Record<string, unknown>;
            if (endpoint === 'workspace/follow') {
              const dbSessions = this.deps.sessionService.listSessions(execCtx.actorUserId, spaceId);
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
                  });
                  lastUpstreamWorkspaces = merged.items;
                  val.workspace = merged.defaultWorkspace;
                }
                sendClientJson(root);
                return;
              }
            } else if (
              endpoint === 'session/control' &&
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
              const dbSessions = this.deps.sessionService.listSessions(execCtx.actorUserId, spaceId);
              for (const dbView of dbSessions) {
                if (!Object.prototype.hasOwnProperty.call(projections, dbView.sessionId)) {
                  projections[dbView.sessionId] = toControlProjectionEntry(dbView);
                }
              }
              sendClientJson(root);
              return;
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

    clientWs.on('message', (data, isBinary) => {
      if (!this.deps.authService.isSessionActive(verified.sessionId)) {
        cleanup(4001, 'SESSION_REVOKED');
        return;
      }
      if (!isBinary && this.deps.sessionService) {
        try {
          const parsed = JSON.parse(rawDataToUtf8(data)) as unknown;
          if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
            const msg = parsed as Record<string, unknown>;
            if (typeof msg.streamId === 'string' && msg.streamId) {
              if (msg.type === 'open' && typeof msg.endpoint === 'string') {
                openStreams.set(msg.streamId, msg.endpoint);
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
      if (upstreamWs.readyState === WebSocket.OPEN) {
        upstreamWs.send(data, { binary: isBinary });
      } else if (upstreamWs.readyState === WebSocket.CONNECTING) {
        pendingClientFrames.push({ data, isBinary });
      }
    });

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
