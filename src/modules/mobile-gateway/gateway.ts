import type { IncomingMessage } from 'node:http';
import WebSocket from 'ws';
import { z } from 'zod';
import type { WisleCloudConfig } from '../../config.js';
import { AppError } from '../../shared/errors.js';
import type { AuthService } from '../auth/service.js';
import type { CredentialsService } from '../credentials/service.js';
import type { DevicesService } from '../devices/service.js';
import type { IdentityService, SpaceRole } from '../identity/service.js';
import type { ConfirmationService } from '../runtime/confirmation-service.js';
import type {
  SandboxInstanceDescriptor,
  SpaceRuntimeService,
} from '../runtime/sandbox-driver.js';
import type { SpaceSessionService } from '../runtime/session-service.js';
import {
  GIT_TUNNEL_ACTIONS,
  GIT_WRITE_ACTIONS,
  HOST_RPC_METHODS,
  HOST_WRITE_METHODS,
  mapGitActionToDeviceMethod,
  slimSessionListItems,
} from './whitelist.js';

export type CloudGitExecutor = (input: {
  spaceId: string;
  actorUserId: string;
  executionOwnerId: string;
  action: string;
  cwd: string;
  payload?: unknown;
}) => Promise<unknown>;

export interface SpaceUpstreamBridge {
  invokeHostRpc(input: {
    upstreamBaseUrl: string;
    spaceId: string;
    actorUserId: string;
    executionOwnerId: string;
    role: SpaceRole;
    method: string;
    payload?: unknown;
  }): Promise<unknown>;
  invokeGitRpc(input: {
    upstreamBaseUrl: string;
    spaceId: string;
    actorUserId: string;
    executionOwnerId: string;
    role: SpaceRole;
    action: string;
    cwd: string;
    payload?: unknown;
  }): Promise<unknown>;
  subscribeMux(input: {
    upstreamBaseUrl: string;
    spaceId: string;
    actorUserId: string;
    executionOwnerId: string;
    role: SpaceRole;
    onFrame: (frame: {
      rpcId: string;
      envelope: { type: 'server-request'; rpcId: string; payload: Record<string, unknown> };
    }) => void;
    onError?: (err: Error) => void;
  }): () => void;
}

const InboundFrameSchema = z.discriminatedUnion('type', [
  z.object({
    type: z.literal('mobile.auth'),
    token: z.string().min(1),
    spaceId: z.string().min(1).optional(),
  }),
  z.object({
    type: z.literal('mobile.space.select'),
    requestId: z.string().min(1),
    spaceId: z.string().min(1),
  }),
  z.object({
    type: z.literal('mobile.ping'),
    seq: z.number().int().optional(),
  }),
  z.object({
    type: z.literal('dshd.host.rpc.request'),
    requestId: z.string().min(1),
    method: z.string().min(1),
    payload: z.unknown().optional(),
    spaceId: z.string().min(1).optional(),
  }),
  z.object({
    type: z.literal('dshd.git.rpc.request'),
    requestId: z.string().min(1),
    action: z.string().min(1),
    cwd: z.string(),
    payload: z.unknown().optional(),
    spaceId: z.string().min(1).optional(),
  }),
  z.object({
    type: z.literal('dshd.host.mux.subscribe'),
    requestId: z.string().min(1),
    spaceId: z.string().min(1).optional(),
  }),
  z.object({
    type: z.literal('dshd.host.mux.unsubscribe'),
    requestId: z.string().min(1),
  }),
]);

export interface MobileGatewayDeps {
  config: WisleCloudConfig;
  authService: AuthService;
  identityService: IdentityService;
  credentialsService: CredentialsService;
  devicesService: DevicesService;
  runtimeService: SpaceRuntimeService;
  confirmationService: ConfirmationService;
  sessionService: SpaceSessionService;
  cloudGitExecutor?: CloudGitExecutor;
  upstreamBridge?: SpaceUpstreamBridge;
}

function toWsBaseUrl(httpBaseUrl: string): string {
  const parsed = new URL(httpBaseUrl);
  parsed.protocol = parsed.protocol === 'https:' ? 'wss:' : 'ws:';
  return parsed.toString().replace(/\/+$/, '');
}

function isChunkPayload(obj: unknown): boolean {
  if (!obj || typeof obj !== 'object') return false;
  const rec = obj as Record<string, unknown>;
  if (rec.type === 'assistant/chunk') return true;
  if (rec.payload && typeof rec.payload === 'object') {
    const inner = rec.payload as Record<string, unknown>;
    if (inner.type === 'assistant/chunk') return true;
  }
  if (rec.envelope && typeof rec.envelope === 'object') {
    const env = rec.envelope as Record<string, unknown>;
    if (env.payload && typeof env.payload === 'object') {
      if ((env.payload as Record<string, unknown>).type === 'assistant/chunk') return true;
    }
  }
  return false;
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function readNonEmptyString(value: unknown): string | null {
  if (typeof value !== 'string') return null;
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : null;
}

const PENDING_APPROVAL_RPC_ID_RE = /^cloud::[^:]+::pending::(.+)$/;

type ApprovalRespondDecision = 'allowed-once' | 'rejected' | 'snooze';

export function parseApprovalRespondPayload(payloadObj: Record<string, unknown>): {
  approvalId: string;
  decision: ApprovalRespondDecision;
} {
  const nestedValue = isPlainRecord(payloadObj.value) ? payloadObj.value : null;

  let approvalId =
    readNonEmptyString(nestedValue?.approvalId) ?? readNonEmptyString(payloadObj.approvalId);
  if (!approvalId) {
    const rpcId = readNonEmptyString(payloadObj.rpcId);
    const pendingMatch = rpcId ? PENDING_APPROVAL_RPC_ID_RE.exec(rpcId) : null;
    approvalId = readNonEmptyString(pendingMatch?.[1]);
  }
  if (!approvalId) {
    throw new AppError({
      code: 'VALIDATION_ERROR',
      status: 400,
      message: 'approvalId is required for approval respond',
    });
  }

  const decisionRaw =
    readNonEmptyString(nestedValue?.outcome) ??
    readNonEmptyString(nestedValue?.decision) ??
    readNonEmptyString(payloadObj.decision) ??
    readNonEmptyString(payloadObj.outcome) ??
    readNonEmptyString(payloadObj.value);

  let decision: ApprovalRespondDecision;
  if (decisionRaw === 'allowed-once' || decisionRaw === 'allow') {
    decision = 'allowed-once';
  } else if (decisionRaw === 'snooze') {
    decision = 'snooze';
  } else if (decisionRaw === 'rejected' || decisionRaw === 'reject' || decisionRaw === 'deny') {
    decision = 'rejected';
  } else {
    throw new AppError({
      code: 'VALIDATION_ERROR',
      status: 400,
      message: `Unsupported approval decision: ${decisionRaw ?? '<missing>'}`,
    });
  }

  return { approvalId, decision };
}

const REQUEST_WRAPPED_MOBILE_METHODS = new Set([
  'session.create',
  'session.search',
  'session.rename',
  'session.fork',
  'session.delete',
  'session.selectModel',
  'session.prompt',
  'session.attachment',
  'session.updateQueue',
  'session.cancel',
  'session.projections',
  'workspace.create',
  'workspace.rename',
  'workspace.delete',
  'workspace.insertBefore',
  'workspace.insertSessionBefore',
  'workspace.archiveSession',
  'workspace.unarchiveSession',
  'subagent.prompt',
  'skill.list',
  'skillInventory.list',
  'skillInventory.get',
  'skillInventory.create',
  'skillInventory.update',
  'skillInventory.delete',
  'skillInventory.setInvocation',
  'skillInventory.searchHub',
  'skillInventory.installHub',
  'mcpServers.upsert',
  'mcpServers.delete',
  'mcpServers.setEnabled',
  'mcpServers.retry',
  'mcpServers.test',
  'mcpServers.authorize',
]);

const EMPTY_ARGS_MOBILE_METHODS = new Set([
  'session.models',
  'llm.models',
  'agentPreset.list',
  'mcpServers.list',
  'pluginInventory.list',
  'pluginManager.listPlugins',
  'pluginManager.listBundles',
  'pluginManager.registries',
  'llm.providers',
  'settings.describe',
  'account.getState',
  'account.hasRunningAccountTasks',
]);

function translateMobileRpcToHarness(
  rawMethod: string,
  rawPayload: unknown,
): { endpoint: string; payload: Record<string, unknown> } {
  let endpoint: string;
  if (rawMethod === 'session.history' || rawMethod === 'subagent.history') {
    endpoint = 'session/page';
  } else if (rawMethod === 'session.models' || rawMethod === 'llm.models') {
    endpoint = 'session/modelCatalog';
  } else if (rawMethod === 'llm.providers') {
    endpoint = 'llm/listProviders';
  } else if (rawMethod === 'host.listDirectory') {
    endpoint = 'directoryPicker/list';
  } else if (rawMethod === 'host.createDirectory') {
    endpoint = 'directoryPicker/createDirectory';
  } else if (rawMethod === 'subagent.interrupt') {
    endpoint = 'subagent/interruptByUser';
  } else {
    endpoint = rawMethod.includes('/') ? rawMethod : rawMethod.replace('.', '/');
  }

  const flat = isPlainRecord(rawPayload) ? rawPayload : {};
  if (rawMethod === 'workspace.list') {
    return { endpoint, payload: flat };
  }
  const keys = Object.keys(flat);
  if (keys.length === 1 && isPlainRecord(flat.args)) {
    return { endpoint, payload: { args: flat.args } };
  }

  if (rawMethod === 'session.list') {
    return { endpoint, payload: { args: { _request: flat } } };
  }
  if (EMPTY_ARGS_MOBILE_METHODS.has(rawMethod)) {
    return { endpoint, payload: { args: {} } };
  }
  if (rawMethod === 'session.history' || rawMethod === 'subagent.history') {
    const request: Record<string, unknown> = {};
    if (isPlainRecord(flat.address)) {
      request.address = flat.address;
    } else if (typeof flat.sessionId === 'string' && flat.sessionId) {
      request.address = { kind: 'session', sessionId: flat.sessionId };
    }
    if (flat.maxMessages !== undefined) request.maxMessages = flat.maxMessages;
    if (flat.beforeSeq !== undefined) request.beforeSeq = flat.beforeSeq;
    if (flat.throughSeq !== undefined) request.throughSeq = flat.throughSeq;
    if (flat.turnWindow !== undefined) request.turnWindow = flat.turnWindow;
    return { endpoint, payload: { args: { request } } };
  }
  if (REQUEST_WRAPPED_MOBILE_METHODS.has(rawMethod)) {
    return { endpoint, payload: { args: { request: flat } } };
  }
  if (rawMethod === 'credentials.describe') {
    return { endpoint, payload: { args: { refs: Array.isArray(flat.refs) ? flat.refs : [] } } };
  }
  if (rawMethod === 'credentials.set') {
    return { endpoint, payload: { args: { ref: flat.ref, value: flat.value } } };
  }
  if (rawMethod === 'credentials.unset') {
    return { endpoint, payload: { args: { ref: flat.ref } } };
  }
  if (rawMethod === 'host.listDirectory') {
    return {
      endpoint,
      payload: { args: { path: typeof flat.path === 'string' ? flat.path : undefined } },
    };
  }
  if (rawMethod === 'host.createDirectory') {
    return { endpoint, payload: { args: { path: flat.path, name: flat.name } } };
  }
  if (rawMethod === 'subagent.interrupt') {
    return {
      endpoint,
      payload: { args: { childSessionId: flat.childSessionId ?? flat.sessionId } },
    };
  }
  return { endpoint, payload: { args: flat } };
}

function createDefaultSpaceUpstreamBridge(): SpaceUpstreamBridge {
  let upstreamSeq = 0;

  return {
    async invokeHostRpc(input) {
      const headers = {
        'content-type': 'application/json',
        'x-wisle-space-id': input.spaceId,
        'x-wisle-actor-user-id': input.actorUserId,
        'x-wisle-execution-owner-id': input.executionOwnerId,
        'x-wisle-role': input.role,
      };
      const base = input.upstreamBaseUrl.replace(/\/+$/, '');
      const legacyUrl = `${base}/api/host/rpc`;
      const res = await fetch(legacyUrl, {
        method: 'POST',
        headers,
        body: JSON.stringify({
          method: input.method,
          payload: input.payload ?? {},
          spaceId: input.spaceId,
          actorUserId: input.actorUserId,
          executionOwnerId: input.executionOwnerId,
          role: input.role,
        }),
      });

      if (res.status === 404) {
        const translated = translateMobileRpcToHarness(input.method, input.payload);
        const endpoint = translated.endpoint;
        const rpcId = `mob_rpc_${++upstreamSeq}`;
        const harnessUrl = `${base}/api/${endpoint}`;
        const harnessRes = await fetch(harnessUrl, {
          method: 'POST',
          headers,
          body: JSON.stringify({
            type: 'client-request',
            rpcId,
            method: endpoint,
            payload: translated.payload,
          }),
        });
        const harnessRaw = (await harnessRes.json().catch(() => ({}))) as Record<string, unknown>;
        if (!harnessRes.ok) {
          const errMsg =
            typeof harnessRaw.error === 'string'
              ? harnessRaw.error
              : `Upstream Harness RPC ${endpoint} failed (${harnessRes.status})`;
          throw new AppError({
            code: 'RUNTIME_UNAVAILABLE',
            status: harnessRes.status >= 400 ? harnessRes.status : 502,
            message: errMsg,
          });
        }
        if (
          harnessRaw.type === 'server-response' &&
          harnessRaw.result &&
          typeof harnessRaw.result === 'object'
        ) {
          const resultObj = harnessRaw.result as {
            ok?: boolean;
            value?: unknown;
            error?: { message?: string } | string;
          };
          if (resultObj.ok === true) {
            if (
              (input.method === 'session.history' || input.method === 'subagent.history') &&
              isPlainRecord(resultObj.value) &&
              Array.isArray(resultObj.value.records) &&
              !Array.isArray(resultObj.value.events)
            ) {
              return { ...resultObj.value, events: resultObj.value.records };
            }
            return resultObj.value;
          }
          const msg =
            typeof resultObj.error === 'string'
              ? resultObj.error
              : resultObj.error?.message || `Upstream Harness RPC ${endpoint} returned error`;
          throw new Error(msg);
        }
        return harnessRaw;
      }

      const parsed = (await res.json()) as Record<string, unknown>;
      if (!res.ok) {
        const errMsg =
          typeof parsed.error === 'string'
            ? parsed.error
            : `Upstream host RPC failed (${res.status})`;
        throw new AppError({
          code: 'RUNTIME_UNAVAILABLE',
          status: res.status >= 400 ? res.status : 502,
          message: errMsg,
        });
      }
      if ('ok' in parsed) {
        if (parsed.ok === false) {
          throw new Error(
            typeof parsed.error === 'string' ? parsed.error : 'Upstream host RPC returned error',
          );
        }
        return parsed.value;
      }
      return parsed;
    },

    async invokeGitRpc(input) {
      const targetUrl = `${input.upstreamBaseUrl.replace(/\/+$/, '')}/api/git/rpc`;
      const res = await fetch(targetUrl, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'x-wisle-space-id': input.spaceId,
          'x-wisle-actor-user-id': input.actorUserId,
          'x-wisle-execution-owner-id': input.executionOwnerId,
          'x-wisle-role': input.role,
        },
        body: JSON.stringify({
          action: input.action,
          cwd: input.cwd,
          payload: input.payload ?? {},
          spaceId: input.spaceId,
          actorUserId: input.actorUserId,
          executionOwnerId: input.executionOwnerId,
          role: input.role,
        }),
      });

      const parsed = (await res.json()) as Record<string, unknown>;
      if (!res.ok) {
        const errMsg =
          typeof parsed.error === 'string'
            ? parsed.error
            : `Upstream git RPC failed (${res.status})`;
        throw new AppError({
          code: 'RUNTIME_UNAVAILABLE',
          status: res.status >= 400 ? res.status : 502,
          message: errMsg,
        });
      }
      if ('ok' in parsed) {
        if (parsed.ok === false) {
          throw new Error(
            typeof parsed.error === 'string' ? parsed.error : 'Upstream git RPC returned error',
          );
        }
        return parsed.value;
      }
      return parsed;
    },

    subscribeMux(input) {
      const wsUrl = `${toWsBaseUrl(input.upstreamBaseUrl)}/api/remote.mux`;
      const ws = new WebSocket(wsUrl, {
        headers: {
          'x-wisle-space-id': input.spaceId,
          'x-wisle-actor-user-id': input.actorUserId,
          'x-wisle-execution-owner-id': input.executionOwnerId,
          'x-wisle-role': input.role,
        },
      });

      ws.on('open', () => {
        try {
          ws.send(
            JSON.stringify({
              type: 'open',
              streamId: 'mob_events',
              endpoint: '$events',
              payload: { args: {} },
            }),
          );
          ws.send(
            JSON.stringify({
              type: 'open',
              streamId: 'mob_control',
              endpoint: 'session/control',
              payload: {},
            }),
          );
        } catch {
          // Ignore send error if socket closed immediately
        }
      });

      ws.on('message', (raw) => {
        let parsed: unknown;
        try {
          parsed = JSON.parse(raw.toString('utf8'));
        } catch {
          return;
        }
        if (isChunkPayload(parsed) || !parsed || typeof parsed !== 'object') {
          return;
        }
        const rec = parsed as Record<string, unknown>;
        upstreamSeq += 1;
        const fallbackRpcId = `cloud::${input.spaceId}::up_${upstreamSeq}`;

        if (
          typeof rec.rpcId === 'string' &&
          rec.envelope &&
          typeof rec.envelope === 'object'
        ) {
          const env = rec.envelope as Record<string, unknown>;
          const rpcId = rec.rpcId.startsWith(`cloud::${input.spaceId}::`)
            ? rec.rpcId
            : fallbackRpcId;
          input.onFrame({
            rpcId,
            envelope: {
              type: 'server-request',
              rpcId,
              payload:
                env.payload && typeof env.payload === 'object'
                  ? (env.payload as Record<string, unknown>)
                  : (rec as Record<string, unknown>),
            },
          });
          return;
        }

        input.onFrame({
          rpcId: fallbackRpcId,
          envelope: {
            type: 'server-request',
            rpcId: fallbackRpcId,
            payload: rec,
          },
        });
      });

      ws.on('error', (err) => {
        input.onError?.(err);
      });

      return () => {
        if (ws.readyState === WebSocket.OPEN || ws.readyState === WebSocket.CONNECTING) {
          try {
            ws.close(1000, 'MUX_UNSUBSCRIBE');
          } catch {
            // Ignore upstream close error
          }
        }
      };
    },
  };
}

function sanitizeGatewayHostResult(method: string, value: unknown): unknown {
  if (!value || typeof value !== 'object') return value;
  const rec = value as Record<string, unknown>;

  if (method === 'session.list' && Array.isArray(rec.items)) {
    return {
      ...rec,
      items: slimSessionListItems(
        rec.items as Array<{ projections?: { values?: Record<string, unknown> } }>,
      ),
    };
  }
  if (
    (method === 'session.history' || method === 'subagent.history') &&
    Array.isArray(rec.events)
  ) {
    return {
      ...rec,
      events: rec.events.filter((evt) => {
        if (!evt || typeof evt !== 'object') return true;
        const entry = evt as { type?: string; event?: { type?: string } };
        return entry.type !== 'assistant/chunk' && entry.event?.type !== 'assistant/chunk';
      }),
    };
  }
  if (method === 'workspaceFiles.readImage') {
    const mediaType = typeof rec.mediaType === 'string' ? rec.mediaType.toLowerCase() : '';
    const dataBase64 = typeof rec.dataBase64 === 'string' ? rec.dataBase64 : '';
    if (mediaType.includes('svg')) {
      throw new AppError({
        code: 'VALIDATION_ERROR',
        status: 400,
        message: 'SVG image preview is forbidden',
      });
    }
    if (Buffer.byteLength(dataBase64, 'base64') > 2 * 1024 * 1024) {
      throw new AppError({
        code: 'VALIDATION_ERROR',
        status: 413,
        message: 'Image exceeds 2 MiB mobile preview limit',
      });
    }
  }
  return value;
}

export class MobileGatewayService {
  private readonly activeSockets = new Set<WebSocket>();
  private readonly socketsBySession = new Map<string, Set<WebSocket>>();
  private readonly socketsByUser = new Map<string, Set<WebSocket>>();
  private readonly socketContexts = new Map<WebSocket, { userId: string; spaceId: string }>();
  private readonly connectionEvictors = new Map<
    WebSocket,
    {
      usesSpace: (spaceId: string) => boolean;
      evict: (code: number, reason: string) => void;
    }
  >();
  private readonly unsubSessionRevoked: () => void;
  private readonly unsubRuntimeEvicted: () => void;
  private cloudGitExecutor: CloudGitExecutor;
  private upstreamBridge: SpaceUpstreamBridge;

  constructor(private readonly deps: MobileGatewayDeps) {
    this.cloudGitExecutor =
      deps.cloudGitExecutor ??
      (async (input) => ({
        spaceId: input.spaceId,
        action: input.action,
        cwd: input.cwd,
        branch: 'main',
        clean: true,
        source: 'cloud_sandbox',
      }));
    this.upstreamBridge = deps.upstreamBridge ?? createDefaultSpaceUpstreamBridge();

    this.unsubSessionRevoked = deps.authService.onSessionRevoked((sessionId) => {
      const sockets = this.socketsBySession.get(sessionId);
      if (!sockets) return;
      for (const socket of sockets) {
        try {
          socket.close(4001, 'SESSION_REVOKED');
        } catch {
          // Ignore close error on broken socket
        }
      }
      this.socketsBySession.delete(sessionId);
    });

    this.unsubRuntimeEvicted = deps.runtimeService.onRuntimeEvicted((event) => {
      const closeCode =
        event.errorCode === 'PLAN_LIMIT_EXCEEDED' || event.errorCode === 'AUTH_FORBIDDEN'
          ? 4403
          : event.errorCode === 'SUBSCRIPTION_REQUIRED' || event.errorCode === 'QUOTA_EXCEEDED'
            ? 4402
            : 4503;
      const closeReason = event.errorCode || 'RUNTIME_EVICTED';
      for (const hook of Array.from(this.connectionEvictors.values())) {
        if (hook.usesSpace(event.spaceId)) {
          hook.evict(closeCode, closeReason);
        }
      }
    });
  }

  setCloudGitExecutor(executor: CloudGitExecutor): void {
    this.cloudGitExecutor = executor;
  }

  setUpstreamBridge(bridge: SpaceUpstreamBridge): void {
    this.upstreamBridge = bridge;
  }

  broadcastToUser(userId: string, frame: Record<string, unknown>): number {
    const sockets = this.socketsByUser.get(userId);
    if (!sockets || sockets.size === 0) return 0;
    const payload = JSON.stringify(frame);
    let sent = 0;
    for (const socket of sockets) {
      if (socket.readyState !== WebSocket.OPEN) continue;
      try {
        socket.send(payload);
        sent += 1;
      } catch {
        // Isolate per-socket send error
      }
    }
    return sent;
  }

  broadcastToSpace(
    spaceId: string,
    frame: Record<string, unknown>,
    alsoUserId?: string,
  ): number {
    const targets = new Set<WebSocket>();
    for (const [socket, ctx] of this.socketContexts.entries()) {
      if (ctx.spaceId === spaceId || (alsoUserId && ctx.userId === alsoUserId)) {
        targets.add(socket);
      }
    }
    if (alsoUserId) {
      const userSockets = this.socketsByUser.get(alsoUserId);
      if (userSockets) {
        for (const socket of userSockets) {
          targets.add(socket);
        }
      }
    }
    if (targets.size === 0) return 0;
    const payload = JSON.stringify(frame);
    let sent = 0;
    for (const socket of targets) {
      if (socket.readyState !== WebSocket.OPEN) continue;
      try {
        socket.send(payload);
        sent += 1;
      } catch {
        // Isolate per-socket send error
      }
    }
    return sent;
  }

  private extractJwtFromRequest(req: IncomingMessage): {
    token: string | null;
    spaceIdQuery?: string;
    rejectedQueryToken: boolean;
  } {
    const parsedUrl = new URL(req.url || '/mobile/v2/ws', 'http://localhost');
    if (parsedUrl.searchParams.has('token') || parsedUrl.searchParams.has('jwt')) {
      return { token: null, rejectedQueryToken: true };
    }
    const spaceIdQuery = parsedUrl.searchParams.get('spaceId') || undefined;

    const authHeader =
      typeof req.headers.authorization === 'string' ? req.headers.authorization.trim() : '';
    const bearerMatch = /^Bearer\s+(.+)$/i.exec(authHeader);
    if (bearerMatch?.[1]) {
      return { token: bearerMatch[1].trim(), spaceIdQuery, rejectedQueryToken: false };
    }

    const protoHeader = req.headers['sec-websocket-protocol'];
    if (typeof protoHeader === 'string') {
      const parts = protoHeader.split(',').map((s) => s.trim());
      for (const part of parts) {
        if (part.startsWith('bearer.') && part.length > 'bearer.'.length) {
          return {
            token: part.slice('bearer.'.length),
            spaceIdQuery,
            rejectedQueryToken: false,
          };
        }
      }
    }

    return { token: null, spaceIdQuery, rejectedQueryToken: false };
  }

  private hasOnlineBoundDevice(runtime: SandboxInstanceDescriptor): boolean {
    return Boolean(
      runtime.targetDeviceId &&
        this.deps.devicesService.registry.getOnlineState(runtime.targetDeviceId),
    );
  }

  private async resolveCloudUpstreamRuntime(
    actorUserId: string,
    spaceId: string,
    requireWrite: boolean,
  ): Promise<SandboxInstanceDescriptor> {
    const runtime = this.deps.runtimeService.getRuntimeStatus(actorUserId, spaceId);
    if (!this.deps.config.cloudSandboxEnabled) {
      if (runtime.executionMode === 'cloud_sandbox' || this.deps.config.serverMode === 'official') {
        return {
          ...runtime,
          state: 'stopped',
          upstreamBaseUrl: undefined,
        };
      }
      return runtime;
    }
    const officialOrEnforced =
      this.deps.config.subscriptionEnforce || this.deps.config.serverMode === 'official';
    const enforceCloudGate = officialOrEnforced || runtime.executionMode === 'cloud_sandbox';
    if (
      enforceCloudGate ||
      runtime.state === 'sleeping' ||
      (runtime.state === 'stopped' && this.deps.config.defaultExecutionMode === 'cloud_sandbox')
    ) {
      try {
        return await this.deps.runtimeService.ensureUpstreamForSpace(actorUserId, spaceId, {
          requireWrite,
        });
      } catch (err) {
        if (officialOrEnforced) {
          throw err;
        }
        if (
          err instanceof AppError &&
          (err.code === 'SUBSCRIPTION_REQUIRED' ||
            err.code === 'PLAN_LIMIT_EXCEEDED' ||
            err.code === 'QUOTA_EXCEEDED' ||
            err.code === 'AUTH_FORBIDDEN' ||
            err.code === 'RBAC_SPACE_ACCESS_DENIED')
        ) {
          throw err;
        }
        return {
          ...runtime,
          state: 'stopped',
          upstreamBaseUrl: undefined,
        };
      }
    }
    return runtime;
  }

  handleConnection(socket: WebSocket, req: IncomingMessage): void {
    this.activeSockets.add(socket);

    const extracted = this.extractJwtFromRequest(req);
    if (extracted.rejectedQueryToken) {
      socket.close(4001, 'JWT_IN_QUERY_FORBIDDEN');
      return;
    }

    let actorUserId: string | null = null;
    let authSessionId: string | null = null;
    let activeSpaceId: string | null = null;
    let activeRole: SpaceRole = 'viewer';
    let executionOwnerId: string | null = null;
    let muxUnsub: (() => void) | null = null;
    let muxSpaceId: string | null = null;
    let muxWanted = false;
    let socketClosed = false;
    let muxEpoch = 0;

    const cleanup = () => {
      socketClosed = true;
      muxWanted = false;
      muxEpoch += 1;
      muxUnsub?.();
      muxUnsub = null;
      muxSpaceId = null;
      this.connectionEvictors.delete(socket);
      this.activeSockets.delete(socket);
      this.socketContexts.delete(socket);
      if (actorUserId) {
        const userSet = this.socketsByUser.get(actorUserId);
        if (userSet) {
          userSet.delete(socket);
          if (userSet.size === 0) {
            this.socketsByUser.delete(actorUserId);
          }
        }
      }
      if (authSessionId) {
        const set = this.socketsBySession.get(authSessionId);
        if (set) {
          set.delete(socket);
          if (set.size === 0) {
            this.socketsBySession.delete(authSessionId);
          }
        }
      }
    };

    this.connectionEvictors.set(socket, {
      usesSpace: (spaceId) => activeSpaceId === spaceId || muxSpaceId === spaceId,
      evict: (code, reason) => {
        muxWanted = false;
        muxEpoch += 1;
        muxUnsub?.();
        muxUnsub = null;
        muxSpaceId = null;
        try {
          if (socket.readyState === WebSocket.OPEN || socket.readyState === WebSocket.CONNECTING) {
            socket.close(code, reason);
          }
        } catch {
          // Ignore close error on broken socket
        }
      },
    });

    socket.on('close', cleanup);

    const authenticate = async (token: string, requestedSpaceId?: string): Promise<boolean> => {
      try {
        const verified = await this.deps.authService.verifyBearerToken(token);
        const spaceId = requestedSpaceId || extracted.spaceIdQuery || verified.activeSpaceId;
        const execCtx = this.deps.identityService.resolveExecutionContext(
          verified.actorUserId,
          spaceId,
        );
        actorUserId = execCtx.actorUserId;
        authSessionId = verified.sessionId;
        activeSpaceId = execCtx.spaceId;
        activeRole = execCtx.role;
        executionOwnerId = execCtx.executionOwnerId;

        let sessionSet = this.socketsBySession.get(authSessionId);
        if (!sessionSet) {
          sessionSet = new Set();
          this.socketsBySession.set(authSessionId, sessionSet);
        }
        sessionSet.add(socket);

        let userSet = this.socketsByUser.get(actorUserId);
        if (!userSet) {
          userSet = new Set();
          this.socketsByUser.set(actorUserId, userSet);
        }
        userSet.add(socket);
        this.socketContexts.set(socket, { userId: actorUserId, spaceId: activeSpaceId });

        const runtime = this.deps.runtimeService.getRuntimeStatus(actorUserId, activeSpaceId);
        socket.send(
          JSON.stringify({
            type: 'mobile.hello_ack',
            userId: actorUserId,
            actorUserId,
            executionOwnerId,
            spaceId: activeSpaceId,
            role: activeRole,
            runtimeState: runtime.state,
            boundDeviceId: runtime.targetDeviceId,
            protocolVersion: '2.0',
          }),
        );
        return true;
      } catch (err) {
        const code = err instanceof AppError ? err.code : 'UNAUTHORIZED';
        socket.close(code === 'RBAC_SPACE_ACCESS_DENIED' ? 4003 : 4001, code);
        return false;
      }
    };

    let authTimer: ReturnType<typeof setTimeout> | null = null;
    let readyPromise: Promise<boolean> | null = null;

    if (extracted.token) {
      readyPromise = authenticate(extracted.token);
    } else {
      authTimer = setTimeout(() => {
        if (!actorUserId) {
          socket.close(4001, 'AUTH_TIMEOUT');
        }
      }, 5000);
    }

    socket.on('message', async (raw) => {
      if (readyPromise) {
        const ok = await readyPromise;
        readyPromise = null;
        if (!ok) return;
      }

      let json: unknown;
      try {
        json = JSON.parse(raw.toString('utf8'));
      } catch {
        socket.close(4002, 'INVALID_JSON');
        return;
      }

      const parsed = InboundFrameSchema.safeParse(json);
      if (!parsed.success) {
        socket.send(
          JSON.stringify({
            type: 'dshd.host.rpc.response',
            payload: { requestId: '', ok: false, error: 'VALIDATION_ERROR' },
          }),
        );
        return;
      }

      const frame = parsed.data;

      if (frame.type === 'mobile.auth') {
        if (actorUserId) return;
        if (authTimer) {
          clearTimeout(authTimer);
          authTimer = null;
        }
        await authenticate(frame.token, frame.spaceId);
        return;
      }

      if (!actorUserId || !authSessionId || !activeSpaceId || !executionOwnerId) {
        socket.close(4001, 'UNAUTHORIZED');
        return;
      }

      // Enforce continuous sid revocation check for active connections.
      if (!this.deps.authService.isSessionActive(authSessionId)) {
        socket.close(4001, 'SESSION_REVOKED');
        return;
      }

      if (frame.type === 'mobile.ping') {
        socket.send(JSON.stringify({ type: 'mobile.pong', seq: frame.seq ?? 0 }));
        return;
      }

      if (frame.type === 'mobile.space.select') {
        try {
          const execCtx = this.deps.identityService.resolveExecutionContext(
            actorUserId,
            frame.spaceId,
          );
          activeSpaceId = execCtx.spaceId;
          activeRole = execCtx.role;
          executionOwnerId = execCtx.executionOwnerId;
          this.socketContexts.set(socket, { userId: actorUserId, spaceId: activeSpaceId });
          if (muxWanted) {
            const myEpoch = ++muxEpoch;
            muxUnsub?.();
            muxUnsub = null;
            muxSpaceId = null;
            const nextUnsub = await this.subscribeSpaceMux(
              socket,
              activeSpaceId,
              actorUserId,
              executionOwnerId,
              activeRole,
            );
            if (
              socketClosed ||
              !muxWanted ||
              myEpoch !== muxEpoch ||
              socket.readyState !== WebSocket.OPEN
            ) {
              nextUnsub();
              return;
            }
            muxUnsub = nextUnsub;
            muxSpaceId = activeSpaceId;
          } else {
            muxEpoch += 1;
          }
          const runtime = this.deps.runtimeService.getRuntimeStatus(actorUserId, activeSpaceId);
          socket.send(
            JSON.stringify({
              type: 'mobile.hello_ack',
              userId: actorUserId,
              actorUserId,
              executionOwnerId,
              spaceId: activeSpaceId,
              role: activeRole,
              runtimeState: runtime.state,
              boundDeviceId: runtime.targetDeviceId,
              protocolVersion: '2.0',
            }),
          );
        } catch (err) {
          socket.send(
            JSON.stringify({
              type: 'dshd.host.rpc.response',
              payload: {
                requestId: frame.requestId,
                ok: false,
                error: err instanceof Error ? err.message : 'Space selection failed',
              },
            }),
          );
        }
        return;
      }

      if (frame.type === 'dshd.host.mux.subscribe') {
        const targetSpaceId = frame.spaceId ?? activeSpaceId;
        muxWanted = true;
        const myEpoch = ++muxEpoch;
        muxUnsub?.();
        muxUnsub = null;
        muxSpaceId = null;
        try {
          const execCtx = this.deps.identityService.resolveExecutionContext(
            actorUserId,
            targetSpaceId,
          );
          const nextUnsub = await this.subscribeSpaceMux(
            socket,
            targetSpaceId,
            execCtx.actorUserId,
            execCtx.executionOwnerId,
            execCtx.role,
          );
          if (
            socketClosed ||
            !muxWanted ||
            myEpoch !== muxEpoch ||
            socket.readyState !== WebSocket.OPEN
          ) {
            nextUnsub();
            return;
          }
          muxUnsub = nextUnsub;
          muxSpaceId = targetSpaceId;
          socket.send(
            JSON.stringify({
              type: 'dshd.host.rpc.response',
              payload: { requestId: frame.requestId, ok: true, value: { subscribed: true } },
            }),
          );
          // Replay current pending approvals for this space immediately.
          const pending = this.deps.confirmationService.listPending(actorUserId, targetSpaceId);
          for (const item of pending) {
            socket.send(
              JSON.stringify({
                type: 'dshd.host.mux.frame',
                payload: {
                  rpcId: `cloud::${targetSpaceId}::pending::${item.approvalId}`,
                  envelope: {
                    type: 'server-request',
                    rpcId: `cloud::${targetSpaceId}::pending::${item.approvalId}`,
                    payload: {
                      type: 'approval/requested',
                      sessionId: item.sessionId,
                      approvalId: item.approvalId,
                      toolName: item.toolName,
                      reason: item.reason,
                    },
                  },
                },
              }),
            );
          }
        } catch (err) {
          if (myEpoch === muxEpoch) {
            muxWanted = false;
          }
          socket.send(
            JSON.stringify({
              type: 'dshd.host.rpc.response',
              payload: {
                requestId: frame.requestId,
                ok: false,
                ...(err instanceof AppError ? { code: err.code } : {}),
                error: err instanceof Error ? err.message : 'Mux subscribe failed',
              },
            }),
          );
        }
        return;
      }

      if (frame.type === 'dshd.host.mux.unsubscribe') {
        muxWanted = false;
        muxEpoch += 1;
        muxUnsub?.();
        muxUnsub = null;
        muxSpaceId = null;
        socket.send(
          JSON.stringify({
            type: 'dshd.host.rpc.response',
            payload: { requestId: frame.requestId, ok: true, value: { unsubscribed: true } },
          }),
        );
        return;
      }

      if (frame.type === 'dshd.host.rpc.request') {
        const targetSpaceId = frame.spaceId ?? activeSpaceId;
        await this.handleHostRpc(socket, {
          requestId: frame.requestId,
          method: frame.method,
          payload: frame.payload,
          actorUserId,
          spaceId: targetSpaceId,
        });
        return;
      }

      if (frame.type === 'dshd.git.rpc.request') {
        const targetSpaceId = frame.spaceId ?? activeSpaceId;
        await this.handleGitRpc(socket, {
          requestId: frame.requestId,
          action: frame.action,
          cwd: frame.cwd,
          payload: frame.payload,
          actorUserId,
          spaceId: targetSpaceId,
        });
      }
    });
  }

  private async subscribeSpaceMux(
    socket: WebSocket,
    spaceId: string,
    actorUserId: string,
    executionOwnerId: string,
    role: SpaceRole,
  ): Promise<() => void> {
    const initialStatus = this.deps.runtimeService.getRuntimeStatus(actorUserId, spaceId);
    const hasOnlineDevice = this.hasOnlineBoundDevice(initialStatus);

    let cloudRuntime: SandboxInstanceDescriptor | null = null;
    try {
      cloudRuntime = await this.resolveCloudUpstreamRuntime(actorUserId, spaceId, false);
    } catch (err) {
      const canDegradeControlPlaneOnly =
        err instanceof AppError &&
        (err.code === 'CLOUD_SANDBOX_DISABLED' ||
          (hasOnlineDevice &&
            (err.code === 'SUBSCRIPTION_REQUIRED' ||
              err.code === 'PLAN_LIMIT_EXCEEDED' ||
              err.code === 'QUOTA_EXCEEDED')));
      if (!canDegradeControlPlaneOnly) {
        throw err;
      }
    }

    const unsubControlPlane = this.deps.sessionService.subscribeMux(spaceId, (muxFrame) => {
      if (socket.readyState === 1) {
        socket.send(
          JSON.stringify({
            type: 'dshd.host.mux.frame',
            payload: muxFrame,
          }),
        );
      }
    });

    let unsubUpstream: (() => void) | null = null;
    let releaseStream: (() => void) | null = null;
    if (cloudRuntime && cloudRuntime.state === 'running' && cloudRuntime.upstreamBaseUrl) {
      try {
        releaseStream = this.deps.runtimeService.acquireUpstreamStream(spaceId);
        unsubUpstream = this.upstreamBridge.subscribeMux({
          upstreamBaseUrl: cloudRuntime.upstreamBaseUrl,
          spaceId,
          actorUserId,
          executionOwnerId,
          role,
          onFrame: (muxFrame) => {
            this.deps.runtimeService.touchRuntime(spaceId);
            if (socket.readyState === 1) {
              socket.send(
                JSON.stringify({
                  type: 'dshd.host.mux.frame',
                  payload: muxFrame,
                }),
              );
            }
          },
        });
      } catch (err) {
        unsubControlPlane();
        releaseStream?.();
        throw err;
      }
    }

    return () => {
      unsubControlPlane();
      unsubUpstream?.();
      releaseStream?.();
    };
  }

  private async handleHostRpc(
    socket: WebSocket,
    ctx: {
      requestId: string;
      method: string;
      payload?: unknown;
      actorUserId: string;
      spaceId: string;
    },
  ): Promise<void> {
    if (!HOST_RPC_METHODS.has(ctx.method)) {
      socket.send(
        JSON.stringify({
          type: 'dshd.host.rpc.response',
          payload: {
            requestId: ctx.requestId,
            ok: false,
            error: `Host RPC method not allowed: ${ctx.method}`,
          },
        }),
      );
      return;
    }

    try {
      const requireWrite = HOST_WRITE_METHODS.has(ctx.method);
      const execCtx = this.deps.identityService.resolveExecutionContext(
        ctx.actorUserId,
        ctx.spaceId,
        { requireWrite },
      );

      const payloadObj =
        ctx.payload && typeof ctx.payload === 'object'
          ? (ctx.payload as Record<string, unknown>)
          : {};

      let value: unknown;

      if (ctx.method === 'credentials.describe') {
        // Pure control-plane vault metadata (never cold-starts sandbox).
        value = {
          items: this.deps.credentialsService.listCredentials(ctx.actorUserId, ctx.spaceId),
        };
      } else if (ctx.method === 'respond') {
        // Pure control-plane approval response (never cold-starts sandbox).
        const { approvalId, decision } = parseApprovalRespondPayload(payloadObj);
        const result = this.deps.confirmationService.respond(
          ctx.actorUserId,
          ctx.spaceId,
          approvalId,
          {
            decision,
            via: 'mobile_gateway',
          },
        );
        if (result.status === 'not-pending') {
          throw new AppError({
            code: 'VALIDATION_ERROR',
            status: 404,
            message: `Approval request not found or not pending: ${approvalId}`,
          });
        }
        value = result;
      } else if (ctx.method === 'host.describe') {
        // Control-plane space summary; only augments with running upstream after entitlement re-check.
        const currentRuntime = this.deps.runtimeService.getRuntimeStatus(
          ctx.actorUserId,
          ctx.spaceId,
        );
        let upstreamSummary: unknown;
        if (currentRuntime.state === 'running' && currentRuntime.upstreamBaseUrl) {
          let allowed = true;
          try {
            this.deps.runtimeService.verifyRunningCloudUpstreamAccess(
              ctx.actorUserId,
              ctx.spaceId,
            );
          } catch {
            allowed = false;
          }
          if (allowed) {
            this.deps.runtimeService.touchRuntime(ctx.spaceId);
            upstreamSummary = await this.upstreamBridge.invokeHostRpc({
              upstreamBaseUrl: currentRuntime.upstreamBaseUrl,
              spaceId: ctx.spaceId,
              actorUserId: execCtx.actorUserId,
              executionOwnerId: execCtx.executionOwnerId,
              role: execCtx.role,
              method: ctx.method,
              payload: ctx.payload,
            });
          }
        }
        value = {
          serverId: this.deps.config.serverId,
          spaceId: ctx.spaceId,
          actorUserId: execCtx.actorUserId,
          executionOwnerId: execCtx.executionOwnerId,
          role: execCtx.role,
          runtimeState: currentRuntime.state,
          boundDeviceId: currentRuntime.targetDeviceId,
          ...(upstreamSummary && typeof upstreamSummary === 'object'
            ? { upstream: upstreamSummary }
            : {}),
        };
      } else if (ctx.method === 'host.listDirectory' || ctx.method === 'host.createDirectory') {
        const currentRuntime = this.deps.runtimeService.getRuntimeStatus(
          ctx.actorUserId,
          ctx.spaceId,
        );
        if (this.hasOnlineBoundDevice(currentRuntime) && currentRuntime.targetDeviceId) {
          value = await this.deps.devicesService.dispatchDeviceRpc({
            actorUserId: ctx.actorUserId,
            deviceId: currentRuntime.targetDeviceId,
            method: ctx.method === 'host.listDirectory' ? 'folder_browse' : 'fs.write',
            params: payloadObj,
          });
        } else {
          const runtime = await this.resolveCloudUpstreamRuntime(
            ctx.actorUserId,
            ctx.spaceId,
            requireWrite,
          );
          if (runtime.state === 'running' && runtime.upstreamBaseUrl) {
            this.deps.runtimeService.touchRuntime(ctx.spaceId);
            const upstreamValue = await this.upstreamBridge.invokeHostRpc({
              upstreamBaseUrl: runtime.upstreamBaseUrl,
              spaceId: ctx.spaceId,
              actorUserId: execCtx.actorUserId,
              executionOwnerId: execCtx.executionOwnerId,
              role: execCtx.role,
              method: ctx.method,
              payload: ctx.payload,
            });
            value = sanitizeGatewayHostResult(ctx.method, upstreamValue);
          } else {
            value =
              ctx.method === 'host.listDirectory'
                ? { currentPath: '.', entries: [] }
                : { handled: true, method: ctx.method, spaceId: ctx.spaceId };
          }
        }
      } else {
        // All cloud host RPCs (session.* etc.) unconditionally go through cloud gate (never exempted by online device).
        const runtime = await this.resolveCloudUpstreamRuntime(
          ctx.actorUserId,
          ctx.spaceId,
          requireWrite,
        );
        const hasUpstream = runtime.state === 'running' && Boolean(runtime.upstreamBaseUrl);

        if (hasUpstream && runtime.upstreamBaseUrl) {
          this.deps.runtimeService.touchRuntime(ctx.spaceId);
          const upstreamValue = await this.upstreamBridge.invokeHostRpc({
            upstreamBaseUrl: runtime.upstreamBaseUrl,
            spaceId: ctx.spaceId,
            actorUserId: execCtx.actorUserId,
            executionOwnerId: execCtx.executionOwnerId,
            role: execCtx.role,
            method: ctx.method,
            payload: ctx.payload,
          });
          value = sanitizeGatewayHostResult(ctx.method, upstreamValue);
        } else {
          switch (ctx.method) {
            case 'session.list': {
              const items = this.deps.sessionService.listSessions(ctx.actorUserId, ctx.spaceId);
              value = { items: slimSessionListItems(items) };
              break;
            }
            case 'session.create': {
              value = this.deps.sessionService.createSession(ctx.actorUserId, ctx.spaceId, {
                title: typeof payloadObj.title === 'string' ? payloadObj.title : undefined,
                workspaceId:
                  typeof payloadObj.workspaceId === 'string' ? payloadObj.workspaceId : undefined,
                logicalRepoKey:
                  typeof payloadObj.logicalRepoKey === 'string'
                    ? payloadObj.logicalRepoKey
                    : undefined,
                branch: typeof payloadObj.branch === 'string' ? payloadObj.branch : undefined,
              });
              break;
            }
            case 'session.history': {
              const sessionId = String(payloadObj.sessionId || '');
              const afterSeq =
                typeof payloadObj.afterSeq === 'number' ? payloadObj.afterSeq : undefined;
              const events = this.deps.sessionService.getHistory(
                ctx.actorUserId,
                ctx.spaceId,
                sessionId,
                afterSeq,
              );
              value = { events, hasMore: false };
              break;
            }
            case 'session.prompt': {
              const sessionId = String(payloadObj.sessionId || '');
              value = this.deps.sessionService.appendEvent(ctx.actorUserId, ctx.spaceId, sessionId, {
                type: 'user/message',
                data: { content: payloadObj.content ?? [] },
                surfaceOp: 'append',
              });
              break;
            }
            case 'host.listDirectory': {
              value = { currentPath: '.', entries: [] };
              break;
            }
            default: {
              value = { handled: true, method: ctx.method, spaceId: ctx.spaceId };
            }
          }
        }
      }

      socket.send(
        JSON.stringify({
          type: 'dshd.host.rpc.response',
          payload: { requestId: ctx.requestId, ok: true, value },
        }),
      );
    } catch (err) {
      socket.send(
        JSON.stringify({
          type: 'dshd.host.rpc.response',
          payload: {
            requestId: ctx.requestId,
            ok: false,
            ...(err instanceof AppError ? { code: err.code } : {}),
            error: err instanceof Error ? err.message : 'Host RPC failed',
          },
        }),
      );
    }
  }

  private async handleGitRpc(
    socket: WebSocket,
    ctx: {
      requestId: string;
      action: string;
      cwd: string;
      payload?: unknown;
      actorUserId: string;
      spaceId: string;
    },
  ): Promise<void> {
    if (!GIT_TUNNEL_ACTIONS.has(ctx.action)) {
      socket.send(
        JSON.stringify({
          type: 'dshd.git.rpc.response',
          payload: {
            requestId: ctx.requestId,
            ok: false,
            error: `Git action not allowed: ${ctx.action}`,
          },
        }),
      );
      return;
    }

    try {
      const requireWrite = GIT_WRITE_ACTIONS.has(ctx.action);
      const execCtx = this.deps.identityService.resolveExecutionContext(
        ctx.actorUserId,
        ctx.spaceId,
        { requireWrite },
      );

      const currentRuntime = this.deps.runtimeService.getRuntimeStatus(
        ctx.actorUserId,
        ctx.spaceId,
      );

      let value: unknown;
      if (this.hasOnlineBoundDevice(currentRuntime) && currentRuntime.targetDeviceId) {
        value = await this.deps.devicesService.dispatchDeviceRpc({
          actorUserId: ctx.actorUserId,
          deviceId: currentRuntime.targetDeviceId,
          method: mapGitActionToDeviceMethod(ctx.action),
          params: { cwd: ctx.cwd, action: ctx.action, payload: ctx.payload ?? {} },
        });
      } else {
        const runtime = await this.resolveCloudUpstreamRuntime(
          ctx.actorUserId,
          ctx.spaceId,
          requireWrite,
        );
        if (runtime.state === 'running' && runtime.upstreamBaseUrl) {
          this.deps.runtimeService.touchRuntime(ctx.spaceId);
          value = await this.upstreamBridge.invokeGitRpc({
            upstreamBaseUrl: runtime.upstreamBaseUrl,
            spaceId: ctx.spaceId,
            actorUserId: execCtx.actorUserId,
            executionOwnerId: execCtx.executionOwnerId,
            role: execCtx.role,
            action: ctx.action,
            cwd: ctx.cwd,
            payload: ctx.payload,
          });
        } else {
          value = await this.cloudGitExecutor({
            spaceId: ctx.spaceId,
            actorUserId: execCtx.actorUserId,
            executionOwnerId: execCtx.executionOwnerId,
            action: ctx.action,
            cwd: ctx.cwd,
            payload: ctx.payload,
          });
        }
      }

      socket.send(
        JSON.stringify({
          type: 'dshd.git.rpc.response',
          payload: { requestId: ctx.requestId, ok: true, value },
        }),
      );
    } catch (err) {
      socket.send(
        JSON.stringify({
          type: 'dshd.git.rpc.response',
          payload: {
            requestId: ctx.requestId,
            ok: false,
            ...(err instanceof AppError ? { code: err.code } : {}),
            error: err instanceof Error ? err.message : 'Git RPC failed',
          },
        }),
      );
    }
  }

  closeAll(): void {
    this.unsubSessionRevoked();
    this.unsubRuntimeEvicted();
    for (const socket of this.activeSockets) {
      try {
        socket.close(1001, 'SERVER_SHUTDOWN');
      } catch {
        // Ignore shutdown error
      }
    }
    this.connectionEvictors.clear();
    this.activeSockets.clear();
    this.socketsBySession.clear();
    this.socketsByUser.clear();
    this.socketContexts.clear();
  }
}
