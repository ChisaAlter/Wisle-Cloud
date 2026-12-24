import type { IncomingMessage } from 'node:http';
import WebSocket from 'ws';
import { z } from 'zod';
import type { WisleCloudConfig } from '../../config.js';
import { AppError, type ErrorCode } from '../../shared/errors.js';
import {
  classifyPeerBotMethod,
  findPeerIdInParams,
  LIVE_PEER_DELETE_SOURCE_ONLY_CODE,
} from '../../shared/peer-id.js';
import type { AuthService } from '../auth/service.js';
import type { BotPlacementService } from '../bots/placement-service.js';
import type { CredentialsService } from '../credentials/service.js';
import type { DevicesService } from '../devices/service.js';
import type { IdentityService, SpaceRole } from '../identity/service.js';
import {
  LIVE_SHARE_QUOTAS,
  type CredentialRevokedEventPayload,
  type DeviceEventBroadcaster,
  type DeviceEventPayload,
  type DeviceSnapshotItem,
  type LiveShareGateway,
  type PeerBotSummary,
  type PeerSessionSummary,
  type PeerWorkspaceSummary,
} from '../live-share/types.js';
import type { ConfirmationService } from '../runtime/confirmation-service.js';
import type {
  SandboxInstanceDescriptor,
  SpaceRuntimeService,
} from '../runtime/sandbox-driver.js';
import {
  deriveSandboxInternalToken,
  SANDBOX_INTERNAL_TOKEN_HEADER,
  SANDBOX_SPACE_ID_HEADER,
} from '../runtime/session-materializer.js';
import type { SpaceSessionService } from '../runtime/session-service.js';
import { G1_WHALE_CONTRACT } from '../switches/contract.js';
import {
  BOT_LIST_AGGREGATION_METHODS,
  GIT_TUNNEL_ACTIONS,
  GIT_WRITE_ACTIONS,
  HOST_RPC_METHODS,
  HOST_WRITE_METHODS,
  isLivePeerDeleteMethod,
  mapGitActionToDeviceMethod,
  MOBILE_BOT_RPC_ALLOWED_METHODS,
  MOBILE_BOT_RPC_READONLY_METHODS,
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
  invokeBotRpc?(input: {
    upstreamBaseUrl: string;
    spaceId: string;
    actorUserId: string;
    executionOwnerId: string;
    role: SpaceRole;
    botMethod: string;
    params?: Record<string, unknown>;
    internalToken?: string;
    placementEpoch?: number;
    snapshotRevision?: number;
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
  z.object({
    type: z.literal('dshBots.events.subscribe'),
    requestId: z.string().min(1),
    spaceId: z.string().min(1).optional(),
  }),
  z.object({
    type: z.literal('dshBots.events.unsubscribe'),
    requestId: z.string().min(1),
    spaceId: z.string().min(1).optional(),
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
  botPlacements?: BotPlacementService;
  liveShare?: LiveShareGateway;
  resolveVerifiedAccountHubSpaceId?: (userId: string) => string | null;
  listOwnerDevices?: (userId: string, spaceId?: string) => DeviceSnapshotItem[];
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

    async invokeBotRpc(input) {
      const targetUrl = `${input.upstreamBaseUrl.replace(/\/+$/, '')}/dsh-bots/rpc`;
      const headers: Record<string, string> = {
        'content-type': 'application/json; charset=utf-8',
        accept: 'application/json',
        [SANDBOX_SPACE_ID_HEADER]: input.spaceId,
        [G1_WHALE_CONTRACT.botProxyRoutes.trustedActorHeader]: input.actorUserId,
        [G1_WHALE_CONTRACT.botProxyRoutes.trustedOwnerHeader]: input.executionOwnerId,
        'x-wisle-role': input.role,
        [G1_WHALE_CONTRACT.botProxyRoutes.placementEpochHeader]: String(
          input.placementEpoch ?? 1,
        ),
        [G1_WHALE_CONTRACT.botProxyRoutes.snapshotRevisionHeader]: String(
          input.snapshotRevision ?? 1,
        ),
      };
      if (input.internalToken) {
        headers[SANDBOX_INTERNAL_TOKEN_HEADER] = input.internalToken;
      }
      const res = await fetch(targetUrl, {
        method: 'POST',
        headers,
        body: JSON.stringify({
          method: input.botMethod,
          params: input.params ?? {},
        }),
        redirect: 'manual',
      });
      const parsed = (await res.json().catch(() => ({}))) as Record<string, unknown>;
      if (!res.ok) {
        const errObj = isPlainRecord(parsed.error) ? parsed.error : null;
        const errCode =
          typeof errObj?.code === 'string' ? errObj.code : 'RUNTIME_UNAVAILABLE';
        const errMsg =
          typeof errObj?.message === 'string'
            ? errObj.message
            : typeof parsed.error === 'string'
              ? parsed.error
              : `Upstream Bot RPC '${input.botMethod}' failed (${res.status})`;
        throw new AppError({
          code: errCode as ErrorCode,
          status: res.status >= 400 ? res.status : 502,
          message: errMsg,
          ...(isPlainRecord(errObj?.details) ? { details: errObj.details } : {}),
        });
      }
      if ('ok' in parsed) {
        if (parsed.ok === false) {
          const errObj = isPlainRecord(parsed.error) ? parsed.error : null;
          const errCode = typeof errObj?.code === 'string' ? errObj.code : 'INTERNAL_ERROR';
          const errMsg =
            typeof errObj?.message === 'string'
              ? errObj.message
              : typeof parsed.error === 'string'
                ? parsed.error
                : `Upstream Bot RPC '${input.botMethod}' returned error`;
          throw new AppError({
            code: errCode as ErrorCode,
            status: 400,
            message: errMsg,
            ...(isPlainRecord(errObj?.details) ? { details: errObj.details } : {}),
          });
        }
        return 'result' in parsed ? parsed.result : 'value' in parsed ? parsed.value : parsed;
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

const STRUCTURED_PEER_ERROR_CODES = new Set<string>([
  'peer/offline',
  'PEER_OFFLINE',
  'LIVE_PEER_DELETE_SOURCE_ONLY',
  'DSH_BOTS_METHOD_FORBIDDEN',
  'CLOUD_SHARE_DISABLED',
  'CLOUD_SHARE_SPACE_MISMATCH',
  'CLOUD_SHARE_ACTOR_MISMATCH',
  'EXCLUDED_LOCAL_ONLY',
  'SENSITIVE_PATH_BLOCKED',
  'TUNNEL_BACKPRESSURE',
  'BACKPRESSURE_OVERFLOW',
  'STREAM_LIMIT_EXCEEDED',
  'STREAM_ENDPOINT_FORBIDDEN',
]);

function resolveGatewayAccountHubSpaceId(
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

function hasGatewayActiveLivePeers(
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

function stripGatewayClientActor(params: Record<string, unknown>): Record<string, unknown> {
  const copy: Record<string, unknown> = { ...params };
  delete copy.actorUserId;
  delete copy.executionOwnerId;
  return copy;
}

function mapMobileMethodToPeerRpc(method: string): string {
  switch (method) {
    case 'session.history':
    case 'subagent.history':
    case 'session.page':
      return 'host.session.page';
    case 'session.projections':
      return 'host.session.projections';
    case 'session.models':
    case 'llm.models':
      return 'host.session.catalog';
    case 'session.create':
      return 'host.session.create';
    case 'session.prompt':
      return 'host.session.prompt';
    case 'session.cancel':
      return 'host.session.cancel';
    case 'workspaceFiles.list':
      return 'host.workspaceFiles.list';
    case 'workspaceFiles.stat':
      return 'host.workspaceFiles.stat';
    case 'workspaceFiles.read':
      return 'host.workspaceFiles.read';
    case 'workspaceFiles.readImage':
      return 'host.workspaceFiles.readImage';
    case 'workspaceFiles.changes':
      return 'host.workspaceFiles.changes';
    case 'respond':
      return 'host.events.result';
    default:
      if (method.startsWith('host.')) return method;
      return `host.${method.replace(/\//g, '.')}`;
  }
}

function adaptPeerRpcValueForMobileSpa(method: string, value: unknown): unknown {
  if (
    (method === 'session.history' || method === 'subagent.history') &&
    isPlainRecord(value) &&
    Array.isArray(value.records) &&
    !Array.isArray(value.events)
  ) {
    return { ...value, events: value.records };
  }
  return value;
}

function mergeMobileBotsResult(cloudResult: unknown, peerBots: PeerBotSummary[]): unknown {
  const dedupe = (existing: unknown[]): Record<string, unknown>[] => {
    const out: Record<string, unknown>[] = [];
    const seen = new Set<string>();
    for (const item of existing) {
      if (!isPlainRecord(item)) continue;
      const id =
        (typeof item.id === 'string' && item.id) ||
        (typeof item.botId === 'string' && item.botId) ||
        '';
      if (id) seen.add(id);
      out.push(item);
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
  };

  if (Array.isArray(cloudResult)) {
    return dedupe(cloudResult);
  }
  if (isPlainRecord(cloudResult)) {
    if (Array.isArray(cloudResult.bots)) {
      return { ...cloudResult, bots: dedupe(cloudResult.bots) };
    }
    if (Array.isArray(cloudResult.items)) {
      return { ...cloudResult, items: dedupe(cloudResult.items) };
    }
    return { ...cloudResult, bots: dedupe([]) };
  }
  return { bots: dedupe([]) };
}

function mergeMobileWorkspacesResult(
  cloudResult: unknown,
  peerWorkspaces: PeerWorkspaceSummary[],
): Record<string, unknown> {
  const baseObj = isPlainRecord(cloudResult) ? { ...cloudResult } : {};
  const cloudItems = Array.isArray(baseObj.items)
    ? baseObj.items
    : Array.isArray(cloudResult)
      ? cloudResult
      : [];
  const seen = new Set<string>();
  const merged: unknown[] = [];
  for (const item of cloudItems) {
    if (isPlainRecord(item) && typeof item.workspaceId === 'string' && item.workspaceId) {
      seen.add(item.workspaceId);
    }
    merged.push(item);
  }
  for (const ws of peerWorkspaces) {
    if (!ws.workspaceId || seen.has(ws.workspaceId)) continue;
    seen.add(ws.workspaceId);
    merged.push({ ...ws, shareSource: 'live-peer' });
  }
  return { ...baseObj, items: merged };
}

function mergeMobileSessionsResult(
  cloudResult: unknown,
  peerSessions: PeerSessionSummary[],
): Record<string, unknown> {
  const baseObj = isPlainRecord(cloudResult) ? { ...cloudResult } : {};
  const cloudItems = Array.isArray(baseObj.items)
    ? baseObj.items
    : Array.isArray(cloudResult)
      ? cloudResult
      : [];
  const seen = new Set<string>();
  const merged: Record<string, unknown>[] = [];
  for (const item of cloudItems) {
    if (!isPlainRecord(item)) continue;
    if (typeof item.sessionId === 'string' && item.sessionId) {
      seen.add(item.sessionId);
    }
    merged.push(item);
  }
  for (const peer of peerSessions) {
    if (!peer.sessionId || seen.has(peer.sessionId)) continue;
    seen.add(peer.sessionId);
    const updatedAtMs =
      typeof peer.updatedAtMs === 'number'
        ? peer.updatedAtMs
        : typeof (peer as Record<string, unknown>).updatedAt === 'number'
          ? ((peer as Record<string, unknown>).updatedAt as number)
          : Date.now();
    merged.push({
      ...peer,
      sessionId: peer.sessionId,
      updatedAtMs,
      updatedAt: updatedAtMs,
      shareSource: 'live-peer',
    });
  }
  merged.sort((a, b) => Number(b.updatedAtMs ?? b.updatedAt ?? 0) - Number(a.updatedAtMs ?? a.updatedAt ?? 0));
  return { ...baseObj, items: slimSessionListItems(merged) };
}

function formatMobileErrorPayload(requestId: string, err: unknown): Record<string, unknown> {
  if (err instanceof AppError) {
    if (STRUCTURED_PEER_ERROR_CODES.has(err.code)) {
      return {
        requestId,
        ok: false,
        code: err.code,
        error: {
          code: err.code,
          message: err.message,
          ...(err.details ? { details: err.details } : {}),
        },
      };
    }
    return {
      requestId,
      ok: false,
      code: err.code,
      error: err.message,
    };
  }
  return {
    requestId,
    ok: false,
    error: err instanceof Error ? err.message : 'Host RPC failed',
  };
}

export class MobileGatewayService implements DeviceEventBroadcaster {
  private readonly activeSockets = new Set<WebSocket>();
  private readonly socketsBySession = new Map<string, Set<WebSocket>>();
  private readonly socketsByUser = new Map<string, Set<WebSocket>>();
  private readonly socketContexts = new Map<WebSocket, { userId: string; spaceId: string }>();
  private readonly lastDevicesUpdatedAtByUser = new Map<string, number>();
  private readonly connectionEvictors = new Map<
    WebSocket,
    {
      usesSpace: (spaceId: string) => boolean;
      evict: (code: number, reason: string) => void;
    }
  >();
  private readonly unsubSessionRevoked: () => void;
  private readonly unsubRuntimeEvicted: () => void;
  private cloudGitExecutor: CloudGitExecutor | null;
  private upstreamBridge: SpaceUpstreamBridge;
  private downstreamSeq = 0;

  constructor(private readonly deps: MobileGatewayDeps) {
    this.cloudGitExecutor = deps.cloudGitExecutor ?? null;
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

  broadcastDevicesUpdated(event: DeviceEventPayload): number;
  broadcastDevicesUpdated(
    ownerUserId: string,
    event: Omit<DeviceEventPayload, 'ownerUserId' | 'type'> & {
      type?: 'devices.updated';
      ownerUserId?: string;
    },
  ): number;
  broadcastDevicesUpdated(
    ownerUserIdOrEvent: string | DeviceEventPayload,
    maybeEvent?: Partial<DeviceEventPayload>,
  ): number {
    const ownerUserId =
      typeof ownerUserIdOrEvent === 'string'
        ? ownerUserIdOrEvent
        : ownerUserIdOrEvent.ownerUserId;
    const rawEvent: Partial<DeviceEventPayload> =
      typeof ownerUserIdOrEvent === 'string' ? (maybeEvent ?? {}) : ownerUserIdOrEvent;
    if (!ownerUserId) return 0;

    const nowMs = Date.now();
    const incomingTs =
      typeof rawEvent.updatedAtMs === 'number' && Number.isFinite(rawEvent.updatedAtMs)
        ? rawEvent.updatedAtMs
        : nowMs;
    const prevTs = this.lastDevicesUpdatedAtByUser.get(ownerUserId) ?? 0;
    const updatedAtMs = Math.max(incomingTs, prevTs);
    this.lastDevicesUpdatedAtByUser.set(ownerUserId, updatedAtMs);

    const devicesSnapshot = Array.isArray(rawEvent.devices)
      ? rawEvent.devices
      : this.deps.listOwnerDevices
        ? this.resolveOwnerDevicesSnapshot(ownerUserId, rawEvent.spaceId ?? undefined)
        : undefined;

    const frame: Record<string, unknown> = {
      ...rawEvent,
      type: 'devices.updated',
      ownerUserId,
      updatedAtMs,
      ...(devicesSnapshot ? { devices: devicesSnapshot } : {}),
    };
    return this.broadcastToUser(ownerUserId, frame);
  }

  broadcastCredentialRevoked(event: CredentialRevokedEventPayload): number {
    if (!event.ownerUserId) return 0;
    return this.broadcastToUser(event.ownerUserId, {
      ...event,
      type: 'credential.revoked',
    });
  }

  private isVerifiedAccountHubSpace(actorUserId: string, spaceId: string): boolean {
    if (!this.deps.liveShare) return false;
    return (
      resolveGatewayAccountHubSpaceId(
        actorUserId,
        this.deps.resolveVerifiedAccountHubSpaceId,
        this.deps.identityService,
      ) === spaceId
    );
  }

  private resolveOwnerDevicesSnapshot(
    ownerUserId: string,
    spaceId?: string,
  ): DeviceSnapshotItem[] {
    if (this.deps.listOwnerDevices) {
      try {
        return this.deps.listOwnerDevices(ownerUserId, spaceId);
      } catch {
        return [];
      }
    }
    const targetSpaceId =
      resolveGatewayAccountHubSpaceId(
        ownerUserId,
        this.deps.resolveVerifiedAccountHubSpaceId,
        this.deps.identityService,
      ) ?? spaceId;
    if (!targetSpaceId) return [];
    try {
      const views = this.deps.devicesService.listDevices(ownerUserId, targetSpaceId, {
        includeRevoked: false,
      });
      return views
        .filter((d) => d.ownerUserId === ownerUserId)
        .map((d) => {
          const rec = d as unknown as Record<string, unknown>;
          const revoked = Boolean(d.revokedAtMs || rec.revoked === true);
          const online =
            typeof rec.online === 'boolean'
              ? rec.online
              : d.status === 'online_idle' || d.status === 'busy';
          return {
            id: d.deviceId,
            deviceId: d.deviceId,
            machineId: typeof rec.machineId === 'string' ? rec.machineId : null,
            name: d.name,
            hostname: typeof rec.hostname === 'string' && rec.hostname ? rec.hostname : d.name,
            alias: typeof rec.alias === 'string' ? rec.alias : null,
            platform: d.platform,
            os: d.platform,
            arch: d.arch,
            clientVersion: d.clientVersion,
            status: d.status,
            state: typeof rec.state === 'string' ? rec.state : revoked ? 'tombstone' : 'active',
            online,
            cloudShareEnabled: Boolean(rec.cloudShareEnabled),
            shareCapabilities: Array.isArray(rec.shareCapabilities)
              ? (rec.shareCapabilities as string[])
              : ['conversations', 'workspaces', 'bots', 'streams'],
            lastSeenAtMs: d.lastSeenAtMs,
            updatedAtMs:
              typeof rec.updatedAtMs === 'number'
                ? rec.updatedAtMs
                : d.lastSeenAtMs ?? d.createdAtMs,
            revoked,
          };
        });
    } catch {
      return [];
    }
  }

  private extractJwtFromRequest(req: IncomingMessage): {
    token: string | null;
    spaceIdQuery?: string;
    rejectedQueryToken: boolean;
  } {
    const parsedUrl = new URL(req.url || '/mobile/v2/ws', 'http://localhost');
    for (const key of parsedUrl.searchParams.keys()) {
      const lower = key.toLowerCase();
      if (
        lower === 'token' ||
        lower === 'access_token' ||
        lower === 'jwt' ||
        lower === 'authorization'
      ) {
        return { token: null, rejectedQueryToken: true };
      }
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

    let actorUserId: string | null = null;
    let authSessionId: string | null = null;
    let activeSpaceId: string | null = null;
    let activeRole: SpaceRole = 'viewer';
    let executionOwnerId: string | null = null;
    let muxUnsub: (() => void) | null = null;
    let muxSpaceId: string | null = null;
    let muxWanted = false;
    let botsEventsUnsub: (() => void) | null = null;
    let botsEventsSpaceId: string | null = null;
    let botsEventsWanted = false;
    let socketClosed = false;
    let cleanedUp = false;
    let muxEpoch = 0;
    let authTimer: ReturnType<typeof setTimeout> | null = null;
    let cleanupPreAuthListener = () => {};
    const downstreamId = `mobile_ws_${++this.downstreamSeq}`;

    const clearAuthTimer = () => {
      if (authTimer) {
        clearTimeout(authTimer);
        authTimer = null;
      }
    };

    const cleanup = () => {
      socketClosed = true;
      clearAuthTimer();
      cleanupPreAuthListener();
      if (cleanedUp) return;
      cleanedUp = true;
      muxWanted = false;
      botsEventsWanted = false;
      muxEpoch += 1;
      muxUnsub?.();
      muxUnsub = null;
      muxSpaceId = null;
      botsEventsUnsub?.();
      botsEventsUnsub = null;
      botsEventsSpaceId = null;
      this.deps.liveShare?.unsubscribeBotEvents(downstreamId);
      this.deps.liveShare?.closeDownstreamSocket(downstreamId, 'downstream-closed');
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

    // Bind socket error and close listeners synchronously before any early return or frame handling
    socket.on('error', (err) => {
      console.warn(
        JSON.stringify({
          level: 'warn',
          event: 'mobile_gateway_socket_error',
          userId: actorUserId,
          spaceId: activeSpaceId,
          code: (err as NodeJS.ErrnoException)?.code,
          message: err instanceof Error ? err.message : String(err),
        }),
      );
      cleanup();
      try {
        if (socket.readyState === WebSocket.OPEN || socket.readyState === WebSocket.CONNECTING) {
          socket.terminate();
        }
      } catch {
        // Ignore terminate error on broken socket
      }
    });
    socket.on('close', cleanup);

    const extracted = this.extractJwtFromRequest(req);
    if (extracted.rejectedQueryToken) {
      socket.close(4001, 'JWT_IN_QUERY_FORBIDDEN');
      return;
    }

    const subscribeBotsEventsForSpace = (userId: string, spaceId: string) => {
      botsEventsUnsub?.();
      botsEventsUnsub = null;
      botsEventsSpaceId = null;
      this.deps.liveShare?.unsubscribeBotEvents(downstreamId);
      if (this.deps.liveShare && this.isVerifiedAccountHubSpace(userId, spaceId)) {
        botsEventsUnsub = this.deps.liveShare.subscribeBotEvents(
          userId,
          spaceId,
          downstreamId,
          (evt) => {
            if (socketClosed || socket.readyState !== WebSocket.OPEN) return;
            socket.send(
              JSON.stringify({
                type: 'dshBots.events.frame',
                spaceId,
                payload: evt,
              }),
            );
          },
        );
      }
      botsEventsSpaceId = spaceId;
    };

    this.connectionEvictors.set(socket, {
      usesSpace: (spaceId) =>
        activeSpaceId === spaceId || muxSpaceId === spaceId || botsEventsSpaceId === spaceId,
      evict: (code, reason) => {
        muxWanted = false;
        botsEventsWanted = false;
        muxEpoch += 1;
        muxUnsub?.();
        muxUnsub = null;
        muxSpaceId = null;
        botsEventsUnsub?.();
        botsEventsUnsub = null;
        botsEventsSpaceId = null;
        this.deps.liveShare?.unsubscribeBotEvents(downstreamId);
        this.deps.liveShare?.closeDownstreamSocket(downstreamId, reason);
        try {
          if (socket.readyState === WebSocket.OPEN || socket.readyState === WebSocket.CONNECTING) {
            socket.close(code, reason);
          }
        } catch {
          // Ignore close error on broken socket
        }
      },
    });

    const authenticate = async (token: string, requestedSpaceId?: string): Promise<boolean> => {
      try {
        const verified = await this.deps.authService.verifyBearerToken(token);
        if (socketClosed) {
          return false;
        }
        const spaceId = requestedSpaceId || extracted.spaceIdQuery || verified.activeSpaceId;
        const execCtx = this.deps.identityService.resolveExecutionContext(
          verified.actorUserId,
          spaceId,
        );
        if (socketClosed) {
          return false;
        }
        actorUserId = execCtx.actorUserId;
        cleanupPreAuthListener();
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
        const devicesSnapshot = this.resolveOwnerDevicesSnapshot(actorUserId, activeSpaceId);
        const updatedAtMs = Math.max(
          Date.now(),
          this.lastDevicesUpdatedAtByUser.get(actorUserId) ?? 0,
        );
        this.lastDevicesUpdatedAtByUser.set(actorUserId, updatedAtMs);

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
            updatedAtMs,
            devices: devicesSnapshot,
          }),
        );
        return true;
      } catch (err) {
        if (socketClosed) {
          return false;
        }
        const code = err instanceof AppError ? err.code : 'UNAUTHORIZED';
        socket.close(code === 'RBAC_SPACE_ACCESS_DENIED' ? 4003 : 4001, code);
        return false;
      }
    };

    let readyPromise: Promise<boolean> | null = null;
    const maxPreAuthBytes = this.deps.config.wsPreAuthMaxBytes;

    if (extracted.token) {
      readyPromise = authenticate(extracted.token);
    } else {
      let preAuthBytes = 0;
      const rawTcpSocket = req.socket;
      const onPreAuthData = (chunk: Buffer | string) => {
        if (actorUserId) return;
        preAuthBytes += typeof chunk === 'string' ? Buffer.byteLength(chunk, 'utf8') : chunk.length;
        if (preAuthBytes > maxPreAuthBytes) {
          cleanup();
          try {
            socket.terminate();
          } catch {
            // Ignore terminate error
          }
          try {
            rawTcpSocket?.destroy();
          } catch {
            // Ignore destroy error
          }
        }
      };
      cleanupPreAuthListener = () => {
        rawTcpSocket?.off?.('data', onPreAuthData);
      };
      rawTcpSocket?.on?.('data', onPreAuthData);

      authTimer = setTimeout(() => {
        if (!actorUserId) {
          socket.close(4001, 'AUTH_TIMEOUT');
        }
      }, 5000);
    }

    socket.on('message', async (raw) => {
      if (!extracted.token && !actorUserId) {
        const rawByteLength = Buffer.isBuffer(raw)
          ? raw.length
          : Array.isArray(raw)
            ? raw.reduce((sum, buf) => sum + buf.length, 0)
            : raw.byteLength;
        if (rawByteLength > maxPreAuthBytes) {
          cleanup();
          try {
            socket.terminate();
          } catch {
            // Ignore terminate error
          }
          return;
        }
      }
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
          const prevSpaceId = activeSpaceId;
          activeSpaceId = execCtx.spaceId;
          activeRole = execCtx.role;
          executionOwnerId = execCtx.executionOwnerId;
          this.socketContexts.set(socket, { userId: actorUserId, spaceId: activeSpaceId });
          if (prevSpaceId !== activeSpaceId) {
            this.deps.liveShare?.closeDownstreamSocket(downstreamId, 'space-switched');
          }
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
              downstreamId,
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
          if (botsEventsWanted) {
            subscribeBotsEventsForSpace(actorUserId, activeSpaceId);
          }
          const runtime = this.deps.runtimeService.getRuntimeStatus(actorUserId, activeSpaceId);
          const devicesSnapshot = this.resolveOwnerDevicesSnapshot(actorUserId, activeSpaceId);
          const updatedAtMs = Math.max(
            Date.now(),
            this.lastDevicesUpdatedAtByUser.get(actorUserId) ?? 0,
          );
          this.lastDevicesUpdatedAtByUser.set(actorUserId, updatedAtMs);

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
              updatedAtMs,
              devices: devicesSnapshot,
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
            downstreamId,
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
        this.deps.liveShare?.closeDownstreamSocket(downstreamId, 'mux-unsubscribe');
        socket.send(
          JSON.stringify({
            type: 'dshd.host.rpc.response',
            payload: { requestId: frame.requestId, ok: true, value: { unsubscribed: true } },
          }),
        );
        return;
      }

      if (frame.type === 'dshBots.events.subscribe') {
        const targetSpaceId = frame.spaceId ?? activeSpaceId;
        try {
          this.deps.identityService.resolveExecutionContext(actorUserId, targetSpaceId);
          botsEventsWanted = true;
          subscribeBotsEventsForSpace(actorUserId, targetSpaceId);
          socket.send(
            JSON.stringify({
              type: 'dshd.host.rpc.response',
              payload: {
                requestId: frame.requestId,
                ok: true,
                value: { subscribed: true, spaceId: targetSpaceId },
              },
            }),
          );
        } catch (err) {
          socket.send(
            JSON.stringify({
              type: 'dshd.host.rpc.response',
              payload: formatMobileErrorPayload(frame.requestId, err),
            }),
          );
        }
        return;
      }

      if (frame.type === 'dshBots.events.unsubscribe') {
        botsEventsWanted = false;
        botsEventsUnsub?.();
        botsEventsUnsub = null;
        botsEventsSpaceId = null;
        this.deps.liveShare?.unsubscribeBotEvents(downstreamId);
        socket.send(
          JSON.stringify({
            type: 'dshd.host.rpc.response',
            payload: {
              requestId: frame.requestId,
              ok: true,
              value: { unsubscribed: true },
            },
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
    downstreamId: string,
  ): Promise<() => void> {
    const initialStatus = this.deps.runtimeService.getRuntimeStatus(actorUserId, spaceId);
    const hasOnlineDevice = this.hasOnlineBoundDevice(initialStatus);
    const accountHubActive = this.isVerifiedAccountHubSpace(actorUserId, spaceId);
    const hasLivePeers =
      accountHubActive && hasGatewayActiveLivePeers(this.deps.liveShare, actorUserId, spaceId);

    let cloudRuntime: SandboxInstanceDescriptor | null = null;
    try {
      cloudRuntime = await this.resolveCloudUpstreamRuntime(actorUserId, spaceId, false);
    } catch (err) {
      const canDegradeControlPlaneOnly =
        err instanceof AppError &&
        (err.code === 'CLOUD_SANDBOX_DISABLED' ||
          ((hasOnlineDevice || hasLivePeers) &&
            (err.code === 'SUBSCRIPTION_REQUIRED' ||
              err.code === 'PLAN_LIMIT_EXCEEDED' ||
              err.code === 'QUOTA_EXCEEDED' ||
              err.code === 'RUNTIME_UNAVAILABLE')));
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

    let liveSeq = 0;
    const unsubLiveCatalog =
      accountHubActive && this.deps.liveShare
        ? this.deps.liveShare.subscribeCatalogChanges(
            actorUserId,
            spaceId,
            downstreamId,
            (evt) => {
              if (socket.readyState !== 1) return;
              const emitLiveMux = (payload: Record<string, unknown>) => {
                liveSeq += 1;
                const rpcId = `cloud::${spaceId}::peer_${liveSeq}`;
                socket.send(
                  JSON.stringify({
                    type: 'dshd.host.mux.frame',
                    spaceId,
                    payload: {
                      rpcId,
                      envelope: {
                        type: 'server-request',
                        rpcId,
                        payload,
                      },
                    },
                  }),
                );
              };

              if (evt.kind === 'offline') {
                emitLiveMux({
                  type: 'peer/offline',
                  originMachineId: evt.machineId,
                  originDeviceId: evt.deviceId,
                  spaceId,
                });
              }
              for (const ses of evt.sessionsUpsert ?? []) {
                emitLiveMux({
                  type: 'host/session-added',
                  ...ses,
                  shareSource: 'live-peer',
                });
              }
              for (const sid of [...(evt.sessionsRemove ?? []), ...(evt.evictedSessionIds ?? [])]) {
                emitLiveMux({
                  type: 'host/session-removed',
                  sessionId: sid,
                  originMachineId: evt.machineId,
                });
              }
            },
          )
        : null;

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
        unsubLiveCatalog?.();
        releaseStream?.();
        throw err;
      }
    }

    return () => {
      unsubControlPlane();
      unsubLiveCatalog?.();
      unsubUpstream?.();
      releaseStream?.();
    };
  }

  private async invokeUpstreamBotRpc(input: {
    upstreamBaseUrl: string;
    spaceId: string;
    actorUserId: string;
    executionOwnerId: string;
    role: SpaceRole;
    botMethod: string;
    params: Record<string, unknown>;
  }): Promise<unknown> {
    const targetBotId =
      typeof input.params.botId === 'string' && input.params.botId.trim()
        ? input.params.botId.trim()
        : null;
    const placementMeta = this.deps.botPlacements
      ? this.deps.botPlacements.getSpaceProxyPlacementMeta(input.spaceId, targetBotId)
      : { leaseEpoch: 1, snapshotRevision: 1 };
    const internalToken = deriveSandboxInternalToken(this.deps.config, input.spaceId);

    if (typeof this.upstreamBridge.invokeBotRpc === 'function') {
      return this.upstreamBridge.invokeBotRpc({
        upstreamBaseUrl: input.upstreamBaseUrl,
        spaceId: input.spaceId,
        actorUserId: input.actorUserId,
        executionOwnerId: input.executionOwnerId,
        role: input.role,
        botMethod: input.botMethod,
        params: input.params,
        internalToken,
        placementEpoch: placementMeta.leaseEpoch,
        snapshotRevision: placementMeta.snapshotRevision,
      });
    }
    return this.upstreamBridge.invokeHostRpc({
      upstreamBaseUrl: input.upstreamBaseUrl,
      spaceId: input.spaceId,
      actorUserId: input.actorUserId,
      executionOwnerId: input.executionOwnerId,
      role: input.role,
      method: 'dshBots.rpc',
      payload: { method: input.botMethod, params: input.params },
    });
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
      const payloadObj =
        ctx.payload && typeof ctx.payload === 'object' && !Array.isArray(ctx.payload)
          ? (ctx.payload as Record<string, unknown>)
          : {};

      // Special-case dshBots.rpc before generic RBAC so read-only bot methods respect read/write tier,
      // while missing/empty payload preserves strict requireWrite=true (blocking viewers).
      if (ctx.method === 'dshBots.rpc') {
        const botMethod = readNonEmptyString(payloadObj.method);
        const botParams = isPlainRecord(payloadObj.params) ? payloadObj.params : {};
        const botRequireWrite = botMethod ? !MOBILE_BOT_RPC_READONLY_METHODS.has(botMethod) : true;
        const execCtx = this.deps.identityService.resolveExecutionContext(
          ctx.actorUserId,
          ctx.spaceId,
          { requireWrite: botRequireWrite },
        );
        if (!botMethod) {
          throw new AppError({
            code: 'VALIDATION_ERROR',
            status: 400,
            message: 'dshBots.rpc requires payload.method',
          });
        }

        const accountHubActive = this.isVerifiedAccountHubSpace(execCtx.actorUserId, ctx.spaceId);
        const peerTarget =
          findPeerIdInParams(botParams, { mode: 'bot' }) ??
          findPeerIdInParams(payloadObj, { mode: 'bot' });

        let value: unknown;
        if (peerTarget) {
          const peerClass = classifyPeerBotMethod(botMethod);
          if (peerClass === 'blocked' || peerClass === 'unknown') {
            throw new AppError({
              code: 'DSH_BOTS_METHOD_FORBIDDEN',
              status: 403,
              message: `Bot RPC method '${botMethod}' is forbidden on live peer targets`,
              details: { originMachineId: peerTarget.parsed.machineId },
            });
          }
          if (!this.deps.liveShare || !accountHubActive) {
            throw new AppError({
              code: 'CLOUD_SHARE_SPACE_MISMATCH',
              status: 403,
              message: 'Live shared peer Bot RPC is only permitted in personal Account Hub space',
            });
          }
          const peerRes = await this.deps.liveShare.routePeerBotRpc({
            actorUserId: execCtx.actorUserId,
            spaceId: ctx.spaceId,
            machineId: peerTarget.parsed.machineId,
            botMethod,
            params: stripGatewayClientActor(botParams),
          });
          if (!peerRes.ok) {
            throw new AppError({
              code: peerRes.error.code as ErrorCode,
              status: 503,
              message: peerRes.error.message,
              details: peerRes.error.details,
            });
          }
          value = peerRes.value;
        } else {
          if (!MOBILE_BOT_RPC_ALLOWED_METHODS.has(botMethod)) {
            throw new AppError({
              code: 'DSH_BOTS_METHOD_FORBIDDEN',
              status: 403,
              message: `Bot RPC method '${botMethod}' is not permitted`,
            });
          }

          const isAggregatedBotList =
            accountHubActive &&
            Boolean(this.deps.liveShare) &&
            BOT_LIST_AGGREGATION_METHODS.has(botMethod);
          const peerBots =
            isAggregatedBotList && this.deps.liveShare
              ? this.deps.liveShare.listAggregatedBots(execCtx.actorUserId, ctx.spaceId)
              : [];

          let runtime: SandboxInstanceDescriptor | null = null;
          try {
            runtime = await this.resolveCloudUpstreamRuntime(
              ctx.actorUserId,
              ctx.spaceId,
              botRequireWrite,
            );
          } catch (err) {
            if (isAggregatedBotList && peerBots.length > 0) {
              runtime = null;
            } else {
              throw err;
            }
          }

          if (runtime && runtime.state === 'running' && runtime.upstreamBaseUrl) {
            this.deps.runtimeService.touchRuntime(ctx.spaceId);
            const cloudResult = await this.invokeUpstreamBotRpc({
              upstreamBaseUrl: runtime.upstreamBaseUrl,
              spaceId: ctx.spaceId,
              actorUserId: execCtx.actorUserId,
              executionOwnerId: execCtx.executionOwnerId,
              role: execCtx.role,
              botMethod,
              params: stripGatewayClientActor(botParams),
            });
            value =
              isAggregatedBotList && peerBots.length > 0
                ? mergeMobileBotsResult(cloudResult, peerBots)
                : cloudResult;
          } else if (isAggregatedBotList) {
            value = mergeMobileBotsResult({ bots: [] }, peerBots);
          } else {
            throw new AppError({
              code: 'RUNTIME_UNAVAILABLE',
              status: 503,
              retryable: true,
              message: `Space ${ctx.spaceId} runtime is unavailable for Bot RPC '${botMethod}'`,
            });
          }
        }

        socket.send(
          JSON.stringify({
            type: 'dshd.host.rpc.response',
            payload: { requestId: ctx.requestId, ok: true, value },
          }),
        );
        return;
      }

      const requireWrite = HOST_WRITE_METHODS.has(ctx.method);
      const execCtx = this.deps.identityService.resolveExecutionContext(
        ctx.actorUserId,
        ctx.spaceId,
        { requireWrite },
      );

      const accountHubActive = this.isVerifiedAccountHubSpace(execCtx.actorUserId, ctx.spaceId);
      let value: unknown;

      // Check for direct `peer~<machineId>~` entity RPCs (Contract §6).
      const peerTarget =
        ctx.method !== 'credentials.describe' && ctx.method !== 'host.describe'
          ? findPeerIdInParams(payloadObj, { mode: 'all' })
          : null;

      if (peerTarget) {
        if (isLivePeerDeleteMethod(ctx.method)) {
          throw new AppError({
            code: LIVE_PEER_DELETE_SOURCE_ONLY_CODE,
            status: 403,
            message: 'Shared peer sessions and workspaces can only be deleted on their source device',
            details: {
              originMachineId: peerTarget.parsed.machineId,
              targetId: peerTarget.entityId,
              shareSource: 'live-peer',
            },
          });
        }
        if (!this.deps.liveShare || !accountHubActive) {
          throw new AppError({
            code: 'CLOUD_SHARE_SPACE_MISMATCH',
            status: 403,
            message: 'Live shared peer RPC is only permitted in personal Account Hub space',
          });
        }
        const tunnelMethod = mapMobileMethodToPeerRpc(ctx.method);
        const peerRes = await this.deps.liveShare.routePeerRpc({
          actorUserId: execCtx.actorUserId,
          spaceId: ctx.spaceId,
          machineId: peerTarget.parsed.machineId,
          method: tunnelMethod,
          params: stripGatewayClientActor(payloadObj),
        });
        if (!peerRes.ok) {
          throw new AppError({
            code: peerRes.error.code as ErrorCode,
            status: 503,
            message: peerRes.error.message,
            details: peerRes.error.details,
          });
        }
        const adapted = adaptPeerRpcValueForMobileSpa(ctx.method, peerRes.value);
        value = sanitizeGatewayHostResult(ctx.method, adapted);
      } else if (ctx.method === 'credentials.describe') {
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
          } else if (ctx.method === 'host.listDirectory') {
            value = { currentPath: '.', entries: [] };
          } else {
            throw new AppError({
              code: 'RUNTIME_UNAVAILABLE',
              status: 503,
              retryable: true,
              message: `No active space runtime available for Host RPC method '${ctx.method}'`,
            });
          }
        }
      } else {
        const isAccountHubAggregated =
          accountHubActive &&
          Boolean(this.deps.liveShare) &&
          (ctx.method === 'workspace.list' ||
            ctx.method === 'session.list' ||
            ctx.method === 'session.search');
        const hasLivePeers =
          isAccountHubAggregated &&
          hasGatewayActiveLivePeers(this.deps.liveShare, execCtx.actorUserId, ctx.spaceId);

        let runtime: SandboxInstanceDescriptor | null = null;
        try {
          runtime = await this.resolveCloudUpstreamRuntime(
            ctx.actorUserId,
            ctx.spaceId,
            requireWrite,
          );
        } catch (err) {
          if (hasLivePeers) {
            runtime = null;
          } else {
            throw err;
          }
        }
        const hasUpstream = Boolean(
          runtime && runtime.state === 'running' && runtime.upstreamBaseUrl,
        );

        const peerSearchPromise =
          ctx.method === 'session.search' && hasLivePeers && this.deps.liveShare
            ? this.deps.liveShare
                .fanOutSessionSearch({
                  actorUserId: execCtx.actorUserId,
                  spaceId: ctx.spaceId,
                  payload: stripGatewayClientActor(payloadObj),
                  timeoutMs: LIVE_SHARE_QUOTAS.searchFanOutTimeoutMs,
                })
                .catch(() => ({ items: [], partial: true, timedOutDevices: [] }))
            : null;

        if (hasUpstream && runtime?.upstreamBaseUrl) {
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

          if (isAccountHubAggregated && this.deps.liveShare) {
            if (ctx.method === 'workspace.list') {
              const peerWs = this.deps.liveShare.listAggregatedWorkspaces(
                execCtx.actorUserId,
                ctx.spaceId,
              );
              if (peerWs.length > 0) {
                value = mergeMobileWorkspacesResult(value, peerWs);
              }
            } else if (ctx.method === 'session.list') {
              const peerSessions = this.deps.liveShare.listAggregatedSessions(
                execCtx.actorUserId,
                ctx.spaceId,
              ).sessions;
              if (peerSessions.length > 0) {
                value = mergeMobileSessionsResult(value, peerSessions);
              }
            } else if (ctx.method === 'session.search' && peerSearchPromise) {
              const peerSearch = await peerSearchPromise;
              const baseObj = isPlainRecord(value) ? { ...value } : {};
              const baseItems = Array.isArray(baseObj.items) ? baseObj.items : [];
              const seen = new Set<string>();
              for (const item of baseItems) {
                if (isPlainRecord(item) && typeof item.sessionId === 'string' && item.sessionId) {
                  seen.add(item.sessionId);
                }
              }
              const combined = [...baseItems];
              for (const hit of peerSearch.items) {
                if (isPlainRecord(hit) && typeof hit.sessionId === 'string' && hit.sessionId) {
                  if (seen.has(hit.sessionId)) continue;
                  seen.add(hit.sessionId);
                }
                combined.push(hit);
              }
              value = {
                ...baseObj,
                items: combined,
                ...(peerSearch.partial
                  ? { partial: true, timedOutDevices: peerSearch.timedOutDevices }
                  : {}),
              };
            }
          }
        } else {
          switch (ctx.method) {
            case 'session.list': {
              const items = this.deps.sessionService.listSessions(ctx.actorUserId, ctx.spaceId);
              const base = { items: slimSessionListItems(items) };
              if (isAccountHubAggregated && this.deps.liveShare) {
                const peerSessions = this.deps.liveShare.listAggregatedSessions(
                  execCtx.actorUserId,
                  ctx.spaceId,
                ).sessions;
                value =
                  peerSessions.length > 0 ? mergeMobileSessionsResult(base, peerSessions) : base;
              } else {
                value = base;
              }
              break;
            }
            case 'workspace.list': {
              if (isAccountHubAggregated && this.deps.liveShare) {
                const peerWs = this.deps.liveShare.listAggregatedWorkspaces(
                  execCtx.actorUserId,
                  ctx.spaceId,
                );
                value = mergeMobileWorkspacesResult({ items: [] }, peerWs);
                break;
              }
              throw new AppError({
                code: 'RUNTIME_UNAVAILABLE',
                status: 503,
                retryable: true,
                message: `No active space runtime available for Host RPC method '${ctx.method}'`,
              });
            }
            case 'session.search': {
              if (peerSearchPromise) {
                const peerSearch = await peerSearchPromise;
                value = {
                  items: peerSearch.items,
                  hasMore: false,
                  partial: peerSearch.partial,
                  timedOutDevices: peerSearch.timedOutDevices,
                };
                break;
              }
              throw new AppError({
                code: 'RUNTIME_UNAVAILABLE',
                status: 503,
                retryable: true,
                message: `No active space runtime available for Host RPC method '${ctx.method}'`,
              });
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
              throw new AppError({
                code: 'RUNTIME_UNAVAILABLE',
                status: 503,
                retryable: true,
                message: `No active space runtime available for Host RPC method '${ctx.method}'`,
              });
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
          payload: formatMobileErrorPayload(ctx.requestId, err),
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
        } else if (this.cloudGitExecutor) {
          value = await this.cloudGitExecutor({
            spaceId: ctx.spaceId,
            actorUserId: execCtx.actorUserId,
            executionOwnerId: execCtx.executionOwnerId,
            action: ctx.action,
            cwd: ctx.cwd,
            payload: ctx.payload,
          });
        } else {
          throw new AppError({
            code: 'RUNTIME_UNAVAILABLE',
            status: 503,
            retryable: true,
            message: `No active space runtime available for Git action '${ctx.action}'`,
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
    this.lastDevicesUpdatedAtByUser.clear();
  }
}
