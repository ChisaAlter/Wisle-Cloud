/**
 * Frozen TypeScript interfaces and shared types for Plane A Online-Only Live Federation
 * (ephemeral RAM catalog, stream multiplexing, peer RPC routing, and real-time device events).
 *
 * ZERO-PERSISTENCE INVARIANT: All Plane A catalog and stream types below exist strictly
 * in ephemeral process RAM bound to active outbound device WSS tunnels.
 */

export type ShareCapability = 'conversations' | 'workspaces' | 'bots' | 'streams' | (string & {});

export const DEFAULT_SHARE_CAPABILITIES: readonly ShareCapability[] = [
  'conversations',
  'workspaces',
  'bots',
  'streams',
];

export const ALLOWED_STREAM_ENDPOINTS = [
  'session/follow',
  '$events',
  '/dsh-bots/events',
  'workspace/follow',
  'session/control',
  'sessionStatus/follow',
] as const;

export type AllowedStreamEndpoint = (typeof ALLOWED_STREAM_ENDPOINTS)[number];

export const LIVE_SHARE_QUOTAS = {
  maxCatalogPayloadBytes: 524_288, // 512 KiB
  maxWorkspacesPerMachine: 200,
  maxSessionsPerMachine: 2_000,
  maxBotsPerMachine: 200,
  offlineGraceMs: 10_000,
  maxConcurrentStreamsPerTunnel: 32,
  maxStreamOutboxBytes: 1_048_576, // 1 MiB
  maxSingleSnapshotFrameBytes: 8 * 1024 * 1024, // 8 MiB single snapshot/baseline frame when idle
  orphanSweeperIntervalMs: 30_000,
  searchFanOutTimeoutMs: 1_800,
} as const;

export interface PeerEntityProvenance {
  shareSource?: 'live-peer' | 'cloud-sandbox' | string;
  originMachineId?: string;
  originDeviceId?: string;
  originHostName?: string;
  originPlatform?: string;
}

export interface PeerWorkspaceSummary extends PeerEntityProvenance {
  workspaceId: string;
  title?: string;
  path?: string;
  gitRemoteKey?: string;
  createdAt?: string;
  updatedAt?: string;
  sessionIds?: string[];
  [key: string]: unknown;
}

export interface PeerSessionSummary extends PeerEntityProvenance {
  sessionId: string;
  workspaceId?: string;
  cwd?: string;
  isScratch?: boolean;
  scratchCwd?: string;
  title?: string;
  running?: boolean;
  status?: string | Record<string, unknown>;
  sessionStatus?: Record<string, unknown>;
  unread?: boolean;
  waitingForApproval?: boolean;
  activity?: Record<string, unknown>;
  updatedAtMs?: number;
  projections?: Record<string, unknown>;
  [key: string]: unknown;
}

export interface PeerBotSummary extends PeerEntityProvenance {
  id: string;
  botId?: string;
  name?: string;
  role?: string;
  status?: string;
  paused?: boolean;
  homePath?: string;
  hostKind?: 'device-shared' | 'cloud-sandbox' | 'local' | string;
  [key: string]: unknown;
}

export interface ShareCatalogSnapshot {
  machineId: string;
  deviceId: string;
  hostName: string;
  platform: string;
  scratchCwd?: string | null;
  generatedAtMs: number;
  truncated?: boolean;
  workspaces: PeerWorkspaceSummary[];
  sessions: PeerSessionSummary[];
  bots: PeerBotSummary[];
  pinnedSessionIds?: string[];
  archivedSessionIds?: string[];
}

export interface ShareCatalogDelta {
  machineId: string;
  deviceId: string;
  hostName?: string;
  platform?: string;
  scratchCwd?: string | null;
  tsMs: number;
  workspacesUpsert?: PeerWorkspaceSummary[];
  workspacesRemove?: string[];
  sessionsUpsert?: PeerSessionSummary[];
  sessionsRemove?: string[];
  botsUpsert?: PeerBotSummary[];
  botsRemove?: string[];
  botsChanged?: boolean;
  pinnedSessionIds?: string[];
  archivedSessionIds?: string[];
}

export interface ShareEvictPayload {
  machineId: string;
  workspaceIds?: string[];
  sessionIds?: string[];
  botIds?: string[];
}

export interface PeerDeviceLiveState {
  ownerUserId: string;
  spaceId: string;
  deviceId: string;
  machineId: string;
  hostName: string;
  platform: string;
  scratchCwd: string | null;
  enabled: boolean;
  shareCapabilities: ShareCapability[];
  online: boolean;
  graceTimerActive: boolean;
  truncated: boolean;
  generatedAtMs: number;
  updatedAtMs: number;
  workspaces: PeerWorkspaceSummary[];
  sessions: PeerSessionSummary[];
  bots: PeerBotSummary[];
  pinnedSessionIds: string[];
  archivedSessionIds: string[];
}

export interface StreamOpenRequest {
  type?: 'stream.open';
  streamId: string;
  endpoint: AllowedStreamEndpoint | string;
  payload?: Record<string, unknown>;
  params?: Record<string, unknown>;
}

export interface StreamItemFrame {
  type: 'stream.item';
  streamId: string;
  seq: number;
  value: unknown;
}

export interface StreamEndFrame {
  type: 'stream.end';
  streamId: string;
  reason?: string;
}

export interface StreamErrorFrame {
  type: 'stream.error';
  streamId: string;
  error: {
    code: string;
    message: string;
    details?: Record<string, unknown>;
  };
}

export interface StreamCancelFrame {
  type: 'stream.cancel';
  streamId: string;
  reason?: string;
}

export type TunnelStreamInboundFrame = StreamItemFrame | StreamEndFrame | StreamErrorFrame;

export type TunnelStreamOutboundFrame =
  | (StreamOpenRequest & { type: 'stream.open' })
  | StreamCancelFrame;

export interface PeerStreamCallbacks {
  onItem: (frame: StreamItemFrame) => void;
  onEnd?: (frame: StreamEndFrame) => void;
  onError?: (frame: StreamErrorFrame) => void;
}

export interface PeerStreamHandle {
  streamId: string;
  machineId: string;
  deviceId: string;
  endpoint: string;
  cancel: (reason?: string) => void;
}

export interface BotEventsChangedPayload {
  type: string;
  originMachineId: string;
  originDeviceId?: string;
  botId?: string;
  offlineMachineId?: string | null;
  ts: number;
  event?: Record<string, unknown>;
  [key: string]: unknown;
}

export interface CatalogChangeEvent {
  kind: 'sync' | 'delta' | 'evict' | 'offline';
  ownerUserId: string;
  spaceId: string;
  machineId: string;
  deviceId: string;
  workspacesUpsert?: PeerWorkspaceSummary[];
  workspacesRemove?: string[];
  sessionsUpsert?: PeerSessionSummary[];
  sessionsRemove?: string[];
  botsChanged?: boolean;
  pinnedSessionIdsChanged?: boolean;
  archivedSessionIdsChanged?: boolean;
  evictedWorkspaceIds?: string[];
  evictedSessionIds?: string[];
  evictedBotIds?: string[];
  tsMs: number;
}

export interface PeerRpcRequestOptions {
  actorUserId: string;
  spaceId: string;
  machineId: string;
  method: string;
  params?: Record<string, unknown>;
  timeoutMs?: number;
  signal?: AbortSignal;
}

export interface PeerBotRpcRequestOptions {
  actorUserId: string;
  spaceId: string;
  machineId: string;
  botMethod: string;
  params?: Record<string, unknown>;
  timeoutMs?: number;
}

export type PeerRpcResult =
  | {
      ok: true;
      value: unknown;
      deviceId: string;
      machineId: string;
      hostName: string;
    }
  | {
      ok: false;
      error: {
        code: string;
        message: string;
        details?: Record<string, unknown>;
        retryable?: boolean;
      };
      deviceId?: string;
      machineId: string;
      hostName?: string;
    };

export interface PeerSearchFanOutResult {
  items: unknown[];
  partial: boolean;
  timedOutDevices: string[];
}

export interface LiveShareStats {
  connectedMachines: number;
  totalWorkspaces: number;
  totalSessions: number;
  totalBots: number;
  activeStreams: number;
  botSubscribers: number;
  catalogSubscribers: number;
  graceTimersPending: number;
}

export interface LiveShareCatalogContext {
  ownerUserId: string;
  spaceId: string;
  deviceId: string;
  shareCapabilities?: ShareCapability[];
}

export interface LiveShareGateway {
  syncCatalog(
    ctx: LiveShareCatalogContext,
    snapshot: ShareCatalogSnapshot,
    rawByteLength?: number,
  ): PeerDeviceLiveState;

  applyCatalogDelta(
    ctx: LiveShareCatalogContext,
    delta: ShareCatalogDelta,
  ): PeerDeviceLiveState | null;

  applyEviction(ctx: LiveShareCatalogContext, eviction: ShareEvictPayload): void;

  evictDevice(deviceId: string, options?: { reason?: string; immediate?: boolean }): void;

  evictMachine(
    ownerUserId: string,
    machineId: string,
    options?: { reason?: string; immediate?: boolean },
  ): void;

  handleGoingOffline(ctx: {
    ownerUserId: string;
    spaceId: string;
    deviceId: string;
    machineId?: string;
    reason?: string;
  }): void;

  handleUnexpectedDisconnect(ctx: {
    ownerUserId: string;
    spaceId: string;
    deviceId: string;
    machineId?: string;
    graceMs?: number;
  }): void;

  cancelOfflineGrace(ownerUserId: string, machineId: string): void;

  getPeerState(ownerUserId: string, machineId: string): PeerDeviceLiveState | null;

  listAggregatedWorkspaces(ownerUserId: string, spaceId: string): PeerWorkspaceSummary[];

  listAggregatedSessions(
    ownerUserId: string,
    spaceId: string,
  ): {
    sessions: PeerSessionSummary[];
    pinnedSessionIds: string[];
    archivedSessionIds: string[];
    remoteScratchCwds: string[];
  };

  listAggregatedBots(ownerUserId: string, spaceId: string): PeerBotSummary[];

  routePeerRpc(options: PeerRpcRequestOptions): Promise<PeerRpcResult>;

  routePeerBotRpc(options: PeerBotRpcRequestOptions): Promise<PeerRpcResult>;

  fanOutSessionSearch(options: {
    actorUserId: string;
    spaceId: string;
    payload: Record<string, unknown>;
    timeoutMs?: number;
  }): Promise<PeerSearchFanOutResult>;

  openPeerStream(
    options: {
      actorUserId: string;
      spaceId: string;
      machineId: string;
      downstreamId: string;
      endpoint: AllowedStreamEndpoint | string;
      payload?: Record<string, unknown>;
      streamId?: string;
    },
    callbacks: PeerStreamCallbacks,
  ): PeerStreamHandle;

  cancelPeerStream(streamId: string, reason?: string): void;

  closeDownstreamSocket(downstreamId: string, reason?: string): void;

  handleTunnelStreamFrame(deviceId: string, frame: TunnelStreamInboundFrame): void;

  subscribeBotEvents(
    ownerUserId: string,
    spaceId: string,
    downstreamId: string,
    listener: (event: BotEventsChangedPayload) => void,
  ): () => void;

  unsubscribeBotEvents(downstreamId: string): void;

  notifyBotEventsChanged(
    ownerUserId: string,
    spaceId: string,
    machineId: string,
    event: Record<string, unknown>,
    deviceId?: string,
  ): void;

  subscribeCatalogChanges(
    ownerUserId: string,
    spaceId: string,
    downstreamId: string,
    listener: (event: CatalogChangeEvent) => void,
  ): () => void;

  getStats(): LiveShareStats;

  close?(): void;
}

export interface DeviceSnapshotItem {
  id: string;
  deviceId: string;
  machineId: string | null;
  name: string;
  hostname: string;
  alias: string | null;
  platform: string;
  os: string;
  arch: string;
  clientVersion: string;
  status: string;
  state: string;
  online: boolean;
  cloudShareEnabled: boolean;
  shareCapabilities: ShareCapability[];
  lastSeenAtMs: number | null;
  updatedAtMs: number;
  revoked: boolean;
}

export interface DeviceEventPayload {
  type: 'devices.updated';
  ownerUserId: string;
  spaceId?: string | null;
  action?: 'registered' | 'online' | 'offline' | 'cloud_share_updated' | 'revoked' | 'updated';
  deviceId?: string;
  machineId?: string | null;
  revoked?: boolean;
  boundDeviceId?: string | null;
  device?: DeviceSnapshotItem;
  devices?: DeviceSnapshotItem[];
  updatedAtMs: number;
}

export interface CredentialRevokedEventPayload {
  type: 'credential.revoked';
  credentialId?: string;
  id?: string;
  ownerUserId?: string;
  spaceId?: string | null;
}

export interface DeviceEventBroadcaster {
  broadcastDevicesUpdated(event: DeviceEventPayload): void;
  broadcastCredentialRevoked(event: CredentialRevokedEventPayload): void;
}
