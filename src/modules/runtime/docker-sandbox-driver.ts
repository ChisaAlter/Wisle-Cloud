import { awaitVolumeReader, volumeReaderSpec, volumeUnavailable, type VolumeEndpoint, type VolumeRequest } from './volume-reader.js';
import { probeRuntimeHealth, runnerCatalog } from './capabilities.js';
import { execFile } from 'node:child_process';
import { createHmac } from 'node:crypto';
import { promisify } from 'node:util';
import type { WisleCloudConfig } from '../../config.js';
import { AppError } from '../../shared/errors.js';
import {
  isValidMachineSize,
  normalizeMachineSize,
  SANDBOX_MACHINE_SPECS,
  type SandboxMachineSize,
} from '../billing/plans.js';
import { comparePendingSettlementOrder } from '../billing/subscription-service.js';
import { newId } from '../identity/service.js';
import type {
  ExecutionMode,
  RuntimeState,
  SandboxDriver,
  SandboxInstanceDescriptor,
} from './sandbox-driver.js';
import { allocateLoopbackPort, assertSafeSpaceId } from './self-hosted-runner.js';

const execFileAsync = promisify(execFile);

const CONTAINER_DSH_HOME = '/home/wisle/.dsh';
const CONTAINER_HOME = '/home/wisle';

export const SANDBOX_INTERNAL_TOKEN_HEADER = 'x-wisle-internal-token';
export const SANDBOX_SPACE_ID_HEADER = 'x-wisle-space-id';
export const SANDBOX_INTERNAL_TOKEN_ENV = 'WISLE_SANDBOX_INTERNAL_TOKEN';

/**
 * Derive a deterministic, high-entropy per-Space internal authentication token
 * for trusted control-plane -> sandbox `/_wisle/*` calls.
 * Never exposes `jwtSecret` directly and stays stable across container sleep/wake
 * and control-plane restarts.
 */
export function deriveSandboxInternalToken(
  config: Pick<WisleCloudConfig, 'jwtSecret'>,
  spaceId: string,
): string {
  assertSafeSpaceId(spaceId);
  return createHmac('sha256', config.jwtSecret)
    .update(`wisle:sandbox-internal-token:v1:${spaceId}`)
    .digest('hex');
}

const FORBIDDEN_SANDBOX_ENV_KEYS = new Set([
  'WISLE_JWT_SECRET',
  'WISLE_CREDENTIALS_MASTER_KEY',
  'CREDENTIALS_MASTER_KEY',
  'DATABASE_URL',
  'GITHUB_CLIENT_SECRET',
  'WISLE_CLOUD_CONTROL_TOKEN',
  'DSH_DESKTOP_INSTALL_TOKEN',
]);

const RUNNER_TOKEN_BOOTSTRAP_TIMEOUT_MS = 15_000;
const RUNNER_TOKEN_REFRESH_MARGIN_MS = 60 * 60 * 1000;
const RUNNER_TOKEN_REFRESH_BACKOFF_MS = 30_000;

export interface SandboxRunnerTokenProvider {
  mintToken(input: {
    executionOwnerId: string;
    spaceId: string;
    runnerId: string;
  }): Promise<{ token: string; sessionId: string }>;
  isTokenUsable(input: {
    sessionId: string;
    executionOwnerId: string;
    spaceId: string;
    minRemainingMs: number;
  }): boolean;
  revokeSpaceTokens(spaceId: string, keepSessionId?: string): void;
}

export interface DockerCommandResult {
  stdout: string;
  stderr: string;
  exitCode: number;
}

export type DockerCommandExecutor = (
  bin: string,
  args: string[],
  opts?: { signal?: AbortSignal; timeoutMs?: number },
) => Promise<DockerCommandResult>;

export type SandboxHealthProbe = (
  upstreamBaseUrl: string,
  opts?: { signal?: AbortSignal; spaceId?: string },
) => Promise<boolean>;

export interface DockerInspectState {
  running: boolean;
  status: string;
  exitCode?: number;
  finishedAtMs?: number;
  containerId?: string;
  hostIp?: string;
  hostPort?: number;
}

export type DockerInspectResult =
  | { outcome: 'found'; state: DockerInspectState }
  | { outcome: 'not_found' }
  | { outcome: 'unknown'; error: string };

export interface DockerManagedContainerInfo {
  containerName: string;
  containerId?: string;
  running: boolean;
  spaceId?: string;
  runnerId?: string;
  executionOwnerId?: string;
  actorUserId?: string;
  machineSize?: SandboxMachineSize;
  hostPort?: number;
  volumeName?: string;
}

export interface SandboxSessionEndedEvent {
  spaceId: string;
  runnerId: string;
  executionOwnerId: string;
  actorUserId: string;
  machineSize: SandboxMachineSize;
  startedAtMs: number;
  endedAtMs: number;
  durationSeconds: number;
  reason: 'tick' | 'stop' | 'idle_sleep' | 'unexpected_exit' | 'shutdown' | 'evicted';
  idempotencyKey: string;
  billingRunId: string;
  sliceSeq: number;
  entitlementPeriodStartMs: number | null;
}

export interface SandboxEvictionEvent {
  spaceId: string;
  executionOwnerId: string;
  reason: string;
  errorCode?: string;
}

export interface SettledPendingSliceSummary {
  idempotencyKey: string;
  spaceId: string;
  billingRunId: string;
  sliceSeq: number;
  committedEndedAtMs: number;
}

export interface DockerSandboxDriverOptions {
  executor?: DockerCommandExecutor;
  dockerEngineUrl?: string;
  fetchImpl?: typeof fetch;
  portAllocator?: () => Promise<number>;
  healthProbe?: SandboxHealthProbe;
  runnerTokenProvider?: SandboxRunnerTokenProvider;
  onDescriptorUpdate?: (descriptor: SandboxInstanceDescriptor) => void;
  onSandboxSessionEnded?: (
    event: SandboxSessionEndedEvent,
  ) => { committedEndedAtMs?: number } | void | Promise<{ committedEndedAtMs?: number } | void>;
  persistPendingSettlement?: (event: SandboxSessionEndedEvent) => void | Promise<void>;
  onSettlementFailed?: (idempotencyKey: string, errorMessage: string) => void | Promise<void>;
  onReplayPendingSettlements?: (handledOwners?: ReadonlySet<string>) => void | Promise<void>;
  drainOwnerPendingSettlements?: (
    ownerUserId: string,
  ) => Promise<{ allSettled: boolean; settled: SettledPendingSliceSummary[] }>;
  getPendingCoverageForRun?: (
    spaceId: string,
    billingRunId: string,
  ) => { maxEndedAtMs: number | null; maxSliceSeq: number; hasPending: boolean };
  beforeStartInLock?: (input: {
    spaceId: string;
    executionOwnerId: string;
    actorUserId: string;
    action: 'reuse' | 'launch';
    effectiveMachineSize: SandboxMachineSize;
  }) =>
    | void
    | { machineSize?: SandboxMachineSize; diskLimitGb?: number }
    | Promise<void | { machineSize?: SandboxMachineSize; diskLimitGb?: number }>;
  runWithOwnerLock?: <T>(ownerUserId: string, fn: () => Promise<T>) => Promise<T>;
  resolveEntitlementPeriodStartMs?: (ownerUserId: string) => number | null;
  checkRunningEntitlement?: (input: {
    spaceId: string;
    executionOwnerId: string;
    actorUserId: string;
    machineSize?: SandboxMachineSize;
  }) => void | Promise<void>;
  beforeAutoRestart?: (input: {
    spaceId: string;
    executionOwnerId: string;
    actorUserId: string;
    machineSize?: SandboxMachineSize;
  }) => void | Promise<void>;
  onContainerEvicted?: (event: SandboxEvictionEvent) => void | Promise<void>;
  watchIntervalMs?: number;
  billingTickMs?: number;
  now?: () => number;
}

export interface DockerRunSpec {
  /** Restricted, single-operation maintenance process, separate from the billed runner. */
  volumeReader?: string;
  volumeReadOnly?: boolean;
  containerName: string;
  volumeName: string;
  mountTarget: string;
  image: string;
  user: string;
  hostIp: '127.0.0.1';
  hostPort: number;
  containerPort: number;
  machineSize?: SandboxMachineSize;
  diskLimitGb?: number;
  memoryLimit: string;
  cpuLimit: string;
  pidsLimit: number;
  extraHosts: string[];
  internalToken: string;
  env: Record<string, string>;
  args: string[];
}

export function getSandboxContainerName(spaceId: string): string {
  assertSafeSpaceId(spaceId);
  return `wisle-sbx-${spaceId}`;
}

export function getSandboxVolumeName(spaceId: string): string {
  assertSafeSpaceId(spaceId);
  return `wisle_space_${spaceId}`;
}

export function parseMemoryLimitBytes(limit: string): number {
  const match = /^(\d+(?:\.\d+)?)\s*([bkmg])?$/i.exec(limit.trim());
  if (!match) {
    throw new AppError({
      code: 'VALIDATION_ERROR',
      status: 400,
      message: `Invalid sandboxMemoryLimit: ${limit}`,
    });
  }
  const value = Number(match[1]);
  const unit = (match[2] ?? 'b').toLowerCase();
  const multipliers: Record<string, number> = {
    b: 1,
    k: 1024,
    m: 1024 * 1024,
    g: 1024 * 1024 * 1024,
  };
  return Math.floor(value * (multipliers[unit] ?? 1));
}

export function parseCpuLimitNanoCpus(limit: string): number {
  const value = Number(limit.trim());
  if (!Number.isFinite(value) || value <= 0) {
    throw new AppError({
      code: 'VALIDATION_ERROR',
      status: 400,
      message: `Invalid sandboxCpuLimit: ${limit}`,
    });
  }
  return Math.floor(value * 1_000_000_000);
}

/**
 * Build hardened environment variables for an isolated Space container.
 * Never inherits host environment or control-plane JWT/vault secrets.
 */
export function buildSandboxEnv(input: {
  spaceId: string;
  executionOwnerId: string;
  actorUserId: string;
  containerPort: number;
  controlUrl?: string;
  internalToken?: string;
}): Record<string, string> {
  assertSafeSpaceId(input.spaceId);
  const controlUrl = input.controlUrl?.trim().replace(/\/+$/, '');
  const internalToken = input.internalToken?.trim();
  const env: Record<string, string> = {
    HOME: CONTAINER_HOME,
    DSH_HOME: CONTAINER_DSH_HOME,
    DSH_CLOUD_ISOLATED_HOME: '1',
    WISLE_RUNNER_ISOLATED: '1',
    WISLE_SPACE_ID: input.spaceId,
    WISLE_EXECUTION_OWNER_ID: input.executionOwnerId,
    WISLE_ACTOR_USER_ID: input.actorUserId,
    HOST: '0.0.0.0',
    PORT: String(input.containerPort),
    WISLE_RUNNER_PORT: String(input.containerPort),
    DSH_PORT: String(input.containerPort),
    ...(internalToken
      ? {
          [SANDBOX_INTERNAL_TOKEN_ENV]: internalToken,
        }
      : {}),
    ...(controlUrl
      ? {
          WISLE_CLOUD_CONTROL_URL: controlUrl,
          DSH_DESKTOP_INSTALL_URL: `${controlUrl}/api/v1/runner`,
        }
      : {}),
  };

  for (const key of Object.keys(env)) {
    if (FORBIDDEN_SANDBOX_ENV_KEYS.has(key)) {
      delete env[key];
    }
  }
  return env;
}

/**
 * Construct hardened `docker run` CLI arguments for a single-tenant Space container.
 */
export function buildDockerRunSpec(
  config: WisleCloudConfig,
  input: {
    spaceId: string;
    runnerId: string;
    executionOwnerId: string;
    actorUserId: string;
    hostPort: number;
    machineSize?: SandboxMachineSize;
    diskLimitGb?: number;
    internalToken?: string;
  },
): DockerRunSpec {
  assertSafeSpaceId(input.spaceId);
  if (!Number.isInteger(input.hostPort) || input.hostPort < 1 || input.hostPort > 65535) {
    throw new AppError({
      code: 'VALIDATION_ERROR',
      status: 400,
      message: `Invalid loopback host port: ${input.hostPort}`,
    });
  }

  const resolvedMachineSize: SandboxMachineSize | undefined = input.machineSize
    ? normalizeMachineSize(input.machineSize)
    : undefined;
  const machineSpec = resolvedMachineSize ? SANDBOX_MACHINE_SPECS[resolvedMachineSize] : null;
  const memoryLimit = machineSpec ? machineSpec.memoryLimit : config.sandboxMemoryLimit;
  const cpuLimit = machineSpec ? machineSpec.cpuLimit : config.sandboxCpuLimit;
  const pidsLimit = machineSpec ? machineSpec.pidsLimit : config.sandboxPidsLimit;
  const diskLimitGb =
    typeof input.diskLimitGb === 'number' && input.diskLimitGb > 0
      ? Math.trunc(input.diskLimitGb)
      : undefined;

  const containerName = getSandboxContainerName(input.spaceId);
  const volumeName = getSandboxVolumeName(input.spaceId);
  const containerPort = config.sandboxContainerPort;
  const extraHosts = ['host.docker.internal:host-gateway'];
  const internalToken =
    input.internalToken?.trim() || deriveSandboxInternalToken(config, input.spaceId);
  const env = buildSandboxEnv({
    spaceId: input.spaceId,
    executionOwnerId: input.executionOwnerId,
    actorUserId: input.actorUserId,
    containerPort,
    controlUrl: config.sandboxControlUrl,
    internalToken,
  });
  env.WISLE_RUNNER_CATALOG = runnerCatalog(config.defaultModels);

  const args: string[] = [
    'run',
    '-d',
    '--name',
    containerName,
    '--cap-drop=ALL',
    '--security-opt=no-new-privileges:true',
    `--memory=${memoryLimit}`,
    `--cpus=${cpuLimit}`,
    `--pids-limit=${pidsLimit}`,
  ];
  if (diskLimitGb !== undefined && config.sandboxEnforceStorageOpt) {
    args.push('--storage-opt', `size=${diskLimitGb}G`);
  }
  args.push(
    '--user',
    config.sandboxUser,
    '--add-host=host.docker.internal:host-gateway',
    '-p',
    `127.0.0.1:${input.hostPort}:${containerPort}`,
    '-v',
    `${volumeName}:${CONTAINER_DSH_HOME}`,
    '--label',
    'wisle.managed=true',
    '--label',
    `wisle.space_id=${input.spaceId}`,
    '--label',
    `wisle.runner_id=${input.runnerId}`,
    '--label',
    `wisle.owner_id=${input.executionOwnerId}`,
    '--label',
    `wisle.actor_id=${input.actorUserId}`,
  );
  if (resolvedMachineSize) {
    args.push('--label', `wisle.machine_size=${resolvedMachineSize}`);
  }
  if (diskLimitGb !== undefined) {
    args.push('--label', `wisle.disk_gb=${diskLimitGb}`);
  }

  for (const [key, val] of Object.entries(env)) {
    args.push('-e', `${key}=${val}`);
  }
  args.push(config.sandboxImage);

  return {
    containerName,
    volumeName,
    mountTarget: CONTAINER_DSH_HOME,
    image: config.sandboxImage,
    user: config.sandboxUser,
    hostIp: '127.0.0.1',
    hostPort: input.hostPort,
    containerPort,
    ...(resolvedMachineSize ? { machineSize: resolvedMachineSize } : {}),
    ...(diskLimitGb !== undefined ? { diskLimitGb } : {}),
    memoryLimit,
    cpuLimit,
    pidsLimit,
    extraHosts,
    internalToken,
    env,
    args,
  };
}

export function createDefaultDockerCommandExecutor(): DockerCommandExecutor {
  return async (bin, args, opts) => {
    try {
      const result = await execFileAsync(bin, args, {
        encoding: 'utf8',
        timeout: opts?.timeoutMs ?? 30_000,
        signal: opts?.signal,
        windowsHide: true,
      });
      return {
        stdout: result.stdout ?? '',
        stderr: result.stderr ?? '',
        exitCode: 0,
      };
    } catch (err) {
      const execErr = err as {
        stdout?: string;
        stderr?: string;
        code?: number | string;
        message?: string;
      };
      return {
        stdout: execErr.stdout ?? '',
        stderr: execErr.stderr ?? execErr.message ?? 'Docker command failed',
        exitCode: typeof execErr.code === 'number' ? execErr.code : 1,
      };
    }
  };
}

const RUNNING_DOCKER_STATUSES = new Set(['running', 'paused', 'restarting']);
const STOPPED_DOCKER_STATUSES = new Set(['created', 'exited', 'dead', 'removing']);

function parseDockerInspectPayload(
  rawStdout: string,
  containerPort: number,
  fallbackHostPort: number,
): DockerInspectState | null {
  const trimmed = rawStdout.trim();
  if (!trimmed) return null;
  let parsed: unknown;
  try {
    parsed = JSON.parse(trimmed);
  } catch {
    return null;
  }

  const record = Array.isArray(parsed) ? parsed[0] : parsed;
  if (!record || typeof record !== 'object' || Array.isArray(record)) return null;
  const obj = record as Record<string, unknown>;
  if (!obj.State || typeof obj.State !== 'object' || Array.isArray(obj.State)) {
    return null;
  }
  const stateObj = obj.State as Record<string, unknown>;
  const hasRunningProp =
    Object.prototype.hasOwnProperty.call(stateObj, 'Running') && stateObj.Running !== undefined;
  if (hasRunningProp && typeof stateObj.Running !== 'boolean') {
    return null;
  }
  const hasStatusProp =
    Object.prototype.hasOwnProperty.call(stateObj, 'Status') && stateObj.Status !== undefined;
  let statusLower = '';
  if (hasStatusProp) {
    if (typeof stateObj.Status !== 'string') {
      return null;
    }
    statusLower = stateObj.Status.trim().toLowerCase();
    if (
      !statusLower ||
      (!RUNNING_DOCKER_STATUSES.has(statusLower) && !STOPPED_DOCKER_STATUSES.has(statusLower))
    ) {
      return null;
    }
  }
  if (!hasRunningProp && !hasStatusProp) {
    return null;
  }

  let running: boolean;
  if (hasStatusProp) {
    const isKnownRunning = RUNNING_DOCKER_STATUSES.has(statusLower);
    if (hasRunningProp && (stateObj.Running as boolean) !== isKnownRunning) {
      return null;
    }
    running = isKnownRunning;
  } else {
    running = stateObj.Running as boolean;
  }

  let finishedAtMs: number | undefined;
  if (typeof stateObj.FinishedAt === 'string') {
    const rawFinished = stateObj.FinishedAt.trim();
    if (rawFinished && !/^0001-01-01/.test(rawFinished)) {
      const parsedFinished = Date.parse(rawFinished);
      if (Number.isFinite(parsedFinished) && parsedFinished > 0) {
        finishedAtMs = parsedFinished;
      }
    }
  }

  const netObj = (
    obj.NetworkSettings && typeof obj.NetworkSettings === 'object' ? obj.NetworkSettings : {}
  ) as Record<string, unknown>;
  const portsObj = (
    netObj.Ports && typeof netObj.Ports === 'object' ? netObj.Ports : {}
  ) as Record<string, unknown>;

  const portBindings = portsObj[`${containerPort}/tcp`];
  let hostIp: string | undefined;
  let hostPort: number | undefined;
  if (Array.isArray(portBindings) && portBindings[0] && typeof portBindings[0] === 'object') {
    const first = portBindings[0] as Record<string, unknown>;
    if (typeof first.HostIp === 'string') {
      hostIp = first.HostIp;
    }
    if (typeof first.HostPort === 'string' || typeof first.HostPort === 'number') {
      const num = Number(first.HostPort);
      if (Number.isInteger(num) && num > 0) hostPort = num;
    }
  }

  return {
    running,
    status: statusLower || (running ? 'running' : 'exited'),
    exitCode: typeof stateObj.ExitCode === 'number' ? stateObj.ExitCode : undefined,
    finishedAtMs,
    containerId: typeof obj.Id === 'string' ? obj.Id : undefined,
    hostIp,
    hostPort: hostPort ?? fallbackHostPort,
  };
}

function parseDockerLabels(raw: unknown): Record<string, string> {
  if (!raw) return {};
  if (typeof raw === 'object' && !Array.isArray(raw)) {
    const out: Record<string, string> = {};
    for (const [k, v] of Object.entries(raw as Record<string, unknown>)) {
      if (typeof v === 'string') out[k] = v;
    }
    return out;
  }
  if (typeof raw === 'string') {
    const out: Record<string, string> = {};
    for (const part of raw.split(',')) {
      const idx = part.indexOf('=');
      if (idx > 0) {
        out[part.slice(0, idx).trim()] = part.slice(idx + 1).trim();
      }
    }
    return out;
  }
  return {};
}

function parseFirstHostPortFromCliPorts(rawPorts: unknown): number | undefined {
  if (typeof rawPorts !== 'string') return undefined;
  const match = /:(\d+)->\d+\/tcp/.exec(rawPorts);
  if (!match?.[1]) return undefined;
  const n = Number(match[1]);
  return Number.isInteger(n) && n > 0 ? n : undefined;
}

interface DockerBackend {
  run(spec: DockerRunSpec): Promise<{ containerId: string }>;
  start(containerName: string): Promise<void>;
  stop(containerName: string): Promise<void>;
  inspect(
    containerName: string,
    containerPort: number,
    fallbackHostPort: number,
  ): Promise<DockerInspectResult>;
  listManagedContainers?(): Promise<DockerManagedContainerInfo[] | null>;
  remove(containerName: string): Promise<void>;
}

class CliDockerBackend implements DockerBackend {
  constructor(
    private readonly dockerBin: string,
    private readonly executor: DockerCommandExecutor,
  ) {}

  private async runOrThrow(args: string[], action: string): Promise<DockerCommandResult> {
    const res = await this.executor(this.dockerBin, args);
    if (res.exitCode !== 0) {
      throw new AppError({
        code: 'RUNTIME_UNAVAILABLE',
        status: 503,
        retryable: true,
        message: `Docker ${action} failed (exit=${res.exitCode}): ${res.stderr.trim() || res.stdout.trim() || 'unknown error'}`,
      });
    }
    return res;
  }

  async run(spec: DockerRunSpec): Promise<{ containerId: string }> {
    const res = await this.runOrThrow(spec.args, 'run');
    const containerId = res.stdout.trim().split(/\r?\n/)[0]?.trim() || spec.containerName;
    return { containerId };
  }

  async start(containerName: string): Promise<void> {
    await this.runOrThrow(['start', containerName], 'start');
  }

  async stop(containerName: string): Promise<void> {
    const res = await this.executor(this.dockerBin, ['stop', '-t', '5', containerName]);
    if (res.exitCode !== 0 && !/no such (object|container)/i.test(res.stderr)) {
      throw new AppError({
        code: 'RUNTIME_UNAVAILABLE',
        status: 503,
        retryable: true,
        message: `Docker stop failed (exit=${res.exitCode}): ${res.stderr.trim() || 'unknown error'}`,
      });
    }
  }

  async inspect(
    containerName: string,
    containerPort: number,
    fallbackHostPort: number,
  ): Promise<DockerInspectResult> {
    let res: DockerCommandResult;
    try {
      res = await this.executor(this.dockerBin, ['inspect', containerName]);
    } catch (err) {
      return {
        outcome: 'unknown',
        error: err instanceof Error ? err.message : String(err),
      };
    }
    if (res.exitCode !== 0) {
      if (/no such (object|container)/i.test(res.stderr)) {
        return { outcome: 'not_found' };
      }
      return {
        outcome: 'unknown',
        error:
          res.stderr.trim() || res.stdout.trim() || `Docker inspect exited with ${res.exitCode}`,
      };
    }
    const parsed = parseDockerInspectPayload(res.stdout, containerPort, fallbackHostPort);
    if (!parsed) {
      return {
        outcome: 'unknown',
        error: 'Invalid or empty JSON payload from docker inspect',
      };
    }
    return { outcome: 'found', state: parsed };
  }

  async listManagedContainers(): Promise<DockerManagedContainerInfo[] | null> {
    let res: DockerCommandResult;
    try {
      res = await this.executor(this.dockerBin, [
        'ps',
        '-a',
        '--filter',
        'label=wisle.managed=true',
        '--format',
        '{{json .}}',
      ]);
    } catch {
      return null;
    }
    if (res.exitCode !== 0) {
      return null;
    }
    const items: DockerManagedContainerInfo[] = [];
    for (const rawLine of res.stdout.split(/\r?\n/)) {
      const line = rawLine.trim();
      if (!line) continue;
      let obj: Record<string, unknown>;
      try {
        obj = JSON.parse(line) as Record<string, unknown>;
      } catch {
        return null;
      }
      const rawName = String(obj.Names ?? obj.Name ?? '').replace(/^\/+/, '').trim();
      const labels = parseDockerLabels(obj.Labels);
      const spaceId =
        labels['wisle.space_id'] ||
        (rawName.startsWith('wisle-sbx-') ? rawName.slice('wisle-sbx-'.length) : undefined);
      const containerName = rawName || (spaceId ? `wisle-sbx-${spaceId}` : '');
      if (!containerName) continue;
      const stateStr = String(obj.State ?? obj.Status ?? '').toLowerCase();
      const running = stateStr === 'running' || stateStr.startsWith('up ');
      const rawSize = labels['wisle.machine_size'];
      const machineSize = isValidMachineSize(rawSize) ? rawSize : undefined;
      items.push({
        containerName,
        containerId: typeof (obj.ID ?? obj.Id) === 'string' ? String(obj.ID ?? obj.Id) : undefined,
        running,
        spaceId,
        runnerId: labels['wisle.runner_id'] || undefined,
        executionOwnerId: labels['wisle.owner_id'] || undefined,
        actorUserId: labels['wisle.actor_id'] || undefined,
        machineSize,
        hostPort: parseFirstHostPortFromCliPorts(obj.Ports),
        volumeName: spaceId ? getSandboxVolumeName(spaceId) : undefined,
      });
    }
    return items;
  }

  async remove(containerName: string): Promise<void> {
    await this.executor(this.dockerBin, ['rm', '-f', containerName]);
  }
}

class HttpDockerEngineBackend implements DockerBackend {
  private readonly baseUrl: string;

  constructor(
    engineUrl: string,
    private readonly fetchImpl: typeof fetch,
  ) {
    this.baseUrl = engineUrl.replace(/\/+$/, '');
  }

  private async requestJson(
    method: string,
    path: string,
    body?: unknown,
    allowedStatuses: number[] = [200, 201, 204],
  ): Promise<{ status: number; data: unknown }> {
    const res = await this.fetchImpl(`${this.baseUrl}${path}`, {
      method,
      headers: body !== undefined ? { 'content-type': 'application/json' } : undefined,
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
    const text = await res.text();
    let data: unknown = null;
    if (text) {
      try {
        data = JSON.parse(text);
      } catch {
        data = text;
      }
    }
    if (!allowedStatuses.includes(res.status)) {
      throw new AppError({
        code: 'RUNTIME_UNAVAILABLE',
        status: 503,
        retryable: true,
        message: `Docker Engine API ${method} ${path} failed (${res.status}): ${typeof data === 'string' ? data : JSON.stringify(data)}`,
      });
    }
    return { status: res.status, data };
  }

  async run(spec: DockerRunSpec): Promise<{ containerId: string }> {
    const portKey = `${spec.containerPort}/tcp`;
    const created = await this.requestJson(
      'POST',
      `/containers/create?name=${encodeURIComponent(spec.containerName)}`,
      {
        Image: spec.image,
        User: spec.user,
        Env: Object.entries(spec.env).map(([k, v]) => `${k}=${v}`),
        ...(spec.volumeReader ? { Entrypoint: ['node'], Cmd: [spec.volumeReader] } : {}),
        Labels: spec.volumeReader ? { 'wisle.volume_job': spec.env.WISLE_VOLUME_JOB } : {
          'wisle.managed': 'true',
          'wisle.space_id': spec.env.WISLE_SPACE_ID ?? '',
          'wisle.owner_id': spec.env.WISLE_EXECUTION_OWNER_ID ?? '',
          'wisle.actor_id': spec.env.WISLE_ACTOR_USER_ID ?? '',
          ...(spec.machineSize ? { 'wisle.machine_size': spec.machineSize } : {}),
          ...(spec.diskLimitGb !== undefined ? { 'wisle.disk_gb': String(spec.diskLimitGb) } : {}),
        },
        ExposedPorts: { [portKey]: {} },
        HostConfig: {
          ...(spec.volumeReader ? { AutoRemove: true, ReadonlyRootfs: true, LogConfig: { Type: 'none' } } : {}),
          CapDrop: ['ALL'],
          SecurityOpt: ['no-new-privileges:true'],
          Memory: parseMemoryLimitBytes(spec.memoryLimit),
          NanoCpus: parseCpuLimitNanoCpus(spec.cpuLimit),
          PidsLimit: spec.pidsLimit,
          ...(spec.diskLimitGb !== undefined &&
          spec.args.includes('--storage-opt')
            ? { StorageOpt: { size: `${spec.diskLimitGb}G` } }
            : {}),
          ExtraHosts: spec.extraHosts,
          Binds: [`${spec.volumeName}:${spec.mountTarget}${spec.volumeReadOnly ? ':ro' : ''}`],
          PortBindings: {
            [portKey]: [{ HostIp: spec.hostIp, HostPort: String(spec.hostPort) }],
          },
        },
      },
      [201],
    );
    const id =
      created.data && typeof created.data === 'object' && 'Id' in created.data
        ? String((created.data as { Id: unknown }).Id)
        : spec.containerName;
    await this.requestJson('POST', `/containers/${encodeURIComponent(id)}/start`, undefined, [
      204,
      304,
    ]);
    return { containerId: id };
  }

  async start(containerName: string): Promise<void> {
    await this.requestJson(
      'POST',
      `/containers/${encodeURIComponent(containerName)}/start`,
      undefined,
      [204, 304],
    );
  }

  async stop(containerName: string): Promise<void> {
    await this.requestJson(
      'POST',
      `/containers/${encodeURIComponent(containerName)}/stop?t=5`,
      undefined,
      [204, 304, 404],
    );
  }

  async inspect(
    containerName: string,
    containerPort: number,
    fallbackHostPort: number,
  ): Promise<DockerInspectResult> {
    let res: { status: number; data: unknown };
    try {
      res = await this.requestJson(
        'GET',
        `/containers/${encodeURIComponent(containerName)}/json`,
        undefined,
        [200, 404],
      );
    } catch (err) {
      return {
        outcome: 'unknown',
        error: err instanceof Error ? err.message : String(err),
      };
    }
    if (res.status === 404) {
      return { outcome: 'not_found' };
    }
    const parsed = parseDockerInspectPayload(
      JSON.stringify(res.data),
      containerPort,
      fallbackHostPort,
    );
    if (!parsed) {
      return {
        outcome: 'unknown',
        error: 'Invalid JSON payload from Docker Engine inspect',
      };
    }
    return { outcome: 'found', state: parsed };
  }

  async listManagedContainers(): Promise<DockerManagedContainerInfo[] | null> {
    try {
      const filters = encodeURIComponent(JSON.stringify({ label: ['wisle.managed=true'] }));
      const res = await this.requestJson(
        'GET',
        `/containers/json?all=1&filters=${filters}`,
        undefined,
        [200],
      );
      if (!Array.isArray(res.data)) {
        return null;
      }
      const items: DockerManagedContainerInfo[] = [];
      for (const rawItem of res.data) {
        if (!rawItem || typeof rawItem !== 'object') continue;
        const obj = rawItem as Record<string, unknown>;
        const names = Array.isArray(obj.Names) ? obj.Names : [];
        const rawName = String(names[0] ?? '').replace(/^\/+/, '').trim();
        const labels = parseDockerLabels(obj.Labels);
        const spaceId =
          labels['wisle.space_id'] ||
          (rawName.startsWith('wisle-sbx-') ? rawName.slice('wisle-sbx-'.length) : undefined);
        const containerName = rawName || (spaceId ? `wisle-sbx-${spaceId}` : '');
        if (!containerName) continue;
        const rawState = String(obj.State ?? '').toLowerCase();
        const rawSize = labels['wisle.machine_size'];
        const machineSize = isValidMachineSize(rawSize) ? rawSize : undefined;
        let hostPort: number | undefined;
        if (Array.isArray(obj.Ports)) {
          for (const p of obj.Ports) {
            if (p && typeof p === 'object' && typeof (p as Record<string, unknown>).PublicPort === 'number') {
              hostPort = (p as Record<string, unknown>).PublicPort as number;
              break;
            }
          }
        }
        items.push({
          containerName,
          containerId: typeof obj.Id === 'string' ? obj.Id : undefined,
          running: rawState === 'running',
          spaceId,
          runnerId: labels['wisle.runner_id'] || undefined,
          executionOwnerId: labels['wisle.owner_id'] || undefined,
          actorUserId: labels['wisle.actor_id'] || undefined,
          machineSize,
          hostPort,
          volumeName: spaceId ? getSandboxVolumeName(spaceId) : undefined,
        });
      }
      return items;
    } catch {
      return null;
    }
  }

  async remove(containerName: string): Promise<void> {
    await this.requestJson(
      'DELETE',
      `/containers/${encodeURIComponent(containerName)}?force=true`,
      undefined,
      [204, 404],
    );
  }
}

interface ManagedDockerEntry {
  descriptor: SandboxInstanceDescriptor;
  containerName: string;
  volumeName: string;
  machineSize?: SandboxMachineSize;
  diskLimitGb?: number;
  runningStartedAtMs: number | null;
  billingRunId: string | null;
  entitlementPeriodStartMs: number | null;
  lastBilledAtMs: number | null;
  sliceSeq: number;
  maxAllocatedSliceSeq: number;
  pendingReconcile?: boolean;
  assertReconcileEntitled?: (descriptor: SandboxInstanceDescriptor) => void | Promise<void>;
  pendingExitFinalize?: boolean;
  pendingExitTargetState?: 'sleeping' | 'error';
  pendingExitCrashedAtMs?: number | null;
  billingTailUnverified?: boolean;
  pendingTickSlice: SandboxSessionEndedEvent | null;
  pendingPostStopSlices: SandboxSessionEndedEvent[];
  stopTargetReason: 'stop' | 'idle_sleep' | 'evicted' | 'shutdown' | null;
  runGeneration: number;
  evictedGeneration: number | null;
  activeStreams: number;
  crashCount: number;
  restartCount: number;
  restartTimer: ReturnType<typeof setTimeout> | null;
  inFlightStart: Promise<SandboxInstanceDescriptor> | null;
  runnerSessionId?: string | null;
  pendingRunnerToken?: { token: string; sessionId: string } | null;
  bootstrapUnsupported?: boolean;
  lastTokenRefreshAttemptAtMs?: number | null;
}

/**
 * Production Docker container sandbox driver (`mode: 'cloud_sandbox'`):
 * - 1 active Space = 1 hardened non-root container + per-Space persistent named volume
 * - Loopback-only port binding (`127.0.0.1`), `/healthz` readiness gating
 * - Per-space serialized lifecycle operations, persistent pending slice settlement, and eviction
 */
export class DockerSandboxDriver implements SandboxDriver {
  readonly mode: ExecutionMode = 'cloud_sandbox';
  private readonly entries = new Map<string, ManagedDockerEntry>();
  private readonly spaceOpChains = new Map<string, Promise<void>>();
  private readonly backend: DockerBackend;
  private readonly fetchImpl: typeof fetch;
  private readonly portAllocator: () => Promise<number>;
  private readonly healthProbe: SandboxHealthProbe;
  private readonly runnerTokenProvider?: SandboxRunnerTokenProvider;
  private readonly now: () => number;
  private readonly persistPendingSettlement?: DockerSandboxDriverOptions['persistPendingSettlement'];
  private readonly onSettlementFailed?: DockerSandboxDriverOptions['onSettlementFailed'];
  private readonly onReplayPendingSettlements?: DockerSandboxDriverOptions['onReplayPendingSettlements'];
  private readonly drainOwnerPendingSettlements?: DockerSandboxDriverOptions['drainOwnerPendingSettlements'];
  private readonly getPendingCoverageForRun?: DockerSandboxDriverOptions['getPendingCoverageForRun'];
  private readonly beforeStartInLock?: DockerSandboxDriverOptions['beforeStartInLock'];
  private readonly runWithOwnerLock?: DockerSandboxDriverOptions['runWithOwnerLock'];
  private readonly localOwnerChains = new Map<string, Promise<void>>();
  private readonly inMemoryPendingQueue: SandboxSessionEndedEvent[] = [];
  private readonly unverifiedBillingTailSpaces = new Set<string>();
  private readonly resolveEntitlementPeriodStartMs?: (ownerUserId: string) => number | null;
  private readonly checkRunningEntitlement?: DockerSandboxDriverOptions['checkRunningEntitlement'];
  private readonly beforeAutoRestart?: DockerSandboxDriverOptions['beforeAutoRestart'];
  private onDescriptorUpdate?: (descriptor: SandboxInstanceDescriptor) => void;
  private onSandboxSessionEnded?: DockerSandboxDriverOptions['onSandboxSessionEnded'];
  private onContainerEvicted?: (event: SandboxEvictionEvent) => void | Promise<void>;
  private idleSweepTimer: ReturnType<typeof setInterval> | null = null;
  private watchTimer: ReturnType<typeof setInterval> | null = null;
  private billingTickTimer: ReturnType<typeof setInterval> | null = null;
  private pendingFlushPromise: Promise<void> | null = null;
  private watchInFlight = false;
  private closed = false;

  constructor(
    private readonly config: WisleCloudConfig,
    options: DockerSandboxDriverOptions = {},
  ) {
    this.fetchImpl = options.fetchImpl ?? globalThis.fetch.bind(globalThis);
    this.now = options.now ?? Date.now;
    const engineUrl = options.dockerEngineUrl ?? config.dockerEngineUrl;
    this.backend = engineUrl
      ? new HttpDockerEngineBackend(engineUrl, this.fetchImpl)
      : new CliDockerBackend(
          config.dockerBin,
          options.executor ?? createDefaultDockerCommandExecutor(),
        );
    this.portAllocator = options.portAllocator ?? allocateLoopbackPort;
    this.healthProbe = options.healthProbe ?? ((url, opts) =>
      probeRuntimeHealth(url, this.fetchImpl, opts?.signal ?? AbortSignal.timeout(1000), opts?.spaceId));
    this.runnerTokenProvider = options.runnerTokenProvider;
    this.persistPendingSettlement = options.persistPendingSettlement;
    this.onSettlementFailed = options.onSettlementFailed;
    this.onReplayPendingSettlements = options.onReplayPendingSettlements;
    this.drainOwnerPendingSettlements = options.drainOwnerPendingSettlements;
    this.getPendingCoverageForRun = options.getPendingCoverageForRun;
    this.beforeStartInLock = options.beforeStartInLock;
    this.runWithOwnerLock = options.runWithOwnerLock;
    this.resolveEntitlementPeriodStartMs = options.resolveEntitlementPeriodStartMs;
    this.checkRunningEntitlement = options.checkRunningEntitlement;
    this.beforeAutoRestart = options.beforeAutoRestart;
    this.onDescriptorUpdate = options.onDescriptorUpdate;
    this.onSandboxSessionEnded = options.onSandboxSessionEnded;
    this.onContainerEvicted = options.onContainerEvicted;
    this.startTimers(
      options.watchIntervalMs ?? config.sandboxWatchIntervalMs,
      options.billingTickMs ?? config.sandboxBillingTickMs,
    );
  }

  private async runSerialized<T>(spaceId: string, fn: () => Promise<T>): Promise<T> {
    const prev = this.spaceOpChains.get(spaceId) ?? Promise.resolve();
    let releaseCurrent!: () => void;
    const currentDone = new Promise<void>((resolve) => {
      releaseCurrent = resolve;
    });
    const chained = prev.then(() => currentDone);
    this.spaceOpChains.set(spaceId, chained);
    try {
      await prev;
      return await fn();
    } finally {
      releaseCurrent();
      if (this.spaceOpChains.get(spaceId) === chained) {
        this.spaceOpChains.delete(spaceId);
      }
    }
  }

  // Use the same lifecycle lock as start, stop and wake. A volume job does
  // not register a running owner, bill a slice, or receive runner credentials.
  async withStoppedVolume<T>(request: VolumeRequest, use: (endpoint: VolumeEndpoint) => Promise<T>): Promise<T> {
    const { spaceId } = request;
    const volumeName = getSandboxVolumeName(spaceId);
    return this.runSerialized(spaceId, async () => {
      const entry = this.entries.get(spaceId);
      if (this.closed || (entry && (!['sleeping', 'stopped'].includes(entry.descriptor.state) ||
          entry.volumeName !== volumeName || entry.pendingReconcile))) throw volumeUnavailable();
      const actual = await this.backend.inspect(getSandboxContainerName(spaceId), this.config.sandboxContainerPort, 0);
      if (actual.outcome === 'unknown' || (actual.outcome === 'found' &&
          (actual.state.running || !['exited', 'created'].includes(actual.state.status)))) throw volumeUnavailable();
      const spec = volumeReaderSpec(this.config, request, volumeName, CONTAINER_DSH_HOME, await this.portAllocator());
      try {
        await this.backend.run(spec);
        const endpoint = await awaitVolumeReader(spec, this.fetchImpl, this.config.sandboxHealthTimeoutMs);
        return await use(endpoint);
      } finally {
        // A create or start timeout can leave a container without a returned id.
        // Only the unique maintenance container is eligible for removal.
        await this.backend.remove(spec.containerName);
      }
    });
  }

  private async acquireOwnerLock<T>(ownerUserId: string, fn: () => Promise<T>): Promise<T> {
    if (this.runWithOwnerLock) {
      return this.runWithOwnerLock(ownerUserId, fn);
    }
    const prev = this.localOwnerChains.get(ownerUserId) ?? Promise.resolve();
    let release!: () => void;
    const next = new Promise<void>((resolve) => {
      release = resolve;
    });
    const tail = prev.then(
      () => next,
      () => next,
    );
    this.localOwnerChains.set(ownerUserId, tail);
    await prev;
    try {
      return await fn();
    } finally {
      release();
      if (this.localOwnerChains.get(ownerUserId) === tail) {
        this.localOwnerChains.delete(ownerUserId);
      }
    }
  }

  private async runWithOwnerThenSpaceLock<T>(
    ownerUserId: string | undefined,
    spaceId: string,
    fn: () => Promise<T>,
  ): Promise<T> {
    if (ownerUserId) {
      return this.acquireOwnerLock(ownerUserId, () => this.runSerialized(spaceId, fn));
    }
    return this.runSerialized(spaceId, fn);
  }

  setOnDescriptorUpdate(cb: (descriptor: SandboxInstanceDescriptor) => void): void {
    this.onDescriptorUpdate = cb;
  }

  setOnSandboxSessionEnded(cb: DockerSandboxDriverOptions['onSandboxSessionEnded']): void {
    this.onSandboxSessionEnded = cb;
  }

  private syncDescriptorCursors(entry: ManagedDockerEntry): void {
    entry.descriptor = {
      ...entry.descriptor,
      ...(entry.billingRunId ? { billingRunId: entry.billingRunId } : { billingRunId: undefined }),
      ...(entry.runningStartedAtMs !== null
        ? { runningStartedAtMs: entry.runningStartedAtMs }
        : { runningStartedAtMs: undefined }),
      ...(entry.lastBilledAtMs !== null
        ? { lastBilledAtMs: entry.lastBilledAtMs }
        : { lastBilledAtMs: undefined }),
      ...(entry.billingRunId ? { sliceSeq: entry.sliceSeq } : { sliceSeq: undefined }),
      ...(entry.billingRunId
        ? { entitlementPeriodStartMs: entry.entitlementPeriodStartMs }
        : { entitlementPeriodStartMs: undefined }),
    };
  }

  private enqueueInMemoryPending(payload: SandboxSessionEndedEvent): void {
    if (!this.inMemoryPendingQueue.some((item) => item.idempotencyKey === payload.idempotencyKey)) {
      this.inMemoryPendingQueue.push(payload);
    }
  }

  private getEffectiveBilledThroughMs(entry: ManagedDockerEntry): number | null {
    let maxMs = entry.lastBilledAtMs;
    const runId = entry.billingRunId;
    const consider = (candidate: number | null | undefined) => {
      if (typeof candidate !== 'number' || !Number.isFinite(candidate)) return;
      if (maxMs === null || candidate > maxMs) {
        maxMs = candidate;
      }
    };
    if (runId) {
      if (entry.pendingTickSlice?.billingRunId === runId) {
        consider(entry.pendingTickSlice.endedAtMs);
      }
      for (const item of entry.pendingPostStopSlices) {
        if (item.billingRunId === runId) {
          consider(item.endedAtMs);
        }
      }
      for (const item of this.inMemoryPendingQueue) {
        if (item.spaceId === entry.descriptor.spaceId && item.billingRunId === runId) {
          consider(item.endedAtMs);
        }
      }
      const dbCov = this.getPendingCoverageForRun?.(entry.descriptor.spaceId, runId);
      consider(dbCov?.maxEndedAtMs);
    }
    return maxMs;
  }

  private hasUnpersistedInMemorySlicesForRun(spaceId: string, billingRunId: string | null): boolean {
    if (!billingRunId) {
      return this.inMemoryPendingQueue.some((item) => item.spaceId === spaceId);
    }
    return this.inMemoryPendingQueue.some(
      (item) => item.spaceId === spaceId && item.billingRunId === billingRunId,
    );
  }

  private allocateNextSliceSeq(entry: ManagedDockerEntry): number {
    const runId = entry.billingRunId;
    const dbMaxSeq = runId
      ? (this.getPendingCoverageForRun?.(entry.descriptor.spaceId, runId)?.maxSliceSeq ?? 0)
      : 0;
    const queueMaxSeq = runId
      ? Math.max(
          0,
          ...this.inMemoryPendingQueue
            .filter(
              (item) => item.spaceId === entry.descriptor.spaceId && item.billingRunId === runId,
            )
            .map((item) => item.sliceSeq),
        )
      : 0;
    const base = Math.max(
      entry.sliceSeq,
      entry.maxAllocatedSliceSeq,
      entry.pendingTickSlice?.sliceSeq ?? 0,
      ...entry.pendingPostStopSlices.map((item) => item.sliceSeq),
      queueMaxSeq,
      dbMaxSeq,
    );
    const nextSeq = base + 1;
    entry.maxAllocatedSliceSeq = nextSeq;
    return nextSeq;
  }

  async applyExternalSettlementsUnlocked(
    settled: SettledPendingSliceSummary[],
    activeSpaceId?: string,
  ): Promise<void> {
    if (settled.length === 0) return;
    const bySpace = new Map<string, SettledPendingSliceSummary[]>();
    for (const s of settled) {
      const idx = this.inMemoryPendingQueue.findIndex(
        (q) => q.idempotencyKey === s.idempotencyKey,
      );
      if (idx >= 0) {
        this.inMemoryPendingQueue.splice(idx, 1);
      }
      const list = bySpace.get(s.spaceId) ?? [];
      list.push(s);
      bySpace.set(s.spaceId, list);
    }

    for (const [spaceId, items] of bySpace.entries()) {
      const applyToSpace = async () => {
        const liveEntry = this.entries.get(spaceId);
        if (!liveEntry) return;
        for (const s of items) {
          if (liveEntry.pendingTickSlice?.idempotencyKey === s.idempotencyKey) {
            liveEntry.pendingTickSlice = null;
          }
          liveEntry.pendingPostStopSlices = liveEntry.pendingPostStopSlices.filter(
            (item) => item.idempotencyKey !== s.idempotencyKey,
          );
          if (liveEntry.billingRunId === s.billingRunId) {
            liveEntry.lastBilledAtMs =
              liveEntry.lastBilledAtMs !== null
                ? Math.max(liveEntry.lastBilledAtMs, s.committedEndedAtMs)
                : s.committedEndedAtMs;
            liveEntry.sliceSeq = Math.max(liveEntry.sliceSeq, s.sliceSeq);
            liveEntry.maxAllocatedSliceSeq = Math.max(
              liveEntry.maxAllocatedSliceSeq,
              s.sliceSeq,
            );
          }
        }
        this.syncDescriptorCursors(liveEntry);
        this.onDescriptorUpdate?.(liveEntry.descriptor);
        if (liveEntry.pendingExitFinalize) {
          await this.tryFinalizePendingExitUnlocked(liveEntry);
        }
      };

      if (activeSpaceId === spaceId) {
        await applyToSpace();
      } else {
        await this.runSerialized(spaceId, applyToSpace);
      }
    }
  }

  private async drainOwnerQueueUnlocked(
    ownerUserId: string,
    activeSpaceId?: string,
  ): Promise<{ allSettled: boolean; settledMap: Map<string, SettledPendingSliceSummary> }> {
    const settledMap = new Map<string, SettledPendingSliceSummary>();
    const ownerQueue = this.inMemoryPendingQueue
      .filter((item) => item.executionOwnerId === ownerUserId)
      .sort(comparePendingSettlementOrder);

    let walAllPersisted = true;
    if (this.persistPendingSettlement) {
      for (const item of ownerQueue) {
        try {
          await Promise.resolve(this.persistPendingSettlement(item));
          const idx = this.inMemoryPendingQueue.findIndex(
            (q) => q.idempotencyKey === item.idempotencyKey,
          );
          if (idx >= 0) {
            this.inMemoryPendingQueue.splice(idx, 1);
          }
        } catch (err) {
          walAllPersisted = false;
          if (this.onSettlementFailed) {
            const msg = err instanceof Error ? err.message : String(err);
            await Promise.resolve(this.onSettlementFailed(item.idempotencyKey, msg)).catch(
              () => {},
            );
          }
          break;
        }
      }
    }

    if (!walAllPersisted) {
      return { allSettled: false, settledMap };
    }

    if (this.drainOwnerPendingSettlements) {
      const res = await this.drainOwnerPendingSettlements(ownerUserId);
      for (const s of res.settled) {
        settledMap.set(s.idempotencyKey, s);
      }
      await this.applyExternalSettlementsUnlocked(res.settled, activeSpaceId);
      return { allSettled: res.allSettled, settledMap };
    }

    let allSettled = true;
    const remainingMem = this.inMemoryPendingQueue
      .filter((item) => item.executionOwnerId === ownerUserId)
      .sort(comparePendingSettlementOrder);
    for (const head of remainingMem) {
      try {
        let committedEndedAtMs = head.endedAtMs;
        if (this.onSandboxSessionEnded) {
          const res = await Promise.resolve(this.onSandboxSessionEnded(head));
          if (
            res &&
            typeof res === 'object' &&
            typeof (res as { committedEndedAtMs?: unknown }).committedEndedAtMs === 'number' &&
            Number.isFinite((res as { committedEndedAtMs?: number }).committedEndedAtMs)
          ) {
            committedEndedAtMs = (res as { committedEndedAtMs: number }).committedEndedAtMs;
          }
        }
        const idx = this.inMemoryPendingQueue.findIndex(
          (q) => q.idempotencyKey === head.idempotencyKey,
        );
        if (idx >= 0) {
          this.inMemoryPendingQueue.splice(idx, 1);
        }
        const summary: SettledPendingSliceSummary = {
          idempotencyKey: head.idempotencyKey,
          spaceId: head.spaceId,
          billingRunId: head.billingRunId,
          sliceSeq: head.sliceSeq,
          committedEndedAtMs,
        };
        settledMap.set(head.idempotencyKey, summary);
        await this.applyExternalSettlementsUnlocked([summary], activeSpaceId);
      } catch (err) {
        allSettled = false;
        if (this.onSettlementFailed) {
          const msg = err instanceof Error ? err.message : String(err);
          await Promise.resolve(this.onSettlementFailed(head.idempotencyKey, msg)).catch(
            () => {},
          );
        }
        break;
      }
    }

    return { allSettled, settledMap };
  }

  private async persistAndSettleSlice(
    payload: SandboxSessionEndedEvent,
    activeSpaceId?: string,
  ): Promise<{ ok: boolean; persistedOrSettled: boolean; committedEndedAtMs: number }> {
    let persisted = false;
    if (this.persistPendingSettlement) {
      try {
        await Promise.resolve(this.persistPendingSettlement(payload));
        persisted = true;
      } catch (err) {
        this.enqueueInMemoryPending(payload);
        if (this.onSettlementFailed) {
          const msg = err instanceof Error ? err.message : String(err);
          await Promise.resolve(this.onSettlementFailed(payload.idempotencyKey, msg)).catch(
            () => {},
          );
        }
        return {
          ok: false,
          persistedOrSettled: false,
          committedEndedAtMs: payload.endedAtMs,
        };
      }
    } else {
      this.enqueueInMemoryPending(payload);
    }

    const drainRes = await this.drainOwnerQueueUnlocked(
      payload.executionOwnerId,
      activeSpaceId ?? payload.spaceId,
    );
    const settled = drainRes.settledMap.get(payload.idempotencyKey);
    if (settled) {
      return {
        ok: true,
        persistedOrSettled: true,
        committedEndedAtMs: settled.committedEndedAtMs,
      };
    }

    const unpersistedInMem = this.hasUnpersistedInMemorySlicesForRun(
      payload.spaceId,
      payload.billingRunId,
    );
    return {
      ok: false,
      persistedOrSettled: persisted && !unpersistedInMem,
      committedEndedAtMs: payload.endedAtMs,
    };
  }

  listInMemoryPendingOwners(): string[] {
    return Array.from(
      new Set(this.inMemoryPendingQueue.map((item) => item.executionOwnerId)),
    ).sort();
  }

  listInMemoryPendingSettlements(): SandboxSessionEndedEvent[] {
    return [...this.inMemoryPendingQueue]
      .sort(comparePendingSettlementOrder)
      .map((item) => ({ ...item }));
  }

  hasPendingExitFinalize(spaceId: string): boolean {
    return Boolean(this.entries.get(spaceId)?.pendingExitFinalize);
  }

  /**
   * Drain both in-memory pending queue (persist-first) and DB WAL for one owner.
   * Caller MUST already hold SubscriptionService.runWithOwnerLock(ownerUserId).
   */
  async drainOwnerSettlementsUnlocked(
    ownerUserId: string,
    activeSpaceId?: string,
  ): Promise<{ allSettled: boolean; settledMap: Map<string, SettledPendingSliceSummary> }> {
    return this.drainOwnerQueueUnlocked(ownerUserId, activeSpaceId);
  }

  private async doFlushPendingSettlements(): Promise<void> {
    if (this.closed) return;
    const ownerIds = this.listInMemoryPendingOwners();
    const handledOwners = new Set<string>();

    for (const ownerId of ownerIds) {
      if (this.closed) return;
      await this.acquireOwnerLock(ownerId, async () => {
        handledOwners.add(ownerId);
        await this.drainOwnerQueueUnlocked(ownerId);
      });
    }

    if (this.onReplayPendingSettlements && !this.closed) {
      await Promise.resolve(this.onReplayPendingSettlements(handledOwners)).catch(() => {});
    }
  }

  async flushPendingSettlements(): Promise<void> {
    if (this.closed) return;
    if (this.pendingFlushPromise) {
      return this.pendingFlushPromise;
    }
    const run = this.doFlushPendingSettlements().finally(() => {
      if (this.pendingFlushPromise === run) {
        this.pendingFlushPromise = null;
      }
    });
    this.pendingFlushPromise = run;
    return run;
  }

  async listManagedContainers(): Promise<DockerManagedContainerInfo[] | null> {
    if (!this.backend.listManagedContainers) {
      return null;
    }
    return this.backend.listManagedContainers().catch(() => null);
  }

  private async flushPendingTickSlice(entry: ManagedDockerEntry): Promise<boolean> {
    if (!entry.pendingTickSlice) {
      return true;
    }
    const pending = entry.pendingTickSlice;
    const res = await this.persistAndSettleSlice(pending, entry.descriptor.spaceId);
    if (!res.ok) {
      return false;
    }
    entry.pendingTickSlice = null;
    entry.lastBilledAtMs =
      entry.lastBilledAtMs !== null
        ? Math.max(entry.lastBilledAtMs, res.committedEndedAtMs)
        : res.committedEndedAtMs;
    entry.sliceSeq = Math.max(entry.sliceSeq, pending.sliceSeq);
    entry.maxAllocatedSliceSeq = Math.max(entry.maxAllocatedSliceSeq, pending.sliceSeq);
    this.syncDescriptorCursors(entry);
    this.onDescriptorUpdate?.(entry.descriptor);
    return true;
  }

  private async settleElapsedTickMinutes(entry: ManagedDockerEntry): Promise<void> {
    const drainRes = await this.drainOwnerQueueUnlocked(
      entry.descriptor.executionOwnerId,
      entry.descriptor.spaceId,
    );
    if (!drainRes.allSettled) {
      return;
    }
    if (entry.runningStartedAtMs === null || entry.lastBilledAtMs === null || !entry.billingRunId) {
      return;
    }
    const flushedPrev = await this.flushPendingTickSlice(entry);
    if (!flushedPrev) {
      return;
    }
    const sliceStartMs = this.getEffectiveBilledThroughMs(entry) ?? entry.lastBilledAtMs;
    const elapsedMs = this.now() - sliceStartMs;
    if (elapsedMs < 60_000) {
      return;
    }
    const wholeMinutes = Math.floor(elapsedMs / 60_000);
    if (wholeMinutes <= 0) {
      return;
    }
    const durationSeconds = wholeMinutes * 60;
    const sliceEndMs = sliceStartMs + durationSeconds * 1000;
    const nextSeq = this.allocateNextSliceSeq(entry);
    const payload: SandboxSessionEndedEvent = {
      spaceId: entry.descriptor.spaceId,
      runnerId: entry.descriptor.runnerId,
      executionOwnerId: entry.descriptor.executionOwnerId,
      actorUserId: entry.descriptor.actorUserId,
      machineSize: entry.machineSize ?? 's_1c2g',
      startedAtMs: sliceStartMs,
      endedAtMs: sliceEndMs,
      durationSeconds,
      reason: 'tick',
      idempotencyKey: `sbx:${entry.billingRunId}:${nextSeq}`,
      billingRunId: entry.billingRunId,
      sliceSeq: nextSeq,
      entitlementPeriodStartMs: entry.entitlementPeriodStartMs,
    };

    const res = await this.persistAndSettleSlice(payload, entry.descriptor.spaceId);
    if (res.ok) {
      entry.lastBilledAtMs =
        entry.lastBilledAtMs !== null
          ? Math.max(entry.lastBilledAtMs, res.committedEndedAtMs)
          : res.committedEndedAtMs;
      entry.sliceSeq = Math.max(entry.sliceSeq, nextSeq);
      this.syncDescriptorCursors(entry);
      this.onDescriptorUpdate?.(entry.descriptor);
    } else {
      // Preserve exact slice & cursor on failure so retry reuses the same idempotencyKey.
      entry.pendingTickSlice = payload;
    }
  }

  private async settleFinalSlice(
    entry: ManagedDockerEntry,
    reason: Exclude<SandboxSessionEndedEvent['reason'], 'tick'>,
    explicitEndedAtMs?: number,
  ): Promise<{ ok: boolean; durableOrSettled: boolean; nextSeq: number }> {
    await this.drainOwnerQueueUnlocked(entry.descriptor.executionOwnerId, entry.descriptor.spaceId);
    const pendingTickFlushed = await this.flushPendingTickSlice(entry);
    if (!pendingTickFlushed && entry.pendingTickSlice) {
      const stalledTick = entry.pendingTickSlice;
      entry.pendingTickSlice = null;
      if (!entry.pendingPostStopSlices.some((x) => x.idempotencyKey === stalledTick.idempotencyKey)) {
        entry.pendingPostStopSlices.push(stalledTick);
      }
      const billedThrough = this.getEffectiveBilledThroughMs(entry);
      const tailStart =
        billedThrough !== null
          ? Math.max(stalledTick.endedAtMs, billedThrough)
          : stalledTick.endedAtMs;
      const rawEnd = explicitEndedAtMs ?? this.now();
      const endedAtMs = Math.max(tailStart, rawEnd);
      const tailDuration = Math.max(0, Math.ceil((endedAtMs - tailStart) / 1000));
      const billingRunId = entry.billingRunId;
      const entitlementPeriodStartMs = entry.entitlementPeriodStartMs;
      entry.sliceSeq = Math.max(entry.sliceSeq, stalledTick.sliceSeq);
      entry.maxAllocatedSliceSeq = Math.max(entry.maxAllocatedSliceSeq, stalledTick.sliceSeq);
      let finalSeq = entry.sliceSeq;
      let tailPersisted = !this.hasUnpersistedInMemorySlicesForRun(
        entry.descriptor.spaceId,
        billingRunId,
      );

      if (tailDuration > 0 && billingRunId) {
        const tailSeq = this.allocateNextSliceSeq(entry);
        finalSeq = tailSeq;
        const tailPayload: SandboxSessionEndedEvent = {
          spaceId: entry.descriptor.spaceId,
          runnerId: entry.descriptor.runnerId,
          executionOwnerId: entry.descriptor.executionOwnerId,
          actorUserId: entry.descriptor.actorUserId,
          machineSize: entry.machineSize ?? 's_1c2g',
          startedAtMs: tailStart,
          endedAtMs,
          durationSeconds: tailDuration,
          reason,
          idempotencyKey: `sbx:${billingRunId}:${tailSeq}`,
          billingRunId,
          sliceSeq: tailSeq,
          entitlementPeriodStartMs,
        };
        if (this.persistPendingSettlement) {
          try {
            await Promise.resolve(this.persistPendingSettlement(tailPayload));
            tailPersisted = true;
          } catch {
            tailPersisted = false;
            this.enqueueInMemoryPending(tailPayload);
          }
        } else {
          tailPersisted = false;
          this.enqueueInMemoryPending(tailPayload);
        }
        entry.pendingPostStopSlices.push(tailPayload);
      }

      const durableOrSettled =
        tailPersisted &&
        !this.hasUnpersistedInMemorySlicesForRun(entry.descriptor.spaceId, billingRunId);
      if (durableOrSettled) {
        entry.runningStartedAtMs = null;
        entry.lastBilledAtMs = null;
        entry.billingRunId = null;
        entry.entitlementPeriodStartMs = null;
        entry.sliceSeq = Math.max(entry.sliceSeq, finalSeq);
      }
      return { ok: false, durableOrSettled, nextSeq: finalSeq };
    }

    const startMs = this.getEffectiveBilledThroughMs(entry) ?? entry.runningStartedAtMs;
    const billingRunId = entry.billingRunId;
    const entitlementPeriodStartMs = entry.entitlementPeriodStartMs;
    if (startMs === null || !billingRunId) {
      const durableOrSettled = !this.hasUnpersistedInMemorySlicesForRun(
        entry.descriptor.spaceId,
        billingRunId,
      );
      return { ok: durableOrSettled, durableOrSettled, nextSeq: entry.sliceSeq };
    }
    const rawEnd = explicitEndedAtMs ?? this.now();
    const endedAtMs = Math.max(startMs, rawEnd);
    const durationSeconds = Math.max(0, Math.ceil((endedAtMs - startMs) / 1000));
    if (durationSeconds <= 0) {
      const durableOrSettled = !this.hasUnpersistedInMemorySlicesForRun(
        entry.descriptor.spaceId,
        billingRunId,
      );
      if (durableOrSettled) {
        entry.runningStartedAtMs = null;
        entry.lastBilledAtMs = null;
        entry.billingRunId = null;
        entry.entitlementPeriodStartMs = null;
      }
      return { ok: durableOrSettled, durableOrSettled, nextSeq: entry.sliceSeq };
    }

    const nextSeq = this.allocateNextSliceSeq(entry);
    const payload: SandboxSessionEndedEvent = {
      spaceId: entry.descriptor.spaceId,
      runnerId: entry.descriptor.runnerId,
      executionOwnerId: entry.descriptor.executionOwnerId,
      actorUserId: entry.descriptor.actorUserId,
      machineSize: entry.machineSize ?? 's_1c2g',
      startedAtMs: startMs,
      endedAtMs,
      durationSeconds,
      reason,
      idempotencyKey: `sbx:${billingRunId}:${nextSeq}`,
      billingRunId,
      sliceSeq: nextSeq,
      entitlementPeriodStartMs,
    };

    const res = await this.persistAndSettleSlice(payload, entry.descriptor.spaceId);
    const durableOrSettled =
      res.persistedOrSettled &&
      !this.hasUnpersistedInMemorySlicesForRun(entry.descriptor.spaceId, billingRunId);
    if (!res.ok) {
      if (!entry.pendingPostStopSlices.some((x) => x.idempotencyKey === payload.idempotencyKey)) {
        entry.pendingPostStopSlices.push(payload);
      }
    }
    if (durableOrSettled) {
      entry.runningStartedAtMs = null;
      entry.lastBilledAtMs = null;
      entry.billingRunId = null;
      entry.entitlementPeriodStartMs = null;
      entry.sliceSeq = Math.max(entry.sliceSeq, nextSeq);
    }
    return { ok: res.ok, durableOrSettled, nextSeq };
  }

  private startTimers(watchIntervalMs: number, billingTickMs: number): void {
    if (this.config.runnerIdleTimeoutMs > 0) {
      const idleInterval = Math.min(
        Math.max(20, Math.floor(this.config.runnerIdleTimeoutMs / 2)),
        30_000,
      );
      this.idleSweepTimer = setInterval(() => {
        void this.sweepIdleSandboxes();
      }, idleInterval);
      this.idleSweepTimer.unref();
    }

    if (watchIntervalMs > 0) {
      this.watchTimer = setInterval(() => {
        void this.watchSandboxes();
      }, Math.max(25, watchIntervalMs));
      this.watchTimer.unref();
    }

    if (billingTickMs > 0) {
      this.billingTickTimer = setInterval(() => {
        void this.tickSandboxes();
      }, Math.max(25, billingTickMs));
      this.billingTickTimer.unref();
    }
  }

  private async waitForContainerHealthy(
    entry: ManagedDockerEntry,
    allocatedPort: number,
  ): Promise<{ port: number; containerId?: string }> {
    const inspectRes = await this.backend.inspect(
      entry.containerName,
      this.config.sandboxContainerPort,
      allocatedPort,
    );
    const inspected = inspectRes.outcome === 'found' ? inspectRes.state : null;
    if (inspectRes.outcome === 'not_found') {
      throw new AppError({
        code: 'RUNTIME_UNAVAILABLE',
        status: 503,
        retryable: true,
        message: `Docker sandbox ${entry.containerName} not found during startup`,
      });
    }
    if (inspected) {
      if (!inspected.running) {
        throw new AppError({
          code: 'RUNTIME_UNAVAILABLE',
          status: 503,
          retryable: true,
          message: `Docker sandbox ${entry.containerName} is not running (status=${inspected.status})`,
        });
      }
      if (inspected.hostIp && inspected.hostIp !== '127.0.0.1' && inspected.hostIp !== '::1') {
        throw new AppError({
          code: 'RUNTIME_UNAVAILABLE',
          status: 503,
          message: `Docker sandbox ${entry.containerName} exposed non-loopback HostIp ${inspected.hostIp}`,
        });
      }
    }

    const effectivePort = inspected?.hostPort ?? allocatedPort;
    const upstreamBaseUrl = `http://127.0.0.1:${effectivePort}`;
    const deadline = Date.now() + this.config.sandboxHealthTimeoutMs;
    const pollInterval = Math.max(10, this.config.sandboxHealthIntervalMs);

    while (Date.now() <= deadline) {
      if (this.closed || entry.stopTargetReason !== null) {
        throw new AppError({
          code: 'RUNTIME_UNAVAILABLE',
          status: 503,
          message: `Docker sandbox ${entry.containerName} stopped during startup`,
        });
      }

      const healthy = await this.healthProbe(upstreamBaseUrl, {
        spaceId: entry.descriptor.spaceId,
        signal: AbortSignal.timeout(Math.max(1, Math.min(1000, deadline - Date.now()))),
      });
      if (healthy) {
        return { port: effectivePort, containerId: inspected?.containerId };
      }

      const liveInspectRes = await this.backend.inspect(
        entry.containerName,
        this.config.sandboxContainerPort,
        effectivePort,
      );
      if (
        liveInspectRes.outcome === 'not_found' ||
        (liveInspectRes.outcome === 'found' && !liveInspectRes.state.running)
      ) {
        throw new AppError({
          code: 'RUNTIME_UNAVAILABLE',
          status: 503,
          retryable: true,
          message: `Docker sandbox ${entry.containerName} exited during health check (exit=${liveInspectRes.outcome === 'found' ? (liveInspectRes.state.exitCode ?? 'unknown') : 'not_found'})`,
        });
      }

      await new Promise((r) => setTimeout(r, pollInterval));
    }

    throw new AppError({
      code: 'RUNTIME_UNAVAILABLE',
      status: 503,
      retryable: true,
      message: `Docker sandbox ${entry.containerName} failed /healthz readiness check within ${this.config.sandboxHealthTimeoutMs}ms`,
    });
  }

  private revokeSpaceRunnerTokens(spaceId: string): void {
    try {
      this.runnerTokenProvider?.revokeSpaceTokens(spaceId);
    } catch {
      // Ignore cleanup revocation error
    }
  }

  private revokeEntrySpaceRunnerTokens(entry: ManagedDockerEntry): void {
    this.revokeSpaceRunnerTokens(entry.descriptor.spaceId);
    entry.runnerSessionId = null;
    entry.pendingRunnerToken = null;
    entry.lastTokenRefreshAttemptAtMs = null;
  }

  getInternalToken(spaceId: string): string {
    return deriveSandboxInternalToken(this.config, spaceId);
  }

  private async pushRunnerControlTokenUnlocked(
    entry: ManagedDockerEntry,
    upstreamBaseUrl: string,
    trigger: 'launch' | 'reuse' | 'ensure_running' | 'watch',
  ): Promise<void> {
    if (!this.runnerTokenProvider || entry.bootstrapUnsupported) return;

    const spaceId = entry.descriptor.spaceId;
    const executionOwnerId = entry.descriptor.executionOwnerId;
    const runnerId = entry.descriptor.runnerId;

    let candidate = entry.pendingRunnerToken ?? null;
    if (
      !candidate ||
      !this.runnerTokenProvider.isTokenUsable({
        sessionId: candidate.sessionId,
        executionOwnerId,
        spaceId,
        minRemainingMs: 0,
      })
    ) {
      candidate = await this.runnerTokenProvider.mintToken({
        executionOwnerId,
        spaceId,
        runnerId,
      });
      entry.pendingRunnerToken = candidate;
    }

    const controlUrl = this.config.sandboxControlUrl.replace(/\/+$/, '');
    const internalToken = this.getInternalToken(spaceId);
    const controller = new AbortController();
    const timeoutHandle = setTimeout(() => {
      controller.abort();
    }, RUNNER_TOKEN_BOOTSTRAP_TIMEOUT_MS);
    timeoutHandle.unref();

    try {
      const res = await this.fetchImpl(`${upstreamBaseUrl}/_wisle/bootstrap`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          [SANDBOX_SPACE_ID_HEADER]: spaceId,
          [SANDBOX_INTERNAL_TOKEN_HEADER]: internalToken,
        },
        body: JSON.stringify({
          controlToken: candidate.token,
          controlUrl,
          spaceId,
        }),
        signal: controller.signal,
      });
      if (res.status === 404) {
        this.revokeEntrySpaceRunnerTokens(entry);
        entry.bootstrapUnsupported = true;
        return;
      }
      if (!res.ok) {
        const errBody = await res.text().catch(() => '');
        throw new Error(`HTTP ${res.status}${errBody ? `: ${errBody}` : ''}`);
      }
      entry.runnerSessionId = candidate.sessionId;
      entry.pendingRunnerToken = null;
      entry.lastTokenRefreshAttemptAtMs = null;
      try {
        this.runnerTokenProvider.revokeSpaceTokens(spaceId, candidate.sessionId);
      } catch {
        // Ignore cleanup revocation error after new token is active
      }
      console.info(
        JSON.stringify({
          event: 'sandbox.runner_token.issued',
          spaceId,
          runnerId,
          sessionId: candidate.sessionId,
          executionOwnerId,
          launchedByUserId: entry.descriptor.launchedByUserId ?? null,
          trigger,
        }),
      );
    } catch (err) {
      throw new AppError({
        code: 'RUNTIME_UNAVAILABLE',
        status: 503,
        retryable: true,
        message: `Docker sandbox ${entry.containerName} control bootstrap failed: ${err instanceof Error ? err.message : String(err)}`,
      });
    } finally {
      clearTimeout(timeoutHandle);
    }
  }

  private async ensureRunnerControlTokenFreshUnlocked(
    entry: ManagedDockerEntry,
    opts: {
      trigger: 'reuse' | 'ensure_running' | 'watch';
      minRemainingMs: number;
    },
  ): Promise<void> {
    if (!this.runnerTokenProvider || this.closed) return;
    if (entry.bootstrapUnsupported) return;
    if (entry.descriptor.state !== 'running' || !entry.descriptor.upstreamBaseUrl) return;
    if (
      entry.stopTargetReason !== null ||
      entry.pendingReconcile ||
      entry.pendingExitFinalize ||
      entry.inFlightStart ||
      entry.restartTimer
    ) {
      return;
    }

    const currentUsable =
      Boolean(entry.runnerSessionId) &&
      this.runnerTokenProvider.isTokenUsable({
        sessionId: entry.runnerSessionId!,
        executionOwnerId: entry.descriptor.executionOwnerId,
        spaceId: entry.descriptor.spaceId,
        minRemainingMs: opts.minRemainingMs,
      });
    if (currentUsable) {
      return;
    }

    const nowMs = this.now();
    if (
      entry.lastTokenRefreshAttemptAtMs !== null &&
      entry.lastTokenRefreshAttemptAtMs !== undefined &&
      nowMs - entry.lastTokenRefreshAttemptAtMs < RUNNER_TOKEN_REFRESH_BACKOFF_MS
    ) {
      return;
    }

    try {
      await this.pushRunnerControlTokenUnlocked(
        entry,
        entry.descriptor.upstreamBaseUrl,
        opts.trigger,
      );
    } catch (err) {
      entry.lastTokenRefreshAttemptAtMs = this.now();
      console.warn(
        JSON.stringify({
          event: 'sandbox.runner_token.refresh_failed',
          spaceId: entry.descriptor.spaceId,
          runnerId: entry.descriptor.runnerId,
          trigger: opts.trigger,
          error: err instanceof Error ? err.message : String(err),
        }),
      );
    }
  }

  private async launchIntoEntry(
    entry: ManagedDockerEntry,
    input: {
      spaceId: string;
      executionOwnerId: string;
      actorUserId: string;
      launchedByUserId?: string;
      targetDeviceId?: string | null;
      machineSize?: SandboxMachineSize;
      diskLimitGb?: number;
      preferWakeExisting: boolean;
    },
  ): Promise<SandboxInstanceDescriptor> {
    if (
      entry.pendingExitFinalize ||
      this.hasUnpersistedInMemorySlicesForRun(entry.descriptor.spaceId, entry.billingRunId)
    ) {
      throw new AppError({
        code: 'RUNTIME_UNAVAILABLE',
        status: 503,
        retryable: true,
        message: `Pending exit billing slices for space ${input.spaceId} must settle before launch`,
      });
    }
    if (entry.restartTimer) {
      clearTimeout(entry.restartTimer);
      entry.restartTimer = null;
    }
    entry.stopTargetReason = null;
    entry.runGeneration += 1;
    this.revokeEntrySpaceRunnerTokens(entry);
    entry.bootstrapUnsupported = false;
    await this.drainOwnerQueueUnlocked(entry.descriptor.executionOwnerId, entry.descriptor.spaceId);

    const desiredMachineSize: SandboxMachineSize | undefined =
      input.machineSize !== undefined ? normalizeMachineSize(input.machineSize) : entry.machineSize;
    const machineSizeChanged = desiredMachineSize !== entry.machineSize;
    const desiredDiskLimitGb =
      input.diskLimitGb !== undefined ? input.diskLimitGb : entry.diskLimitGb;
    const diskLimitChanged = desiredDiskLimitGb !== entry.diskLimitGb;
    // Capture the adopted image before publishing the new starting descriptor.
    // A Docker start would keep the old runtime even after a release changed the tag.
    const sameImage = entry.descriptor.containerImage === this.config.sandboxImage;

    const runnerId = entry.descriptor.runnerId || newId('sbx');
    const effectiveLaunchedByUserId =
      'launchedByUserId' in input ? input.launchedByUserId : input.actorUserId;
    let effectiveHostPort = entry.descriptor.port ?? 0;
    let containerId = entry.descriptor.containerId;
    let startedExisting = false;
    let containerLaunched = false;

    const launchStartedAtMs = this.now();
    const billingRunId = newId('run');
    const periodStartMs = this.resolveEntitlementPeriodStartMs?.(input.executionOwnerId) ?? null;

    // Persist 'starting' + initial billing cursors BEFORE invoking Docker so crash recovery tracks live compute time
    entry.machineSize = desiredMachineSize;
    entry.diskLimitGb = desiredDiskLimitGb;
    entry.pendingReconcile = false;
    entry.assertReconcileEntitled = undefined;
    entry.pendingExitFinalize = false;
    entry.pendingExitTargetState = undefined;
    entry.pendingExitCrashedAtMs = null;
    entry.runningStartedAtMs = launchStartedAtMs;
    entry.lastBilledAtMs = launchStartedAtMs;
    entry.billingRunId = billingRunId;
    entry.sliceSeq = 0;
    entry.maxAllocatedSliceSeq = 0;
    entry.entitlementPeriodStartMs = periodStartMs;
    entry.descriptor = {
      ...entry.descriptor,
      runnerId,
      spaceId: input.spaceId,
      executionMode: this.mode,
      executionOwnerId: input.executionOwnerId,
      actorUserId: input.actorUserId,
      ...(effectiveLaunchedByUserId !== undefined
        ? { launchedByUserId: effectiveLaunchedByUserId }
        : {}),
      state: 'starting',
      ...(desiredMachineSize ? { machineSize: desiredMachineSize } : {}),
      targetDeviceId: input.targetDeviceId ?? entry.descriptor.targetDeviceId ?? null,
      dshHomeDir: CONTAINER_DSH_HOME,
      volumeId: entry.volumeName,
      containerImage: this.config.sandboxImage,
      containerName: entry.containerName,
      billingRunId,
      runningStartedAtMs: launchStartedAtMs,
      lastBilledAtMs: launchStartedAtMs,
      sliceSeq: 0,
      entitlementPeriodStartMs: periodStartMs,
      lastActiveAtMs: launchStartedAtMs,
    };
    this.onDescriptorUpdate?.(entry.descriptor);

    try {
      if (
        input.preferWakeExisting &&
        sameImage &&
        effectiveHostPort > 0 &&
        !machineSizeChanged &&
        !diskLimitChanged
      ) {
        try {
          containerLaunched = true;
          await this.backend.start(entry.containerName);
          startedExisting = true;
        } catch {
          startedExisting = false;
        }
      }

      if (!startedExisting) {
        const existingInspect = await this.backend.inspect(
          entry.containerName,
          this.config.sandboxContainerPort,
          effectiveHostPort,
        );
        if (existingInspect.outcome === 'unknown') {
          throw new AppError({
            code: 'RUNTIME_UNAVAILABLE',
            status: 503,
            retryable: true,
            message: `Failed to inspect existing Docker sandbox ${entry.containerName}: ${existingInspect.error}`,
          });
        }
        if (existingInspect.outcome === 'found') {
          await this.backend.remove(entry.containerName);
        }
        effectiveHostPort = await this.portAllocator();
        const spec = buildDockerRunSpec(this.config, {
          spaceId: input.spaceId,
          runnerId,
          executionOwnerId: input.executionOwnerId,
          actorUserId: input.actorUserId,
          hostPort: effectiveHostPort,
          ...(desiredMachineSize ? { machineSize: desiredMachineSize } : {}),
          ...(desiredDiskLimitGb !== undefined ? { diskLimitGb: desiredDiskLimitGb } : {}),
        });
        containerLaunched = true;
        const created = await this.backend.run(spec);
        containerId = created.containerId;
      }

      const ready = await this.waitForContainerHealthy(entry, effectiveHostPort);
      const upstreamBaseUrl = `http://127.0.0.1:${ready.port}`;
      await this.pushRunnerControlTokenUnlocked(entry, upstreamBaseUrl, 'launch');
      const readyNow = this.now();
      entry.descriptor = {
        ...entry.descriptor,
        runnerId,
        spaceId: input.spaceId,
        executionMode: this.mode,
        executionOwnerId: input.executionOwnerId,
        actorUserId: input.actorUserId,
        ...(effectiveLaunchedByUserId !== undefined
          ? { launchedByUserId: effectiveLaunchedByUserId }
          : {}),
        state: 'running',
        ...(desiredMachineSize ? { machineSize: desiredMachineSize } : {}),
        targetDeviceId: input.targetDeviceId ?? entry.descriptor.targetDeviceId ?? null,
        port: ready.port,
        upstreamBaseUrl,
        dshHomeDir: CONTAINER_DSH_HOME,
        volumeId: entry.volumeName,
        containerImage: this.config.sandboxImage,
        containerName: entry.containerName,
        containerId: ready.containerId ?? containerId,
        restartCount: entry.restartCount,
        lastCrashAtMs: entry.descriptor.lastCrashAtMs ?? null,
        lastActiveAtMs: readyNow,
      };
      this.syncDescriptorCursors(entry);
      this.onDescriptorUpdate?.(entry.descriptor);
      return entry.descriptor;
    } catch (err) {
      this.revokeEntrySpaceRunnerTokens(entry);
      let stopConfirmed = !containerLaunched;
      if (containerLaunched) {
        await this.backend.stop(entry.containerName).catch(() => {});
        const postInspect = await this.backend
          .inspect(
            entry.containerName,
            this.config.sandboxContainerPort,
            effectiveHostPort || entry.descriptor.port || 0,
          )
          .catch((): DockerInspectResult => ({ outcome: 'unknown', error: 'inspect failed' }));
        stopConfirmed =
          postInspect.outcome === 'not_found' ||
          (postInspect.outcome === 'found' && !postInspect.state.running);
      }

      if (stopConfirmed) {
        entry.stopTargetReason = null;
        entry.runningStartedAtMs = null;
        entry.lastBilledAtMs = null;
        entry.billingRunId = null;
        entry.entitlementPeriodStartMs = null;
        entry.descriptor = {
          ...entry.descriptor,
          state: 'error',
          port: undefined,
          upstreamBaseUrl: undefined,
          billingRunId: undefined,
          runningStartedAtMs: undefined,
          lastBilledAtMs: undefined,
          sliceSeq: undefined,
          entitlementPeriodStartMs: undefined,
          lastActiveAtMs: this.now(),
        };
        this.onDescriptorUpdate?.(entry.descriptor);
      } else {
        // Container stop unconfirmed: fail closed as 'running' (without upstream) and retry stop + billing in background.
        entry.stopTargetReason = 'stop';
        entry.descriptor = {
          ...entry.descriptor,
          state: 'running',
          port: undefined,
          upstreamBaseUrl: undefined,
          lastActiveAtMs: this.now(),
        };
        this.syncDescriptorCursors(entry);
        this.onDescriptorUpdate?.(entry.descriptor);
      }
      throw err;
    }
  }

  async start(input: {
    spaceId: string;
    executionOwnerId: string;
    actorUserId: string;
    targetDeviceId?: string | null;
    machineSize?: SandboxMachineSize;
    diskLimitGb?: number;
  }): Promise<SandboxInstanceDescriptor> {
    if (this.closed) {
      throw new AppError({
        code: 'RUNTIME_UNAVAILABLE',
        status: 503,
        message: 'Docker sandbox driver is shutting down',
      });
    }
    assertSafeSpaceId(input.spaceId);
    return this.runWithOwnerThenSpaceLock(input.executionOwnerId, input.spaceId, () =>
      this.startUnlocked(input),
    );
  }

  private async startUnlocked(input: {
    spaceId: string;
    executionOwnerId: string;
    actorUserId: string;
    targetDeviceId?: string | null;
    machineSize?: SandboxMachineSize;
    diskLimitGb?: number;
  }): Promise<SandboxInstanceDescriptor> {
    if (this.closed) {
      throw new AppError({
        code: 'RUNTIME_UNAVAILABLE',
        status: 503,
        message: 'Docker sandbox driver is shutting down',
      });
    }
    let entry = this.entries.get(input.spaceId);
    if (entry?.inFlightStart) {
      return entry.inFlightStart;
    }

    if (entry?.pendingReconcile) {
      await this.resolvePendingReconcileOrThrow(input.spaceId, entry);
    }

    if (entry && entry.stopTargetReason !== null) {
      await this.completePendingStopUnlocked(entry);
    }

    const drainRes = await this.drainOwnerQueueUnlocked(input.executionOwnerId, input.spaceId);
    if (entry && entry.descriptor.executionOwnerId !== input.executionOwnerId) {
      const entryOwnerDrain = await this.drainOwnerQueueUnlocked(
        entry.descriptor.executionOwnerId,
        input.spaceId,
      );
      if (!entryOwnerDrain.allSettled) {
        throw new AppError({
          code: 'RUNTIME_UNAVAILABLE',
          status: 503,
          retryable: true,
          message: `Pending sandbox billing settlements for owner ${entry.descriptor.executionOwnerId} must settle before launching`,
        });
      }
    }

    if (entry?.pendingExitFinalize) {
      const converged = await this.tryFinalizePendingExitUnlocked(entry);
      if (!converged || entry.pendingExitFinalize) {
        throw new AppError({
          code: 'RUNTIME_UNAVAILABLE',
          status: 503,
          retryable: true,
          message: `Pending exit billing slices for space ${input.spaceId} have not settled yet`,
        });
      }
    }

    if (!drainRes.allSettled) {
      throw new AppError({
        code: 'RUNTIME_UNAVAILABLE',
        status: 503,
        retryable: true,
        message: `Pending sandbox billing settlements for owner ${input.executionOwnerId} must settle before launching`,
      });
    }

    if (entry && entry.descriptor.state === 'running' && entry.descriptor.upstreamBaseUrl) {
      if (this.beforeStartInLock) {
        const liveMachineSize = entry.machineSize ?? input.machineSize ?? 's_1c2g';
        try {
          await Promise.resolve(
            this.beforeStartInLock({
              spaceId: input.spaceId,
              executionOwnerId: input.executionOwnerId,
              actorUserId: input.actorUserId,
              action: 'reuse',
              effectiveMachineSize: liveMachineSize,
            }),
          );
        } catch (err) {
          const reasonMsg =
            err instanceof Error ? err.message : 'Subscription or billing quota exhausted';
          const errorCode = err instanceof AppError ? err.code : 'RUNTIME_UNAVAILABLE';
          await this.stopInternalUnlocked(input.spaceId, 'evicted', {
            reasonMsg,
            errorCode,
          }).catch(() => {});
          throw err;
        }
      }
      entry.descriptor = {
        ...entry.descriptor,
        actorUserId: input.actorUserId,
        executionOwnerId: input.executionOwnerId,
        targetDeviceId:
          input.targetDeviceId !== undefined ? input.targetDeviceId : entry.descriptor.targetDeviceId,
        lastActiveAtMs: this.now(),
      };
      await this.ensureRunnerControlTokenFreshUnlocked(entry, {
        trigger: 'reuse',
        minRemainingMs: RUNNER_TOKEN_REFRESH_MARGIN_MS,
      });
      this.onDescriptorUpdate?.(entry.descriptor);
      return entry.descriptor;
    }

    let effectiveMachineSize = input.machineSize;
    let effectiveDiskLimitGb = input.diskLimitGb;
    if (this.beforeStartInLock) {
      const candidateSize =
        (input.machineSize !== undefined
          ? normalizeMachineSize(input.machineSize)
          : entry?.machineSize) ?? 's_1c2g';
      const updatedSpec = await Promise.resolve(
        this.beforeStartInLock({
          spaceId: input.spaceId,
          executionOwnerId: input.executionOwnerId,
          actorUserId: input.actorUserId,
          action: 'launch',
          effectiveMachineSize: candidateSize,
        }),
      );
      if (updatedSpec && typeof updatedSpec === 'object') {
        if (updatedSpec.machineSize !== undefined) {
          effectiveMachineSize = updatedSpec.machineSize;
        }
        if (updatedSpec.diskLimitGb !== undefined) {
          effectiveDiskLimitGb = updatedSpec.diskLimitGb;
        }
      }
    }

    const containerName = getSandboxContainerName(input.spaceId);
    const volumeName = getSandboxVolumeName(input.spaceId);

    if (!entry) {
      const initialMachineSize =
        effectiveMachineSize !== undefined ? normalizeMachineSize(effectiveMachineSize) : undefined;
      entry = {
        descriptor: {
          runnerId: newId('sbx'),
          spaceId: input.spaceId,
          executionMode: this.mode,
          executionOwnerId: input.executionOwnerId,
          actorUserId: input.actorUserId,
          state: 'starting',
          ...(initialMachineSize ? { machineSize: initialMachineSize } : {}),
          targetDeviceId: input.targetDeviceId ?? null,
          dshHomeDir: CONTAINER_DSH_HOME,
          volumeId: volumeName,
          containerImage: this.config.sandboxImage,
          containerName,
          restartCount: 0,
          lastCrashAtMs: null,
          lastActiveAtMs: this.now(),
        },
        containerName,
        volumeName,
        machineSize: initialMachineSize,
        diskLimitGb: effectiveDiskLimitGb,
        runningStartedAtMs: null,
        billingRunId: null,
        entitlementPeriodStartMs: null,
        lastBilledAtMs: null,
        sliceSeq: 0,
        maxAllocatedSliceSeq: 0,
        pendingTickSlice: null,
        pendingPostStopSlices: [],
        stopTargetReason: null,
        runGeneration: 1,
        evictedGeneration: null,
        activeStreams: 0,
        crashCount: 0,
        restartCount: 0,
        restartTimer: null,
        inFlightStart: null,
      };
      this.entries.set(input.spaceId, entry);
    } else {
      entry.crashCount = 0;
    }

    const preferWakeExisting = entry.descriptor.state === 'sleeping';
    const startPromise = this.launchIntoEntry(entry, {
      ...input,
      launchedByUserId: input.actorUserId,
      machineSize: effectiveMachineSize,
      diskLimitGb: effectiveDiskLimitGb,
      preferWakeExisting,
    }).finally(() => {
      if (entry && entry.inFlightStart === startPromise) {
        entry.inFlightStart = null;
      }
    });
    entry.inFlightStart = startPromise;
    return startPromise;
  }

  private emitEvictionOnceUnlocked(
    entry: ManagedDockerEntry,
    evictionMeta?: { reasonMsg?: string; errorCode?: string },
  ): boolean {
    if (entry.evictedGeneration === entry.runGeneration) {
      return false;
    }
    entry.evictedGeneration = entry.runGeneration;
    if (this.onContainerEvicted) {
      Promise.resolve(
        this.onContainerEvicted({
          spaceId: entry.descriptor.spaceId,
          executionOwnerId: entry.descriptor.executionOwnerId,
          reason: evictionMeta?.reasonMsg ?? 'Subscription or billing quota exhausted',
          errorCode: evictionMeta?.errorCode ?? 'QUOTA_EXCEEDED',
        }),
      ).catch(() => {});
    }
    return true;
  }

  private beginPendingStopUnlocked(
    entry: ManagedDockerEntry,
    reason: 'stop' | 'idle_sleep' | 'evicted' | 'shutdown',
    evictionMeta?: { reasonMsg: string; errorCode: string },
  ): void {
    entry.stopTargetReason = reason;
    if (entry.restartTimer) {
      clearTimeout(entry.restartTimer);
      entry.restartTimer = null;
    }
    // Block new traffic immediately while keeping descriptor.state === 'running' until Docker confirms stop.
    this.revokeEntrySpaceRunnerTokens(entry);
    if (entry.descriptor.upstreamBaseUrl !== undefined) {
      entry.descriptor = {
        ...entry.descriptor,
        upstreamBaseUrl: undefined,
      };
      this.onDescriptorUpdate?.(entry.descriptor);
    }
    if (reason === 'evicted') {
      this.emitEvictionOnceUnlocked(entry, evictionMeta);
    }
  }

  private resolveConfirmedExitAtMs(
    inspectRes: DockerInspectResult | undefined,
    startMs: number,
    now: number,
  ): number | undefined {
    if (
      inspectRes?.outcome === 'found' &&
      typeof inspectRes.state.finishedAtMs === 'number' &&
      Number.isFinite(inspectRes.state.finishedAtMs)
    ) {
      return Math.max(startMs, Math.min(now, inspectRes.state.finishedAtMs));
    }
    return undefined;
  }

  private async tryFinalizePendingExitUnlocked(entry: ManagedDockerEntry): Promise<boolean> {
    if (!entry.pendingExitFinalize) {
      return true;
    }
    const runId = entry.billingRunId;
    const stillHasPending =
      entry.pendingTickSlice !== null ||
      entry.pendingPostStopSlices.length > 0 ||
      (runId
        ? this.hasUnpersistedInMemorySlicesForRun(entry.descriptor.spaceId, runId) ||
          (this.getPendingCoverageForRun?.(entry.descriptor.spaceId, runId)?.hasPending ?? false)
        : false);
    if (stillHasPending) {
      return false;
    }
    const targetState = entry.pendingExitTargetState ?? 'sleeping';
    const now = this.now();
    const crashedAtMs = entry.pendingExitCrashedAtMs ?? null;
    entry.pendingExitFinalize = false;
    entry.pendingExitTargetState = undefined;
    entry.pendingExitCrashedAtMs = null;
    entry.stopTargetReason = null;
    entry.pendingReconcile = false;
    entry.assertReconcileEntitled = undefined;
    entry.runningStartedAtMs = null;
    entry.lastBilledAtMs = null;
    entry.billingRunId = null;
    entry.entitlementPeriodStartMs = null;
    entry.descriptor = {
      ...entry.descriptor,
      state: targetState,
      ...(targetState === 'error' ? { port: undefined } : {}),
      ...(entry.machineSize ? { machineSize: entry.machineSize } : {}),
      upstreamBaseUrl: undefined,
      billingRunId: undefined,
      runningStartedAtMs: undefined,
      lastBilledAtMs: undefined,
      sliceSeq: undefined,
      entitlementPeriodStartMs: undefined,
      ...(crashedAtMs !== null ? { lastCrashAtMs: crashedAtMs } : {}),
      lastActiveAtMs: now,
    };
    this.onDescriptorUpdate?.(entry.descriptor);
    return true;
  }

  private async resolvePendingReconcileOrThrow(
    spaceId: string,
    entry: ManagedDockerEntry,
    inspectOut?: { inspect?: Exclude<DockerInspectResult, { outcome: 'unknown' }> },
  ): Promise<boolean> {
    if (!entry.pendingReconcile) {
      return false;
    }
    const inspectRes = await this.backend
      .inspect(entry.containerName, this.config.sandboxContainerPort, entry.descriptor.port ?? 0)
      .catch(
        (err): DockerInspectResult => ({
          outcome: 'unknown',
          error: err instanceof Error ? err.message : String(err),
        }),
      );
    if (inspectRes.outcome === 'unknown') {
      throw new AppError({
        code: 'RUNTIME_UNAVAILABLE',
        status: 503,
        retryable: true,
        message: `Cloud sandbox for space ${spaceId} state is still unknown pending Docker recovery`,
      });
    }
    const evictedDuringReconcile = await this.finishPendingReconcileUnlocked(
      spaceId,
      entry,
      inspectRes,
    );
    if (entry.pendingReconcile || entry.pendingExitFinalize) {
      throw new AppError({
        code: 'RUNTIME_UNAVAILABLE',
        status: 503,
        retryable: true,
        message: `Cloud sandbox for space ${spaceId} failed to finalize pending recovery`,
      });
    }
    if (inspectOut && (inspectRes.outcome === 'not_found' || !inspectRes.state.running)) {
      inspectOut.inspect = inspectRes;
    }
    return evictedDuringReconcile;
  }

  private async finalizeStoppedEntryUnlocked(
    entry: ManagedDockerEntry,
    reason: Exclude<SandboxSessionEndedEvent['reason'], 'tick'>,
    inspectRes?: DockerInspectResult,
  ): Promise<SandboxInstanceDescriptor> {
    this.revokeEntrySpaceRunnerTokens(entry);
    entry.stopTargetReason = null;
    entry.pendingReconcile = false;
    entry.assertReconcileEntitled = undefined;
    const now = this.now();
    const billedThrough = this.getEffectiveBilledThroughMs(entry) ?? entry.runningStartedAtMs;
    const explicitEndedAtMs =
      billedThrough !== null
        ? this.resolveConfirmedExitAtMs(inspectRes, billedThrough, now)
        : undefined;
    const finalRes = await this.settleFinalSlice(entry, reason, explicitEndedAtMs);
    if (!finalRes.durableOrSettled) {
      entry.pendingExitFinalize = true;
      entry.pendingExitTargetState = 'sleeping';
      entry.descriptor = {
        ...entry.descriptor,
        state: 'running',
        upstreamBaseUrl: undefined,
        lastActiveAtMs: now,
      };
      this.syncDescriptorCursors(entry);
      this.onDescriptorUpdate?.(entry.descriptor);
      return entry.descriptor;
    }
    entry.pendingExitFinalize = false;
    entry.pendingExitTargetState = undefined;
    entry.pendingExitCrashedAtMs = null;
    entry.descriptor = {
      ...entry.descriptor,
      state: 'sleeping',
      ...(entry.machineSize ? { machineSize: entry.machineSize } : {}),
      upstreamBaseUrl: undefined,
      billingRunId: undefined,
      runningStartedAtMs: undefined,
      lastBilledAtMs: undefined,
      sliceSeq: undefined,
      entitlementPeriodStartMs: undefined,
      lastActiveAtMs: now,
    };
    this.onDescriptorUpdate?.(entry.descriptor);
    return entry.descriptor;
  }

  private async inspectForConfirmedExit(
    entry: ManagedDockerEntry,
  ): Promise<DockerInspectResult | undefined> {
    try {
      return await this.backend.inspect(
        entry.containerName,
        this.config.sandboxContainerPort,
        entry.descriptor.port ?? 0,
      );
    } catch {
      return undefined;
    }
  }

  private async assertContainerStoppedUnlocked(
    containerName: string,
    fallbackPort: number,
  ): Promise<Exclude<DockerInspectResult, { outcome: 'unknown' }>> {
    const inspectRes = await this.backend
      .inspect(containerName, this.config.sandboxContainerPort, fallbackPort)
      .catch(
        (err): DockerInspectResult => ({
          outcome: 'unknown',
          error: err instanceof Error ? err.message : String(err),
        }),
      );
    if (
      inspectRes.outcome === 'unknown' ||
      (inspectRes.outcome === 'found' && inspectRes.state.running)
    ) {
      throw new AppError({
        code: 'RUNTIME_UNAVAILABLE',
        status: 503,
        retryable: true,
        message: `Cloud sandbox container ${containerName} could not be confirmed stopped`,
      });
    }
    return inspectRes;
  }

  private async completePendingStopUnlocked(
    entry: ManagedDockerEntry,
    confirmOut?: {
      dockerStopConfirmed: boolean;
      inspect?: Exclude<DockerInspectResult, { outcome: 'unknown' }>;
    },
  ): Promise<SandboxInstanceDescriptor> {
    const reason = entry.stopTargetReason ?? 'stop';
    if (entry.inFlightStart) {
      try {
        await entry.inFlightStart;
      } catch {
        // Continue stopping even if startup failed
      }
    }
    await this.backend.stop(entry.containerName);
    const postStopInspect = await this.assertContainerStoppedUnlocked(
      entry.containerName,
      entry.descriptor.port ?? 0,
    );
    if (confirmOut) {
      confirmOut.dockerStopConfirmed = true;
      confirmOut.inspect = postStopInspect;
    }
    return this.finalizeStoppedEntryUnlocked(entry, reason, postStopInspect);
  }

  private async stopInternalUnlocked(
    spaceId: string,
    reason: 'stop' | 'idle_sleep' | 'evicted',
    evictionMeta?: { reasonMsg: string; errorCode: string },
    confirmOut?: {
      dockerStopConfirmed: boolean;
      inspect?: Exclude<DockerInspectResult, { outcome: 'unknown' }>;
    },
  ): Promise<SandboxInstanceDescriptor> {
    assertSafeSpaceId(spaceId);
    const entry = this.entries.get(spaceId);
    if (!entry) {
      throw new AppError({
        code: 'RUNTIME_UNAVAILABLE',
        status: 404,
        message: `No container sandbox for space ${spaceId}`,
      });
    }

    if (entry.pendingReconcile) {
      const reconcileInspectOut: {
        inspect?: Exclude<DockerInspectResult, { outcome: 'unknown' }>;
      } = {};
      const evictedDuringReconcile = await this.resolvePendingReconcileOrThrow(
        spaceId,
        entry,
        reconcileInspectOut,
      );
      if (
        entry.descriptor.state === 'sleeping' &&
        entry.stopTargetReason === null &&
        !entry.pendingExitFinalize
      ) {
        if (confirmOut && reconcileInspectOut.inspect) {
          confirmOut.dockerStopConfirmed = true;
          confirmOut.inspect = reconcileInspectOut.inspect;
        }
        if (!evictedDuringReconcile && reason === 'evicted' && evictionMeta) {
          this.emitEvictionOnceUnlocked(entry, evictionMeta);
        }
        return entry.descriptor;
      }
    }

    if (entry.pendingExitFinalize) {
      await this.drainOwnerQueueUnlocked(entry.descriptor.executionOwnerId, spaceId);
      const exitInspect = await this.backend
        .inspect(entry.containerName, this.config.sandboxContainerPort, entry.descriptor.port ?? 0)
        .catch(
          (err): DockerInspectResult => ({
            outcome: 'unknown',
            error: err instanceof Error ? err.message : String(err),
          }),
        );
      if (
        exitInspect.outcome === 'unknown' ||
        (exitInspect.outcome === 'found' && exitInspect.state.running)
      ) {
        entry.pendingExitFinalize = false;
        entry.pendingExitTargetState = undefined;
        entry.pendingExitCrashedAtMs = null;
        this.beginPendingStopUnlocked(entry, reason, evictionMeta);
        return this.completePendingStopUnlocked(entry, confirmOut);
      }
      const converged = await this.tryFinalizePendingExitUnlocked(entry);
      if (!converged || entry.pendingExitFinalize) {
        throw new AppError({
          code: 'RUNTIME_UNAVAILABLE',
          status: 503,
          retryable: true,
          message: `Pending exit billing slices for space ${spaceId} have not settled yet`,
        });
      }
      if (entry.descriptor.state === 'sleeping') {
        if (confirmOut) {
          confirmOut.dockerStopConfirmed = true;
          confirmOut.inspect = exitInspect;
        }
        if (reason === 'evicted' && evictionMeta) {
          this.emitEvictionOnceUnlocked(entry, evictionMeta);
        }
        return entry.descriptor;
      }
    }

    if (
      entry.stopTargetReason === null &&
      (entry.descriptor.state === 'sleeping' ||
        entry.descriptor.state === 'stopped' ||
        entry.descriptor.state === 'error')
    ) {
      return entry.descriptor;
    }

    this.beginPendingStopUnlocked(entry, reason, evictionMeta);
    return this.completePendingStopUnlocked(entry, confirmOut);
  }

  private async stopAndConfirmTargetContainerUnlocked(
    target: { containerName: string; containerId?: string },
    fallbackPort: number,
  ): Promise<{
    inspect: Exclude<DockerInspectResult, { outcome: 'unknown' }>;
    wasRunningOrUnknown: boolean;
    wasRunning: boolean;
    wasFound: boolean;
  }> {
    let preInspect = await this.backend
      .inspect(target.containerName, this.config.sandboxContainerPort, fallbackPort)
      .catch(
        (err): DockerInspectResult => ({
          outcome: 'unknown',
          error: err instanceof Error ? err.message : String(err),
        }),
      );
    let effectiveRef = target.containerName;
    if (
      preInspect.outcome === 'not_found' &&
      target.containerId &&
      target.containerId !== target.containerName
    ) {
      const byIdInspect = await this.backend
        .inspect(target.containerId, this.config.sandboxContainerPort, fallbackPort)
        .catch(
          (err): DockerInspectResult => ({
            outcome: 'unknown',
            error: err instanceof Error ? err.message : String(err),
          }),
        );
      if (byIdInspect.outcome !== 'not_found') {
        preInspect = byIdInspect;
        effectiveRef = target.containerId;
      }
    }
    if (preInspect.outcome === 'unknown' || (preInspect.outcome === 'found' && preInspect.state.running)) {
      const wasRunning = preInspect.outcome === 'found' && preInspect.state.running;
      await this.backend.stop(effectiveRef);
      const postInspect = await this.assertContainerStoppedUnlocked(effectiveRef, fallbackPort);
      return {
        inspect: postInspect,
        wasRunningOrUnknown: true,
        wasRunning,
        wasFound: postInspect.outcome === 'found',
      };
    }
    return {
      inspect: preInspect,
      wasRunningOrUnknown: false,
      wasRunning: false,
      wasFound: preInspect.outcome === 'found',
    };
  }

  private markEntryBillingTailUnverifiedUnlocked(
    spaceId: string,
    entry?: ManagedDockerEntry,
    hooks?: { markBillingTailUnverified?: () => void },
  ): void {
    this.unverifiedBillingTailSpaces.add(spaceId);
    if (entry) {
      entry.billingTailUnverified = true;
      entry.descriptor = {
        ...entry.descriptor,
        billingTailUnverified: true,
        lastActiveAtMs: this.now(),
      };
      this.onDescriptorUpdate?.(entry.descriptor);
    }
    hooks?.markBillingTailUnverified?.();
  }

  async stop(spaceId: string): Promise<SandboxInstanceDescriptor> {
    assertSafeSpaceId(spaceId);
    const ownerId = this.entries.get(spaceId)?.descriptor.executionOwnerId;
    return this.runWithOwnerThenSpaceLock(ownerId, spaceId, () =>
      this.stopInternalUnlocked(spaceId, 'stop'),
    );
  }

  /**
   * Administrator force-stop & eviction path obeying ownerLock -> spaceLock.
   * Ensures Docker stop failure fails closed (preserving DB state and billing cursors),
   * settles offline billing tail before DB convergence, and emits WS eviction at most
   * once per active run generation / state transition.
   */
  async evictByAdmin(
    spaceId: string,
    reasonMsg: string,
    ownerUserIdHint?: string,
    hooks?: {
      readPersistedRow?: () => SandboxInstanceDescriptor | null;
      convergeStaleRow?: () => { transitioned: boolean; descriptor: SandboxInstanceDescriptor | null };
      markBillingTailUnverified?: () => void;
      orphanContainerTargets?: ReadonlyArray<{ containerName: string; containerId?: string }>;
    },
  ): Promise<{
    descriptor: SandboxInstanceDescriptor | null;
    stopped: boolean;
    evictedStreams: boolean;
  }> {
    assertSafeSpaceId(spaceId);
    const ownerId = this.entries.get(spaceId)?.descriptor.executionOwnerId ?? ownerUserIdHint;
    return this.runWithOwnerThenSpaceLock(ownerId, spaceId, async () => {
      const entry = this.entries.get(spaceId);
      if (entry) {
        const prevEvictedGen = entry.evictedGeneration;
        const wasActive =
          entry.descriptor.state === 'running' ||
          entry.descriptor.state === 'starting' ||
          Boolean(entry.pendingReconcile) ||
          Boolean(entry.pendingExitFinalize) ||
          entry.stopTargetReason !== null;

        const confirmOut: {
          dockerStopConfirmed: boolean;
          inspect?: Exclude<DockerInspectResult, { outcome: 'unknown' }>;
        } = { dockerStopConfirmed: false };
        let confirmedStopInspect: Exclude<DockerInspectResult, { outcome: 'unknown' }> | undefined;
        let containerWasRunningDuringCheck = false;

        if (wasActive) {
          await this.stopInternalUnlocked(
            spaceId,
            'evicted',
            {
              reasonMsg,
              errorCode: 'RUNTIME_UNAVAILABLE',
            },
            confirmOut,
          );
          if (confirmOut.inspect) {
            confirmedStopInspect = confirmOut.inspect;
          }
        }

        if (!confirmOut.dockerStopConfirmed || entry.descriptor.state === 'error') {
          const checkRes = await this.stopAndConfirmTargetContainerUnlocked(
            { containerName: entry.containerName, containerId: entry.descriptor.containerId },
            entry.descriptor.port ?? 0,
          );
          confirmedStopInspect = checkRes.inspect;
          if (checkRes.wasRunningOrUnknown) {
            containerWasRunningDuringCheck = checkRes.wasRunning;
            this.revokeEntrySpaceRunnerTokens(entry);
            if (entry.descriptor.upstreamBaseUrl !== undefined) {
              entry.descriptor = {
                ...entry.descriptor,
                upstreamBaseUrl: undefined,
              };
              this.onDescriptorUpdate?.(entry.descriptor);
            }
            this.emitEvictionOnceUnlocked(entry, {
              reasonMsg,
              errorCode: 'RUNTIME_UNAVAILABLE',
            });

            const hasLiveCursors = Boolean(
              entry.billingRunId &&
                (entry.lastBilledAtMs !== null || entry.runningStartedAtMs !== null),
            );
            if (hasLiveCursors) {
              await this.finalizeStoppedEntryUnlocked(entry, 'evicted', confirmedStopInspect);
            } else {
              const persistedFallback = hooks?.readPersistedRow?.() ?? null;
              const fallbackStart =
                persistedFallback?.lastBilledAtMs ?? persistedFallback?.runningStartedAtMs;
              if (!persistedFallback?.billingRunId || fallbackStart == null) {
                this.markEntryBillingTailUnverifiedUnlocked(spaceId, entry, hooks);
                throw new AppError({
                  code: 'RUNTIME_UNAVAILABLE',
                  status: 503,
                  retryable: true,
                  message: `Cloud sandbox for space ${spaceId} container was running or unconfirmed while missing required billing cursor metadata for tail settlement`,
                });
              }
              const tailRes = await this.settleOfflineExitTail(
                {
                  ...persistedFallback,
                  lastBilledAtMs: fallbackStart,
                },
                confirmedStopInspect,
                this.now(),
                0,
                persistedFallback.billingRunId,
              );
              if (
                !tailRes.okToMarkSleeping ||
                this.hasUnpersistedInMemorySlicesForRun(spaceId, persistedFallback.billingRunId) ||
                this.hasUnpersistedInMemorySlicesForRun(spaceId, null)
              ) {
                throw new AppError({
                  code: 'RUNTIME_UNAVAILABLE',
                  status: 503,
                  retryable: true,
                  message: `Pending billing tail for space ${spaceId} could not be settled or persisted`,
                });
              }
            }
          }
        }

        const extraManaged = await this.backend.listManagedContainers?.().catch(() => null);
        if (extraManaged) {
          for (const extra of extraManaged) {
            if (extra.spaceId !== spaceId) continue;
            const matchesPrimary =
              extra.containerName === entry.containerName ||
              (Boolean(entry.descriptor.containerId) &&
                extra.containerId === entry.descriptor.containerId);
            if (matchesPrimary) continue;
            const strayRes = await this.stopAndConfirmTargetContainerUnlocked(
              { containerName: extra.containerName, containerId: extra.containerId },
              extra.hostPort ?? 0,
            );
            if (strayRes.wasRunningOrUnknown || strayRes.wasFound) {
              this.markEntryBillingTailUnverifiedUnlocked(spaceId, entry, hooks);
              throw new AppError({
                code: 'RUNTIME_UNAVAILABLE',
                status: 503,
                retryable: true,
                message: `Extra managed cloud sandbox container (${extra.containerName}) for space ${spaceId} lacks tracked billing cursors; stopped container but tail billing could not be verified`,
              });
            }
          }
        }

        if (entry.pendingExitFinalize) {
          await this.drainOwnerQueueUnlocked(entry.descriptor.executionOwnerId, spaceId);
          await this.tryFinalizePendingExitUnlocked(entry);
        }
        if (
          entry.billingRunId ||
          entry.lastBilledAtMs !== null ||
          entry.runningStartedAtMs !== null
        ) {
          if (
            entry.billingRunId &&
            (entry.lastBilledAtMs !== null || entry.runningStartedAtMs !== null)
          ) {
            await this.finalizeStoppedEntryUnlocked(entry, 'evicted', confirmedStopInspect);
          } else {
            this.markEntryBillingTailUnverifiedUnlocked(spaceId, entry, hooks);
            throw new AppError({
              code: 'RUNTIME_UNAVAILABLE',
              status: 503,
              retryable: true,
              message: `Cloud sandbox for space ${spaceId} has incomplete billing cursor metadata`,
            });
          }
        }
        if (
          entry.pendingExitFinalize ||
          entry.pendingReconcile ||
          entry.stopTargetReason !== null ||
          entry.pendingTickSlice !== null ||
          entry.pendingPostStopSlices.length > 0 ||
          this.hasUnpersistedInMemorySlicesForRun(spaceId, entry.billingRunId) ||
          this.hasUnpersistedInMemorySlicesForRun(spaceId, null)
        ) {
          throw new AppError({
            code: 'RUNTIME_UNAVAILABLE',
            status: 503,
            retryable: true,
            message: `Cloud sandbox for space ${spaceId} did not complete stop and billing tail settlement`,
          });
        }
        const persistedUnverified = Boolean(hooks?.readPersistedRow?.()?.billingTailUnverified);
        if (
          entry.billingTailUnverified ||
          entry.descriptor.billingTailUnverified ||
          this.unverifiedBillingTailSpaces.has(spaceId) ||
          persistedUnverified
        ) {
          this.markEntryBillingTailUnverifiedUnlocked(spaceId, entry, hooks);
          throw new AppError({
            code: 'RUNTIME_UNAVAILABLE',
            status: 503,
            retryable: true,
            message: `Cloud sandbox for space ${spaceId} stopped earlier with unverified billing tail metadata`,
          });
        }
        if (entry.descriptor.state === 'error') {
          entry.descriptor = {
            ...entry.descriptor,
            state: 'sleeping',
            upstreamBaseUrl: undefined,
            billingRunId: undefined,
            runningStartedAtMs: undefined,
            lastBilledAtMs: undefined,
            sliceSeq: undefined,
            entitlementPeriodStartMs: undefined,
            lastActiveAtMs: this.now(),
          };
          this.onDescriptorUpdate?.(entry.descriptor);
        }
        const desc = entry.descriptor;
        if (desc.state !== 'sleeping' && desc.state !== 'stopped') {
          throw new AppError({
            code: 'RUNTIME_UNAVAILABLE',
            status: 503,
            retryable: true,
            message: `Cloud sandbox for space ${spaceId} did not converge to stopped/sleeping state (state=${desc.state})`,
          });
        }
        const evictedStreams =
          (wasActive || containerWasRunningDuringCheck) &&
          entry.evictedGeneration === entry.runGeneration &&
          prevEvictedGen !== entry.runGeneration;
        return { descriptor: desc, stopped: true, evictedStreams };
      }

      this.revokeSpaceRunnerTokens(spaceId);
      const persisted = hooks?.readPersistedRow?.() ?? null;
      const defaultTarget = {
        containerName: persisted?.containerName || getSandboxContainerName(spaceId),
        containerId: persisted?.containerId,
      };
      const fallbackPort = persisted?.port ?? 0;
      const managedNow = await this.backend.listManagedContainers?.().catch(() => null);
      const targets: Array<{ containerName: string; containerId?: string }> = [];
      const addTarget = (t: { containerName: string; containerId?: string }) => {
        if (
          targets.some(
            (existing) =>
              existing.containerName === t.containerName &&
              (existing.containerId || '') === (t.containerId || ''),
          )
        ) {
          return;
        }
        targets.push(t);
      };
      addTarget(defaultTarget);
      for (const hTarget of hooks?.orphanContainerTargets ?? []) {
        addTarget(hTarget);
      }
      for (const discovered of managedNow ?? []) {
        if (discovered.spaceId === spaceId) {
          addTarget({
            containerName: discovered.containerName,
            ...(discovered.containerId ? { containerId: discovered.containerId } : {}),
          });
        }
      }

      let primaryPostInspect: Exclude<DockerInspectResult, { outcome: 'unknown' }> | null = null;
      let containerWasRunningOrUnknown = false;
      let containerWasRunning = false;
      let anyContainerFound = false;
      for (let i = 0; i < targets.length; i += 1) {
        const res = await this.stopAndConfirmTargetContainerUnlocked(targets[i]!, fallbackPort);
        if (i === 0) {
          primaryPostInspect = res.inspect;
        }
        if (res.wasRunningOrUnknown) {
          containerWasRunningOrUnknown = true;
        }
        if (res.wasRunning) {
          containerWasRunning = true;
        }
        if (res.wasFound) {
          anyContainerFound = true;
        }
      }
      const postInspect = primaryPostInspect!;

      if (!persisted) {
        if (
          containerWasRunningOrUnknown ||
          anyContainerFound ||
          (hooks?.orphanContainerTargets?.length ?? 0) > 0 ||
          this.unverifiedBillingTailSpaces.has(spaceId) ||
          this.hasUnpersistedInMemorySlicesForRun(spaceId, null)
        ) {
          this.unverifiedBillingTailSpaces.add(spaceId);
          throw new AppError({
            code: 'RUNTIME_UNAVAILABLE',
            status: 503,
            retryable: true,
            message: `Managed orphan cloud sandbox container for space ${spaceId} is missing persisted runtime and billing metadata; container stop confirmed but tail billing could not be verified`,
          });
        }
      } else {
        if (persisted.billingTailUnverified || this.unverifiedBillingTailSpaces.has(spaceId)) {
          this.markEntryBillingTailUnverifiedUnlocked(spaceId, undefined, hooks);
          throw new AppError({
            code: 'RUNTIME_UNAVAILABLE',
            status: 503,
            retryable: true,
            message: `Cloud sandbox for space ${spaceId} has unverified billing tail metadata from an earlier stop`,
          });
        }
        const hasAnyBillingCursor = Boolean(
          persisted.billingRunId ||
            persisted.lastBilledAtMs != null ||
            persisted.runningStartedAtMs != null,
        );
        const needsTailSettlement =
          persisted.state === 'running' ||
          persisted.state === 'starting' ||
          hasAnyBillingCursor ||
          containerWasRunningOrUnknown;
        if (needsTailSettlement) {
          const tailBilledAtMs = persisted.lastBilledAtMs ?? persisted.runningStartedAtMs;
          if (!persisted.billingRunId || tailBilledAtMs == null) {
            this.markEntryBillingTailUnverifiedUnlocked(spaceId, undefined, hooks);
            throw new AppError({
              code: 'RUNTIME_UNAVAILABLE',
              status: 503,
              retryable: true,
              message: `Cloud sandbox for space ${spaceId} is missing required billing cursor metadata for tail settlement`,
            });
          }
          const tailRes = await this.settleOfflineExitTail(
            {
              ...persisted,
              lastBilledAtMs: tailBilledAtMs,
            },
            postInspect,
            this.now(),
            0,
            persisted.billingRunId,
          );
          if (
            !tailRes.okToMarkSleeping ||
            this.hasUnpersistedInMemorySlicesForRun(spaceId, persisted.billingRunId) ||
            this.hasUnpersistedInMemorySlicesForRun(spaceId, null)
          ) {
            throw new AppError({
              code: 'RUNTIME_UNAVAILABLE',
              status: 503,
              retryable: true,
              message: `Pending offline billing tail for space ${spaceId} could not be settled or persisted before convergence`,
            });
          }
        } else if (this.hasUnpersistedInMemorySlicesForRun(spaceId, null)) {
          throw new AppError({
            code: 'RUNTIME_UNAVAILABLE',
            status: 503,
            retryable: true,
            message: `Unpersisted billing slices remain for space ${spaceId}`,
          });
        }
      }

      const converged = hooks?.convergeStaleRow?.() ?? { transitioned: false, descriptor: null };
      const finalDescriptor = converged.descriptor ?? persisted;
      if (
        finalDescriptor &&
        finalDescriptor.state !== 'sleeping' &&
        finalDescriptor.state !== 'stopped'
      ) {
        throw new AppError({
          code: 'RUNTIME_UNAVAILABLE',
          status: 503,
          retryable: true,
          message: `Cloud sandbox for space ${spaceId} did not converge to stopped/sleeping state (state=${finalDescriptor.state})`,
        });
      }
      const wasActive = Boolean(
        containerWasRunning ||
          persisted?.state === 'running' ||
          persisted?.state === 'starting' ||
          (persisted?.state !== 'error' && converged.transitioned),
      );
      if (wasActive && this.onContainerEvicted) {
        Promise.resolve(
          this.onContainerEvicted({
            spaceId,
            executionOwnerId: persisted?.executionOwnerId ?? ownerId ?? '',
            reason: reasonMsg,
            errorCode: 'RUNTIME_UNAVAILABLE',
          }),
        ).catch(() => {});
      }
      return {
        descriptor: finalDescriptor,
        stopped: true,
        evictedStreams: wasActive,
      };
    });
  }

  async wake(
    spaceId: string,
    actorUserId: string,
    options?: { machineSize?: SandboxMachineSize; diskLimitGb?: number },
  ): Promise<SandboxInstanceDescriptor> {
    assertSafeSpaceId(spaceId);
    const ownerId = this.entries.get(spaceId)?.descriptor.executionOwnerId;
    return this.runWithOwnerThenSpaceLock(ownerId, spaceId, async () => {
      const entry = this.entries.get(spaceId);
      if (!entry) {
        throw new AppError({
          code: 'RUNTIME_UNAVAILABLE',
          status: 404,
          message: `No container sandbox found for space ${spaceId}`,
        });
      }
      return this.startUnlocked({
        spaceId,
        executionOwnerId: entry.descriptor.executionOwnerId,
        actorUserId,
        targetDeviceId: entry.descriptor.targetDeviceId,
        machineSize: options?.machineSize ?? entry.machineSize,
        diskLimitGb: options?.diskLimitGb ?? entry.diskLimitGb,
      });
    });
  }

  async sweepIdleSandboxes(now = this.now()): Promise<number> {
    if (this.config.runnerIdleTimeoutMs <= 0 || this.closed) return 0;
    let evicted = 0;
    for (const spaceId of Array.from(this.entries.keys())) {
      const ownerId = this.entries.get(spaceId)?.descriptor.executionOwnerId;
      await this.runWithOwnerThenSpaceLock(ownerId, spaceId, async () => {
        const entry = this.entries.get(spaceId);
        if (
          entry &&
          entry.descriptor.state === 'running' &&
          !entry.pendingReconcile &&
          !entry.pendingExitFinalize &&
          entry.stopTargetReason === null &&
          entry.activeStreams === 0 &&
          !entry.inFlightStart &&
          now - entry.descriptor.lastActiveAtMs >= this.config.runnerIdleTimeoutMs
        ) {
          const stopped = await this.stopInternalUnlocked(spaceId, 'idle_sleep').catch(() => null);
          if (stopped?.state === 'sleeping') {
            evicted += 1;
          }
        }
      });
    }
    return evicted;
  }

  private async runRunningEntitlementCheckUnlocked(
    spaceId: string,
    entry: ManagedDockerEntry,
  ): Promise<boolean> {
    // Sync period start if subscription was replaced externally.
    const latestPeriodStart = this.resolveEntitlementPeriodStartMs?.(
      entry.descriptor.executionOwnerId,
    );
    if (
      latestPeriodStart != null &&
      (entry.entitlementPeriodStartMs == null || latestPeriodStart > entry.entitlementPeriodStartMs)
    ) {
      entry.entitlementPeriodStartMs = latestPeriodStart;
      this.syncDescriptorCursors(entry);
      this.onDescriptorUpdate?.(entry.descriptor);
    }

    if (this.closed || entry.descriptor.state !== 'running' || !this.checkRunningEntitlement) {
      return false;
    }

    try {
      await Promise.resolve(
        this.checkRunningEntitlement({
          spaceId,
          executionOwnerId: entry.descriptor.executionOwnerId,
          actorUserId: entry.descriptor.actorUserId,
          machineSize: entry.machineSize,
        }),
      );
      return false;
    } catch (err) {
      const reasonMsg =
        err instanceof Error ? err.message : 'Subscription or billing quota exhausted';
      const errorCode = err instanceof AppError ? err.code : 'RUNTIME_UNAVAILABLE';
      await this.stopInternalUnlocked(spaceId, 'evicted', { reasonMsg, errorCode }).catch(() => {});
      return true;
    }
  }

  private async settleOfflineExitTail(
    persisted: SandboxInstanceDescriptor,
    inspectRes: DockerInspectResult,
    now: number,
    minSeq = 0,
    recoveredBillingRunId?: string,
  ): Promise<{
    okToMarkSleeping: boolean;
    nextSeq: number;
    effectiveLastBilledAtMs: number | null;
    payload?: SandboxSessionEndedEvent;
  }> {
    const runId = recoveredBillingRunId || persisted.billingRunId;
    const dbCov = runId ? this.getPendingCoverageForRun?.(persisted.spaceId, runId) : undefined;
    const baseSeq = Math.max(
      typeof persisted.sliceSeq === 'number' && persisted.sliceSeq >= 0 ? persisted.sliceSeq : 0,
      dbCov?.maxSliceSeq ?? 0,
      minSeq,
    );
    if (!runId || persisted.lastBilledAtMs == null) {
      return {
        okToMarkSleeping: !this.hasUnpersistedInMemorySlicesForRun(persisted.spaceId, runId ?? null),
        nextSeq: baseSeq,
        effectiveLastBilledAtMs: persisted.lastBilledAtMs ?? null,
      };
    }

    const effectiveLastBilledAtMs = Math.max(
      persisted.lastBilledAtMs,
      dbCov?.maxEndedAtMs ?? persisted.lastBilledAtMs,
    );
    const confirmedExitAtMs = this.resolveConfirmedExitAtMs(
      inspectRes,
      effectiveLastBilledAtMs,
      now,
    );
    let exitAtMs: number;
    if (confirmedExitAtMs !== undefined) {
      exitAtMs = confirmedExitAtMs;
    } else {
      const tickFloor = Math.max(60_000, this.config.sandboxBillingTickMs || 60_000);
      const fallbackCap = Math.min(now, effectiveLastBilledAtMs + tickFloor);
      const candidate = Math.max(
        persisted.lastActiveAtMs ?? effectiveLastBilledAtMs,
        persisted.state === 'running' ? fallbackCap : effectiveLastBilledAtMs,
      );
      exitAtMs = Math.max(effectiveLastBilledAtMs, Math.min(now, candidate));
    }

    if (exitAtMs <= effectiveLastBilledAtMs) {
      await this.drainOwnerQueueUnlocked(persisted.executionOwnerId, persisted.spaceId);
      const hasUnpersisted = this.hasUnpersistedInMemorySlicesForRun(persisted.spaceId, runId);
      return {
        okToMarkSleeping: !hasUnpersisted,
        nextSeq: baseSeq,
        effectiveLastBilledAtMs,
      };
    }

    const durationSeconds = Math.max(1, Math.ceil((exitAtMs - effectiveLastBilledAtMs) / 1000));
    const nextSeq = baseSeq + 1;
    const periodStartMs =
      persisted.entitlementPeriodStartMs !== undefined
        ? persisted.entitlementPeriodStartMs
        : (this.resolveEntitlementPeriodStartMs?.(persisted.executionOwnerId) ?? null);
    const payload: SandboxSessionEndedEvent = {
      spaceId: persisted.spaceId,
      runnerId: persisted.runnerId,
      executionOwnerId: persisted.executionOwnerId,
      actorUserId: persisted.actorUserId,
      machineSize: persisted.machineSize ?? 's_1c2g',
      startedAtMs: effectiveLastBilledAtMs,
      endedAtMs: exitAtMs,
      durationSeconds,
      reason: 'unexpected_exit',
      idempotencyKey: `sbx:${runId}:${nextSeq}`,
      billingRunId: runId,
      sliceSeq: nextSeq,
      entitlementPeriodStartMs: periodStartMs,
    };
    const res = await this.persistAndSettleSlice(payload, persisted.spaceId);
    const durableOrSettled =
      res.persistedOrSettled && !this.hasUnpersistedInMemorySlicesForRun(persisted.spaceId, runId);
    return {
      okToMarkSleeping: durableOrSettled,
      nextSeq,
      effectiveLastBilledAtMs,
      ...(durableOrSettled ? {} : { payload }),
    };
  }

  private async finishPendingReconcileUnlocked(
    spaceId: string,
    entry: ManagedDockerEntry,
    inspectRes: Exclude<DockerInspectResult, { outcome: 'unknown' }>,
  ): Promise<boolean> {
    const now = this.now();
    if (inspectRes.outcome === 'not_found' || !inspectRes.state.running) {
      this.revokeEntrySpaceRunnerTokens(entry);
      const tailRes = await this.settleOfflineExitTail(
        entry.descriptor,
        inspectRes,
        now,
        entry.maxAllocatedSliceSeq,
        entry.billingRunId ?? undefined,
      );
      entry.pendingReconcile = false;
      entry.assertReconcileEntitled = undefined;
      entry.maxAllocatedSliceSeq = Math.max(entry.maxAllocatedSliceSeq, tailRes.nextSeq);
      if (!tailRes.okToMarkSleeping) {
        if (
          tailRes.payload &&
          !entry.pendingPostStopSlices.some(
            (item) => item.idempotencyKey === tailRes.payload!.idempotencyKey,
          )
        ) {
          entry.pendingPostStopSlices.push(tailRes.payload);
        }
        entry.pendingExitFinalize = true;
        entry.pendingExitTargetState = 'sleeping';
        entry.descriptor = {
          ...entry.descriptor,
          state: 'running',
          upstreamBaseUrl: undefined,
          lastActiveAtMs: now,
        };
        this.syncDescriptorCursors(entry);
        this.onDescriptorUpdate?.(entry.descriptor);
        return false;
      }
      entry.pendingExitFinalize = false;
      entry.pendingExitTargetState = undefined;
      entry.pendingExitCrashedAtMs = null;
      entry.sliceSeq = Math.max(entry.sliceSeq, tailRes.nextSeq);
      entry.runningStartedAtMs = null;
      entry.lastBilledAtMs = null;
      entry.billingRunId = null;
      entry.entitlementPeriodStartMs = null;
      entry.descriptor = {
        ...entry.descriptor,
        state: 'sleeping',
        upstreamBaseUrl: undefined,
        billingRunId: undefined,
        runningStartedAtMs: undefined,
        lastBilledAtMs: undefined,
        sliceSeq: undefined,
        entitlementPeriodStartMs: undefined,
        lastActiveAtMs: now,
      };
      this.onDescriptorUpdate?.(entry.descriptor);
      return false;
    }

    entry.pendingReconcile = false;
    const effectivePort = inspectRes.state.hostPort ?? entry.descriptor.port;
    const upstreamBaseUrl = effectivePort ? `http://127.0.0.1:${effectivePort}` : undefined;
    entry.descriptor = {
      ...entry.descriptor,
      state: 'running',
      port: effectivePort,
      upstreamBaseUrl,
      containerId: inspectRes.state.containerId ?? entry.descriptor.containerId,
      lastActiveAtMs: now,
    };
    const assertEntitled = entry.assertReconcileEntitled;
    entry.assertReconcileEntitled = undefined;
    if (assertEntitled) {
      try {
        await Promise.resolve(assertEntitled(entry.descriptor));
      } catch (err) {
        const reasonMsg =
          err instanceof Error ? err.message : 'Subscription or billing quota exhausted';
        const errorCode = err instanceof AppError ? err.code : 'RUNTIME_UNAVAILABLE';
        await this.stopInternalUnlocked(spaceId, 'evicted', { reasonMsg, errorCode }).catch(
          () => {},
        );
        return true;
      }
    }
    this.onDescriptorUpdate?.(entry.descriptor);
    await this.settleElapsedTickMinutes(entry);
    return this.runRunningEntitlementCheckUnlocked(spaceId, entry);
  }

  private async tickEntryUnlocked(spaceId: string, entry: ManagedDockerEntry): Promise<void> {
    await this.drainOwnerQueueUnlocked(entry.descriptor.executionOwnerId, spaceId);
    if (entry.pendingExitFinalize) {
      await this.tryFinalizePendingExitUnlocked(entry);
      return;
    }
    if (
      this.closed ||
      entry.descriptor.state !== 'running' ||
      entry.inFlightStart ||
      entry.restartTimer
    ) {
      return;
    }

    if (entry.stopTargetReason !== null) {
      const inspectRes = await this.backend
        .inspect(entry.containerName, this.config.sandboxContainerPort, entry.descriptor.port ?? 0)
        .catch(
          (err): DockerInspectResult => ({
            outcome: 'unknown',
            error: err instanceof Error ? err.message : String(err),
          }),
        );
      if (
        inspectRes.outcome === 'not_found' ||
        (inspectRes.outcome === 'found' && !inspectRes.state.running)
      ) {
        await this.finalizeStoppedEntryUnlocked(entry, entry.stopTargetReason, inspectRes);
        return;
      }
      if (inspectRes.outcome === 'found') {
        await this.settleElapsedTickMinutes(entry);
      }
      await this.completePendingStopUnlocked(entry).catch(() => {});
      return;
    }

    if (entry.pendingReconcile) {
      const inspectRes = await this.backend
        .inspect(entry.containerName, this.config.sandboxContainerPort, entry.descriptor.port ?? 0)
        .catch(
          (err): DockerInspectResult => ({
            outcome: 'unknown',
            error: err instanceof Error ? err.message : String(err),
          }),
        );
      if (inspectRes.outcome === 'unknown') {
        return;
      }
      await this.finishPendingReconcileUnlocked(spaceId, entry, inspectRes);
      return;
    }

    await this.settleElapsedTickMinutes(entry);
    await this.runRunningEntitlementCheckUnlocked(spaceId, entry);
  }

  async tickSandboxes(): Promise<void> {
    if (this.closed) return;
    await this.flushPendingSettlements();
    for (const spaceId of Array.from(this.entries.keys())) {
      const ownerId = this.entries.get(spaceId)?.descriptor.executionOwnerId;
      await this.runWithOwnerThenSpaceLock(ownerId, spaceId, async () => {
        const entry = this.entries.get(spaceId);
        if (entry) {
          await this.tickEntryUnlocked(spaceId, entry);
        }
      });
    }
  }

  async watchSandboxes(): Promise<void> {
    if (this.closed || this.watchInFlight) return;
    this.watchInFlight = true;
    try {
      await this.flushPendingSettlements();
      for (const spaceId of Array.from(this.entries.keys())) {
        const ownerId = this.entries.get(spaceId)?.descriptor.executionOwnerId;
        await this.runWithOwnerThenSpaceLock(ownerId, spaceId, async () => {
          const entry = this.entries.get(spaceId);
          if (!entry) return;
          await this.drainOwnerQueueUnlocked(entry.descriptor.executionOwnerId, spaceId);
          if (entry.pendingExitFinalize) {
            await this.tryFinalizePendingExitUnlocked(entry);
            return;
          }
          if (
            entry.descriptor.state !== 'running' ||
            entry.inFlightStart ||
            entry.restartTimer
          ) {
            return;
          }
          const inspectRes = await this.backend
            .inspect(
              entry.containerName,
              this.config.sandboxContainerPort,
              entry.descriptor.port ?? 0,
            )
            .catch(
              (err): DockerInspectResult => ({
                outcome: 'unknown',
                error: err instanceof Error ? err.message : String(err),
              }),
            );
          if (entry.stopTargetReason !== null) {
            if (
              inspectRes.outcome === 'not_found' ||
              (inspectRes.outcome === 'found' && !inspectRes.state.running)
            ) {
              await this.finalizeStoppedEntryUnlocked(entry, entry.stopTargetReason, inspectRes);
            } else {
              if (inspectRes.outcome === 'found') {
                await this.settleElapsedTickMinutes(entry);
              }
              await this.completePendingStopUnlocked(entry).catch(() => {});
            }
            return;
          }
          if (inspectRes.outcome === 'unknown') {
            // Daemon unavailable/transient inspect error: keep container running & wait for recovery.
            return;
          }
          if (entry.pendingReconcile) {
            await this.finishPendingReconcileUnlocked(spaceId, entry, inspectRes);
            return;
          }
          if (inspectRes.outcome === 'found' && inspectRes.state.running) {
            await this.settleElapsedTickMinutes(entry);
            const evicted = await this.runRunningEntitlementCheckUnlocked(spaceId, entry);
            if (!evicted) {
              await this.ensureRunnerControlTokenFreshUnlocked(entry, {
                trigger: 'watch',
                minRemainingMs: RUNNER_TOKEN_REFRESH_MARGIN_MS,
              });
            }
            return;
          }
          await this.handleUnexpectedExitUnlocked(spaceId, entry, inspectRes);
        });
      }
    } finally {
      this.watchInFlight = false;
    }
  }

  async flushRunningUsageUpTo(ownerUserId: string, effectiveAtMs: number): Promise<void> {
    // Runs inside SubscriptionService.runWithOwnerLock(ownerUserId): acquire ONLY spaceLock.
    const initialDrain = await this.drainOwnerQueueUnlocked(ownerUserId);
    if (!initialDrain.allSettled) {
      throw new AppError({
        code: 'RUNTIME_UNAVAILABLE',
        status: 503,
        retryable: true,
        message: 'Pending sandbox settlements could not be settled before period change',
      });
    }
    for (const spaceId of Array.from(this.entries.keys())) {
      await this.runSerialized(spaceId, async () => {
        const entry = this.entries.get(spaceId);
        if (!entry || entry.descriptor.executionOwnerId !== ownerUserId) {
          return;
        }
        if (entry.pendingReconcile) {
          await this.resolvePendingReconcileOrThrow(spaceId, entry);
        }
        if (entry.pendingExitFinalize) {
          await this.drainOwnerQueueUnlocked(ownerUserId, spaceId);
          const converged = await this.tryFinalizePendingExitUnlocked(entry);
          if (!converged || entry.pendingExitFinalize) {
            throw new AppError({
              code: 'RUNTIME_UNAVAILABLE',
              status: 503,
              retryable: true,
              message: 'Pending sandbox exit slices have not settled yet',
            });
          }
        }
        if (entry.stopTargetReason !== null) {
          const inspectRes = await this.backend
            .inspect(
              entry.containerName,
              this.config.sandboxContainerPort,
              entry.descriptor.port ?? 0,
            )
            .catch(
              (err): DockerInspectResult => ({
                outcome: 'unknown',
                error: err instanceof Error ? err.message : String(err),
              }),
            );
          if (inspectRes.outcome === 'unknown') {
            throw new AppError({
              code: 'RUNTIME_UNAVAILABLE',
              status: 503,
              retryable: true,
              message: 'Stopping sandbox container status is unknown before period change',
            });
          }
          if (inspectRes.outcome === 'not_found' || !inspectRes.state.running) {
            await this.finalizeStoppedEntryUnlocked(entry, entry.stopTargetReason, inspectRes);
            if (entry.pendingExitFinalize) {
              throw new AppError({
                code: 'RUNTIME_UNAVAILABLE',
                status: 503,
                retryable: true,
                message: 'Failed to finalize stopping sandbox slices before period change',
              });
            }
            return;
          }
        }

        const drainRes = await this.drainOwnerQueueUnlocked(ownerUserId, spaceId);
        if (
          !drainRes.allSettled ||
          entry.pendingPostStopSlices.length > 0 ||
          entry.pendingTickSlice !== null ||
          entry.pendingExitFinalize
        ) {
          throw new AppError({
            code: 'RUNTIME_UNAVAILABLE',
            status: 503,
            retryable: true,
            message: 'Pending sandbox stop slices have not settled yet',
          });
        }
        if (
          entry.descriptor.state !== 'running' ||
          entry.runningStartedAtMs === null ||
          entry.lastBilledAtMs === null ||
          !entry.billingRunId
        ) {
          return;
        }
        const sliceStartMs = this.getEffectiveBilledThroughMs(entry) ?? entry.lastBilledAtMs;
        if (effectiveAtMs <= sliceStartMs) {
          return;
        }
        const durationSeconds = Math.max(1, Math.ceil((effectiveAtMs - sliceStartMs) / 1000));
        const nextSeq = this.allocateNextSliceSeq(entry);
        const payload: SandboxSessionEndedEvent = {
          spaceId: entry.descriptor.spaceId,
          runnerId: entry.descriptor.runnerId,
          executionOwnerId: entry.descriptor.executionOwnerId,
          actorUserId: entry.descriptor.actorUserId,
          machineSize: entry.machineSize ?? 's_1c2g',
          startedAtMs: sliceStartMs,
          endedAtMs: effectiveAtMs,
          durationSeconds,
          reason: 'tick',
          idempotencyKey: `sbx:${entry.billingRunId}:${nextSeq}`,
          billingRunId: entry.billingRunId,
          sliceSeq: nextSeq,
          entitlementPeriodStartMs: entry.entitlementPeriodStartMs,
        };
        const res = await this.persistAndSettleSlice(payload, spaceId);
        if (!res.ok) {
          entry.pendingTickSlice = payload;
          throw new AppError({
            code: 'RUNTIME_UNAVAILABLE',
            status: 503,
            retryable: true,
            message: 'Failed to settle active sandbox slice before period change',
          });
        }
        entry.lastBilledAtMs =
          entry.lastBilledAtMs !== null
            ? Math.max(entry.lastBilledAtMs, res.committedEndedAtMs)
            : res.committedEndedAtMs;
        entry.sliceSeq = Math.max(entry.sliceSeq, nextSeq);
        this.syncDescriptorCursors(entry);
        this.onDescriptorUpdate?.(entry.descriptor);
      });
    }
  }

  rebindPeriodStart(ownerUserId: string, newPeriodStartMs: number): void {
    for (const entry of this.entries.values()) {
      if (entry.descriptor.executionOwnerId === ownerUserId && entry.runningStartedAtMs !== null) {
        entry.entitlementPeriodStartMs = newPeriodStartMs;
        this.syncDescriptorCursors(entry);
        this.onDescriptorUpdate?.(entry.descriptor);
      }
    }
  }

  async reconcilePersistedContainer(
    persisted: SandboxInstanceDescriptor,
    assertEntitled: (descriptor: SandboxInstanceDescriptor) => void | Promise<void>,
  ): Promise<'running' | 'sleeping' | 'unknown'> {
    return this.runWithOwnerThenSpaceLock(persisted.executionOwnerId, persisted.spaceId, async () => {
      const containerName = persisted.containerName || getSandboxContainerName(persisted.spaceId);
      const volumeName = persisted.volumeId || getSandboxVolumeName(persisted.spaceId);
      const inspectRes = await this.backend
        .inspect(containerName, this.config.sandboxContainerPort, persisted.port ?? 0)
        .catch(
          (err): DockerInspectResult => ({
            outcome: 'unknown',
            error: err instanceof Error ? err.message : String(err),
          }),
        );
      const now = this.now();
      if (persisted.billingTailUnverified) {
        this.unverifiedBillingTailSpaces.add(persisted.spaceId);
      }
      const recoveredStartedAtMs = persisted.runningStartedAtMs ?? persisted.lastActiveAtMs ?? now;
      const recoveredLastBilledAtMs = persisted.lastBilledAtMs ?? recoveredStartedAtMs;
      const recoveredBillingRunId = persisted.billingRunId || newId('run');
      const dbCov = this.getPendingCoverageForRun?.(persisted.spaceId, recoveredBillingRunId);
      const recoveredSliceSeq =
        typeof persisted.sliceSeq === 'number' && persisted.sliceSeq >= 0
          ? persisted.sliceSeq
          : 0;
      const maxAllocatedSeq = Math.max(recoveredSliceSeq, dbCov?.maxSliceSeq ?? 0);
      const recoveredPeriodStartMs =
        persisted.entitlementPeriodStartMs !== undefined
          ? persisted.entitlementPeriodStartMs
          : (this.resolveEntitlementPeriodStartMs?.(persisted.executionOwnerId) ?? null);

      if (inspectRes.outcome === 'unknown') {
        const placeholderDescriptor: SandboxInstanceDescriptor = {
          ...persisted,
          state: 'running',
          upstreamBaseUrl: undefined,
          containerName,
          volumeId: volumeName,
          billingRunId: recoveredBillingRunId,
          runningStartedAtMs: recoveredStartedAtMs,
          lastBilledAtMs: recoveredLastBilledAtMs,
          sliceSeq: recoveredSliceSeq,
          entitlementPeriodStartMs: recoveredPeriodStartMs,
          lastActiveAtMs: persisted.lastActiveAtMs || now,
        };
        const placeholderEntry: ManagedDockerEntry = {
          descriptor: placeholderDescriptor,
          containerName,
          volumeName,
          machineSize: persisted.machineSize,
          runningStartedAtMs: recoveredStartedAtMs,
          billingRunId: recoveredBillingRunId,
          entitlementPeriodStartMs: recoveredPeriodStartMs,
          lastBilledAtMs: recoveredLastBilledAtMs,
          sliceSeq: recoveredSliceSeq,
          maxAllocatedSliceSeq: maxAllocatedSeq,
          pendingReconcile: true,
          assertReconcileEntitled: assertEntitled,
          billingTailUnverified: Boolean(persisted.billingTailUnverified),
          pendingTickSlice: null,
          pendingPostStopSlices: [],
          stopTargetReason: null,
          runGeneration: 1,
          evictedGeneration: null,
          activeStreams: 0,
          crashCount: 0,
          restartCount: persisted.restartCount ?? 0,
          restartTimer: null,
          inFlightStart: null,
        };
        this.entries.set(persisted.spaceId, placeholderEntry);
        this.onDescriptorUpdate?.(placeholderEntry.descriptor);
        return 'unknown';
      }

      if (inspectRes.outcome === 'not_found' || !inspectRes.state.running) {
        this.revokeSpaceRunnerTokens(persisted.spaceId);
        const tailRes = await this.settleOfflineExitTail(
          persisted,
          inspectRes,
          now,
          0,
          recoveredBillingRunId,
        );
        if (!tailRes.okToMarkSleeping) {
          const retryDescriptor: SandboxInstanceDescriptor = {
            ...persisted,
            state: 'running',
            upstreamBaseUrl: undefined,
            containerName,
            volumeId: volumeName,
            billingRunId: recoveredBillingRunId,
            runningStartedAtMs: recoveredStartedAtMs,
            lastBilledAtMs: tailRes.effectiveLastBilledAtMs ?? recoveredLastBilledAtMs,
            sliceSeq: recoveredSliceSeq,
            entitlementPeriodStartMs: recoveredPeriodStartMs,
            lastActiveAtMs: persisted.lastActiveAtMs || now,
          };
          const retryEntry: ManagedDockerEntry = {
            descriptor: retryDescriptor,
            containerName,
            volumeName,
            machineSize: persisted.machineSize,
            runningStartedAtMs: recoveredStartedAtMs,
            billingRunId: recoveredBillingRunId,
            entitlementPeriodStartMs: recoveredPeriodStartMs,
            lastBilledAtMs: tailRes.effectiveLastBilledAtMs ?? recoveredLastBilledAtMs,
            sliceSeq: recoveredSliceSeq,
            maxAllocatedSliceSeq: Math.max(maxAllocatedSeq, tailRes.nextSeq),
            pendingReconcile: false,
            pendingExitFinalize: true,
            pendingExitTargetState: 'sleeping',
            billingTailUnverified: Boolean(persisted.billingTailUnverified),
            pendingTickSlice: null,
            pendingPostStopSlices: tailRes.payload ? [tailRes.payload] : [],
            stopTargetReason: null,
            runGeneration: 1,
            evictedGeneration: null,
            activeStreams: 0,
            crashCount: 0,
            restartCount: persisted.restartCount ?? 0,
            restartTimer: null,
            inFlightStart: null,
          };
          this.entries.set(persisted.spaceId, retryEntry);
          this.onDescriptorUpdate?.(retryEntry.descriptor);
          return 'unknown';
        }
        return 'sleeping';
      }

      const effectivePort = inspectRes.state.hostPort ?? persisted.port;
      const upstreamBaseUrl = effectivePort ? `http://127.0.0.1:${effectivePort}` : undefined;
      const adoptedDescriptor: SandboxInstanceDescriptor = {
        ...persisted,
        state: 'running',
        port: effectivePort,
        upstreamBaseUrl,
        containerName,
        volumeId: volumeName,
        containerId: inspectRes.state.containerId ?? persisted.containerId,
        billingRunId: recoveredBillingRunId,
        runningStartedAtMs: recoveredStartedAtMs,
        lastBilledAtMs: recoveredLastBilledAtMs,
        sliceSeq: recoveredSliceSeq,
        entitlementPeriodStartMs: recoveredPeriodStartMs,
        lastActiveAtMs: now,
      };
      const entry: ManagedDockerEntry = {
        descriptor: adoptedDescriptor,
        containerName,
        volumeName,
        machineSize: persisted.machineSize,
        runningStartedAtMs: recoveredStartedAtMs,
        billingRunId: recoveredBillingRunId,
        entitlementPeriodStartMs: recoveredPeriodStartMs,
        lastBilledAtMs: recoveredLastBilledAtMs,
        sliceSeq: recoveredSliceSeq,
        maxAllocatedSliceSeq: maxAllocatedSeq,
        pendingReconcile: false,
        billingTailUnverified: Boolean(persisted.billingTailUnverified),
        pendingTickSlice: null,
        pendingPostStopSlices: [],
        stopTargetReason: null,
        runGeneration: 1,
        evictedGeneration: null,
        activeStreams: 0,
        crashCount: 0,
        restartCount: persisted.restartCount ?? 0,
        restartTimer: null,
        inFlightStart: null,
      };
      this.entries.set(persisted.spaceId, entry);

      try {
        await Promise.resolve(assertEntitled(adoptedDescriptor));
      } catch (err) {
        const reasonMsg =
          err instanceof Error ? err.message : 'Subscription or billing quota exhausted';
        const errorCode = err instanceof AppError ? err.code : 'RUNTIME_UNAVAILABLE';
        await this.stopInternalUnlocked(persisted.spaceId, 'evicted', {
          reasonMsg,
          errorCode,
        }).catch(() => {});
        return entry.descriptor.state === 'sleeping' ? 'sleeping' : 'running';
      }

      this.onDescriptorUpdate?.(entry.descriptor);
      // Settle pre-crash -> restart elapsed slices using recovered cursors.
      await this.settleElapsedTickMinutes(entry);
      await this.runRunningEntitlementCheckUnlocked(persisted.spaceId, entry);
      return entry.descriptor.state === 'sleeping' ? 'sleeping' : 'running';
    });
  }

  private async handleUnexpectedExitUnlocked(
    spaceId: string,
    entry: ManagedDockerEntry,
    inspectRes?: DockerInspectResult,
  ): Promise<void> {
    if (entry.stopTargetReason !== null || this.closed) return;
    this.revokeEntrySpaceRunnerTokens(entry);
    const now = this.now();
    const billedThrough = this.getEffectiveBilledThroughMs(entry) ?? entry.runningStartedAtMs;
    const explicitEndedAtMs =
      billedThrough !== null
        ? this.resolveConfirmedExitAtMs(inspectRes, billedThrough, now)
        : undefined;
    const finalRes = await this.settleFinalSlice(entry, 'unexpected_exit', explicitEndedAtMs);
    entry.crashCount += 1;
    const crashedAtMs = this.now();

    if (!finalRes.durableOrSettled) {
      entry.pendingExitFinalize = true;
      entry.pendingExitCrashedAtMs = crashedAtMs;
      entry.pendingExitTargetState =
        entry.crashCount > this.config.runnerMaxCrashRestarts ? 'error' : 'sleeping';
      entry.descriptor = {
        ...entry.descriptor,
        state: 'running',
        upstreamBaseUrl: undefined,
        lastActiveAtMs: crashedAtMs,
      };
      this.syncDescriptorCursors(entry);
      this.onDescriptorUpdate?.(entry.descriptor);
      return;
    }

    if (entry.crashCount > this.config.runnerMaxCrashRestarts) {
      entry.runningStartedAtMs = null;
      entry.lastBilledAtMs = null;
      entry.billingRunId = null;
      entry.entitlementPeriodStartMs = null;
      entry.descriptor = {
        ...entry.descriptor,
        state: 'error',
        port: undefined,
        upstreamBaseUrl: undefined,
        lastCrashAtMs: crashedAtMs,
        lastActiveAtMs: crashedAtMs,
      };
      this.syncDescriptorCursors(entry);
      this.onDescriptorUpdate?.(entry.descriptor);
      return;
    }

    if (this.beforeAutoRestart) {
      try {
        await Promise.resolve(
          this.beforeAutoRestart({
            spaceId,
            executionOwnerId: entry.descriptor.executionOwnerId,
            actorUserId: entry.descriptor.actorUserId,
            machineSize: entry.machineSize,
          }),
        );
      } catch {
        entry.runningStartedAtMs = null;
        entry.lastBilledAtMs = null;
        entry.billingRunId = null;
        entry.entitlementPeriodStartMs = null;
        entry.descriptor = {
          ...entry.descriptor,
          state: 'sleeping',
          port: undefined,
          upstreamBaseUrl: undefined,
          lastCrashAtMs: crashedAtMs,
          lastActiveAtMs: crashedAtMs,
        };
        this.syncDescriptorCursors(entry);
        this.onDescriptorUpdate?.(entry.descriptor);
        return;
      }
    }

    entry.descriptor = {
      ...entry.descriptor,
      state: 'starting',
      upstreamBaseUrl: undefined,
      lastCrashAtMs: crashedAtMs,
      lastActiveAtMs: crashedAtMs,
    };
    this.onDescriptorUpdate?.(entry.descriptor);

    const backoffMs = Math.max(10, this.config.runnerCrashBackoffMs);
    entry.restartTimer = setTimeout(() => {
      void this.runWithOwnerThenSpaceLock(entry.descriptor.executionOwnerId, spaceId, async () => {
        entry.restartTimer = null;
        if (entry.stopTargetReason !== null || this.closed) return;
        const healPromise = (async () => {
          const drainRes = await this.drainOwnerQueueUnlocked(
            entry.descriptor.executionOwnerId,
            spaceId,
          );
          if (entry.pendingExitFinalize) {
            const converged = await this.tryFinalizePendingExitUnlocked(entry);
            if (!converged || entry.pendingExitFinalize) {
              entry.descriptor = {
                ...entry.descriptor,
                state: 'running',
                upstreamBaseUrl: undefined,
                lastActiveAtMs: this.now(),
              };
              this.syncDescriptorCursors(entry);
              this.onDescriptorUpdate?.(entry.descriptor);
              return entry.descriptor;
            }
          }
          if (!drainRes.allSettled) {
            entry.descriptor = {
              ...entry.descriptor,
              state: 'sleeping',
              port: undefined,
              upstreamBaseUrl: undefined,
              lastActiveAtMs: this.now(),
            };
            this.onDescriptorUpdate?.(entry.descriptor);
            return entry.descriptor;
          }
          if (this.beforeAutoRestart) {
            try {
              await Promise.resolve(
                this.beforeAutoRestart({
                  spaceId,
                  executionOwnerId: entry.descriptor.executionOwnerId,
                  actorUserId: entry.descriptor.actorUserId,
                  machineSize: entry.machineSize,
                }),
              );
            } catch {
              entry.descriptor = {
                ...entry.descriptor,
                state: 'sleeping',
                port: undefined,
                upstreamBaseUrl: undefined,
                lastActiveAtMs: this.now(),
              };
              this.onDescriptorUpdate?.(entry.descriptor);
              return entry.descriptor;
            }
          }
          entry.restartCount += 1;
          return this.launchIntoEntry(entry, {
            spaceId: entry.descriptor.spaceId,
            executionOwnerId: entry.descriptor.executionOwnerId,
            actorUserId: entry.descriptor.actorUserId,
            launchedByUserId: entry.descriptor.launchedByUserId,
            targetDeviceId: entry.descriptor.targetDeviceId,
            machineSize: entry.machineSize,
            diskLimitGb: entry.diskLimitGb,
            preferWakeExisting: true,
          });
        })()
          .catch(() => {
            entry.descriptor = {
              ...entry.descriptor,
              state: 'error',
              port: undefined,
              upstreamBaseUrl: undefined,
              lastActiveAtMs: this.now(),
            };
            this.onDescriptorUpdate?.(entry.descriptor);
            return entry.descriptor;
          })
          .finally(() => {
            if (entry.inFlightStart === healPromise) {
              entry.inFlightStart = null;
            }
          });
        entry.inFlightStart = healPromise;
        await healPromise;
      });
    }, backoffMs);
    entry.restartTimer.unref();
  }

  async ensureRunning(spaceId: string, actorUserId: string): Promise<SandboxInstanceDescriptor> {
    const entry = this.entries.get(spaceId);
    if (!entry) {
      throw new AppError({
        code: 'RUNTIME_UNAVAILABLE',
        status: 503,
        message: `Cloud sandbox for space ${spaceId} is not running`,
        retryable: true,
      });
    }
    if (entry.stopTargetReason !== null) {
      throw new AppError({
        code: 'RUNTIME_UNAVAILABLE',
        status: 503,
        message: `Cloud sandbox for space ${spaceId} is stopping (${entry.stopTargetReason})`,
        retryable: true,
      });
    }
    if (entry.inFlightStart) {
      return entry.inFlightStart;
    }
    if (entry.descriptor.state === 'sleeping') {
      return this.wake(spaceId, actorUserId);
    }
    if (entry.descriptor.state === 'starting') {
      const deadline = Date.now() + Math.max(3000, this.config.runnerCrashBackoffMs + 2000);
      while (Date.now() < deadline) {
        if (entry.stopTargetReason !== null) {
          throw new AppError({
            code: 'RUNTIME_UNAVAILABLE',
            status: 503,
            message: `Cloud sandbox for space ${spaceId} is stopping (${entry.stopTargetReason})`,
            retryable: true,
          });
        }
        if (entry.inFlightStart) {
          return entry.inFlightStart;
        }
        const liveState = entry.descriptor.state as RuntimeState;
        if (liveState === 'running' && entry.descriptor.upstreamBaseUrl) {
          break;
        }
        if (liveState === 'error' || liveState === 'stopped') {
          break;
        }
        await new Promise((r) => setTimeout(r, 20));
      }
    }
    if (
      entry.stopTargetReason !== null ||
      entry.descriptor.state !== 'running' ||
      !entry.descriptor.upstreamBaseUrl
    ) {
      throw new AppError({
        code: 'RUNTIME_UNAVAILABLE',
        status: 503,
        message: `Space ${spaceId} sandbox is in state ${entry.descriptor.state}`,
        retryable: true,
      });
    }
    const inRefreshBackoff =
      entry.lastTokenRefreshAttemptAtMs !== null &&
      entry.lastTokenRefreshAttemptAtMs !== undefined &&
      this.now() - entry.lastTokenRefreshAttemptAtMs < RUNNER_TOKEN_REFRESH_BACKOFF_MS;
    const needsTokenRefresh =
      Boolean(this.runnerTokenProvider) &&
      !this.closed &&
      !entry.bootstrapUnsupported &&
      !entry.pendingReconcile &&
      !entry.pendingExitFinalize &&
      !inRefreshBackoff &&
      (!entry.runnerSessionId ||
        !this.runnerTokenProvider!.isTokenUsable({
          sessionId: entry.runnerSessionId,
          executionOwnerId: entry.descriptor.executionOwnerId,
          spaceId,
          minRemainingMs: 0,
        }));
    if (needsTokenRefresh) {
      await this.runWithOwnerThenSpaceLock(entry.descriptor.executionOwnerId, spaceId, async () => {
        const lockedEntry = this.entries.get(spaceId);
        if (!lockedEntry) return;
        await this.ensureRunnerControlTokenFreshUnlocked(lockedEntry, {
          trigger: 'ensure_running',
          minRemainingMs: 0,
        });
      });
      const refreshedEntry = this.entries.get(spaceId);
      if (
        !refreshedEntry ||
        refreshedEntry.stopTargetReason !== null ||
        refreshedEntry.descriptor.state !== 'running' ||
        !refreshedEntry.descriptor.upstreamBaseUrl
      ) {
        throw new AppError({
          code: 'RUNTIME_UNAVAILABLE',
          status: 503,
          message: `Space ${spaceId} sandbox is in state ${refreshedEntry?.descriptor.state ?? 'stopped'}`,
          retryable: true,
        });
      }
      this.touch(spaceId);
      return refreshedEntry.descriptor;
    }
    this.touch(spaceId);
    return entry.descriptor;
  }

  getLiveDescriptor(spaceId: string): SandboxInstanceDescriptor | undefined {
    return this.entries.get(spaceId)?.descriptor;
  }

  listLiveDescriptors(): SandboxInstanceDescriptor[] {
    return Array.from(this.entries.values()).map((entry) => entry.descriptor);
  }

  touch(spaceId: string): void {
    const entry = this.entries.get(spaceId);
    if (!entry) return;
    entry.descriptor = {
      ...entry.descriptor,
      lastActiveAtMs: this.now(),
    };
  }

  acquireStream(spaceId: string): () => void {
    const entry = this.entries.get(spaceId);
    if (!entry) return () => {};
    entry.activeStreams += 1;
    entry.descriptor = {
      ...entry.descriptor,
      lastActiveAtMs: this.now(),
    };
    let released = false;
    return () => {
      if (released) return;
      released = true;
      entry.activeStreams = Math.max(0, entry.activeStreams - 1);
      entry.descriptor = {
        ...entry.descriptor,
        lastActiveAtMs: this.now(),
      };
    };
  }

  async closeAll(): Promise<void> {
    this.closed = true;
    if (this.idleSweepTimer) {
      clearInterval(this.idleSweepTimer);
      this.idleSweepTimer = null;
    }
    if (this.watchTimer) {
      clearInterval(this.watchTimer);
      this.watchTimer = null;
    }
    if (this.billingTickTimer) {
      clearInterval(this.billingTickTimer);
      this.billingTickTimer = null;
    }
    const stops: Promise<void>[] = [];
    for (const [spaceId, entry] of this.entries.entries()) {
      if (entry.restartTimer) {
        clearTimeout(entry.restartTimer);
        entry.restartTimer = null;
      }
      stops.push(
        this.runWithOwnerThenSpaceLock(entry.descriptor.executionOwnerId, spaceId, async () => {
          const needsShutdownWork =
            entry.descriptor.state === 'running' ||
            entry.descriptor.state === 'starting' ||
            entry.pendingReconcile ||
            entry.pendingExitFinalize ||
            entry.pendingTickSlice !== null ||
            entry.pendingPostStopSlices.length > 0;
          if (!needsShutdownWork) {
            return;
          }
          if (
            entry.pendingExitFinalize ||
            (entry.descriptor.state !== 'running' && entry.descriptor.state !== 'starting')
          ) {
            await this.drainOwnerQueueUnlocked(entry.descriptor.executionOwnerId, spaceId);
            await this.tryFinalizePendingExitUnlocked(entry);
            return;
          }
          this.beginPendingStopUnlocked(entry, 'shutdown');
          await this.drainOwnerQueueUnlocked(entry.descriptor.executionOwnerId, spaceId);
          await this.flushPendingTickSlice(entry);

          if (entry.descriptor.state === 'running' || entry.descriptor.state === 'starting') {
            let stopSucceeded = false;
            try {
              await this.backend.stop(entry.containerName);
              stopSucceeded = true;
            } catch {
              stopSucceeded = false;
            }
            if (!stopSucceeded) {
              // Fail closed: flush stalled pendingTickSlice if possible, compute non-overlapping tail, NEVER pre-advance lastBilledAtMs.
              if (entry.pendingTickSlice) {
                const stalled = entry.pendingTickSlice;
                if (this.persistPendingSettlement) {
                  try {
                    await Promise.resolve(this.persistPendingSettlement(stalled));
                    const idx = this.inMemoryPendingQueue.findIndex(
                      (q) => q.idempotencyKey === stalled.idempotencyKey,
                    );
                    if (idx >= 0) {
                      this.inMemoryPendingQueue.splice(idx, 1);
                    }
                    entry.pendingTickSlice = null;
                    if (!entry.pendingPostStopSlices.some((x) => x.idempotencyKey === stalled.idempotencyKey)) {
                      entry.pendingPostStopSlices.push(stalled);
                    }
                  } catch {
                    this.enqueueInMemoryPending(stalled);
                  }
                } else {
                  this.enqueueInMemoryPending(stalled);
                }
              }
              const startMs = this.getEffectiveBilledThroughMs(entry) ?? entry.runningStartedAtMs;
              if (startMs !== null && entry.billingRunId) {
                const endedAtMs = Math.max(startMs, this.now());
                const durationSeconds = Math.max(0, Math.ceil((endedAtMs - startMs) / 1000));
                if (durationSeconds > 0) {
                  const nextSeq = this.allocateNextSliceSeq(entry);
                  const payload: SandboxSessionEndedEvent = {
                    spaceId: entry.descriptor.spaceId,
                    runnerId: entry.descriptor.runnerId,
                    executionOwnerId: entry.descriptor.executionOwnerId,
                    actorUserId: entry.descriptor.actorUserId,
                    machineSize: entry.machineSize ?? 's_1c2g',
                    startedAtMs: startMs,
                    endedAtMs,
                    durationSeconds,
                    reason: 'shutdown',
                    idempotencyKey: `sbx:${entry.billingRunId}:${nextSeq}`,
                    billingRunId: entry.billingRunId,
                    sliceSeq: nextSeq,
                    entitlementPeriodStartMs: entry.entitlementPeriodStartMs,
                  };
                  if (this.persistPendingSettlement) {
                    try {
                      await Promise.resolve(this.persistPendingSettlement(payload));
                    } catch {
                      this.enqueueInMemoryPending(payload);
                    }
                  } else {
                    this.enqueueInMemoryPending(payload);
                  }
                  entry.sliceSeq = Math.max(entry.sliceSeq, nextSeq);
                }
              }
              this.syncDescriptorCursors(entry);
              this.onDescriptorUpdate?.(entry.descriptor);
              return;
            }
            const postStopInspect = await this.inspectForConfirmedExit(entry);
            await this.finalizeStoppedEntryUnlocked(entry, 'shutdown', postStopInspect);
            return;
          }
          const postStopInspect = await this.inspectForConfirmedExit(entry);
          await this.finalizeStoppedEntryUnlocked(entry, 'shutdown', postStopInspect);
        }),
      );
    }
    const results = await Promise.allSettled(stops);
    this.entries.clear();
    const failures = results
      .filter((r): r is PromiseRejectedResult => r.status === 'rejected')
      .map((r) => r.reason);
    if (failures.length === 1) {
      throw failures[0];
    }
    if (failures.length > 1) {
      throw new AggregateError(failures, 'Multiple Docker sandbox stop tasks failed during closeAll');
    }
  }
}
