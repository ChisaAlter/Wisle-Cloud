import { volumeUnavailable, type VolumeEndpoint, type VolumeRequest } from './volume-reader.js';
import { runnerCatalog } from './capabilities.js';
import { prepareRuntimeStop, PromptAdmission } from './prompt-admission.js';
import { and, eq, inArray } from 'drizzle-orm';
import type { WisleCloudConfig } from '../../config.js';
import type { SqliteDb } from '../../db/index.js';
import { spaceRuntimes, spaces, users } from '../../db/schema.js';
import { AppError } from '../../shared/errors.js';
import {
  isValidMachineSize,
  type SandboxMachineSize,
} from '../billing/plans.js';
import type {
  PendingSandboxSettlementRecord,
  SubscriptionService,
} from '../billing/subscription-service.js';
import { IdentityService, newId } from '../identity/service.js';
import {
  DockerSandboxDriver,
  getSandboxVolumeName,
  SANDBOX_INTERNAL_TOKEN_ENV,
  deriveSandboxInternalToken,
  type DockerSandboxDriverOptions,
  type SandboxEvictionEvent,
  type SandboxRunnerTokenProvider,
  type SandboxSessionEndedEvent,
  type SettledPendingSliceSummary,
} from './docker-sandbox-driver.js';
import {
  assertSafeSpaceId,
  buildSelfHostedRunnerConfig,
  createDefaultRunnerSpawnFactory,
  type RunnerProcessHandle,
  type RunnerSpawnFactory,
  type SelfHostedRunnerLaunchSpec,
} from './self-hosted-runner.js';

export type {
  DockerCommandExecutor,
  DockerCommandResult,
  DockerInspectState,
  DockerRunSpec,
  DockerSandboxDriverOptions,
  SandboxEvictionEvent,
  SandboxHealthProbe,
  SandboxRunnerTokenProvider,
  SandboxSessionEndedEvent,
} from './docker-sandbox-driver.js';
export {
  DockerSandboxDriver,
  buildDockerRunSpec,
  buildSandboxEnv,
  createDefaultDockerCommandExecutor,
  getSandboxContainerName,
  getSandboxVolumeName,
} from './docker-sandbox-driver.js';

export type ExecutionMode = 'self_hosted_process' | 'cloud_sandbox';
export type RuntimeState = 'stopped' | 'starting' | 'running' | 'sleeping' | 'error';

export interface AdminRuntimeView {
  spaceId: string;
  spaceName: string | null;
  executionMode: ExecutionMode;
  executionOwnerId: string;
  ownerEmail: string | null;
  actorUserId: string;
  state: RuntimeState;
  runnerId: string;
  machineSize: SandboxMachineSize | null;
  targetDeviceId: string | null;
  containerName: string | null;
  pid: number | null;
  lastActiveAtMs: number;
  updatedAtMs: number;
  liveInMemory: boolean;
  dbPersisted: boolean;
  staleDbRow: boolean;
  pendingExitFinalize: boolean;
  orphanContainer: boolean;
}

export interface AdminRuntimeEvictResult {
  spaceId: string;
  stopped: boolean;
  previousState: RuntimeState | null;
  descriptor: SandboxInstanceDescriptor | null;
  evictedStreams: boolean;
}

export interface AdminWalReplayResult {
  beforeCount: number;
  settledCount: number;
  remainingCount: number;
  remainingDb: PendingSandboxSettlementRecord[];
  remainingInMemoryCount: number;
  coalesced: boolean;
}

export interface SandboxInstanceDescriptor {
  runnerId: string;
  spaceId: string;
  executionMode: ExecutionMode;
  executionOwnerId: string;
  actorUserId: string;
  launchedByUserId?: string;
  state: RuntimeState;
  machineSize?: SandboxMachineSize;
  targetDeviceId: string | null;
  port?: number;
  pid?: number;
  upstreamBaseUrl?: string;
  dshHomeDir?: string;
  restartCount?: number;
  lastCrashAtMs?: number | null;
  volumeId?: string;
  containerImage?: string;
  containerName?: string;
  containerId?: string;
  billingRunId?: string;
  runningStartedAtMs?: number;
  lastBilledAtMs?: number;
  sliceSeq?: number;
  entitlementPeriodStartMs?: number | null;
  runnerSpec?: SelfHostedRunnerLaunchSpec;
  billingTailUnverified?: boolean;
  lastActiveAtMs: number;
}

export interface SandboxDriver {
  readonly mode: ExecutionMode;
  start(input: {
    spaceId: string;
    executionOwnerId: string;
    actorUserId: string;
    targetDeviceId?: string | null;
    machineSize?: SandboxMachineSize;
    diskLimitGb?: number;
  }): Promise<SandboxInstanceDescriptor>;
  stop(spaceId: string): Promise<SandboxInstanceDescriptor>;
  wake(
    spaceId: string,
    actorUserId: string,
    options?: { machineSize?: SandboxMachineSize; diskLimitGb?: number },
  ): Promise<SandboxInstanceDescriptor>;
  withStoppedVolume?<T>(request: VolumeRequest, use: (endpoint: VolumeEndpoint) => Promise<T>): Promise<T>;
  closeAll?(): Promise<void>;
}

// A child process endpoint belongs only to the live handle. Preserve the
// workspace and placement information across stops and process restarts.
function detachedProcess(
  previous: SandboxInstanceDescriptor,
  state: 'starting' | 'stopped' | 'sleeping',
): SandboxInstanceDescriptor {
  const { pid, port, upstreamBaseUrl, ...space } = previous;
  return { ...space, state };
}

interface ManagedRunnerEntry {
  descriptor: SandboxInstanceDescriptor;
  handle: RunnerProcessHandle | null;
  intentionallyStopping: boolean;
  activeStreams: number;
  crashCount: number;
  restartCount: number;
  restartTimer: ReturnType<typeof setTimeout> | null;
  inFlightStart: Promise<SandboxInstanceDescriptor> | null;
}

/**
 * Self-hosted per-Space isolated OS subprocess orchestrator:
 * - Exclusive DSH_HOME (<runnerWorkspaceRoot>/<spaceId>) + sanitized minimal env + DSH_CLOUD_ISOLATED_HOME=1
 * - Random loopback port binding via injectable spawn factory
 * - Idle eviction -> sleeping state + transparent wake
 * - Unexpected crash self-healing with bounded restarts
 */
export class SelfHostedProcessSandboxDriver implements SandboxDriver {
  readonly mode: ExecutionMode = 'self_hosted_process';
  private readonly entries = new Map<string, ManagedRunnerEntry>();
  private readonly spawnFactory: RunnerSpawnFactory;
  private onDescriptorUpdate?: (descriptor: SandboxInstanceDescriptor) => void;
  private sweepTimer: ReturnType<typeof setInterval> | null = null;
  private closed = false;

  constructor(
    private readonly config: WisleCloudConfig,
    options: {
      spawnFactory?: RunnerSpawnFactory;
      onDescriptorUpdate?: (descriptor: SandboxInstanceDescriptor) => void;
    } = {},
  ) {
    this.spawnFactory = options.spawnFactory ?? createDefaultRunnerSpawnFactory(
      config.sandboxHealthTimeoutMs, config.sandboxHealthIntervalMs,
    );
    this.onDescriptorUpdate = options.onDescriptorUpdate;
    this.startIdleSweep();
  }

  setOnDescriptorUpdate(cb: (descriptor: SandboxInstanceDescriptor) => void): void {
    this.onDescriptorUpdate = cb;
  }

  private startIdleSweep(): void {
    if (this.config.runnerIdleTimeoutMs <= 0) return;
    const intervalMs = Math.min(
      Math.max(20, Math.floor(this.config.runnerIdleTimeoutMs / 2)),
      30_000,
    );
    this.sweepTimer = setInterval(() => {
      void this.sweepIdleRunners();
    }, intervalMs);
    this.sweepTimer.unref();
  }

  async sweepIdleRunners(now = Date.now()): Promise<number> {
    if (this.config.runnerIdleTimeoutMs <= 0 || this.closed) return 0;
    let evicted = 0;
    for (const [spaceId, entry] of this.entries.entries()) {
      if (
        entry.descriptor.state === 'running' &&
        entry.activeStreams === 0 &&
        !entry.inFlightStart &&
        now - entry.descriptor.lastActiveAtMs >= this.config.runnerIdleTimeoutMs
      ) {
        await this.transitionToInactive(spaceId, entry, 'sleeping');
        evicted += 1;
      }
    }
    return evicted;
  }

  private async transitionToInactive(
    _spaceId: string,
    entry: ManagedRunnerEntry,
    nextState: 'stopped' | 'sleeping',
  ): Promise<SandboxInstanceDescriptor> {
    if (entry.restartTimer) {
      clearTimeout(entry.restartTimer);
      entry.restartTimer = null;
    }
    entry.intentionallyStopping = true;
    const handle = entry.handle;
    entry.handle = null;
    if (handle) {
      await handle.kill('SIGTERM');
    }
    entry.descriptor = {
      ...detachedProcess(entry.descriptor, nextState),
      lastActiveAtMs: Date.now(),
    };
    this.onDescriptorUpdate?.(entry.descriptor);
    return entry.descriptor;
  }

  private async spawnIntoEntry(
    entry: ManagedRunnerEntry,
    input: {
      spaceId: string;
      executionOwnerId: string;
      actorUserId: string;
      targetDeviceId?: string | null;
    },
  ): Promise<SandboxInstanceDescriptor> {
    if (entry.restartTimer) {
      clearTimeout(entry.restartTimer);
      entry.restartTimer = null;
    }
    if (entry.handle) {
      entry.intentionallyStopping = true;
      const prev = entry.handle;
      entry.handle = null;
      await prev.kill('SIGTERM');
    }

    entry.intentionallyStopping = false;
    const runnerId = entry.descriptor.runnerId || newId('proc');
    const runnerSpec = buildSelfHostedRunnerConfig(this.config, {
      spaceId: input.spaceId,
      runnerId,
      executionOwnerId: input.executionOwnerId,
      actorUserId: input.actorUserId,
    });

    // Public/persisted descriptor spec never carries secrets; the per-Space internal token is
    // injected only into the environment of the actually spawned child process.
    const spawnSpec: SelfHostedRunnerLaunchSpec = {
      ...runnerSpec,
      env: {
        ...runnerSpec.env,
        WISLE_RUNNER_CATALOG: runnerCatalog(this.config.defaultModels),
        [SANDBOX_INTERNAL_TOKEN_ENV]: deriveSandboxInternalToken(this.config, input.spaceId),
      },
    };
    const handle = await this.spawnFactory(spawnSpec);
    if (this.closed || entry.intentionallyStopping) {
      await handle.kill('SIGTERM');
      throw new AppError({
        code: 'RUNTIME_UNAVAILABLE', status: 503, message: 'Runtime stopped during startup', retryable: true,
      });
    }

    const effectiveSpec: SelfHostedRunnerLaunchSpec = {
      ...runnerSpec,
      cwd: handle.cwd ?? runnerSpec.cwd,
      port: handle.port,
      env: {
        ...runnerSpec.env,
        PORT: String(handle.port),
        WISLE_RUNNER_PORT: String(handle.port),
        DSH_PORT: String(handle.port),
      },
    };

    entry.handle = handle;
    entry.descriptor = {
      runnerId,
      spaceId: input.spaceId,
      executionMode: this.mode,
      executionOwnerId: input.executionOwnerId,
      actorUserId: input.actorUserId,
      state: 'running',
      targetDeviceId: input.targetDeviceId ?? entry.descriptor.targetDeviceId ?? null,
      port: handle.port,
      pid: handle.pid,
      upstreamBaseUrl: handle.upstreamBaseUrl,
      dshHomeDir: effectiveSpec.dshHomeDir,
      restartCount: entry.restartCount,
      lastCrashAtMs: entry.descriptor.lastCrashAtMs ?? null,
      runnerSpec: effectiveSpec,
      lastActiveAtMs: Date.now(),
    };

    handle.onExit((_code, _signal) => {
      if (entry.handle !== handle) return;
      entry.handle = null;
      if (entry.intentionallyStopping || this.closed) {
        return;
      }

      entry.crashCount += 1;
      const crashedAtMs = Date.now();

      if (entry.crashCount > this.config.runnerMaxCrashRestarts) {
        entry.descriptor = {
          ...entry.descriptor,
          state: 'error',
          port: undefined,
          pid: undefined,
          upstreamBaseUrl: undefined,
          lastCrashAtMs: crashedAtMs,
          lastActiveAtMs: crashedAtMs,
        };
        this.onDescriptorUpdate?.(entry.descriptor);
        return;
      }

      entry.descriptor = {
        ...entry.descriptor,
        state: 'starting',
        port: undefined,
        pid: undefined,
        upstreamBaseUrl: undefined,
        lastCrashAtMs: crashedAtMs,
        lastActiveAtMs: crashedAtMs,
      };
      this.onDescriptorUpdate?.(entry.descriptor);

      const backoffMs = Math.max(10, this.config.runnerCrashBackoffMs);
      entry.restartTimer = setTimeout(() => {
        entry.restartTimer = null;
        if (entry.intentionallyStopping || this.closed) return;
        entry.restartCount += 1;
        const healPromise = this.spawnIntoEntry(entry, {
          spaceId: entry.descriptor.spaceId,
          executionOwnerId: entry.descriptor.executionOwnerId,
          actorUserId: entry.descriptor.actorUserId,
          targetDeviceId: entry.descriptor.targetDeviceId,
        })
          .then((updated) => {
            this.onDescriptorUpdate?.(updated);
            return updated;
          })
          .catch(() => {
            entry.descriptor = {
              ...entry.descriptor,
              state: 'error',
              port: undefined,
              pid: undefined,
              upstreamBaseUrl: undefined,
              lastActiveAtMs: Date.now(),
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
      }, backoffMs);
      entry.restartTimer.unref();
    });

    this.onDescriptorUpdate?.(entry.descriptor);
    return entry.descriptor;
  }

  async start(input: {
    spaceId: string;
    executionOwnerId: string;
    actorUserId: string;
    targetDeviceId?: string | null;
  }): Promise<SandboxInstanceDescriptor> {
    if (this.closed) {
      throw new AppError({
        code: 'RUNTIME_UNAVAILABLE',
        status: 503,
        message: 'Runtime manager is shutting down',
      });
    }

    let entry = this.entries.get(input.spaceId);
    if (entry?.inFlightStart) {
      return entry.inFlightStart;
    }

    if (entry && entry.descriptor.state === 'running' && entry.handle) {
      entry.descriptor = {
        ...entry.descriptor,
        actorUserId: input.actorUserId,
        executionOwnerId: input.executionOwnerId,
        targetDeviceId:
          input.targetDeviceId !== undefined ? input.targetDeviceId : entry.descriptor.targetDeviceId,
        lastActiveAtMs: Date.now(),
      };
      this.onDescriptorUpdate?.(entry.descriptor);
      return entry.descriptor;
    }

    if (!entry) {
      entry = {
        descriptor: {
          runnerId: newId('proc'),
          spaceId: input.spaceId,
          executionMode: this.mode,
          executionOwnerId: input.executionOwnerId,
          actorUserId: input.actorUserId,
          state: 'starting',
          targetDeviceId: input.targetDeviceId ?? null,
          restartCount: 0,
          lastCrashAtMs: null,
          lastActiveAtMs: Date.now(),
        },
        handle: null,
        intentionallyStopping: false,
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

    const owner = entry;
    const inactive = owner.descriptor.state === 'sleeping' ? 'sleeping' : 'stopped';
    owner.descriptor = detachedProcess(owner.descriptor, 'starting');
    const startPromise = this.spawnIntoEntry(owner, input)
      .catch(error => {
        if (!this.closed && !owner.intentionallyStopping && owner.inFlightStart === startPromise) {
          owner.descriptor = detachedProcess(owner.descriptor, inactive);
          this.onDescriptorUpdate?.(owner.descriptor);
        }
        throw error;
      })
      .finally(() => {
        if (owner.inFlightStart === startPromise) owner.inFlightStart = null;
      });
    owner.inFlightStart = startPromise;
    this.onDescriptorUpdate?.(owner.descriptor);
    return startPromise;
  }

  async stop(spaceId: string): Promise<SandboxInstanceDescriptor> {
    const entry = this.entries.get(spaceId);
    if (!entry) {
      throw new AppError({
        code: 'RUNTIME_UNAVAILABLE',
        status: 404,
        message: `No active runtime for space ${spaceId}`,
      });
    }
    entry.intentionallyStopping = true;
    if (entry.restartTimer) {
      clearTimeout(entry.restartTimer);
      entry.restartTimer = null;
    }
    if (entry.inFlightStart) {
      try {
        await entry.inFlightStart;
      } catch {
        // Proceed with cleanup even if start failed
      }
    }
    return this.transitionToInactive(spaceId, entry, 'stopped');
  }

  async wake(spaceId: string, actorUserId: string): Promise<SandboxInstanceDescriptor> {
    const entry = this.entries.get(spaceId);
    if (!entry) {
      throw new AppError({
        code: 'RUNTIME_UNAVAILABLE',
        status: 404,
        message: `No suspended runtime found for space ${spaceId}`,
      });
    }
    return this.start({
      spaceId,
      executionOwnerId: entry.descriptor.executionOwnerId,
      actorUserId,
      targetDeviceId: entry.descriptor.targetDeviceId,
    });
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
      lastActiveAtMs: Date.now(),
    };
  }

  acquireStream(spaceId: string): () => void {
    const entry = this.entries.get(spaceId);
    if (!entry) return () => {};
    entry.activeStreams += 1;
    entry.descriptor = {
      ...entry.descriptor,
      lastActiveAtMs: Date.now(),
    };
    let released = false;
    return () => {
      if (released) return;
      released = true;
      entry.activeStreams = Math.max(0, entry.activeStreams - 1);
      entry.descriptor = {
        ...entry.descriptor,
        lastActiveAtMs: Date.now(),
      };
    };
  }

  async ensureRunning(spaceId: string, actorUserId: string): Promise<SandboxInstanceDescriptor> {
    const entry = this.entries.get(spaceId);
    if (!entry) {
      throw new AppError({
        code: 'RUNTIME_UNAVAILABLE',
        status: 503,
        message: `Self-hosted runtime for space ${spaceId} is not running`,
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
    if (entry.descriptor.state !== 'running' || !entry.descriptor.upstreamBaseUrl) {
      throw new AppError({
        code: 'RUNTIME_UNAVAILABLE',
        status: 503,
        message: `Space ${spaceId} runner is in state ${entry.descriptor.state}`,
        retryable: true,
      });
    }
    this.touch(spaceId);
    return entry.descriptor;
  }

  async closeAll(): Promise<void> {
    this.closed = true;
    if (this.sweepTimer) {
      clearInterval(this.sweepTimer);
      this.sweepTimer = null;
    }
    const stops: Promise<void>[] = [];
    for (const entry of this.entries.values()) {
      if (entry.restartTimer) {
        clearTimeout(entry.restartTimer);
        entry.restartTimer = null;
      }
      entry.intentionallyStopping = true;
      const handle = entry.handle;
      entry.handle = null;
      if (handle) {
        stops.push(handle.kill('SIGTERM'));
      }
      if (entry.inFlightStart) {
        stops.push(entry.inFlightStart.then(() => {}, () => {}));
      }
    }
    await Promise.all(stops);
    this.entries.clear();
  }
}

export class SpaceRuntimeService {
  readonly prompts = new PromptAdmission();
  private readonly drivers: Record<ExecutionMode, SandboxDriver>;
  private readonly selfHostedDriver?: SelfHostedProcessSandboxDriver;
  private readonly dockerDriver?: DockerSandboxDriver;
  private readonly subscriptionService?: SubscriptionService;
  private readonly evictionListeners = new Set<(event: SandboxEvictionEvent) => void>();
  private readonly inFlightCloudStartsBySpace = new Map<
    string,
    { ownerId: string; count: number }
  >();
  private reconcilePromise: Promise<void> | null = null;
  private pendingReplayPromise: Promise<number> | null = null;
  private adminWalReplayPromise: Promise<AdminWalReplayResult> | null = null;

  constructor(
    private readonly config: WisleCloudConfig,
    private readonly db: SqliteDb,
    private readonly identity: IdentityService,
    customDrivers?: Partial<Record<ExecutionMode, SandboxDriver>>,
    options: {
      runnerSpawnFactory?: RunnerSpawnFactory;
      dockerDriverOptions?: DockerSandboxDriverOptions;
      runnerTokenProvider?: SandboxRunnerTokenProvider;
      subscriptionService?: SubscriptionService;
    } = {},
  ) {
    this.subscriptionService = options.subscriptionService;
    const defaultSelfHosted = customDrivers?.self_hosted_process
      ? undefined
      : new SelfHostedProcessSandboxDriver(config, {
          spawnFactory: options.runnerSpawnFactory,
          onDescriptorUpdate: (descriptor) => this.persistDescriptor(descriptor),
        });
    const defaultDocker = customDrivers?.cloud_sandbox
      ? undefined
      : new DockerSandboxDriver(config, {
          ...options.dockerDriverOptions,
          runnerTokenProvider:
            options.dockerDriverOptions?.runnerTokenProvider ?? options.runnerTokenProvider,
          runWithOwnerLock:
            options.dockerDriverOptions?.runWithOwnerLock ??
            ((ownerUserId, fn) =>
              this.subscriptionService ? this.subscriptionService.runWithOwnerLock(ownerUserId, fn) : fn()),
          resolveEntitlementPeriodStartMs: (ownerUserId) =>
            this.subscriptionService?.getSubscriptionForOwner(ownerUserId).currentPeriodStartMs ??
            null,
          onDescriptorUpdate: (descriptor) => {
            options.dockerDriverOptions?.onDescriptorUpdate?.(descriptor);
            this.persistDescriptor(descriptor);
          },
          persistPendingSettlement: async (event) => {
            await Promise.resolve(options.dockerDriverOptions?.persistPendingSettlement?.(event));
            this.subscriptionService?.enqueuePendingSettlement({
              idempotencyKey: event.idempotencyKey,
              spaceId: event.spaceId,
              runnerId: event.runnerId,
              executionOwnerId: event.executionOwnerId,
              actorUserId: event.actorUserId,
              machineSize: event.machineSize,
              startedAtMs: event.startedAtMs,
              endedAtMs: event.endedAtMs,
              durationSeconds: event.durationSeconds,
              reason: event.reason,
              billingRunId: event.billingRunId,
              sliceSeq: event.sliceSeq,
              entitlementPeriodStartMs: event.entitlementPeriodStartMs,
            });
          },
          onSettlementFailed: async (idempotencyKey, errorMessage) => {
            await Promise.resolve(
              options.dockerDriverOptions?.onSettlementFailed?.(idempotencyKey, errorMessage),
            );
            this.subscriptionService?.recordPendingSettlementFailure(idempotencyKey, errorMessage);
          },
          onReplayPendingSettlements: async (handledOwners) => {
            await Promise.resolve(
              options.dockerDriverOptions?.onReplayPendingSettlements?.(handledOwners),
            );
            await this.replayPendingSettlements(handledOwners);
          },
          drainOwnerPendingSettlements: async (ownerUserId) =>
            this.replayPendingSettlementsForOwnerUnlocked(ownerUserId),
          getPendingCoverageForRun: (spaceId, billingRunId) =>
            this.subscriptionService
              ? this.subscriptionService.getPendingCoverageForRun(spaceId, billingRunId)
              : { maxEndedAtMs: null, maxSliceSeq: 0, hasPending: false },
          beforeStartInLock: async (input) => {
            const hookResult = await Promise.resolve(
              options.dockerDriverOptions?.beforeStartInLock?.(input),
            );
            this.assertExecutionModeAllowed('cloud_sandbox');
            if (input.action === 'reuse') {
              this.assertCloudLaunchGate(
                input.executionOwnerId,
                input.spaceId,
                input.effectiveMachineSize,
              );
              return hookResult;
            }
            const freshSpace = this.db
              .select()
              .from(spaces)
              .where(eq(spaces.id, input.spaceId))
              .get();
            const { gateMachineSize, driverMachineSize, diskLimitGb } =
              this.resolveCloudRuntimeSpec(freshSpace, input.executionOwnerId);
            this.assertCloudLaunchGate(input.executionOwnerId, input.spaceId, gateMachineSize);
            return {
              machineSize: hookResult?.machineSize ?? driverMachineSize,
              diskLimitGb: hookResult?.diskLimitGb ?? diskLimitGb,
            };
          },
          onSandboxSessionEnded: async (event) => {
            const hookRes = await Promise.resolve(
              options.dockerDriverOptions?.onSandboxSessionEnded?.(event),
            );
            const settled = this.subscriptionService?.settleSandboxUsage({
              ownerUserId: event.executionOwnerId,
              actorUserId: event.actorUserId,
              spaceId: event.spaceId,
              runnerId: event.runnerId,
              machineSize: event.machineSize,
              durationSeconds: event.durationSeconds,
              startedAtMs: event.startedAtMs,
              endedAtMs: event.endedAtMs,
              reason: event.reason,
              idempotencyKey: event.idempotencyKey,
              entitlementPeriodStartMs: event.entitlementPeriodStartMs,
              billingRunId: event.billingRunId,
              sliceSeq: event.sliceSeq,
            });
            return settled ?? hookRes;
          },
          checkRunningEntitlement: async (input) => {
            await Promise.resolve(options.dockerDriverOptions?.checkRunningEntitlement?.(input));
            this.assertCloudEntitlementForSpace(
              input.spaceId,
              input.executionOwnerId,
              input.machineSize,
            );
          },
          beforeAutoRestart: async (input) => {
            await Promise.resolve(options.dockerDriverOptions?.beforeAutoRestart?.(input));
            this.assertCloudEntitlementForSpace(
              input.spaceId,
              input.executionOwnerId,
              input.machineSize,
            );
          },
          onContainerEvicted: async (event) => {
            await Promise.resolve(options.dockerDriverOptions?.onContainerEvicted?.(event));
            for (const listener of this.evictionListeners) {
              try {
                listener(event);
              } catch {
                // Ignore downstream eviction listener error
              }
            }
          },
        });
    this.selfHostedDriver = defaultSelfHosted;
    this.dockerDriver = defaultDocker;
    this.drivers = {
      self_hosted_process: customDrivers?.self_hosted_process ?? defaultSelfHosted!,
      cloud_sandbox: customDrivers?.cloud_sandbox ?? defaultDocker!,
    };
    if (this.subscriptionService && this.dockerDriver) {
      this.subscriptionService.setEntitlementChangeHooks({
        onBeforeChange: (ownerUserId, effectiveAtMs) =>
          this.dockerDriver?.flushRunningUsageUpTo(ownerUserId, effectiveAtMs),
        onAfterChange: (ownerUserId, newPeriodStartMs) =>
          this.dockerDriver?.rebindPeriodStart(ownerUserId, newPeriodStartMs),
      });
    }
    if (this.dockerDriver && this.config.cloudSandboxEnabled) {
      void this.reconcilePersistedCloudRuntimes();
    }
  }

  onRuntimeEvicted(listener: (event: SandboxEvictionEvent) => void): () => void {
    this.evictionListeners.add(listener);
    return () => {
      this.evictionListeners.delete(listener);
    };
  }

  private emitEviction(event: SandboxEvictionEvent): void {
    for (const listener of this.evictionListeners) {
      try {
        listener(event);
      } catch {
        // Ignore downstream eviction listener error
      }
    }
  }

  isWalReplayInProgress(): boolean {
    return this.pendingReplayPromise !== null || this.adminWalReplayPromise !== null;
  }

  listInMemoryPendingSettlements(): SandboxSessionEndedEvent[] {
    return this.dockerDriver?.listInMemoryPendingSettlements() ?? [];
  }

  async adminReplayWal(): Promise<AdminWalReplayResult> {
    if (this.adminWalReplayPromise) {
      const shared = await this.adminWalReplayPromise;
      return { ...shared, coalesced: true };
    }
    const run = (async (): Promise<AdminWalReplayResult> => {
      const beforeDb = this.subscriptionService?.listPendingSettlements() ?? [];
      const beforeMem = this.dockerDriver?.listInMemoryPendingSettlements() ?? [];
      const beforeKeys = new Set<string>([
        ...beforeDb.map((item) => item.idempotencyKey),
        ...beforeMem.map((item) => item.idempotencyKey),
      ]);

      if (this.dockerDriver) {
        await this.dockerDriver.flushPendingSettlements();
      }
      await this.replayPendingSettlements();

      const remainingDb = this.subscriptionService?.listPendingSettlements() ?? [];
      const remainingMem = this.dockerDriver?.listInMemoryPendingSettlements() ?? [];
      const remainingKeys = new Set<string>([
        ...remainingDb.map((item) => item.idempotencyKey),
        ...remainingMem.map((item) => item.idempotencyKey),
      ]);
      let settledCount = 0;
      for (const key of beforeKeys) {
        if (!remainingKeys.has(key)) {
          settledCount += 1;
        }
      }

      return {
        beforeCount: beforeKeys.size,
        settledCount,
        remainingCount: remainingKeys.size,
        remainingDb,
        remainingInMemoryCount: remainingMem.length,
        coalesced: false,
      };
    })().finally(() => {
      if (this.adminWalReplayPromise === run) {
        this.adminWalReplayPromise = null;
      }
    });
    this.adminWalReplayPromise = run;
    return run;
  }

  async listAllRuntimes(
    opts: {
      state?: RuntimeState;
      mode?: ExecutionMode;
      q?: string;
      includeOrphans?: boolean;
    } = {},
  ): Promise<{
    items: AdminRuntimeView[];
    summary: {
      total: number;
      running: number;
      starting: number;
      sleeping: number;
      stopped: number;
      error: number;
      stale: number;
    };
  }> {
    const dbRows = this.db.select().from(spaceRuntimes).all();
    const spaceNameById = new Map(
      this.db.select({ id: spaces.id, name: spaces.name }).from(spaces).all().map((s) => [s.id, s.name]),
    );
    const userEmailById = new Map(
      this.db.select({ id: users.id, email: users.email }).from(users).all().map((u) => [u.id, u.email]),
    );

    const liveDockerBySpace = new Map(
      (this.dockerDriver?.listLiveDescriptors() ?? []).map((d) => [d.spaceId, d]),
    );
    const liveSelfHostedBySpace = new Map(
      (this.selfHostedDriver?.listLiveDescriptors() ?? []).map((d) => [d.spaceId, d]),
    );

    const merged = new Map<string, AdminRuntimeView>();
    const parseDescriptor = (raw: string): Partial<SandboxInstanceDescriptor> => {
      try {
        return JSON.parse(raw) as Partial<SandboxInstanceDescriptor>;
      } catch {
        return {};
      }
    };

    for (const row of dbRows) {
      const parsed = parseDescriptor(row.configJson);
      const mode = row.executionMode as ExecutionMode;
      const liveDesc =
        mode === 'cloud_sandbox'
          ? liveDockerBySpace.get(row.spaceId)
          : liveSelfHostedBySpace.get(row.spaceId);
      const hasManagedDriver =
        mode === 'cloud_sandbox' ? Boolean(this.dockerDriver) : Boolean(this.selfHostedDriver);
      const liveInMemory = Boolean(liveDesc);
      const effectiveState = (liveDesc?.state ?? row.state) as RuntimeState;
      const staleDbRow =
        hasManagedDriver &&
        (row.state === 'running' || row.state === 'starting') &&
        (!liveDesc || (liveDesc.state !== 'running' && liveDesc.state !== 'starting'));
      merged.set(row.spaceId, {
        spaceId: row.spaceId,
        spaceName: spaceNameById.get(row.spaceId) ?? null,
        executionMode: mode,
        executionOwnerId: liveDesc?.executionOwnerId ?? row.executionOwnerId,
        ownerEmail: userEmailById.get(liveDesc?.executionOwnerId ?? row.executionOwnerId) ?? null,
        actorUserId: liveDesc?.actorUserId ?? row.actorUserId,
        state: effectiveState,
        runnerId: liveDesc?.runnerId ?? row.runnerId,
        machineSize: liveDesc?.machineSize ?? parsed.machineSize ?? null,
        targetDeviceId: liveDesc?.targetDeviceId ?? row.targetDeviceId ?? null,
        containerName: liveDesc?.containerName ?? parsed.containerName ?? null,
        pid: liveDesc?.pid ?? parsed.pid ?? null,
        lastActiveAtMs: liveDesc?.lastActiveAtMs ?? row.lastActiveAtMs,
        updatedAtMs: row.updatedAtMs,
        liveInMemory,
        dbPersisted: true,
        staleDbRow,
        pendingExitFinalize: this.dockerDriver?.hasPendingExitFinalize(row.spaceId) ?? false,
        orphanContainer: false,
      });
    }

    for (const live of [...liveDockerBySpace.values(), ...liveSelfHostedBySpace.values()]) {
      if (merged.has(live.spaceId)) continue;
      merged.set(live.spaceId, {
        spaceId: live.spaceId,
        spaceName: spaceNameById.get(live.spaceId) ?? null,
        executionMode: live.executionMode,
        executionOwnerId: live.executionOwnerId,
        ownerEmail: userEmailById.get(live.executionOwnerId) ?? null,
        actorUserId: live.actorUserId,
        state: live.state,
        runnerId: live.runnerId,
        machineSize: live.machineSize ?? null,
        targetDeviceId: live.targetDeviceId ?? null,
        containerName: live.containerName ?? null,
        pid: live.pid ?? null,
        lastActiveAtMs: live.lastActiveAtMs,
        updatedAtMs: live.lastActiveAtMs,
        liveInMemory: true,
        dbPersisted: false,
        staleDbRow: false,
        pendingExitFinalize: this.dockerDriver?.hasPendingExitFinalize(live.spaceId) ?? false,
        orphanContainer: false,
      });
    }

    if (opts.includeOrphans && this.dockerDriver) {
      const containers = await this.dockerDriver.listManagedContainers().catch(() => null);
      if (containers) {
        for (const c of containers) {
          if (!c.spaceId || merged.has(c.spaceId)) continue;
          const ownerId = c.executionOwnerId ?? '';
          merged.set(c.spaceId, {
            spaceId: c.spaceId,
            spaceName: spaceNameById.get(c.spaceId) ?? null,
            executionMode: 'cloud_sandbox',
            executionOwnerId: ownerId,
            ownerEmail: ownerId ? (userEmailById.get(ownerId) ?? null) : null,
            actorUserId: c.actorUserId ?? ownerId,
            state: c.running ? 'running' : 'sleeping',
            runnerId: c.runnerId ?? '',
            machineSize: c.machineSize ?? null,
            targetDeviceId: null,
            containerName: c.containerName,
            pid: null,
            lastActiveAtMs: 0,
            updatedAtMs: 0,
            liveInMemory: false,
            dbPersisted: false,
            staleDbRow: false,
            pendingExitFinalize: false,
            orphanContainer: true,
          });
        }
      }
    }

    const all = Array.from(merged.values()).sort((a, b) => b.updatedAtMs - a.updatedAtMs);
    const summary = {
      total: all.length,
      running: 0,
      starting: 0,
      sleeping: 0,
      stopped: 0,
      error: 0,
      stale: 0,
    };
    for (const item of all) {
      summary[item.state] += 1;
      if (item.staleDbRow) summary.stale += 1;
    }

    const search = opts.q?.trim().toLowerCase() ?? '';
    const filtered = all.filter((item) => {
      if (opts.state && item.state !== opts.state) return false;
      if (opts.mode && item.executionMode !== opts.mode) return false;
      if (search) {
        const matched =
          item.spaceId.toLowerCase().includes(search) ||
          (item.spaceName?.toLowerCase().includes(search) ?? false) ||
          item.executionOwnerId.toLowerCase().includes(search) ||
          (item.ownerEmail?.toLowerCase().includes(search) ?? false) ||
          (item.containerName?.toLowerCase().includes(search) ?? false);
        if (!matched) return false;
      }
      return true;
    });

    return { items: filtered, summary };
  }

  private readPersistedRuntimeDescriptor(spaceId: string): SandboxInstanceDescriptor | null {
    const freshRow = this.db
      .select()
      .from(spaceRuntimes)
      .where(eq(spaceRuntimes.spaceId, spaceId))
      .get();
    if (!freshRow) return null;
    try {
      return JSON.parse(freshRow.configJson) as SandboxInstanceDescriptor;
    } catch {
      return {
        runnerId: freshRow.runnerId,
        spaceId: freshRow.spaceId,
        executionMode: freshRow.executionMode as ExecutionMode,
        executionOwnerId: freshRow.executionOwnerId,
        actorUserId: freshRow.actorUserId,
        state: freshRow.state as RuntimeState,
        targetDeviceId: freshRow.targetDeviceId ?? null,
        lastActiveAtMs: freshRow.lastActiveAtMs,
      };
    }
  }

  private convergeStaleRuntimeRow(
    spaceId: string,
    opts?: { allowCloudSandboxConvergence?: boolean },
  ): {
    transitioned: boolean;
    descriptor: SandboxInstanceDescriptor | null;
  } {
    const freshRow = this.db
      .select()
      .from(spaceRuntimes)
      .where(eq(spaceRuntimes.spaceId, spaceId))
      .get();
    if (!freshRow) return { transitioned: false, descriptor: null };
    if (freshRow.executionMode === 'cloud_sandbox' && opts?.allowCloudSandboxConvergence !== true) {
      throw new AppError({
        code: 'RUNTIME_UNAVAILABLE',
        status: 503,
        retryable: true,
        message: 'Cloud sandbox convergence requires Docker stop confirmation and billing tail completion',
      });
    }
    const canConvergeCloudError =
      freshRow.executionMode === 'cloud_sandbox' &&
      opts?.allowCloudSandboxConvergence === true &&
      freshRow.state === 'error';
    if (freshRow.state !== 'running' && freshRow.state !== 'starting' && !canConvergeCloudError) {
      return {
        transitioned: false,
        descriptor: this.readPersistedRuntimeDescriptor(spaceId),
      };
    }
    const inactiveState: RuntimeState =
      freshRow.executionMode === 'cloud_sandbox' ? 'sleeping' : 'stopped';
    const now = Date.now();
    let parsed: SandboxInstanceDescriptor;
    try {
      parsed = JSON.parse(freshRow.configJson) as SandboxInstanceDescriptor;
    } catch {
      parsed = {
        runnerId: freshRow.runnerId,
        spaceId: freshRow.spaceId,
        executionMode: freshRow.executionMode as ExecutionMode,
        executionOwnerId: freshRow.executionOwnerId,
        actorUserId: freshRow.actorUserId,
        state: inactiveState,
        targetDeviceId: freshRow.targetDeviceId ?? null,
        lastActiveAtMs: now,
      };
    }
    if (parsed.billingTailUnverified === true) {
      return { transitioned: false, descriptor: parsed };
    }
    parsed = {
      ...parsed,
      state: inactiveState,
      port: undefined,
      pid: undefined,
      upstreamBaseUrl: undefined,
      billingRunId: undefined,
      runningStartedAtMs: undefined,
      lastBilledAtMs: undefined,
      sliceSeq: undefined,
      entitlementPeriodStartMs: undefined,
      lastActiveAtMs: now,
    };
    this.db
      .update(spaceRuntimes)
      .set({
        state: inactiveState,
        configJson: JSON.stringify(parsed),
        lastActiveAtMs: now,
        updatedAtMs: now,
      })
      .where(eq(spaceRuntimes.spaceId, spaceId))
      .run();
    return { transitioned: true, descriptor: parsed };
  }

  private markPersistedBillingTailUnverified(spaceId: string): void {
    const freshRow = this.db
      .select()
      .from(spaceRuntimes)
      .where(eq(spaceRuntimes.spaceId, spaceId))
      .get();
    if (!freshRow) return;
    const now = Date.now();
    let parsed: SandboxInstanceDescriptor;
    try {
      parsed = JSON.parse(freshRow.configJson) as SandboxInstanceDescriptor;
    } catch {
      parsed = {
        runnerId: freshRow.runnerId,
        spaceId: freshRow.spaceId,
        executionMode: freshRow.executionMode as ExecutionMode,
        executionOwnerId: freshRow.executionOwnerId,
        actorUserId: freshRow.actorUserId,
        state: freshRow.state as RuntimeState,
        targetDeviceId: freshRow.targetDeviceId ?? null,
        lastActiveAtMs: freshRow.lastActiveAtMs,
      };
    }
    parsed = {
      ...parsed,
      billingTailUnverified: true,
    };
    this.db
      .update(spaceRuntimes)
      .set({
        configJson: JSON.stringify(parsed),
        updatedAtMs: now,
      })
      .where(eq(spaceRuntimes.spaceId, spaceId))
      .run();
  }

  async adminEvictRuntime(
    spaceId: string,
    reason = 'Stopped by administrator',
  ): Promise<AdminRuntimeEvictResult> {
    if (this.reconcilePromise) {
      await this.reconcilePromise;
    }
    const row = this.db
      .select()
      .from(spaceRuntimes)
      .where(eq(spaceRuntimes.spaceId, spaceId))
      .get();
    const liveDocker = this.dockerDriver?.getLiveDescriptor(spaceId);
    const liveSelfHosted = this.selfHostedDriver?.getLiveDescriptor(spaceId);
    let isOrphanCloudContainer = false;
    let orphanContainerOwnerId: string | undefined;
    let orphanPreviousState: RuntimeState | null = null;
    let orphanTargets: Array<{ containerName: string; containerId?: string }> = [];
    if (!row && !liveDocker && !liveSelfHosted && this.dockerDriver) {
      const managed = await this.dockerDriver.listManagedContainers().catch(() => null);
      const orphans = managed?.filter((c) => c.spaceId === spaceId) ?? [];
      if (orphans.length > 0) {
        isOrphanCloudContainer = true;
        orphanContainerOwnerId = orphans.find((c) => c.executionOwnerId)?.executionOwnerId;
        orphanPreviousState = orphans.some((c) => c.running) ? 'running' : 'sleeping';
        orphanTargets = orphans.map((c) => ({
          containerName: c.containerName,
          ...(c.containerId ? { containerId: c.containerId } : {}),
        }));
      } else {
        throw new AppError({
          code: 'RUNTIME_UNAVAILABLE',
          status: 404,
          message: `Runtime not found for space ${spaceId}`,
        });
      }
    } else if (!row && !liveDocker && !liveSelfHosted) {
      throw new AppError({
        code: 'RUNTIME_UNAVAILABLE',
        status: 404,
        message: `Runtime not found for space ${spaceId}`,
      });
    }

    const previousState =
      liveDocker?.state ??
      liveSelfHosted?.state ??
      (row?.state as RuntimeState | undefined) ??
      orphanPreviousState;
    const mode: ExecutionMode =
      liveDocker || isOrphanCloudContainer
        ? 'cloud_sandbox'
        : liveSelfHosted
          ? 'self_hosted_process'
          : ((row?.executionMode as ExecutionMode) ?? this.config.defaultExecutionMode);
    const ownerId =
      liveDocker?.executionOwnerId ??
      liveSelfHosted?.executionOwnerId ??
      row?.executionOwnerId ??
      orphanContainerOwnerId ??
      '';

    let descriptor: SandboxInstanceDescriptor | null = null;
    let stopped = true;
    let evictedStreams = false;
    if (mode === 'cloud_sandbox' && this.dockerDriver) {
      assertSafeSpaceId(spaceId);
      const outcome = await this.dockerDriver.evictByAdmin(
        spaceId,
        reason,
        ownerId || undefined,
        {
          readPersistedRow: () => this.readPersistedRuntimeDescriptor(spaceId),
          convergeStaleRow: () =>
            this.convergeStaleRuntimeRow(spaceId, { allowCloudSandboxConvergence: true }),
          markBillingTailUnverified: () => this.markPersistedBillingTailUnverified(spaceId),
          orphanContainerTargets: orphanTargets,
        },
      );
      descriptor = outcome.descriptor ?? this.dockerDriver.getLiveDescriptor(spaceId) ?? null;
      stopped = outcome.stopped;
      evictedStreams = outcome.evictedStreams;
    } else if (mode === 'self_hosted_process' && this.selfHostedDriver) {
      let convergedTransitioned = false;
      try {
        const stoppedDesc = await this.selfHostedDriver.stop(spaceId);
        this.persistDescriptor(stoppedDesc);
        descriptor = stoppedDesc;
      } catch (err) {
        if (!(err instanceof AppError && err.status === 404)) {
          throw err;
        }
        const converged = this.convergeStaleRuntimeRow(spaceId);
        descriptor = converged.descriptor;
        convergedTransitioned = converged.transitioned;
      }
      stopped = descriptor ? descriptor.state === 'stopped' || descriptor.state === 'sleeping' : true;
      evictedStreams = previousState === 'running' || previousState === 'starting' || convergedTransitioned;
      if (evictedStreams) {
        this.emitEviction({
          spaceId,
          executionOwnerId: ownerId,
          reason,
          errorCode: 'RUNTIME_UNAVAILABLE',
        });
      }
    } else {
      const driver = this.drivers[mode];
      let convergedTransitioned = false;
      try {
        const stoppedDesc = await driver.stop(spaceId);
        this.persistDescriptor(stoppedDesc);
        descriptor = stoppedDesc;
      } catch (err) {
        if (!(err instanceof AppError && err.status === 404)) {
          throw err;
        }
        const converged = this.convergeStaleRuntimeRow(spaceId);
        descriptor = converged.descriptor;
        convergedTransitioned = converged.transitioned;
      }
      stopped = descriptor ? descriptor.state === 'stopped' || descriptor.state === 'sleeping' : true;
      evictedStreams = previousState === 'running' || previousState === 'starting' || convergedTransitioned;
      if (evictedStreams) {
        this.emitEviction({
          spaceId,
          executionOwnerId: ownerId,
          reason,
          errorCode: 'RUNTIME_UNAVAILABLE',
        });
      }
    }

    if (!stopped) {
      throw new AppError({
        code: 'RUNTIME_UNAVAILABLE',
        status: 503,
        retryable: true,
        message: `Runtime for space ${spaceId} could not be confirmed stopped`,
      });
    }

    return {
      spaceId,
      stopped,
      previousState,
      descriptor,
      evictedStreams,
    };
  }

  async replayPendingSettlements(excludeOwners?: ReadonlySet<string>): Promise<number> {
    if (!this.subscriptionService) {
      return 0;
    }
    if (this.pendingReplayPromise) {
      const inFlightResult = await this.pendingReplayPromise;
      if (!excludeOwners || excludeOwners.size === 0) {
        return inFlightResult;
      }
      // If another caller already started replay before handledOwners was computed, don't start an overlapping run;
      // the in-flight run already drains through drainOwnerSettlementsUnlocked when dockerDriver exists.
      return inFlightResult;
    }
    const promise = this.doReplayPendingSettlements(excludeOwners).finally(() => {
      if (this.pendingReplayPromise === promise) {
        this.pendingReplayPromise = null;
      }
    });
    this.pendingReplayPromise = promise;
    return promise;
  }

  /**
   * Drain DB pending_sandbox_settlements strictly FIFO for one owner.
   * Caller MUST already hold SubscriptionService.runWithOwnerLock(ownerUserId).
   */
  async replayPendingSettlementsForOwnerUnlocked(ownerUserId: string): Promise<{
    allSettled: boolean;
    settled: SettledPendingSliceSummary[];
  }> {
    const subService = this.subscriptionService;
    if (!subService) {
      return { allSettled: true, settled: [] };
    }
    const settled: SettledPendingSliceSummary[] = [];
    let allSettled = true;
    try {
      const pending = subService.listPendingSettlementsForOwner(ownerUserId);
      for (const item of pending) {
        try {
          const res = subService.settleSandboxUsage({
            ownerUserId: item.executionOwnerId,
            actorUserId: item.actorUserId,
            spaceId: item.spaceId,
            runnerId: item.runnerId,
            machineSize: item.machineSize,
            durationSeconds: item.durationSeconds,
            startedAtMs: item.startedAtMs,
            endedAtMs: item.endedAtMs,
            reason: item.reason,
            idempotencyKey: item.idempotencyKey,
            entitlementPeriodStartMs: item.entitlementPeriodStartMs,
            billingRunId: item.billingRunId,
            sliceSeq: item.sliceSeq,
          });
          settled.push({
            idempotencyKey: item.idempotencyKey,
            spaceId: item.spaceId,
            billingRunId: item.billingRunId,
            sliceSeq: item.sliceSeq,
            committedEndedAtMs: res.committedEndedAtMs,
          });
        } catch (err) {
          allSettled = false;
          subService.recordPendingSettlementFailure(
            item.idempotencyKey,
            err instanceof Error ? err.message : String(err),
          );
          break;
        }
      }
    } catch {
      allSettled = false;
    }
    return { allSettled, settled };
  }

  private async doReplayPendingSettlements(excludeOwners?: ReadonlySet<string>): Promise<number> {
    const subService = this.subscriptionService;
    if (!subService) {
      return 0;
    }
    let settledCount = 0;
    try {
      const pending = subService.listPendingSettlements();
      const ownerSet = new Set<string>(pending.map((item) => item.executionOwnerId));
      if (this.dockerDriver) {
        for (const memOwner of this.dockerDriver.listInMemoryPendingOwners()) {
          ownerSet.add(memOwner);
        }
      }
      const ownerIds = Array.from(ownerSet)
        .filter((ownerId) => !excludeOwners?.has(ownerId))
        .sort();
      for (const ownerId of ownerIds) {
        await subService.runWithOwnerLock(ownerId, async () => {
          if (this.dockerDriver) {
            const res = await this.dockerDriver.drainOwnerSettlementsUnlocked(ownerId);
            settledCount += res.settledMap.size;
            return;
          }
          const res = await this.replayPendingSettlementsForOwnerUnlocked(ownerId);
          settledCount += res.settled.length;
        });
      }
    } catch {
      // Ignore if legacy SQLite DB is unavailable (e.g. PG pool-only readiness runtime)
    }
    return settledCount;
  }

  reconcilePersistedCloudRuntimes(): Promise<void> {
    if (this.reconcilePromise) {
      return this.reconcilePromise;
    }
    const promise = this.doReconcilePersistedCloudRuntimes().finally(() => {
      if (this.reconcilePromise === promise) {
        this.reconcilePromise = null;
      }
    });
    this.reconcilePromise = promise;
    return promise;
  }

  private async doReconcilePersistedCloudRuntimes(): Promise<void> {
    await this.replayPendingSettlements();

    if (!this.dockerDriver) {
      return;
    }

    const candidates = new Map<
      string,
      { persisted: SandboxInstanceDescriptor; hasDbRow: boolean }
    >();

    try {
      const rows = this.db
        .select()
        .from(spaceRuntimes)
        .where(
          and(
            eq(spaceRuntimes.executionMode, 'cloud_sandbox'),
            inArray(spaceRuntimes.state, ['running', 'starting']),
          ),
        )
        .all();
      for (const row of rows) {
        try {
          const parsed = JSON.parse(row.configJson) as SandboxInstanceDescriptor;
          candidates.set(row.spaceId, { persisted: parsed, hasDbRow: true });
        } catch {
          const now = Date.now();
          this.db
            .update(spaceRuntimes)
            .set({ state: 'sleeping', updatedAtMs: now })
            .where(eq(spaceRuntimes.spaceId, row.spaceId))
            .run();
        }
      }
    } catch {
      return;
    }

    // Also scan live managed containers to discover orphans missing or marked sleeping/stopped in DB
    const discoveredContainers = await this.dockerDriver.listManagedContainers().catch(() => null);
    if (discoveredContainers) {
      for (const container of discoveredContainers) {
        if (!container.running || !container.spaceId || candidates.has(container.spaceId)) {
          continue;
        }
        const existingRow = this.db
          .select()
          .from(spaceRuntimes)
          .where(eq(spaceRuntimes.spaceId, container.spaceId))
          .get();
        if (existingRow) {
          try {
            const parsed = JSON.parse(existingRow.configJson) as SandboxInstanceDescriptor;
            candidates.set(container.spaceId, { persisted: parsed, hasDbRow: true });
            continue;
          } catch {
            // Fall through to build descriptor from DB/container metadata
          }
        }
        const spaceRow = this.db
          .select()
          .from(spaces)
          .where(eq(spaces.id, container.spaceId))
          .get();
        const ownerId =
          existingRow?.executionOwnerId ??
          container.executionOwnerId ??
          spaceRow?.ownerUserId;
        if (!ownerId) {
          continue;
        }
        const actorId = existingRow?.actorUserId ?? container.actorUserId ?? ownerId;
        const now = Date.now();
        candidates.set(container.spaceId, {
          hasDbRow: Boolean(existingRow),
          persisted: {
            runnerId: existingRow?.runnerId || container.runnerId || newId('sbx'),
            spaceId: container.spaceId,
            executionMode: 'cloud_sandbox',
            executionOwnerId: ownerId,
            actorUserId: actorId,
            state: 'running',
            ...(container.machineSize ? { machineSize: container.machineSize } : {}),
            targetDeviceId: existingRow?.targetDeviceId ?? null,
            port: container.hostPort,
            containerName: container.containerName,
            containerId: container.containerId,
            volumeId: container.volumeName,
            lastActiveAtMs: now,
          },
        });
      }
    }

    if (candidates.size === 0) {
      return;
    }

    for (const [spaceId, { persisted, hasDbRow }] of candidates.entries()) {
      const reconciled = await this.dockerDriver
        .reconcilePersistedContainer(persisted, (adopted) => {
          this.assertExecutionModeAllowed('cloud_sandbox');
          this.assertCloudEntitlementForSpace(
            adopted.spaceId,
            adopted.executionOwnerId,
            adopted.machineSize,
          );
        })
        .catch(() => 'unknown' as const);

      if (reconciled === 'sleeping' && hasDbRow) {
        const now = Date.now();
        persisted.state = 'sleeping';
        delete persisted.upstreamBaseUrl;
        delete persisted.billingRunId;
        delete persisted.runningStartedAtMs;
        delete persisted.lastBilledAtMs;
        delete persisted.sliceSeq;
        delete persisted.entitlementPeriodStartMs;
        persisted.lastActiveAtMs = now;
        this.db
          .update(spaceRuntimes)
          .set({
            state: 'sleeping',
            configJson: JSON.stringify(persisted),
            lastActiveAtMs: now,
            updatedAtMs: now,
          })
          .where(eq(spaceRuntimes.spaceId, spaceId))
          .run();
      }
    }
  }

  assertExecutionModeAllowed(mode: ExecutionMode): void {
    if (mode === 'cloud_sandbox' && !this.config.cloudSandboxEnabled) {
      throw new AppError({
        code: 'CLOUD_SANDBOX_DISABLED',
        status: 503,
        message:
          'Hosted cloud sandboxes are currently paused on this server. Self-host Wisle-Cloud to run cloud sandboxes.',
        details: { executionMode: mode },
      });
    }
    if (
      mode === 'self_hosted_process' &&
      (this.config.serverMode === 'official' || this.config.subscriptionEnforce)
    ) {
      throw new AppError({
        code: 'AUTH_FORBIDDEN',
        status: 403,
        message:
          'self_hosted_process execution mode is disabled in official or subscription-enforced mode',
        details: { executionMode: mode },
      });
    }
  }

  private resolveCloudRuntimeSpec(
    space: { sandboxMachineSize: string | null } | undefined,
    executionOwnerId: string,
    fallbackMachineSize?: SandboxMachineSize,
  ): {
    gateMachineSize: SandboxMachineSize;
    driverMachineSize: SandboxMachineSize | undefined;
    diskLimitGb: number | undefined;
  } {
    const explicitSize = isValidMachineSize(space?.sandboxMachineSize)
      ? space.sandboxMachineSize
      : null;
    if (this.config.subscriptionEnforce) {
      const ownerSub = this.subscriptionService?.getSubscriptionForOwner(executionOwnerId);
      const allowedExplicit =
        explicitSize &&
        (!ownerSub ||
          this.config.paidBillingEnabled ||
          ownerSub.allowedMachineSizes.length === 0 ||
          ownerSub.allowedMachineSizes.includes(explicitSize))
          ? explicitSize
          : null;
      const gateMachineSize: SandboxMachineSize =
        allowedExplicit ?? fallbackMachineSize ?? ownerSub?.defaultMachineSize ?? 's_1c2g';
      return {
        gateMachineSize,
        driverMachineSize: gateMachineSize,
        diskLimitGb: ownerSub?.sandboxDiskGb,
      };
    }
    return {
      gateMachineSize: explicitSize ?? fallbackMachineSize ?? 's_1c2g',
      driverMachineSize: explicitSize ?? undefined,
      diskLimitGb: undefined,
    };
  }

  private assertCloudEntitlementForSpace(
    spaceId: string,
    executionOwnerId: string,
    fallbackMachineSize?: SandboxMachineSize,
  ): void {
    if (!this.config.subscriptionEnforce || !this.subscriptionService) {
      return;
    }
    const space = this.db.select().from(spaces).where(eq(spaces.id, spaceId)).get();
    const liveDocker = this.dockerDriver?.getLiveDescriptor(spaceId);
    const activeMachineSize =
      liveDocker?.state === 'running' && liveDocker.machineSize
        ? liveDocker.machineSize
        : undefined;
    const { gateMachineSize } = this.resolveCloudRuntimeSpec(
      space,
      executionOwnerId,
      fallbackMachineSize,
    );
    this.assertCloudLaunchGate(executionOwnerId, spaceId, activeMachineSize ?? gateMachineSize);
  }

  countActiveCloudSandboxesForOwner(ownerUserId: string, excludeSpaceId?: string): number {
    const activeSpaceIds = new Set<string>();

    if (this.dockerDriver) {
      for (const d of this.dockerDriver.listLiveDescriptors()) {
        if (
          d.executionOwnerId === ownerUserId &&
          (d.state === 'running' || d.state === 'starting') &&
          d.spaceId !== excludeSpaceId
        ) {
          activeSpaceIds.add(d.spaceId);
        }
      }
    } else {
      try {
        const rows = this.db
          .select()
          .from(spaceRuntimes)
          .where(
            and(
              eq(spaceRuntimes.executionOwnerId, ownerUserId),
              eq(spaceRuntimes.executionMode, 'cloud_sandbox'),
            ),
          )
          .all();
        for (const row of rows) {
          if (row.spaceId === excludeSpaceId) continue;
          if (row.state === 'running' || row.state === 'starting') {
            activeSpaceIds.add(row.spaceId);
          }
        }
      } catch {
        // Ignore if legacy SQLite DB is unavailable (e.g. PG pool-only readiness runtime)
      }
    }

    for (const [spId, entry] of this.inFlightCloudStartsBySpace.entries()) {
      if (entry.ownerId === ownerUserId && spId !== excludeSpaceId) {
        activeSpaceIds.add(spId);
      }
    }

    return activeSpaceIds.size;
  }

  private trackInFlightCloudStart(spaceId: string, ownerId: string): () => void {
    const existing = this.inFlightCloudStartsBySpace.get(spaceId);
    if (existing) {
      existing.count += 1;
    } else {
      this.inFlightCloudStartsBySpace.set(spaceId, { ownerId, count: 1 });
    }
    let released = false;
    return () => {
      if (released) return;
      released = true;
      const cur = this.inFlightCloudStartsBySpace.get(spaceId);
      if (!cur) return;
      cur.count -= 1;
      if (cur.count <= 0) {
        this.inFlightCloudStartsBySpace.delete(spaceId);
      }
    };
  }

  private assertCloudLaunchGate(
    ownerUserId: string,
    spaceId: string,
    machineSize: SandboxMachineSize,
  ): void {
    const activeSandboxesExcludingSpace = this.countActiveCloudSandboxesForOwner(
      ownerUserId,
      spaceId,
    );
    this.subscriptionService?.assertSandboxLaunchAllowed({
      ownerUserId,
      spaceId,
      machineSize,
      activeSandboxesExcludingSpace,
    });
  }

  getSelfHostedDriver(): SelfHostedProcessSandboxDriver | undefined {
    return this.selfHostedDriver;
  }

  getDockerDriver(): DockerSandboxDriver | undefined {
    return this.dockerDriver;
  }

  getRunningSandboxCounts(): {
    total: number;
    selfHostedProcess: number;
    cloudSandbox: number;
  } {
    let selfHostedProcess = 0;
    let cloudSandbox = 0;

    if (this.selfHostedDriver) {
      for (const d of this.selfHostedDriver.listLiveDescriptors()) {
        if (d.state === 'running') selfHostedProcess += 1;
      }
    }
    if (this.dockerDriver) {
      for (const d of this.dockerDriver.listLiveDescriptors()) {
        if (d.state === 'running') cloudSandbox += 1;
      }
    }

    if (!this.selfHostedDriver || !this.dockerDriver) {
      try {
        const rows = this.db
          .select()
          .from(spaceRuntimes)
          .where(eq(spaceRuntimes.state, 'running'))
          .all();
        for (const row of rows) {
          if (row.executionMode === 'self_hosted_process' && !this.selfHostedDriver) {
            selfHostedProcess += 1;
          } else if (row.executionMode === 'cloud_sandbox' && !this.dockerDriver) {
            cloudSandbox += 1;
          }
        }
      } catch {
        // Ignore if legacy SQLite DB is unavailable (e.g. PG pool-only readiness runtime)
      }
    }

    return {
      total: selfHostedProcess + cloudSandbox,
      selfHostedProcess,
      cloudSandbox,
    };
  }

  async startRuntime(
    actorUserId: string,
    spaceId: string,
    input: { mode?: ExecutionMode; targetDeviceId?: string | null } = {},
  ): Promise<SandboxInstanceDescriptor> {
    if (this.reconcilePromise) {
      await this.reconcilePromise;
    }
    const execCtx = this.identity.resolveExecutionContext(actorUserId, spaceId, {
      requireWrite: true,
    });
    const mode: ExecutionMode = input.mode ?? this.config.defaultExecutionMode;
    this.assertExecutionModeAllowed(mode);
    const { gateMachineSize, driverMachineSize, diskLimitGb } = this.resolveCloudRuntimeSpec(
      execCtx.space,
      execCtx.executionOwnerId,
    );

    const targetDriver = this.drivers[mode];
    const usesManagedDockerDriver =
      mode === 'cloud_sandbox' && Boolean(this.dockerDriver) && targetDriver === this.dockerDriver;

    if (mode === 'cloud_sandbox' && !usesManagedDockerDriver) {
      this.assertCloudLaunchGate(execCtx.executionOwnerId, spaceId, gateMachineSize);
    }

    const releaseInFlight =
      mode === 'cloud_sandbox' && !usesManagedDockerDriver
        ? this.trackInFlightCloudStart(spaceId, execCtx.executionOwnerId)
        : () => {};

    try {
      const prevRow = this.db
        .select()
        .from(spaceRuntimes)
        .where(eq(spaceRuntimes.spaceId, spaceId))
        .get();
      if (prevRow && prevRow.executionMode !== mode) {
        const prevMode = prevRow.executionMode as ExecutionMode;
        if (prevRow.state === 'running' || prevRow.state === 'starting') {
          try {
            await this.drivers[prevMode].stop(spaceId);
          } catch {
            // Ignore if previous driver has no live entry
          }
        }
      }

      const descriptor = await this.drivers[mode].start({
        spaceId,
        executionOwnerId: execCtx.executionOwnerId,
        actorUserId: execCtx.actorUserId,
        targetDeviceId: input.targetDeviceId ?? null,
        machineSize: driverMachineSize,
        diskLimitGb,
      });
      this.persistDescriptor(descriptor);
      return descriptor;
    } finally {
      releaseInFlight();
    }
  }

  async stopRuntime(actorUserId: string, spaceId: string): Promise<SandboxInstanceDescriptor> {
    if (this.reconcilePromise) {
      await this.reconcilePromise;
    }
    this.identity.resolveExecutionContext(actorUserId, spaceId, { requireWrite: true });
    const row = this.db
      .select()
      .from(spaceRuntimes)
      .where(eq(spaceRuntimes.spaceId, spaceId))
      .get();
    if (!row) {
      throw new AppError({
        code: 'RUNTIME_UNAVAILABLE',
        status: 404,
        message: `Runtime not initialized for space ${spaceId}`,
      });
    }
    const mode = row.executionMode as ExecutionMode;
    return this.prompts.stop(spaceId, async () => {
      // Only a live driver can identify the current upstream. Never send
      // internal credentials to an address recovered from persistent state.
      const live = mode === 'self_hosted_process'
        ? this.selfHostedDriver?.getLiveDescriptor(spaceId) : this.dockerDriver?.getLiveDescriptor(spaceId);
      if (live?.state === 'running' && live.upstreamBaseUrl) {
        await prepareRuntimeStop(live.upstreamBaseUrl, spaceId, deriveSandboxInternalToken(this.config, spaceId));
      }
    }, async () => {
      const stopped = await this.drivers[mode].stop(spaceId);
      this.persistDescriptor(stopped);
      return stopped;
    });
  }

  resolveWakeExecutionMode(actorUserId: string, spaceId: string): ExecutionMode {
    this.identity.resolveExecutionContext(actorUserId, spaceId, {
      requireWrite: true,
    });
    const row = this.db
      .select()
      .from(spaceRuntimes)
      .where(eq(spaceRuntimes.spaceId, spaceId))
      .get();
    return (row?.executionMode as ExecutionMode | undefined) ?? this.config.defaultExecutionMode;
  }

  private managedDriver(mode: ExecutionMode) {
    return mode === 'self_hosted_process' ? this.selfHostedDriver : this.dockerDriver;
  }

  async wakeRuntime(actorUserId: string, spaceId: string): Promise<SandboxInstanceDescriptor> {
    if (this.reconcilePromise) {
      await this.reconcilePromise;
    }
    const execCtx = this.identity.resolveExecutionContext(actorUserId, spaceId, {
      requireWrite: true,
    });
    const row = this.db
      .select()
      .from(spaceRuntimes)
      .where(eq(spaceRuntimes.spaceId, spaceId))
      .get();
    if (!row) {
      return this.startRuntime(actorUserId, spaceId);
    }
    const mode = row.executionMode as ExecutionMode;
    this.assertExecutionModeAllowed(mode);
    const managed = this.managedDriver(mode);
    if (managed && !managed.getLiveDescriptor(spaceId)) {
      // A persisted workspace can outlive the service process and its
      // driver. Recreate it through the same launch and permission checks.
      return this.startRuntime(actorUserId, spaceId, { mode, targetDeviceId: row.targetDeviceId });
    }
    const { gateMachineSize, driverMachineSize, diskLimitGb } = this.resolveCloudRuntimeSpec(
      execCtx.space,
      execCtx.executionOwnerId,
    );

    const driver = this.drivers[mode];
    const usesManagedDockerDriver =
      mode === 'cloud_sandbox' && Boolean(this.dockerDriver) && driver === this.dockerDriver;

    if (mode === 'cloud_sandbox' && !usesManagedDockerDriver) {
      this.assertCloudLaunchGate(execCtx.executionOwnerId, spaceId, gateMachineSize);
    }

    const releaseInFlight =
      mode === 'cloud_sandbox' && !usesManagedDockerDriver
        ? this.trackInFlightCloudStart(spaceId, execCtx.executionOwnerId)
        : () => {};

    try {
      const woken = await driver.wake(spaceId, execCtx.actorUserId, {
        machineSize: driverMachineSize,
        diskLimitGb,
      });
      this.persistDescriptor(woken);
      return woken;
    } finally {
      releaseInFlight();
    }
  }

  async withStoppedVolume<T>(
    actorUserId: string, request: VolumeRequest, use: (endpoint: VolumeEndpoint) => Promise<T>,
  ): Promise<T> {
    if (this.reconcilePromise) await this.reconcilePromise;
    const { spaceId } = request;
    const { executionOwnerId } = this.identity.resolveExecutionContext(actorUserId, spaceId, { requireWrite: request.action !== 'preview' });
    const driver = this.drivers.cloud_sandbox;
    const descriptor = this.getRuntimeStatus(actorUserId, spaceId);
    if (!driver.withStoppedVolume || descriptor.executionMode !== 'cloud_sandbox' ||
        descriptor.executionOwnerId !== executionOwnerId || !['sleeping', 'stopped'].includes(descriptor.state) ||
        descriptor.volumeId !== getSandboxVolumeName(spaceId)) throw volumeUnavailable();
    return driver.withStoppedVolume(request, use);
  }

  getRuntimeStatus(actorUserId: string, spaceId: string): SandboxInstanceDescriptor {
    const execCtx = this.identity.resolveExecutionContext(actorUserId, spaceId);
    const liveSelfHosted = this.selfHostedDriver?.getLiveDescriptor(spaceId);
    const liveDocker = this.dockerDriver?.getLiveDescriptor(spaceId);
    const row = this.db
      .select()
      .from(spaceRuntimes)
      .where(eq(spaceRuntimes.spaceId, spaceId))
      .get();
    if (liveSelfHosted && (!row || row.executionMode === 'self_hosted_process')) {
      return liveSelfHosted;
    }
    if (liveDocker && (!row || row.executionMode === 'cloud_sandbox')) {
      return liveDocker;
    }
    if (!row) {
      const { gateMachineSize } = this.resolveCloudRuntimeSpec(
        execCtx.space,
        execCtx.executionOwnerId,
      );
      return {
        runnerId: '',
        spaceId,
        executionMode: this.config.defaultExecutionMode,
        executionOwnerId: execCtx.executionOwnerId,
        actorUserId: execCtx.actorUserId,
        state: 'stopped',
        machineSize: gateMachineSize,
        targetDeviceId: null,
        lastActiveAtMs: 0,
      };
    }
    const saved = JSON.parse(row.configJson) as SandboxInstanceDescriptor;
    if (row.executionMode === 'self_hosted_process' && this.selfHostedDriver && !liveSelfHosted) {
      return detachedProcess(saved, saved.state === 'stopped' ? 'stopped' : 'sleeping');
    }
    return saved;
  }

  verifyRunningCloudUpstreamAccess(
    actorUserId: string,
    spaceId: string,
  ): SandboxInstanceDescriptor {
    const execCtx = this.identity.resolveExecutionContext(actorUserId, spaceId);
    const descriptor = this.getRuntimeStatus(actorUserId, spaceId);
    this.assertExecutionModeAllowed(descriptor.executionMode);
    if (descriptor.state !== 'running' || !descriptor.upstreamBaseUrl) {
      throw new AppError({
        code: 'RUNTIME_UNAVAILABLE',
        status: 503,
        message: `Space ${spaceId} runtime upstream is unavailable (state=${descriptor.state})`,
        retryable: true,
      });
    }
    if (descriptor.executionMode === 'cloud_sandbox') {
      this.assertCloudEntitlementForSpace(
        spaceId,
        execCtx.executionOwnerId,
        descriptor.machineSize,
      );
    }
    return descriptor;
  }

  async ensureUpstreamForSpace(
    actorUserId: string,
    spaceId: string,
    opts: { requireWrite?: boolean; allowWake?: boolean } = {},
  ): Promise<SandboxInstanceDescriptor> {
    if (this.reconcilePromise) {
      await this.reconcilePromise;
    }
    const execCtx = this.identity.resolveExecutionContext(actorUserId, spaceId, opts);
    if (opts.allowWake === false) return this.verifyRunningCloudUpstreamAccess(actorUserId, spaceId);
    const row = this.db
      .select()
      .from(spaceRuntimes)
      .where(eq(spaceRuntimes.spaceId, spaceId))
      .get();
    if (!row) {
      if (execCtx.role === 'viewer') {
        throw new AppError({
          code: 'RBAC_SPACE_ACCESS_DENIED',
          status: 403,
          message: 'Viewer role cannot start a Space runtime',
        });
      }
      return this.startRuntime(actorUserId, spaceId);
    }

    const mode = row.executionMode as ExecutionMode;
    this.assertExecutionModeAllowed(mode);
    const liveDocker =
      mode === 'cloud_sandbox' ? this.dockerDriver?.getLiveDescriptor(spaceId) : undefined;
    const activeMachineSize =
      liveDocker?.state === 'running' && liveDocker.machineSize
        ? liveDocker.machineSize
        : undefined;
    const { gateMachineSize } = this.resolveCloudRuntimeSpec(
      execCtx.space,
      execCtx.executionOwnerId,
    );
    if (mode === 'cloud_sandbox') {
      this.assertCloudLaunchGate(
        execCtx.executionOwnerId,
        spaceId,
        activeMachineSize ?? gateMachineSize,
      );
    }

    const managedDriver = this.managedDriver(mode);
    if (managedDriver) {
      const current = managedDriver.getLiveDescriptor(spaceId);
      if (!current) {
        if (execCtx.role === 'viewer') {
          throw new AppError({
            code: 'RBAC_SPACE_ACCESS_DENIED',
            status: 403,
            message: 'Viewer role cannot start a Space runtime',
          });
        }
        return this.wakeRuntime(actorUserId, spaceId);
      }
      if (current.state === 'sleeping') {
        if (execCtx.role === 'viewer') {
          throw new AppError({
            code: 'RBAC_SPACE_ACCESS_DENIED',
            status: 403,
            message: 'Viewer role cannot wake a sleeping Space runtime',
          });
        }
        return this.wakeRuntime(actorUserId, spaceId);
      }
      const live = await managedDriver.ensureRunning(spaceId, actorUserId);
      this.persistDescriptor(live);
      return live;
    }
    const descriptor = JSON.parse(row.configJson) as SandboxInstanceDescriptor;
    if (descriptor.state === 'sleeping') {
      if (execCtx.role === 'viewer') {
        throw new AppError({
          code: 'RBAC_SPACE_ACCESS_DENIED',
          status: 403,
          message: 'Viewer role cannot wake a sleeping Space runtime',
        });
      }
      return this.wakeRuntime(actorUserId, spaceId);
    }
    if (descriptor.state !== 'running' || !descriptor.upstreamBaseUrl) {
      throw new AppError({
        code: 'RUNTIME_UNAVAILABLE',
        status: 503,
        message: `Space ${spaceId} runtime upstream is unavailable (state=${descriptor.state})`,
        retryable: true,
      });
    }
    return descriptor;
  }

  acquireUpstreamStream(spaceId: string): () => void {
    const releaseSelfHosted = this.selfHostedDriver?.acquireStream(spaceId);
    if (this.selfHostedDriver?.getLiveDescriptor(spaceId)) {
      return releaseSelfHosted ?? (() => {});
    }
    return this.dockerDriver?.acquireStream(spaceId) ?? (() => {});
  }

  touchRuntime(spaceId: string): void {
    if (this.selfHostedDriver?.getLiveDescriptor(spaceId)) {
      this.selfHostedDriver.touch(spaceId);
      return;
    }
    this.dockerDriver?.touch(spaceId);
  }

  async closeAll(): Promise<void> {
    await Promise.allSettled([this.reconcilePromise, this.pendingReplayPromise]);
    const results = await Promise.allSettled([
      this.drivers.self_hosted_process.closeAll?.(),
      this.drivers.cloud_sandbox.closeAll?.(),
    ]);
    const failures = results
      .filter((r): r is PromiseRejectedResult => r.status === 'rejected')
      .map((r) => r.reason);
    if (failures.length === 1) {
      throw failures[0];
    }
    if (failures.length > 1) {
      throw new AggregateError(failures, 'Multiple runtime drivers failed during closeAll');
    }
  }

  private persistDescriptor(descriptor: SandboxInstanceDescriptor): void {
    if (descriptor.state === 'stopped' || descriptor.state === 'sleeping') this.prompts.inactive(descriptor.spaceId);
    const now = Date.now();
    const existing = this.db
      .select()
      .from(spaceRuntimes)
      .where(eq(spaceRuntimes.spaceId, descriptor.spaceId))
      .get();

    const payload = {
      spaceId: descriptor.spaceId,
      executionMode: descriptor.executionMode,
      executionOwnerId: descriptor.executionOwnerId,
      actorUserId: descriptor.actorUserId,
      state: descriptor.state,
      runnerId: descriptor.runnerId,
      targetDeviceId: descriptor.targetDeviceId,
      configJson: JSON.stringify(descriptor),
      lastActiveAtMs: descriptor.lastActiveAtMs,
      updatedAtMs: now,
    };

    if (existing) {
      this.db
        .update(spaceRuntimes)
        .set(payload)
        .where(eq(spaceRuntimes.spaceId, descriptor.spaceId))
        .run();
    } else {
      const spaceExists = this.db
        .select({ id: spaces.id })
        .from(spaces)
        .where(eq(spaces.id, descriptor.spaceId))
        .get();
      if (!spaceExists) {
        return;
      }
      this.db.insert(spaceRuntimes).values(payload).run();
    }
  }
}
