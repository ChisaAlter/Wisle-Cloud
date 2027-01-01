import type { WisleCloudConfig } from '../../config.js';
import { AppError } from '../../shared/errors.js';
import type { BotPlacementView } from '../bots/placement-service.js';
import type { SandboxInstanceDescriptor, SpaceRuntimeService } from '../runtime/sandbox-driver.js';
import { stoppedHome, type VolumeEndpoint } from '../runtime/volume-reader.js';
import {
  deriveSandboxInternalToken, exportActiveSessionFromSandbox, exportBotStateFromSandbox,
  type ActiveUpstreamExportResult, type ExportedBotStateResult,
} from '../runtime/session-materializer.js';
import type { BundleService } from '../runtime/bundle-service.js';
import { assertTransfer, type FrozenExport } from './portable.js';

type Config = Pick<WisleCloudConfig, 'jwtSecret' | 'runnerWorkspaceRoot'>;
interface SnapshotReader {
  handleExportActiveSession(params: { dshHome: string; body: object }): Promise<ActiveUpstreamExportResult>;
  exportBotTransfer(params: { dshHome: string; body: object }): Promise<ExportedBotStateResult>;
  discardTransfer(params: { dshHome: string; body: object }): Promise<{ ok: boolean }>;
}

// The embedded process and the control plane read identical on-disk formats.
// Resolve the bundled reader only for stopped self-hosted processes.
export async function stoppedProcess(config: Config, spaceId: string) {
  const pluginUrl = new URL('../../../docker/wisle-sandbox-plugin/index.mjs', import.meta.url);
  const reader = await import(pluginUrl.href) as SnapshotReader;
  const dshHome = stoppedHome(config.runnerWorkspaceRoot, spaceId);
  return { reader, dshHome };
}

export async function readFrozenSource(params: {
  actorUserId: string; executionOwnerId: string; operationId: string; sessionId: string;
  config: Config; descriptor: SandboxInstanceDescriptor; bundles: BundleService;
  runtime: Pick<SpaceRuntimeService, 'withStoppedVolume'>;
  bot?: BotPlacementView | null; fetchImpl?: typeof fetch;
}): Promise<FrozenExport> {
  const { actorUserId, sessionId, descriptor, config, bundles, bot, operationId } = params;
  const { spaceId, upstreamBaseUrl } = descriptor;
  const botParams = bot && {
    botId: bot.botId, botHomeRel: 'data/bots/' + bot.folder, operationId, expectedLeaseEpoch: bot.leaseEpoch, portable: true,
  };
  const sessionParams = { sessionId, includeWorkspace: !bot, freezeOperationId: operationId };
  async function readEndpoint(endpoint: VolumeEndpoint) {
    const upstream = { ...endpoint, spaceId, actorUserId, executionOwnerId: params.executionOwnerId, fetchImpl: params.fetchImpl };
    const res = await exportActiveSessionFromSandbox({ ...upstream, ...sessionParams });
    assertTransfer(res.outcome === 'exported', 'The owner cannot export this session');
    if (!botParams) return { source: res.data, domain: undefined };
    const state = await exportBotStateFromSandbox({ ...upstream, ...botParams });
    assertTransfer(state.outcome === 'exported', 'The owner cannot export bot state');
    return { source: res.data, domain: state.data };
  }

  async function readOwner() {
    if (descriptor.state === 'running' && upstreamBaseUrl) {
      return readEndpoint({ upstreamBaseUrl, internalToken: deriveSandboxInternalToken(config, spaceId) });
    }
    if (descriptor.executionMode === 'self_hosted_process' && descriptor.state === 'stopped') {
      const { reader, dshHome } = await stoppedProcess(config, spaceId);
      const source = await reader.handleExportActiveSession({ dshHome, body: sessionParams });
      const domain = botParams ? await reader.exportBotTransfer({ dshHome, body: botParams }) : undefined;
      return { source, domain };
    }
    if (descriptor.executionMode === 'cloud_sandbox' && ['sleeping', 'stopped'].includes(descriptor.state)) {
      return params.runtime.withStoppedVolume(actorUserId, { spaceId, operationId, sessionId, botId: bot?.botId, action: 'export' }, readEndpoint);
    }
    throw new AppError({ code: 'RUNTIME_UNAVAILABLE', status: 503, retryable: true,
      message: 'The source runtime is not stable enough for a transfer' });
  }

  const { source, domain } = await readOwner();
  assertTransfer(source.ok && source.sessionId === sessionId && source.frozen &&
    source.freezeOperationId === operationId, 'Source did not confirm the requested freeze');
  const result = bundles.exportFrozenSource(actorUserId, spaceId, sessionId, source);
  if (!bot) return result;
  assertTransfer(domain?.ok && domain.operationId === operationId && domain.leaseEpoch === bot.leaseEpoch,
    'Bot did not confirm the requested freeze');
  assertTransfer(domain.botId === bot.botId && domain.fileCount === domain.files.length, 'Incomplete bot state');
  assertTransfer(domain.whaleDomain?.botId === bot.botId && domain.whaleDomain?.folder === bot.folder &&
    domain.whaleDomain?.botStateDigest === domain.botStateDigest, 'Wrong exported bot identity');
  return { ...result, whaleDomain: { ...domain.whaleDomain, files: domain.files } };
}
