import { realpathSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { randomBytes, randomUUID } from 'node:crypto';
import { setTimeout as delay } from 'node:timers/promises';
import type { WisleCloudConfig } from '../../config.js';
import { AppError } from '../../shared/errors.js';
import type { DockerRunSpec } from './docker-sandbox-driver.js';

export type VolumeRequest = {
  spaceId: string;
  operationId: string;
} & (
  | { action: 'export'; sessionId: string; botId?: string }
  | { action: 'preview'; sessionId: string }
  | { action: 'discard'; sessionId?: string }
);

export type VolumeEndpoint = { upstreamBaseUrl: string; internalToken: string };

export function volumeUnavailable() {
  return new AppError({
    code: 'RUNTIME_UNAVAILABLE', status: 503, retryable: true,
    message: 'Could not obtain exclusive access to the stopped sandbox volume',
  });
}

export function stoppedHome(workspaces: string, spaceId: string) {
  const root = realpathSync(resolve(workspaces));
  const home = join(root, spaceId);
  if (dirname(home) !== root || realpathSync(home) !== home) throw volumeUnavailable();
  return home;
}

export function volumeReaderSpec(
  config: WisleCloudConfig, request: VolumeRequest, volumeName: string, mountTarget: string, hostPort: number,
): DockerRunSpec {
  const { sandboxImage: image, sandboxUser: user, sandboxContainerPort: containerPort } = config;
  const jobId = randomUUID();
  const containerName = 'wisle-reader-' + jobId;
  const internalToken = randomBytes(32).toString('hex');
  const env = {
    PORT: String(containerPort), DSH_HOME: mountTarget, WISLE_SPACE_ID: request.spaceId,
    WISLE_VOLUME_JOB: jobId, WISLE_TRANSFER_ID: request.operationId, WISLE_VOLUME_ACTION: request.action,
    WISLE_TRANSFER_SESSION: request.sessionId ?? '',
    WISLE_TRANSFER_BOT: request.action === 'export' ? request.botId ?? '' : '',
    WISLE_SANDBOX_INTERNAL_TOKEN: internalToken,
  };
  const memoryLimit = '1g', cpuLimit = '1', pidsLimit = 64;
  const entry = '/opt/wisle/harness/node_modules/wisle-sandbox-plugin/volume-reader.mjs';
  const volumeReadOnly = request.action === 'preview';
  const args = [
    'run', '-d', '--rm', '--name', containerName, '--user', user, '--read-only',
    '--cap-drop=ALL', '--security-opt=no-new-privileges:true', '--log-driver=none',
    '--memory=' + memoryLimit, '--cpus=' + cpuLimit, '--pids-limit=' + pidsLimit,
    '-p', `127.0.0.1:${hostPort}:${containerPort}`, '-v', `${volumeName}:${mountTarget}${volumeReadOnly ? ':ro' : ''}`,
    ...Object.entries(env).flatMap(([name, value]) => ['-e', name + '=' + value]),
    '--entrypoint', 'node', image, entry,
  ];
  return {
    containerName, volumeName, mountTarget, image, user, hostIp: '127.0.0.1', hostPort, containerPort,
    memoryLimit, cpuLimit, pidsLimit, extraHosts: [], internalToken, env, args, volumeReader: entry, volumeReadOnly,
  };
}

export async function awaitVolumeReader(spec: DockerRunSpec, fetchImpl: typeof fetch, timeoutMs: number) {
  const url = `http://127.0.0.1:${spec.hostPort}`;
  const deadline = Date.now() + Math.min(20_000, timeoutMs);
  do {
    try {
      const resp = await fetchImpl(url + '/_wisle/volume-health', {
        redirect: 'error', signal: AbortSignal.timeout(1000),
      });
      if (resp.status === 200 && (await resp.json() as { jobId?: string }).jobId === spec.env.WISLE_VOLUME_JOB) {
        return { upstreamBaseUrl: url, internalToken: spec.internalToken };
      }
    } catch { /* The container may still be starting. */ }
    await delay(80);
  } while (Date.now() < deadline);
  throw volumeUnavailable();
}
