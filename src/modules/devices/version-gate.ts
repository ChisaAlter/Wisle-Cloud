import { AppError } from '../../shared/errors.js';

export type PermissionTier = 'read-only' | 'run' | 'computer-use';
export type DeviceTrustMode = 'off' | 'observe' | 'enforce';

const SEMVER_RE = /^(\d+)\.(\d+)\.(\d+)(?:[-+].*)?$/;

export function parseSemver(version: string): [number, number, number] | null {
  const m = SEMVER_RE.exec(version.trim());
  if (!m) return null;
  return [Number(m[1]), Number(m[2]), Number(m[3])];
}

export function compareSemver(a: string, b: string): number {
  const pa = parseSemver(a);
  const pb = parseSemver(b);
  if (!pa || !pb) return -1;
  for (let i = 0; i < 3; i += 1) {
    if (pa[i]! > pb[i]!) return 1;
    if (pa[i]! < pb[i]!) return -1;
  }
  return 0;
}

export function assertDeviceVersionGate(input: {
  clientVersion: string;
  protocolVersion: string;
  minClientVersion: string;
  expectedProtocolVersion: string;
}): void {
  if (input.protocolVersion !== input.expectedProtocolVersion) {
    throw new AppError({
      code: 'DEVICE_VERSION_TOO_OLD',
      status: 426,
      message: `Unsupported device tunnel protocol version ${input.protocolVersion}; expected ${input.expectedProtocolVersion}`,
      details: {
        expectedProtocolVersion: input.expectedProtocolVersion,
        minClientVersion: input.minClientVersion,
      },
    });
  }
  const pa = parseSemver(input.clientVersion);
  if (!pa || compareSemver(input.clientVersion, input.minClientVersion) < 0) {
    throw new AppError({
      code: 'DEVICE_VERSION_TOO_OLD',
      status: 426,
      message: `Device client version ${input.clientVersion} is below minimum ${input.minClientVersion}`,
      details: {
        minClientVersion: input.minClientVersion,
        currentClientVersion: input.clientVersion,
      },
    });
  }
}

export const OWNER_LIVE_SHARE_READ_ONLY_METHODS: ReadonlySet<string> = new Set([
  'fs.readImage',
  'host.workspaceFiles.list',
  'host.workspaceFiles.stat',
  'host.workspaceFiles.read',
  'host.workspaceFiles.readImage',
  'host.workspaceFiles.changes',
  'host.session.page',
  'host.session.projections',
  'host.session.catalog',
  'host.session.search',
  'host.dshBots.read',
]);

export const OWNER_LIVE_SHARE_RUN_METHODS: ReadonlySet<string> = new Set([
  'host.session.create',
  'host.session.ensureBlank',
  'host.session.rename',
  'host.session.selectModel',
  'host.session.prompt',
  'host.session.cancel',
  'host.workspace.pinSession',
  'host.workspace.unpinSession',
  'host.workspace.archiveSession',
  'host.workspace.unarchiveSession',
  'host.sessionStatus.mark',
  'host.events.result',
  'host.dshBots.mutate',
]);

const READ_ONLY_METHODS = new Set([
  'drive_status',
  'folder_browse',
  'fs.stat',
  'fs.list',
  'fs.read',
  'fs.readImage',
  'git.status',
  'git.diff',
  'git.log',
  'git.branch_list',
  'worktree_list',
  'handoff_probe',
  'dev_loop_status',
  'ports.list',
  ...OWNER_LIVE_SHARE_READ_ONLY_METHODS,
]);

const RUN_METHODS = new Set([
  'fs.write',
  'fs.delete',
  'subprocess.exec',
  'subprocess.kill',
  'pty.open',
  'pty.spawn',
  'pty.write',
  'pty.resize',
  'pty.close',
  'pty.kill',
  'worktree_ensure',
  'worktree_archive',
  'worktree_restore',
  'worktree_delete',
  'handoff_capture',
  'handoff_restore',
  'handoff_release',
  'dev_loop_start',
  'dev_loop_stop',
  'ports.forward',
  'ports.close',
  'git.commit',
  'git.checkout',
  'git.stage_patch',
  'git.unstage_patch',
  ...OWNER_LIVE_SHARE_RUN_METHODS,
]);

const COMPUTER_USE_METHODS = new Set([
  'screen.capture',
  'screen.record',
  'input.mouse',
  'input.keyboard',
  'window.focus',
  'account.remote',
]);

export function isLiveShareRpcMethod(method: string): boolean {
  return OWNER_LIVE_SHARE_READ_ONLY_METHODS.has(method) || OWNER_LIVE_SHARE_RUN_METHODS.has(method);
}

export function resolveDeviceMethodTier(method: string): PermissionTier {
  if (READ_ONLY_METHODS.has(method)) return 'read-only';
  if (RUN_METHODS.has(method)) return 'run';
  if (COMPUTER_USE_METHODS.has(method)) return 'computer-use';
  throw new AppError({
    code: 'DEVICE_TRUST_DENIED',
    status: 403,
    message: `Method ${method} is not in the device tunnel allowlist`,
  });
}
