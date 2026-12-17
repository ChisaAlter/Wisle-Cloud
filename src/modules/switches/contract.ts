import { AppError } from '../../shared/errors.js';
import switchContractJson from '../../shared/execution-switch-contract.json' with { type: 'json' };

export const EXECUTION_SWITCH_CONTRACT = switchContractJson;

export type ExecutionSwitchState =
  | 'REQUESTED'
  | 'FREEZING'
  | 'SEALED'
  | 'PREPARED'
  | 'COMMITTED'
  | 'ABORTED';

export type SwitchResourceKind = 'session' | 'bot';

export type SwitchHostKind = 'local' | 'cloud-sandbox' | 'cloud-local-target';

export type SessionVisibilityState = 'staging' | 'active' | 'retired';

export const SWITCH_STATES: readonly ExecutionSwitchState[] =
  EXECUTION_SWITCH_CONTRACT.states as ExecutionSwitchState[];

export const SWITCH_TERMINAL_STATES = new Set<ExecutionSwitchState>(
  EXECUTION_SWITCH_CONTRACT.terminalStates as ExecutionSwitchState[],
);

export const SWITCH_RESOURCE_KINDS: readonly SwitchResourceKind[] =
  EXECUTION_SWITCH_CONTRACT.resourceKinds as SwitchResourceKind[];

export const SWITCH_HOST_KINDS: readonly SwitchHostKind[] =
  EXECUTION_SWITCH_CONTRACT.hostKinds as SwitchHostKind[];

export const SESSION_VISIBILITY_STATES: readonly SessionVisibilityState[] =
  EXECUTION_SWITCH_CONTRACT.visibilityStates as SessionVisibilityState[];

export const VERIFIED_RECEIPT_REQUIRED_FIELDS: readonly string[] =
  EXECUTION_SWITCH_CONTRACT.verifiedReceiptRequiredFields;

export const SANDBOX_INTERNAL_ENDPOINTS = EXECUTION_SWITCH_CONTRACT.sandboxInternalEndpoints;

export const SWITCH_ERROR_CODES = EXECUTION_SWITCH_CONTRACT.errorCodes;

export const BOT_ACCESS_SURFACES: readonly string[] = EXECUTION_SWITCH_CONTRACT.botAccessSurfaces;

export const G1_WHALE_CONTRACT = EXECUTION_SWITCH_CONTRACT.g1Whale;

export const G2_RESIDENT_CONTRACT = EXECUTION_SWITCH_CONTRACT.g2Resident;

export const G3_FAILOVER_CONTRACT = EXECUTION_SWITCH_CONTRACT.g3FailoverReconcile;

export const BOT_OWNER_TAG_PREFIXES: readonly string[] = [
  ...G1_WHALE_CONTRACT.ownerTagPrefixes,
  'bot:',
];

const SAFE_BOT_FOLDER_RE = /^[A-Za-z0-9._-]{1,128}$/;

export function isManagedBotOwnerTag(ownerTag?: string | null): boolean {
  if (typeof ownerTag !== 'string') return false;
  const trimmed = ownerTag.trim();
  if (!trimmed) return false;
  return BOT_OWNER_TAG_PREFIXES.some((prefix) => trimmed.startsWith(prefix));
}

export function assertValidBotFolder(folder: string): string {
  const trimmed = folder.trim();
  if (
    !trimmed ||
    trimmed === '.' ||
    trimmed === '..' ||
    trimmed.includes('/') ||
    trimmed.includes('\\') ||
    trimmed.includes('\0') ||
    trimmed.includes('..') ||
    !SAFE_BOT_FOLDER_RE.test(trimmed)
  ) {
    throw new AppError({
      code: 'VALIDATION_ERROR',
      status: 400,
      message: `Invalid bot folder name: ${folder}`,
    });
  }
  return trimmed;
}

export const CLOUD_SANDBOX_DSH_HOME = '/home/wisle/.dsh';

function normalizeBotPathForCompare(raw: string): string {
  const normalized = raw.trim().replace(/\\/g, '/').replace(/\/+$/, '');
  // Normalize Windows drive-letter casing only (e.g. `c:/...` vs `C:/...`) while keeping strict exact equality.
  if (/^[A-Za-z]:\//.test(normalized)) {
    return `${normalized[0]!.toLowerCase()}${normalized.slice(1)}`;
  }
  return normalized;
}

export function deriveAuthoritativeCloudBotHome(
  folder: string,
  dshHomeDir?: string | null,
): string {
  const safeFolder = assertValidBotFolder(folder);
  const rawBase = typeof dshHomeDir === 'string' ? dshHomeDir.trim() : '';
  if (rawBase) {
    if (rawBase.includes('\0')) {
      throw new AppError({
        code: 'AUTH_FORBIDDEN',
        status: 403,
        message: 'Runtime dshHomeDir contains null byte',
      });
    }
    const normalizedBase = rawBase.replace(/\\/g, '/').replace(/\/+$/, '');
    const baseSegments = normalizedBase.split('/');
    if (!normalizedBase || baseSegments.includes('..') || baseSegments.includes('.')) {
      throw new AppError({
        code: 'AUTH_FORBIDDEN',
        status: 403,
        message: `Runtime dshHomeDir is invalid: ${rawBase}`,
      });
    }
    return `${normalizedBase}/data/bots/${safeFolder}`;
  }
  return `${CLOUD_SANDBOX_DSH_HOME}/data/bots/${safeFolder}`;
}

/**
 * Verify that a claimed bot home cwd matches the authoritative bot folder and never escapes `data/bots/<folder>`.
 */
export function assertAuthoritativeBotCwd(
  rawCwd: string,
  folder: string,
  targetHostKind: SwitchHostKind,
  authoritativeDshHomeDir?: string | null,
): string {
  const safeFolder = assertValidBotFolder(folder);
  const trimmed = rawCwd.trim();
  if (!trimmed || trimmed.includes('\0')) {
    throw new AppError({
      code: 'AUTH_FORBIDDEN',
      status: 403,
      message: `Bot target cwd is empty or contains null byte`,
    });
  }
  const normalized = trimmed.replace(/\\/g, '/').replace(/\/+$/, '');
  const segments = normalized.split('/');
  if (segments.includes('..') || segments.includes('.')) {
    throw new AppError({
      code: 'AUTH_FORBIDDEN',
      status: 403,
      message: `Bot target cwd must not contain path traversal segments: ${rawCwd}`,
    });
  }
  const expectedCloudHome = deriveAuthoritativeCloudBotHome(safeFolder, authoritativeDshHomeDir);
  if (targetHostKind === 'cloud-sandbox' || targetHostKind === 'cloud-local-target') {
    if (
      normalizeBotPathForCompare(normalized) !== normalizeBotPathForCompare(expectedCloudHome)
    ) {
      throw new AppError({
        code: 'AUTH_FORBIDDEN',
        status: 403,
        message: `Bot target cwd '${rawCwd}' does not match authoritative cloud bot home '${expectedCloudHome}'`,
      });
    }
    return expectedCloudHome;
  }
  const expectedSuffix = `/data/bots/${safeFolder}`;
  if (!normalized.endsWith(expectedSuffix)) {
    throw new AppError({
      code: 'AUTH_FORBIDDEN',
      status: 403,
      message: `Bot target cwd '${rawCwd}' does not end with authoritative '${expectedSuffix}'`,
    });
  }
  return trimmed;
}

export interface SwitchHostDescriptor {
  kind: SwitchHostKind;
  hostId?: string;
  spaceId?: string;
  instanceId?: string;
  deviceId?: string;
}

export interface SwitchPreallocatedTargetIds {
  rawSessionId?: string;
  botFolder?: string;
  logicalChatId?: string;
  [key: string]: string | undefined;
}

export interface WorkspaceSnapshotV1 {
  specVersion: 1;
  projectName: string;
  workspaceSlug: string;
  excludedRules: string[];
  fileCount: number;
  totalBytes: number;
  workspaceDigest: string;
  codec: 'gzip';
  archiveSha256: string;
  archiveBase64: string;
}

export interface VerifiedMaterializationReceipt {
  ok: true;
  verified: true;
  operationId: string;
  rawSessionId: string;
  sessionId?: string;
  rootDigest: string;
  targetMode: string;
  targetInstanceId: string;
  cwd: string;
  eventCount?: number;
  attachmentCount?: number;
  staged?: boolean;
  workspaceSynced?: boolean;
  workspaceDigest?: string;
  workspaceFileCount?: number;
}
