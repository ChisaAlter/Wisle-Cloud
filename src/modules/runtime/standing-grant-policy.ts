import { AppError } from '../../shared/errors.js';
import { resolveDeviceMethodTier, type PermissionTier } from '../devices/version-gate.js';

export const SHELL_CHAINING_RE = /[;|&`$\r\n<>]/;
const TOOL_WILDCARD_RE = /[*?[\]]/;
const COMMAND_REQUIRED_TOOLS = new Set(['subprocess.exec', 'dev_loop_start']);

export const LOCAL_ATTESTATION_SCHEME = 'wisle-seal-attestation-v1';
const LOCAL_ATTESTATION_TRUST_MODES = new Set(['enforce', 'observe', 'off']);
const LOCAL_ATTESTATION_NONCE_RE = /^[A-Za-z0-9_-]{16,128}$/;
const LOCAL_ATTESTATION_DIGEST_RE = /^[A-Za-z0-9_-]{43}$/;
export const LOCAL_ATTESTATION_MAX_CLOCK_SKEW_MS = 24 * 60 * 60 * 1000;

const PATH_PARAM_KEYS = ['targetPath', 'path', 'filePath', 'relativePath', 'subPath'] as const;
const WORKSPACE_ROOT_PATH_METHODS = new Set(['folder_browse', 'fs.list']);

const TIER_RANK: Record<PermissionTier, number> = {
  'read-only': 1,
  run: 2,
  'computer-use': 3,
};

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

export function hasParentTraversalSegment(rawPath: string): boolean {
  const normalized = rawPath.replace(/\\/g, '/');
  return normalized.split('/').includes('..');
}

export function isAbsolutePolicyPath(normalizedPath: string): boolean {
  return normalizedPath.startsWith('/') || /^[A-Za-z]:(?:\/|$)/.test(normalizedPath);
}

/**
 * Normalize a path for standing-grant prefix matching:
 * - Convert `\` to `/`
 * - Reject empty strings and `..` path segments
 * - Strip leading `./` and trailing `/` (preserving `.` and `/`)
 */
export function normalizePolicyPath(rawPath: string): string | null {
  if (typeof rawPath !== 'string') return null;
  const trimmed = rawPath.trim();
  if (!trimmed) return null;

  let normalized = trimmed.replace(/\\/g, '/');
  if (normalized.split('/').includes('..')) {
    return null;
  }

  while (normalized.startsWith('./')) {
    normalized = normalized.slice(2);
  }

  if (normalized === '' || normalized === '.') {
    return '.';
  }

  if (/^\/+$/.test(normalized)) {
    return '/';
  }

  normalized = normalized.replace(/\/+$/, '');
  if (!normalized) {
    return '.';
  }
  return normalized;
}

export function validateStandingGrantPolicy(input: {
  deviceId?: string | null;
  logicalRepoKey?: string | null;
  allowedTier: 'read-only' | 'run';
  toolAllowlist: string[];
  pathPrefixes?: string[];
  commandPrefixes?: string[];
}): void {
  if (!Array.isArray(input.toolAllowlist) || input.toolAllowlist.length === 0) {
    throw new AppError({
      code: 'VALIDATION_ERROR',
      status: 400,
      message: 'Standing grant toolAllowlist must be explicit and non-empty',
    });
  }

  const allowedRank = TIER_RANK[input.allowedTier];
  for (const tool of input.toolAllowlist) {
    if (typeof tool !== 'string' || tool.length === 0 || tool.trim() !== tool || TOOL_WILDCARD_RE.test(tool)) {
      throw new AppError({
        code: 'VALIDATION_ERROR',
        status: 400,
        message: 'Standing grant toolAllowlist entries must be explicit tool names without wildcards or surrounding whitespace',
      });
    }
    if (input.deviceId) {
      const methodTier = resolveDeviceMethodTier(tool);
      if (TIER_RANK[methodTier] > allowedRank) {
        throw new AppError({
          code: 'DEVICE_TRUST_DENIED',
          status: 403,
          message: `Tool '${tool}' requires '${methodTier}' tier, which exceeds standing grant allowedTier '${input.allowedTier}'`,
        });
      }
    }
  }

  const pathPrefixes = input.pathPrefixes ?? [];
  const commandPrefixes = input.commandPrefixes ?? [];
  const hasLogicalRepo =
    typeof input.logicalRepoKey === 'string' && input.logicalRepoKey.trim().length > 0;

  if (
    input.allowedTier === 'run' &&
    !hasLogicalRepo &&
    pathPrefixes.length === 0 &&
    commandPrefixes.length === 0
  ) {
    throw new AppError({
      code: 'VALIDATION_ERROR',
      status: 400,
      message: 'Run-tier standing grants must specify at least one of logicalRepoKey, pathPrefixes, or commandPrefixes',
    });
  }

  if (
    input.toolAllowlist.some((tool) => COMMAND_REQUIRED_TOOLS.has(tool)) &&
    commandPrefixes.length === 0
  ) {
    throw new AppError({
      code: 'VALIDATION_ERROR',
      status: 400,
      message: 'Standing grants allowing subprocess.exec or dev_loop_start must specify commandPrefixes',
    });
  }

  for (const prefix of pathPrefixes) {
    if (
      typeof prefix !== 'string' ||
      prefix.trim().length === 0 ||
      prefix.includes('*') ||
      hasParentTraversalSegment(prefix)
    ) {
      throw new AppError({
        code: 'VALIDATION_ERROR',
        status: 400,
        message: 'Standing grant pathPrefixes entries must be non-empty and must not contain wildcards or parent traversal segments',
      });
    }
  }

  for (const prefix of commandPrefixes) {
    if (
      typeof prefix !== 'string' ||
      prefix.trim().length === 0 ||
      prefix.includes('*') ||
      SHELL_CHAINING_RE.test(prefix)
    ) {
      throw new AppError({
        code: 'VALIDATION_ERROR',
        status: 400,
        message: 'Standing grant commandPrefixes entries must be non-empty and must not contain wildcards or shell chaining operators',
      });
    }
  }
}

export function validateLocalAttestation(raw: string | null | undefined, nowMs: number): void {
  if (typeof raw !== 'string' || raw.trim().length === 0) {
    throw new AppError({
      code: 'DEVICE_TRUST_DENIED',
      status: 403,
      message: 'Device-scoped run standing grants require a valid localAttestation',
    });
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new AppError({
      code: 'DEVICE_TRUST_DENIED',
      status: 403,
      message: 'Invalid localAttestation format',
    });
  }

  if (!isPlainRecord(parsed)) {
    throw new AppError({
      code: 'DEVICE_TRUST_DENIED',
      status: 403,
      message: 'Invalid localAttestation payload',
    });
  }

  if (parsed.scheme !== LOCAL_ATTESTATION_SCHEME) {
    throw new AppError({
      code: 'DEVICE_TRUST_DENIED',
      status: 403,
      message: 'Unsupported localAttestation scheme',
    });
  }

  if (typeof parsed.trustMode !== 'string' || !LOCAL_ATTESTATION_TRUST_MODES.has(parsed.trustMode)) {
    throw new AppError({
      code: 'DEVICE_TRUST_DENIED',
      status: 403,
      message: 'Invalid localAttestation trustMode',
    });
  }

  if (typeof parsed.nonce !== 'string' || !LOCAL_ATTESTATION_NONCE_RE.test(parsed.nonce)) {
    throw new AppError({
      code: 'DEVICE_TRUST_DENIED',
      status: 403,
      message: 'Invalid localAttestation nonce',
    });
  }

  if (
    typeof parsed.issuedAtMs !== 'number' ||
    !Number.isInteger(parsed.issuedAtMs) ||
    parsed.issuedAtMs <= 0 ||
    Math.abs(nowMs - parsed.issuedAtMs) > LOCAL_ATTESTATION_MAX_CLOCK_SKEW_MS
  ) {
    throw new AppError({
      code: 'DEVICE_TRUST_DENIED',
      status: 403,
      message: 'Invalid or expired localAttestation timestamp',
    });
  }

  if (
    typeof parsed.digest !== 'string' ||
    !LOCAL_ATTESTATION_DIGEST_RE.test(parsed.digest) ||
    Buffer.from(parsed.digest, 'base64url').length !== 32
  ) {
    throw new AppError({
      code: 'DEVICE_TRUST_DENIED',
      status: 403,
      message: 'Invalid localAttestation digest',
    });
  }
}

export function matchesStandingGrantPathPrefixes(
  pathPrefixes: readonly string[],
  rawTargetPath: string | undefined,
): boolean {
  if (pathPrefixes.length === 0) return true;
  if (!rawTargetPath) return false;

  const target = normalizePolicyPath(rawTargetPath);
  if (!target) return false;

  const targetIsAbsolute = isAbsolutePolicyPath(target);

  for (const rawPrefix of pathPrefixes) {
    const prefix = normalizePolicyPath(rawPrefix);
    if (!prefix) continue;
    if (prefix === '.') {
      if (!targetIsAbsolute) return true;
      continue;
    }
    if (prefix === '/') {
      if (target === '/' || target.startsWith('/')) return true;
      continue;
    }
    if (target === prefix || target.startsWith(`${prefix}/`)) {
      return true;
    }
  }
  return false;
}

export function matchesStandingGrantCommandPrefixes(
  commandPrefixes: readonly string[],
  rawCommand: string | undefined,
): boolean {
  if (commandPrefixes.length === 0) return true;
  if (typeof rawCommand !== 'string') return false;

  const trimmed = rawCommand.trim();
  if (!trimmed || SHELL_CHAINING_RE.test(trimmed)) {
    return false;
  }

  for (const rawPrefix of commandPrefixes) {
    if (typeof rawPrefix !== 'string') continue;
    const prefix = rawPrefix.trim();
    if (!prefix || SHELL_CHAINING_RE.test(prefix)) continue;
    if (trimmed === prefix || trimmed.startsWith(`${prefix} `)) {
      return true;
    }
  }
  return false;
}

export type ExtractedDeviceRpcScope =
  | {
      ok: true;
      path: string;
      command?: string;
      logicalRepoKey?: string;
    }
  | {
      ok: false;
      reason: string;
      message: string;
    };

export function extractDeviceRpcStandingGrantScope(
  method: string,
  params: unknown,
): ExtractedDeviceRpcScope {
  const paramsObj = isPlainRecord(params) ? params : {};

  const excludeRootPath = WORKSPACE_ROOT_PATH_METHODS.has(method);
  const rawPaths: string[] = [];
  for (const key of PATH_PARAM_KEYS) {
    if (excludeRootPath && key === 'path') continue;
    const val = paramsObj[key];
    if (typeof val === 'string' && val.trim().length > 0) {
      rawPaths.push(val);
    }
  }

  let resolvedPath = '.';
  if (rawPaths.length > 0) {
    const normalizedPaths = new Set<string>();
    for (const rawPath of rawPaths) {
      const normalized = normalizePolicyPath(rawPath);
      if (!normalized) {
        return {
          ok: false,
          reason: 'STANDING_GRANT_INVALID_PATH',
          message: 'Target path in device RPC params is invalid',
        };
      }
      normalizedPaths.add(normalized);
    }
    if (normalizedPaths.size > 1) {
      return {
        ok: false,
        reason: 'STANDING_GRANT_PATH_CONFLICT',
        message: 'Target path fields in device RPC params are inconsistent',
      };
    }
    resolvedPath = [...normalizedPaths][0]!;
  }

  let command: string | undefined;
  if (typeof paramsObj.command === 'string' && paramsObj.command.trim().length > 0) {
    const strArgs = Array.isArray(paramsObj.args)
      ? paramsObj.args.filter((arg): arg is string => typeof arg === 'string')
      : [];
    command = [paramsObj.command.trim(), ...strArgs].join(' ').trim();
  }

  const logicalRepoKey =
    typeof paramsObj.logicalRepoKey === 'string' && paramsObj.logicalRepoKey.trim().length > 0
      ? paramsObj.logicalRepoKey.trim()
      : undefined;

  return {
    ok: true,
    path: resolvedPath,
    ...(command !== undefined ? { command } : {}),
    ...(logicalRepoKey !== undefined ? { logicalRepoKey } : {}),
  };
}
