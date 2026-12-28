/**
 * Execution specification validator, canonical `specDigest` calculator,
 * multi-machine target resolver (`local | cloud | paired-device | ssh`),
 * `.seal` / `evaluateInboundAction` constraint mapper, and structured `argv[]`
 * verification command validator.
 */
import crypto from 'node:crypto';
import path from 'node:path';
import {
  FORBIDDEN_VERIFY_SHELL_EXECUTABLES,
  parseAndValidateVerifyCommand,
} from 'dsh-shared/verify-command';
import { normalizeDeliverableChecks } from './deliverable-checks.js';

export const EXECUTION_SPEC_VERSION = 1;
export const MACHINE_KINDS = Object.freeze(['local', 'cloud', 'paired-device', 'ssh']);
export const VALID_INTO_MODES = Object.freeze(['new-worktree', 'same-folder', 'shared', 'direct']);

const VERIFY_PROFILE_ID_RE = /^[a-zA-Z0-9._:-]{1,64}$/u;
const SHELL_META_RE = /[;&|`$()<>~!*?{}\r\n]/u;

/** Built-in allowlisted verification profiles (no freeform model-injected shell). */
export const BUILTIN_VERIFY_PROFILES = Object.freeze({
  'node-version': 'node --version',
  'npm-test': 'npm test',
  'npm-check': 'npm run check',
  'npm-lint': 'npm run lint',
  'npm-typecheck': 'npm run typecheck',
  'pytest': 'pytest',
  'go-test': 'go test ./...',
  'cargo-test': 'cargo test',
});

/** @param {unknown} v */
const optTrimmedStr = (v) => (typeof v === 'string' && v.trim() ? v.trim() : null);

/** @param {unknown} v @param {boolean} [allowZero] */
function optPositiveNum(v, allowZero = false) {
  const n = Number(v);
  if (!Number.isFinite(n)) return undefined;
  return allowZero ? (n >= 0 ? n : undefined) : (n > 0 ? n : undefined);
}

/** @param {unknown} v */
const optFrozenArray = (v) => (Array.isArray(v) ? Object.freeze([...v]) : undefined);

/** @param {unknown} value @returns {unknown} */
function canonicalizeValue(value) {
  if (value === null || typeof value !== 'object') return value;
  if (Array.isArray(value)) return value.map(canonicalizeValue);
  /** @type {Record<string, unknown>} */
  const sorted = {};
  for (const key of Object.keys(value).sort()) {
    const v = /** @type {Record<string, unknown>} */ (value)[key];
    if (v !== undefined) sorted[key] = canonicalizeValue(v);
  }
  return sorted;
}

/** @param {Record<string, any>} spec */
export function computeSpecDigest(spec) {
  const canonicalInput = { ...spec };
  delete canonicalInput.dispatchId;
  delete canonicalInput.awaitCompletion;
  const payload = JSON.stringify(canonicalizeValue(canonicalInput));
  return `sha256:${crypto.createHash('sha256').update(payload).digest('hex')}`;
}

/**
 * Resolve an allowlisted verification profile ID into a validated command string.
 * @param {string | null | undefined} profileId
 * @param {Record<string, string> | null} [customProfiles]
 */
export function resolveVerifyProfileCommand(profileId, customProfiles = null) {
  const id = typeof profileId === 'string' ? profileId.trim() : '';
  if (!id) return null;
  if (!VERIFY_PROFILE_ID_RE.test(id)) {
    throw Object.assign(new Error(`Invalid verifyProfileId: ${id}`), { code: 'invalid_verify_profile' });
  }
  const map = /** @type {Record<string, string>} */ ({ ...BUILTIN_VERIFY_PROFILES, ...(customProfiles ?? {}) });
  const cmd = typeof map[id] === 'string' ? map[id].trim() : '';
  if (!cmd) {
    throw Object.assign(new Error(`Unknown verifyProfileId: ${id}`), { code: 'unknown_verify_profile' });
  }
  const checked = parseAndValidateVerifyCommand(cmd);
  if (!checked.ok) {
    throw Object.assign(new Error(checked.error || `Unsafe verify profile command for ${id}`), { code: 'invalid_verify_profile' });
  }
  return cmd;
}

/** @param {string | null} rawMachine */
function inferMachineKindFromRaw(rawMachine) {
  if (!rawMachine || rawMachine === 'local') return 'local';
  if (rawMachine === 'cloud' || rawMachine.startsWith('cloud:')) return 'cloud';
  if (rawMachine === 'paired-device' || rawMachine.startsWith('paired-device:') || rawMachine.startsWith('device:')) {
    return 'paired-device';
  }
  if (rawMachine === 'ssh' || rawMachine.startsWith('ssh:')) return 'ssh';
  throw Object.assign(new Error(`Unsupported machine target: ${rawMachine}`), { code: 'invalid_machine' });
}

/**
 * Normalize `machine` / `machineKind` / `machineId` / `machineRef` into a validated carrier descriptor.
 * @param {Record<string, any>} raw
 * @returns {{ machineKind: 'local' | 'cloud' | 'paired-device' | 'ssh', machineId: string | null, machineRef: string | null }}
 */
export function resolveMachineTarget(raw) {
  const explicitKind = optTrimmedStr(raw?.machineKind);
  const rawMachine = optTrimmedStr(raw?.machine);
  let machineId = optTrimmedStr(raw?.machineId) || optTrimmedStr(raw?.machineRef);

  const machineKind = explicitKind || inferMachineKindFromRaw(rawMachine);
  if (!MACHINE_KINDS.includes(machineKind)) {
    throw Object.assign(new Error(`Unsupported machineKind: ${machineKind}`), { code: 'invalid_machine' });
  }
  if (machineKind !== 'local' && !machineId && rawMachine) {
    machineId = rawMachine;
  }
  const machineRef = machineKind === 'local' ? (machineId || 'local') : (machineId || machineKind);
  return {
    machineKind: /** @type {'local' | 'cloud' | 'paired-device' | 'ssh'} */ (machineKind),
    machineId,
    machineRef,
  };
}

/** @param {string[]} argv */
function assertSafeVerifyArgv(argv) {
  const exe = path.basename(argv[0]).toLowerCase();
  if (FORBIDDEN_VERIFY_SHELL_EXECUTABLES.has(exe)) {
    throw Object.assign(new Error(`Shell executable "${argv[0]}" is forbidden in structured verifyArgv.`), { code: 'unsafe_verify_command' });
  }
  const validated = parseAndValidateVerifyCommand(argv);
  if (!validated.ok) {
    throw Object.assign(new Error(validated.error || 'Unsafe verifyArgv command.'), { code: 'unsafe_verify_command' });
  }
  return validated.argv;
}

/**
 * Validate and normalize structured `argv[]` verification commands (paired-device / ssh / cloud).
 * @param {unknown} rawArgv
 * @param {string | null} [verifyCmd]
 * @returns {string[] | null}
 */
export function resolveStructuredVerifyArgv(rawArgv, verifyCmd = null) {
  if (rawArgv !== undefined && rawArgv !== null) {
    if (!Array.isArray(rawArgv) || rawArgv.length === 0) {
      throw Object.assign(new Error('verifyArgv must be a non-empty string array.'), { code: 'invalid_verify_argv' });
    }
    /** @type {string[]} */
    const argv = [];
    for (const part of rawArgv) {
      if (typeof part !== 'string' || !part.trim() || part.includes('\0') || /[\r\n]/u.test(part)) {
        throw Object.assign(new Error('verifyArgv entries must be non-empty single-line strings.'), { code: 'invalid_verify_argv' });
      }
      argv.push(part);
    }
    return assertSafeVerifyArgv(argv);
  }
  if (!verifyCmd) return null;
  const parsed = parseAndValidateVerifyCommand(verifyCmd);
  if (!parsed.ok) {
    throw Object.assign(new Error(parsed.error || 'Invalid verifyCmd.'), { code: 'invalid_verify_cmd' });
  }
  const argv = Array.isArray(parsed.argv) ? parsed.argv : [parsed.file, ...(parsed.args ?? [])];
  return assertSafeVerifyArgv(argv);
}

/**
 * Enforce hard multi-machine specification rules:
 * 1. `machineKind !== 'cloud'` cannot specify `machineSize`
 * 2. `into === 'same-folder'` is forbidden for `cloud`, multi-repo targets, or explicit `baseRef`
 * @param {Record<string, any>} params
 */
export function assertMultimachineSpecRules(params) {
  const { machineKind, machineSize, into, baseRef, multiRepo, repos, workspaceRefs } = params;
  if (machineSize && machineKind !== 'cloud') {
    throw Object.assign(
      new Error(`machineSize ("${machineSize}") is only allowed when machine is "cloud", got "${machineKind}".`),
      { code: 'invalid_machine_size' },
    );
  }
  if (into !== 'same-folder') return;
  const isMultiRepo = multiRepo === true
    || (Array.isArray(repos) && repos.length > 1)
    || (Array.isArray(workspaceRefs) && workspaceRefs.length > 1);
  if (machineKind === 'cloud') {
    throw Object.assign(new Error('into="same-folder" is forbidden on cloud sandboxes; use "new-worktree".'), { code: 'same_folder_not_allowed' });
  }
  if (isMultiRepo) {
    throw Object.assign(new Error('into="same-folder" is forbidden for multi-repository dispatches.'), { code: 'same_folder_not_allowed' });
  }
  if (baseRef) {
    throw Object.assign(new Error('into="same-folder" is forbidden when an explicit baseRef is specified.'), { code: 'same_folder_not_allowed' });
  }
}

/** @param {unknown[]} lists */
function flattenStringLists(lists) {
  /** @type {string[]} */
  const out = [];
  for (const list of lists) {
    if (!Array.isArray(list)) continue;
    for (const item of list) {
      if (typeof item === 'string') out.push(item);
    }
  }
  return out;
}

/** @param {string[]} rawPaths */
function sanitizePathPrefixes(rawPaths) {
  /** @type {string[]} */
  const out = [];
  const seen = new Set();
  for (const raw of rawPaths) {
    const cleaned = raw.trim().replace(/\\/gu, '/');
    if (!cleaned || cleaned.includes('\0') || cleaned.split('/').includes('..')) {
      throw Object.assign(new Error(`Unsafe pathPrefix in device policy: ${raw}`), { code: 'invalid_device_policy' });
    }
    if (!seen.has(cleaned)) { seen.add(cleaned); out.push(cleaned); }
  }
  return out;
}

/** @param {string[]} rawCommands */
function sanitizeCommandPrefixes(rawCommands) {
  /** @type {string[]} */
  const out = [];
  const seen = new Set();
  for (const raw of rawCommands) {
    const cleaned = raw.trim();
    if (!cleaned || cleaned.includes('\0') || SHELL_META_RE.test(cleaned)) {
      throw Object.assign(new Error(`Unsafe commandPrefix in device policy: ${raw}`), { code: 'invalid_device_policy' });
    }
    const exe = path.basename(cleaned.split(/\s+/u)[0] || '').toLowerCase();
    if (!exe || FORBIDDEN_VERIFY_SHELL_EXECUTABLES.has(exe)) {
      throw Object.assign(new Error(`Shell commandPrefix "${cleaned}" is forbidden in device policy.`), { code: 'invalid_device_policy' });
    }
    if (!seen.has(cleaned)) { seen.add(cleaned); out.push(cleaned); }
  }
  return out;
}

/**
 * Map `.seal` / `evaluateInboundAction` constraints into narrow paired-device / SSH
 * `pathPrefixes` and `commandPrefixes` arrays (rejecting traversal and shell binaries).
 * @param {Record<string, any> | null | undefined} policySource
 * @returns {{ pathPrefixes: string[], commandPrefixes: string[] }}
 */
export function mapSealConstraintsToDevicePolicy(policySource) {
  const src = policySource && typeof policySource === 'object' ? policySource : {};
  const rawPaths = flattenStringLists([
    src.pathPrefixes, src.allowedPaths, src.writePaths,
    src.seal?.pathPrefixes, src.seal?.allowedPaths, src.inboundAction?.pathPrefixes,
  ]);
  const rawCommands = flattenStringLists([
    src.commandPrefixes, src.allowedCommands,
    src.seal?.commandPrefixes, src.seal?.allowedCommands, src.inboundAction?.commandPrefixes,
  ]);
  return {
    pathPrefixes: sanitizePathPrefixes(rawPaths),
    commandPrefixes: sanitizeCommandPrefixes(rawCommands),
  };
}

/** @param {unknown} rawInto @param {unknown} rawUseWorktree @param {'same-folder' | 'direct'} directMode */
function resolveIntoMode(rawInto, rawUseWorktree, directMode) {
  const intoStr = typeof rawInto === 'string' ? rawInto.trim() : '';
  if (intoStr) {
    if (!VALID_INTO_MODES.includes(intoStr)) {
      throw Object.assign(new Error(`Invalid execution 'into' mode: ${intoStr}`), { code: 'invalid_argument' });
    }
    return /** @type {'new-worktree' | 'same-folder' | 'shared' | 'direct'} */ (intoStr);
  }
  return rawUseWorktree === false ? directMode : 'new-worktree';
}

/** @param {any} raw @param {any} options */
export function resolveSpecVerifyCommand(raw, options) {
  const rawVerifyCmd = optTrimmedStr(raw.verifyCmd) ?? '';
  if (rawVerifyCmd && options.allowCustomVerifyCmd !== true) {
    throw Object.assign(
      new Error('Freeform verifyCmd is not allowed without explicit authorization; use verifyProfileId instead.'),
      { code: 'unauthorized_verify_cmd' },
    );
  }
  if (rawVerifyCmd) {
    const check = parseAndValidateVerifyCommand(rawVerifyCmd);
    if (!check.ok) throw Object.assign(new Error(check.error || 'Invalid verifyCmd'), { code: 'invalid_verify_cmd' });
  }
  const verifyProfileId = optTrimmedStr(raw.verifyProfileId);
  const profileCmd = verifyProfileId ? resolveVerifyProfileCommand(verifyProfileId, options.customVerifyProfiles) : null;
  return normalizeVerification(raw, options, rawVerifyCmd, verifyProfileId, profileCmd);
}

/** @param {any} raw @param {any} options @param {string} rawVerifyCmd @param {string | null} verifyProfileId @param {string | null} profileCmd */
function normalizeVerification(raw, options, rawVerifyCmd, verifyProfileId, profileCmd) {
  const verifyCmd = rawVerifyCmd || profileCmd || null;
  const configured = resolveStructuredVerifyArgv(null, verifyCmd);
  const explicit = raw.verifyArgv == null ? null : resolveStructuredVerifyArgv(raw.verifyArgv);
  if ((profileCmd && rawVerifyCmd && rawVerifyCmd !== profileCmd)
      || (configured && explicit && JSON.stringify(configured) !== JSON.stringify(explicit))) {
    throw Object.assign(new Error('Conflicting verification commands'), { code: 'invalid_verify_argv' });
  }
  if (explicit && !configured && options.local && !options.allowCustomVerifyCmd) {
    throw Object.assign(new Error('A custom local verification command requires confirmation'), { code: 'unauthorized_verify_cmd' });
  }
  const argv = configured || explicit;
  const verifyArgv = argv && Object.freeze(argv);
  return { verifyProfileId, verifyCmd, verifyArgv };
}

/** @param {any} raw */
function resolveSpecWorkerIdentity(raw) {
  const workerAgent = optTrimmedStr(raw.workerAgent);
  const workerRuntime = raw.workerRuntime === 'acp' || (workerAgent && workerAgent.toLowerCase() !== 'wisle-core') ? 'acp' : 'native';
  return {
    workerAgent,
    workerRuntime,
    workerModel: optTrimmedStr(raw.workerModel),
    workerLabel: optTrimmedStr(raw.workerLabel) || workerAgent || 'Wisle Core',
  };
}

/** @param {any} raw */
function extractRequiredSpecFields(raw) {
  if (!raw || typeof raw !== 'object') {
    throw Object.assign(new Error('ExecutionSpec must be an object'), { code: 'invalid_argument' });
  }
  const version = raw.version ?? EXECUTION_SPEC_VERSION;
  if (version !== EXECUTION_SPEC_VERSION) {
    throw Object.assign(new Error(`Unsupported ExecutionSpec version: ${version}`), { code: 'invalid_argument' });
  }
  const botId = optTrimmedStr(raw.botId) ?? '';
  const parentSessionId = optTrimmedStr(raw.parentSessionId) ?? '';
  const prompt = optTrimmedStr(raw.prompt) ?? optTrimmedStr(raw.task) ?? '';
  if (!botId || !parentSessionId || !prompt) {
    throw Object.assign(new Error('ExecutionSpec requires botId, parentSessionId, and prompt'), { code: 'invalid_argument' });
  }
  return { botId, parentSessionId, prompt };
}

/** @param {any} raw */
function assertReportInputs(raw) {
  const repository = raw.workspaceRef || raw.multiRepo || raw.workspaceRefs?.length || raw.repos?.length
    || raw.baseRef || raw.branchName || raw.useWorktree || raw.keepWorktree || (raw.into && raw.into !== 'report');
  if (repository || raw.verifyArgv || raw.verifyCmd || raw.verifyProfileId || raw.workerModel || raw.workerRuntime === 'acp'
      || (raw.workerAgent && raw.workerAgent !== 'wisle-core')) {
    throw Object.assign(new Error('云端只读报告不支持仓库、副本、验证命令或其他执行参数，请调整配置。'), { code: 'WORKER_CAPABILITY_UNAVAILABLE' });
  }
}

/** @param {any} raw @param {string} machineKind @param {string[]} [capabilities] @param {'same-folder' | 'direct'} [directMode] */
export function resolveExecutionWorkspace(raw, machineKind, capabilities, directMode = 'direct') {
  const workspaceRef = optTrimmedStr(raw.workspaceRef);
  const cwd = optTrimmedStr(raw.cwd) ?? workspaceRef;
  if (machineKind === 'cloud' && (capabilities?.includes('read-only') || !cwd || raw.into === 'report')) {
    if (capabilities && !capabilities.includes('report')) {
      throw Object.assign(new Error('此云端运行位置不支持只读报告，请换选其他运行位置。'), { code: 'WORKER_CAPABILITY_UNAVAILABLE' });
    }
    assertReportInputs(raw);
    return { cwd: null, workspaceRef: null, into: 'report', useWorktree: false };
  }
  if (!cwd) throw Object.assign(new Error('cwd or workspaceRef is required.'), { code: 'invalid_argument' });
  const into = resolveIntoMode(raw.into, raw.useWorktree, directMode);
  assertMultimachineSpecRules({ ...raw, machineKind, into, machineSize: optTrimmedStr(raw.machineSize), baseRef: optTrimmedStr(raw.baseRef) });
  return { cwd, workspaceRef, into, useWorktree: into === 'new-worktree' };
}

/** @param {any} raw */
function extractOptionalMultimachineFields(raw) {
  return {
    spaceId: optTrimmedStr(raw.spaceId),
    title: optTrimmedStr(raw.title),
    doneMeans: optTrimmedStr(raw.doneMeans),
    itemUid: optTrimmedStr(raw.itemUid),
    keepWorktree: typeof raw.keepWorktree === 'boolean' ? raw.keepWorktree : undefined,
    branchName: optTrimmedStr(raw.branchName),
    estimatedUsd: optPositiveNum(raw.estimatedUsd, true),
    enforceBudgetReservation: raw.enforceBudgetReservation === true ? true : undefined,
    leaseTtlMs: optPositiveNum(raw.leaseTtlMs, false),
    parkDeadlineMs: optPositiveNum(raw.parkDeadlineMs, false),
    pathPrefixes: optFrozenArray(raw.pathPrefixes),
    commandPrefixes: optFrozenArray(raw.commandPrefixes),
    sealPolicy: raw.sealPolicy ?? undefined,
    inboundPolicy: raw.inboundPolicy ?? undefined,
    scopeCeiling: optTrimmedStr(raw.scopeCeiling) ?? undefined,
    writePaths: optFrozenArray(raw.writePaths),
    protectedRelPaths: optFrozenArray(raw.protectedRelPaths),
    checkManagedBotHome: raw.checkManagedBotHome === true ? true : undefined,
    deliverableChecks: normalizeDeliverableChecks(raw.deliverableChecks) ?? undefined,
  };
}

/**
 * Validate and freeze a versioned `ExecutionSpec` across all four carriers.
 * @param {any} raw
 * @param {{ allowCustomVerifyCmd?: boolean, customVerifyProfiles?: Record<string, string> | null }} [options]
 */
export function validateExecutionSpec(raw, options = {}) {
  const req = extractRequiredSpecFields(raw);
  const machine = resolveMachineTarget(raw);
  const workspace = resolveExecutionWorkspace(raw, machine.machineKind);

  const verify = resolveSpecVerifyCommand(raw, { ...options, local: machine.machineKind === 'local' });
  const worker = resolveSpecWorkerIdentity(raw);
  const optional = extractOptionalMultimachineFields(raw);

  const frozen = Object.freeze({
    version: EXECUTION_SPEC_VERSION,
    dispatchId: optTrimmedStr(raw.dispatchId) || `disp-${crypto.randomUUID().slice(0, 12)}`,
    requestId: optTrimmedStr(raw.requestId),
    ...req,
    machineKind: machine.machineKind,
    machineId: machine.machineId,
    machineRef: machine.machineRef,
    machineSize: optTrimmedStr(raw.machineSize),
    ...workspace,
    baseRef: optTrimmedStr(raw.baseRef),
    ...worker,
    ...verify,
    ...optional,
  });
  return { spec: frozen, specDigest: computeSpecDigest(frozen) };
}
