import { resolveWorkerTarget } from './acp-worker-bridge.js';
import { queryAuthorizedMachines, resolveControlBridge, resolveTrustedMachineCaller } from './bot-tools-machines.js';
import { selectCloudWorker } from './execution-carriers.js';
import { createExecutionEngine } from './execution-engine.js';
import { botMetaDir } from './fs-home.js';
import { resolveMachineTarget, resolveExecutionWorkspace, resolveSpecVerifyCommand } from './execution-spec.js';
import { formatVerifyCommand } from './verification.js';
import { validateWorkerCwd } from './worktree-runner.js';

export const BOT_WORK_START_PARAMETERS = Object.freeze({
  requestId: { type: 'string', description: 'Optional idempotency request identifier scoped to this bot.' },
  machine: { type: 'string', description: 'Target execution carrier: local | cloud | paired-device | ssh (or machineRef).' },
  machineId: { type: 'string', description: 'Optional target machine identifier / ref.' },
  machineSize: { type: 'string', description: 'Optional cloud sandbox size (allowed ONLY when machine="cloud").' },
  workspaceRef: { type: 'string', description: 'Repository reference for coding tasks. Omit for Space reports.' },
  workspaceRefs: { type: 'array', description: 'Optional multi-repo workspace refs (forbids into="same-folder").' },
  multiRepo: { type: 'boolean', description: 'Whether dispatch spans multiple repositories (forbids into="same-folder").' },
  cwd: { type: 'string', description: 'Absolute project path for coding tasks. Omit for Space reports.' },
  into: { type: 'string', description: 'Workspace mode: new-worktree | same-folder (default new-worktree).' },
  baseRef: { type: 'string', description: 'Optional Git base ref for worktree creation (forbids into="same-folder").' },
  branchName: { type: 'string', description: 'Optional target branch name for new-worktree mode.' },
  prompt: { type: 'string', description: 'Instructions for the worker or read-only report.', required: true },
  itemUid: { type: 'string', description: 'Optional Work Item uid or #number to link and verify.' },
  title: { type: 'string', description: 'Optional worker title.' },
  doneMeans: { type: 'string', description: 'Acceptance criteria for the coding worker.' },
  verifyProfileId: { type: 'string', description: 'Optional allowlisted verification profile id.' },
  verifyCmd: { type: 'string', description: 'Optional command (no shell chaining/redirection) to empirically verify worker output.' },
  verifyArgv: { type: 'array', description: 'Structured verification argv[] for coding tasks. Unavailable for read-only reports.' },
  deliverableChecks: { type: 'array', description: 'Optional deterministic file checks (file_exists, contains, not_contains, heading, min_bytes) for non-code deliverables.' },
  workerAgent: { type: 'string', description: 'Optional coding worker runtime: omit or "wisle-core" for native worker, or pass an enabled ACP agent id.' },
  workerModel: { type: 'string', description: 'Optional model id for the selected ACP coding worker.' },
  useWorktree: { type: 'boolean', description: 'Isolate inside a detached Git worktree when cwd is a Git repo (default true).' },
  keepWorktree: { type: 'boolean', description: 'Keep the isolated worktree after completion (default false).' },
  estimatedUsd: { type: 'number', description: 'Optional estimated USD cost for upfront in-flight budget reservation.' },
  awaitCompletion: { type: 'boolean', description: 'Wait for worker turn and verification before returning (default false).' },
});

/** @param {string} detail */
const okOut = (detail) => ({ ok: true, detail });
/** @param {string} detail */
const errOut = (detail) => ({ ok: false, detail });
/** @param {unknown} v */
const optStr = (v) => (typeof v === 'string' && v.trim() ? v.trim() : null);

/** @param {any} caller @param {any} args @param {string} machineRef @param {string} prompt */
function reportConfirmation(caller, args, machineRef, prompt) {
  return {
    tool: 'bot_work_start', action: 'start', effect: 'external', scope: machineRef,
    summary: `${caller.bot.name} 请求在 ${machineRef} 生成只读报告`,
    details: [
      ...(args.machineSize ? [`节点规格：${args.machineSize}`] : []),
      Number.isFinite(args.estimatedUsd) && args.estimatedUsd > 0
        ? `预计占用预算：${args.estimatedUsd} USD，实际费用由节点计费规则决定。` : '使用云端模型可能产生费用。',
      `任务说明：${prompt}`,
    ].join('\n'),
  };
}

/** @param {any} caller @param {any} args @param {any} target @param {any} worktreeRunner @param {any} validated @param {any} exec @param {(req: any, exec: any) => Promise<any>} requireConfirm */
async function confirmWorkStart(caller, args, target, worktreeRunner, validated, exec, requireConfirm) {
  const { cwd: safeCwd, verifyArgv, machine, into } = validated;
  const prompt = String(args.prompt ?? '').trim().slice(0, 300);
  if (into === 'report') return requireConfirm(reportConfirmation(caller, args, machine.machineRef, prompt), exec);
  const wantsWorktree = into === 'new-worktree';
  if (machine.machineKind === 'local' && wantsWorktree) {
    const repo = typeof worktreeRunner.detectGitRepository === 'function'
      ? await worktreeRunner.detectGitRepository(safeCwd).catch(() => ({ isGitRepo: false, repoRoot: null, headSha: null }))
      : { isGitRepo: false, repoRoot: null, headSha: null };
    if (!repo.isGitRepo || !repo.repoRoot) {
      return errOut(`无法在非 Git 目录创建隔离工作副本：${safeCwd}（如需直写原目录，请显式关闭隔离模式）。`);
    }
    if (!repo.headSha) {
      return errOut(`无法在尚无提交记录的 Git 仓库中创建隔离工作副本：${safeCwd}。`);
    }
  }
  const modeLabel = wantsWorktree
    ? '隔离工作副本（Git Worktree）'
    : '直写原目录（已显式请求直写模式，将直接修改原目录）';
  const workerLabel = machine.machineKind !== 'local'
    ? `${machine.machineKind}（${machine.machineRef}${args.machineSize ? ` · ${args.machineSize}` : ''}）`
    : (target.kind === 'acp'
      ? `${target.agentName}（${target.model ? `模型：${target.model}` : '外部智能体'}）`
      : 'Wisle 内置');
  const verifyDisplay = formatVerifyCommand(verifyArgv);
  return requireConfirm({
    tool: 'bot_work_start',
    action: 'start',
    effect: 'code',
    summary: `${caller.bot.name} 请求派发编码执行器：${workerLabel}（${modeLabel}）`,
    details: [
      `编码执行器：${workerLabel}`,
      ...(machine.machineKind === 'local' && target.kind === 'acp' && target.model ? [`模型：${target.model}`] : []),
      `工作目录：${safeCwd}`,
      `运行模式：${modeLabel}`,
      verifyDisplay ? `验证命令：${verifyDisplay}` : '验证命令：未请求',
      `任务说明：${prompt}`,
    ].join('\n'),
  }, exec);
}

/** @param {any} args @param {any} scope @param {any} bridge @param {AbortSignal} [signal] */
async function validateWorkStartInputs(args, scope, bridge, signal) {
  if (!optStr(args.prompt)) throw new Error('prompt is required.');
  let machine = resolveMachineTarget(args);
  const machineSize = optStr(args.machineSize);
  let capabilities;
  if (machine.machineKind === 'cloud' && typeof bridge.cloudMachines === 'function') {
    const available = await queryAuthorizedMachines(bridge, scope, signal);
    if (!available.ok) throw Object.assign(new Error(available.error), { code: available.code });
    const target = selectCloudWorker(machine.machineRef, machineSize, available.machines);
    machine = { ...machine, machineId: target.machineRef, machineRef: target.machineRef };
    capabilities = target.capabilities;
  }
  const workspace = resolveExecutionWorkspace(args, machine.machineKind, capabilities, 'same-folder');
  const verification = resolveSpecVerifyCommand(args, { allowCustomVerifyCmd: true });
  return { ...workspace, ...verification, machine, machineSize, baseRef: optStr(args.baseRef), spaceId: scope.spaceId };
}

/** @param {any[]} candidates */
function pickFirstDefined(candidates) {
  for (const c of candidates) {
    if (c !== undefined && c !== null) return c;
  }
  return undefined;
}

/** @param {any} runtime @param {string} method @param {string} botId */
function callRuntimePolicyGetter(runtime, method, botId) {
  return typeof runtime?.[method] === 'function' ? runtime[method](botId) : undefined;
}

/** @param {any} runtime @param {any} caller @param {any} exec @param {any} options */
function resolveTrustedWorkPolicies(runtime, caller, exec, options) {
  const tc = exec?.trustedContext ?? {};
  const bot = caller?.bot ?? {};
  const opts = options ?? {};
  const botId = bot.id;
  return {
    pathPrefixes: pickFirstDefined([tc.pathPrefixes, bot.pathPrefixes, callRuntimePolicyGetter(runtime, 'getDevicePathPrefixes', botId), opts.pathPrefixes]),
    commandPrefixes: pickFirstDefined([tc.commandPrefixes, bot.commandPrefixes, callRuntimePolicyGetter(runtime, 'getDeviceCommandPrefixes', botId), opts.commandPrefixes]),
    sealPolicy: pickFirstDefined([tc.sealPolicy, bot.sealPolicy, callRuntimePolicyGetter(runtime, 'getSealPolicy', botId), opts.sealPolicy]),
    inboundPolicy: pickFirstDefined([tc.inboundPolicy, bot.inboundPolicy, callRuntimePolicyGetter(runtime, 'getInboundPolicy', botId), opts.inboundPolicy]),
    scopeCeiling: pickFirstDefined([tc.scopeCeiling, bot.scopeCeiling, opts.scopeCeiling]),
    writePaths: pickFirstDefined([tc.writePaths, bot.writePaths, opts.writePaths]),
    protectedRelPaths: pickFirstDefined([tc.protectedRelPaths, bot.protectedRelPaths, opts.protectedRelPaths]),
  };
}

/** @param {any} runtime @param {any} caller @param {any} args @param {any} validated @param {string | null} itemUid @param {any} exec @param {any} options */
function buildSubmitSpecFromArgs(runtime, caller, args, validated, itemUid, exec, options) {
  const trusted = resolveTrustedWorkPolicies(runtime, caller, exec, options);
  return {
    dispatchId: args.dispatchId,
    requestId: args.requestId,
    botId: caller.bot.id,
    parentSessionId: caller.sessionId,
    machine: args.machine,
    machineKind: validated.machine.machineKind,
    spaceId: validated.spaceId,
    machineId: validated.machine.machineId,
    machineSize: validated.machineSize,
    workspaceRef: validated.workspaceRef,
    workspaceRefs: args.workspaceRefs,
    multiRepo: args.multiRepo,
    repos: args.repos,
    cwd: validated.cwd,
    prompt: String(args.prompt ?? '').trim(),
    title: args.title,
    doneMeans: args.doneMeans,
    verifyProfileId: args.verifyProfileId,
    verifyCmd: validated.verifyCmd || undefined,
    verifyArgv: validated.verifyArgv || undefined,
    deliverableChecks: args.deliverableChecks ?? undefined,
    workerAgent: args.workerAgent,
    workerModel: args.workerModel,
    into: validated.into,
    baseRef: validated.baseRef,
    branchName: args.branchName,
    useWorktree: validated.useWorktree,
    keepWorktree: args.keepWorktree,
    estimatedUsd: args.estimatedUsd,
    ...trusted,
    itemUid,
    awaitCompletion: args.awaitCompletion === true,
  };
}

/** @param {any} runtime @param {any} caller @param {any} args @param {any} deps */
export async function executeWorkStart(runtime, caller, args, deps) {
  const { options, exec, requireConfirm, resolveWorktreeRunner, resolveItemUid, reportToolAsyncError } = deps;
  try {
    const controlBridge = resolveControlBridge(runtime, options);
    const scope = resolveTrustedMachineCaller(runtime, caller, exec);
    const validated = await validateWorkStartInputs(args, scope, controlBridge, exec?.signal);
    const worktreeRunner = validated.into === 'report' ? null : resolveWorktreeRunner(runtime, options);
    if (validated.cwd && ['local', 'cloud'].includes(validated.machine.machineKind)) {
      validated.cwd = typeof worktreeRunner.validateWorkerCwd === 'function'
        ? worktreeRunner.validateWorkerCwd(validated.cwd)
        : validateWorkerCwd(validated.cwd, { metaRoot: botMetaDir(runtime.dshHome), dshHome: runtime.dshHome });
    }
    const initialTarget = validated.machine.machineKind === 'local'
      ? resolveWorkerTarget(runtime, caller, args, options) : { ok: true };
    if (!initialTarget.ok) return errOut(initialTarget.error);
    const refused = await confirmWorkStart(caller, args, initialTarget, worktreeRunner, validated, exec, requireConfirm);
    if (refused) return refused;

    const itemUid = args.itemUid ? resolveItemUid(runtime.itemsStore, args.itemUid) : null;
    const engine = runtime.executionEngine ?? createExecutionEngine({
      runtime, worktreeRunner, controlBridge,
      onError: (/** @type {any} */ tag, /** @type {any} */ err, /** @type {any} */ meta) => reportToolAsyncError(runtime, tag, err, meta),
    });
    const result = await engine.submitExecution(
      buildSubmitSpecFromArgs(runtime, caller, args, validated, itemUid, exec, options),
      {
        allowCustomVerifyCmd: Boolean(validated.verifyArgv),
        worktreeRunner,
        controlBridge,
        exec,
        toolOptions: options,
        awaitCompletion: args.awaitCompletion === true,
      },
    );
    return okOut(JSON.stringify(result));
  } catch (error) {
    const e = /** @type {any} */ (error);
    return errOut(e?.code ? `${e.code}: ${String(e?.message ?? error)}` : String(e?.message ?? error));
  }
}
