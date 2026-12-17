/**
 * Read-only SCM inspection primitives (`bot_git_inspect`, `bot_gh_inspect`) for Wisle Bots.
 *
 * Security invariants:
 * - Always invokes `execFile` with `shell: false` and `windowsHide: true`
 * - Enforces fixed read-only subcommand allowlists and strict per-subcommand flag allowlists
 * - Hard-blocks config/command injection flags (`-c`, `-C`, `--upload-pack`, `--ext-diff`,
 *   `--textconv`, `--output`, `--exec-path`, `--git-dir`, `--work-tree`, etc.)
 * - Forces `core.hooksPath=/dev/null`, `core.fsmonitor=false`, `diff.external=`, and
 *   `protocol.ext.allow=never` on every `git` invocation with a sanitized environment
 * - Forces `--list` on `git branch` (unless `--show-current`) and hard-blocks
 *   `-d/-D/-m/-M/-c/-C/-f` so `branch` can never create, rename, copy, or delete refs
 */
import { execFile as nodeExecFile } from 'node:child_process';
import { promisify } from 'node:util';
import { validateWorkspaceBoundary } from 'dsh-shared/workspace-access';
import { genericOutput } from '../shared.js';

const execFileAsync = promisify(nodeExecFile);

export const READONLY_SCM_TOOL_NAMES = Object.freeze(['bot_git_inspect', 'bot_gh_inspect']);
export const ALLOWED_GIT_SUBCOMMANDS = Object.freeze(['status', 'log', 'diff', 'show', 'branch', 'rev-parse']);
export const ALLOWED_GH_SUBCOMMANDS = Object.freeze(['pr view', 'pr list', 'pr checks', 'issue view', 'issue list']);

const DEFAULT_TIMEOUT_MS = 15_000;
const DEFAULT_MAX_OUTPUT_BYTES = 256 * 1024;
const MAX_ARG_COUNT = 40;
const MAX_ARG_LENGTH = 1024;

const FORCED_GIT_PREFIX = Object.freeze([
  '--no-pager',
  '-c', 'core.hooksPath=/dev/null',
  '-c', 'core.fsmonitor=false',
  '-c', 'core.pager=cat',
  '-c', 'diff.external=',
  '-c', 'protocol.ext.allow=never',
]);

const GIT_BLOCKED_FLAGS = Object.freeze(new Set([
  '-c', '-C', '-o', '-x',
  '--config', '--config-env', '--git-dir', '--work-tree', '--namespace',
  '--exec-path', '--super-prefix', '--bare', '--paginate',
  '--upload-pack', '--receive-pack', '--ext-diff', '--textconv',
  '--output', '--exec', '--delete', '--move', '--copy', '--force',
  '--set-upstream-to', '--unset-upstream', '--edit-description',
  '--create-reflog', '--track', '--no-track',
]));

const GIT_SUBCOMMAND_SPEC = Object.freeze({
  status: {
    boolFlags: new Set([
      '-s', '--short', '--porcelain', '-b', '--branch', '--untracked-files',
      '-uno', '-unormal', '-uall', '--ignored', '--no-ahead-behind', '-z',
    ]),
    prefixFlags: ['--porcelain=', '--untracked-files=', '--ignored='],
    valueFlags: new Set(),
    extraPrefix: [],
  },
  log: {
    boolFlags: new Set([
      '--oneline', '--stat', '--numstat', '--shortstat', '--name-only', '--name-status',
      '--graph', '--decorate', '--no-decorate', '--all', '--branches', '--tags', '--remotes',
      '--first-parent', '--merges', '--no-merges', '--reverse', '--abbrev-commit',
      '-p', '--patch', '-s', '--no-patch', '--follow', '--no-color', '--no-ext-diff', '--no-textconv',
    ]),
    prefixFlags: ['--max-count=', '--format=', '--pretty=', '--since=', '--until=', '--after=', '--before=', '--author=', '--grep=', '--color='],
    valueFlags: new Set(['-n', '--max-count', '--since', '--until', '--after', '--before', '--author', '--grep']),
    allowShortCount: true,
    extraPrefix: ['--no-ext-diff', '--no-textconv'],
  },
  diff: {
    boolFlags: new Set([
      '--stat', '--numstat', '--shortstat', '--name-only', '--name-status',
      '--cached', '--staged', '--summary', '-p', '--patch', '--no-color',
      '-b', '--ignore-space-change', '-w', '--ignore-all-space', '--ignore-blank-lines',
      '--no-ext-diff', '--no-textconv', '--word-diff', '--check', '--dirstat', '--raw',
    ]),
    prefixFlags: ['--unified=', '-U', '--color=', '--diff-filter=', '--word-diff='],
    valueFlags: new Set(['-U', '--unified', '--diff-filter']),
    extraPrefix: ['--no-ext-diff', '--no-textconv'],
  },
  show: {
    boolFlags: new Set([
      '--stat', '--numstat', '--shortstat', '--name-only', '--name-status',
      '--oneline', '-s', '--no-patch', '-p', '--patch', '--no-color',
      '--no-ext-diff', '--no-textconv',
    ]),
    prefixFlags: ['--format=', '--pretty=', '--unified=', '-U', '--color='],
    valueFlags: new Set(['-U', '--unified']),
    extraPrefix: ['--no-ext-diff', '--no-textconv'],
  },
  branch: {
    boolFlags: new Set([
      '-l', '--list', '-a', '--all', '-r', '--remotes', '-v', '-vv', '--verbose',
      '--show-current', '--merged', '--no-merged', '--abbrev', '--no-abbrev', '--no-color',
    ]),
    prefixFlags: ['--sort=', '--format=', '--color=', '--contains=', '--no-contains=', '--points-at='],
    valueFlags: new Set(['--merged', '--no-merged', '--contains', '--no-contains', '--points-at', '--sort', '--format']),
    extraPrefix: [],
  },
  'rev-parse': {
    boolFlags: new Set([
      '--abbrev-ref', '--short', '--verify', '--show-toplevel', '--show-prefix', '--show-cdup',
      '--is-inside-work-tree', '--is-bare-repository', '--git-common-dir',
      '--symbolic', '--symbolic-full-name', '-q', '--quiet', '--branches', '--tags', '--remotes', '--all',
    ]),
    prefixFlags: ['--abbrev-ref=', '--short='],
    valueFlags: new Set(),
    extraPrefix: [],
  },
});

const GH_COMMON_VALUE_FLAGS = ['-R', '--repo', '--json', '--jq'];
const GH_SUBCOMMAND_SPEC = Object.freeze({
  'pr view': { boolFlags: new Set(['--comments']), valueFlags: new Set(GH_COMMON_VALUE_FLAGS), maxPositional: 1 },
  'pr list': {
    boolFlags: new Set(['-d', '--draft']),
    valueFlags: new Set([...GH_COMMON_VALUE_FLAGS, '-s', '--state', '-L', '--limit', '-l', '--label', '-A', '--author', '-a', '--assignee', '-B', '--base', '-H', '--head', '-S', '--search']),
    maxPositional: 0,
  },
  'pr checks': { boolFlags: new Set(['--required', '--fail-fast']), valueFlags: new Set(GH_COMMON_VALUE_FLAGS), maxPositional: 1 },
  'issue view': { boolFlags: new Set(['--comments']), valueFlags: new Set(GH_COMMON_VALUE_FLAGS), maxPositional: 1 },
  'issue list': {
    boolFlags: new Set(),
    valueFlags: new Set([...GH_COMMON_VALUE_FLAGS, '-s', '--state', '-L', '--limit', '-l', '--label', '-A', '--author', '-a', '--assignee', '-m', '--milestone', '-S', '--search', '--mention']),
    maxPositional: 0,
  },
});

const BLOCKED_GIT_ENV_KEYS = new Set([
  'GIT_EXTERNAL_DIFF', 'GIT_DIFF_OPTS', 'GIT_PAGER', 'PAGER', 'GIT_SSH', 'GIT_SSH_COMMAND',
  'GIT_ASKPASS', 'SSH_ASKPASS', 'GIT_CONFIG', 'GIT_CONFIG_GLOBAL', 'GIT_CONFIG_SYSTEM',
  'GIT_CONFIG_PARAMETERS', 'GIT_CONFIG_COUNT', 'GIT_EXEC_PATH', 'GIT_TEMPLATE_DIR',
  'GIT_INDEX_FILE', 'GIT_DIR', 'GIT_WORK_TREE', 'GIT_COMMON_DIR', 'GIT_ALTERNATE_OBJECT_DIRECTORIES',
]);

/** @param {string} detail */
const okOut = (detail) => ({ ok: true, detail });
/** @param {string} detail */
const errOut = (detail) => ({ ok: false, detail });
/** @param {string} code @param {string} reason @returns {{ ok: false, code: string, reason: string }} */
const deny = (code, reason) => ({ ok: false, code, reason });

/** @param {unknown} rawArgs @returns {{ ok: true, args: string[] } | { ok: false, code: string, reason: string }} */
function normalizeArgList(rawArgs) {
  if (rawArgs === undefined || rawArgs === null) return { ok: true, args: /** @type {string[]} */ ([]) };
  if (!Array.isArray(rawArgs)) return deny('invalid_args', 'args must be an array of strings.');
  if (rawArgs.length > MAX_ARG_COUNT) return deny('too_many_args', `Too many arguments (max ${MAX_ARG_COUNT}).`);
  /** @type {string[]} */
  const out = [];
  for (const item of rawArgs) {
    if (typeof item !== 'string') return deny('invalid_args', 'Every argument must be a string.');
    if (!item || item.length > MAX_ARG_LENGTH) return deny('invalid_args', 'Argument is empty or exceeds max length.');
    if (/[\0\r\n]/u.test(item)) return deny('unsafe_argument', 'Argument contains illegal control characters.');
    out.push(item);
  }
  return { ok: true, args: out };
}

/** @param {string} token */
function flagBaseName(token) {
  const eq = token.indexOf('=');
  return eq >= 0 ? token.slice(0, eq) : token;
}

/** @param {string} token @param {string} subcommand @returns {{ ok: true } | { ok: false, code: string, reason: string }} */
function checkBlockedGitFlag(token, subcommand) {
  const base = flagBaseName(token);
  if (GIT_BLOCKED_FLAGS.has(base)) {
    return deny('disallowed_git_flag', `Git flag "${token}" is forbidden in read-only inspection.`);
  }
  if (/^-[cCox]/.test(token)) {
    return deny('disallowed_git_flag', `Git flag "${token}" is forbidden in read-only inspection.`);
  }
  if (subcommand === 'branch' && /^-[A-Za-z]+$/u.test(token) && /[dDmMcCfut]/.test(token.slice(1))) {
    return deny('disallowed_git_branch_write', `Write option "${token}" is forbidden for git branch inspection.`);
  }
  if (token.startsWith('--color=') && token !== '--color=never') {
    return deny('disallowed_git_flag', `Only --color=never is allowed, got "${token}".`);
  }
  return { ok: true };
}

/** @param {string} token @param {any} spec */
function isAllowedGitFlag(token, spec) {
  if (spec.boolFlags.has(token)) return 'bool';
  if (spec.valueFlags.has(token)) return 'value';
  if (spec.allowShortCount && /^-\d{1,4}$/u.test(token)) return 'bool';
  if (spec.prefixFlags.some((/** @type {string} */ prefix) => token.startsWith(prefix))) {
    if (token.startsWith('-U') && !/^-U\d{1,4}$/u.test(token)) return null;
    return 'bool';
  }
  return null;
}

/**
 * Validate a single flag token for `git <subcommand>` and consume its paired value if needed.
 * @param {string[]} args
 * @param {number} index
 * @param {string} sub
 * @param {any} spec
 * @returns {{ ok: true, tokens: string[], advance: number } | { ok: false, code: string, reason: string }}
 */
function parseGitFlagToken(args, index, sub, spec) {
  const token = args[index];
  const blocked = checkBlockedGitFlag(token, sub);
  if (!blocked.ok) return blocked;
  const kind = isAllowedGitFlag(token, spec);
  if (!kind) return deny('disallowed_git_flag', `Flag "${token}" is not permitted for read-only "git ${sub}".`);
  if (kind !== 'value') return { ok: true, tokens: [token], advance: 0 };
  const next = args[index + 1];
  if (!next || next.startsWith('-')) {
    return deny('missing_flag_value', `Flag "${token}" requires a non-flag value.`);
  }
  return { ok: true, tokens: [token, next], advance: 1 };
}

/**
 * @param {string} sub
 * @param {{ hasShowCurrent: boolean, hasListFlag: boolean, branchPositionalCount: number }} state
 * @returns {{ ok: true, prefix: string[] } | { ok: false, code: string, reason: string }}
 */
function finalizeBranchPrefix(sub, state) {
  if (sub !== 'branch') return { ok: true, prefix: [] };
  if (state.hasShowCurrent && state.branchPositionalCount > 0) {
    return deny('disallowed_git_branch_write', 'git branch --show-current does not accept positional arguments.');
  }
  const prefix = !state.hasShowCurrent && !state.hasListFlag ? ['--list'] : [];
  return { ok: true, prefix };
}

/**
 * @param {string[]} rawArgs
 * @param {string} sub
 * @param {any} spec
 * @returns {{ ok: true, validated: string[], state: { hasShowCurrent: boolean, hasListFlag: boolean, branchPositionalCount: number } } | { ok: false, code: string, reason: string }}
 */
function collectValidatedGitArgs(rawArgs, sub, spec) {
  /** @type {string[]} */
  const validated = [];
  const state = { hasShowCurrent: false, hasListFlag: false, branchPositionalCount: 0 };
  let afterDoubleDash = false;

  for (let i = 0; i < rawArgs.length; i += 1) {
    const token = rawArgs[i];
    if (token === '--') { afterDoubleDash = true; validated.push(token); continue; }
    if (afterDoubleDash || !token.startsWith('-')) {
      if (sub === 'branch') state.branchPositionalCount += 1;
      validated.push(token);
      continue;
    }
    const parsed = parseGitFlagToken(rawArgs, i, sub, spec);
    if (!parsed.ok) return parsed;
    if (token === '--show-current') state.hasShowCurrent = true;
    if (token === '--list' || token === '-l') state.hasListFlag = true;
    validated.push(...parsed.tokens);
    i += parsed.advance;
  }
  return { ok: true, validated, state };
}

/**
 * Validate and build a fixed read-only `git` argv array. Never invokes a shell.
 * @param {{ subcommand?: unknown, args?: unknown }} input
 * @returns {{ ok: true, argv: string[], subcommand: string } | { ok: false, code: string, reason: string }}
 */
export function buildReadonlyGitArgv(input = {}) {
  const sub = typeof input?.subcommand === 'string' ? input.subcommand.trim() : '';
  if (!ALLOWED_GIT_SUBCOMMANDS.includes(sub)) {
    return deny('disallowed_git_subcommand', `Subcommand "${sub}" is not in read-only allowlist (${ALLOWED_GIT_SUBCOMMANDS.join(', ')}).`);
  }
  const argCheck = normalizeArgList(input?.args);
  if (!argCheck.ok) return argCheck;

  const spec = /** @type {Record<string, any>} */ (GIT_SUBCOMMAND_SPEC)[sub];
  const collected = collectValidatedGitArgs(argCheck.args, sub, spec);
  if (!collected.ok) return collected;
  const branch = finalizeBranchPrefix(sub, collected.state);
  if (!branch.ok) return branch;

  return {
    ok: true,
    subcommand: sub,
    argv: [...FORCED_GIT_PREFIX, sub, ...spec.extraPrefix, ...branch.prefix, ...collected.validated],
  };
}

/**
 * Validate and build a fixed read-only `gh` argv array. Never invokes a shell.
 * @param {{ subcommand?: unknown, args?: unknown }} input
 * @returns {{ ok: true, argv: string[], subcommand: string, hasRepoFlag: boolean } | { ok: false, code: string, reason: string }}
 */
export function buildReadonlyGhArgv(input = {}) {
  const sub = typeof input?.subcommand === 'string' ? input.subcommand.trim().replace(/\s+/gu, ' ') : '';
  if (!ALLOWED_GH_SUBCOMMANDS.includes(sub)) {
    return deny('disallowed_gh_subcommand', `Subcommand "${sub}" is not in read-only allowlist (${ALLOWED_GH_SUBCOMMANDS.join(', ')}).`);
  }
  const argCheck = normalizeArgList(input?.args);
  if (!argCheck.ok) return argCheck;

  const spec = /** @type {Record<string, any>} */ (GH_SUBCOMMAND_SPEC)[sub];
  /** @type {string[]} */
  const validated = [];
  let positionalCount = 0;
  let hasRepoFlag = false;

  for (let i = 0; i < argCheck.args.length; i += 1) {
    const token = argCheck.args[i];
    if (!token.startsWith('-')) {
      positionalCount += 1;
      if (positionalCount > spec.maxPositional) {
        return deny('too_many_positional_args', `Too many positional arguments for "gh ${sub}".`);
      }
      validated.push(token);
      continue;
    }
    const base = flagBaseName(token);
    const hasInlineValue = token.includes('=');
    if (base === '-R' || base === '--repo') hasRepoFlag = true;
    if (spec.boolFlags.has(token)) {
      validated.push(token);
      continue;
    }
    if (spec.valueFlags.has(base)) {
      validated.push(token);
      if (!hasInlineValue) {
        const next = argCheck.args[i + 1];
        if (!next || next.startsWith('-')) {
          return deny('missing_flag_value', `Flag "${token}" requires a non-flag value.`);
        }
        validated.push(next);
        i += 1;
      }
      continue;
    }
    return deny('disallowed_gh_flag', `Flag "${token}" is not permitted for read-only "gh ${sub}".`);
  }

  return {
    ok: true,
    subcommand: sub,
    hasRepoFlag,
    argv: [...sub.split(' '), ...validated],
  };
}

/** @param {boolean} isGit */
function buildSanitizedScmEnv(isGit) {
  /** @type {Record<string, string>} */
  const env = {};
  for (const [k, v] of Object.entries(process.env)) {
    if (v === undefined) continue;
    if (isGit && BLOCKED_GIT_ENV_KEYS.has(k)) continue;
    env[k] = v;
  }
  if (isGit) {
    env.GIT_TERMINAL_PROMPT = '0';
    env.GCM_INTERACTIVE = 'never';
    env.GIT_OPTIONAL_LOCKS = '0';
    env.GIT_CONFIG_NOSYSTEM = '1';
    env.LC_ALL = 'C';
  } else {
    env.GH_PROMPT_DISABLED = '1';
    env.NO_COLOR = '1';
    env.GH_PAGER = 'cat';
    env.PAGER = 'cat';
  }
  return env;
}

/** @param {string} text @param {number} maxBytes */
function truncateOutput(text, maxBytes) {
  const str = String(text ?? '');
  if (Buffer.byteLength(str, 'utf8') <= maxBytes) return { text: str, truncated: false };
  return { text: `${str.slice(0, maxBytes)}\n...[truncated]`, truncated: true };
}

/** @param {string} cmd @param {string[]} argv @param {{ cwd?: string, isGit: boolean, timeoutMs: number, maxOutputBytes: number, execFile: any }} opts */
async function runReadonlyScmCommand(cmd, argv, opts) {
  const env = buildSanitizedScmEnv(opts.isGit);
  try {
    const res = await opts.execFile(cmd, argv, {
      ...(opts.cwd ? { cwd: opts.cwd } : {}),
      shell: false,
      windowsHide: true,
      timeout: opts.timeoutMs,
      maxBuffer: opts.maxOutputBytes * 2,
      env,
    });
    const out = truncateOutput(res?.stdout ?? '', opts.maxOutputBytes);
    const err = truncateOutput(res?.stderr ?? '', Math.min(32 * 1024, opts.maxOutputBytes));
    return okOut(JSON.stringify({ ok: true, command: cmd, argv, stdout: out.text, stderr: err.text, truncated: out.truncated }));
  } catch (/** @type {any} */ error) {
    const stderr = truncateOutput(error?.stderr ?? '', 8192).text;
    const msg = error?.message || String(error);
    return errOut(`${cmd} failed${error?.code !== undefined ? ` (${String(error.code)})` : ''}: ${stderr || msg}`);
  }
}

/**
 * Create the fixed-argv read-only SCM inspection tool definitions (`bot_git_inspect`, `bot_gh_inspect`).
 * Intended for mounting in `bot-tools-registry.js`.
 * @param {{
 *   getRuntime?: () => any,
 *   resolveCaller?: (runtime: any, exec: any) => any,
 *   execFile?: (cmd: string, args: string[], opts: Record<string, any>) => Promise<{ stdout: string, stderr: string }>,
 *   timeoutMs?: number,
 *   maxOutputBytes?: number,
 * }} [deps]
 */
export function createReadonlyScmTools(deps = {}) {
  const getRuntime = typeof deps.getRuntime === 'function' ? deps.getRuntime : () => null;
  const resolveCaller = typeof deps.resolveCaller === 'function' ? deps.resolveCaller : null;
  const execFile = typeof deps.execFile === 'function' ? deps.execFile : execFileAsync;
  const timeoutMs = Number(deps.timeoutMs) > 0 ? Number(deps.timeoutMs) : DEFAULT_TIMEOUT_MS;
  const maxOutputBytes = Number(deps.maxOutputBytes) > 0 ? Number(deps.maxOutputBytes) : DEFAULT_MAX_OUTPUT_BYTES;

  /** @param {any} exec @returns {{ ok: true, dshHome: string } | { ok: false, error: string }} */
  const resolveDshHome = (exec) => {
    const runtime = getRuntime();
    if (runtime && resolveCaller && !resolveCaller(runtime, exec)) {
      return { ok: false, error: 'Caller bot context unavailable.' };
    }
    return { ok: true, dshHome: typeof runtime?.dshHome === 'string' ? runtime.dshHome : '' };
  };

  return [
    {
      name: 'bot_git_inspect',
      description: 'Read-only Git repository inspection (status, log, diff, show, branch, rev-parse) with fixed safe argv and hooks disabled.',
      timeoutMs,
      parameters: {
        cwd: { type: 'string', description: 'Absolute path to target Git repository directory.', required: true },
        subcommand: { type: 'string', description: 'status | log | diff | show | branch | rev-parse.', required: true },
        args: { type: 'array', items: { type: 'string' }, description: 'Optional read-only flags and refs/pathspecs.' },
      },
      output: genericOutput,
      presentCall: () => ({ card: 'generic', title: 'bot_git_inspect', kind: 'other', content: [] }),
      /** @param {any} args @param {any} exec */
      async execute(args, exec) {
        const ctxCheck = resolveDshHome(exec);
        if (!ctxCheck.ok) return errOut(ctxCheck.error);
        const cwdCheck = validateWorkspaceBoundary(args?.cwd, { dshHome: ctxCheck.dshHome });
        if (!cwdCheck.ok) return errOut(`${cwdCheck.code}: ${cwdCheck.reason}`);
        const built = buildReadonlyGitArgv({ subcommand: args?.subcommand, args: args?.args });
        if (!built.ok) return errOut(`${built.code}: ${built.reason}`);
        return runReadonlyScmCommand('git', built.argv, {
          cwd: cwdCheck.canonicalPath, isGit: true, timeoutMs, maxOutputBytes, execFile,
        });
      },
    },
    {
      name: 'bot_gh_inspect',
      description: 'Read-only GitHub CLI inspection (pr view, pr list, pr checks, issue view, issue list) with fixed safe argv.',
      timeoutMs,
      parameters: {
        subcommand: { type: 'string', description: 'pr view | pr list | pr checks | issue view | issue list.', required: true },
        cwd: { type: 'string', description: 'Optional repository directory (required unless --repo/-R is passed).' },
        args: { type: 'array', items: { type: 'string' }, description: 'Optional read-only gh flags and PR/issue ref.' },
      },
      output: genericOutput,
      presentCall: () => ({ card: 'generic', title: 'bot_gh_inspect', kind: 'other', content: [] }),
      /** @param {any} args @param {any} exec */
      async execute(args, exec) {
        const ctxCheck = resolveDshHome(exec);
        if (!ctxCheck.ok) return errOut(ctxCheck.error);
        const built = buildReadonlyGhArgv({ subcommand: args?.subcommand, args: args?.args });
        if (!built.ok) return errOut(`${built.code}: ${built.reason}`);
        let safeCwd = '';
        if (args?.cwd !== undefined && args?.cwd !== null && String(args.cwd).trim()) {
          const cwdCheck = validateWorkspaceBoundary(args.cwd, { dshHome: ctxCheck.dshHome });
          if (!cwdCheck.ok) return errOut(`${cwdCheck.code}: ${cwdCheck.reason}`);
          safeCwd = cwdCheck.canonicalPath;
        } else if (!built.hasRepoFlag) {
          return errOut('missing_repo_context: Either cwd or --repo/-R is required for bot_gh_inspect.');
        }
        return runReadonlyScmCommand('gh', built.argv, {
          cwd: safeCwd || undefined, isGit: false, timeoutMs, maxOutputBytes, execFile,
        });
      },
    },
  ];
}
