/**
 * Shared shell-injection-free verification command parser, strict allowlist
 * validator, clean child env builder, Windows packaged-mode target resolver,
 * process-tree cleanup, and bounded UTF-8 head+tail subprocess runner.
 */
import { execFile, spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { withinPath } from './path-guard.mjs';

export const MAX_VERIFY_CMD_LENGTH = 2_000;
export const MAX_VERIFY_ARGS = 64;
export const VERIFY_DEFAULT_TIMEOUT_MS = 120_000;
export const MAX_CAPTURE_BYTES = 64 * 1024;
export const EVIDENCE_TAIL_CHARS = 1_600;

export const FORBIDDEN_VERIFY_SHELL_EXECUTABLES = Object.freeze(new Set([
  'sh', 'bash', 'zsh', 'dash', 'ash', 'fish', 'ksh', 'csh', 'tcsh',
  'cmd', 'cmd.exe', 'command.com', 'powershell', 'powershell.exe', 'pwsh', 'pwsh.exe',
  'wsl', 'wsl.exe', 'wscript', 'wscript.exe', 'cscript', 'cscript.exe', 'mshta', 'mshta.exe',
]));

const UNQUOTED_SHELL_META_RE = /[;&|`$()<>~!*?{}\r\n]/u;
const DOUBLE_QUOTED_EXPANSION_RE = /[`]|\$\(|\$\{/u;
const BARE_COMMAND_RE = /^[A-Za-z0-9][A-Za-z0-9_-]*(?:\.exe)?$/u;
const SAFE_SCRIPT_RE = /^[A-Za-z0-9:._-]{1,64}$/u;
const SAFE_WIN_CMD_ARG_RE = /^[A-Za-z0-9._/:\\=@+-]+$/u;
const UNSAFE_WIN_CMD_PATH_RE = /["\r\n\0%!^&|<>()]/u;

const NODE_TEST_REPORTERS = Object.freeze(new Set(['spec', 'tap', 'dot', 'junit', 'lcov']));
const JS_RUNNER_REPORTERS = Object.freeze(new Set([
  'default', 'verbose', 'dot', 'tap', 'spec', 'json', 'junit',
  'basic', 'compact', 'stylish', 'min', 'nyan', 'list',
]));
const PKG_MGR_FORBIDDEN = Object.freeze(new Set([
  '--script-shell', '--shell', '--userconfig', '--globalconfig', '--registry',
  '--onload-script', '--node-options', '--prefix', '-c', '--cwd', '--dir',
  '--require', '-r', '--import', '--loader', '--experimental-loader',
  '--eval', '-e', '--print', '-p', '--preload', '--config', '--filter-dir',
]));
const NODE_FORBIDDEN = Object.freeze(new Set([
  '-e', '--eval', '-p', '--print', '-r', '--require', '--import', '--loader',
  '--experimental-loader', '--input-type', '-i', '--interactive', '--watch',
  '--watch-path', '--permission', '--experimental-permission',
  '--test-reporter-destination', '--test-global-setup',
]));
const JS_TOOL_FORBIDDEN = Object.freeze(new Set([
  '-c', '--config', '--setupfiles', '--setupfilesafterenv', '--setup-files',
  '--globalsetup', '--globalteardown', '--global-setup', '--global-teardown',
  '--runner', '--transform', '--resolver', '--plugin', '--plugins',
  '--rulesdir', '--rules-dir', '-r', '--require', '--import', '--loader',
  '--experimental-loader', '--dir', '--root', '--outdir', '--outfile',
  '--out-dir', '--out-file', '--declarationdir', '--tsbuildinfofile', '-w', '--watch',
]));
const LINT_WRITE_FORBIDDEN = Object.freeze(new Set(['--fix', '--fix-dry-run', '--write', '--unsafe', '--output-file', '-o']));
const PY_FORBIDDEN = Object.freeze(new Set([
  '-c', '--config', '--config-file', '--confcutdir', '--rootdir',
  '-o', '--override-ini', '-p', '--python-executable', '--basetemp',
  '--pyargs', '--cache-dir', '--output-file', '--fix', '--unsafe-fixes',
]));
const CARGO_FORBIDDEN = Object.freeze(new Set(['--config', '-z', '--manifest-path', '--target-dir', '--out-dir']));
const GO_FORBIDDEN = Object.freeze(new Set([
  '-exec', '--exec', '-toolexec', '--toolexec', '-overlay', '--overlay',
  '-modfile', '--modfile', '-o', '--o', '-c', '--c', '-vettool', '--vettool', '-pkgdir', '--pkgdir',
]));
const DOTNET_FORBIDDEN = Object.freeze(new Set(['-p', '--property', '-o', '--output', '--artifacts-path', '-t', '--target']));
const NON_PATH_VALUE_FLAGS = Object.freeze(new Set([
  '-t', '--test-name-pattern', '-g', '--grep', '-k', '-run', '--run', '--filter',
  '--test-concurrency', '--test-shard', '--timeout', '--maxworkers', '--max-workers',
  '-j', '--jobs', '--package', '--features', '--test', '--bin', '--count', '--race',
]));

export const ALLOWED_VERIFY_EXECUTABLES = Object.freeze(new Set([
  'npm', 'pnpm', 'yarn', 'bun', 'node', 'vitest', 'jest', 'mocha', 'tsc', 'eslint', 'biome',
  'pytest', 'ruff', 'mypy', 'python', 'python3', 'cargo', 'go', 'dotnet',
]));

export const VERIFY_ENV_ALLOWLIST = Object.freeze(new Set([
  'PATH', 'PATHEXT', 'SYSTEMROOT', 'WINDIR', 'COMSPEC', 'SYSTEMDRIVE',
  'HOME', 'USERPROFILE', 'HOMEDRIVE', 'HOMEPATH', 'TMPDIR', 'TMP', 'TEMP',
  'LANG', 'LC_ALL', 'LC_CTYPE', 'TZ', 'TERM', 'COLORTERM', 'NO_COLOR', 'FORCE_COLOR', 'CI',
  'NODE_ENV', 'NODE_EXTRA_CA_CERTS', 'NPM_CONFIG_CACHE', 'NPM_CONFIG_PREFIX', 'PNPM_HOME',
  'GOPATH', 'GOROOT', 'CARGO_HOME', 'RUSTUP_HOME', 'VIRTUAL_ENV', 'JAVA_HOME', 'DOTNET_ROOT',
  'XDG_CACHE_HOME', 'XDG_CONFIG_HOME', 'XDG_DATA_HOME',
  'APPDATA', 'LOCALAPPDATA', 'PROGRAMFILES', 'PROGRAMFILES(X86)', 'COMMONPROGRAMFILES',
  'NUMBER_OF_PROCESSORS', 'PROCESSOR_ARCHITECTURE', 'HTTP_PROXY', 'HTTPS_PROXY', 'NO_PROXY',
]));

const SENSITIVE_ENV_KEY_RE = /KEY|PASSWORD|PASSWD|SECRET|TOKEN|CREDENTIAL|AUTH|COOKIE|PRIVATE/i;
const BLOCKED_ENV_PREFIXES = Object.freeze(['DSH_', 'WISLE_', 'OPENAI_', 'ANTHROPIC_', 'DEEPSEEK_', 'AWS_', 'GITHUB_', 'GH_']);

function isBlockedEnvKey(/** @type {string} */ key) {
  const upper = String(key || '').toUpperCase();
  return !upper || SENSITIVE_ENV_KEY_RE.test(upper) || BLOCKED_ENV_PREFIXES.some((p) => upper.startsWith(p));
}

function normalizeAllowKeys(/** @type {Iterable<string> | undefined} */ allowKeys) {
  const extra = new Set();
  if (allowKeys) {
    for (const key of allowKeys) {
      const upper = String(key || '').trim().toUpperCase();
      if (upper) extra.add(upper);
    }
  }
  return extra;
}

/** Construct an allowlisted, secret-scrubbed environment for verification subprocesses. */
export function buildVerifyChildEnv(/** @type {Record<string, string | undefined>} */ baseEnv = process.env, /** @type {Record<string, string | undefined> | undefined} */ overrides = undefined, /** @type {{ allowKeys?: Iterable<string> }} */ options = {}) {
  const extra = normalizeAllowKeys(options?.allowKeys);
  /** @type {Record<string, string>} */
  const env = {};
  if (baseEnv && typeof baseEnv === 'object') {
    for (const [key, value] of Object.entries(baseEnv)) {
      if (typeof value !== 'string') continue;
      const upper = key.toUpperCase();
      if ((!VERIFY_ENV_ALLOWLIST.has(upper) && !extra.has(upper)) || (isBlockedEnvKey(key) && !extra.has(upper))) continue;
      env[key] = value;
    }
  }
  if (overrides && typeof overrides === 'object') {
    for (const [key, value] of Object.entries(overrides)) {
      const upper = key.toUpperCase();
      if (value === undefined) { delete env[key]; continue; }
      if (typeof value !== 'string' || (isBlockedEnvKey(key) && !extra.has(upper))) continue;
      env[key] = value;
    }
  }
  env.GIT_TERMINAL_PROMPT = '0';
  return env;
}

/** @returns {{ ok: true, tokens: string[] } | { ok: false, error: string }} */
function scanVerifyCommandTokens(/** @type {string} */ cmd) {
  const tokens = [];
  let current = '';
  let hasToken = false;
  let quote = '';
  for (let i = 0; i < cmd.length; i += 1) {
    const ch = cmd[i];
    if (quote === "'") {
      if (ch === "'") quote = '';
      else current += ch;
      continue;
    }
    if (quote === '"') {
      if (ch === '\\' && (cmd[i + 1] === '"' || cmd[i + 1] === '\\')) {
        current += cmd[i + 1];
        i += 1;
      } else if (ch === '"') {
        quote = '';
      } else {
        const pair = ch === '$' ? `${ch}${cmd[i + 1] ?? ''}` : ch;
        if (DOUBLE_QUOTED_EXPANSION_RE.test(pair)) {
          return { ok: false, error: `Verification command contains forbidden shell expansion "${pair}" inside double quotes.` };
        }
        current += ch;
      }
      continue;
    }
    if (/\s/u.test(ch)) {
      if (hasToken) { tokens.push(current); current = ''; hasToken = false; }
      continue;
    }
    if (ch === "'" || ch === '"') { quote = ch; hasToken = true; continue; }
    if (UNQUOTED_SHELL_META_RE.test(ch)) {
      return { ok: false, error: `Verification command contains forbidden shell operator "${ch}".` };
    }
    current += ch;
    hasToken = true;
  }
  if (quote !== '') return { ok: false, error: 'Verification command has an unclosed quote.' };
  if (hasToken) tokens.push(current);
  return { ok: true, tokens };
}

function splitFlag(/** @type {string} */ token) {
  const eq = token.indexOf('=');
  return eq === -1 ? { name: token, value: null } : { name: token.slice(0, eq), value: token.slice(eq + 1) };
}

function validateSafeRelativePathArg(/** @type {string} */ arg) {
  if (!arg) return 'Verification argument path cannot be empty.';
  if (arg.startsWith('/') || arg.startsWith('\\') || /^[A-Za-z]:/u.test(arg)) {
    return `Verification argument "${arg}" must be a relative path inside the workspace.`;
  }
  if (arg.includes(':')) return `Verification argument "${arg}" must not contain ":" (Windows ADS or drive prefix).`;
  if (arg.split(/[\\/]+/).some((part) => part === '..')) {
    return `Verification argument "${arg}" must not contain path traversal ("..").`;
  }
  return '';
}

/** @returns {{ ok: true, bare: string } | { ok: false, error: string }} */
function validateExecutable(/** @type {string} */ executable) {
  if (!executable) return { ok: false, error: 'Verification command executable is missing.' };
  if (/[\\/]/u.test(executable) || executable.includes(':') || executable.includes('..')) {
    return { ok: false, error: `Verification command executable "${executable}" must be a bare allowlisted command name without paths.` };
  }
  const lower = executable.toLowerCase();
  const bare = lower.replace(/\.exe$/u, '');
  if (FORBIDDEN_VERIFY_SHELL_EXECUTABLES.has(lower) || FORBIDDEN_VERIFY_SHELL_EXECUTABLES.has(bare)) {
    return { ok: false, error: `Direct shell interpreter "${lower}" is not allowed as verifyCmd.` };
  }
  if (!BARE_COMMAND_RE.test(executable) || !ALLOWED_VERIFY_EXECUTABLES.has(bare)) {
    return { ok: false, error: `Verification executable "${executable}" is not in the strict allowlist.` };
  }
  return { ok: true, bare };
}

/** @param {string} bare @param {string[]} args @param {number} startIdx @param {{ forbidden: ReadonlySet<string>, allowDoubleDash?: boolean, checkToken?: (token: string) => string, checkFlag?: (name: string, lower: string, value: string | null, nextArg: string | undefined) => { error?: string, consumeNext?: boolean } }} spec */
function validateArgsLoop(bare, args, startIdx, spec) {
  let skipNextPath = false;
  for (let i = startIdx; i < args.length; i += 1) {
    const token = args[i];
    if (spec.allowDoubleDash && token === '--') continue;
    if (skipNextPath) { skipNextPath = false; continue; }
    const tokenErr = spec.checkToken?.(token);
    if (tokenErr) return tokenErr;
    if (token.startsWith('-')) {
      const { name, value } = splitFlag(token);
      const lower = name.toLowerCase();
      if (spec.forbidden.has(lower)) return `Flag "${name}" is not allowed for "${bare}" verification commands.`;
      const checked = spec.checkFlag?.(name, lower, value, args[i + 1]);
      if (checked?.error) return checked.error;
      if (checked?.consumeNext) { i += 1; continue; }
      if (value === null && NON_PATH_VALUE_FLAGS.has(lower)) skipNextPath = true;
      continue;
    }
    const pathErr = validateSafeRelativePathArg(token);
    if (pathErr) return pathErr;
  }
  return '';
}

/** @param {string} name @param {string} lower @param {string | null} value @param {string | undefined} nextArg */
function checkNodeFlag(name, lower, value, nextArg) {
  if (
    lower.startsWith('--inspect') || lower.startsWith('--env-file') || lower.startsWith('--allow-')
    || lower.startsWith('--test-global-setup') || (/^-[epri]/u.test(name) && name !== '-v')
  ) {
    return { error: `Flag "${name}" is not allowed for node verification commands.` };
  }
  if (lower === '--test-reporter') {
    const rep = value ?? nextArg ?? '';
    if (!NODE_TEST_REPORTERS.has(rep)) return { error: `Unsupported node --test-reporter "${rep}".` };
    return { consumeNext: value === null };
  }
  return {};
}

/** @param {string} bare @param {string[]} args */
function validatePackageManagerSpec(bare, args) {
  const allowedSubs = bare === 'npm'
    ? new Set(['test', 't', 'run', 'run-script'])
    : bare === 'pnpm' ? new Set(['test', 't', 'run']) : new Set(['test', 'run']);
  const sub = args[0] || '';
  if (!allowedSubs.has(sub)) return `"${bare}" only allows ${[...allowedSubs].join('/')} subcommands in verifyCmd.`;
  let startIdx = 1;
  if (sub === 'run' || sub === 'run-script') {
    const script = args[1] || '';
    if (!script || script.startsWith('-') || !SAFE_SCRIPT_RE.test(script)) {
      return `"${bare} ${sub}" requires a safe package script name.`;
    }
    startIdx = 2;
  }
  return validateArgsLoop(bare, args, startIdx, {
    forbidden: PKG_MGR_FORBIDDEN,
    allowDoubleDash: true,
    checkFlag: (name) => (/^-[cerp]/i.test(name) ? { error: `Flag "${name}" is not allowed for "${bare}".` } : {}),
  });
}

/** @param {string} bare @param {string[]} args */
function validateJsToolSpec(bare, args) {
  const isLinter = bare === 'eslint' || bare === 'biome';
  if (bare === 'biome' && args[0] && !new Set(['check', 'lint', 'ci']).has(args[0])) {
    return 'biome verifyCmd only allows check, lint, or ci.';
  }
  return validateArgsLoop(bare, args, 0, {
    forbidden: JS_TOOL_FORBIDDEN,
    checkFlag: (name, lower, value, nextArg) => {
      if (isLinter && LINT_WRITE_FORBIDDEN.has(lower)) {
        return { error: `Flag "${name}" is not allowed for "${bare}" verification commands.` };
      }
      if (lower === '--reporter' || lower === '--reporters') {
        const rep = value ?? nextArg ?? '';
        if (!JS_RUNNER_REPORTERS.has(rep)) return { error: `Custom reporter "${rep}" is not allowed for "${bare}".` };
        return { consumeNext: value === null };
      }
      return {};
    },
  });
}

/** @param {string} bare @param {string[]} args */
function validatePythonSpec(bare, args) {
  let startIdx = 0;
  if (bare === 'python' || bare === 'python3') {
    if (args[0] !== '-m' || (args[1] !== 'pytest' && args[1] !== 'unittest')) {
      return `"${bare}" verifyCmd only allows "-m pytest" or "-m unittest".`;
    }
    startIdx = 2;
  } else if (bare === 'ruff' && args[0] && args[0] !== 'check' && !args[0].startsWith('-')) {
    return 'ruff verifyCmd only allows "check".';
  }
  return validateArgsLoop(bare, args, startIdx, {
    forbidden: PY_FORBIDDEN,
    checkFlag: (name) => (/^-[cop]/u.test(name) ? { error: `Flag "${name}" is not allowed for "${bare}".` } : {}),
  });
}

/** @param {string[]} args */
function validateCargoSpec(args) {
  const sub = args[0] || '';
  if (!new Set(['test', 'check', 'clippy', 'fmt', 'bench']).has(sub)) {
    return 'cargo verifyCmd only allows test, check, clippy, fmt --check, or bench --no-run.';
  }
  if (sub === 'fmt' && !args.slice(1).includes('--check')) return 'cargo fmt verifyCmd requires --check.';
  if (sub === 'bench' && !args.slice(1).includes('--no-run')) return 'cargo bench verifyCmd requires --no-run.';
  return validateArgsLoop('cargo', args, 1, {
    forbidden: CARGO_FORBIDDEN,
    allowDoubleDash: true,
    checkFlag: (name) => (name.startsWith('-Z') ? { error: `Flag "${name}" is not allowed for cargo.` } : {}),
  });
}

/** @param {string[]} args */
function validateDotnetSpec(args) {
  const sub = args[0] || '';
  if (!new Set(['test', 'build']).has(sub)) return 'dotnet verifyCmd only allows test or build.';
  return validateArgsLoop('dotnet', args, 1, {
    forbidden: DOTNET_FORBIDDEN,
    checkToken: (token) => (/^(?:\/|-)(?:p|property|t):/iu.test(token) || token.toLowerCase().startsWith('--property:')
      ? `MSBuild property/target flag "${token}" is not allowed for dotnet verification commands.`
      : ''),
  });
}

/** @param {string} bare @param {string[]} args */
function validateCommandSpec(bare, args) {
  if (bare === 'npm' || bare === 'pnpm' || bare === 'yarn' || bare === 'bun') return validatePackageManagerSpec(bare, args);
  if (bare === 'node') {
    if (!new Set(['--test', '--check', '-v', '--version']).has(args[0] || '')) {
      return 'node verifyCmd only allows --test, --check, -v, or --version as the first argument.';
    }
    return validateArgsLoop('node', args, 1, { forbidden: NODE_FORBIDDEN, checkFlag: checkNodeFlag });
  }
  if (new Set(['vitest', 'jest', 'mocha', 'tsc', 'eslint', 'biome']).has(bare)) return validateJsToolSpec(bare, args);
  if (new Set(['pytest', 'ruff', 'mypy', 'python', 'python3']).has(bare)) return validatePythonSpec(bare, args);
  if (bare === 'cargo') return validateCargoSpec(args);
  if (bare === 'go') {
    if (!new Set(['test', 'vet', 'build']).has(args[0] || '')) return 'go verifyCmd only allows test, vet, or build.';
    return validateArgsLoop('go', args, 1, { forbidden: GO_FORBIDDEN });
  }
  if (bare === 'dotnet') return validateDotnetSpec(args);
  return `Verification executable "${bare}" is not in the strict allowlist.`;
}

/** @returns {{ ok: true, tokens: string[] } | { ok: false, error: string }} */
function tokenizeVerifyInput(/** @type {unknown} */ verifyCmd) {
  if (Array.isArray(verifyCmd)) {
    if (verifyCmd.length === 0) return { ok: false, error: 'Verification command cannot be empty.' };
    if (verifyCmd.length > MAX_VERIFY_ARGS + 1) return { ok: false, error: `Verification command exceeds ${MAX_VERIFY_ARGS} arguments.` };
    const tokens = [];
    let totalLen = 0;
    for (const rawPart of verifyCmd) {
      if (typeof rawPart !== 'string') return { ok: false, error: 'Every argument in verifyCmd must be a string.' };
      if (/[\0\r\n]/u.test(rawPart)) return { ok: false, error: 'Verification command must not contain control or newline characters.' };
      totalLen += rawPart.length + 1;
      tokens.push(rawPart);
    }
    return totalLen > MAX_VERIFY_CMD_LENGTH
      ? { ok: false, error: `Verification command exceeds ${MAX_VERIFY_CMD_LENGTH} characters.` }
      : { ok: true, tokens };
  }
  const cmd = typeof verifyCmd === 'string' ? verifyCmd.trim() : '';
  if (!cmd) return { ok: false, error: 'Verification command cannot be empty.' };
  if (cmd.length > MAX_VERIFY_CMD_LENGTH) return { ok: false, error: `Verification command exceeds ${MAX_VERIFY_CMD_LENGTH} characters.` };
  if (/[\0\r\n]/u.test(cmd)) return { ok: false, error: 'Verification command must not contain control or newline characters.' };
  return scanVerifyCommandTokens(cmd);
}

/** @returns {{ ok: true, file: string, args: string[], argv: string[] } | { ok: false, error: string }} */
export function parseAndValidateVerifyCommand(/** @type {unknown} */ verifyCmd) {
  const tokenized = tokenizeVerifyInput(verifyCmd);
  if (!tokenized.ok) return { ok: false, error: tokenized.error };
  const { tokens } = tokenized;
  if (tokens.length === 0 || !tokens[0]) return { ok: false, error: 'Verification command executable is missing.' };
  if (tokens.length > MAX_VERIFY_ARGS + 1) return { ok: false, error: `Verification command exceeds ${MAX_VERIFY_ARGS} arguments.` };
  const exeCheck = validateExecutable(tokens[0]);
  if (!exeCheck.ok) return { ok: false, error: exeCheck.error };
  const args = tokens.slice(1);
  const specError = validateCommandSpec(exeCheck.bare, args);
  if (specError) return { ok: false, error: specError };
  return { ok: true, file: exeCheck.bare, args, argv: [exeCheck.bare, ...args] };
}

function isRegularFile(/** @type {string} */ candidate) {
  try { return fs.statSync(candidate).isFile(); } catch { return false; }
}

function getWindowsPathDirs(/** @type {Record<string, string | undefined> | undefined} */ env) {
  const raw = env?.PATH ?? env?.Path ?? env?.path ?? '';
  return raw ? String(raw).split(';').map((d) => d.trim().replace(/^"|"$/g, '')).filter(Boolean) : [];
}

/** Resolve real `node.exe` from `PATH`, or Electron `ELECTRON_RUN_AS_NODE=1` in packaged Electron. */
export function resolveNodeRunner(/** @type {Record<string, string | undefined>} */ env, /** @type {{ isElectron?: boolean, execPath?: string }} */ opts = {}) {
  for (const dir of getWindowsPathDirs(env)) {
    const candidate = path.join(dir, 'node.exe');
    if (isRegularFile(candidate)) return { nodeExe: candidate, extraEnv: {} };
  }
  const isElectron = opts.isElectron ?? Boolean(process.versions?.electron);
  const execPath = opts.execPath ?? process.execPath;
  return isElectron
    ? { nodeExe: execPath, extraEnv: { ELECTRON_RUN_AS_NODE: '1', ELECTRON_NO_ASAR: '1' } }
    : { nodeExe: execPath, extraEnv: { ELECTRON_RUN_AS_NODE: undefined } };
}

/** @param {string} cmdPath */
function extractJsEntryFromCmdShim(cmdPath) {
  let fd;
  try {
    fd = fs.openSync(cmdPath, 'r');
    const buf = Buffer.alloc(8192);
    const bytesRead = fs.readSync(fd, buf, 0, buf.length, 0);
    const text = buf.subarray(0, bytesRead).toString('utf8');
    const match = /"(?:%~dp0|%dp0%)[\\/]*([^"\r\n]+?\.(?:m?js|cjs))"/iu.exec(text)
      ?? /(?:%~dp0|%dp0%)[\\/]*([^\s"'\r\n]+?\.(?:m?js|cjs))/iu.exec(text);
    if (!match?.[1]) return null;
    const cmdDir = path.dirname(cmdPath);
    const resolved = path.resolve(cmdDir, match[1].replace(/^[\\/]+/u, '').replaceAll('\\', path.sep));
    const anchor = path.basename(cmdDir).toLowerCase() === '.bin' ? path.dirname(cmdDir) : cmdDir;
    return withinPath(anchor, resolved) && isRegularFile(resolved) ? resolved : null;
  } catch {
    return null;
  } finally {
    if (fd !== undefined) {
      try { fs.closeSync(fd); } catch { /* Best-effort close of .cmd shim descriptor. */ }
    }
  }
}

/** @param {string} dir @param {Record<string, string | undefined>} env @param {{ isElectron?: boolean, execPath?: string }} [opts] */
function resolveNodeForDir(dir, env, opts) {
  const siblingNode = path.join(dir, 'node.exe');
  return isRegularFile(siblingNode) ? { nodeExe: siblingNode, extraEnv: {} } : resolveNodeRunner(env, opts);
}

/** @param {string} cmdPath @param {string[]} args @param {Record<string, string | undefined>} env */
function buildSafeComspecFallback(cmdPath, args, env) {
  if (UNSAFE_WIN_CMD_PATH_RE.test(cmdPath)) {
    throw Object.assign(new Error(`Unsafe Windows .cmd wrapper path: ${cmdPath}`), { code: 'invalid_verify_command' });
  }
  for (const arg of args) {
    if (!SAFE_WIN_CMD_ARG_RE.test(arg)) {
      throw Object.assign(new Error(`Argument "${arg}" cannot be passed safely to non-JS Windows .cmd wrapper "${cmdPath}".`), { code: 'invalid_verify_command' });
    }
  }
  const comspec = env?.COMSPEC || env?.ComSpec || 'cmd.exe';
  const quotedCmd = `"${cmdPath}"${args.length ? ` ${args.join(' ')}` : ''}`;
  return { file: comspec, args: ['/d', '/s', '/c', `"${quotedCmd}"`], extraEnv: {}, windowsVerbatimArguments: true };
}

/** @param {string} lower @param {string} dir @param {string[]} args @param {Record<string, string | undefined>} env @param {{ isElectron?: boolean, execPath?: string }} [opts] */
function tryResolveInPathDir(lower, dir, args, env, opts) {
  const exeCandidate = path.join(dir, `${lower}.exe`);
  if (isRegularFile(exeCandidate)) return { target: { file: exeCandidate, args, extraEnv: {} } };
  if (lower === 'npm') {
    const npmCli = path.join(dir, 'node_modules', 'npm', 'bin', 'npm-cli.js');
    if (isRegularFile(npmCli)) {
      const r = resolveNodeForDir(dir, env, opts);
      return { target: { file: r.nodeExe, args: [npmCli, ...args], extraEnv: r.extraEnv } };
    }
  }
  if (lower === 'pnpm') {
    for (const rel of ['pnpm.cjs', 'pnpm.mjs']) {
      const pnpmCli = path.join(dir, 'node_modules', 'pnpm', 'bin', rel);
      if (isRegularFile(pnpmCli)) {
        const r = resolveNodeForDir(dir, env, opts);
        return { target: { file: r.nodeExe, args: [pnpmCli, ...args], extraEnv: r.extraEnv } };
      }
    }
  }
  const cmdCandidate = path.join(dir, `${lower}.cmd`);
  if (isRegularFile(cmdCandidate)) {
    const jsEntry = extractJsEntryFromCmdShim(cmdCandidate);
    if (jsEntry) {
      const r = resolveNodeForDir(dir, env, opts);
      return { target: { file: r.nodeExe, args: [jsEntry, ...args], extraEnv: r.extraEnv } };
    }
    return { fallbackCmd: cmdCandidate };
  }
  return {};
}

/** Resolve Windows verification executables without `cmd.exe` or Node 24 `.cmd` EINVAL. */
export function resolveWindowsSpawnTarget(/** @type {string} */ file, /** @type {string[]} */ args, /** @type {{ cwd: string, env: Record<string, string | undefined>, execPath?: string, isElectron?: boolean, resourcesPath?: string }} */ options) {
  const lower = file.toLowerCase();
  const { cwd, env } = options;
  let fallbackCmd = '';

  const localBin = path.join(cwd, 'node_modules', '.bin');
  const localExe = path.join(localBin, `${lower}.exe`);
  if (isRegularFile(localExe)) return { file: localExe, args, extraEnv: {} };
  const localCmd = path.join(localBin, `${lower}.cmd`);
  if (isRegularFile(localCmd)) {
    const jsEntry = extractJsEntryFromCmdShim(localCmd);
    if (jsEntry) {
      const r = resolveNodeRunner(env, options);
      return { file: r.nodeExe, args: [jsEntry, ...args], extraEnv: r.extraEnv };
    }
    fallbackCmd = localCmd;
  }
  for (const dir of getWindowsPathDirs(env)) {
    const hit = tryResolveInPathDir(lower, dir, args, env, options);
    if (hit.target) return hit.target;
    if (!fallbackCmd && hit.fallbackCmd) fallbackCmd = hit.fallbackCmd;
  }
  if (lower === 'node') {
    const r = resolveNodeRunner(env, options);
    return { file: r.nodeExe, args, extraEnv: r.extraEnv };
  }
  if (lower === 'pnpm') {
    const resourcesPath = options.resourcesPath ?? /** @type {any} */ (process).resourcesPath ?? '';
    const fallbacks = [
      resourcesPath ? path.join(resourcesPath, 'pnpm', 'bin', 'pnpm.mjs') : '',
      path.join(cwd, 'node_modules', 'pnpm', 'bin', 'pnpm.mjs'),
      path.join(cwd, 'node_modules', 'pnpm', 'bin', 'pnpm.cjs'),
    ].filter(Boolean);
    for (const candidate of fallbacks) {
      if (isRegularFile(candidate)) {
        const r = resolveNodeRunner(env, options);
        return { file: r.nodeExe, args: [candidate, ...args], extraEnv: r.extraEnv };
      }
    }
  }
  return fallbackCmd ? buildSafeComspecFallback(fallbackCmd, args, env) : { file, args, extraEnv: {} };
}

/** @param {Buffer} buf */
function trimIncompleteUtf8Tail(buf) {
  if (buf.length === 0) return buf;
  let start = buf.length - 1;
  const minIdx = Math.max(0, buf.length - 4);
  while (start > minIdx && (buf[start] & 0xc0) === 0x80) start -= 1;
  const lead = buf[start];
  let expected = 1;
  if (lead < 0x80) expected = 1;
  else if ((lead & 0xe0) === 0xc0) expected = 2;
  else if ((lead & 0xf0) === 0xe0) expected = 3;
  else if ((lead & 0xf8) === 0xf0) expected = 4;
  else return buf.subarray(0, start);
  return (buf.length - start) < expected ? buf.subarray(0, start) : buf;
}

/** @param {Buffer} buf */
function trimLeadingUtf8Continuations(buf) {
  let offset = 0;
  const maxSkip = Math.min(buf.length, 4);
  while (offset < maxSkip && (buf[offset] & 0xc0) === 0x80) offset += 1;
  return offset > 0 ? buf.subarray(offset) : buf;
}

/** Bounded UTF-8 byte capture: full up to `maxBytes`, then head 25% + rolling tail 75%. */
export function createHeadTailByteBuffer(maxBytes = MAX_CAPTURE_BYTES) {
  const limit = Math.max(256, Math.floor(maxBytes));
  const headLimit = Math.floor(limit * 0.25);
  const tailLimit = limit - headLimit;
  /** @type {Buffer[]} */
  const fullChunks = [];
  let totalBytes = 0;
  let overflowed = false;
  let headBuf = Buffer.alloc(0);
  /** @type {Buffer[]} */
  let tailChunks = [];
  let tailBytes = 0;

  const compactTail = () => {
    if (tailBytes <= tailLimit) return;
    const joined = Buffer.concat(tailChunks, tailBytes);
    const sliced = Buffer.from(joined.subarray(joined.length - tailLimit));
    tailChunks = [sliced];
    tailBytes = sliced.length;
  };
  /** @param {Buffer | string | null | undefined} chunk */
  const push = (chunk) => {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk ?? ''), 'utf8');
    if (buf.length === 0) return;
    totalBytes += buf.length;
    if (!overflowed) {
      fullChunks.push(buf);
      if (totalBytes <= limit) return;
      const joined = Buffer.concat(fullChunks, totalBytes);
      fullChunks.length = 0;
      overflowed = true;
      headBuf = Buffer.from(joined.subarray(0, headLimit));
      const tailSlice = Buffer.from(joined.subarray(Math.max(headLimit, joined.length - tailLimit)));
      tailChunks = [tailSlice];
      tailBytes = tailSlice.length;
      return;
    }
    tailChunks.push(buf);
    tailBytes += buf.length;
    if (tailBytes > tailLimit * 2) compactTail();
  };
  const toString = () => {
    if (!overflowed) return Buffer.concat(fullChunks, totalBytes).toString('utf8');
    compactTail();
    const rawTail = tailChunks.length === 1 ? tailChunks[0] : Buffer.concat(tailChunks, tailBytes);
    const cleanHead = trimIncompleteUtf8Tail(headBuf);
    const cleanTail = trimLeadingUtf8Continuations(rawTail);
    const omitted = Math.max(0, totalBytes - cleanHead.length - cleanTail.length);
    return `${cleanHead.toString('utf8')}\n... [truncated ${omitted} bytes] ...\n${cleanTail.toString('utf8')}`;
  };
  return { push, toString, get totalBytes() { return totalBytes; } };
}

/** @param {number} target @param {NodeJS.Signals | number} signal */
function trySignalTarget(target, signal) {
  try { process.kill(target, signal); return true; } catch (/** @type {any} */ err) { return err?.code !== 'ESRCH'; }
}

/** @param {number} pid @param {number} timeoutMs */
async function waitPidDead(pid, timeoutMs) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const alive = process.platform === 'win32'
      ? trySignalTarget(pid, 0)
      : (trySignalTarget(pid, 0) || trySignalTarget(-pid, 0));
    if (!alive) return true;
    await new Promise((r) => setTimeout(r, 50));
  }
  return false;
}

/** @param {import('node:child_process').ChildProcess} child */
async function terminateProcessTree(child) {
  const pid = child.pid;
  if (!Number.isInteger(pid) || !pid || pid <= 0) return;
  if (process.platform === 'win32') {
    await /** @type {Promise<void>} */ (new Promise((resolve) => {
      // eslint-disable-next-line no-restricted-syntax -- zero-dependency vendored ESM package cannot import src/shared/process-tree.js
      execFile('taskkill', ['/pid', String(pid), '/T', '/F'], { windowsHide: true, timeout: 8_000 }, () => resolve());
    }));
    await waitPidDead(pid, 5_000);
  } else {
    // eslint-disable-next-line no-restricted-syntax -- zero-dependency vendored ESM package cannot import src/shared/process-tree.js
    try { process.kill(-pid, 'SIGTERM'); } catch { trySignalTarget(pid, 'SIGTERM'); }
    if (!await waitPidDead(pid, 2_000)) {
      // eslint-disable-next-line no-restricted-syntax -- zero-dependency vendored ESM package cannot import src/shared/process-tree.js
      try { process.kill(-pid, 'SIGKILL'); } catch { trySignalTarget(pid, 'SIGKILL'); }
      await waitPidDead(pid, 3_000);
    }
  }
  try { child.stdout?.destroy(); } catch { /* Best-effort stdout cleanup after termination. */ }
  try { child.stderr?.destroy(); } catch { /* Best-effort stderr cleanup after termination. */ }
}

/** @param {any} custom @param {number} startedAt @param {string} file @param {string[]} args */
function normalizeCustomVerify(custom, startedAt, file, args) {
  const stdout = String(custom?.stdout ?? '');
  const stderr = String(custom?.stderr ?? '');
  const combined = [stdout.trim(), stderr.trim()].filter(Boolean).join('\n');
  return {
    ok: Boolean(custom?.ok),
    exitCode: Number.isInteger(custom?.exitCode) ? custom.exitCode : (custom?.ok ? 0 : 1),
    stdout,
    stderr,
    tail: typeof custom?.tail === 'string' ? custom.tail : combined.slice(-EVIDENCE_TAIL_CHARS),
    timedOut: Boolean(custom?.timedOut),
    durationMs: Number.isFinite(custom?.durationMs) ? custom.durationMs : Date.now() - startedAt,
    file,
    args,
  };
}

function mergeSpawnExtraEnv(/** @type {Record<string, string | undefined>} */ env, /** @type {Record<string, string | undefined> | undefined} */ extraEnv) {
  if (!extraEnv) return env;
  const merged = { ...env };
  for (const [k, v] of Object.entries(extraEnv)) {
    if (v === undefined) delete merged[k];
    else merged[k] = v;
  }
  return merged;
}

/** Execute an empirical verification command directly (`shell: false`) inside `cwd`. */
export async function runVerifyCommand(/** @type {unknown} */ verifyCmd, /** @type {any} */ options) {
  const parsed = parseAndValidateVerifyCommand(verifyCmd);
  if (!parsed.ok) {
    throw Object.assign(new Error(parsed.error || 'Invalid verification command.'), { code: 'invalid_verify_command' });
  }
  const rawCwd = String(options?.cwd ?? '').trim();
  if (!rawCwd) throw Object.assign(new Error('Verification cwd is required.'), { code: 'invalid_verify_cwd' });
  const cwd = path.resolve(rawCwd);
  const timeoutMs = Math.max(1_000, Number(options?.timeoutMs) || VERIFY_DEFAULT_TIMEOUT_MS);
  const env = buildVerifyChildEnv(options?.baseEnv ?? process.env, options?.env, { allowKeys: options?.allowKeys });
  const startedAt = Date.now();
  const cmdDisplay = Array.isArray(verifyCmd) ? verifyCmd.join(' ') : String(verifyCmd).trim();

  if (typeof options?.execCommand === 'function') {
    const custom = await options.execCommand(cmdDisplay, { cwd, timeoutMs, file: parsed.file, args: parsed.args, env });
    return normalizeCustomVerify(custom, startedAt, parsed.file, parsed.args);
  }

  const target = process.platform === 'win32'
    ? resolveWindowsSpawnTarget(parsed.file, parsed.args, {
        cwd, env, execPath: options?.execPath, isElectron: options?.isElectron, resourcesPath: options?.resourcesPath,
      })
    : { file: parsed.file, args: parsed.args, extraEnv: {} };
  const spawnEnv = mergeSpawnExtraEnv(env, target.extraEnv);
  const signal = options?.signal;

  return new Promise((resolve) => {
    const child = spawn(target.file, target.args, {
      cwd,
      env: spawnEnv,
      shell: false,
      detached: process.platform !== 'win32',
      windowsHide: true,
      windowsVerbatimArguments: Boolean(/** @type {any} */ (target).windowsVerbatimArguments),
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    const outBuf = createHeadTailByteBuffer(MAX_CAPTURE_BYTES);
    const errBuf = createHeadTailByteBuffer(MAX_CAPTURE_BYTES);
    let timedOut = false;
    let aborted = false;
    let settled = false;
    /** @type {Promise<void> | null} */
    let terminating = null;

    /** @param {number} exitCode @param {unknown} [spawnError] */
    const finish = (exitCode, spawnError = null) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      signal?.removeEventListener?.('abort', onAbort);
      const stdout = outBuf.toString();
      const errRaw = errBuf.toString();
      const stderr = spawnError ? `${errRaw}\n${String(/** @type {any} */ (spawnError)?.message ?? spawnError)}`.trim() : errRaw;
      const combined = [stdout.trim(), stderr.trim()].filter(Boolean).join('\n');
      resolve({
        ok: !timedOut && !aborted && !spawnError && exitCode === 0,
        exitCode: Number.isInteger(exitCode) ? exitCode : 1,
        stdout,
        stderr,
        tail: combined.slice(-EVIDENCE_TAIL_CHARS),
        timedOut,
        durationMs: Date.now() - startedAt,
        file: parsed.file,
        args: parsed.args,
      });
    };

    const startTermination = () => { if (!terminating) terminating = terminateProcessTree(child); return terminating; };
    const onAbort = () => { aborted = true; void startTermination().finally(() => finish(130)); };
    if (signal?.aborted) onAbort();
    else signal?.addEventListener?.('abort', onAbort, { once: true });

    const timer = setTimeout(() => { timedOut = true; void startTermination().finally(() => finish(124)); }, timeoutMs);
    timer.unref?.();

    child.stdout?.on('data', (chunk) => outBuf.push(chunk));
    child.stderr?.on('data', (chunk) => errBuf.push(chunk));
    child.on('error', (err) => finish(1, err));
    child.on('close', (code) => {
      if (terminating) void terminating.finally(() => finish(timedOut ? 124 : (aborted ? 130 : (code ?? 1))));
      else finish(code ?? 1);
    });
  });
}
