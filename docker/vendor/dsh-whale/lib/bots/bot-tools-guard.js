/**
 * Unified monotonic `ctx.tools.guard()` policy and `<botHome>` / non-Git `writableDirs`
 * hard write fence for Wisle Bot (`dsh-bot`) and Bot Worker (`dsh-bot-worker`) sessions.
 *
 * Security invariants:
 * - Fail-closed allowlists for Look Around sweeps, `permissionMode === 'read-only'`,
 *   and non-owner IM turns (`isNonOwnerImTurn`)
 * - Strict v2 `dsh-bot` body identity check: requires host-authenticated `preset === 'dsh-bot'`
 *   AND matched v2 bot instance AND `isWorker === false` (never guesses from `!isWorker` alone)
 * - Hard-excludes `$DSH_HOME/data/whale/` (v1 desktop pet home) at the authorization root layer
 * - Enforces Windows handle-bound segment-by-segment verification (`openAuthorizedPathHandle`)
 *   against `<botHome>` managed files (`isManagedBotHomeRelPath`), 8.3 short names, symlinks,
 *   junctions, mount points, multi-hardlink targets (`nlink > 1`), and directory move/delete descendants
 * - Enforces `assertNoGitAncestor` (up to volume root) on EVERY write to non-`<botHome>`
 *   `writableDirs` and single-use `tool-office` export grants
 * - Hard-blocks unsandboxed shell tools on v2 `dsh-bot` body (retained strictly in `dsh-bot-worker`)
 */
import crypto from 'node:crypto';
import path from 'node:path';
import {
  extractWriteTargets,
  isV1WhaleHomeOverlap,
  openAuthorizedPathHandle,
  overlapsSubtree,
} from 'dsh-shared/workspace-access';
import {
  TAINTED_SESSION_REFUSAL_TEXT,
  UNATTENDED_REFUSAL_TEXT,
  isNonOwnerImTurn,
  isSessionTainted,
  isUnattendedPulseTurn,
} from '../call-origin.js';
import { NON_OWNER_IM_REFUSAL_TEXT } from '../desktop-confirm.js';
import { readCordisService } from './cordis-service.js';
import {
  BOT_PRESET_ID,
  BOT_WORKER_PRESET_ID,
  WHALE_PRESET_ID,
  resolveLiveAgentPreset,
} from '../preset.js';
import { isManagedBotHomeRelPath } from './bot-managed-files.js';
import { validateNonGitWritableDir } from './writable-dir.js';
import { botsRootDir, isWhaleV1Path } from './fs-home.js';
import { evaluateLookAroundToolPolicy } from './look-around-service.js';
import { resolveBotForSession } from './prompt-engine.js';

export { validateNonGitWritableDir };

export const BOT_READ_ONLY_REFUSAL_TEXT = '当前 Bot 处于 read-only 权限模式，禁止执行写入、派发或外发操作。';

/** Read-only non-sensitive tools safe across read-only and non-owner IM turns. */
const BASE_READ_ONLY_TOOLS = Object.freeze([
  // Filesystem reads & search
  'read', 'read_image', 'read_file', 'view_file', 'view_file_outline', 'view_code_item', 'stat_file',
  'glob', 'grep', 'list_dir', 'list_directory', 'ls', 'find_files', 'find_by_name',
  'grep_search', 'ripgrep', 'search_files', 'file_search',
  // Read-only git & GitHub inspection
  'git_status', 'git_log', 'git_diff', 'git_show', 'bot_git_inspect', 'bot_gh_inspect',
  // Harness read-only inspection & knowledge tools
  'job_list', 'job_output', 'skill', 'web_search',
  // Read-only dsh-pad metadata inspection (never `pad_test_source` or mutations)
  'pad_list', 'pad_get', 'pad_guide', 'pad_models',
  // Native read-only non-memory bot tools & silent turn conclusion
  'bot_list', 'bot_chats', 'bot_work_list', 'bot_item_list', 'bot_item_show', 'end_turn',
]);

/** Explicit fail-closed allowlist for Bot `permissionMode === 'read-only'`. */
export const BOT_READ_ONLY_ALLOWED_TOOLS = Object.freeze(new Set([
  ...BASE_READ_ONLY_TOOLS,
  'ask_user_question',
  'web_fetch',
  'schedule_list',
  'schedule_view',
  'render_ui',
  'whale_ui_guide',
  'bot_list_workspaces',
  'bot_memory_search',
  'bot_machine_list',
]));

/** Explicit fail-closed allowlist for non-owner IM turns (no memory search, no schedules, no render_ui, no workspaces, no web_fetch, no machine list). */
export const BOT_NON_OWNER_IM_ALLOWED_TOOLS = Object.freeze(new Set(BASE_READ_ONLY_TOOLS));

/** Tools that hard-reject both non-owner IM turns AND irreversibly tainted sessions. */
export const BOT_TAINT_SENSITIVE_TOOLS = Object.freeze(new Set([
  'bot_machine_list',
  'bot_workspace_move',
  'bot_list_workspaces',
  'bot_delegate',
  'render_ui',
  'whale_ui_guide',
  'schedule_create',
  'schedule_edit',
  'schedule_list',
  'schedule_view',
]));

const BOT_RENDER_UI_TOOLS = Object.freeze(new Set(['render_ui', 'whale_ui_guide']));
const BOT_SCHEDULE_TOOLS = Object.freeze(new Set(['schedule_create', 'schedule_edit', 'schedule_list', 'schedule_view']));
const BOT_SCHEDULE_WRITE_TOOLS = Object.freeze(new Set(['schedule_create', 'schedule_edit']));
const WORKER_DISALLOWED_SUPERVISOR_TOOLS = Object.freeze(new Set([
  'bot_list_workspaces',
  'bot_delegate',
  'render_ui',
  'whale_ui_guide',
  'schedule_create',
  'schedule_edit',
  'schedule_list',
  'schedule_view',
]));

/** Unsandboxed shell tools hard-blocked on v2 `dsh-bot` body (allowed only in `dsh-bot-worker`). */
export const BOT_BODY_BLOCKED_SHELL_TOOLS = Object.freeze(new Set([
  'pwsh', 'bash', 'sh', 'shell', 'powershell', 'cmd',
  'exec', 'run_command', 'execute_command', 'terminal',
]));

const FS_WRITE_TOOLS = Object.freeze(new Set([
  'write', 'write_file', 'edit', 'edit_file', 'multi_edit',
  'replace_file_content', 'multi_replace_file_content',
  'apply_patch', 'patch_file', 'mkdir', 'create_directory',
  'notebook_edit', 'notebookedit',
]));

const FS_DELETE_TOOLS = Object.freeze(new Set([
  'delete_file', 'remove_file', 'rm', 'unlink',
]));

const FS_MOVE_TOOLS = Object.freeze(new Set([
  'move_file', 'rename_file', 'mv',
]));

const OFFICE_EXPORT_TOOLS = Object.freeze(new Set([
  'office_export', 'office_convert', 'office_recalculate',
  'document_render', 'document_convert', 'document_recalculate',
]));

const EXTRA_OUTPUT_PATH_KEYS = Object.freeze([
  'output', 'outputPath', 'output_path',
  'exportPath', 'export_path', 'target', 'dir', 'directory', 'folder',
]);

const DEFAULT_OFFICE_GRANT_TTL_MS = 10 * 60_000;

/** @type {WeakMap<object, Map<string, any>>} */
const runtimeOfficeGrants = new WeakMap();

/** @param {any} runtime */
function getOfficeGrantMap(runtime) {
  if (!runtime || typeof runtime !== 'object') return null;
  let map = runtimeOfficeGrants.get(runtime);
  if (!map) {
    map = new Map();
    runtimeOfficeGrants.set(runtime, map);
  }
  return map;
}

/**
 * Issue a single-use `tool-office` export directory authorization for a bot/session.
 * Immediately validates boundary & non-Git ancestor; consumed atomically on first matching write.
 * @param {any} runtime
 * @param {{ botId: string, sessionId?: string | null, dirPath: string, ttlMs?: number }} params
 */
export function grantOfficeExportDir(runtime, params) {
  const map = getOfficeGrantMap(runtime);
  if (!map) return { ok: false, code: 'invalid_runtime', reason: 'Runtime object is required for office export grants.' };
  const botId = String(params?.botId ?? '').trim();
  if (!botId) return { ok: false, code: 'invalid_argument', reason: 'botId is required.' };

  const validated = validateNonGitWritableDir(params?.dirPath, {
    dshHome: typeof runtime?.dshHome === 'string' ? runtime.dshHome : '',
    fsOverrides: runtime?._fenceFsOverrides,
  });
  if (!validated.ok) return validated;

  const grantId = crypto.randomUUID();
  const ttlMs = Number(params?.ttlMs) > 0 ? Number(params.ttlMs) : DEFAULT_OFFICE_GRANT_TTL_MS;
  const grant = {
    grantId,
    botId,
    sessionId: params?.sessionId ? String(params.sessionId).trim() : null,
    canonicalDir: validated.canonicalPath,
    rawDir: path.resolve(String(params?.dirPath ?? '')),
    expiresAt: Date.now() + ttlMs,
    used: false,
  };
  map.set(grantId, grant);
  return { ok: true, grantId, canonicalDir: grant.canonicalDir, expiresAt: grant.expiresAt };
}

/** @param {any} runtime @param {string} grantId */
export function revokeOfficeExportGrant(runtime, grantId) {
  const map = getOfficeGrantMap(runtime);
  if (!map) return false;
  return map.delete(String(grantId ?? ''));
}

/** @param {any} runtime @param {{ botId: string, sessionId?: string | null, now?: number }} filter */
export function listActiveOfficeExportGrants(runtime, filter) {
  const map = getOfficeGrantMap(runtime);
  if (!map) return [];
  const now = filter?.now ?? Date.now();
  const out = [];
  for (const grant of map.values()) {
    if (grant.used || grant.expiresAt <= now) continue;
    if (grant.botId !== filter.botId) continue;
    if (grant.sessionId && filter.sessionId && grant.sessionId !== filter.sessionId) continue;
    out.push(grant);
  }
  return out;
}

/** @param {any} exec */
function extractGuardArgs(exec) {
  const raw = exec?.arguments ?? exec?.args ?? exec?.input;
  return raw && typeof raw === 'object' ? raw : {};
}

/** @param {any} runtime @param {any} exec */
function hasLivePresetRegistry(runtime, exec) {
  const agentCtx = exec && exec.agent ? exec.agent.ctx : null;
  const hostCtx = runtime ? runtime.ctx : null;
  return Boolean(readCordisService(agentCtx, 'agentPresets') ?? readCordisService(hostCtx, 'agentPresets'));
}

/** @param {any} exec */
function readHeaderPreset(exec) {
  const agentSession = exec && exec.agent ? exec.agent.session : null;
  const session = agentSession || (exec ? exec.session : null);
  const raw = session && session.header ? session.header.agentPreset : null;
  return typeof raw === 'string' && raw.trim() ? raw.trim() : null;
}

/**
 * Resolve host-authenticated preset without falling back to frozen `header.agentPreset`
 * when a live `agentPresets` registry is present on the host context.
 * @param {any} runtime
 * @param {any} exec
 * @returns {string | null}
 */
function resolveHostAuthenticatedPreset(runtime, exec) {
  const live = resolveLiveAgentPreset(exec, runtime ? runtime.ctx : null);
  if (live) return live;
  if (hasLivePresetRegistry(runtime, exec)) return null;
  return readHeaderPreset(exec);
}

/** @param {any} chat @param {any} exec */
function isLookAroundPrincipal(chat, exec) {
  if (chat && chat.kind === 'look-around') return true;
  if (exec && exec.caller && exec.caller.kind === 'look-around') return true;
  return Boolean(exec && exec.sessionKind === 'look-around');
}

/** @param {string | null} preset @param {any} resolved @param {any} chat @param {any} exec */
function isWorkerPrincipal(preset, resolved, chat, exec) {
  if (preset === BOT_WORKER_PRESET_ID) return true;
  if (resolved && (resolved.isWorker === true || Boolean(resolved.adoption))) return true;
  if (chat && (chat.kind === 'worker' || chat.origin === 'work')) return true;
  return Boolean(exec && exec.caller && exec.caller.kind === 'worker');
}

/** @param {any} bot @param {string} dshHome */
function resolveV2BotHome(bot, dshHome) {
  if (!dshHome || !bot) return null;
  const hasId = typeof bot.id === 'string' && bot.id.trim().length > 0;
  const hasFolder = typeof bot.folder === 'string' && bot.folder.trim().length > 0;
  if (!hasId || !hasFolder) return null;
  const botHome = path.join(botsRootDir(dshHome), bot.folder);
  return isV1WhaleHomeOverlap(botHome, dshHome) ? null : botHome;
}

/** @param {any} resolved @param {any} exec */
function resolvePrincipalSessionId(resolved, exec) {
  if (resolved && resolved.sessionId) return resolved.sessionId;
  const agentSession = exec && exec.agent ? exec.agent.session : null;
  const session = agentSession || (exec ? exec.session : null);
  return session && session.id ? session.id : null;
}

/**
 * Strictly authenticate whether the caller is a v2 `dsh-bot` body, a `dsh-bot-worker`,
 * or neither (e.g. v1 `whale-girl`, `standard`, or unauthenticated session).
 * NEVER guesses v2 `dsh-bot` body solely from `!isWorker`.
 * @param {any} runtime
 * @param {any} exec
 */
export function resolveAuthenticatedBotPrincipal(runtime, exec) {
  const resolved = runtime ? resolveBotForSession(runtime, exec) : null;
  const bot = resolved ? resolved.bot : null;
  const sessionId = resolvePrincipalSessionId(resolved, exec);
  const storeChat = sessionId && runtime && runtime.botsStore && typeof runtime.botsStore.getChat === 'function'
    ? runtime.botsStore.getChat(sessionId)
    : null;
  const chat = (resolved && resolved.chat) || storeChat || null;
  const preset = resolveHostAuthenticatedPreset(runtime, exec);
  const isLookAround = isLookAroundPrincipal(chat, exec);
  const isWorker = isWorkerPrincipal(preset, resolved, chat, exec);

  const dshHome = runtime && typeof runtime.dshHome === 'string' ? runtime.dshHome.trim() : '';
  const botHome = resolveV2BotHome(bot, dshHome);
  const isV2BotBody = (
    preset !== WHALE_PRESET_ID
    && preset === BOT_PRESET_ID
    && Boolean(botHome)
    && !isWorker
  );
  const isBotSession = Boolean(bot) || preset === BOT_PRESET_ID || preset === BOT_WORKER_PRESET_ID || isLookAround;

  return {
    preset, bot, chat, sessionId, botHome, dshHome,
    isWorker, isLookAround, isV2BotBody, isBotSession,
  };
}

/** @param {any} args */
function isReadOnlyDelegateArgs(args) {
  const mode = String(args?.mode ?? '').trim().toLowerCase();
  const iso = String(args?.isolation ?? 'none').trim().toLowerCase();
  const target = String(args?.target ?? 'local').trim().toLowerCase();
  return mode === 'read-only' && iso !== 'worktree' && !args?.verifyCmd && target === 'local';
}

/** @param {string} normalizedName @param {any} args @param {boolean} isLookAround */
function isReadOnlyAllowedTool(normalizedName, args, isLookAround) {
  if (BOT_READ_ONLY_ALLOWED_TOOLS.has(normalizedName)) return true;
  if (normalizedName === 'bot_delegate' && isReadOnlyDelegateArgs(args)) return true;
  if (isLookAround && normalizedName === 'bot_suggest') return true;
  if (normalizedName === 'bot_tools_manage' && String(args?.action ?? '').trim() === 'list') return true;
  if (normalizedName === 'bot_crew_adopt' && String(args?.action ?? '').trim() === 'list') return true;
  return false;
}

/** @param {string} normalizedName @param {any} args */
function extractFenceTargets(normalizedName, args) {
  const fromShared = extractWriteTargets(normalizedName, args);
  if (fromShared && fromShared.length > 0) return fromShared;
  if (!args || typeof args !== 'object') return null;
  /** @type {string[]} */
  const extra = [];
  for (const key of EXTRA_OUTPUT_PATH_KEYS) {
    const val = args[key];
    if (typeof val === 'string' && val.trim()) extra.push(val.trimStart());
  }
  return extra.length > 0 ? extra : null;
}

/** @param {string} normalizedName @param {any} args */
function resolveMutationMode(normalizedName, args) {
  if (FS_DELETE_TOOLS.has(normalizedName)) return 'delete';
  if (FS_MOVE_TOOLS.has(normalizedName)) return 'move';
  if (normalizedName === 'apply_patch') {
    const text = typeof args?.input === 'string' ? args.input : (typeof args?.patch === 'string' ? args.patch : '');
    if (/^\*\*\*\s+Delete File:/im.test(text)) return 'delete';
    if (/^\*\*\*\s+Move to:/im.test(text)) return 'move';
  }
  return 'write';
}

/** @param {any} runtime @param {any} bot */
function collectBotWritableDirs(runtime, bot) {
  /** @type {string[]} */
  const dirs = [];
  if (Array.isArray(bot?.writableDirs)) dirs.push(...bot.writableDirs);
  const fromRuntime = runtime?.getBotWritableDirs?.(bot?.id);
  if (Array.isArray(fromRuntime)) dirs.push(...fromRuntime);
  return dirs.filter((d) => typeof d === 'string' && d.trim().length > 0);
}

/**
 * Authorize a single mutation target against `<botHome>`, non-Git `writableDirs`,
 * and single-use `tool-office` export grants.
 * @param {any} runtime
 * @param {any} principal
 * @param {string} rawTarget
 * @param {{ mode: 'write'|'delete'|'move', isOfficeTool: boolean }} meta
 * @returns {{ ok: true, rootKind: string, verdict: any, consumedGrant?: any } | { ok: false, code: string, reason: string }}
 */
function checkSingleFenceTarget(runtime, principal, rawTarget, meta) {
  const fsOverrides = runtime?._fenceFsOverrides;
  const dshHome = principal.dshHome;
  const botHomeVerdict = openAuthorizedPathHandle(principal.botHome, rawTarget, {
    mode: meta.mode,
    openFile: false,
    isManagedRelPath: isManagedBotHomeRelPath,
    allowMultipleHardLinks: false,
    dshHome,
    fsOverrides,
  });
  if (botHomeVerdict.ok) return { ok: true, rootKind: 'botHome', verdict: botHomeVerdict };
  if (botHomeVerdict.code !== 'outside_trusted_roots') return botHomeVerdict;

  const candidateAbs = path.isAbsolute(rawTarget) ? rawTarget : path.resolve(principal.botHome, rawTarget);
  if (dshHome && (isV1WhaleHomeOverlap(candidateAbs, dshHome) || isWhaleV1Path(dshHome, candidateAbs))) {
    return { ok: false, code: 'v1_whale_home_denied', reason: 'Target overlaps isolated v1 whale home ($DSH_HOME/data/whale/).' };
  }

  for (const dirPath of collectBotWritableDirs(runtime, principal.bot)) {
    const dirCheck = checkNonGitRootTarget(dirPath, rawTarget, { mode: meta.mode, dshHome, fsOverrides });
    if (dirCheck.matched) return dirCheck.verdict;
  }

  if (meta.mode === 'write') {
    const grants = listActiveOfficeExportGrants(runtime, { botId: principal.bot.id, sessionId: principal.sessionId });
    for (const grant of grants) {
      let grantCheck = checkNonGitRootTarget(grant.canonicalDir, rawTarget, { mode: meta.mode, dshHome, fsOverrides });
      if (!grantCheck.matched && grant.rawDir && grant.rawDir !== grant.canonicalDir) {
        grantCheck = checkNonGitRootTarget(grant.rawDir, rawTarget, { mode: meta.mode, dshHome, fsOverrides });
      }
      if (!grantCheck.matched) continue;
      return grantCheck.verdict.ok ? { ...grantCheck.verdict, consumedGrant: grant } : grantCheck.verdict;
    }
  }

  return botHomeVerdict;
}

/**
 * @param {string} rootDir
 * @param {string} rawTarget
 * @param {{ mode: 'write'|'delete'|'move', dshHome: string, fsOverrides: any }} opts
 * @returns {{ matched: true, verdict: { ok: true, rootKind: string, verdict: any } | { ok: false, code: string, reason: string } } | { matched: false, verdict: null }}
 */
function checkNonGitRootTarget(rootDir, rawTarget, opts) {
  if (opts.dshHome && (isV1WhaleHomeOverlap(rootDir, opts.dshHome) || overlapsSubtree(rootDir, opts.dshHome))) {
    return { matched: false, verdict: null };
  }
  const verdict = openAuthorizedPathHandle(rootDir, rawTarget, {
    mode: opts.mode,
    openFile: false,
    allowMultipleHardLinks: false,
    dshHome: opts.dshHome,
    noGitAncestor: true,
    fsOverrides: opts.fsOverrides,
  });
  if (verdict.ok) return { matched: true, verdict: { ok: true, rootKind: 'writableDir', verdict } };
  if (verdict.code === 'outside_trusted_roots') return { matched: false, verdict: null };
  return { matched: true, verdict };
}

/** @param {string} code @param {string} reason @param {string} [detailCode] */
function makeGuardDenial(code, reason, detailCode = undefined) {
  return {
    reason,
    info: { name: 'BotToolGuardError', code, ...(detailCode ? { detailCode } : {}) },
  };
}

/**
 * Evaluate the hard write fence & shell boundary for an authenticated v2 `dsh-bot` body.
 * @param {any} runtime
 * @param {ReturnType<typeof resolveAuthenticatedBotPrincipal>} principal
 * @param {string} toolName
 * @param {string} normalized
 * @param {any} args
 */
function evaluateV2BotBodyFence(runtime, principal, toolName, normalized, args) {
  if (BOT_BODY_BLOCKED_SHELL_TOOLS.has(normalized)) {
    return makeGuardDenial(
      'BOT_SHELL_BOUNDARY_BLOCKED',
      `v2 dsh-bot 本体禁止调用无沙箱 Shell 工具（${toolName}）；只读仓库探测请使用 bot_git_inspect / bot_gh_inspect，写代码请经 bot_work_start 派发隔离 Worker。`,
    );
  }

  const isFsMutation = FS_WRITE_TOOLS.has(normalized) || FS_DELETE_TOOLS.has(normalized) || FS_MOVE_TOOLS.has(normalized);
  if (isFsMutation) {
    return makeGuardDenial(
      'BOT_WRITE_FENCE_BLOCKED',
      `v2 dsh-bot 本体禁止调用未绑定句柄的通用文件写/删/移工具（${toolName}）；请改用句柄绑定工具 bot_file_write / bot_file_edit（写仓库代码请经 bot_work_start 派发隔离 Worker）。`,
      'unbound_fs_mutation_denied',
    );
  }

  const isOfficeTool = OFFICE_EXPORT_TOOLS.has(normalized);
  if (!isOfficeTool) return undefined;

  const targets = extractFenceTargets(normalized, args);
  if (!targets || targets.length === 0) {
    // Office conversion without an explicit workspace output target stays inside office-kit's private store.
    return undefined;
  }

  const mode = resolveMutationMode(normalized, args);
  /** @type {Set<any>} */
  const grantsToConsume = new Set();
  for (const rawTarget of targets) {
    const verdict = checkSingleFenceTarget(runtime, principal, rawTarget, { mode, isOfficeTool });
    if (!verdict.ok) {
      const guardCode = verdict.code === 'git_ancestor_denied' || verdict.code === 'git_bare_repo_denied'
        ? 'BOT_WRITE_FENCE_GIT_ANCESTOR_BLOCKED'
        : 'BOT_WRITE_FENCE_BLOCKED';
      return makeGuardDenial(guardCode, `写入围栏已拦截 ${toolName} (${verdict.code}): ${verdict.reason}`, verdict.code);
    }
    if (verdict.consumedGrant) grantsToConsume.add(verdict.consumedGrant);
  }
  for (const grant of grantsToConsume) grant.used = true;
  return undefined;
}

/**
 * @param {any} handle
 * @param {string} rootKind
 * @param {any} [grantToConsume]
 * @returns {{ ok: true, rootKind: string, fd: number | null, canonicalPath: string, relPath: string, rootCanonical: string, existed: boolean, stat: any, close: () => void, writeAtomicSync: (content: string | Buffer) => { ok: true, canonicalPath: string, relPath: string, bytes: number } }}
 */
function attachHandleMetadata(handle, rootKind, grantToConsume = null) {
  const origWriteAtomicSync = handle.writeAtomicSync;
  return {
    ...handle,
    rootKind,
    /** @param {string | Buffer} content */
    writeAtomicSync(content) {
      if (grantToConsume && (grantToConsume.used || grantToConsume.expiresAt <= Date.now())) {
        throw Object.assign(new Error('One-time office export grant is already consumed or expired.'), { code: 'office_grant_consumed' });
      }
      const res = origWriteAtomicSync(content);
      if (grantToConsume) grantToConsume.used = true;
      return res;
    },
  };
}

/**
 * Attempt to open a handle against non-`<botHome>` `writableDirs` or active single-use
 * `tool-office` export grants (enforcing `noGitAncestor: true` on every candidate).
 * @param {any} runtime
 * @param {any} bot
 * @param {string} rawTarget
 * @param {{ dshHome: string, mode: string, options: Record<string, any>, fsOverrides: any }} ctx
 */
function openNonBotHomeHandle(runtime, bot, rawTarget, ctx) {
  for (const dirPath of collectBotWritableDirs(runtime, bot)) {
    if (isV1WhaleHomeOverlap(dirPath, ctx.dshHome) || overlapsSubtree(dirPath, ctx.dshHome)) continue;
    const handle = openAuthorizedPathHandle(dirPath, rawTarget, {
      ...ctx.options, mode: ctx.mode, allowMultipleHardLinks: false, dshHome: ctx.dshHome,
      noGitAncestor: true, fsOverrides: ctx.fsOverrides,
    });
    if (handle.ok) return attachHandleMetadata(handle, 'writableDir');
    if (handle.code !== 'outside_trusted_roots') return handle;
  }

  if (ctx.mode !== 'write' || ctx.options.includeOfficeExportGrants !== true || !bot.id) return null;
  const grants = listActiveOfficeExportGrants(runtime, { botId: bot.id, sessionId: ctx.options.sessionId ?? null });
  for (const grant of grants) {
    const dirs = grant.rawDir && grant.rawDir !== grant.canonicalDir ? [grant.canonicalDir, grant.rawDir] : [grant.canonicalDir];
    for (const dir of dirs) {
      const handle = openAuthorizedPathHandle(dir, rawTarget, {
        ...ctx.options, mode: ctx.mode, allowMultipleHardLinks: false, dshHome: ctx.dshHome,
        noGitAncestor: true, fsOverrides: ctx.fsOverrides,
      });
      if (handle.ok) return attachHandleMetadata(handle, 'officeExportGrant', grant);
      if (handle.code !== 'outside_trusted_roots') return handle;
    }
  }
  return null;
}

/**
 * Open a real handle-bound authorized path inside `<botHome>`, a bot's non-Git `writableDirs`,
 * or (when `includeOfficeExportGrants: true` on `mode: 'write'`) an active single-use `tool-office` export grant.
 * @param {any} runtime
 * @param {any} bot
 * @param {string} rawTarget
 * @param {Record<string, any>} [options]
 * @returns {{ ok: true, rootKind: string, fd: number | null, canonicalPath: string, relPath: string, rootCanonical: string, existed: boolean, stat: any, close: () => void, writeAtomicSync: (content: string | Buffer) => { ok: true, canonicalPath: string, relPath: string, bytes: number } } | { ok: false, code: string, reason: string }}
 */
export function openBotAuthorizedPathHandle(runtime, bot, rawTarget, options = {}) {
  const dshHome = typeof runtime?.dshHome === 'string' ? runtime.dshHome.trim() : '';
  if (!dshHome || !bot?.folder) {
    return { ok: false, code: 'invalid_bot_context', reason: 'Both runtime.dshHome and bot.folder are required.' };
  }
  const botHome = path.join(botsRootDir(dshHome), bot.folder);
  const mode = options.mode ?? 'read';
  const fsOverrides = options.fsOverrides ?? runtime?._fenceFsOverrides;

  const homeHandle = openAuthorizedPathHandle(botHome, rawTarget, {
    ...options, mode, isManagedRelPath: isManagedBotHomeRelPath,
    allowMultipleHardLinks: false, dshHome, fsOverrides,
  });
  if (homeHandle.ok) return attachHandleMetadata(homeHandle, 'botHome');
  if (homeHandle.code !== 'outside_trusted_roots') return homeHandle;

  const candidateAbs = path.isAbsolute(rawTarget) ? rawTarget : path.resolve(botHome, rawTarget);
  if (isV1WhaleHomeOverlap(candidateAbs, dshHome) || isWhaleV1Path(dshHome, candidateAbs)) {
    return { ok: false, code: 'v1_whale_home_denied', reason: 'Target overlaps isolated v1 whale home ($DSH_HOME/data/whale/).' };
  }

  return openNonBotHomeHandle(runtime, bot, rawTarget, { dshHome, mode, options, fsOverrides }) ?? homeHandle;
}

/** @param {any} session */
function getParentSessionIdFromHeader(session) {
  const h = session && session.header ? session.header : null;
  if (!h) return null;
  return h.parentSession || h.parentSessionId || h.rootSessionId || null;
}

/** @param {any} session */
function isSingleSessionTainted(session) {
  return Boolean(session && (isSessionTainted(session) || (session.header && session.header.metadata && session.header.metadata.tainted === true)));
}

/** @param {any} runtime @param {any} exec */
function resolveSessionsLookup(runtime, exec) {
  const rCtx = runtime ? runtime.ctx : null;
  const aCtx = exec && exec.agent ? exec.agent.ctx : null;
  return readCordisService(rCtx, 'sessions') ?? readCordisService(aCtx, 'sessions');
}

/** @param {any} runtime @param {any} exec */
function isEffectiveSessionTainted(runtime, exec) {
  const agent = exec ? exec.agent : null;
  const session = (agent && agent.session) || (exec ? exec.session : null);
  if (isSessionTainted(agent || session) || isSingleSessionTainted(session)) return true;
  const sessionsSvc = resolveSessionsLookup(runtime, exec);
  if (!sessionsSvc || typeof sessionsSvc.get !== 'function') return false;
  let parentId = getParentSessionIdFromHeader(session);
  const seen = new Set();
  for (let depth = 0; parentId && depth < 6 && !seen.has(parentId); depth += 1) {
    seen.add(parentId);
    const parentSess = sessionsSvc.get(parentId);
    if (!parentSess) break;
    if (isSingleSessionTainted(parentSess)) return true;
    parentId = getParentSessionIdFromHeader(parentSess);
  }
  return false;
}

/** @param {any} bridge @param {string} scheduleId @param {string} botId */
function isScheduleDeniedByBridge(bridge, scheduleId, botId) {
  if (!bridge) return false;
  if (typeof bridge.isOwnedByBot === 'function' && !bridge.isOwnedByBot(scheduleId, botId)) return true;
  if (typeof bridge.getScheduleOwnerBotId === 'function') {
    const owner = bridge.getScheduleOwnerBotId(scheduleId);
    return owner !== undefined && owner !== botId;
  }
  return false;
}

/** @param {any} runtime @param {any} principal @param {string} toolName @param {string} normalized @param {any} args */
function evaluateScheduleOwnershipSync(runtime, principal, toolName, normalized, args) {
  const botId = principal && principal.bot ? principal.bot.id : '';
  if (!BOT_SCHEDULE_TOOLS.has(normalized) || !botId) return undefined;
  const metaBotId = args && args.metadata ? args.metadata.botId : '';
  const requestedBotId = String(metaBotId || (args ? args.botId : '') || '').trim();
  if (requestedBotId && requestedBotId !== botId) {
    return makeGuardDenial('BOT_SCHEDULE_SCOPE_BLOCKED', `定时任务工具 ${toolName} 禁止越权访问其他 Bot (${requestedBotId}) 的定时任务。`);
  }
  const scheduleId = String(args ? (args.id ?? '') : '').trim();
  if (!scheduleId || (normalized !== 'schedule_view' && normalized !== 'schedule_edit')) return undefined;
  if (isScheduleDeniedByBridge(runtime ? runtime.schedulesBridge : null, scheduleId, botId)) {
    return makeGuardDenial('BOT_SCHEDULE_SCOPE_BLOCKED', `定时任务 ${scheduleId} 不属于当前 Bot，已拦截 ${toolName}。`);
  }
  return undefined;
}

/** @param {any} runtime @param {any} principal @param {string} toolName @param {string} normalized @param {any} args @param {any} exec */
function evaluateTurnOriginAndTaint(runtime, principal, toolName, normalized, args, exec) {
  const nonOwner = isNonOwnerImTurn(exec);
  const tainted = isEffectiveSessionTainted(runtime, exec);
  const unattendedPulse = isUnattendedPulseTurn(exec);

  if (nonOwner && !BOT_NON_OWNER_IM_ALLOWED_TOOLS.has(normalized)) {
    return makeGuardDenial('BOT_NON_OWNER_IM_BLOCKED', `${NON_OWNER_IM_REFUSAL_TEXT}（已拦截工具：${toolName}）`);
  }
  if (BOT_TAINT_SENSITIVE_TOOLS.has(normalized) && tainted) {
    return makeGuardDenial('BOT_SESSION_TAINTED_BLOCKED', `${TAINTED_SESSION_REFUSAL_TEXT}（已拦截工具：${toolName}）`);
  }
  if (BOT_RENDER_UI_TOOLS.has(normalized) && (nonOwner || tainted || principal.isLookAround || unattendedPulse)) {
    return makeGuardDenial('BOT_RENDER_UI_BLOCKED', `当前受限/无人值守回合禁止调用 UI 渲染工具（${toolName}）。`);
  }
  if (unattendedPulse && BOT_SCHEDULE_WRITE_TOOLS.has(normalized)) {
    return makeGuardDenial('BOT_PULSE_BLOCKED', `${UNATTENDED_REFUSAL_TEXT}（已拦截工具：${toolName}）`);
  }
  if (unattendedPulse && normalized === 'bot_delegate' && !isReadOnlyDelegateArgs(args)) {
    return makeGuardDenial('BOT_PULSE_BLOCKED', `${UNATTENDED_REFUSAL_TEXT}（已拦截写入委派：${toolName}）`);
  }
  return evaluateScheduleOwnershipSync(runtime, principal, toolName, normalized, args);
}

/** @param {any} runtime @param {any} principal @param {string} toolName @param {string} normalized @param {any} args @param {any} exec */
function evaluateBotBodyWithBudget(runtime, principal, toolName, normalized, args, exec) {
  const fenceDenial = evaluateV2BotBodyFence(runtime, principal, toolName, normalized, args);
  if (fenceDenial) return fenceDenial;
  return runtime?.roundBudget?.evaluateGuard?.(principal.sessionId, toolName, {
    isV2BotBody: true,
    isWorker: principal.isWorker,
    stepKey: exec?.stepId ?? exec?.messageId ?? null,
  });
}

/**
 * Synchronous Harness `ToolGuard` evaluator for Bot & Bot Worker sessions.
 * Returns `undefined` to abstain, or a structured `ToolGuardDenial` to block.
 * @param {any} runtime
 * @param {any} exec
 * @param {{ presetScoped?: boolean }} [options]
 * @returns {{ reason: string, info: { name: string, code: string, detailCode?: string } } | undefined}
 */
export function evaluateBotToolGuard(runtime, exec, { presetScoped = false } = {}) {
  const toolName = String(exec?.name ?? '').trim();
  if (!toolName) return undefined;

  const principal = resolveAuthenticatedBotPrincipal(runtime, exec);
  if (!presetScoped && !principal.isBotSession) return undefined;

  const normalized = toolName.toLowerCase();
  const args = extractGuardArgs(exec);

  if (principal.isLookAround) {
    const policy = evaluateLookAroundToolPolicy(toolName, args);
    if (!policy.allowed) {
      return makeGuardDenial('BOT_LOOK_AROUND_BLOCKED', `Look Around read-only policy blocked ${toolName}: ${policy.reason}`);
    }
  }

  const originDenial = evaluateTurnOriginAndTaint(runtime, principal, toolName, normalized, args, exec);
  if (originDenial) return originDenial;

  if (principal.bot?.permissionMode === 'read-only' && !isReadOnlyAllowedTool(normalized, args, principal.isLookAround)) {
    return makeGuardDenial('BOT_READ_ONLY_BLOCKED', `${BOT_READ_ONLY_REFUSAL_TEXT}（已拦截工具：${toolName}）`);
  }

  if (principal.isWorker && WORKER_DISALLOWED_SUPERVISOR_TOOLS.has(normalized)) {
    return makeGuardDenial('BOT_WORKER_TOOL_BLOCKED', `受控 Worker 会话禁止调用主管工具（${toolName}）。`);
  }

  if (principal.isV2BotBody) {
    return evaluateBotBodyWithBudget(runtime, principal, toolName, normalized, args, exec);
  }

  return undefined;
}

/** @param {any} ctx @param {any} runtime */
function resolveScheduleService(ctx, runtime) {
  return readCordisService(ctx, 'schedule') ?? readCordisService(runtime ? runtime.ctx : null, 'schedule');
}

/**
 * Async `tools/pre-execute` bot-ownership guard for `schedule_view` / `schedule_edit`.
 * @param {any} ctx
 * @param {() => any} getRuntime
 * @param {any} exec
 * @param {() => Promise<any>} next
 */
async function guardSchedulePreExecute(ctx, getRuntime, exec, next) {
  const normalized = String(exec ? (exec.name ?? '') : '').trim().toLowerCase();
  if (normalized !== 'schedule_view' && normalized !== 'schedule_edit') return next();
  const runtime = getRuntime();
  const principal = resolveAuthenticatedBotPrincipal(runtime, exec);
  const botId = principal && principal.bot ? principal.bot.id : '';
  const id = String(extractGuardArgs(exec).id ?? '').trim();
  const scheduleSvc = resolveScheduleService(ctx, runtime);
  if (!botId || !id || !scheduleSvc || typeof scheduleSvc.view !== 'function') return next();
  try {
    const found = await scheduleSvc.view({ id });
    const ownerId = found && found.metadata ? found.metadata.botId : null;
    if (found && ownerId !== botId) {
      return {
        kind: 'deny',
        reason: `定时任务 ${id} 不属于当前 Bot，已拦截 ${exec.name}。`,
        info: { name: 'BotToolGuardError', code: 'BOT_SCHEDULE_SCOPE_BLOCKED' },
      };
    }
  } catch {
    // Let schedule tool handle missing/invalid IDs natively when lookup throws.
  }
  return next();
}

/**
 * Install the unified Bot tool guard onto a Harness `ctx.tools` registry.
 * @param {any} ctx
 * @param {() => any} getRuntime
 * @param {{ presetScoped?: boolean }} [options]
 * @returns {() => void}
 */
export function installBotToolGuard(ctx, getRuntime, options = {}) {
  const tools = readCordisService(ctx, 'tools');
  if (typeof tools?.guard !== 'function') return () => {};
  /** @type {Array<() => void>} */
  const disposers = [];
  const offGuard = tools.guard((/** @type {any} */ exec) => evaluateBotToolGuard(getRuntime(), exec, options));
  if (typeof offGuard === 'function') disposers.push(offGuard);
  if (typeof ctx?.on === 'function') {
    const offPre = ctx.on('tools/pre-execute', (/** @type {any} */ exec, /** @type {any} */ next) => (
      guardSchedulePreExecute(ctx, getRuntime, exec, next)
    ));
    if (typeof offPre === 'function') disposers.push(offPre);
  }
  return () => {
    for (const off of disposers) {
      try { off(); } catch { /* Best-effort guard dispose. */ }
    }
  };
}
