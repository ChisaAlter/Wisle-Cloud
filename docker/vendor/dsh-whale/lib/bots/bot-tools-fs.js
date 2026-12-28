/**
 * Handle-bound filesystem mutation tools (`bot_file_write`, `bot_file_edit`) for
 * v2 Wisle Bots (`dsh-bot`).
 *
 * Closes the check-to-open TOCTOU gap by performing EVERY write and edit strictly
 * through `openBotAuthorizedPathHandle(..., { mode: 'write', openFile: true, includeOfficeExportGrants: true })`,
 * reading existing bytes directly from the verified `fd`, guarding `SOUL.md` `## Never`
 * via `rewriteSoulWithPreservedNever`, and committing atomically via `handle.writeAtomicSync`.
 */
import fs from 'node:fs';
import path from 'node:path';
import { rewriteSoulWithPreservedNever } from '../../src/shared/bot-soul.js';
import { genericOutput } from '../shared.js';
import { openBotAuthorizedPathHandle } from './bot-tools-guard.js';
import { botsRootDir } from './fs-home.js';
import { isIndexableBotSourceFile } from './memory-fts.js';
import { withNotesLock } from './memory-helpers.js';
import { resolveBotForSession } from './prompt-engine.js';

export const HANDLE_BOUND_FS_TOOL_NAMES = Object.freeze(['bot_file_write', 'bot_file_edit']);

/** @param {string} detail */
const okOut = (detail) => ({ ok: true, detail });
/** @param {string} detail */
const errOut = (detail) => ({ ok: false, detail });

/** @param {unknown} raw */
function extractRawTargetPath(raw) {
  if (typeof raw !== 'string') return '';
  if (!raw.trim()) return '';
  // Preserve trailing spaces so pre-fold syntax check catches `trailing_dot_or_space_denied`.
  return raw.trimStart();
}

/** @param {any} handle */
function isBotHomeSoulTarget(handle) {
  return handle.rootKind === 'botHome' && String(handle.relPath ?? '').toLowerCase() === 'soul.md';
}

/**
 * Read existing file UTF-8 text strictly from an already-opened, fstat-verified `fd`.
 * @param {number | null} fd
 * @returns {string}
 */
function readVerifiedFdUtf8(fd) {
  if (fd === null || fd === undefined) return '';
  return fs.readFileSync(fd, 'utf8');
}

/**
 * Apply `SOUL.md` `## Never` preservation guard when writing/editing `<botHome>/SOUL.md`.
 * @param {any} handle
 * @param {string} existingText
 * @param {string} proposedText
 * @returns {{ ok: true, text: string } | { ok: false, error: string }}
 */
function applySoulNeverGuardIfNeeded(handle, existingText, proposedText) {
  if (!isBotHomeSoulTarget(handle)) return { ok: true, text: proposedText };
  const guarded = rewriteSoulWithPreservedNever(existingText, proposedText);
  if (!guarded.ok) {
    return {
      ok: false,
      error: `soul_needs_repair: Refusing SOUL.md overwrite (${guarded.reason || 'invalid_never_section'}).`,
    };
  }
  return { ok: true, text: guarded.text };
}

/**
 * Compute exact text replacement on verified file content.
 * @param {string} source
 * @param {string} oldText
 * @param {string} newText
 * @param {boolean} replaceAll
 * @returns {{ ok: true, nextText: string, replacements: number } | { ok: false, error: string }}
 */
function computeExactEdit(source, oldText, newText, replaceAll) {
  const firstIdx = source.indexOf(oldText);
  if (firstIdx < 0) {
    return { ok: false, error: 'edit_target_not_found: oldText was not found in the target file.' };
  }
  if (!replaceAll) {
    const secondIdx = source.indexOf(oldText, firstIdx + oldText.length);
    if (secondIdx >= 0) {
      return {
        ok: false,
        error: 'edit_target_ambiguous: oldText matched multiple locations; pass replaceAll=true or supply more context.',
      };
    }
    const nextText = `${source.slice(0, firstIdx)}${newText}${source.slice(firstIdx + oldText.length)}`;
    return { ok: true, nextText, replacements: 1 };
  }
  const parts = source.split(oldText);
  return { ok: true, nextText: parts.join(newText), replacements: parts.length - 1 };
}

/** @param {unknown} error */
function formatCommitError(error) {
  const err = /** @type {any} */ (error);
  const code = typeof err?.code === 'string' && err.code ? err.code : 'write_failed';
  return errOut(`${code}: ${String(err?.message ?? error)}`);
}

/** @param {any} runtime @param {any} caller */
function resolveBotHomeDir(runtime, caller) {
  if (!runtime?.dshHome || !caller?.bot?.folder) return null;
  return path.join(botsRootDir(runtime.dshHome), caller.bot.folder);
}

/** @param {string} rawPath @param {string | null} homeDir */
function targetsBotNotesMd(rawPath, homeDir) {
  const norm = String(rawPath ?? '').trim().replace(/\\/gu, '/').replace(/^\.\//u, '');
  if (norm.toLowerCase() === 'notes.md') return true;
  if (!homeDir || !path.isAbsolute(rawPath)) return false;
  const resolvedRaw = path.resolve(rawPath);
  const rawCandidates = new Set([resolvedRaw]);
  try { rawCandidates.add(fs.realpathSync(resolvedRaw)); } catch { /* New target may not exist yet. */ }
  const homeCandidates = new Set([path.resolve(homeDir)]);
  try { homeCandidates.add(fs.realpathSync(homeDir)); } catch { /* Fall back to the lexical home. */ }
  for (const raw of rawCandidates) {
    for (const home of homeCandidates) {
      const rel = path.relative(home, raw).replace(/\\/gu, '/');
      if (rel.toLowerCase() === 'notes.md') return true;
    }
  }
  return false;
}

/** @template T @param {any} runtime @param {any} caller @param {string} rawPath @param {() => T} fn @returns {T} */
function runWithOptionalNotesLock(runtime, caller, rawPath, fn) {
  const homeDir = resolveBotHomeDir(runtime, caller);
  if (homeDir && targetsBotNotesMd(rawPath, homeDir)) {
    return withNotesLock(homeDir, fn);
  }
  return fn();
}

/** @param {any} runtime @param {any} caller @param {any} handle @param {any} committed @param {string} writtenText */
function syncBotHomeMemoryAfterCommit(runtime, caller, handle, committed, writtenText) {
  if (handle.rootKind !== 'botHome') return;
  const rel = String(committed?.relPath ?? handle.relPath ?? '').replace(/\\/gu, '/').replace(/^\.\//u, '');
  if (!isIndexableBotSourceFile(rel)) return;
  const homeDir = resolveBotHomeDir(runtime, caller);
  if (!homeDir) return;
  try {
    if (typeof runtime?.memoryService?.syncBotFile === 'function') {
      runtime.memoryService.syncBotFile({ botId: caller.bot.id, homeDir, relPath: rel, content: writtenText });
    } else if (typeof runtime?.memoryService?.indexBotMemory === 'function') {
      runtime.memoryService.indexBotMemory({ botId: caller.bot.id, homeDir });
    }
    runtime?.eventBus?.emit?.({ botIds: [caller.bot.id], kinds: ['bot'] });
  } catch {
    // Best-effort FTS sync must not roll back an already committed file write.
  }
}

/** @param {any} runtime @param {any} caller @param {any} args */
function executeHandleBoundWrite(runtime, caller, args) {
  const rawPath = extractRawTargetPath(args?.path ?? args?.file_path ?? args?.filePath);
  if (!rawPath) return errOut('invalid_path: path is required.');
  if (typeof args?.content !== 'string') return errOut('invalid_argument: content must be a string.');

  return runWithOptionalNotesLock(runtime, caller, rawPath, () => {
    const handle = openBotAuthorizedPathHandle(runtime, caller.bot, rawPath, {
      mode: 'write',
      openFile: true,
      createParents: true,
      includeOfficeExportGrants: true,
      sessionId: caller.sessionId ?? null,
    });
    if (!handle.ok) return errOut(`${handle.code}: ${handle.reason}`);

    try {
      const existingText = handle.existed ? readVerifiedFdUtf8(handle.fd) : '';
      const soulCheck = applySoulNeverGuardIfNeeded(handle, existingText, args.content);
      if (!soulCheck.ok) return errOut(soulCheck.error);
      const committed = handle.writeAtomicSync(soulCheck.text);
      syncBotHomeMemoryAfterCommit(runtime, caller, handle, committed, soulCheck.text);
      return okOut(JSON.stringify({
        ok: true,
        path: committed.canonicalPath,
        relPath: committed.relPath,
        rootKind: handle.rootKind,
        bytes: committed.bytes,
      }));
    } catch (error) {
      return formatCommitError(error);
    } finally {
      handle.close();
    }
  });
}

/**
 * Validate and extract `bot_file_edit` arguments.
 * @param {any} args
 * @returns {{ ok: true, rawPath: string, oldText: string, newText: string, replaceAll: boolean } | { ok: false, error: string }}
 */
function parseEditArgs(args) {
  const rawPath = extractRawTargetPath(args?.path ?? args?.file_path ?? args?.filePath);
  if (!rawPath) return { ok: false, error: 'invalid_path: path is required.' };
  const oldText = args?.oldText ?? args?.old_text;
  const newText = args?.newText ?? args?.new_text;
  if (typeof oldText !== 'string' || oldText.length === 0) {
    return { ok: false, error: 'invalid_argument: oldText must be a non-empty string.' };
  }
  if (typeof newText !== 'string') {
    return { ok: false, error: 'invalid_argument: newText must be a string.' };
  }
  return { ok: true, rawPath, oldText, newText, replaceAll: args?.replaceAll === true };
}

/** @param {any} runtime @param {any} caller @param {any} args */
function executeHandleBoundEdit(runtime, caller, args) {
  const parsed = parseEditArgs(args);
  if (!parsed.ok) return errOut(parsed.error);

  return runWithOptionalNotesLock(runtime, caller, parsed.rawPath, () => {
    const handle = openBotAuthorizedPathHandle(runtime, caller.bot, parsed.rawPath, {
      mode: 'write',
      openFile: true,
      createParents: false,
      includeOfficeExportGrants: true,
      sessionId: caller.sessionId ?? null,
    });
    if (!handle.ok) return errOut(`${handle.code}: ${handle.reason}`);

    try {
      if (!handle.existed || handle.fd === null) {
        return errOut(`path_not_found: Cannot edit non-existent file "${parsed.rawPath}".`);
      }
      const beforeText = readVerifiedFdUtf8(handle.fd);
      const edited = computeExactEdit(beforeText, parsed.oldText, parsed.newText, parsed.replaceAll);
      if (!edited.ok) return errOut(edited.error);
      const soulCheck = applySoulNeverGuardIfNeeded(handle, beforeText, edited.nextText);
      if (!soulCheck.ok) return errOut(soulCheck.error);
      const committed = handle.writeAtomicSync(soulCheck.text);
      syncBotHomeMemoryAfterCommit(runtime, caller, handle, committed, soulCheck.text);
      return okOut(JSON.stringify({
        ok: true,
        path: committed.canonicalPath,
        relPath: committed.relPath,
        rootKind: handle.rootKind,
        replacements: edited.replacements,
        bytes: committed.bytes,
      }));
    } catch (error) {
      return formatCommitError(error);
    } finally {
      handle.close();
    }
  });
}

/**
 * Create the handle-bound Bot filesystem mutation tools (`bot_file_write`, `bot_file_edit`).
 * Mounted in `bot-tools-registry.js` for `dsh-bot` body (replaces unbound `tool-fs` mutations).
 * @param {{
 *   getRuntime?: () => any,
 *   resolveCaller?: (runtime: any, exec: any) => any,
 * }} [deps]
 */
export function createHandleBoundBotFsTools(deps = {}) {
  const getRuntime = typeof deps.getRuntime === 'function' ? deps.getRuntime : () => null;
  const resolveCaller = typeof deps.resolveCaller === 'function'
    ? deps.resolveCaller
    : (/** @type {any} */ runtime, /** @type {any} */ exec) => resolveBotForSession(runtime, exec);

  /** @param {any} exec @returns {{ ok: true, runtime: any, caller: any } | { ok: false, error: string }} */
  const resolveContext = (exec) => {
    const runtime = getRuntime();
    if (!runtime) return { ok: false, error: 'Bots runtime unavailable.' };
    const caller = resolveCaller(runtime, exec);
    if (!caller?.bot) return { ok: false, error: 'Caller bot context unavailable.' };
    return { ok: true, runtime, caller };
  };

  return [
    {
      name: 'bot_file_write',
      description: 'Write UTF-8 text atomically through the handle-bound write fence (<botHome> writable files, non-Git writableDirs, or one-time office export grants). Preserves SOUL.md ## Never.',
      timeoutMs: 20_000,
      parameters: {
        path: { type: 'string', description: 'Relative path inside <botHome> or absolute path inside an authorized non-Git directory.', required: true },
        content: { type: 'string', description: 'Full UTF-8 content to write.', required: true },
      },
      output: genericOutput,
      presentCall: () => ({ card: 'generic', title: 'bot_file_write', kind: 'other', content: [] }),
      /** @param {any} args @param {any} exec */
      async execute(args, exec) {
        const ctx = resolveContext(exec);
        if (!ctx.ok) return errOut(ctx.error);
        return executeHandleBoundWrite(ctx.runtime, ctx.caller, args);
      },
    },
    {
      name: 'bot_file_edit',
      description: 'Edit an existing UTF-8 file atomically through the handle-bound write fence (reads from verified fd, verifies inode identity before commit, preserves SOUL.md ## Never).',
      timeoutMs: 20_000,
      parameters: {
        path: { type: 'string', description: 'Relative path inside <botHome> or absolute path inside an authorized non-Git directory.', required: true },
        oldText: { type: 'string', description: 'Exact existing substring to replace.', required: true },
        newText: { type: 'string', description: 'Replacement text.', required: true },
        replaceAll: { type: 'boolean', description: 'Replace every occurrence of oldText (default false).' },
      },
      output: genericOutput,
      presentCall: () => ({ card: 'generic', title: 'bot_file_edit', kind: 'other', content: [] }),
      /** @param {any} args @param {any} exec */
      async execute(args, exec) {
        const ctx = resolveContext(exec);
        if (!ctx.ok) return errOut(ctx.error);
        return executeHandleBoundEdit(ctx.runtime, ctx.caller, args);
      },
    },
  ];
}
