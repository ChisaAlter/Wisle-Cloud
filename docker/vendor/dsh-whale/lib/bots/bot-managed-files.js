/**
 * Single authoritative declaration table of host-managed immutable files and
 * controlled projection directories inside a Bot Home (`<botHome>`).
 *
 * Shared by:
 * - `bot-tools-guard.js` (hard write fence for v2 `dsh-bot` body)
 * - `fs-home.js` / memory services (host-managed file awareness)
 *
 * Security invariants:
 * - Case-insensitive normalization (matching Windows NTFS / macOS APFS semantics)
 * - Strips trailing dots and trailing spaces on every path segment before matching
 *   (defending against Win32 filename canonicalization quirks such as `bot.json.` or `AGENTS.md `)
 * - Strips NTFS ADS `:stream` suffixes per segment as defense-in-depth behind pre-fold rejection
 */

/** Exact host-managed relative file paths under `<botHome>`. */
export const MANAGED_BOT_HOME_FILES = Object.freeze([
  'bot.json',
  'AGENTS.md',
  'CLAUDE.md',
  '.whale/bot-tools.json',
  '.whale/memory-migration.json',
]);

/** Host-managed / controlled-projection relative directory prefixes under `<botHome>`. */
export const MANAGED_BOT_HOME_PREFIXES = Object.freeze([
  '.whale',
  'memory/journal',
  'decisions',
  '.claude',
]);

/**
 * Strip trailing Win32 dots/spaces and any NTFS ADS `:stream` suffix on one segment,
 * then lowercase for case-insensitive comparison.
 * @param {string} segment
 * @returns {string}
 */
function normalizeManagedSegment(segment) {
  const colonIdx = segment.indexOf(':');
  const base = colonIdx >= 0 ? segment.slice(0, colonIdx) : segment;
  return base.replace(/[. ]+$/u, '').toLowerCase();
}

/**
 * Normalize a relative `<botHome>` path into lowercase POSIX form with trailing
 * dots/spaces stripped per segment. Returns `''` for empty or parent-traversal paths.
 * @param {unknown} relPath
 * @returns {string}
 */
export function normalizeManagedBotHomeRelPath(relPath) {
  if (typeof relPath !== 'string') return '';
  const trimmed = relPath.trim();
  if (!trimmed) return '';
  let posix = trimmed.replace(/\\/gu, '/');
  while (posix.startsWith('./')) posix = posix.slice(2);
  posix = posix.replace(/^\/+|\/+$/gu, '');
  if (!posix) return '';

  const rawParts = posix.split(/\/+/u);
  /** @type {string[]} */
  const normalized = [];
  for (const part of rawParts) {
    if (!part || part === '.') continue;
    if (part === '..') return '';
    const cleaned = normalizeManagedSegment(part);
    if (!cleaned) return '';
    normalized.push(cleaned);
  }
  return normalized.join('/');
}

const NORMALIZED_MANAGED_FILES = Object.freeze(
  new Set(MANAGED_BOT_HOME_FILES.map((entry) => normalizeManagedBotHomeRelPath(entry)).filter(Boolean)),
);

const NORMALIZED_MANAGED_PREFIXES = Object.freeze(
  MANAGED_BOT_HOME_PREFIXES.map((entry) => normalizeManagedBotHomeRelPath(entry)).filter(Boolean),
);

const ALL_MANAGED_PATHS = Object.freeze([
  ...MANAGED_BOT_HOME_FILES,
  ...MANAGED_BOT_HOME_PREFIXES,
]);

/**
 * Return true when `relPath` refers to a host-managed file or falls inside a
 * host-controlled projection directory under `<botHome>`.
 * @param {unknown} relPath
 * @returns {boolean}
 */
export function isManagedBotHomeRelPath(relPath) {
  const normalized = normalizeManagedBotHomeRelPath(relPath);
  if (!normalized) return false;
  if (NORMALIZED_MANAGED_FILES.has(normalized)) return true;
  for (const prefix of NORMALIZED_MANAGED_PREFIXES) {
    if (normalized === prefix || normalized.startsWith(`${prefix}/`)) return true;
  }
  return false;
}

/**
 * Return the full frozen list of managed `<botHome>` file paths and directory prefixes.
 * Directly compatible with `authorizeWorkspaceAccess(..., { protectedRelPaths })`.
 * @returns {readonly string[]}
 */
export function listManagedBotHomePaths() {
  return ALL_MANAGED_PATHS;
}
