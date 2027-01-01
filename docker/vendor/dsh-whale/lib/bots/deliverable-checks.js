/**
 * Deterministic, zero-LLM deliverable verification for non-code outputs
 * (reports, specs, Markdown drafts, JSON artifacts, etc.).
 * Enforces root containment and a 32 MiB file read cap.
 */
import fs from 'node:fs';
import path from 'node:path';

export const MAX_DELIVERABLE_CHECKS = 20;
export const MAX_DELIVERABLE_FILE_BYTES = 32 * 1024 * 1024;
export const VALID_DELIVERABLE_CHECK_TYPES = new Set([
  'file_exists',
  'contains',
  'not_contains',
  'heading',
  'min_bytes',
]);

const HEADING_LINE_RE = /^#{1,6}\s+(.+?)\s*#*$/u;

/** @param {string} message @param {string} [code] */
function invalidArg(message, code = 'invalid_argument') {
  return Object.assign(new Error(message), { code });
}

/** @param {string} rawPath */
function normalizeRelativeLabel(rawPath) {
  return String(rawPath ?? '').trim().replace(/\\/gu, '/');
}

/** @param {string} type @param {any} rawItem @param {number} index */
function validateCheckParams(type, rawItem, index) {
  const rawText = typeof rawItem.text === 'string' ? rawItem.text.trim() : undefined;
  const needsText = type === 'contains' || type === 'not_contains' || type === 'heading';
  if (needsText && !rawText) {
    throw invalidArg(`deliverableChecks[${index}].text is required for type "${type}"`);
  }
  const minBytes = rawItem.minBytes !== undefined ? Number(rawItem.minBytes) : undefined;
  if (type === 'min_bytes' && (!Number.isFinite(minBytes) || Number(minBytes) < 0)) {
    throw invalidArg(`deliverableChecks[${index}].minBytes must be a non-negative number`);
  }
  const label = typeof rawItem.label === 'string' ? rawItem.label.trim().slice(0, 120) : '';
  return {
    ...(rawText !== undefined ? { text: rawText } : {}),
    ...(rawItem.caseSensitive === true ? { caseSensitive: true } : {}),
    ...(type === 'min_bytes' ? { minBytes: Math.floor(Number(minBytes)) } : {}),
    ...(label ? { label } : {}),
  };
}

/** @param {any} rawItem @param {number} index */
function normalizeSingleCheck(rawItem, index) {
  if (!rawItem || typeof rawItem !== 'object') {
    throw invalidArg(`deliverableChecks[${index}] must be an object`);
  }
  const type = typeof rawItem.type === 'string' ? rawItem.type.trim().toLowerCase() : '';
  if (!VALID_DELIVERABLE_CHECK_TYPES.has(type)) {
    throw invalidArg(`Unsupported deliverable check type at index ${index}: ${String(rawItem.type)}`);
  }
  const relPath = normalizeRelativeLabel(rawItem.path);
  if (!relPath) {
    throw invalidArg(`deliverableChecks[${index}].path is required`);
  }
  return Object.freeze({
    type,
    path: relPath,
    ...validateCheckParams(type, rawItem, index),
  });
}

/**
 * Validate and freeze optional `deliverableChecks` array.
 * Returns `null` when omitted or empty.
 * @param {unknown} raw
 */
export function normalizeDeliverableChecks(raw) {
  if (raw === undefined || raw === null) return null;
  if (!Array.isArray(raw)) throw invalidArg('deliverableChecks must be an array');
  if (raw.length === 0) return null;
  if (raw.length > MAX_DELIVERABLE_CHECKS) {
    throw invalidArg(`deliverableChecks supports at most ${MAX_DELIVERABLE_CHECKS} items`);
  }
  return Object.freeze(raw.map((item, idx) => normalizeSingleCheck(item, idx)));
}

/** @param {string} targetPath */
function safeRealpathOrResolve(targetPath) {
  const abs = path.resolve(targetPath);
  let cursor = abs;
  /** @type {string[]} */
  const tail = [];
  while (true) {
    if (fs.existsSync(cursor)) {
      try {
        const real = fs.realpathSync(cursor);
        return tail.length > 0 ? path.join(real, ...tail.reverse()) : real;
      } catch {
        break;
      }
    }
    const parent = path.dirname(cursor);
    if (parent === cursor) break;
    tail.push(path.basename(cursor));
    cursor = parent;
  }
  return abs;
}

/** @param {string} candidate @param {string} root */
function isInsideRoot(candidate, root) {
  const rel = path.relative(root, candidate);
  return rel === '' || (!rel.startsWith('..') && !path.isAbsolute(rel));
}

/**
 * Resolve a deliverable check path safely inside allowed roots (`cwd`, `botHome`).
 * @param {string} rawPath
 * @param {string[]} roots
 * @returns {{ ok: true, resolved: string } | { ok: false, code: string, message: string }}
 */
export function resolveSafeDeliverablePath(rawPath, roots) {
  const cleanRoots = (Array.isArray(roots) ? roots : [])
    .filter((r) => typeof r === 'string' && r.trim())
    .map((r) => safeRealpathOrResolve(r));
  if (cleanRoots.length === 0) {
    return { ok: false, code: 'root_unavailable', message: 'No workspace root available for deliverable check' };
  }
  const candidateRaw = path.isAbsolute(rawPath) ? rawPath : path.resolve(cleanRoots[0], rawPath);
  const resolved = safeRealpathOrResolve(candidateRaw);
  if (!cleanRoots.some((root) => isInsideRoot(resolved, root))) {
    return { ok: false, code: 'path_outside_root', message: `Path escapes allowed workspace roots: ${rawPath}` };
  }
  return { ok: true, resolved };
}

/** @param {string} content @param {string} expected @param {boolean} caseSensitive */
function matchesHeading(content, expected, caseSensitive) {
  const needle = caseSensitive ? expected.trim() : expected.trim().toLowerCase();
  for (const line of content.replace(/\r\n/gu, '\n').split('\n')) {
    const match = HEADING_LINE_RE.exec(line.trim());
    if (!match) continue;
    const headingText = caseSensitive ? match[1].trim() : match[1].trim().toLowerCase();
    if (headingText === needle || headingText.includes(needle)) return true;
  }
  return false;
}

/** @param {any} check @param {string} resolved */
function evaluateContentCheck(check, resolved) {
  const stat = fs.statSync(resolved);
  if (!stat.isFile()) return { passed: false, exists: true, detail: `Not a regular file: ${check.path}` };
  if (check.type === 'file_exists') return { passed: true, exists: true, detail: `Exists (${stat.size} B)` };
  if (check.type === 'min_bytes') {
    const passed = stat.size >= Number(check.minBytes ?? 0);
    return { passed, exists: true, detail: `${stat.size} B (min ${check.minBytes} B)` };
  }
  if (stat.size > MAX_DELIVERABLE_FILE_BYTES) {
    return { passed: false, exists: true, detail: `File exceeds 32 MiB cap (${stat.size} B)` };
  }
  const content = fs.readFileSync(resolved, 'utf8');
  const caseSensitive = check.caseSensitive === true;
  const hay = caseSensitive ? content : content.toLowerCase();
  const needle = caseSensitive ? String(check.text ?? '') : String(check.text ?? '').toLowerCase();
  if (check.type === 'contains') {
    const passed = hay.includes(needle);
    return { passed, exists: true, detail: passed ? `Contains "${check.text}"` : `Missing text "${check.text}"` };
  }
  if (check.type === 'not_contains') {
    const passed = !hay.includes(needle);
    return { passed, exists: true, detail: passed ? `Does not contain "${check.text}"` : `Forbidden text found "${check.text}"` };
  }
  const passed = matchesHeading(content, String(check.text ?? ''), caseSensitive);
  return { passed, exists: true, detail: passed ? `Heading found "${check.text}"` : `Missing heading "${check.text}"` };
}

/** @param {any} check @param {string[]} roots */
function evaluateSingleCheck(check, roots) {
  const safe = resolveSafeDeliverablePath(check.path, roots);
  if (!safe.ok) {
    return { ...check, passed: false, exists: false, code: safe.code, detail: safe.message };
  }
  if (!fs.existsSync(safe.resolved)) {
    return { ...check, passed: false, exists: false, code: 'file_missing', detail: `File not found: ${check.path}` };
  }
  try {
    const res = evaluateContentCheck(check, safe.resolved);
    return { ...check, ...res, resolvedPath: safe.resolved };
  } catch (err) {
    return {
      ...check,
      passed: false,
      exists: false,
      code: 'read_error',
      detail: err instanceof Error ? err.message : String(err),
    };
  }
}

/**
 * Extract deduplicated existing artifact paths from a deliverable check report.
 * @param {{ results?: Array<{ exists?: boolean, path?: string }> } | null | undefined} report
 */
export function extractDeliverablePaths(report) {
  /** @type {Set<string>} */
  const seen = new Set();
  for (const row of Array.isArray(report?.results) ? report.results : []) {
    if (row?.exists && typeof row.path === 'string' && row.path.trim()) {
      seen.add(row.path.trim());
    }
  }
  return [...seen];
}

/**
 * Evaluate deterministic deliverable checks against `cwd` and/or `botHome`.
 * @param {readonly any[]} checks
 * @param {{ cwd?: string | null, botHome?: string | null }} [rootsInput]
 */
export function runDeliverableChecks(checks, rootsInput = {}) {
  const list = Array.isArray(checks) ? checks : [];
  const roots = [rootsInput?.cwd, rootsInput?.botHome].filter((v) => typeof v === 'string' && v.trim());
  const results = list.map((check) => evaluateSingleCheck(check, /** @type {string[]} */ (roots)));
  const passedCount = results.filter((r) => r.passed).length;
  const failedCount = results.length - passedCount;
  const report = {
    status: failedCount === 0 ? 'passed' : 'failed',
    total: results.length,
    passedCount,
    failedCount,
    results,
  };
  return { ...report, artifacts: extractDeliverablePaths(report) };
}

/**
 * Format a concise summary string for execution receipts and briefs.
 * @param {{ status?: string, total?: number, passedCount?: number, failedCount?: number, results?: any[] } | null | undefined} report
 */
export function formatDeliverableChecksSummary(report) {
  if (!report || !report.total) return '';
  if (report.status === 'passed') {
    return `交付校验通过 (${report.passedCount}/${report.total})`;
  }
  const firstFail = (report.results ?? []).find((r) => !r.passed);
  const reason = firstFail ? `${firstFail.label || firstFail.path}: ${firstFail.detail}` : 'check_failed';
  return `交付校验失败 (${report.failedCount}/${report.total}): ${reason}`;
}
