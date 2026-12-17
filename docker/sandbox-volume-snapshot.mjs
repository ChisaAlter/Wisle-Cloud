import { createHash, randomUUID, timingSafeEqual } from 'node:crypto';
import {
  copyFileSync,
  existsSync,
  lstatSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  renameSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs';
import { dirname, isAbsolute, join, relative, resolve, sep } from 'node:path';
import { pathToFileURL } from 'node:url';

/**
 * Quiesced volume-level consistency snapshot & rollback helper for `/home/wisle/.dsh`.
 *
 * Ensures DB (`data/bots/bots.db*`), managed bot files (`data/`), Harness JSONL logs (`sessions/`),
 * attachments (`attachments/`), and switch control receipts (`.wisle-receipts/`, `.wisle-frozen/`,
 * `.wisle-active/`) are snapshotted and restored atomically together at a quiesced upgrade boundary.
 */

export const SNAPSHOT_DOMAINS = [
  'sessions',
  'attachments',
  'data',
  '.wisle-receipts',
  '.wisle-frozen',
  '.wisle-active',
  '.wisle-bot-fences',
  '.wisle-bot-receipts',
  '.wisle-wake-claims',
];

const SHA256_HEX_RE = /^[0-9a-f]{64}$/;
const SAFE_LABEL_RE = /^[A-Za-z0-9._-]{1,64}$/;

function sha256Hex(buf) {
  return createHash('sha256').update(buf).digest('hex');
}

function sha256EqualHex(a, b) {
  const normA = String(a || '').trim().toLowerCase();
  const normB = String(b || '').trim().toLowerCase();
  if (!SHA256_HEX_RE.test(normA) || !SHA256_HEX_RE.test(normB)) return false;
  return timingSafeEqual(Buffer.from(normA, 'utf8'), Buffer.from(normB, 'utf8'));
}

function isRelativeInside(rootDir, targetPath) {
  const rel = relative(resolve(rootDir), resolve(targetPath));
  return rel === '' || (rel !== '..' && !rel.startsWith(`..${sep}`) && !isAbsolute(rel));
}

function atomicWriteJson(filePath, value) {
  mkdirSync(dirname(filePath), { recursive: true });
  const tmpPath = `${filePath}.tmp.${process.pid}.${randomUUID()}`;
  try {
    writeFileSync(tmpPath, `${JSON.stringify(value, null, 2)}\n`, 'utf8');
    renameSync(tmpPath, filePath);
  } catch (err) {
    try {
      rmSync(tmpPath, { force: true });
    } catch {
      // Ignore cleanup failure
    }
    throw err;
  }
}

function isTransientFile(name) {
  return (
    name.includes('.tmp.') ||
    name.endsWith('.tmp') ||
    name.endsWith('.lock') ||
    name.endsWith('-shm')
  );
}

/**
 * Verify that `<dshHome>` is at a safe quiesced boundary before snapshotting:
 * - No active `.wisle-staging/` entries in flight (unless `allowPendingStaging: true`)
 * - No non-empty SQLite WAL files (`*-wal`) left uncheckpointed (unless `allowNonEmptyWal: true`)
 */
export function assertVolumeQuiesced(dshHome, options = {}) {
  const absHome = resolve(dshHome);
  if (!existsSync(absHome)) {
    throw new Error(`dshHome does not exist: ${absHome}`);
  }

  if (!options.allowPendingStaging) {
    for (const stagingDirName of ['.wisle-staging', '.wisle-bot-staging']) {
      const stagingRoot = join(absHome, stagingDirName);
      if (existsSync(stagingRoot)) {
        const pending = readdirSync(stagingRoot).filter((name) => !name.startsWith('.'));
        if (pending.length > 0) {
          throw new Error(
            `Volume is not quiesced: ${pending.length} pending staging operation(s) under ${stagingDirName} (${pending.join(', ')})`,
          );
        }
      }
    }
  }

  if (!options.allowNonEmptyWal) {
    const dataRoot = join(absHome, 'data');
    if (existsSync(dataRoot)) {
      const nonEmptyWals = [];
      const stack = [dataRoot];
      while (stack.length > 0) {
        const dir = stack.pop();
        for (const entry of readdirSync(dir, { withFileTypes: true })) {
          if (entry.isSymbolicLink()) continue;
          const full = join(dir, entry.name);
          if (entry.isDirectory()) {
            stack.push(full);
          } else if (entry.isFile() && entry.name.endsWith('-wal')) {
            const st = statSync(full);
            if (st.size > 0) {
              nonEmptyWals.push(relative(absHome, full));
            }
          }
        }
      }
      if (nonEmptyWals.length > 0) {
        throw new Error(
          `Volume is not quiesced: uncheckpointed non-empty SQLite WAL file(s) found (${nonEmptyWals.join(', ')})`,
        );
      }
    }
  }
}

function collectDomainFiles(absHome, domain) {
  const domainRoot = join(absHome, domain);
  if (!existsSync(domainRoot)) return [];
  const rootStat = lstatSync(domainRoot);
  if (rootStat.isSymbolicLink() || !rootStat.isDirectory()) return [];

  const files = [];
  const stack = [domainRoot];
  while (stack.length > 0) {
    const current = stack.pop();
    for (const entry of readdirSync(current, { withFileTypes: true })) {
      if (entry.isSymbolicLink()) {
        throw new Error(`Refusing to snapshot symlink under dshHome: ${join(current, entry.name)}`);
      }
      if (isTransientFile(entry.name)) continue;
      const fullPath = join(current, entry.name);
      if (entry.isDirectory()) {
        stack.push(fullPath);
      } else if (entry.isFile()) {
        const relPath = relative(absHome, fullPath).split(sep).join('/');
        files.push({ fullPath, relPath });
      }
    }
  }
  return files;
}

function computeSnapshotDigest(files) {
  const canonical = JSON.stringify(
    [...files]
      .sort((a, b) => a.relPath.localeCompare(b.relPath))
      .map((f) => ({ relPath: f.relPath, sha256: f.sha256, bytes: f.bytes })),
  );
  return sha256Hex(Buffer.from(canonical, 'utf8'));
}

/**
 * Create a verified volume-level consistency snapshot of `<dshHome>` at a quiesced point.
 */
export function createQuiescedVolumeSnapshot({
  dshHome,
  snapshotRoot,
  label = 'upgrade',
  allowPendingStaging = false,
  allowNonEmptyWal = false,
}) {
  const absHome = resolve(dshHome);
  const absSnapshotRoot = resolve(snapshotRoot);
  if (isRelativeInside(absHome, absSnapshotRoot)) {
    throw new Error('snapshotRoot must be outside dshHome to prevent recursive snapshots');
  }
  const safeLabel = SAFE_LABEL_RE.test(label) ? label : 'upgrade';
  assertVolumeQuiesced(absHome, { allowPendingStaging, allowNonEmptyWal });

  const snapshotId = `snap_${safeLabel}_${Date.now()}_${randomUUID().slice(0, 8)}`;
  const snapshotDir = join(absSnapshotRoot, snapshotId);
  const payloadDir = join(snapshotDir, 'payload');
  mkdirSync(payloadDir, { recursive: true });

  try {
    const manifestFiles = [];
    let totalBytes = 0;

    for (const domain of SNAPSHOT_DOMAINS) {
      const domainFiles = collectDomainFiles(absHome, domain);
      for (const file of domainFiles) {
        const destPath = join(payloadDir, ...file.relPath.split('/'));
        mkdirSync(dirname(destPath), { recursive: true });
        copyFileSync(file.fullPath, destPath);
        const bytes = readFileSync(destPath);
        const sha = sha256Hex(bytes);
        totalBytes += bytes.byteLength;
        manifestFiles.push({
          relPath: file.relPath,
          sha256: sha,
          bytes: bytes.byteLength,
        });
      }
    }

    manifestFiles.sort((a, b) => a.relPath.localeCompare(b.relPath));
    const snapshotDigest = computeSnapshotDigest(manifestFiles);
    const manifest = {
      specVersion: 1,
      snapshotId,
      label: safeLabel,
      createdAtMs: Date.now(),
      domains: [...SNAPSHOT_DOMAINS],
      fileCount: manifestFiles.length,
      totalBytes,
      snapshotDigest,
      files: manifestFiles,
    };
    atomicWriteJson(join(snapshotDir, 'snapshot-manifest.json'), manifest);
    return { ok: true, snapshotDir, manifest };
  } catch (err) {
    try {
      rmSync(snapshotDir, { recursive: true, force: true });
    } catch {
      // Best-effort cleanup
    }
    throw err;
  }
}

/**
 * Re-read every file in a volume snapshot and verify its SHA-256 and whole-volume digest.
 */
export function verifyVolumeSnapshot(snapshotDir) {
  const absSnapshotDir = resolve(snapshotDir);
  const manifestPath = join(absSnapshotDir, 'snapshot-manifest.json');
  if (!existsSync(manifestPath)) {
    throw new Error(`Missing snapshot-manifest.json in ${absSnapshotDir}`);
  }
  const manifest = JSON.parse(readFileSync(manifestPath, 'utf8'));
  if (!manifest || manifest.specVersion !== 1 || !Array.isArray(manifest.files)) {
    throw new Error('Invalid volume snapshot manifest');
  }

  const payloadDir = join(absSnapshotDir, 'payload');
  const verifiedFiles = [];
  for (const item of manifest.files) {
    if (
      typeof item?.relPath !== 'string' ||
      item.relPath.includes('..') ||
      isAbsolute(item.relPath)
    ) {
      throw new Error(`Unsafe relPath in snapshot manifest: ${String(item?.relPath)}`);
    }
    const filePath = join(payloadDir, ...item.relPath.split('/'));
    if (!isRelativeInside(payloadDir, filePath)) {
      throw new Error(`Snapshot file escapes payload dir: ${item.relPath}`);
    }
    if (!existsSync(filePath)) {
      throw new Error(`Missing file in snapshot payload: ${item.relPath}`);
    }
    const bytes = readFileSync(filePath);
    const actualSha = sha256Hex(bytes);
    if (!sha256EqualHex(actualSha, item.sha256)) {
      throw new Error(
        `Snapshot file ${item.relPath} failed SHA-256 verification (expected ${item.sha256}, actual ${actualSha})`,
      );
    }
    verifiedFiles.push({
      relPath: item.relPath,
      sha256: actualSha,
      bytes: bytes.byteLength,
    });
  }

  const recomputedDigest = computeSnapshotDigest(verifiedFiles);
  if (!sha256EqualHex(recomputedDigest, manifest.snapshotDigest)) {
    throw new Error('Snapshot whole-volume digest mismatch');
  }

  return {
    ok: true,
    verified: true,
    snapshotId: manifest.snapshotId,
    snapshotDigest: manifest.snapshotDigest,
    fileCount: verifiedFiles.length,
    manifest,
  };
}

/**
 * Atomically restore a verified volume snapshot back into `<dshHome>`, preserving
 * pre-restore backup and rolling back all domains together on any error.
 */
export function restoreVolumeSnapshot({ snapshotDir, dshHome }) {
  const verified = verifyVolumeSnapshot(snapshotDir);
  const absHome = resolve(dshHome);
  const absPayload = join(resolve(snapshotDir), 'payload');
  mkdirSync(absHome, { recursive: true });

  const rollbackDir = join(absHome, `.wisle-rollback-${process.pid}-${randomUUID().slice(0, 8)}`);
  const movedDomains = [];

  try {
    mkdirSync(rollbackDir, { recursive: true });
    // Stage out existing domains so DB + files + logs swap together
    for (const domain of SNAPSHOT_DOMAINS) {
      const liveDomainPath = join(absHome, domain);
      const backupDomainPath = join(rollbackDir, domain);
      if (existsSync(liveDomainPath)) {
        renameSync(liveDomainPath, backupDomainPath);
        movedDomains.push(domain);
      }
    }

    // Copy verified payload files into clean live domains
    for (const item of verified.manifest.files) {
      const srcPath = join(absPayload, ...item.relPath.split('/'));
      const destPath = join(absHome, ...item.relPath.split('/'));
      if (!isRelativeInside(absHome, destPath)) {
        throw new Error(`Restore target escapes dshHome: ${item.relPath}`);
      }
      mkdirSync(dirname(destPath), { recursive: true });
      copyFileSync(srcPath, destPath);
      const restoredBytes = readFileSync(destPath);
      if (!sha256EqualHex(sha256Hex(restoredBytes), item.sha256)) {
        throw new Error(`Restored file failed readback verification: ${item.relPath}`);
      }
    }

    rmSync(rollbackDir, { recursive: true, force: true });
    return {
      ok: true,
      restored: true,
      snapshotId: verified.snapshotId,
      snapshotDigest: verified.snapshotDigest,
      fileCount: verified.fileCount,
    };
  } catch (err) {
    // Roll back every replaced domain atomically on failure
    for (const domain of SNAPSHOT_DOMAINS) {
      const liveDomainPath = join(absHome, domain);
      if (existsSync(liveDomainPath)) {
        try {
          rmSync(liveDomainPath, { recursive: true, force: true });
        } catch {
          // Ignore partial cleanup error
        }
      }
    }
    for (const domain of movedDomains) {
      const backupDomainPath = join(rollbackDir, domain);
      const liveDomainPath = join(absHome, domain);
      if (existsSync(backupDomainPath)) {
        try {
          renameSync(backupDomainPath, liveDomainPath);
        } catch {
          // Best-effort restore of pre-existing domain
        }
      }
    }
    try {
      rmSync(rollbackDir, { recursive: true, force: true });
    } catch {
      // Ignore rollback dir cleanup error
    }
    throw err;
  }
}

const isEntrypoint =
  typeof process.argv[1] === 'string' &&
  import.meta.url === pathToFileURL(process.argv[1]).href;

if (isEntrypoint) {
  const [cmd, ...rest] = process.argv.slice(2);
  const argMap = new Map();
  for (let i = 0; i < rest.length; i += 2) {
    if (rest[i]?.startsWith('--') && rest[i + 1]) {
      argMap.set(rest[i].slice(2), rest[i + 1]);
    }
  }
  try {
    const dshHome = argMap.get('dsh-home') || process.env.DSH_HOME || '/home/wisle/.dsh';
    if (cmd === 'create') {
      const snapshotRoot = argMap.get('snapshot-root');
      if (!snapshotRoot) throw new Error('--snapshot-root is required');
      const out = createQuiescedVolumeSnapshot({
        dshHome,
        snapshotRoot,
        label: argMap.get('label') || 'upgrade',
      });
      console.log(JSON.stringify(out, null, 2));
    } else if (cmd === 'verify') {
      const snapshotDir = argMap.get('snapshot-dir');
      if (!snapshotDir) throw new Error('--snapshot-dir is required');
      const out = verifyVolumeSnapshot(snapshotDir);
      console.log(JSON.stringify(out, null, 2));
    } else if (cmd === 'restore') {
      const snapshotDir = argMap.get('snapshot-dir');
      if (!snapshotDir) throw new Error('--snapshot-dir is required');
      const out = restoreVolumeSnapshot({ snapshotDir, dshHome });
      console.log(JSON.stringify(out, null, 2));
    } else {
      throw new Error('Usage: node sandbox-volume-snapshot.mjs <create|verify|restore> [--dsh-home ...] [--snapshot-root ... | --snapshot-dir ...]');
    }
  } catch (err) {
    console.error(err instanceof Error ? err.message : String(err));
    process.exitCode = 1;
  }
}
