import { spawnSync } from 'node:child_process';
import {
  copyFileSync,
  existsSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  rmSync,
} from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { inspectLocalImageId, runSandboxImageProbe } from './sandbox-image-probe.mjs';

const SCRIPT_DIR = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(SCRIPT_DIR, '..');
const DEFAULT_TAG = 'ghcr.io/wisle-ai/sandbox-harness:v1';

export const REQUIRED_DSH_SHARED_EXPORTS = [
  './workspace-access',
  './model-pricing',
  './git-worktree',
  './internal-secret',
  './verify-command',
  './managed-task-runtime',
  './secret-redactor',
  './path-guard',
  './lib/workspace-access.mjs',
];

export const REQUIRED_DSH_WHALE_EXPORTS = [
  '.',
  './tools',
  './bot-tools',
  './worker-tools',
  './preset',
  './whale-domain-codec',
  './fencing-guard',
];

function isExcludedVendorFile(name) {
  return (
    name.endsWith('.test.js') ||
    name.endsWith('.test.mjs') ||
    name.endsWith('.test.ts') ||
    name.endsWith('.spec.js') ||
    name.endsWith('.spec.mjs') ||
    name === '.DS_Store' ||
    name === 'Thumbs.db'
  );
}

function copyDirWhitelist(srcDir, destDir) {
  let count = 0;
  mkdirSync(destDir, { recursive: true });
  for (const entry of readdirSync(srcDir, { withFileTypes: true })) {
    if (entry.isSymbolicLink()) continue;
    if (isExcludedVendorFile(entry.name)) continue;
    const srcPath = join(srcDir, entry.name);
    const destPath = join(destDir, entry.name);
    if (entry.isDirectory()) {
      count += copyDirWhitelist(srcPath, destPath);
    } else if (entry.isFile()) {
      mkdirSync(dirname(destPath), { recursive: true });
      copyFileSync(srcPath, destPath);
      count += 1;
    }
  }
  return count;
}

/**
 * Sync runtime-only `dsh-shared` and `dsh-whale` closures from the desktop repo
 * into `docker/vendor/` (strictly excluding tests and dev-only sources).
 */
export function syncVendorClosures({ desktopRepoRoot, repoRoot = REPO_ROOT }) {
  const absDesktop = resolve(desktopRepoRoot);
  const srcShared = join(absDesktop, 'vendor', 'dsh-shared');
  const srcWhale = join(absDesktop, 'vendor', 'dsh-whale');
  if (!existsSync(join(srcShared, 'package.json'))) {
    throw new Error(`Missing vendor/dsh-shared/package.json under ${absDesktop}`);
  }
  if (!existsSync(join(srcWhale, 'package.json'))) {
    throw new Error(`Missing vendor/dsh-whale/package.json under ${absDesktop}`);
  }

  const destShared = join(repoRoot, 'docker', 'vendor', 'dsh-shared');
  const destWhale = join(repoRoot, 'docker', 'vendor', 'dsh-whale');

  rmSync(destShared, { recursive: true, force: true });
  mkdirSync(destShared, { recursive: true });
  copyFileSync(join(srcShared, 'package.json'), join(destShared, 'package.json'));
  const sharedFiles = 1 + copyDirWhitelist(join(srcShared, 'lib'), join(destShared, 'lib'));

  rmSync(destWhale, { recursive: true, force: true });
  mkdirSync(destWhale, { recursive: true });
  let whaleFiles = 0;
  for (const topFile of ['package.json', 'cordis.patch.yml']) {
    const src = join(srcWhale, topFile);
    if (existsSync(src)) {
      copyFileSync(src, join(destWhale, topFile));
      whaleFiles += 1;
    }
  }
  for (const subDir of ['lib', join('src', 'shared'), 'presets']) {
    const src = join(srcWhale, subDir);
    if (existsSync(src)) {
      whaleFiles += copyDirWhitelist(src, join(destWhale, subDir));
    }
  }

  return {
    desktopRepoRoot: absDesktop,
    destShared,
    destWhale,
    sharedFiles,
    whaleFiles,
  };
}

function resolveExportTarget(pkgExports, key) {
  const entry = pkgExports?.[key];
  if (typeof entry === 'string') return entry;
  if (entry && typeof entry === 'object') {
    if (typeof entry.import === 'string') return entry.import;
    if (typeof entry.default === 'string') return entry.default;
  }
  return null;
}

export function verifyWhaleSandboxClosure(repoRoot = REPO_ROOT) {
  const sharedRoot = join(repoRoot, 'docker', 'vendor', 'dsh-shared');
  const whaleRoot = join(repoRoot, 'docker', 'vendor', 'dsh-whale');
  const sharedPkgPath = join(sharedRoot, 'package.json');
  const whalePkgPath = join(whaleRoot, 'package.json');

  const missingSharedExports = [];
  if (!existsSync(sharedPkgPath)) {
    missingSharedExports.push('package.json');
  } else {
    const sharedPkg = JSON.parse(readFileSync(sharedPkgPath, 'utf8'));
    for (const expKey of REQUIRED_DSH_SHARED_EXPORTS) {
      const relTarget = resolveExportTarget(sharedPkg.exports, expKey);
      if (!relTarget || !existsSync(join(sharedRoot, relTarget))) {
        missingSharedExports.push(expKey);
      }
    }
  }

  const missingWhaleExports = [];
  let hasBotPreset = false;
  let hasBotWorkerPreset = false;
  if (!existsSync(whalePkgPath)) {
    missingWhaleExports.push('package.json');
  } else {
    const whalePkg = JSON.parse(readFileSync(whalePkgPath, 'utf8'));
    for (const expKey of REQUIRED_DSH_WHALE_EXPORTS) {
      const relTarget = resolveExportTarget(whalePkg.exports, expKey);
      if (!relTarget || !existsSync(join(whaleRoot, relTarget))) {
        missingWhaleExports.push(expKey);
      }
    }
    const presetRel = resolveExportTarget(whalePkg.exports, './preset');
    const presetPath = presetRel ? join(whaleRoot, presetRel) : '';
    if (presetPath && existsSync(presetPath)) {
      const presetSrc = readFileSync(presetPath, 'utf8');
      hasBotPreset = /BOT_PRESET_ID\s*=\s*['"]dsh-bot['"]/.test(presetSrc) && presetSrc.includes('dsh-whale/bot-tools');
      hasBotWorkerPreset =
        /BOT_WORKER_PRESET_ID\s*=\s*['"]dsh-bot-worker['"]/.test(presetSrc) &&
        presetSrc.includes('dsh-whale/worker-tools');
    }
  }

  return {
    dshSharedExportsComplete: missingSharedExports.length === 0,
    dshWhalePresetAndExportsComplete:
      missingWhaleExports.length === 0 && hasBotPreset && hasBotWorkerPreset,
    missingSharedExports,
    missingWhaleExports,
    hasBotPreset,
    hasBotWorkerPreset,
  };
}

export function parseBuildArgs(argv) {
  const options = {
    dryRun: false,
    tag: process.env.WISLE_SANDBOX_IMAGE || DEFAULT_TAG,
    platform: '',
    noCache: false,
    push: false,
    dockerBin: process.env.WISLE_DOCKER_BIN || 'docker',
    buildArgs: [],
    syncFrom: '',
  };

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--dry-run') {
      options.dryRun = true;
    } else if (arg === '--no-cache') {
      options.noCache = true;
    } else if (arg === '--push') {
      options.push = true;
    } else if (arg === '--tag' || arg === '-t') {
      const val = argv[i + 1];
      if (!val) throw new Error(`${arg} requires an image tag`);
      options.tag = val;
      i += 1;
    } else if (arg === '--platform') {
      const val = argv[i + 1];
      if (!val) throw new Error('--platform requires a value');
      options.platform = val;
      i += 1;
    } else if (arg === '--docker-bin') {
      const val = argv[i + 1];
      if (!val) throw new Error('--docker-bin requires a binary path');
      options.dockerBin = val;
      i += 1;
    } else if (arg === '--sync-from') {
      const val = argv[i + 1];
      if (!val) throw new Error('--sync-from requires a desktop repo path');
      options.syncFrom = val;
      i += 1;
    } else if (arg === '--build-arg') {
      const val = argv[i + 1];
      if (!val || !val.includes('=')) throw new Error('--build-arg requires KEY=VALUE');
      options.buildArgs.push(val);
      i += 1;
    } else {
      throw new Error(`Unknown argument: ${arg}`);
    }
  }

  return options;
}

export function validateSandboxDockerfile(repoRoot = REPO_ROOT) {
  const dockerfilePath = join(repoRoot, 'docker', 'Dockerfile.sandbox');
  const entrypointPath = join(repoRoot, 'docker', 'sandbox-entrypoint.mjs');
  const patchPath = join(repoRoot, 'docker', 'sandbox-patch.yml');
  const pluginPath = join(repoRoot, 'docker', 'wisle-sandbox-plugin', 'index.mjs');
  const snapshotHelperPath = join(repoRoot, 'docker', 'sandbox-volume-snapshot.mjs');

  if (!existsSync(dockerfilePath)) {
    throw new Error(`Missing Dockerfile.sandbox at ${dockerfilePath}`);
  }
  if (!existsSync(entrypointPath)) {
    throw new Error(`Missing sandbox-entrypoint.mjs at ${entrypointPath}`);
  }
  if (!existsSync(patchPath)) {
    throw new Error(`Missing sandbox-patch.yml at ${patchPath}`);
  }
  if (!existsSync(pluginPath)) {
    throw new Error(`Missing wisle-sandbox-plugin/index.mjs at ${pluginPath}`);
  }
  if (!existsSync(snapshotHelperPath)) {
    throw new Error(`Missing sandbox-volume-snapshot.mjs at ${snapshotHelperPath}`);
  }

  const content = readFileSync(dockerfilePath, 'utf8');
  const patchContent = readFileSync(patchPath, 'utf8');
  const pluginContent = readFileSync(pluginPath, 'utf8');
  const pluginDir = join(repoRoot, 'docker', 'wisle-sandbox-plugin');
  const contractPath = join(pluginDir, 'rpc-contract.json');
  const signaturePath = join(pluginDir, 'rpc-signature.mjs');
  const verifyRuntimePath = join(pluginDir, 'verify-runtime.mjs');
  const manifestModulePath = join(pluginDir, 'rpc-manifest.mjs');
  const imageProbePath = join(pluginDir, 'image-probe.mjs');

  let contractJson = null;
  if (existsSync(contractPath)) {
    try {
      contractJson = JSON.parse(readFileSync(contractPath, 'utf8'));
    } catch {
      contractJson = null;
    }
  }
  const requiredList = contractJson && contractJson.required
    ? Object.values(contractJson.required).flat()
    : [];
  const requiredSet = new Set(requiredList);
  const optionalEntries = contractJson && contractJson.optional ? Object.entries(contractJson.optional) : [];
  const contractPolicyConsistent = Boolean(
    contractJson &&
    Number.isInteger(contractJson.revision) &&
    Array.isArray(contractJson.required?.session) &&
    contractJson.wire &&
    typeof contractJson.wire === 'object' &&
    requiredList.length > 0 &&
    new Set(requiredList).size === requiredList.length &&
    requiredList.every((name) => Array.isArray(contractJson.wire[name]) &&
      contractJson.wire[name].length > 0 &&
      contractJson.wire[name].every((hash) => /^[0-9a-f]{24}$/.test(hash))) &&
    optionalEntries.every(([name, entry]) =>
      typeof entry?.feature === 'string' && entry.feature.length > 0 &&
      typeof entry?.fallback === 'string' && requiredSet.has(entry.fallback) && Boolean(contractJson.wire[name]))
  );
  const verifyRuntimeContent = existsSync(verifyRuntimePath) ? readFileSync(verifyRuntimePath, 'utf8') : '';
  const signatureContent = existsSync(signaturePath) ? readFileSync(signaturePath, 'utf8') : '';

  const contractChecks = {
    contractPolicyConsistent,
    sessionPageRequired: contractJson?.required?.session?.includes('session/page') === true &&
      requiredList.length === 14,
    runtimeVerifierUsesContractAndSignature:
      /rpc-contract\.json/.test(verifyRuntimeContent) &&
      /rpc-signature\.mjs/.test(verifyRuntimeContent) &&
      /signature\(/.test(verifyRuntimeContent) &&
      /export function signature\(/.test(signatureContent),
    manifestGeneratedAtBuild:
      existsSync(manifestModulePath) &&
      /writeRpcManifest/.test(content) &&
      content.includes('/opt/wisle/harness/rpc-manifest.json'),
    healthzAdvertisesSessionRpc:
      /readRpcHealthInfoSync/.test(pluginContent) &&
      /sessionRpc/.test(pluginContent),
    buildSelfCheckRunsInImage:
      existsSync(imageProbePath) &&
      /image-probe\.mjs --self-check/.test(content),
  };

  const patchIds = Array.from(patchContent.matchAll(/^\s*-\s*id:\s*([A-Za-z0-9._-]+)\s*$/gm)).map(
    (m) => m[1],
  );
  const uniquePatchIds = new Set(patchIds);
  const whalePatchCount = patchIds.filter((id) => id === 'dsh-whale').length;
  const bridgePatchCount = patchIds.filter((id) => id === 'wisle-sandbox-bridge').length;
  const closure = verifyWhaleSandboxClosure(repoRoot);

  const checks = {
    nodeRuntime: /^FROM\s+node:(2[4-9]|[3-9]\d)/m.test(content),
    gitInstalled: /\bgit\b/.test(content),
    harnessInstalled: /@deepseek-ai\/dsh/.test(content),
    runtimeMethodsVerified: /wisle-sandbox-plugin\/verify-runtime\.mjs/.test(content) &&
      /await verifySandboxRuntime\(\)/.test(content),
    sandboxPluginPresent: /wisle-sandbox-plugin/.test(content),
    nonRootUser: /^USER\s+wisle\b/m.test(content),
    isolatedHomeEnv: /DSH_CLOUD_ISOLATED_HOME=1/.test(content),
    entrypointPresent: /sandbox-entrypoint\.mjs/.test(content),
  };

  const dockerfileDshMatch = content.match(/@deepseek-ai\/dsh@([0-9A-Za-z._-]+)/);
  const dockerfileDshVersion = dockerfileDshMatch?.[1] || '';
  const whalePkgJson = JSON.parse(
    readFileSync(join(repoRoot, 'docker', 'vendor', 'dsh-whale', 'package.json'), 'utf8'),
  );
  const whalePeerDshEntries = Object.entries(whalePkgJson.peerDependencies || {}).filter(([k]) =>
    k.startsWith('@deepseek-ai/dsh-'),
  );
  const whalePeersSupportDockerfileDsh =
    Boolean(dockerfileDshVersion) &&
    whalePeerDshEntries.length > 0 &&
    whalePeerDshEntries.every(([, range]) => String(range).includes(dockerfileDshVersion));

  const securityChecks = {
    tiniInit: /\/usr\/bin\/tini/.test(content),
    volumeDeclared: /^VOLUME\s+\["\/home\/wisle\/\.dsh"\]/m.test(content),
    volumeSnapshotHelperPresent: /sandbox-volume-snapshot\.mjs/.test(content),
    noHardcodedInternalToken: !/WISLE_SANDBOX_INTERNAL_TOKEN\s*=/.test(content),
    cordisPatchSingleMount:
      bridgePatchCount === 1 &&
      whalePatchCount === 1 &&
      uniquePatchIds.size === patchIds.length,
    pluginNoDuplicateWhaleMount: !/dsh-whale/.test(pluginContent),
    pluginInternalAuthGuard:
      /WISLE_SANDBOX_INTERNAL_TOKEN/.test(pluginContent) &&
      /timingSafeEqual/.test(pluginContent) &&
      /x-wisle-internal-token/.test(pluginContent),
    pluginSwitchEndpointsPresent:
      pluginContent.includes('/_wisle/sessions/materialize') &&
      pluginContent.includes('/_wisle/sessions/export-active') &&
      pluginContent.includes('/_wisle/sessions/activate') &&
      pluginContent.includes('/_wisle/sessions/discard'),
    pluginWakeAndBotEndpointsPresent:
      pluginContent.includes('/_wisle/bots/wake-run') &&
      pluginContent.includes('/_wisle/bots/state-stage') &&
      pluginContent.includes('/_wisle/bots/state-activate') &&
      pluginContent.includes('/_wisle/bots/state-export'),
    dockerfileInstallsWhaleAndShared:
      /docker\/vendor\/dsh-shared\/\s+\/opt\/wisle\/harness\/node_modules\/dsh-shared\//.test(content) &&
      /docker\/vendor\/dsh-whale\/\s+\/opt\/wisle\/harness\/node_modules\/dsh-whale\//.test(content),
    dshSharedExportsComplete: closure.dshSharedExportsComplete,
    dshWhalePresetAndExportsComplete: closure.dshWhalePresetAndExportsComplete,
    whalePeersSupportDockerfileDsh,
  };

  for (const [name, passed] of Object.entries({ ...checks, ...securityChecks })) {
    if (!passed) {
      const detail =
        name === 'dshSharedExportsComplete'
          ? ` (missing: ${closure.missingSharedExports.join(', ')})`
          : name === 'dshWhalePresetAndExportsComplete'
            ? ` (missing: ${closure.missingWhaleExports.join(', ')}, botPreset=${closure.hasBotPreset}, workerPreset=${closure.hasBotWorkerPreset})`
            : '';
      throw new Error(`Dockerfile.sandbox failed validation check: ${name}${detail}`);
    }
  }
  for (const [name, passed] of Object.entries(contractChecks)) {
    if (!passed) {
      throw new Error(`Dockerfile.sandbox failed contract/manifest validation check: ${name}`);
    }
  }
  return {
    dockerfilePath,
    entrypointPath,
    patchPath,
    pluginPath,
    snapshotHelperPath,
    checks,
    securityChecks,
    contractChecks,
  };
}

export function buildDockerImagePlan(argv, repoRoot = REPO_ROOT) {
  const opts = parseBuildArgs(argv);
  if (opts.syncFrom) {
    syncVendorClosures({ desktopRepoRoot: opts.syncFrom, repoRoot });
  }
  const validation = validateSandboxDockerfile(repoRoot);

  const dockerArgs = [
    'build',
    '-f',
    'docker/Dockerfile.sandbox',
    '-t',
    opts.tag,
  ];
  if (opts.platform) {
    dockerArgs.push('--platform', opts.platform);
  }
  if (opts.noCache) {
    dockerArgs.push('--no-cache');
  }
  for (const pair of opts.buildArgs) {
    dockerArgs.push('--build-arg', pair);
  }
  dockerArgs.push('.');

  const pushArgs = opts.push ? ['push', opts.tag] : null;
  return {
    dryRun: opts.dryRun,
    dockerBin: opts.dockerBin,
    tag: opts.tag,
    push: opts.push,
    pushArgs,
    args: dockerArgs,
    command: `${opts.dockerBin} ${dockerArgs.join(' ')}`,
    contextDir: repoRoot,
    dockerfile: validation.dockerfilePath,
    entrypoint: validation.entrypointPath,
    checks: validation.checks,
    securityChecks: validation.securityChecks,
    contractChecks: validation.contractChecks,
  };
}

export function runBuildSandboxImage(
  argv = process.argv.slice(2),
  repoRoot = REPO_ROOT,
  deps = {},
) {
  const plan = buildDockerImagePlan(argv, repoRoot);
  if (plan.dryRun) {
    return { status: 0, plan, pushed: false };
  }

  const spawnSyncImpl = deps.spawnSyncImpl || spawnSync;
  const result = spawnSyncImpl(plan.dockerBin, plan.args, {
    cwd: repoRoot,
    stdio: 'inherit',
  });
  if (result.error) {
    throw result.error;
  }
  if ((result.status ?? 1) !== 0) {
    return { status: result.status ?? 1, plan, pushed: false };
  }

  // Default local builds never push anything to a registry.
  if (!plan.push) {
    return { status: 0, plan, pushed: false };
  }

  // --push safety contract: build locally, verify the exact local image ID in a
  // container probe, re-verify the tag still resolves to that same image ID, and
  // only then push the tag. Never pass --push to `docker build`.
  let imageId;
  try {
    imageId = inspectLocalImageId(plan.tag, {
      dockerBin: plan.dockerBin,
      cwd: repoRoot,
      spawnSyncImpl,
    });
  } catch (err) {
    return {
      status: 1,
      plan,
      pushed: false,
      stage: 'image-inspect',
      error: err instanceof Error ? err.message : String(err),
    };
  }

  const probe = (deps.runImageProbeImpl || runSandboxImageProbe)(
    { imageId, tag: plan.tag, dockerBin: plan.dockerBin, cwd: repoRoot },
    { spawnSyncImpl, dockerBin: plan.dockerBin, cwd: repoRoot },
  );
  if (!probe || probe.ok !== true) {
    return {
      status: 1,
      plan,
      pushed: false,
      imageId,
      stage: probe?.stage || 'in-image-probe',
      error: probe?.message || 'Sandbox image acceptance probe failed; refusing to push',
    };
  }

  let currentTagId;
  try {
    currentTagId = inspectLocalImageId(plan.tag, {
      dockerBin: plan.dockerBin,
      cwd: repoRoot,
      spawnSyncImpl,
    });
  } catch (err) {
    return {
      status: 1,
      plan,
      pushed: false,
      imageId,
      stage: 'tag-recheck',
      error: err instanceof Error ? err.message : String(err),
    };
  }
  if (currentTagId !== imageId || probe.imageId !== imageId) {
    return {
      status: 1,
      plan,
      pushed: false,
      imageId,
      currentTagId,
      stage: 'tag-image-id-mismatch',
      error: `Tag ${plan.tag} changed during verification (${imageId} -> ${currentTagId}); refusing to push`,
    };
  }

  const pushResult = spawnSyncImpl(plan.dockerBin, plan.pushArgs, {
    cwd: repoRoot,
    stdio: 'inherit',
  });
  if (pushResult.error) {
    throw pushResult.error;
  }
  return {
    status: pushResult.status ?? 1,
    plan,
    pushed: (pushResult.status ?? 1) === 0,
    imageId,
  };
}

const isEntrypoint =
  typeof process.argv[1] === 'string' &&
  import.meta.url === pathToFileURL(process.argv[1]).href;

if (isEntrypoint) {
  try {
    const out = runBuildSandboxImage(process.argv.slice(2));
    if (out.plan.dryRun) {
      console.log(JSON.stringify(out.plan, null, 2));
    }
    process.exitCode = out.status;
  } catch (err) {
    console.error(err instanceof Error ? err.message : String(err));
    process.exitCode = 1;
  }
}
