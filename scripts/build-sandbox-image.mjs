import { spawnSync } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const SCRIPT_DIR = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(SCRIPT_DIR, '..');
const DEFAULT_TAG = 'ghcr.io/wisle-ai/sandbox-harness:v1';

export function parseBuildArgs(argv) {
  const options = {
    dryRun: false,
    tag: process.env.WISLE_SANDBOX_IMAGE || DEFAULT_TAG,
    platform: '',
    noCache: false,
    push: false,
    dockerBin: process.env.WISLE_DOCKER_BIN || 'docker',
    buildArgs: [],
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
  if (!existsSync(dockerfilePath)) {
    throw new Error(`Missing Dockerfile.sandbox at ${dockerfilePath}`);
  }
  if (!existsSync(entrypointPath)) {
    throw new Error(`Missing sandbox-entrypoint.mjs at ${entrypointPath}`);
  }

  const content = readFileSync(dockerfilePath, 'utf8');
  const checks = {
    nodeRuntime: /^FROM\s+node:(2[4-9]|[3-9]\d)/m.test(content),
    gitInstalled: /\bgit\b/.test(content),
    harnessInstalled: /@deepseek-ai\/dsh/.test(content),
    sandboxPluginPresent: /wisle-sandbox-plugin/.test(content),
    nonRootUser: /^USER\s+wisle\b/m.test(content),
    isolatedHomeEnv: /DSH_CLOUD_ISOLATED_HOME=1/.test(content),
    entrypointPresent: /sandbox-entrypoint\.mjs/.test(content),
  };

  for (const [name, passed] of Object.entries(checks)) {
    if (!passed) {
      throw new Error(`Dockerfile.sandbox failed validation check: ${name}`);
    }
  }
  return { dockerfilePath, entrypointPath, checks };
}

export function buildDockerImagePlan(argv, repoRoot = REPO_ROOT) {
  const opts = parseBuildArgs(argv);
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
  if (opts.push) {
    dockerArgs.push('--push');
  }
  dockerArgs.push('.');

  return {
    dryRun: opts.dryRun,
    dockerBin: opts.dockerBin,
    args: dockerArgs,
    command: `${opts.dockerBin} ${dockerArgs.join(' ')}`,
    contextDir: repoRoot,
    dockerfile: validation.dockerfilePath,
    entrypoint: validation.entrypointPath,
    checks: validation.checks,
  };
}

export function runBuildSandboxImage(argv = process.argv.slice(2), repoRoot = REPO_ROOT) {
  const plan = buildDockerImagePlan(argv, repoRoot);
  if (plan.dryRun) {
    return { status: 0, plan };
  }

  const result = spawnSync(plan.dockerBin, plan.args, {
    cwd: repoRoot,
    stdio: 'inherit',
  });
  if (result.error) {
    throw result.error;
  }
  return { status: result.status ?? 1, plan };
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
