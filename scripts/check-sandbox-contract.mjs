// Cloud-side RPC contract and signature gate.
// Verifies the shared contract policy, Dockerfile/manifest static wiring, and the
// real published controller declarations installed by Dockerfile.sandbox. Also
// runs negative controls against the real rpc-contract.json to prove a missing
// session/page or altered wire signature fails closed. Never runs docker or pushes.
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import {
  buildRpcManifest,
  sessionRpcFromManifest,
  verifyRpcManifestAgainstContract,
} from '../docker/wisle-sandbox-plugin/rpc-manifest.mjs';
import { signature } from '../docker/wisle-sandbox-plugin/rpc-signature.mjs';
import {
  controllerMethodsAt,
  loadRpcContract,
  verifySandboxRuntime,
} from '../docker/wisle-sandbox-plugin/verify-runtime.mjs';
import { buildDockerImagePlan, validateSandboxDockerfile } from './build-sandbox-image.mjs';

const SCRIPT_DIR = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(SCRIPT_DIR, '..');

export function dockerfileDshVersion(repoRoot = REPO_ROOT) {
  const dockerfile = readFileSync(join(repoRoot, 'docker', 'Dockerfile.sandbox'), 'utf8');
  const match = dockerfile.match(/@deepseek-ai\/dsh@([0-9A-Za-z._-]+)/);
  if (!match) throw new Error('Dockerfile.sandbox does not pin @deepseek-ai/dsh version');
  return match[1];
}

async function expectFailure(label, fn, pattern) {
  let error = null;
  try {
    await fn();
  } catch (err) {
    error = err;
  }
  if (!error) throw new Error(`Negative control did not fail: ${label}`);
  if (!pattern.test(String(error.message || error))) {
    throw new Error(`Negative control failed with unexpected message (${label}): ${error.message}`);
  }
  return error.message;
}

export async function runContractChecks({ repoRoot = REPO_ROOT } = {}) {
  const contract = loadRpcContract();
  const validation = validateSandboxDockerfile(repoRoot);
  const localPlan = buildDockerImagePlan(['--dry-run', '--tag', 'wisle-sandbox-check:local'], repoRoot);
  if (localPlan.args.includes('--push')) {
    throw new Error('Default local build plan must never include --push');
  }
  const pushDryRun = buildDockerImagePlan(['--dry-run', '--push', '--tag', 'registry.example.invalid/sandbox:test'], repoRoot);
  if (pushDryRun.args.includes('--push') || !pushDryRun.push || !pushDryRun.pushArgs?.length) {
    throw new Error('--push dry-run must use local build followed by a separate verified push step');
  }

  const version = dockerfileDshVersion(repoRoot);
  const tempDir = mkdtempSync(join(tmpdir(), 'wisle-contract-'));
  let manifest;
  const negativeControls = {};
  try {
    writeFileSync(join(tempDir, 'package.json'), JSON.stringify({
      name: 'wisle-sandbox-contract-check',
      version: '1.0.0',
      private: true,
      type: 'module',
    }));
    execFileSync('npm', [
      'install', '--omit=dev', '--no-audit', '--no-fund', '--ignore-scripts',
      `@deepseek-ai/dsh@${version}`,
    ], { cwd: tempDir, stdio: ['ignore', 'pipe', 'pipe'], timeout: 240000 });

    const methodsFor = controllerMethodsAt(join(tempDir, 'package.json'));
    const verified = await verifySandboxRuntime(methodsFor, contract);
    const requiredCount = Object.values(contract.required).flat().length;
    if (verified.methods.length !== requiredCount || requiredCount !== 14 || !verified.methods.includes('session/page')) {
      throw new Error(`Expected all 14 required RPCs verified including session/page, got ${verified.methods.join(', ')}`);
    }

    const methodsByController = {};
    const groups = new Set(Object.keys(contract.required));
    for (const name of Object.keys(contract.optional || {})) {
      const group = name.split('/')[0];
      if (Object.hasOwn(contract.required, group)) groups.add(group);
    }
    for (const group of groups) methodsByController[group] = await methodsFor(group);

    const dshPkg = JSON.parse(readFileSync(join(tempDir, 'node_modules', '@deepseek-ai', 'dsh', 'package.json'), 'utf8'));
    manifest = buildRpcManifest({
      methodsByController,
      contract,
      dshVersion: dshPkg.version,
    });
    const sessionRpc = verifyRpcManifestAgainstContract(manifest, contract);
    if (JSON.stringify(sessionRpc) !== JSON.stringify(sessionRpcFromManifest(manifest))) {
      throw new Error('sessionRpc derivation mismatch');
    }

    // Capability honesty: optional feature flags may be true only when every
    // controller method mapped to that feature is present in the controller spec.
    for (const [name, spec] of Object.entries(contract.optional || {})) {
      const group = name.split('/')[0];
      const present = Boolean(methodsByController[group] && Object.hasOwn(methodsByController[group], name));
      if (manifest.capabilities[spec.feature] === true && !present) {
        throw new Error(`Manifest claims ${spec.feature} without controller method ${name}`);
      }
      if (spec.feature === 'ensureBlank' && manifest.capabilities.ensureBlank && sessionRpc.ensureBlank !== true) {
        throw new Error('ensureBlank capability inconsistent with sessionRpc');
      }
    }

    // Negative control 1: missing session/page must fail against the unmodified contract.
    const withoutPage = async (controller) => {
      const methods = { ...(await methodsFor(controller)) };
      if (controller === 'session') delete methods['session/page'];
      return methods;
    };
    negativeControls.missingSessionPage = await expectFailure(
      'missing session/page',
      () => verifySandboxRuntime(withoutPage, contract),
      /session\/page/,
    );

    // Negative control 2: altered wire signature (not prose description) must fail.
    const tamperedSignature = async (controller) => {
      const methods = { ...(await methodsFor(controller)) };
      if (controller === 'session') {
        const original = methods['session/page'];
        methods['session/page'] = {
          ...original,
          parameters: [...(original.parameters || []), { name: '__tamperedParam', source: 'json', codec: { kind: 'string' } }],
        };
      }
      return methods;
    };
    const originalSig = signature((await methodsFor('session'))['session/page']);
    const tamperedSig = signature((await tamperedSignature('session'))['session/page']);
    if (originalSig === tamperedSig) {
      throw new Error('Tamper control did not change the wire signature hash');
    }
    negativeControls.tamperedWireSignature = await expectFailure(
      'tampered session/page signature',
      () => verifySandboxRuntime(tamperedSignature, contract),
      /session\/page/,
    );

    return {
      ok: true,
      revision: contract.revision,
      dshVersion: version,
      requiredVerified: verified.methods.length,
      sessionRpc,
      capabilities: manifest.capabilities,
      contractChecks: validation.contractChecks,
      negativeControls,
    };
  } finally {
    rmSync(tempDir, { recursive: true, force: true });
  }
}

const isMain = typeof process.argv[1] === 'string' &&
  import.meta.url === pathToFileURL(process.argv[1]).href;

if (isMain) {
  runContractChecks()
    .then((out) => console.log(JSON.stringify(out, null, 2)))
    .catch((err) => {
      console.error(err instanceof Error ? err.stack || err.message : String(err));
      process.exitCode = 1;
    });
}
