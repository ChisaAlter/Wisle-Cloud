// Build and read /opt/wisle/harness/rpc-manifest.json and derive /healthz sessionRpc.
// Capabilities are derived from the installed controller method declarations and
// verified against rpc-contract.json. Plugin stub-only handlers are never treated
// as controller support, and `adapters` stays empty unless a real wire adapter exists.
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { signature } from './rpc-signature.mjs';
import { controllerMethods, loadRpcContract, verifySandboxRuntime } from './verify-runtime.mjs';

export const DEFAULT_IMAGE_MANIFEST_PATH = '/opt/wisle/harness/rpc-manifest.json';
const CONTRACT_URL = new URL('./rpc-contract.json', import.meta.url);
const PLUGIN_MANIFEST_URL = new URL('../../rpc-manifest.json', import.meta.url);

export const CONSERVATIVE_SESSION_RPC = Object.freeze({
  ensureBlank: false,
  readOpen: false,
  sessionReadMode: 'legacyFollow',
});

export function defaultManifestPath() {
  const configured = (process.env.WISLE_RPC_MANIFEST_PATH || '').trim();
  if (configured) return configured;
  return PLUGIN_MANIFEST_URL.protocol === 'file:' ? fileURLToPath(PLUGIN_MANIFEST_URL) : DEFAULT_IMAGE_MANIFEST_PATH;
}

export function contractSha256(contractUrl = CONTRACT_URL) {
  return createHash('sha256').update(readFileSync(contractUrl)).digest('hex');
}

function controllerGroupForMethod(methodName, contract) {
  for (const [group, names] of Object.entries(contract.required)) {
    if (names.includes(methodName)) return group;
  }
  const prefix = methodName.split('/')[0];
  return Object.hasOwn(contract.required, prefix) ? prefix : null;
}

function isPresentMethod(methods, name) {
  return Boolean(methods && typeof methods === 'object' && Object.hasOwn(methods, name));
}

function sortObject(obj) {
  return Object.fromEntries(Object.entries(obj).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)));
}

export function sessionRpcFromManifest(manifest) {
  return {
    ...manifest.capabilities,
    ensureBlank: manifest.capabilities.ensureBlank || manifest.adapters.includes('session/ensureBlank'),
  };
}

export function buildRpcManifest({
  methodsByController,
  contract = loadRpcContract(),
  contractDigest = contractSha256(),
  dshVersion = '',
  adapters = [],
}) {
  const requiredMethods = Object.values(contract.required).flat();
  const optionalMethods = Object.keys(contract.optional || {});
  const signatures = {};
  const supported = new Set();
  const allNames = [...new Set([...requiredMethods, ...optionalMethods])];

  for (const name of allNames) {
    const group = controllerGroupForMethod(name, contract);
    const methods = group !== null ? methodsByController[group] : undefined;
    if (!isPresentMethod(methods, name)) {
      if (requiredMethods.includes(name)) {
        throw new Error(`Cannot build RPC manifest: missing required method ${name}`);
      }
      continue;
    }
    const hash = signature(methods[name]);
    if (!contract.wire?.[name]?.includes(hash)) {
      throw new Error(`Cannot build RPC manifest: unreviewed signature for ${name} (${hash})`);
    }
    signatures[name] = hash;
    supported.add(name);
  }

  const capabilities = {};
  const features = [...new Set(Object.values(contract.optional || {}).map((entry) => entry.feature))];
  for (const feature of features) {
    const featureMethods = optionalMethods.filter((name) => contract.optional[name].feature === feature);
    capabilities[feature] = featureMethods.length > 0 && featureMethods.every((name) => supported.has(name));
  }
  capabilities.sessionReadMode = capabilities.readOpen ? 'readOpen' : 'legacyFollow';

  return {
    revision: contract.revision,
    dshVersion,
    contractSha256: contractDigest,
    methods: [...supported].sort(),
    adapters: [...adapters],
    capabilities: sortObject(capabilities),
    signatures: sortObject(signatures),
  };
}

export function readHarnessVersionFromControllers(methodsForGroupDir) {
  try {
    for (const candidate of methodsForGroupDir) {
      if (existsSync(candidate)) {
        const pkg = JSON.parse(readFileSync(candidate, 'utf8'));
        if (pkg && pkg.name === '@deepseek-ai/dsh' && typeof pkg.version === 'string') return pkg.version;
      }
    }
  } catch {
    // Fall through to walking node_modules from the plugin location.
  }
  return '';
}

export function resolveInstalledDshVersion(extraPackageJsonPaths = []) {
  const pluginDir = fileURLToPath(new URL('.', import.meta.url));
  const candidates = [...extraPackageJsonPaths];
  for (const start of [pluginDir, process.env.DSH_HARNESS_ROOT || '/opt/wisle/harness']) {
    let dir = start;
    for (let i = 0; i < 6; i += 1) {
      candidates.push(join(dir, 'node_modules', '@deepseek-ai', 'dsh', 'package.json'));
      candidates.push(join(dir, '@deepseek-ai', 'dsh', 'package.json'));
      candidates.push(join(dir, 'package.json'));
      const parent = dirname(dir);
      if (parent === dir) break;
      dir = parent;
    }
  }
  return readHarnessVersionFromControllers(candidates);
}

export async function writeRpcManifest({
  pathOrUrl,
  methodsFor = controllerMethods,
  contract = loadRpcContract(),
  contractDigest = contractSha256(),
  dshVersion,
  harnessPackageJsonPath,
} = {}) {
  await verifySandboxRuntime(methodsFor, contract);
  const groups = new Set(Object.keys(contract.required));
  for (const name of Object.keys(contract.optional || {})) {
    const group = controllerGroupForMethod(name, contract);
    if (group) groups.add(group);
  }
  const methodsByController = {};
  for (const group of groups) {
    methodsByController[group] = await methodsFor(group);
  }
  const resolvedVersion = dshVersion ?? resolveInstalledDshVersion(
    harnessPackageJsonPath ? [harnessPackageJsonPath] : [],
  );
  const manifest = buildRpcManifest({
    methodsByController,
    contract,
    contractDigest,
    dshVersion: resolvedVersion,
    adapters: [],
  });
  const target = pathOrUrl
    ? (pathOrUrl instanceof URL ? fileURLToPath(pathOrUrl) : pathOrUrl)
    : defaultManifestPath();
  mkdirSync(dirname(target), { recursive: true });
  writeFileSync(target, JSON.stringify(manifest, null, 2) + '\n', { encoding: 'utf8', mode: 0o644 });
  return { path: target, manifest };
}

function validateManifestShape(manifest) {
  if (!manifest || typeof manifest !== 'object' || !Number.isInteger(manifest.revision)) {
    throw new Error('Invalid rpc-manifest.json: revision must be an integer');
  }
  if (!Array.isArray(manifest.methods) || !Array.isArray(manifest.adapters)) {
    throw new Error('Invalid rpc-manifest.json: methods and adapters must be arrays');
  }
  const caps = manifest.capabilities;
  if (!caps || typeof caps !== 'object' || typeof caps.ensureBlank !== 'boolean' || typeof caps.readOpen !== 'boolean') {
    throw new Error('Invalid rpc-manifest.json: capabilities.ensureBlank and readOpen must be booleans');
  }
  return manifest;
}

export function verifyRpcManifestAgainstContract(manifest, contract = loadRpcContract()) {
  validateManifestShape(manifest);
  if (manifest.revision !== contract.revision) {
    throw new Error(`Manifest revision ${manifest.revision} does not match contract revision ${contract.revision}`);
  }
  const requiredMethods = Object.values(contract.required).flat();
  const missing = requiredMethods.filter((name) => !manifest.methods.includes(name));
  if (missing.length) {
    throw new Error(`Manifest is missing required methods: ${missing.join(', ')}`);
  }
  for (const name of manifest.methods) {
    if (!manifest.signatures?.[name] || !contract.wire?.[name]?.includes(manifest.signatures[name])) {
      throw new Error(`Manifest records an unreviewed signature for method ${name}`);
    }
  }
  return sessionRpcFromManifest(manifest);
}

export function readRpcHealthInfoSync(manifestPath) {
  const target = manifestPath || defaultManifestPath();
  if (!existsSync(target)) {
    return { sessionRpc: { ...CONSERVATIVE_SESSION_RPC }, manifestInfo: null };
  }
  const manifest = validateManifestShape(JSON.parse(readFileSync(target, 'utf8')));
  return {
    sessionRpc: sessionRpcFromManifest(manifest),
    manifestInfo: {
      revision: manifest.revision,
      dshVersion: manifest.dshVersion ?? '',
      contractSha256: manifest.contractSha256 ?? '',
      methodCount: manifest.methods.length,
      adapters: [...manifest.adapters],
    },
  };
}
