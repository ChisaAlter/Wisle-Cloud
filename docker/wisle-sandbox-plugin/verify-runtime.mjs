// Check the installed controllers, not just the package's peer dependency range.
// A sandbox that starts successfully can still lack the RPCs used by the desktop.
// Method sets and wire signatures come from the shared desktop RPC contract.
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { pathToFileURL } from 'node:url';
import { signature } from './rpc-signature.mjs';

const CONTRACT_URL = new URL('./rpc-contract.json', import.meta.url);

export function loadRpcContract() {
  return JSON.parse(readFileSync(CONTRACT_URL, 'utf8'));
}

async function loadControllerMethodsFromEntry(entry) {
  const { default: remote } = await import(new URL('typert.remote-client.js', entry).href);
  return remote.spec.methods;
}

export async function controllerMethods(controller) {
  const entry = import.meta.resolve(`@deepseek-ai/dsh-api-${controller}-controller`);
  return loadControllerMethodsFromEntry(entry);
}

export function controllerMethodsAt(packageJsonPath) {
  const req = createRequire(packageJsonPath);
  return (controller) => {
    const entry = pathToFileURL(req.resolve(`@deepseek-ai/dsh-api-${controller}-controller`)).href;
    return loadControllerMethodsFromEntry(entry);
  };
}

function isAllowedSignature(contract, name, method) {
  const allowed = Array.isArray(contract.wire?.[name]) ? contract.wire[name] : [];
  return allowed.includes(signature(method));
}

export async function verifySandboxRuntime(methodsFor = controllerMethods, contract = loadRpcContract()) {
  const cache = new Map();
  const load = (controller) => {
    if (!cache.has(controller)) cache.set(controller, Promise.resolve(methodsFor(controller)));
    return cache.get(controller);
  };

  const missing = [];
  const incompatible = [];
  const verifiedRequired = [];
  for (const [controller, names] of Object.entries(contract.required)) {
    const methods = await load(controller);
    for (const name of names) {
      if (!methods || typeof methods !== 'object' || !Object.hasOwn(methods, name)) {
        missing.push(name);
        continue;
      }
      if (!isAllowedSignature(contract, name, methods[name])) {
        incompatible.push(`${name} (${signature(methods[name])})`);
      } else {
        verifiedRequired.push(name);
      }
    }
  }
  if (missing.length) throw new Error(`Sandbox runtime lacks desktop RPCs: ${missing.join(', ')}`);
  if (incompatible.length) {
    throw new Error(`Sandbox runtime RPC signatures not in contract.wire: ${incompatible.join(', ')}`);
  }

  const optionalIncompatible = [];
  for (const name of Object.keys(contract.optional || {})) {
    const controller = name.split('/')[0];
    const methods = await load(controller);
    if (methods && typeof methods === 'object' && Object.hasOwn(methods, name) &&
        !isAllowedSignature(contract, name, methods[name])) {
      optionalIncompatible.push(`${name} (${signature(methods[name])})`);
    }
  }
  if (optionalIncompatible.length) {
    throw new Error(`Sandbox runtime optional RPC signatures not in contract.wire: ${optionalIncompatible.join(', ')}`);
  }

  return { revision: contract.revision, methods: verifiedRequired };
}
