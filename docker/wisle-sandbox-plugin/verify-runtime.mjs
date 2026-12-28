// Check the installed controllers, not just the package's peer dependency range.
// A sandbox that starts successfully can still lack the RPCs used by the desktop.
const requiredMethods = {
  settings: ['models/catalog'],
  session: [
    'session/list', 'session/create', 'session/follow', 'session/control',
    'session/events', 'session/prompt', 'session/cancel', 'session/rename',
    'session/attachment', 'session/selectModel',
  ],
  workspace: ['workspace/follow', 'workspace/create'],
};

async function controllerMethods(controller) {
  const entry = import.meta.resolve(`@deepseek-ai/dsh-api-${controller}-controller`);
  const { default: remote } = await import(new URL('typert.remote-client.js', entry).href);
  return remote.spec.methods;
}

export async function verifySandboxRuntime(methodsFor = controllerMethods) {
  const missing = [];
  for (const [controller, names] of Object.entries(requiredMethods)) {
    const methods = await methodsFor(controller);
    for (const name of names) {
      if (!Object.hasOwn(methods, name)) missing.push(name);
    }
  }
  if (missing.length) throw new Error(`Sandbox runtime lacks desktop RPCs: ${missing.join(', ')}`);
}
