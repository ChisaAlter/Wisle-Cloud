/**
 * Wisle Cloud — Device Subagent agent tools (`device-agent-tools.js`).
 *
 * Lets the primary cloud bot delegate compile / test / build-and-fix tasks to
 * isolated subagent sessions running on the user's own online Windows/Mac/Linux
 * devices via Wisle-Cloud's trusted runner device-agent bridge.
 *
 * Activation fence matches `remote-device-tools.js`:
 *   Registers ONLY inside isolated cloud space runners where
 *   `WISLE_RUNNER_ISOLATED === '1'`, `WISLE_CLOUD_CONTROL_URL` and `WISLE_SPACE_ID`
 *   are configured (or when invoked from `wisle-sandbox-plugin` `/_wisle/bootstrap`).
 */

import { createControlRequester, definedProps, resolveRemoteDeviceToolsConfig, resolveDefineToolAsync, resolveDefineToolSync } from './remote-device-client.js';

export const DEVICE_AGENT_TOOLS_TIMEOUT_MS = 620_000;

const STRUCTURED_OUTPUT = {
  schema: /** @type {const} */ ({
    type: 'object',
    additionalProperties: true,
    properties: {
      ok: { type: 'boolean', required: true },
    },
  }),
  render: (_args, value) => [{
    type: /** @type {const} */ ('text'),
    text: typeof value === 'string' ? value : JSON.stringify(value, null, 2),
  }],
};

function cleanFailure(res) {
  const rawCode = typeof res?.code === 'string' ? res.code : '';
  const rawMessage = typeof res?.error === 'string' ? res.error : '';
  const code = !rawCode || rawCode === 'INTERNAL_ERROR' ? 'DEVICE_AGENT_REQUEST_FAILED' : rawCode;
  const message = rawMessage && !rawMessage.includes('INTERNAL_ERROR')
    ? rawMessage
    : '设备子代理请求失败，请稍后重试或检查目标设备在线状态';
  return {
    ok: false,
    code,
    message,
    error: message,
    retryable: Boolean(res?.retryable),
  };
}

/**
 * Build the device subagent tool definitions using `defineTool`.
 * @param {{ defineTool: Function, config: NonNullable<ReturnType<typeof resolveRemoteDeviceToolsConfig>>, fetchImpl: typeof fetch, token?: string }} deps
 * @returns {any[]}
 */
export function buildDeviceAgentTools({ defineTool, config, fetchImpl, token }) {
  const { request } = createControlRequester({ config, fetchImpl, token });
  const root = '/api/v1/runner/device-agent';

  const listTool = defineTool({
    name: 'wisle_device_agent_list',
    description: 'List your own desktop devices in this space (deviceId, machineId, name, platform win32/darwin/linux, online status, cloud sharing readiness, shared workspace paths, and available models as provider/model). Use this first to pick target devices for compile/test/build tasks.',
    parameters: {
      includeModels: { type: 'boolean', description: 'Include available models per ready device (default true).' },
      onlineOnly: { type: 'boolean', description: 'When true, omit offline devices from the list (default false so offline status is visible).' },
    },
    output: STRUCTURED_OUTPUT,
    isConcurrencySafe: () => true,
    timeoutMs: 60_000,
    async execute(args, exec) {
      const query = args.includeModels === false ? '?includeModels=false' : '';
      const res = await request('GET', `${root}/devices${query}`, {
        signal: exec?.signal,
        timeoutMs: 30_000,
      });
      if (!res.ok) return cleanFailure(res);
      const data = res.data && typeof res.data === 'object' ? res.data : {};
      const devices = Array.isArray(data.devices)
        ? (args.onlineOnly ? data.devices.filter((d) => d && d.online) : data.devices)
        : [];
      return {
        ...data,
        ok: data.ok !== false,
        devices,
        shownCount: devices.length,
      };
    },
  });

  const dispatchTool = defineTool({
    name: 'wisle_device_agent_dispatch',
    description: 'Create an isolated subagent session on a specified online user device (e.g. Windows or Mac) and delegate a compile/test/build-and-fix task to execute locally on that machine. Pass cwd (or workspaceId) from wisle_device_agent_list, and optionally model as "provider/model". By default returns immediately with taskId and sessionId; pass waitTimeoutMs (e.g. 120000) to block until the turn finishes or the wait window ends.',
    timeoutMs: DEVICE_AGENT_TOOLS_TIMEOUT_MS,
    parameters: {
      deviceId: { type: 'string', description: 'Target device ID from wisle_device_agent_list (preferred).' },
      machineId: { type: 'string', description: 'Target machine ID alternative when deviceId is not known.' },
      task: { type: 'string', required: true, description: 'Clear task instruction for the device subagent, e.g. "执行 npm run build 和测试，修复编译错误并汇报结果".' },
      cwd: { type: 'string', description: 'Project directory on the target device (must be inside its authorized/shared workspace roots).' },
      workspaceId: { type: 'string', description: 'Workspace ID on the target device as an alternative to cwd.' },
      model: { type: 'string', description: 'Optional model selection: "provider/model" or bare model id from wisle_device_agent_list. Omit to use the device default/synced model.' },
      provider: { type: 'string', description: 'Optional provider id when passing a bare model id in model.' },
      sessionId: { type: 'string', description: 'Optional existing task sessionId to send a follow-up instruction in the same device subagent session.' },
      clientRequestId: { type: 'string', description: 'Optional idempotency key for prompt deduplication.' },
      waitTimeoutMs: { type: 'integer', description: 'Max milliseconds (0..600000) to wait for task completion before returning current status. Default 0 = return immediately (async).' },
      includeLogs: { type: 'boolean', description: 'Include recent key tool/command log snippets (default true).' },
    },
    output: STRUCTURED_OUTPUT,
    async execute(args, exec) {
      const waitMs = Number.isInteger(args.waitTimeoutMs) ? Math.min(600_000, Math.max(0, args.waitTimeoutMs)) : 0;
      const res = await request('POST', `${root}/dispatch`, {
        signal: exec?.signal,
        timeoutMs: Math.max(30_000, waitMs + 15_000),
        body: definedProps({
          deviceId: args.deviceId,
          machineId: args.machineId,
          task: args.task,
          cwd: args.cwd,
          workspaceId: args.workspaceId,
          model: args.model,
          provider: args.provider,
          sessionId: args.sessionId,
          clientRequestId: args.clientRequestId,
          waitTimeoutMs: waitMs,
          includeLogs: args.includeLogs,
        }),
      });
      if (!res.ok) return cleanFailure(res);
      const data = res.data && typeof res.data === 'object' ? res.data : {};
      return { ...data, ok: data.ok !== false };
    },
  });

  const statusTool = defineTool({
    name: 'wisle_device_agent_status',
    description: 'Poll status, concise summary, final assistant report and key command logs of a device subagent task by taskId (or deviceId + sessionId). Use waitTimeoutMs (e.g. 120000) to long-poll until completion; timedOutWaiting=true means the device agent is still running and you should poll again.',
    timeoutMs: DEVICE_AGENT_TOOLS_TIMEOUT_MS,
    parameters: {
      taskId: { type: 'string', description: 'Task ID returned by wisle_device_agent_dispatch.' },
      deviceId: { type: 'string', description: 'Target device ID (optional disambiguation when querying by sessionId).' },
      sessionId: { type: 'string', description: 'Subagent session ID on the target device.' },
      waitTimeoutMs: { type: 'integer', description: 'Max milliseconds (0..600000) to long-poll for completion (default 0 = single immediate poll).' },
      includeLogs: { type: 'boolean', description: 'Include recent key tool/command log snippets (default true).' },
    },
    output: STRUCTURED_OUTPUT,
    isConcurrencySafe: () => true,
    async execute(args, exec) {
      const waitMs = Number.isInteger(args.waitTimeoutMs) ? Math.min(600_000, Math.max(0, args.waitTimeoutMs)) : 0;
      const res = await request('POST', `${root}/status`, {
        signal: exec?.signal,
        timeoutMs: Math.max(30_000, waitMs + 15_000),
        body: definedProps({
          taskId: args.taskId,
          deviceId: args.deviceId,
          sessionId: args.sessionId,
          waitTimeoutMs: waitMs,
          includeLogs: args.includeLogs,
        }),
      });
      if (!res.ok) return cleanFailure(res);
      const data = res.data && typeof res.data === 'object' ? res.data : {};
      return { ...data, ok: data.ok !== false };
    },
  });

  const cancelTool = defineTool({
    name: 'wisle_device_agent_cancel',
    description: 'Cancel a running device subagent task on a target device by taskId (or deviceId + sessionId).',
    parameters: {
      taskId: { type: 'string', description: 'Task ID returned by wisle_device_agent_dispatch.' },
      deviceId: { type: 'string', description: 'Target device ID when cancelling by sessionId.' },
      sessionId: { type: 'string', description: 'Subagent session ID on the target device.' },
    },
    output: STRUCTURED_OUTPUT,
    timeoutMs: 45_000,
    async execute(args, exec) {
      const res = await request('POST', `${root}/cancel`, {
        signal: exec?.signal,
        timeoutMs: 30_000,
        body: definedProps({
          taskId: args.taskId,
          deviceId: args.deviceId,
          sessionId: args.sessionId,
        }),
      });
      if (!res.ok) return cleanFailure(res);
      return { ok: true, ...(res.data && typeof res.data === 'object' ? res.data : {}) };
    },
  });

  return [listTool, dispatchTool, statusTool, cancelTool];
}

/**
 * Register device subagent tools on Cordis `ctx` inside an isolated cloud runner.
 * @param {any} ctx
 * @param {{ env?: Record<string, string | undefined>, fetchImpl?: typeof fetch, defineTool?: Function, token?: string }} [options]
 * @returns {{ active: boolean, ready: Promise<boolean>, dispose: () => void }}
 */
export function registerDeviceAgentTools(ctx, options = {}) {
  const env = options.env || process.env;
  const config = resolveRemoteDeviceToolsConfig(env);
  if (!config || !ctx || typeof ctx.inject !== 'function') {
    return { active: false, ready: Promise.resolve(false), dispose: () => undefined };
  }
  const fetchImpl = typeof options.fetchImpl === 'function' ? options.fetchImpl : globalThis.fetch;
  if (typeof fetchImpl !== 'function') {
    return { active: false, ready: Promise.resolve(false), dispose: () => undefined };
  }

  let disposed = false;
  /** @type {Array<() => void>} */
  const disposers = [];
  /** @type {(value: boolean) => void} */
  let resolveReady = () => undefined;
  let readySettled = false;
  const readyPromise = new Promise((resolve) => {
    resolveReady = resolve;
  });
  const settleReady = (value) => {
    if (readySettled) return;
    readySettled = true;
    resolveReady(Boolean(value));
  };

  const disposeAll = () => {
    disposed = true;
    settleReady(false);
    while (disposers.length > 0) {
      const fn = disposers.pop();
      try { fn?.(); } catch { /* ignore disposer error */ }
    }
  };

  const mountTools = (toolCtx, defineTool) => {
    if (disposed || typeof toolCtx?.tools?.register !== 'function') return false;
    const tools = buildDeviceAgentTools({ defineTool, config, fetchImpl, token: options.token });
    for (const tool of tools) {
      const off = toolCtx.tools.register(tool);
      if (typeof off === 'function') disposers.push(off);
    }
    return true;
  };

  ctx.inject(['tools'], (toolCtx) => {
    const syncDefineTool = typeof options.defineTool === 'function'
      ? options.defineTool
      : resolveDefineToolSync(env);

    if (syncDefineTool) {
      settleReady(mountTools(toolCtx, syncDefineTool));
    } else {
      resolveDefineToolAsync(env)
        .then((defineTool) => settleReady(mountTools(toolCtx, defineTool)))
        .catch(() => settleReady(false));
    }

    const effectHost = typeof toolCtx?.effect === 'function' ? toolCtx : (typeof ctx?.effect === 'function' ? ctx : null);
    if (effectHost) {
      effectHost.effect(() => disposeAll, 'dsh-cloud: device-agent-tools');
    }
    return disposeAll;
  });

  return {
    active: true,
    ready: readyPromise,
    dispose: disposeAll,
  };
}
