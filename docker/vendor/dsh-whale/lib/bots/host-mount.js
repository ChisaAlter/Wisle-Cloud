/**
 * Lightweight lazy host mounter for Wisle Bots (`dsh-whale` -> `dsh-bots`).
 *
 * Registers `/dsh-bots/*` HTTP routes, `dsh-bot` / `dsh-bot-worker` agent presets,
 * and fast-path tool/skill/session guards WITHOUT importing `runtime.js`
 * (`node:sqlite` + 28 Bots service modules) until `bots.db` exists on disk,
 * `/dsh-bots/*` is called, or a Bot session actually activates.
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  BOT_PRESET_ID,
  BOT_WORKER_PRESET_ID,
  botPresetDefinition,
  botWorkerPresetDefinition,
} from '../preset.js';
import { ensureBuiltinEndTurnTool, installSubagentBriefListener } from './runtime-live-wiring.js';
import { getOrCreateBotAgentLifecycleGate } from './agent-lifecycle-gate.js';

const FAST_MASCOT_PREFIX = '/dsh-bots/assets/mascots/';
const FAST_MASCOT_FILE_RE = /^(?:[A-Z][0-9](?:-rim)?\.(?:svg|webp)|manifest\.json)$/;
const FAST_MASCOTS_DIR = path.resolve(fileURLToPath(new URL('../../assets/mascots/', import.meta.url)));

/** @param {string} filename @param {any} res @param {string} [method] */
function serveFastMascotAsset(filename, res, method = 'GET') {
  if (!FAST_MASCOT_FILE_RE.test(filename)) {
    res.writeHead(404);
    res.end('not found');
    return;
  }
  const target = path.resolve(FAST_MASCOTS_DIR, filename);
  if (!target.startsWith(FAST_MASCOTS_DIR + path.sep) || !fs.existsSync(target)) {
    res.writeHead(404);
    res.end('not found');
    return;
  }
  const data = fs.readFileSync(target);
  const contentType = filename.endsWith('.svg')
    ? 'image/svg+xml; charset=utf-8'
    : (filename.endsWith('.webp') ? 'image/webp' : 'application/json; charset=utf-8');
  res.writeHead(200, {
    'content-type': contentType,
    'cache-control': 'public, max-age=86400, immutable',
    'content-length': data.byteLength,
  });
  res.end(method === 'HEAD' ? undefined : data);
}

/** @param {unknown} preset */
function isBotPresetId(preset) {
  return preset === BOT_PRESET_ID || preset === BOT_WORKER_PRESET_ID;
}

/** @param {any} exec */
function isBotExecution(exec) {
  const preset = exec?.agent?.session?.header?.agentPreset ?? exec?.session?.header?.agentPreset;
  return isBotPresetId(preset);
}

/** @param {string} value */
function normPath(value) {
  const resolved = path.resolve(value);
  return process.platform === 'win32' ? resolved.toLowerCase() : resolved;
}

/** @param {string | undefined} cwd @param {string} botsRoot */
function isUnderBotsRoot(cwd, botsRoot) {
  if (!cwd || !botsRoot) return false;
  const root = normPath(botsRoot);
  const target = normPath(cwd);
  if (target === root) return true;
  const prefix = root.endsWith(path.sep) ? root : `${root}${path.sep}`;
  return target.startsWith(prefix);
}

/**
 * Mount Wisle Bots lazily into a Harness plugin `ctx`.
 * @param {any} ctx
 * @param {{ home: string, allowLegacyMigration?: boolean }} options
 */
export function mountBotsLazy(ctx, { home, allowLegacyMigration = true }) {
  if (!home) return null;
  const botsRoot = path.join(home, 'data', 'bots');
  const dbFile = path.join(botsRoot, 'bots.db');

  /** @type {any} */
  let runtimeMod = null;
  /** @type {Promise<any> | null} */
  let modPromise = null;
  /** @type {any} */
  let instance = null;
  /** @type {string | null} */
  let lastRuntimeError = null;
  let hooksInstalled = false;
  let disposed = false;
  /** @type {Array<() => void>} */
  const hookDisposers = [];

  const ensureRuntimeSync = () => {
    if (disposed || !runtimeMod) return null;
    if (!instance) {
      try {
        instance = runtimeMod.createBotsRuntime({
          ctx,
          dshHome: home,
          allowLegacyMigration,
          _skipImActionBinding: true,
          installAgentPermissionSync: false,
        });
        lastRuntimeError = null;
      } catch (error) {
        lastRuntimeError = error instanceof Error ? error.message : String(error ?? 'bots_runtime_open_failed');
        throw error;
      }
    }
    return instance;
  };

  /** @param {{ forceForBotPreset?: boolean } | null} [hint] */
  const getRuntimeIfReady = (hint = null) => {
    if (disposed) return null;
    if (instance) return instance;
    if (!runtimeMod) return null;
    if (hint?.forceForBotPreset === true || fs.existsSync(dbFile)) {
      return ensureRuntimeSync();
    }
    return null;
  };

  const lifecycleGate = getOrCreateBotAgentLifecycleGate(ctx);

  /** @param {any} mod */
  const installHooksOnce = (mod) => {
    if (hooksInstalled || disposed || !mod) return;
    hooksInstalled = true;
    const dispose = mod.attachBotsHostHooks(ctx, { getRuntimeIfReady, ensureRuntime: ensureRuntimeSync, dshHome: home });
    if (typeof dispose === 'function') hookDisposers.push(dispose);
    lifecycleGate?.markRuntimeHooksReady();
  };

  const loadRuntimeMod = () => {
    if (disposed) return Promise.resolve(null);
    if (runtimeMod) {
      installHooksOnce(runtimeMod);
      return Promise.resolve(runtimeMod);
    }
    if (!modPromise) {
      modPromise = import('./runtime.js')
        .then((loaded) => {
          runtimeMod = loaded;
          installHooksOnce(loaded);
          return loaded;
        })
        .catch((error) => {
          lastRuntimeError = error instanceof Error ? error.message : String(error ?? 'bots_lazy_load_failed');
          ctx?.logger?.warn?.(`dsh-bots lazy load failed: ${error?.message ?? error}`);
          return null;
        })
        .finally(() => {
          modPromise = null;
        });
    }
    return modPromise;
  };

  const ensureRuntimeAsync = async () => {
    if (disposed) return null;
    await loadRuntimeMod();
    return ensureRuntimeSync();
  };

  // Preload runtime hooks asynchronously ONLY when persistent Bots state already
  // exists on disk; fresh non-Bot sessions keep zero Bots/SQLite imports.
  const hasPersistedDb = fs.existsSync(dbFile);
  if (hasPersistedDb) {
    void loadRuntimeMod();
  }

  // Trigger lazy runtime load if a Bot session activates before `/dsh-bots/*` runs.
  // Routed through BotAgentLifecycleGate so non-Bot sessions short-circuit in O(1) with 0 fs.existsSync.
  if (lifecycleGate) {
    if (hasPersistedDb) {
      lifecycleGate.setPendingStoreHydrator(() => {
        if (disposed) return null;
        if (runtimeMod) {
          try {
            return ensureRuntimeSync();
          } catch {
            return null;
          }
        }
        return ensureRuntimeAsync().catch(() => null);
      });
      hookDisposers.push(() => lifecycleGate.setPendingStoreHydrator(null));
    }
    if (!hooksInstalled) {
      lifecycleGate.setRuntimeHooksPending(true);
      hookDisposers.push(() => lifecycleGate.setRuntimeHooksPending(false));
    }
    const offCreated = lifecycleGate.registerHandler('host-mount:lazy-load', () => {
      if (hooksInstalled || disposed) return;
      void loadRuntimeMod();
    });
    hookDisposers.push(offCreated);
  }
  if (typeof ctx?.on === 'function') {
    const offBrief = installSubagentBriefListener(ctx, () => getRuntimeIfReady(), {
      loadRuntimeMod,
      shouldLazyLoad: (parent) => !disposed && isBotExecution(parent),
    });
    if (typeof offBrief === 'function') hookDisposers.push(offBrief);
  }

  const disposeAll = () => {
    disposed = true;
    while (hookDisposers.length > 0) {
      const fn = hookDisposers.pop();
      try { fn?.(); } catch { /* Best-effort Bots hook teardown. */ }
    }
    runtimeMod?.setActiveBotsRuntime?.(null);
    if (instance) {
      const target = instance;
      instance = null;
      target.close();
    }
  };

  ctx.effect?.(() => disposeAll, 'dsh-bots:runtime');

  ctx.effect?.(() => ctx.webServer.register({
    kind: 'prefix',
    path: '/dsh-bots',
    /** @param {any} request */
    auth: (request) => {
      const pathname = request?.url?.pathname ?? '';
      if (pathname.startsWith('/dsh-bots/webhooks/') || pathname.startsWith('/dsh-bots/assets/mascots/')) {
        return 'anonymous';
      }
      return 'required';
    },
    /** @param {any} req @param {any} res @param {any} [peer] */
    async handler(req, res, peer) {
      const pathname = new URL(req.url ?? '/', 'http://dsh.internal').pathname;
      if ((req.method === 'GET' || req.method === 'HEAD') && pathname.startsWith(FAST_MASCOT_PREFIX)) {
        serveFastMascotAsset(pathname.slice(FAST_MASCOT_PREFIX.length), res, req.method);
        return;
      }
      let rt = null;
      try {
        rt = await ensureRuntimeAsync();
      } catch (error) {
        const msg = error instanceof Error ? error.message : String(error ?? 'bots_runtime_unavailable');
        res.writeHead(503, { 'content-type': 'application/json; charset=utf-8' });
        res.end(JSON.stringify({ ok: false, error: { code: 'bots_runtime_unavailable', message: msg } }));
        return;
      }
      if (!rt) {
        res.writeHead(503, { 'content-type': 'application/json; charset=utf-8' });
        res.end(JSON.stringify({ ok: false, error: { code: 'bots_runtime_unavailable', message: '大肥鱼队友功能暂不可用，请稍后重试或检查插件状态。' } }));
        return;
      }
      await rt.http.handler(req, res, peer);
    },
  }), 'dsh-bots:http');

  ctx.inject?.(['tools'], (/** @type {any} */ host) => {
    const install = () => {
      const offPreExecute = host.on?.('tools/pre-execute', async (/** @type {any} */ exec, /** @type {any} */ next) => {
        if (disposed || !isBotExecution(exec)) return next();
        if (!runtimeMod || !instance) await ensureRuntimeAsync().catch(() => null);
        return next();
      });
      const offGuard = host.tools?.guard?.((/** @type {any} */ exec) => {
        if (disposed) return undefined;
        if (!runtimeMod || !instance) {
          if (!isBotExecution(exec)) return undefined;
          void ensureRuntimeAsync().catch(() => null);
          return {
            reason: 'Bots runtime policy guard is initializing; retry this tool call once ready.',
            info: { name: 'BotGuardNotReadyError', code: 'BOT_GUARD_NOT_READY' },
          };
        }
        return runtimeMod.evaluateBotToolGuard(getRuntimeIfReady(), exec, { presetScoped: false });
      });
      const offEndTurn = ensureBuiltinEndTurnTool(host);
      return () => {
        try { offEndTurn?.(); } catch { /* Best-effort end_turn teardown. */ }
        try { offGuard?.(); } catch { /* Best-effort tool guard teardown. */ }
        try { offPreExecute?.(); } catch { /* Best-effort pre-execute teardown. */ }
      };
    };
    return typeof host.effect === 'function' ? host.effect(install, 'dsh-bots:tool-guard') : install();
  });

  ctx.inject?.(['skills'], (/** @type {any} */ host) => {
    const install = () => host.skills?.registerProvider?.((/** @type {any} */ control) => {
      if (runtimeMod) {
        return runtimeMod.createBotSkillsProvider(getRuntimeIfReady, { home, control });
      }
      const cwd = control?.cwd;
      if (!isUnderBotsRoot(cwd, botsRoot)) {
        return {
          name: 'dsh-whale-bot-skills',
          async list() { return { candidates: [], complete: true }; },
          async get() { return undefined; },
        };
      }
      void loadRuntimeMod();
      return {
        name: 'dsh-whale-bot-skills',
        async list() {
          const mod = await loadRuntimeMod();
          if (!mod) return { candidates: [], complete: false };
          return mod.createBotSkillsProvider(getRuntimeIfReady, { home, control }).list();
        },
        async get(/** @type {any} */ candidate) {
          const mod = await loadRuntimeMod();
          if (!mod) return undefined;
          return mod.createBotSkillsProvider(getRuntimeIfReady, { home, control }).get(candidate);
        },
      };
    }) ?? (() => {});
    return typeof host.effect === 'function' ? host.effect(install, 'dsh-bots:skills-provider') : install();
  });

  ctx.inject?.(['agentPresets'], (/** @type {any} */ host) => host.effect(async () => {
    const disposeBot = await host.agentPresets.register(botPresetDefinition(home));
    const disposeWorker = await host.agentPresets.register(botWorkerPresetDefinition(home));
    return () => {
      try { disposeWorker?.(); } catch { /* Best-effort worker preset teardown. */ }
      try { disposeBot?.(); } catch { /* Best-effort bot preset teardown. */ }
    };
  }));

  const botsTaskControl = {
    get available() {
      return !disposed && (!lastRuntimeError || !fs.existsSync(dbFile));
    },
    async inspect() {
      if (disposed) return { available: false, reason: 'disposed' };
      // Zero-cost fast path: when bots.db does not exist and runtime is not loaded,
      // NEVER import runtime.js/node:sqlite or create bots.db just to inspect.
      if (!instance && !fs.existsSync(dbFile)) {
        lastRuntimeError = null;
        return { available: true, activeWork: [], details: [] };
      }
      try {
        const rt = instance ?? await ensureRuntimeAsync();
        if (!rt) {
          return { available: false, reason: lastRuntimeError || 'bots_runtime_unavailable' };
        }
        const activeWork = typeof rt.inspectTaskControlWork === 'function' ? rt.inspectTaskControlWork() : [];
        return { available: true, activeWork, details: activeWork };
      } catch (error) {
        lastRuntimeError = error instanceof Error ? error.message : String(error ?? 'bots_db_unavailable');
        return { available: false, reason: lastRuntimeError };
      }
    },
    async resumeAfterUnlock() {
      if (disposed) return { ok: false, resumed: false, reason: 'disposed' };
      if (!instance && !fs.existsSync(dbFile)) return { ok: true, resumed: false };
      try {
        const rt = instance ?? await ensureRuntimeAsync();
        if (!rt) return { ok: false, resumed: false, reason: lastRuntimeError || 'bots_runtime_unavailable' };
        await rt.groupsService?.resumePending?.();
        await rt.executionEngine?.drainWakeOutbox?.();
        await rt.worktreeRunner?.retryPendingCleanups?.();
        return { ok: true, resumed: true };
      } catch (error) {
        lastRuntimeError = error instanceof Error ? error.message : String(error ?? 'bots_resume_failed');
        return { ok: false, resumed: false, reason: lastRuntimeError };
      }
    },
  };

  ctx.provide?.('botsTaskControl', botsTaskControl);

  return {
    ensureRuntimeAsync,
    getRuntimeIfReady,
    botsTaskControl,
    /** @param {string} endpoint @param {any} input */
    async delegateLegacyEndpoint(endpoint, input) {
      if (disposed || (!instance && !fs.existsSync(dbFile))) return undefined;
      const rt = instance ?? await ensureRuntimeAsync();
      if (!rt || !runtimeMod) return undefined;
      return runtimeMod.delegateLegacyWhaleEndpoint(rt, endpoint, input);
    },
    close: disposeAll,
    get instance() { return instance; },
  };
}

/**
 * Delegate a legacy `/dsh-whale/*` RPC endpoint to Bots runtime when active or initialized.
 * @param {any} botsRuntime
 * @param {string} endpoint
 * @param {any} input
 */
export async function delegateBotsEndpoint(botsRuntime, endpoint, input) {
  if (typeof botsRuntime?.delegateLegacyEndpoint !== 'function') return undefined;
  return botsRuntime.delegateLegacyEndpoint(endpoint, input);
}

/**
 * Ensure the legacy Pet bot session if loaded, or invoke the Whale assistant fallback.
 * @param {any} botsRuntime
 * @param {() => any} ensureFallback
 */
export function ensureWhaleOrBotSession(botsRuntime, ensureFallback) {
  const rt = typeof botsRuntime?.getRuntimeIfReady === 'function'
    ? botsRuntime.getRuntimeIfReady()
    : botsRuntime;
  if (rt?.legacyCompat?.resolvePetBot?.()) {
    return rt.legacyCompat.ensurePetSession();
  }
  return ensureFallback();
}
