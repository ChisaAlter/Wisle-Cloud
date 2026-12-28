/**
 * Unified model-route resolver for WhaleIsle Bots.
 *
 * Accepts both the flat UI shape (`{ provider, model, reasoningEffort }`) and
 * the legacy nested shape (`{ model: 'provider/model', options: { provider, reasoningEffort, effort } }`).
 * Shared by `session-runtime.js` and `legacy-compat.js`.
 */

/** @param {unknown} value */
function cleanStr(value) {
  return typeof value === 'string' ? value.trim() : '';
}

/**
 * Extract reasoning effort from either top-level or legacy nested `options`.
 * @param {any} spec
 * @returns {string}
 */
function readEffort(spec) {
  if (!spec || typeof spec !== 'object') return '';
  return cleanStr(spec.reasoningEffort)
    || cleanStr(spec.effort)
    || cleanStr(spec.options?.reasoningEffort)
    || cleanStr(spec.options?.effort);
}

/**
 * Parse `{ provider, model }` from a flat, nested, or `'provider/model'` spec.
 * @param {any} spec
 * @returns {{ provider: string, model: string } | null}
 */
function parseProviderModel(spec) {
  if (!spec) return null;
  if (typeof spec === 'string') {
    const raw = spec.trim();
    const slash = raw.indexOf('/');
    if (slash <= 0) return null;
    const provider = raw.slice(0, slash).trim();
    const model = raw.slice(slash + 1).trim();
    return provider && model ? { provider, model } : null;
  }
  if (typeof spec !== 'object') return null;

  let provider = cleanStr(spec.provider) || cleanStr(spec.options?.provider);
  let model = cleanStr(spec.model);
  if (!model) return null;

  if (provider && model.startsWith(`${provider}/`)) {
    model = model.slice(provider.length + 1).trim();
  } else if (!provider && model.includes('/')) {
    const slash = model.indexOf('/');
    provider = model.slice(0, slash).trim();
    model = model.slice(slash + 1).trim();
  }
  return provider && model ? { provider, model } : null;
}

export const DEFAULT_COORDINATOR_EFFORT = 'low';
export const DEFAULT_WORKER_EFFORT = 'high';

const VALID_EFFORT_LEVELS = new Set(['low', 'medium', 'high']);

/**
 * Resolve asymmetric worker model & reasoning effort for delegated tasks.
 * Priority: explicit per-dispatch override > bot `defaultWorker*` / `workerLaunch` > defaults (`high` effort).
 * @param {any} bot
 * @param {string | null | undefined} [overrideModel]
 * @returns {{ model?: string, reasoningEffort: string }}
 */
export function resolveBotWorkerLaunch(bot, overrideModel = null) {
  const model = cleanStr(overrideModel)
    || cleanStr(bot?.defaultWorkerModel)
    || cleanStr(bot?.workerLaunch?.model)
    || '';
  const rawEffort = (
    cleanStr(bot?.defaultWorkerReasoningEffort)
    || cleanStr(bot?.workerLaunch?.reasoningEffort)
    || ''
  ).toLowerCase();
  const reasoningEffort = VALID_EFFORT_LEVELS.has(rawEffort)
    ? rawEffort
    : DEFAULT_WORKER_EFFORT;
  return {
    ...(model ? { model } : {}),
    reasoningEffort,
  };
}

/** @param {unknown} knownProviders */
function toProviderSet(knownProviders) {
  if (knownProviders instanceof Set) return knownProviders;
  if (!Array.isArray(knownProviders)) return null;
  return new Set(knownProviders.map(cleanStr).filter(Boolean));
}

/** @param {string} rawModel @param {string} parentProvider @param {ReadonlySet<string> | null} known */
function splitWorkerModelRoute(rawModel, parentProvider, known) {
  if (parentProvider && rawModel.startsWith(`${parentProvider}/`)) {
    const subModel = rawModel.slice(parentProvider.length + 1).trim();
    if (subModel) return { provider: parentProvider, model: subModel };
  }
  const slash = rawModel.indexOf('/');
  if (slash <= 0) return { model: rawModel };
  const firstSeg = rawModel.slice(0, slash).trim();
  const rest = rawModel.slice(slash + 1).trim();
  if (known) {
    if (!known.has(firstSeg)) {
      return { ...(parentProvider ? { provider: parentProvider } : {}), model: rawModel };
    }
    return firstSeg && rest ? { provider: firstSeg, model: rest } : { model: rawModel };
  }
  if (parentProvider && firstSeg !== parentProvider) {
    return { provider: parentProvider, model: rawModel };
  }
  return firstSeg && rest ? { provider: firstSeg, model: rest } : { model: rawModel };
}

/**
 * Convert `resolveBotWorkerLaunch` output into Harness `agentOptions` (`{ provider?, model?, reasoningEffort }`).
 * Correctly splits combined `provider/model` routes (including namespaced ids like
 * `magpie/od/kimi-k3.2-flash` -> `{ provider: 'magpie', model: 'od/kimi-k3.2-flash' }`).
 * @param {any} bot
 * @param {string | null | undefined} [overrideModel]
 * @param {{ parentProvider?: string | null, knownProviders?: ReadonlySet<string> | string[] | null }} [context]
 * @returns {{ provider?: string, model?: string, reasoningEffort: string }}
 */
export function resolveBotWorkerAgentOptions(bot, overrideModel = null, context = {}) {
  const launch = resolveBotWorkerLaunch(bot, overrideModel);
  const rawModel = cleanStr(launch.model);
  if (!rawModel) return { reasoningEffort: launch.reasoningEffort };
  const parentProvider = cleanStr(context?.parentProvider) || cleanStr(bot?.launch?.provider);
  const route = splitWorkerModelRoute(rawModel, parentProvider, toProviderSet(context?.knownProviders));
  return { ...route, reasoningEffort: launch.reasoningEffort };
}

/**
 * Resolve a bot launch route (`{ provider, model, reasoningEffort? }`),
 * falling back to `fallbackDefault` when `launch` omits explicit provider/model.
 *
 * @param {any} launch
 * @param {{ provider?: string, model?: string, reasoningEffort?: string, defaultEffort?: string } | string | null} [fallbackDefault]
 * @returns {{ provider: string, model: string, reasoningEffort?: string } | null}
 */
export function resolveBotLaunchRoute(launch, fallbackDefault = null) {
  const direct = parseProviderModel(launch);
  const launchEffort = readEffort(launch);
  if (direct) {
    return launchEffort ? { ...direct, reasoningEffort: launchEffort } : direct;
  }
  const fallback = parseProviderModel(fallbackDefault);
  if (!fallback) return null;
  const fallbackEffort = launchEffort
    || readEffort(fallbackDefault)
    || (fallbackDefault && typeof fallbackDefault === 'object' ? cleanStr(fallbackDefault.defaultEffort) : '');
  return fallbackEffort ? { ...fallback, reasoningEffort: fallbackEffort } : fallback;
}
